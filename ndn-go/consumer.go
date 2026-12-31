package herald

import (
	"fmt"
	"sync"
	"time"

	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/types/optional"
	enc "github.com/named-data/ndnd/std/encoding"
	mrand "math/rand/v2"
)

// Consumer holds dataset state for <prefix>/<path>, bootstraps through
// the discovery alias, processes one-way notifications, and verifies
// signature, anti-rollback, and the history chain before applying a
// state. onUpdate (optional) is called for every applied state record.
type Consumer struct {
	engine ndn.Engine
	prefix enc.Name
	path   enc.Name
	base   enc.Name // prefix + path
	verify func(data ndn.Data, sigCovered enc.Wire) bool
	// decryptHook reverses the application's confidential-state encryption;
	// required only when CONFIDENTIAL states are expected.
	decryptHook func(payload []byte, stateName enc.Name) ([]byte, error)
	onUpdate    func(record StateRecord)

	mu   sync.Mutex
	held *HeldState
}

// NewConsumer creates a consumer. verify must not be nil: it checks the
// publisher signature of every state object (the received Data and its
// signature-covered wire).
func NewConsumer(engine ndn.Engine, prefix, path enc.Name,
	verify func(data ndn.Data, sigCovered enc.Wire) bool,
	decryptHook func(payload []byte, stateName enc.Name) ([]byte, error)) *Consumer {
	base := prefix.Append(path...)
	return &Consumer{
		engine:      engine,
		prefix:      prefix,
		path:        path,
		base:        base,
		verify:      verify,
		decryptHook: decryptHook,
	}
}

// SetUpdateCallback sets the callback invoked for every applied state.
func (c *Consumer) SetUpdateCallback(callback func(record StateRecord)) {
	c.onUpdate = callback
}

// Held returns the currently held dataset state (nil before the first).
func (c *Consumer) Held() *HeldState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.held
}

// Start attaches the notification handler on the dataset's sync prefix.
func (c *Consumer) Start() error {
	return c.engine.AttachHandler(MakeSyncPrefix(c.prefix, c.path), c.onNotification)
}

// onNotification handles a one-way notification Interest carrying the new
// state object name in ApplicationParameters.
func (c *Consumer) onNotification(args ndn.InterestHandlerArgs) {
	appParam := args.Interest.AppParam().Join()
	if len(appParam) == 0 {
		return
	}
	stateName, err := enc.NameFromBytes(appParam)
	if err != nil {
		return
	}
	go func() {
		if err := c.FetchState(stateName); err != nil {
			// a lost notification heals via re-announcement; log-level noise
			_ = err
		}
	}()
}

// Discover bootstraps through the alias and fetches the current state.
func (c *Consumer) Discover() error {
	cfg := &ndn.InterestConfig{
		Lifetime:    optional.Some(time.Duration(DefaultDiscoveryLifetimeMs) * time.Millisecond),
		Nonce:       optional.Some(mrand.Uint32()),
		MustBeFresh: true,
	}
	interest, err := c.engine.Spec().MakeInterest(MakeDiscoveryName(c.prefix, c.path),
		cfg, nil, nil)
	if err != nil {
		return fmt.Errorf("discovery interest creation failed: %w", err)
	}
	args, err := c.expressSync(interest, DefaultDiscoveryLifetimeMs)
	if err != nil {
		return fmt.Errorf("discovery failed: %w", err)
	}
	stateName, err := enc.NameFromBytes(args.Data.Content().Join())
	if err != nil {
		return fmt.Errorf("invalid discovery answer: %w", err)
	}
	return c.FetchState(stateName)
}

// FetchState fetches, verifies, and applies a state object.
func (c *Consumer) FetchState(stateName enc.Name) error {
	if _, ok := ParseStateSeq(stateName); !ok {
		return fmt.Errorf("not a state name: %s", stateName.String())
	}
	record, stored, err := c.fetchAndParse(stateName)
	if err != nil {
		return err
	}
	fetch := func(n enc.Name) (StateRecord, []byte, error) {
		return c.fetchAndParse(n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	result, next, err := CheckAndAdvance(c.held, c.base, record, stored, fetch)
	if err != nil {
		return err
	}
	if result == ChainApply {
		c.held = next
		if c.onUpdate != nil {
			c.onUpdate(record)
		}
	}
	return nil
}

// fetchAndParse fetches one state object, verifies its signature, and
// returns the parsed record and the stored payload (ciphertext when
// confidential).
func (c *Consumer) fetchAndParse(stateName enc.Name) (StateRecord, []byte, error) {
	cfg := &ndn.InterestConfig{
		Lifetime: optional.Some(time.Duration(DefaultDiscoveryLifetimeMs) * time.Millisecond),
		Nonce:    optional.Some(mrand.Uint32()),
	}
	interest, err := c.engine.Spec().MakeInterest(stateName, cfg, nil, nil)
	if err != nil {
		return StateRecord{}, nil, fmt.Errorf("state interest creation failed: %w", err)
	}
	args, err := c.expressSync(interest, DefaultDiscoveryLifetimeMs)
	if err != nil {
		return StateRecord{}, nil, fmt.Errorf("state fetch failed: %w", err)
	}
	stored := args.Data.Content().Join()
	if c.verify != nil && !c.verify(args.Data, args.SigCovered) {
		return StateRecord{}, nil, fmt.Errorf("state signature invalid")
	}
	recordWire := stored
	if len(stored) >= 2 && stored[1]&FlagConfidential != 0 {
		if c.decryptHook == nil {
			return StateRecord{}, nil, fmt.Errorf("confidential state without decrypt hook")
		}
		recordWire, err = c.decryptHook(stored, stateName)
		if err != nil {
			return StateRecord{}, nil, fmt.Errorf("state decryption failed: %w", err)
		}
	}
	record, err := DecodeStateRecord(recordWire)
	if err != nil {
		return StateRecord{}, nil, fmt.Errorf("state record parse failed: %w", err)
	}
	return record, stored, nil
}

// expressSync expresses an Interest and blocks for its result.
func (c *Consumer) expressSync(interest *ndn.EncodedInterest, timeoutMs int) (ndn.ExpressCallbackArgs, error) {
	done := make(chan ndn.ExpressCallbackArgs, 1)
	err := c.engine.Express(interest, func(args ndn.ExpressCallbackArgs) {
		done <- args
	})
	if err != nil {
		return ndn.ExpressCallbackArgs{}, err
	}
	select {
	case args := <-done:
		if args.Result == ndn.InterestResultData {
			return args, nil
		}
		if args.Result == ndn.InterestResultNack {
			return args, fmt.Errorf("nack (%d)", args.NackReason)
		}
		if args.Result == ndn.InterestResultError {
			return args, fmt.Errorf("error: %w", args.Error)
		}
		return args, fmt.Errorf("timeout")
	case <-time.After(time.Duration(timeoutMs+1000) * time.Millisecond):
		return ndn.ExpressCallbackArgs{}, fmt.Errorf("timeout")
	}
}
