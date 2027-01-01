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

// Producer signs one state record per release, serves state objects and
// the bootstrap alias, and sends one-way notifications to the dataset's
// sync prefix. It is the publisher-authoritative end of HERALD.
type Producer struct {
	engine       ndn.Engine
	prefix       enc.Name
	path         enc.Name
	signer       ndn.Signer
	group        string
	epoch        uint32
	confidential bool
	encryptHook  func(record []byte, stateName enc.Name) ([]byte, error)

	mu            sync.Mutex
	seq           uint32
	lastStateName enc.Name
	lastDigest    [DigestLength]byte
	lastStateSize int // stored wire size of the last state object
	stored        map[string]enc.Wire // state name string -> signed Data wire
}

// NewProducer creates a producer for the dataset <prefix>/<path>.
func NewProducer(engine ndn.Engine, prefix, path enc.Name, signer ndn.Signer,
	group string, epoch uint32) *Producer {
	return &Producer{
		engine:  engine,
		prefix:  prefix,
		path:    path,
		signer:  signer,
		group:   group,
		epoch:   epoch,
		stored:  make(map[string]enc.Wire),
	}
}

// SetConfidential enables confidential state: the encryptHook is applied
// to the encoded record (beyond the ver+flags prefix is the ICW
// convention) before signing and storing.
func (p *Producer) SetConfidential(encryptHook func(record []byte, stateName enc.Name) ([]byte, error)) {
	p.confidential = true
	p.encryptHook = encryptHook
}

// Start attaches the interest handler that serves state objects and the
// bootstrap alias under the dataset's sync prefix.
func (p *Producer) Start() error {
	return p.engine.AttachHandler(MakeSyncPrefix(p.prefix, p.path), p.onInterest)
}

// LastStateName returns the current state object name (empty before the
// first release).
func (p *Producer) LastStateName() enc.Name {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastStateName
}

// LastStateSize returns the stored wire size of the last state object
// in bytes (0 before the first release). Measurement support: the
// per-release sync overhead on the wire.
func (p *Producer) LastStateSize() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastStateSize
}

// SetEpoch updates the group and epoch carried in subsequent state
// records (ICW: epoch advances propagate to dataset state).
func (p *Producer) SetEpoch(group string, epoch uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.group = group
	p.epoch = epoch
}

// PublishRelease signs and stores the next state record and sends the
// one-way notification. Returns the new state object name.
func (p *Producer) PublishRelease(manifestName enc.Name) (enc.Name, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.seq++
	stateName := MakeStateName(p.prefix, p.path, p.seq)
	var predName enc.Name
	if p.seq > 1 {
		predName = p.lastStateName
	}
	flags := uint8(0)
	if p.confidential {
		flags = FlagConfidential
	}
	record := StateRecord{
		Flags:        flags,
		Seq:          p.seq,
		ManifestName: manifestName,
		PredName:     predName,
		PredDigest:   p.lastDigest,
		Group:        p.group,
		Epoch:        p.epoch,
	}
	stored := EncodeStateRecord(record)
	if p.confidential && p.encryptHook != nil {
		encrypted, err := p.encryptHook(stored, stateName)
		if err != nil {
			return enc.Name{}, fmt.Errorf("state encryption failed: %w", err)
		}
		stored = encrypted
	}

	data, err := p.engine.Spec().MakeData(stateName,
		&ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeBlob)},
		enc.Wire{stored}, p.signer)
	if err != nil {
		return enc.Name{}, fmt.Errorf("state object creation failed: %w", err)
	}
	p.stored[stateName.String()] = data.Wire
	p.lastStateName = stateName
	p.lastDigest = PayloadDigest(stored)
	p.lastStateSize = len(data.Wire.Join())

	// one-way notification: signed Interest, never answered with Data
	cfg := &ndn.InterestConfig{
		Lifetime: optional.Some(time.Duration(DefaultNotificationLifetimeMs) * time.Millisecond),
		Nonce:    optional.Some(mrand.Uint32()),
	}
	interest, err := p.engine.Spec().MakeInterest(MakeSyncPrefix(p.prefix, p.path),
		cfg, enc.Wire{stateName.Bytes()}, p.signer)
	if err != nil {
		return enc.Name{}, fmt.Errorf("notification creation failed: %w", err)
	}
	// Ignore the result: the notification is one-way by design.
	_ = p.engine.Express(interest, func(args ndn.ExpressCallbackArgs) {})
	return stateName, nil
}

// PoisonNextRelease is a demo/test helper: it corrupts one byte of the
// stored predecessor digest, so the next release chains on a wrong
// digest. The release is still signed correctly, so a consumer's
// signature check passes while its history-chain check must reject the
// state (and, since later records chain on the poisoned digest, every
// state after it).
func (p *Producer) PoisonNextRelease() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastDigest[0] ^= 0x01
}

// onInterest serves the bootstrap alias and stored state objects.
func (p *Producer) onInterest(args ndn.InterestHandlerArgs) {
	name := args.Interest.Name()
	p.mu.Lock()
	defer p.mu.Unlock()
	if name.String() == MakeDiscoveryName(p.prefix, p.path).String() {
		if len(p.lastStateName) == 0 {
			return // no release yet: nothing to announce
		}
		data, err := p.engine.Spec().MakeData(name,
			&ndn.DataConfig{
				ContentType: optional.Some(ndn.ContentTypeBlob),
				Freshness:   optional.Some(time.Duration(0)),
			},
			enc.Wire{p.lastStateName.Bytes()}, p.signer)
		if err != nil {
			return
		}
		_ = args.Reply(data.Wire)
		return
	}
	if wire, ok := p.stored[name.String()]; ok {
		_ = args.Reply(wire)
	}
}
