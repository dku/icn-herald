package herald

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
)

func mustName(t *testing.T, s string) enc.Name {
	t.Helper()
	name, err := enc.NameFromStr(s)
	if err != nil {
		t.Fatalf("bad name %q: %v", s, err)
	}
	return name
}

func TestNames(t *testing.T) {
	prefix := mustName(t, "/dku")
	path := mustName(t, "/blog/post")
	// ndnd's Name.String() percent-escapes '=' in generic components
	if got := MakeStateName(prefix, path, 47).String(); got != "/dku/blog/post/_sync/v%3D47" {
		t.Fatalf("state name: %s", got)
	}
	if got := MakeDiscoveryName(prefix, path).String(); got != "/dku/blog/post/_sync/latest" {
		t.Fatalf("discovery name: %s", got)
	}
	if got := MakeSyncPrefix(prefix, path).String(); got != "/dku/blog/post/_sync" {
		t.Fatalf("sync prefix: %s", got)
	}
	seq, ok := ParseStateSeq(MakeStateName(prefix, path, 47))
	if !ok || seq != 47 {
		t.Fatalf("ParseStateSeq: %d %v", seq, ok)
	}
	if _, ok := ParseStateSeq(mustName(t, "/dku/blog/post/_sync/latest")); ok {
		t.Fatal("discovery name must not parse as a state name")
	}
}

func TestStateRecordRoundtrip(t *testing.T) {
	base := mustName(t, "/dku/blog/post")
	manifest := base.Append(
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte("v=2026-12-31.1")},
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte("manifest")},
	)
	pred := MakeStateName(mustName(t, "/dku"), mustName(t, "/blog/post"), 4)
	record := StateRecord{
		Flags:        FlagConfidential,
		Seq:          5,
		ManifestName: manifest,
		PredName:     pred,
		Group:        "course",
		Epoch:        7,
	}
	copy(record.PredDigest[:], make([]byte, 32))
	wire := EncodeStateRecord(record)
	decoded, err := DecodeStateRecord(wire)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Flags != record.Flags || decoded.Seq != record.Seq ||
		decoded.ManifestName.String() != manifest.String() ||
		decoded.PredName.String() != pred.String() ||
		decoded.PredDigest != record.PredDigest ||
		decoded.Group != "course" || decoded.Epoch != 7 {
		t.Fatalf("roundtrip mismatch: %+v", decoded)
	}
	// version and flags fail closed
	if _, err := DecodeStateRecord([]byte{2, 0}); err == nil {
		t.Fatal("bad version accepted")
	}
	badFlags := EncodeStateRecord(StateRecord{Flags: 0x80, Seq: 1, Group: "g", Epoch: 1})
	if _, err := DecodeStateRecord(badFlags); err == nil {
		t.Fatal("reserved flag accepted")
	}
}

func chainWorld(t *testing.T) (base enc.Name, records map[string]StateRecord, payloads map[string][]byte) {
	t.Helper()
	base = mustName(t, "/dku/blog/post")
	records = map[string]StateRecord{}
	payloads = map[string][]byte{}
	var prevName enc.Name
	var prevDigest [32]byte
	for seq := uint32(1); seq <= 4; seq++ {
		stateName := MakeStateName(base, nil, seq)
		// manifest names use raw generic components (v= is a byte prefix,
		// not a URI-typed component)
		manifest := base.Append(
			enc.Component{Typ: enc.TypeGenericNameComponent,
				Val: []byte("v=rel" + string(rune('a'+int(seq)-1)))},
			enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte("manifest")},
		)
		record := StateRecord{
			Seq:          seq,
			ManifestName: manifest,
			PredName:     prevName,
			PredDigest:   prevDigest,
			Group:        "g",
			Epoch:        3,
		}
		wire := EncodeStateRecord(record)
		payloads[stateName.String()] = wire
		prevName = stateName
		prevDigest = PayloadDigest(wire)
		records[stateName.String()] = record
	}
	return base, records, payloads
}

func fetchOver(payloads map[string][]byte, records map[string]StateRecord) func(enc.Name) (StateRecord, []byte, error) {
	return func(name enc.Name) (StateRecord, []byte, error) {
		wire, ok := payloads[name.String()]
		if !ok {
			return StateRecord{}, nil, errors.New("not found")
		}
		return records[name.String()], wire, nil
	}
}

func TestChainApplyAndGap(t *testing.T) {
	base, records, payloads := chainWorld(t)
	fetch := fetchOver(payloads, records)

	// held = seq 1; apply seq 4 across a gap: chain must verify
	held := &HeldState{Seq: 1, Digest: PayloadDigest(payloads[MakeStateName(base, nil, 1).String()])}
	state4 := MakeStateName(base, nil, 4)
	result, next, err := CheckAndAdvance(held, base, records[state4.String()], payloads[state4.String()], fetch)
	if err != nil {
		t.Fatalf("gap apply: %v", err)
	}
	if result != ChainApply || next.Seq != 4 {
		t.Fatalf("expected apply to seq 4, got %v %+v", result, next)
	}
}

func TestChainStaleIgnored(t *testing.T) {
	base, records, payloads := chainWorld(t)
	fetch := fetchOver(payloads, records)
	held := &HeldState{Seq: 3, Digest: PayloadDigest(payloads[MakeStateName(base, nil, 3).String()])}
	state2 := MakeStateName(base, nil, 2)
	result, next, err := CheckAndAdvance(held, base, records[state2.String()], payloads[state2.String()], fetch)
	if err != nil {
		t.Fatalf("stale must not error: %v", err)
	}
	if result != ChainIgnore || next != held {
		t.Fatal("stale state must be ignored")
	}
	// equal seq is also stale
	state3 := MakeStateName(base, nil, 3)
	result, _, err = CheckAndAdvance(held, base, records[state3.String()], payloads[state3.String()], fetch)
	if err != nil || result != ChainIgnore {
		t.Fatal("equal seq must be ignored")
	}
}

func TestChainMismatchRejected(t *testing.T) {
	base, records, payloads := chainWorld(t)
	fetch := fetchOver(payloads, records)
	held := &HeldState{Seq: 1, Digest: PayloadDigest(payloads[MakeStateName(base, nil, 1).String()])}
	// corrupt seq 2's predecessor digest in the stored payload: a validly
	// signed state with a wrong chain must be rejected
	state2 := MakeStateName(base, nil, 2)
	bad := records[state2.String()]
	bad.PredDigest[0] ^= 0x01
	wire2 := EncodeStateRecord(bad)
	payloads[state2.String()] = wire2
	state4 := MakeStateName(base, nil, 4)
	_, _, err := CheckAndAdvance(held, base, records[state4.String()], payloads[state4.String()], fetch)
	if err == nil {
		t.Fatal("chain mismatch must be rejected")
	}
}

func TestNoHeldAcceptsCurrent(t *testing.T) {
	base, records, payloads := chainWorld(t)
	fetch := fetchOver(payloads, records)
	state4 := MakeStateName(base, nil, 4)
	result, next, err := CheckAndAdvance(nil, base, records[state4.String()], payloads[state4.String()], fetch)
	if err != nil {
		t.Fatalf("first contact must accept on signature alone: %v", err)
	}
	if result != ChainApply || next.Seq != 4 {
		t.Fatal("expected apply")
	}
}

func TestConfidentialFlagRoundtrip(t *testing.T) {
	// the encrypt/decrypt hook contract: ver+flags stay cleartext, the
	// rest is encrypted by the application; HERALD parses after the hook
	_, pub, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	record := StateRecord{Flags: FlagConfidential, Seq: 1, Group: "g", Epoch: 1}
	plain := EncodeStateRecord(record)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	// simple XOR "encryption" stand-in for the app layer
	encrypted := append([]byte(nil), plain...)
	for i := 2; i < len(encrypted); i++ {
		encrypted[i] ^= key[i%32]
	}
	if encrypted[0] != ProfileVersion || encrypted[1] != FlagConfidential {
		t.Fatal("ver+flags prefix must stay cleartext")
	}
	decrypted := append([]byte(nil), encrypted...)
	for i := 2; i < len(decrypted); i++ {
		decrypted[i] ^= key[i%32]
	}
	parsed, err := DecodeStateRecord(decrypted)
	if err != nil || parsed.Seq != 1 {
		t.Fatalf("decrypted record must parse: %v %+v", err, parsed)
	}
}
