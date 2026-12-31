// Package herald implements HERALD/1: History-chained Efficient Release
// Announcement and Ledger Delivery, dataset synchronization at release
// granularity for NDN.
//
// A producer signs one state record per release
// (/<prefix>/<path>/_sync/v=<seq>), announces it with a one-way signed
// Interest to the dataset's sync prefix, and consumers verify signature,
// anti-rollback, and the predecessor-digest history chain before acting.
// No forwarder changes are required; state objects are ordinary cacheable
// Data. Signatures and chain digests cover the stored payload, so replicas
// can verify chains without keys.
package herald

import (
	"crypto/sha256"
	"fmt"
	"strconv"

	enc "github.com/named-data/ndnd/std/encoding"
)

// HERALD/1 profile constants.
const (
	// ProfileVersion is the wire profile version byte.
	ProfileVersion = 1

	// FlagConfidential marks a state record whose bytes beyond ver+flags
	// are encrypted by the application's key layer (ICW); the signature
	// and chain digest still cover the stored payload.
	FlagConfidential = 0x01

	// DigestLength is the SHA-256 digest size.
	DigestLength = 32

	// DefaultNotificationLifetimeMs is the lifetime of the one-way
	// notification Interest.
	DefaultNotificationLifetimeMs = 2000

	// DefaultDiscoveryLifetimeMs is the lifetime of the discovery Interest.
	DefaultDiscoveryLifetimeMs = 4000
)

const (
	syncComponent   = "_sync"
	latestComponent = "latest"
)

// StateRecord is the content of a dataset state object (plaintext).
type StateRecord struct {
	Flags        uint8
	Seq          uint32
	ManifestName enc.Name
	PredName     enc.Name // empty for seq 1
	PredDigest   [DigestLength]byte
	Group        string
	Epoch        uint32
}

// HeldState is a consumer's held dataset state.
type HeldState struct {
	Seq      uint32
	Digest   [DigestLength]byte // SHA-256 over the stored payload
	Manifest enc.Name
}

// ---- names ----

func seqComponent(seq uint32) enc.Component {
	return enc.Component{
		Typ: enc.TypeGenericNameComponent,
		Val: []byte("v=" + strconv.FormatUint(uint64(seq), 10)),
	}
}

// MakeStateName builds the dataset state object name for a seq#.
func MakeStateName(prefix, path enc.Name, seq uint32) enc.Name {
	name := prefix.Append(path...)
	return name.Append(
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte(syncComponent)},
		seqComponent(seq),
	)
}

// MakeDiscoveryName builds the bootstrap alias name.
func MakeDiscoveryName(prefix, path enc.Name) enc.Name {
	name := prefix.Append(path...)
	return name.Append(
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte(syncComponent)},
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte(latestComponent)},
	)
}

// MakeSyncPrefix builds the dataset's sync prefix (notification target).
func MakeSyncPrefix(prefix, path enc.Name) enc.Name {
	return prefix.Append(path...).Append(
		enc.Component{Typ: enc.TypeGenericNameComponent, Val: []byte(syncComponent)},
	)
}

// ParseStateSeq extracts the seq# from a state object name.
func ParseStateSeq(name enc.Name) (uint32, bool) {
	if len(name) < 2 {
		return 0, false
	}
	last := name[len(name)-1]
	if len(last.Val) <= 2 || string(last.Val[:2]) != "v=" {
		return 0, false
	}
	seq, err := strconv.ParseUint(string(last.Val[2:]), 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(seq), true
}

// IsStateName reports whether the name has the _sync/v=<seq> shape.
func IsStateName(name enc.Name) bool {
	_, ok := ParseStateSeq(name)
	return ok
}

// ---- record codec ----

func putU16(out []byte, v uint16) {
	out[0] = byte(v >> 8)
	out[1] = byte(v)
}

func getU16(in []byte) (uint16, bool) {
	if len(in) < 2 {
		return 0, false
	}
	return uint16(in[0])<<8 | uint16(in[1]), true
}

func putU32(out []byte, v uint32) {
	out[0] = byte(v >> 24)
	out[1] = byte(v >> 16)
	out[2] = byte(v >> 8)
	out[3] = byte(v)
}

func getU32(in []byte) (uint32, bool) {
	if len(in) < 4 {
		return 0, false
	}
	return uint32(in[0])<<24 | uint32(in[1])<<16 | uint32(in[2])<<8 | uint32(in[3]), true
}

// EncodeStateRecord encodes [ver | flags | seq | manifestNameLen |
// manifestName | predNameLen | predName | predDigest | groupLen | group |
// epoch].
func EncodeStateRecord(record StateRecord) []byte {
	manifestWire := record.ManifestName.Bytes()
	predWire := record.PredName.Bytes()
	out := make([]byte, 0, 2+4+2+len(manifestWire)+2+len(predWire)+DigestLength+1+len(record.Group)+4)
	out = append(out, ProfileVersion, record.Flags)
	buf := make([]byte, 4)
	putU32(buf, record.Seq)
	out = append(out, buf...)
	buf = buf[:2]
	putU16(buf, uint16(len(manifestWire)))
	out = append(out, buf...)
	out = append(out, manifestWire...)
	putU16(buf, uint16(len(predWire)))
	out = append(out, buf...)
	out = append(out, predWire...)
	out = append(out, record.PredDigest[:]...)
	out = append(out, byte(len(record.Group)))
	out = append(out, record.Group...)
	buf4 := make([]byte, 4)
	putU32(buf4, record.Epoch)
	out = append(out, buf4...)
	return out
}

// DecodeStateRecord parses an encoded state record.
func DecodeStateRecord(wire []byte) (StateRecord, error) {
	var record StateRecord
	if len(wire) < 2 || wire[0] != ProfileVersion {
		return record, fmt.Errorf("bad profile version")
	}
	record.Flags = wire[1]
	if record.Flags&^uint8(FlagConfidential) != 0 {
		return record, fmt.Errorf("reserved state flag set")
	}
	rest := wire[2:]
	seq, ok := getU32(rest)
	if !ok {
		return record, fmt.Errorf("truncated state record")
	}
	record.Seq = seq
	rest = rest[4:]
	manifestLen, ok := getU16(rest)
	if !ok || len(rest) < 2+int(manifestLen) {
		return record, fmt.Errorf("truncated manifest name")
	}
	rest = rest[2:]
	manifest, err := enc.NameFromBytes(rest[:manifestLen])
	if err != nil {
		return record, fmt.Errorf("invalid manifest name: %w", err)
	}
	record.ManifestName = manifest
	rest = rest[manifestLen:]
	predLen, ok := getU16(rest)
	if !ok || len(rest) < 2+int(predLen) {
		return record, fmt.Errorf("truncated predecessor name")
	}
	rest = rest[2:]
	if predLen > 0 {
		pred, err := enc.NameFromBytes(rest[:predLen])
		if err != nil {
			return record, fmt.Errorf("invalid predecessor name: %w", err)
		}
		record.PredName = pred
	}
	rest = rest[predLen:]
	if len(rest) < DigestLength {
		return record, fmt.Errorf("truncated predecessor digest")
	}
	copy(record.PredDigest[:], rest[:DigestLength])
	rest = rest[DigestLength:]
	if len(rest) < 1 {
		return record, fmt.Errorf("truncated group")
	}
	groupLen := int(rest[0])
	rest = rest[1:]
	if len(rest) < groupLen+4 {
		return record, fmt.Errorf("truncated group/epoch")
	}
	record.Group = string(rest[:groupLen])
	rest = rest[groupLen:]
	epoch, _ := getU32(rest)
	record.Epoch = epoch
	return record, nil
}

// PayloadDigest computes the chain digest over the stored payload.
func PayloadDigest(payload []byte) [DigestLength]byte {
	return sha256.Sum256(payload)
}

// ---- chain logic (pure, unit-testable) ----

// ChainResult tells the consumer whether to apply or ignore a state.
type ChainResult int

const (
	// ChainApply: the state advances the held state; use the new held.
	ChainApply ChainResult = iota
	// ChainIgnore: the state is stale (anti-rollback); keep the old held.
	ChainIgnore
)

// CheckAndAdvance verifies anti-rollback and the history chain for a
// record whose signature has already been verified. base is the dataset
// base name (publisher prefix + path). fetch returns the parsed record and
// stored payload of an intermediate state; it is only called for gaps.
// Returns ChainIgnore for stale states, ChainApply with the new held state
// on success, or an error on chain mismatch.
func CheckAndAdvance(held *HeldState, base enc.Name, record StateRecord,
	payload []byte, fetch func(enc.Name) (StateRecord, []byte, error)) (ChainResult, *HeldState, error) {

	digest := PayloadDigest(payload)

	if held != nil && record.Seq <= held.Seq {
		return ChainIgnore, held, nil
	}

	if held != nil {
		prevName := MakeStateName(base, nil, held.Seq)
		prevDigest := held.Digest
		for k := held.Seq + 1; k < record.Seq; k++ {
			kName := MakeStateName(base, nil, k)
			kRecord, kPayload, err := fetch(kName)
			if err != nil {
				return ChainIgnore, held, fmt.Errorf("chain fetch failed: %w", err)
			}
			if kRecord.PredName.String() != prevName.String() ||
				kRecord.PredDigest != prevDigest {
				return ChainIgnore, held, fmt.Errorf("history chain mismatch at seq %d", k)
			}
			prevName = kName
			prevDigest = PayloadDigest(kPayload)
		}
		if record.PredName.String() != prevName.String() || record.PredDigest != prevDigest {
			return ChainIgnore, held, fmt.Errorf("history chain mismatch")
		}
	}

	next := &HeldState{Seq: record.Seq, Digest: digest, Manifest: record.ManifestName}
	return ChainApply, next, nil
}
