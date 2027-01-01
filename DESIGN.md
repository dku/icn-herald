# HERALD: History-chained Efficient Release Announcement and Ledger Delivery

## Dataset sync at release granularity for NDN

**Wire profile HERALD/1, draft 0.1, 2026-12-31. Dirk Kutscher.**

This document specifies HERALD, a dataset synchronization protocol for
NDN. HERALD synchronizes *releases*, not individual data items: a
producer signs one compact state record per release, announces it with a
one-way Interest, and consumers follow a predecessor-digest history
chain to verify they advanced correctly. It borrows the validated
lessons of the NDN sync protocol family (sequential naming, signed
state, one-way notification) and deliberately rejects its heavy
machinery (IBFs, digest trees, reply-soliciting Interests). The direct
comparison with PSync and SVS, and the rationale for why a new
mechanism was needed, are in [SYNC-COMPARISON.md](SYNC-COMPARISON.md);
the fuller critical assessment behind these choices is in the
ICW-Sync-Assessment.md memo of the ICW project, and the rationale for
sync-native web design is in ICW-Fundamentals.md there.

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD
NOT, RECOMMENDED, MAY, and OPTIONAL are to be interpreted as described
in RFC 2119.

## 1. Purpose and scope

HERALD answers one question cheaply and verifiably: **what is the
current release of a dataset, and did I arrive at it without missing or
misordering anything?** It does not transport content: the state record
names a manifest (any name, typically a FLIC manifest or the ICW
manifest object), and the application fetches payloads under its own
congestion control. HERALD defines:

* the dataset state object format and its history chain;
* dataset, state, discovery, and sync prefix naming;
* the discovery bootstrap and the one-way notification;
* validation order: signature, anti-rollback, chain, then parse;
* delivery as the subscription-layer access control;
* an application decryption hook for confidential state (used by ICW).

Out of scope: content transfer and congestion control, payload
encryption and key management (the ICW protocol builds these on top),
group membership management, and forwarder behavior (none is required to
change).

## 2. Design overview

A **dataset** is a named, evolving collection of releases under one
publisher. Version 1 datasets are resource-granular: one dataset per
resource, whose items are the resource's releases. Extensions for
section- and site-level datasets (a state record mapping many resources
to their current releases) and multi-producer datasets are documented in
section 10 and do not change the object model. State objects are
ordinary NDN Data packets [5]; HERALD is the dataset sync plane of the
ICW web architecture [6].

The protocol inherits four lessons from the sync family [1][2][3][4]:

1. **Sequential naming**: the producer's dataset state is named
   `/.../_sync/v=<seq>` with a monotonically increasing seq#.
2. **Signed state**: every state object is signed by the producer;
   receivers verify before acting (anti-poisoning).
3. **One-way notification**: a new state is announced by a signed
   Interest to the sync prefix carrying the new state name; no Data
   reply is sent, avoiding the multicast-reply collision and persistent
   PIT problems of reply-soliciting sync.
4. **Event-driven plus periodic**: the producer re-announces on a slow
   timer to heal lost notifications; in v1 replicas are passive (they
   serve state objects only), and replica re-announcement with
   suppression arrives with multicast scoping.

And it adds what the family lacks:

* **State = release record, not item set**: one record per release; the
  record *is* the difference. No IBF, no digest tree, no reconciliation.
* **History chain**: each record carries its predecessor's name and
  digest; catch-up and gap verification are explicit walks, and replicas
  can verify chains without keys (digests cover the stored payload).
* **Subscription by name structure**: datasets live in the producer's
  namespace; consumers subscribe by prefix, natively.
* **Delivery-level access control**: receiving state is a subscription;
  a removed member stops receiving announcements (the network still
  serves cached objects by name; confidentiality rests on the
  application's key layer, ICW's job).
* **Confidential state hook**: the `CONFIDENTIAL` flag marks a state
  whose record (beyond the ver/flags prefix) is encrypted by the
  application; HERALD verifies the signature over the stored payload and
  hands decryption to the application.

## 3. Names

All components are raw generic components (`v=` is a byte prefix, not a
URI-typed component; ndn-cxx's `Name::append(string)` parses `x=y` as
typed components and MUST NOT be used; append raw spans).

| Object | Name | Mutability |
| --- | --- | --- |
| Dataset state | `/<publisher>/<path>/_sync/v=<seq>` | immutable, cacheable |
| Bootstrap alias | `/<publisher>/<path>/_sync/latest` | mutable: FP=0, fetched MustBeFresh |
| Sync prefix | `/<publisher>/<path>/_sync` | notification Interest target |

`<seq>` is the producer's dataset sequence number, decimal, starting at
1, increasing by exactly 1 per release. All names are computable from
the publisher, path, and seq; no name is ever communicated out of band,
and a consumer MUST NOT accept a state object whose name it did not
compute itself.

## 4. The state object

A Data packet with ContentType Blob, signed by the producer, carrying
the state record. Record layout (fixed big-endian, profile version byte
first):

```
+--------+--------+---------+--------------------------+
| ver=1  | flags  | seq     | manifestNameLen (u16)    |
|        | (u8)   | (u32)   |                          |
+--------+--------+---------+--------------------------+
| manifestName (Name TLV)                               |
| predNameLen (u16) | predName (Name TLV)              |
| predDigest (32B: SHA-256 over predecessor payload)   |
| groupLen (u8) | group | epoch (u32)                  |
+-------------------------------------------------------+
```

* `seq`: publisher sequence number, +1 per release.
* `manifestName`: the current release's manifest (complete Name TLV).
* `predName` / `predDigest`: the predecessor state's name and the
  SHA-256 digest of the predecessor's **stored payload** (the bytes as
  published and cached, i.e. ciphertext when the predecessor was
  confidential). For `seq = 1`: `predNameLen = 0` and `predDigest` is
  32 zero bytes.
* `group` / `epoch`: identifiers the release is published under, for
  the application's key layer (ICW group and epoch).
* Flags: bit0 `CONFIDENTIAL` (record beyond ver+flags is encrypted by
  the application); bits 1..7 reserved, MUST be 0; an unknown set bit
  MUST cause rejection.

The signature covers the stored payload. For a confidential state, the
ver/flags prefix stays cleartext so receivers can learn that decryption
is required; the application decrypts the remainder and hands the
plaintext record back to HERALD for parsing.

## 5. Discovery (bootstrap)

A consumer that holds no state for a dataset sends an Interest for the
bootstrap alias with `MustBeFresh = true`. Only the producer answers,
with a Data (FreshnessPeriod = 0) whose content is the current state
object's name: a FreshnessPeriod of 0 makes every cached alias copy
non-fresh the moment it arrives, so caches and replicas can never
satisfy the request, and only the producer can sign fresh alias Data.
Stale replica answers are therefore impossible by construction. If the
producer is unavailable, discovery fails and the consumer falls back to
its held state and the re-announcement heartbeat.

## 6. Notification (steady state)

On a release, the producer MUST send a **one-way signed Interest** to
the dataset's sync prefix, carrying the new state object's name in
ApplicationParameters. One-way means the Interest MUST NOT be answered
with Data; its InterestLifetime is short so any PIT state evaporates.
Receivers verify the Interest signature and the producer identity before
acting, then fetch the named state object as ordinary cacheable Data.

The producer MUST re-announce the current state on a slow timer.
Replicas are passive in v1: they serve state objects as cacheable Data,
never answer the discovery alias, and never originate or re-announce
state. Replica re-announcement with a suppression timer arrives with
multicast scoping as an extension.

**Forwarder note (fan-out, hit in the ICW browser prototype):** every
subscriber registers the sync prefix at its forwarder, so notifications
fan out to all subscribed faces. A forwarder whose default strategy
forwards an Interest to a single best nexthop (ndnd and NFD
`best-route`) silently starves all but one subscriber; the producer
should set a multicast-style forwarding strategy on the sync prefix via
NFD strategy-choice management (`/localhost/nfd/strategy/multicast`),
or the deployment must configure an equivalent fan-out. This is
forwarder configuration, not a wire-format change.

## 7. Validation order

The receiver MUST apply these checks in order:

1. **Signature**: producer signature over the stored payload. A failure
   discards the state without further processing.
2. **Anti-rollback**: a state with seq# lower than or equal to the held
   seq# is not an update; ignore it.
3. **History chain**: when a gap exists (received seq > held seq + 1),
   fetch the intermediate states and verify for each that `predName`
   equals the previous state's name and `predDigest` equals SHA-256
   over the previous state's stored payload, and that the successor of
   the held state matches the held digest. A direct successor is
   checked against the held state directly. A mismatch MUST discard the
   new state. A consumer with no held state accepts the current state
   on signature alone: the chain protects advancement, not first
   contact.
4. **Confidential decrypt**: if `CONFIDENTIAL` is set, the application
   decrypts the record before HERALD parses fields beyond ver/flags.

## 8. Delivery and membership

Joining a dataset is a subscription at the forwarder (an Interest
filter on the sync prefix, or the equivalent subscription through the
application's transport plane). Delivery is the access-control
enforcement point: a member removed from a dataset's delivery stops
receiving announcements, state, and notifications through the dataset.
The network itself still serves cached objects by name; confidentiality
against departed members rests on the application's key rotation, never
on delivery alone.

## 9. Constants and timers

| Constant | Value | Notes |
| --- | --- | --- |
| HERALD_PROFILE_VERSION | 1 | |
| FLAG_CONFIDENTIAL | 0x01 | state flags bit0 |
| DIGEST_LENGTH | 32 | SHA-256 |
| DEFAULT_NOTIFICATION_LIFETIME | 2000 ms | one-way; PIT evaporates |
| DEFAULT_DISCOVERY_LIFETIME | 4000 ms | |
| DEFAULT_REANNOUNCE_PERIOD | 60 s | loss healing |
| SUPPRESSION_WINDOW | 2 s | extension: multicast scoping only |

## 10. Extensions

* **Section/site datasets**: a state record whose manifest field names a
  *collection manifest* (a FLIC-style list of resources and their
  current releases). No wire change; the manifest content changes.
* **Multi-producer datasets**: per-producer seq streams within the
  dataset, borrowing the SVS [producer prefix, seq#] state-vector *idea*
  [2] in a flag-marked extension record. Wire interop with SVS is not a
  goal.
* **Confidential state** (ICW): the application's group-key layer
  encrypts the record beyond ver+flags with a name-derived nonce under
  the group's epoch key; the chain digest still covers the stored
  payload, so replicas verify chains without keys. Specified in the ICW
  protocol document.

## 11. Conformance checklist

1. Every state record begins with `ver = 1`.
2. Every state object is signed by the producer; the signature covers
   the stored payload.
3. All names follow section 3 and are built deterministically.
4. The dataset seq# increases by exactly 1 per release; seq 1 has no
   predecessor; later records carry the predecessor name and digest.
5. `predDigest` is SHA-256 over the predecessor's stored payload.
6. A received state with seq# <= held seq# is ignored; a gap is
   verified through the chain before the state is acted upon.
7. `ver != 1` and unknown state flags fail closed.
8. The bootstrap alias carries FP=0 and is fetched with MustBeFresh;
   state objects are immutable and never carry FP=0.
9. Notification Interests are signed, one-way, and carry the state name
   in ApplicationParameters.
10. Replicas never originate state, never answer the discovery alias,
    and do not re-announce in v1; they serve state objects as cacheable
    Data only.
11. HERALD itself never requires plaintext: signatures and chain
    digests verify over the stored payload.

## 12. Implementations

This repository ships three interoperable implementations, all without
forwarder changes:

* **ndn-cxx** (`ndn-cxx/`): C++17 library `libndn-herald` on ndn-cxx
  0.9, with `Producer`, `Consumer`, and record codecs; tools
  `herald-pub` and `herald-sub`; unit tests.
* **ndn-go** (`ndn-go/`): Go package `github.com/dku/icn-herald/ndn-go`
  on the NDNd standard library v1.5.3, with the same API shape; demo
  apps under `cmd/`; unit tests.
* **icn-clj** (`clj/`): Clojure namespaces `herald.core`,
  `herald.producer`, `herald.consumer` on the icn-clj NDN library; demo
  apps `cmd/herald_pub.clj`/`cmd/herald_sub.clj`; unit tests.
* **tests/**: end-to-end scripts (ndnd-based Go demo pair, NFD-based
  C++ pair) and mixed-stack interop scripts (C++/Go both directions,
  icn-clj/Go both directions, verified cross-validation of Ed25519
  signatures).

### 12.1 Implementation notes and pitfalls (from the interop build)

* **Raw generic components**: `v=` components must be appended as raw
  bytes. ndn-cxx `Name::append(string)` routes through the URI parser
  (`v=47` becomes a typed component and throws); `Name(Component)`
  parses the component wire as a Name TLV and throws "TLV has type 8":
  build names by appending bytes (ndn-cxx) or raw components (ndnd).
* **The signature-covered part** excludes the outer Data TLV header:
  it is the Name..SignatureInfo elements. ndnd hands receivers
  `SigCovered` directly; in ndn-cxx it must be computed by walking the
  encoded elements to the SignatureValue element and excluding the
  Data TLV header bytes.
* **params-sha256**: ndn-cxx 0.9 auto-appends the ParametersSha256
  digest component when ApplicationParameters are set; ndnd enforces it
  for every Interest with ApplicationParameters.
* **Signed Interests**: ndn-cxx 0.9 encodes a signed Interest's
  SignatureInfo/SignatureValue as trailing *name* components, which
  ndnd's parser rejects. State signatures are the mandatory security
  anchor and are verified by all consumers; notification signing is
  producer-configurable (`setSignNotifications`) and disabled for
  ndnd-interop scenarios. A spec-aligned signed-Interest encoding is a
  version 2 item.
* **Prefix registration**: ndn-cxx 0.9's `setInterestFilter` does not
  register the FIB route in unix-socket configurations; call
  `Face::registerPrefix` explicitly. With producer and consumer on one
  forwarder, best-route excludes the incoming face, so discovery
  reaches the producer and notifications reach the consumers.
* **ndn-cxx 0.9 `createIdentity`** on an existing identity throws a TLV
  parse error instead of a clean error; use a unique identity per run.
* **`Validator`** requires a non-null CertificateFetcher; use
  `CertificateFetcherOffline` for raw-key policies.

## Sources

1. M. Zhang, V. Lehman, L. Wang, "Scalable Name-based Data
   Synchronization for Named Data Networking", IEEE INFOCOM 2017.
2. P. Moll, V. Patil, N. Sabharwal, L. Zhang, "A Brief Introduction to
   State Vector Sync", NDN TR NDN-0073, rev. 3, 2024.
3. P. Moll, W. Shang, Y. Yu, A. Afanasyev, L. Zhang, "A Survey of
   Distributed Dataset Synchronization in Named Data Networking", NDN TR
   NDN-0053, rev. 2, 2021.
4. P. Moll, V. Patil, L. Wang, L. Zhang, "SoK: The Evolution of
   Distributed Dataset Synchronization Solutions in NDN", ACM ICN 2022,
   DOI 10.1145/3517212.3558092.
5. NDN packet format specification,
   https://docs.named-data.net/NDN-packet-spec/current/
6. ICW protocol document and sync assessment (this design's home
   project), /Users/dku/Documents/icn-web/: ICW-Protocol.md,
   ICW-Sync-Assessment.md, ICW-Fundamentals.md.
