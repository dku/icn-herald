# HERALD vs. PSync and SVS: what is different, and why HERALD exists

**Design rationale, HERALD/1. Dirk Kutscher, 2026-12-31.**

HERALD is a member of the NDN dataset synchronization family, built on
that family's validated lessons. This document states, for the record of
this repository, what HERALD does differently from its two most capable
siblings, PSync and SVS, and why a new mechanism was necessary instead of
adopting one of them. The fuller critical assessment of the whole family
(CCNx Sync, ChronoSync, iSync, syncps, PSync, VectorSync, DSSN/DDSN,
SVS, and variants) is in the ICW project memo
`ICW-Sync-Assessment.md`; the architectural argument for sync as the
foundation of an information-centric web is `ICW-Fundamentals.md` there.

## 1. The two reference points

**PSync** [1] introduced the two ideas that made sync scale in NDN:
*sequential naming* (a producer's items are named `<stream>/<seq#>`), so
a dataset's state compresses to one entry per producer stream, and the
*Invertible Bloom Filter* (IBF), which encodes that state compactly.
Full sync covers multi-producer groups: long-lived multicast Interests
carry an IBF, producers subtract it from their own state and reply with
the difference. Partial sync serves producer-to-many-consumers via
subscription lists (one Interest enumerates the subscribed streams, the
producer replies with new data). IBF parameters (slot count, hash
functions) must be tuned against group size and update rate; a decode
failure yields an incomplete difference and a retransmission cycle.

**SVS** [2] replaced the IBF with the *raw state vector*: the
[producer prefix, seq#] pairs of every producer, carried directly in
signed, *one-way notification Interests* (no Data reply). Dissemination
is event-driven plus periodic, with suppression and collision-avoidance
timers. SVS scales linearly with the number of producers, operates over
multicast or MANET links, and signed Sync Interests give anti-poisoning.
Its costs: the whole vector rides in every Interest (large groups hit
the MTU; p-SVS trades away convergence guarantees to fix this),
reliability is reconstructed entirely from timers, and event-driven
dissemination assumes a working multicast group prefix.

The ICN 2022 SoK [3], whose conclusions both designs embody, condenses
the family's thirty years of experience into four points: (1)
sequential naming is a requirement for scalable sync; (2) IBFs over
application names do not scale; (3) raw state vectors are the most
resilient encoding and scale with producers; (4) one-way notification
Interests avoid the multicast-reply divergence problem. HERALD inherits
all four.

## 2. Side by side

| Dimension | PSync | SVS | HERALD |
| --- | --- | --- | --- |
| State encoding | IBF over producer streams | raw state vector [prefix, seq#] in every Interest | one signed state record per release |
| State granularity | per item (per stream entry) | per [producer, seq#] | per **release** (a version root naming a manifest) |
| What the state says | *which items exist* | *which seq# each producer reached* | *the current release, plus its predecessor's name and digest* |
| Difference computation | IBF subtract + decode (tunable; can fail, needs retransmission) | vector diff | none: at release granularity the new record *is* the difference |
| Catch-up from behind | fetch missed items after IBF decode | fetch by [prefix, seq#] | fetch the named state object and walk the predecessor chain |
| Dissemination | pull: long-lived multicast Interests, Data replies | push: one-way signed notifications, event-driven + periodic | push: one-way signed notifications, event-driven + periodic re-announcement |
| Forwarder requirements | long-lived PIT, multicast reply handling | multicast group prefix | **none**; notifications route like any Interest, state is ordinary cacheable Data |
| Security | none (open groups) | signed Sync Interests (anti-poisoning) | signed state + signed notifications + chain digests; confidential-state hook; replicas verify chains without keys |
| Membership | none; pub/sub bolted on with name mapping | none | subscription by name structure; leave = delivery stop; state confidentiality by application key layer |
| Scaling axis | producer count (many writers, one dataset) | producer count | release rate per dataset (v1: one publisher per dataset) |
| Operational risk | IBF tuning, decode failures, persistent PIT, multicast reply collisions | timer tuning per environment, vector growth, multicast dependency | publisher authority (replicas heal it); re-announcement heals lost notifications |

## 3. Why the heavy machinery was rejected

The rejection is deliberate, per mechanism, and follows from the shape
of the problem HERALD was built for (section 4):

* **IBFs solve a problem we do not have.** An IBF pays off when many
  producers write into one dataset and no participant knows which items
  differ. The web has the mirror-image structure: one or few producers
  per dataset, huge numbers of datasets, and a consumer's question is
  "what is the current release, and did I miss anything?" A one-entry
  answer (the new state record) is exact, while an IBF would be pure
  overhead plus a tuning and decode-failure surface.
* **Digest trees answer "different?", not "what?".** ChronoSync-style
  trees detect that two states differ and then require interactive
  rounds to narrow down the difference. Sequential naming already makes
  the difference computable; encoding it *in the state itself* (the
  predecessor name and digest) removes the interaction entirely.
* **Reply-soliciting Interests have structural costs.** Long-lived
  multicast Interests keep persistent PIT state from every member to
  every member, and multiple producers replying to one Interest collide
  and diverge, so convergence takes multiple cycles. SVS documents
  exactly this as its reason for switching to one-way notification
  Interests; HERALD agrees with SVS here.
* **SVS's remaining machinery is tuned for a different deployment.**
  The state vector's linear growth is harmless for one producer (a
  one-entry vector) but that case is exactly where the vector adds
  nothing over the record HERALD signs; and correctness resting on
  suppression/collision timers is operational risk for wide-area,
  arbitrary-topology use [4]. HERALD keeps the one-way notification but
  replaces timer-tuned reconciliation with a re-announcement heartbeat
  whose only job is healing lost notifications: any state received out
  of order is still validated by its predecessor chain, so a late or
  duplicated announcement can never corrupt the consumer's view.

## 4. Why a new mechanism: the problem HERALD is for

The NDN sync family was engineered for *many producers coordinating one
dataset* (shared document editing, group chat, sensor teams). The
information-centric web has a different center of gravity:

1. **One or few producers per dataset.** A site, a section, a blog, a
   repository: the publisher is authoritative, consumers subscribe, and
   producer-count scalability — the family's central engineering
   problem — is nearly irrelevant per dataset. What scales instead is
   the *number of datasets*, the *subscription hierarchy*, and *churn*.
2. **Release granularity is the natural unit.** Users and applications
   consume *releases* (versions), not item streams. Syncing at item
   granularity would put millions of names into the state for one large
   site; syncing at release granularity means the difference between
   two dataset states is one record, so no reconciliation machinery is
   needed at all.
3. **Confidentiality is a central requirement, not an afterthought.**
   No protocol in the family has any notion of encrypted state,
   restricted groups, or membership. ICW needs restricted datasets: the
   `CONFIDENTIAL` flag marks state whose record is encrypted by the
   application's group-key layer, while signatures and chain digests
   still verify over the stored payload, so untrusted replicas can
   serve and verify chains without keys. This is impossible in PSync
   and SVS and is the single largest differentiator.
4. **Subscription should be name structure, not a mapping layer.**
   Datasets live in the publisher's namespace; subscribing to a site,
   section, or resource is a name prefix, natively routable, not a
   PSync subscription list or an SVS name-mapping table with its own
   staleness problems.
5. **Delivery is the membership enforcement point.** A member removed
   from a dataset's delivery stops receiving announcements and state
   immediately — a stronger property than "no more keys", because it
   also stops the flow of ciphertext. Confidentiality against departed
   members still rests on key rotation, but delivery-level leave is
   enforced by the network's normal subscription semantics, with no
   forwarder changes.

HERALD therefore borrows the family's four validated lessons (section
1) and rejects everything else, because each rejected mechanism answers
a question that release-granular, publisher-authoritative, potentially
confidential web datasets do not ask.

## 5. What HERALD adds on top of the borrowed lessons

* **State = release record, not item set.** One signed record per
  release carries the manifest name, the predecessor state name and
  digest, and the producer seq#. Catch-up from any held state is one
  fetch; gap verification is an explicit chain walk whose digests cover
  the stored payload.
* **Explicit history chain.** The predecessor chain makes advancement
  verifiable: a consumer can prove it missed nothing and misordered
  nothing, and replicas can serve chain objects without holding keys.
  (The chain protects advancement, not first contact: a consumer with
  no held state accepts the current state on signature alone.)
* **One-way signed notification.** The producer announces a release with
  a signed Interest to the dataset's sync prefix carrying the new state
  name; no Data reply, no persistent PIT, no collision surface.
* **Publisher-only discovery.** The bootstrap alias carries
  FreshnessPeriod 0 and is fetched MustBeFresh, so caches can never
  satisfy it: stale bootstrap answers are impossible by construction.
* **Confidential state hook and group/epoch identifiers.** Wire fields
  for the application's group and epoch let the key layer ride the
  dataset, as specified by ICW.

The honest costs: the publisher signs a new state object per release
(small, and it is ordinary Data); the publisher is the authority for its
dataset state, healed by any replica, never replaced by one; and
multi-producer datasets are deferred to the documented extension path
(per-producer seq streams within the dataset, in the SVS [prefix, seq#]
style, DESIGN.md section 10) rather than solved in v1.

## 6. When PSync or SVS is the better choice

HERALD is the right v1 for the web's shape, not a replacement for the
family:

* **Many producers writing one dataset** — a comment section with a
  million writers, a social feed, a shared whiteboard: PSync's IBF wins
  because it hides the item count, and its partial-sync mode filters
  per stream.
* **Multi-producer collaboration with infrastructure multicast** —
  MANETs, conference-local groups, sensor teams: SVS's signed state
  vectors and tuned timers are the proven design there.
* **Item-granularity applications** that genuinely need to reconcile
  sets of names: that is what the IBF and vector machinery is for.

The ICW design ladder reflects this: **HERALD (v1, single-producer
release sync) → SVS (multi-producer collaboration) → PSync (very large
multi-writer datasets)**. HERALD's record shape was chosen so the
multi-producer step is an extension of the same object model; wire
interop with SVS is not a goal, and nothing in v1 depends on it.

## Sources

1. M. Zhang, V. Lehman, L. Wang, "Scalable Name-based Data
   Synchronization for Named Data Networking", IEEE INFOCOM 2017;
   M. Zhang, V. Lehman, L. Wang, "PartialSync: Efficient
   Synchronization of a Partial Namespace in NDN", NDN TR NDN-0039,
   rev. 1, 2016.
2. P. Moll, V. Patil, N. Sabharwal, L. Zhang, "A Brief Introduction to
   State Vector Sync", NDN TR NDN-0073, rev. 3, 2024.
3. P. Moll, V. Patil, L. Wang, L. Zhang, "SoK: The Evolution of
   Distributed Dataset Synchronization Solutions in NDN", ACM ICN 2022,
   DOI 10.1145/3517212.3558092.
4. "Timers in State Vector Sync", DOI 10.1145/3623565.3623754.
5. P. Moll, W. Shang, Y. Yu, A. Afanasyev, L. Zhang, "A Survey of
   Distributed Dataset Synchronization in Named Data Networking", NDN
   TR NDN-0053, rev. 2, 2021.
