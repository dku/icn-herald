# icn-clj HERALD implementation (HERALD/1)

HERALD (History-chained Efficient Release Announcement and Ledger Delivery)
in Clojure, dataset synchronization at release granularity for NDN (see the
repository DESIGN.md for the HERALD/1 wire profile). Byte-compatible with
the ndn-cxx (`ndn-cxx/`) and ndn-go (`ndn-go/`) implementations in this
repository; the interop suite proves both directions against the Go apps
through a stock ndnd forwarder (HERALD needs no forwarder changes).

Built on the [icn-clj](https://github.com/dku/icn-clj) NDN library (pinned
git dependency in `deps.edn`).

## Namespaces

| Namespace | Purpose |
|---|---|
| `herald.core` | Pure wire + chain core: state/discovery/sync names, the state record codec, payload digests, and anti-rollback + history-chain verification |
| `herald.producer` | `publish-release!` (sign + store + one-way signed notification Interest), `serve!` (bootstrap alias + stored state objects) |
| `herald.consumer` | `discover!`, `fetch-state!` (signature, anti-rollback, chain), `follow!` (notification loop) |

Client and server run over any icn-clj transport: a stream face or a UDP
socket (a direct producer, or a forwarder). The demo apps use UDP:

```clojure
;; publisher (background thread serves discovery and state fetches)
(def pub (producer/make-producer
          {:socket (udp/open 16368)}
          {:prefix ["dku"] :path ["blog" "post"]
           :signer-key key :key-locator-name [...]
           :group "demo" :epoch 1}))
(future (producer/serve! pub {}))
(producer/publish-release! pub (name/from-uri "/dku/blog/post/v=rel1/manifest"))

;; subscriber
(consumer/discover! sub)            ; bootstrap through /_sync/latest
(consumer/follow! sub {:target-seq 8 :timeout-ms 1000})
```

## Run the tests

```sh
clojure -J-Djava.net.preferIPv4Stack=true -M:test   # 13 tests, 65 assertions
```

The IPv4 flag matters on macOS (the JVM otherwise binds UDP sockets to
IPv6 and misses IPv4 datagrams). The tests cover the record codec against
independently computed byte vectors (pinning compatibility with the Go/C++
encoders), naming, the full chain logic (gap walks, stale states, mismatch
rejection), forwarder-free UDP loopback publisher/subscriber exchanges
(discovery, notification delivery, anti-rollback, confidential state), and
the signed notification Interest wire format.

## Demo apps

```sh
clojure -J-Djava.net.preferIPv4Stack=true -M:herald-pub [bind-port] [fwd-host] [fwd-port] [base] [group] [epoch] [count] [interval-ms]
clojure -J-Djava.net.preferIPv4Stack=true -M:herald-sub [bind-port] [fwd-host] [fwd-port] [base] [pubkey-hex] [target-seq]
```

## Interop with the Go implementation

`../tests/run-herald-clj-interop.sh` runs both directions over a stock
ndnd forwarder:

1. Go publisher (Ed25519) -> icn-clj subscriber (raw Ed25519 verification)
2. icn-clj publisher (Ed25519) -> Go subscriber

It asserts the publisher and subscriber milestones (releases, discovery,
validated updates, DONE) in both directions.

## Wire notes

* The one-way notification is a **signed Interest** (SignatureInfo 0x2C /
  SignatureValue 0x2E) whose name ends with a ParamsSha256DigestComponent;
  per NDNd, the digest covers the ApplicationParameters TLV **followed by
  the SignatureInfo and SignatureValue TLVs** (not just the AppParams, as
  it does for unsigned Interests). Requires icn-clj >= the signed-Interest
  commit (pinned in `deps.edn`).
* State signatures and chain digests cover the stored payload, so
  confidential states verify without keys; the application decrypts.
