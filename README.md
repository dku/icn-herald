# icn-herald

HERALD: History-chained Efficient Release Announcement and Ledger
Delivery. Dataset synchronization at release granularity for NDN.

A producer signs one compact **state record** per release
(`/…/_sync/v=<seq>`), announces it with a one-way signed Interest to the
dataset's sync prefix, and consumers follow the predecessor-digest
**history chain** to verify they advanced correctly. No forwarder
changes; state objects are ordinary cacheable Data; replicas verify
chains without keys (digests cover the stored payload).

* [DESIGN.md](DESIGN.md): the wire profile (HERALD/1).
* [SYNC-COMPARISON.md](SYNC-COMPARISON.md): the difference to PSync and
  SVS, and the rationale for a new sync mechanism.
* [demo/](demo/): live demos. A terminal recording (Go publisher, icn-clj
  subscriber, stock ndnd; see below) and a browser lab.
* `ndn-cxx/`: C++17 library `libndn-herald` (ndn-cxx 0.9) with
  `Producer`, `Consumer`, record codecs, tools `herald-pub` and
  `herald-sub`, unit tests.
* `ndn-go/`: Go package `github.com/dku/icn-herald/ndn-go` on NDNd
  v1.5.3, same API shape, demo apps under `cmd/`, unit tests.
* `clj/`: Clojure namespaces `herald.core`, `herald.producer`,
  `herald.consumer` on the [icn-clj](https://github.com/dku/icn-clj) NDN
  library, demo apps `cmd/herald_pub.clj`/`cmd/herald_sub.clj`, unit tests.
* `tests/`: end-to-end and mixed-stack interop scripts (C++/Go and
  icn-clj/Go).

HERALD is the dataset sync plane of the ICW (Information-Centric Web)
project; the design rationale and the critical assessment of PSync/SVS
live in that project's `ICW-Fundamentals.md` and `ICW-Sync-Assessment.md`.

## Build and test

Go (unit tests):

```sh
cd ndn-go && go test ./...
```

Clojure (unit tests):

```sh
cd clj && clojure -J-Djava.net.preferIPv4Stack=true -M:test
```

C++ (requires installed ndn-cxx, pkg-config name `libndn-cxx`):

```sh
cd ndn-cxx && cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j6 && ctest --test-dir build
```

End-to-end and interop (needs a local forwarder, see tests/README and
the scripts):

```sh
tests/run-e2e-herald-ndnd.sh
tests/run-herald-interop.sh
tests/run-herald-clj-interop.sh   # icn-clj <-> Go, both directions
```

## License

MIT, see [LICENSE](LICENSE).

## Demo

A terminal recording of the full exchange over one stock ndnd forwarder
(no changes): a Go publisher signs and releases ten dataset states, an
icn-clj subscriber bootstraps via the discovery alias and then follows
the one-way notifications (signature, anti-rollback, history chain on
every state), and a late joiner catches up by walking the verified
chain. The forwarder trace at the end shows the notifications routing
like any Interest and the state objects served as ordinary Data.

![HERALD terminal demo](demo/terminal/herald-demo.gif)

Re-record with `demo/terminal/make-demo.sh` (needs asciinema, agg,
tmux, go, clojure); run the paced live version directly with
`demo/terminal/scenario.sh`.

The browser lab (`demo/browser/`) runs the protocol live in a browser
(NDNts over ndnd's WebSocket face) against three datasets: a public one
followed live, a confidential one (AES-GCM record, optional key), and a
lying publisher whose wrong chain is rejected:

![HERALD browser lab](demo/browser/herald-lab.gif)

The recording shows the bootstrapped columns, a fresh-consumer late
join walking the whole history chain step by step, the tamper button
getting the next state rejected on signature, and the confidential
dataset switching to ciphertext-only records when the key is hidden.
Run it with `demo/browser/run-demo.sh`.
