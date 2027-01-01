# HERALD/1 browser lab

The HERALD protocol running live in the browser (NDNts over a WebSocket
face to ndnd), demonstrating the properties the design claims:

* **Public dataset** (`/dku/herald/lab`): one-way notifications arrive as
  push events; every state passes signature, anti-rollback, and the
  predecessor-digest history chain before it is applied.
* **Late join**: a fresh consumer state bootstraps through the discovery
  alias (`/_sync/latest`, MustBeFresh, FP=0) and walks the whole chain
  from seq 1, with each link shown as it is verified.
* **Tamper**: corrupt the next state's content byte before verification
  and watch the signature check reject it. The tamper is applied after a
  successful fetch, on a local copy, and re-verified by re-encoding the
  signed portion: the wire exchange stays clean. (A failed verification
  inside the fetch would trigger Interest retransmissions, which in the
  current ndnd fork can corrupt the CS copy of that state through a
  zero-copy race in the CS admit/send path - observed as a single flipped
  byte, `0x01` → `0xfe`, making that state permanently unverifiable.)
* **Lying publisher** (`/dku/herald/poison`): from seq 3 on, the
  publisher signs records whose predecessor digest is wrong. The
  signature verifies, so only the history chain can catch it: seq 3 and
  everything chained after it are rejected.
* **Confidential dataset** (`/dku/herald/secret`): the record beyond
  ver+flags is AES-256-GCM ciphertext (demo key; nonce and AAD derived
  from the state name). With the key hidden, each state still verifies
  as signed Data and caches can replicate it, but the record cannot be
  read, so the chain cannot advance; with the key, the record decrypts
  and the normal flow resumes.

## Run

```sh
demo/browser/run-demo.sh
```

starts ndnd (unix + WebSocket `ws://127.0.0.1:19697`), the demo
publisher (`ndn-go/cmd/herald-demo-publisher`, 12 releases per dataset,
2.5 s apart), and a static page server on port 18084, then prints the
URL to open (it carries the publisher Ed25519 key and the demo secret
key).

The page needs no build step beyond `npm run build` (esbuild bundles
`src/` into `public/herald.js`), which the script runs. Requirements:
go, node/npm, and a built ndnd binary (`NDND_BIN`, defaults to
`$HOME/Documents/ndn-reflexive/apps-go/ndnd`).

## What is where

* `web/src/herald.mjs`: the HERALD client (names, state record codec,
  Ed25519 verification via WebCrypto, discovery, the chain walk,
  notification handling over `@ndn/endpoint`, confidential decryption).
  Pure HERALD: no ICW dependencies.
* `web/src/main-browser.mjs` + `web/public/index.html`: the lab page
  (three datasets, controls, event log).
* `ndn-go/cmd/herald-demo-publisher`: the Go publisher for the three
  datasets, built on the `herald` package; uses `Producer.PoisonNextRelease`
  (a demo helper) for the lying-publisher dataset.
