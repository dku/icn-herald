// HERALD/1 browser lab: three datasets in one page.
//   lab    public, followed live (notifications + chain verification)
//   poison a lying publisher (wrong predecessor digest from seq 3): the
//          signature verifies, the chain check rejects 3 and everything
//          chained after it
//   secret confidential (AES-GCM record): without the key the record is
//          ciphertext but signatures and chain digests still verify
// URL params: ?ws=ws://127.0.0.1:19697&pk=<lab key hex>&sk=<secret key hex>
import { HeraldClient, toHex, seqOf } from "./herald.mjs";

const params = new URLSearchParams(location.search);
const WS_URL = params.get("ws") || "ws://127.0.0.1:19697";
const PK = (params.get("pk") || "").trim();
const SK = (params.get("sk") || "").trim();

const $status = document.querySelector("#status");
const $log = document.querySelector("#log");

function setStatus(text, state = "wait") {
  $status.textContent = text;
  $status.dataset.state = state;
}

function log(line, cls = "") {
  const stamp = new Date().toISOString().slice(11, 19);
  $log.innerHTML += `<span class="${cls}">[${stamp}] ${line}</span>\n`;
  $log.scrollTop = $log.scrollHeight;
}

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ---- per-dataset column renderers ---------------------------------------

function row(k, v) {
  const r = el("div", "row");
  r.append(el("span", "k", k), el("span", "v", v));
  return r;
}

function renderRecord(body, record, confidential = false) {
  body.querySelector(".record")?.remove();
  const box = el("div", "record");
  body.append(box);
  if (!record) {
    box.append(el("div", "sub", "no state yet"));
    return;
  }
  if (confidential) {
    box.append(el("div", "cipher",
      `CONFIDENTIAL: record is ciphertext. Signature and chain digests\n` +
      `still verify over the stored payload, so the chain advances even\n` +
      `without the key.`));
  } else {
    box.append(row("seq", String(record.seq)));
    box.append(row("manifest", record.manifest.toString()));
    box.append(row("group / epoch", `${record.group} / ${record.epoch}`));
    box.append(row("predecessor", record.predName ? record.predName.toString() : "(none: seq 1)"));
    box.append(row("predDigest", `${toHex(record.predDigest).slice(0, 16)}…`));
  }
}

// ---- clients -------------------------------------------------------------

function makeClient(base, keyHex) {
  return new HeraldClient({
    wsUrl: WS_URL,
    base,
    publisherKeyHex: keyHex,
    secretKeyHex: base.endsWith("/secret") ? SK : "",
    log: (line) => log(`${base}: ${line}`, ""),
    onEvent: (ev) => handleEvent(base, ev),
  });
}

const state = {
  "/dku/herald/lab": { el: document.querySelector("#lab-body"), held: 0, lastRecord: null, steps: [] },
  "/dku/herald/poison": { el: document.querySelector("#poison-body"), held: 0, lastRecord: null, events: [] },
  "/dku/herald/secret": { el: document.querySelector("#secret-body"), held: 0, lastRecord: null, steps: [] },
};

let labClient, poisonClient, secretClient;

function handleEvent(base, ev) {
  const col = state[base];
  switch (ev.type) {
    case "ready":
      log(`${base}: connected, sync prefix registered`, "ok");
      break;
    case "interest":
      log(`${base}: &gt;I ${ev.name}`, "n");
      break;
    case "data":
      log(`${base}: &lt;D ${ev.name} (${ev.bytes} bytes, signature verified)`, "ok");
      break;
    case "notification":
      log(`${base}: notification: state seq=${ev.seq}`, "n");
      break;
    case "alias":
      log(`${base}: discovery alias → ${ev.name}`, "n");
      break;
    case "held":
      col.held = ev.seq;
      // keep the longest walk visible (the late-join demonstration), even
      // as later 1-step advances arrive from notifications
      if (!col.steps || ev.steps.length >= col.steps.length) {
        col.steps = ev.steps;
        renderSteps(col, ev.steps);
      }
      log(`${base}: chain verified (${ev.steps.length} step${ev.steps.length === 1 ? "" : "s"})`, "ok");
      break;
    case "applied":
      col.lastRecord = ev.record;
      col.lastRecordPlain = ev.record;
      renderRecord(col.el, ev.record);
      log(`${base}: applied seq=${ev.seq}`, "ok");
      break;
    case "ciphertext":
      log(`${base}: seq=${ev.seq}: signature ✓, record is ciphertext (chain needs the key)`, "warn");
      col.el.append(el("div", "cipher",
        `v=${ev.seq}: notification received, signature verified.\n` +
        `Record beyond ver+flags is AES-GCM ciphertext: no seq, no chain\n` +
        `check, no advancement without the key. The object itself is\n` +
        `ordinary signed Data - caches replicate and serve it without\n` +
        `keys, but members need the key to read the state.`));
      break;
    case "rejected":
      log(`${base}: REJECTED seq=${ev.seq}: ${ev.reason}`, "err");
      renderRejection(col, ev);
      break;
    case "stale":
      log(`${base}: stale seq=${ev.seq} (anti-rollback: ignored)`, "warn");
      break;
    case "tamper":
      log(`${base}: ${ev.detail}`, "warn");
      break;
    default:
      break;
  }
}

function renderSteps(col, steps) {
  col.el.querySelectorAll(".steps").forEach((n) => n.remove());
  const box = el("div", "steps");
  box.append(el("div", "sub", "history chain walk:"));
  for (const step of steps) {
    const line = el("div");
    line.append(el("span", `badge ${step.ok ? "ok" : "err"}`,
      step.ok ? "✓" : "✗"));
    line.append(document.createTextNode(
      ` v=${step.s}  predName ${step.ok ? "=" : "≠"} held, predDigest ${step.ok ? "=" : "≠"} held`));
    box.append(line);
  }
  col.el.append(box);
}

function renderRejection(col, ev) {
  // repeated rejections with the same reason collapse into a counter so
  // the lying-publisher column stays readable
  const key = ev.reason;
  if (col.lastRejectKey === key && col.lastRejectEl) {
    col.rejectCount = (col.rejectCount || 1) + 1;
    const counter = col.lastRejectEl.querySelector(".reject-count");
    if (counter) {
      counter.textContent = ` (rejected ${col.rejectCount} states)`;
    }
    return;
  }
  col.lastRejectKey = key;
  col.rejectCount = 1;
  const box = el("div", "steps");
  if (ev.steps) {
    box.append(el("div", "sub", `rejected: ${ev.reason}`));
    for (const step of ev.steps) {
      const line = el("div");
      line.append(el("span", `badge ${step.ok ? "ok" : "err"}`, step.ok ? "✓" : "✗"));
      line.append(document.createTextNode(` v=${step.s} ${step.detail}`));
      box.append(line);
    }
  } else {
    box.append(el("div", "sub", `rejected: ${ev.reason}`));
  }
  const counter = el("span", "reject-count", " (rejected 1 state)");
  box.querySelector(".sub").append(counter);
  col.el.append(box);
  col.lastRejectEl = box;
}

// ---- controls ------------------------------------------------------------

document.querySelector("#btn-join").addEventListener("click", async () => {
  const col = state["/dku/herald/lab"];
  labClient.resetHeld();
  col.el.textContent = "";
  log("lab: late join - fresh consumer state, discovering…", "n");
  try {
    await labClient.discover();
  } catch (err) {
    log(`lab: discovery failed: ${err?.message ?? err}`, "err");
  }
});

document.querySelector("#btn-tamper").addEventListener("click", () => {
  labClient.tamperNext = "sig";
  log("lab: tamper armed - the next state will be corrupted before verification", "warn");
});

let keyHidden = false;
document.querySelector("#btn-key").addEventListener("click", () => {
  keyHidden = !keyHidden;
  secretClient.secretEnabled = !keyHidden;
  document.querySelector("#btn-key").classList.toggle("on", keyHidden);
  document.querySelector("#btn-key").textContent = keyHidden ? "show secret key" : "hide secret key";
  log(`secret: key ${keyHidden ? "hidden (records are ciphertext)" : "enabled"}`, "warn");
  state["/dku/herald/secret"].el.textContent = "";
});

// ---- boot ----------------------------------------------------------------

async function boot() {
  if (!PK) {
    setStatus("missing ?pk= (publisher key)", "err");
    log("no publisher key: run demo/browser/run-demo.sh and open the URL it prints");
    return;
  }
  setStatus("connecting…", "wait");
  try {
    labClient = makeClient("/dku/herald/lab", PK);
    poisonClient = makeClient("/dku/herald/poison", PK);
    secretClient = makeClient("/dku/herald/secret", PK);
    await Promise.all([labClient.connect(), poisonClient.connect(), secretClient.connect()]);
    setStatus("connected", "ok");
    // initial bootstrap: discovery + full chain walk on each dataset
    await Promise.all([
      labClient.discover().catch((e) => log(`lab: discovery failed: ${e.message}`, "err")),
      poisonClient.discover().catch((e) => log(`poison: discovery failed: ${e.message}`, "err")),
      secretClient.discover().catch((e) => log(`secret: discovery failed: ${e.message}`, "err")),
    ]);
    log("bootstrap complete - following notifications on all three datasets", "ok");
    setStatus("following", "ok");
  } catch (err) {
    setStatus("error", "err");
    log(`error: ${err?.stack || err}`, "err");
  }
}

// The secret dataset's state objects are followed like any other: the
// client verifies signatures (and, when the key is enabled, the chain);
// without the key the ciphertext event reports each state honestly.
boot();
