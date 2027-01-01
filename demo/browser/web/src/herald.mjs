// HERALD/1 browser client: discovery, signature verification, history
// chain, and live following through one-way notifications, over NDNts
// with a WebSocket face to ndnd. Mirrors the Go and Clojure consumers.
//
// Confidential states: the record beyond ver+flags is AES-256-GCM under
// the demo key (nonce + AAD derived from the state name, as the demo
// publisher computes them); without the key the client still verifies
// signatures and chain digests (they cover the stored payload) but
// reports the record as ciphertext.
import { WsTransport } from "@ndn/ws-transport";
import { consume, produce } from "@ndn/endpoint";
import { enableNfdPrefixReg } from "@ndn/nfdmgmt";
import { Interest, Name, LLVerify } from "@ndn/packet";
import { Decoder, Encoder } from "@ndn/tlv";

export function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// ---------------------------------------------------------------- codecs

export function decodeAlias(content) {
  // discovery alias (HERALD/1): the bare state name as a Name TLV
  return Name.decodeFrom(new Decoder(content));
}

function u16(bytes, pos) {
  return (bytes[pos] << 8) | bytes[pos + 1];
}

function u32(bytes, pos) {
  return ((bytes[pos] << 24) | (bytes[pos + 1] << 16) |
          (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
}

export function decodeStateRecord(content) {
  let pos = 0;
  if (content[pos] !== 1) {
    throw new Error("bad state profile version");
  }
  const flags = content[pos + 1];
  if (flags & ~0x01) {
    throw new Error("reserved state flag set");
  }
  pos += 2;
  const seq = u32(content, pos);
  pos += 4;
  const mlen = u16(content, pos);
  pos += 2;
  const manifest = Name.decodeFrom(new Decoder(content.subarray(pos, pos + mlen)));
  pos += mlen;
  const plen = u16(content, pos);
  pos += 2;
  const predName = plen > 0
    ? Name.decodeFrom(new Decoder(content.subarray(pos, pos + plen)))
    : null;
  pos += plen;
  const predDigest = content.subarray(pos, pos + 32);
  pos += 32;
  const groupLen = content[pos];
  pos += 1;
  const group = new TextDecoder().decode(content.subarray(pos, pos + groupLen));
  pos += groupLen;
  const epoch = u32(content, pos);
  return { flags, seq, manifest, group, epoch, predName, predDigest };
}

export function seqOf(stateName) {
  const last = stateName.comps[stateName.comps.length - 1];
  if (!last || !last.text?.startsWith("v=")) {
    return NaN;
  }
  return Number(last.text.slice(2));
}

// ---------------------------------------------------------------- client

export class HeraldClient {
  constructor({ wsUrl, base, publisherKeyHex, secretKeyHex = "", log = () => {}, onEvent = () => {} }) {
    this.wsUrl = wsUrl;
    this.base = base.split("/").filter(Boolean);
    this.prefix = [this.base[0]];
    this.path = this.base.slice(1);
    this.publisherKeyHex = publisherKeyHex;
    this.secretKeyHex = secretKeyHex;
    this.secretEnabled = Boolean(secretKeyHex);
    this.log = log;
    this.onEvent = onEvent;
    this.syncPrefix = new Name([...this.prefix, ...this.path, "_sync"]);
    this.heldSeq = 0;
    this.heldStateName = null;
    this.heldDigest = null;
    this.lastSeq = 0;
    this.notificationCount = 0;
    this.applyQueue = Promise.resolve();
    this.tamperNext = null; // "sig": corrupt the next state before verification
  }

  stateNameForSeq(seq) {
    return new Name([...this.syncPrefix.comps.map((c) => c.text), `v=${seq}`]);
  }

  discoveryName() {
    return new Name([...this.syncPrefix.comps.map((c) => c.text), "latest"]);
  }

  async connect() {
    this.log(`connecting ${this.wsUrl} (${this.syncPrefix})`);
    this.face = await WsTransport.createFace({
      addRoutes: [], // no default "/" route, so nothing is auto-advertised
      l3: { advertiseFrom: true, local: true },
      callback: (_transport, _l3face, fwFace) => {
        // internal-only default route for outgoing Interests
        fwFace.addRoute("/", false);
        // register the sync prefix at the forwarder so HERALD one-way
        // notifications fan out to this face (unicast FIB fan-out);
        // local:true uses /localhost/nfd, which ndnd serves natively.
        enableNfdPrefixReg(fwFace, {
          origin: 0,
          flagCapture: false,
          flagChildInherit: true,
        });
        fwFace.addRoute(this.syncPrefix);
        this.fwFace = fwFace;
      },
    }, this.wsUrl);
    // leave no stale FIB entries behind when the tab closes or navigates
    this._onUnload = () => this.close();
    window.addEventListener("beforeunload", this._onUnload);
    window.addEventListener("pagehide", this._onUnload);
    const keyBytes = fromHex(this.publisherKeyHex);
    if (keyBytes.length !== 32) {
      throw new Error(`publisher key must be 32 bytes, got ${keyBytes.length}`);
    }
    const webKey = await crypto.subtle.importKey(
      "raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    this.webKey = webKey;
    this.verifier = {
      verify: async (pkt) => {
        await pkt[LLVerify.OP]((input, sig) => this.llVerifyWith(webKey, input, sig));
      },
    };
    if (this.secretKeyHex) {
      this.secretKey = await crypto.subtle.importKey(
        "raw", fromHex(this.secretKeyHex), { name: "AES-GCM" }, false, ["decrypt"]);
    }
    this.producer = await produce(this.syncPrefix, (interest) => {
      this.handleNotification(interest).catch((err) => {
        this.log(`notification error: ${err?.message ?? err}`);
      });
      return undefined; // one-way: never answer
    });
    this.onEvent({ type: "ready" });
  }

  // close unregisters the sync prefix and closes the face; called on
  // page unload so the forwarder's FIB is not left with stale entries.
  close() {
    if (this._onUnload) {
      window.removeEventListener("beforeunload", this._onUnload);
      window.removeEventListener("pagehide", this._onUnload);
    }
    try {
      this.fwFace?.removeRoute(this.syncPrefix);
    } catch {
      // face may already be down
    }
    try {
      this.face?.close();
    } catch {
      // already closed
    }
  }

  async llVerifyWith(webKey, input, sig) {
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, webKey, sig, input);
    if (!ok) {
      throw new Error("Ed25519 signature mismatch");
    }
  }

  async fetchSigned(name, { mustBeFresh = false } = {}) {
    const interest = mustBeFresh
      ? new Interest(name, Interest.MustBeFresh, Interest.Lifetime(1500))
      : new Interest(name, Interest.Lifetime(1500));
    this.onEvent({ type: "interest", name: interest.name.toString() });
    const consumer = consume(interest, { retx: 2, verifier: this.verifier });
    const data = await consumer;
    this.onEvent({ type: "data", name: data.name.toString(), bytes: data.content.length });
    if (this.tamperNext === "sig") {
      // simulate a lying cache: corrupt one content byte and re-verify.
      // This happens AFTER a successful fetch (the wire exchange stays
      // clean; a failed verification inside consume would trigger
      // retransmissions, which in the ndnd fork can corrupt the CS copy
      // of the state through a zero-copy race).
      this.tamperNext = null;
      this.onEvent({ type: "tamper", detail: "corrupted one content byte before re-verification" });
      const orig = data.content;
      const bad = new Uint8Array(orig);
      bad[0] ^= 0xff;
      data.content = bad;
      // re-encode the signed portion (Name+MetaInfo+Content+SigInfo) with
      // the corrupted content and check the publisher's signature over it
      const input = Encoder.encode(data.encodeSignedPortion());
      const ok = await crypto.subtle.verify(
        { name: "Ed25519" }, this.webKey, data.sigValue, input);
      data.content = orig;
      if (!ok) {
        throw new Error("Ed25519 signature mismatch (tampered state)");
      }
    }
    return data;
  }

  // decodeStateOrDecrypt parses a state record, decrypting first when
  // CONFIDENTIAL is set and a key is enabled.
  async decodeStateOrDecrypt(content, stateName) {
    if (content.length >= 2 && (content[1] & 0x01) !== 0) {
      if (!this.secretEnabled || !this.secretKey) {
        throw new Error("CONFIDENTIAL state: record is ciphertext (no key)");
      }
      const stateWire = Encoder.encode(stateName);
      const sum = await sha256(stateWire);
      const nonce = sum.slice(0, 12);
      try {
        const plain = new Uint8Array(await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: nonce, additionalData: stateWire, tagLength: 128 },
          this.secretKey, content.subarray(2)));
        const full = new Uint8Array(2 + plain.length);
        full.set(content.subarray(0, 2));
        full.set(plain, 2);
        return decodeStateRecord(full);
      } catch {
        throw new Error("confidential state decryption failed");
      }
    }
    return decodeStateRecord(content);
  }

  // applyChain verifies the predecessor chain and accepts the state;
  // returns true when the held state advanced. On first contact the
  // whole chain from seq 1 is walked so the held state is verifiable
  // end to end. Emits a step event per chain link.
  async applyChain({ stateName, record, content }) {
    if (record.seq <= this.heldSeq) {
      this.onEvent({ type: "stale", seq: record.seq });
      return false;
    }
    let prevName = this.heldStateName;
    let prevDigest = this.heldDigest;
    const firstSeq = this.heldSeq === 0 ? 1 : this.heldSeq + 1;
    const steps = [];

    for (let s = firstSeq; s <= record.seq; s++) {
      const isFinal = s === record.seq;
      const targetName = this.stateNameForSeq(s);
      const targetContent = isFinal
        ? content
        : (await this.fetchSigned(targetName)).content;
      const rec = isFinal
        ? record
        : await this.decodeStateOrDecrypt(targetContent, targetName);

      let ok = true;
      let detail = "ok";
      if (s === 1) {
        const emptyName = !rec.predName || rec.predName.comps.length === 0;
        const zeroDigest = toHex(rec.predDigest) === "00".repeat(32);
        if (!emptyName || !zeroDigest) {
          ok = false;
          detail = "seq 1 must have no predecessor";
        }
      } else {
        if (!rec.predName || !prevName || !rec.predName.equals(prevName)) {
          ok = false;
          detail = "predecessor name mismatch";
        } else if (toHex(rec.predDigest) !== toHex(prevDigest)) {
          ok = false;
          detail = "predecessor digest mismatch";
        }
      }
      steps.push({ s, name: targetName.toString(), ok, detail });
      if (!ok) {
        const err = new Error(`history chain mismatch at seq ${s}: ${detail}`);
        err.steps = steps;
        throw err;
      }
      prevName = targetName;
      prevDigest = await sha256(targetContent);
    }

    this.heldSeq = record.seq;
    this.heldStateName = stateName;
    this.heldDigest = prevDigest;
    this.lastSeq = record.seq;
    this.onEvent({ type: "held", seq: record.seq, steps });
    return true;
  }

  async fetchAndApply(stateName) {
    const seq = seqOf(stateName);
    try {
      const stateData = await this.fetchSigned(stateName);
      const record = await this.decodeStateOrDecrypt(stateData.content, stateName);
      const advanced = await this.applyChain({
        stateName, record, content: stateData.content,
      });
      if (advanced) {
        this.onEvent({ type: "applied", seq: record.seq, record });
      }
      return advanced;
    } catch (err) {
      // A rejected state stays rejected: mark it seen so re-announcements
      // and later notifications do not re-walk the chain for it.
      this.lastSeq = Math.max(this.lastSeq, seq);
      if (err.message?.startsWith("CONFIDENTIAL state") && !this.secretEnabled) {
        // signature verified; the record itself is ciphertext, so the
        // chain cannot advance (the seq is inside the encrypted part)
        this.onEvent({ type: "ciphertext", seq });
        return false;
      }
      this.onEvent({ type: "rejected", seq, reason: err.message, steps: err.steps });
      return false;
    }
  }

  handleNotification(interest) {
    const appParams = interest.appParameters;
    if (!appParams || appParams.length < 2) {
      return Promise.resolve(); // not a HERALD notification
    }
    let stateName;
    try {
      stateName = Name.decodeFrom(new Decoder(appParams));
    } catch {
      return Promise.resolve();
    }
    const seq = seqOf(stateName);
    if (!Number.isFinite(seq) || seq <= this.lastSeq) {
      return Promise.resolve();
    }
    this.notificationCount += 1;
    this.onEvent({ type: "notification", seq });
    return this.queueApply(() => this.fetchAndApply(stateName));
  }

  queueApply(fn) {
    const run = this.applyQueue.then(fn);
    this.applyQueue = run.catch(() => {});
    return run;
  }

  async discover() {
    // discovery alias (MustBeFresh, FP=0) -> current state name -> state
    this.onEvent({ type: "discover-start" });
    const aliasData = await this.fetchSigned(this.discoveryName(), { mustBeFresh: true });
    const stateName = decodeAlias(aliasData.content);
    this.onEvent({ type: "alias", name: stateName.toString() });
    await this.fetchAndApply(stateName);
    this.onEvent({ type: "discover-done", seq: this.heldSeq });
  }

  // reset for a fresh late-join demonstration
  resetHeld() {
    this.heldSeq = 0;
    this.heldStateName = null;
    this.heldDigest = null;
    this.lastSeq = 0;
  }
}
