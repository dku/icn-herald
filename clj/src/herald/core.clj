(ns herald.core
  "HERALD/1: History-chained Efficient Release Announcement and Ledger
  Delivery, dataset synchronization at release granularity for NDN (see
  DESIGN.md of the icn-herald repository).

  This namespace is the pure wire + chain core: names, the state record
  codec, and the anti-rollback/history-chain verification. Byte-compatible
  with the ndn-cxx and ndn-go implementations."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name])
  (:import [java.security MessageDigest]))

;; ---------------------------------------------------------------------------
;; Profile constants
;; ---------------------------------------------------------------------------

(def PROFILE-VERSION 1)
(def FLAG-CONFIDENTIAL 0x01)
(def DIGEST-LENGTH 32)
(def DEFAULT-NOTIFICATION-LIFETIME-MS 2000)
(def DEFAULT-DISCOVERY-LIFETIME-MS 4000)

(def SYNC-COMPONENT "_sync")
(def LATEST-COMPONENT "latest")

;; ---------------------------------------------------------------------------
;; Names
;; ---------------------------------------------------------------------------

(defn state-name
  "The dataset state object name: <prefix>/<path>/_sync/v=<seq>."
  [prefix path seq]
  (vec (concat prefix path [SYNC-COMPONENT (str "v=" seq)])))

(defn discovery-name
  "The bootstrap alias name: <prefix>/<path>/_sync/latest."
  [prefix path]
  (vec (concat prefix path [SYNC-COMPONENT LATEST-COMPONENT])))

(defn sync-prefix
  "The dataset's sync prefix (the one-way notification target)."
  [prefix path]
  (vec (concat prefix path [SYNC-COMPONENT])))

(defn parse-state-seq
  "The seq# of a state object name, or nil when the name is not v=<seq>-shaped."
  [components]
  (let [last (peek (vec components))
        s (if (bytes? last) (tlv/utf8-str last) (str last))]
    (when (and s (.startsWith s "v="))
      (try
        (Long/parseLong (subs s 2))
        (catch NumberFormatException _ nil)))))

(defn state-name?
  "True when the name has the _sync/v=<seq> shape."
  [components]
  (some? (parse-state-seq components)))

(defn- comp->bytes ^bytes [c]
  (if (bytes? c) c (tlv/utf8 (str c))))

(defn names=?
  "Component-wise name equality by content."
  [a b]
  (let [a (vec a) b (vec b)]
    (and (= (count a) (count b))
         (every? true?
                 (map #(java.util.Arrays/equals (comp->bytes %1) (comp->bytes %2))
                      a b)))))

(defn- state-name-from-base [base seq]
  (conj (vec base) SYNC-COMPONENT (str "v=" seq)))

;; ---------------------------------------------------------------------------
;; Fixed-width big-endian integers
;; ---------------------------------------------------------------------------

(defn u16->bytes ^bytes [v]
  (byte-array [(unchecked-byte (bit-shift-right v 8))
               (unchecked-byte (bit-and v 0xff))]))

(defn u32->bytes ^bytes [v]
  (byte-array [(unchecked-byte (bit-shift-right v 24))
               (unchecked-byte (bit-and (bit-shift-right v 16) 0xff))
               (unchecked-byte (bit-and (bit-shift-right v 8) 0xff))
               (unchecked-byte (bit-and v 0xff))]))

(defn bytes->u16 [^bytes b]
  (+ (bit-shift-left (bit-and (aget b 0) 0xff) 8)
     (bit-and (aget b 1) 0xff)))

(defn bytes->u32 [^bytes b]
  (+ (bit-shift-left (bit-and (aget b 0) 0xff) 24)
     (bit-shift-left (bit-and (aget b 1) 0xff) 16)
     (bit-shift-left (bit-and (aget b 2) 0xff) 8)
     (bit-and (aget b 3) 0xff)))

;; ---------------------------------------------------------------------------
;; The state record
;;   [ver | flags | seq u32 | manifestNameLen u16 | manifestName (Name TLV)
;;    | predNameLen u16 | predName (Name TLV) | predDigest 32B
;;    | groupLen u8 | group | epoch u32]
;; ---------------------------------------------------------------------------

(defn encode-state-record
  ^bytes [{:keys [flags seq manifest-name pred-name pred-digest group epoch]}]
  (let [mw (name/encode manifest-name)
        pw (if (clojure.core/seq pred-name) (name/encode pred-name) (byte-array 0))
        ^bytes pd (or pred-digest (byte-array DIGEST-LENGTH))
        group-b (.getBytes ^String (or group "") "UTF-8")]
    (tlv/cat-bytes
     (byte-array [PROFILE-VERSION (unchecked-byte (or flags 0))])
     (u32->bytes seq)
     (u16->bytes (alength mw)) mw
     (u16->bytes (alength pw)) pw
     pd
     (byte-array [(unchecked-byte (alength group-b))])
     group-b
     (u32->bytes epoch))))

(defn- parse-name-tlv
  "Parse a complete Name TLV block into typed components, or nil."
  [^bytes wire]
  (when (and wire (pos? (alength wire)))
    (let [{:keys [type value]} (tlv/read-tlv wire 0)]
      (when (= type name/NAME-TYPE)
        (name/parse-typed value)))))

(defn decode-state-record
  "StateRecord map, or nil when malformed (bad version, reserved flag bit,
  truncation)."
  [^bytes wire]
  (when (and wire (>= (alength wire) 2) (= PROFILE-VERSION (aget wire 0)))
    (let [flags (aget wire 1)]
      (when (zero? (bit-and flags (bit-not FLAG-CONFIDENTIAL)))
        (let [seq (bytes->u32 (java.util.Arrays/copyOfRange wire 2 6))
              mlen (bytes->u16 (java.util.Arrays/copyOfRange wire 6 8))
              mname (parse-name-tlv (java.util.Arrays/copyOfRange wire 8 (+ 8 mlen)))
              poff (+ 8 mlen)
              plen (bytes->u16 (java.util.Arrays/copyOfRange wire poff (+ poff 2)))
              pname (when (pos? plen)
                      (parse-name-tlv
                       (java.util.Arrays/copyOfRange wire (+ poff 2) (+ poff 2 plen))))
              doff (+ poff 2 plen)
              pred-digest (java.util.Arrays/copyOfRange wire doff (+ doff DIGEST-LENGTH))
              goff (+ doff DIGEST-LENGTH)
              glen (bit-and (aget wire goff) 0xff)
              group (String. wire (inc goff) glen "UTF-8")
              epoch (bytes->u32 (java.util.Arrays/copyOfRange
                                 wire (+ goff 1 glen) (+ goff 5 glen)))]
          (when (and mname (or (zero? plen) pname))
            {:flags flags
             :seq seq
             :manifest-name mname
             :pred-name (or pname [])
             :pred-digest pred-digest
             :group group
             :epoch epoch}))))))

(defn payload-digest
  "The chain digest: SHA-256 over the stored payload."
  ^bytes [^bytes payload]
  (.digest (MessageDigest/getInstance "SHA-256") payload))

;; ---------------------------------------------------------------------------
;; Anti-rollback + history chain (pure)
;; ---------------------------------------------------------------------------

(defn check-and-advance
  "Verify anti-rollback and the history chain for a record whose signature
  has already been verified.

  held: the consumer's held state {:seq :digest :manifest} or nil.
  base: the dataset base name components (publisher prefix + path).
  record: the decoded state record (signature already verified).
  payload: the stored payload (ciphertext when confidential).
  fetch: (fn [state-name-components] {:record record :payload bytes}) for
         intermediate gap states; throws on failure.

  Returns {:result :apply|:ignore :held held-or-next}. Throws ex-info on a
  chain mismatch. A consumer with no held state accepts the record on
  signature alone (the chain protects advancement, not first contact)."
  [held base record payload fetch]
  (let [digest (payload-digest payload)]
    (cond
      ;; Anti-rollback: a state with seq <= held seq is not an update.
      (and held (<= (:seq record) (:seq held)))
      {:result :ignore :held held}

      ;; No held state: accept on signature alone.
      (nil? held)
      {:result :apply
       :held {:seq (:seq record) :digest digest :manifest (:manifest-name record)}}

      :else
      (let [verify-step (fn [k-seq k-record k-payload prev-name prev-digest]
                          (when-not (and (names=? (:pred-name k-record) prev-name)
                                         (java.util.Arrays/equals
                                          ^bytes (:pred-digest k-record)
                                          ^bytes prev-digest))
                            (throw (ex-info
                                    (str "history chain mismatch at seq " k-seq)
                                    {}))))]
        (loop [prev-name (state-name-from-base base (:seq held))
               prev-digest (:digest held)
               k (inc (:seq held))]
          (if (>= k (:seq record))
            (do
              (verify-step (:seq record) record payload prev-name prev-digest)
              {:result :apply
               :held {:seq (:seq record) :digest digest
                      :manifest (:manifest-name record)}})
            (let [k-name (state-name-from-base base k)
                  fetched (fetch k-name)
                  k-record (:record fetched)
                  k-payload (:payload fetched)]
              (verify-step k k-record k-payload prev-name prev-digest)
              (recur k-name (payload-digest k-payload) (inc k)))))))))
