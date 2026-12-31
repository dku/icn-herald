(ns herald.core-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [herald.core :as herald]))

(def prefix ["dku"])
(def path ["blog" "post"])

(deftest names
  (testing "state, discovery, and sync names"
    (is (= "/dku/blog/post/_sync/v=7"
           (name/uri (herald/state-name prefix path 7))))
    (is (= "/dku/blog/post/_sync/latest"
           (name/uri (herald/discovery-name prefix path))))
    (is (= "/dku/blog/post/_sync"
           (name/uri (herald/sync-prefix prefix path)))))
  (testing "parse-state-seq"
    (is (= 7 (herald/parse-state-seq (herald/state-name prefix path 7))))
    (is (= 42 (herald/parse-state-seq (name/from-uri "/a/b/_sync/v=42"))))
    (is (nil? (herald/parse-state-seq (name/from-uri "/a/b/_sync/latest"))))
    (is (nil? (herald/parse-state-seq (name/from-uri "/a/b/other"))))
    (is (nil? (herald/parse-state-seq (name/from-uri "/a/b/_sync/v=x")))))
  (testing "state-name?"
    (is (herald/state-name? (herald/state-name prefix path 3)))
    (is (not (herald/state-name? (name/from-uri "/a/b/_sync/latest"))))))

;; Wire vectors computed independently (Python struct+hashlib), pinning
;; byte-compatibility with the ndn-cxx and ndn-go encoders.

(deftest state-record-vectors
  (testing "seq 2 with predecessor (matches the Go encoder byte for byte)"
    (let [pred-payload (tlv/utf8 "payload-of-seq-1")
          record {:flags 0
                  :seq 2
                  :manifest-name (name/from-uri "/dku/blog/post/v=rel2/manifest")
                  :pred-name (name/from-uri "/dku/blog/post/_sync/v=1")
                  :pred-digest (herald/payload-digest pred-payload)
                  :group "demo"
                  :epoch 1}
          wire (herald/encode-state-record record)]
      (is (= "010000000002002507230803646b750804626c6f670804706f73740806763d72656c3208086d616e6966657374001f071d0803646b750804626c6f670804706f737408055f73796e630803763d31dca496e408371bbb1e8d6c3c34cfda0784fde14f4566e9998641ec81e70611f60464656d6f00000001"
             (tlv/bytes->hex wire)))
      (let [decoded (herald/decode-state-record wire)]
        (is (= 2 (:seq decoded)))
        (is (= "/dku/blog/post/v=rel2/manifest"
               (name/uri (:manifest-name decoded))))
        (is (= "/dku/blog/post/_sync/v=1" (name/uri (:pred-name decoded))))
        (is (java.util.Arrays/equals (herald/payload-digest pred-payload)
                                     (:pred-digest decoded)))
        (is (= "demo" (:group decoded)))
        (is (= 1 (:epoch decoded))))))
  (testing "seq 1: empty predecessor, zero digest"
    (let [record {:flags 0
                  :seq 1
                  :manifest-name (name/from-uri "/dku/blog/post/v=rel1/manifest")
                  :pred-name nil
                  :pred-digest (byte-array 32)
                  :group "demo"
                  :epoch 7}
          wire (herald/encode-state-record record)]
      (is (= "010000000001002507230803646b750804626c6f670804706f73740806763d72656c3108086d616e6966657374000000000000000000000000000000000000000000000000000000000000000000000464656d6f00000007"
             (tlv/bytes->hex wire)))
      (let [decoded (herald/decode-state-record wire)]
        (is (= 1 (:seq decoded)))
        (is (= [] (:pred-name decoded)))
        (is (= 7 (:epoch decoded))))))
  (testing "confidential flag round trips; the record is ver+flags cleartext"
    (let [record {:flags herald/FLAG-CONFIDENTIAL
                  :seq 1
                  :manifest-name (name/from-uri "/dku/blog/post/v=rel1/manifest")
                  :pred-name nil
                  :pred-digest (byte-array 32)
                  :group "g"
                  :epoch 1}
          wire (herald/encode-state-record record)]
      (is (= "010100000001002507230803646b750804626c6f670804706f73740806763d72656c3108086d616e696665737400000000000000000000000000000000000000000000000000000000000000000000016700000001"
             (tlv/bytes->hex wire)))
      (is (= herald/FLAG-CONFIDENTIAL (:flags (herald/decode-state-record wire))))))
  (testing "unknown reserved flag bit fails closed"
    (let [wire (byte-array (herald/encode-state-record
                            {:flags 0x04 :seq 1
                             :manifest-name (name/from-uri "/a/b/m")
                             :group "g" :epoch 1}))]
      (is (nil? (herald/decode-state-record wire)))))
  (testing "bad version is rejected"
    (is (nil? (herald/decode-state-record (byte-array [0x99 0x00 0x01]))))))

(defn- make-chain-record
  "A state record for seq with the given predecessor."
  [seq pred-name pred-digest]
  {:flags 0
   :seq seq
   :manifest-name (name/from-uri (str "/dku/blog/post/v=rel" seq "/manifest"))
   :pred-name pred-name
   :pred-digest pred-digest
   :group "demo"
   :epoch 1})

(defn- chain-store
  "A fake gap-fetch: seq -> {:record :payload} with a correct chain."
  [records payloads]
  (fn [state-name]
    (let [seq (herald/parse-state-seq state-name)
          record (get records seq)
          payload (get payloads seq)]
      (when-not record
        (throw (ex-info "fetch failed" {:seq seq})))
      {:record record :payload payload})))

(def base (vec (concat prefix path)))

(deftest chain-no-held-accepts
  (let [record (make-chain-record 1 nil (byte-array 32))
        payload (tlv/utf8 "p1")
        {:keys [result held]} (herald/check-and-advance nil base record payload nil)]
    (is (= :apply result))
    (is (= 1 (:seq held)))
    (is (java.util.Arrays/equals (herald/payload-digest payload) (:digest held)))))

(deftest chain-direct-successor-applies
  (let [payloads {1 (tlv/utf8 "p1") 2 (tlv/utf8 "p2")}
        records {1 (make-chain-record 1 nil (byte-array 32))
                 2 (make-chain-record 2 (name/from-uri "/dku/blog/post/_sync/v=1")
                                      (herald/payload-digest (payloads 1)))}
        held {:seq 1 :digest (herald/payload-digest (payloads 1))}
        {:keys [result held]} (herald/check-and-advance
                               held base (records 2) (payloads 2) nil)]
    (is (= :apply result))
    (is (= 2 (:seq held)))))

(deftest chain-stale-ignored
  (let [payloads {1 (tlv/utf8 "p1") 2 (tlv/utf8 "p2")}
        records {1 (make-chain-record 1 nil (byte-array 32))
                 2 (make-chain-record 2 (name/from-uri "/dku/blog/post/_sync/v=1")
                                      (herald/payload-digest (payloads 1)))}
        held {:seq 2 :digest (herald/payload-digest (payloads 2))}
        {:keys [result held]} (herald/check-and-advance
                               held base (records 2) (payloads 2) nil)]
    (is (= :ignore result))
    (is (= 2 (:seq held)))))

(deftest chain-gap-walk-applies
  (let [payloads {1 (tlv/utf8 "p1") 2 (tlv/utf8 "p2") 3 (tlv/utf8 "p3")}
        records {1 (make-chain-record 1 nil (byte-array 32))
                 2 (make-chain-record 2 (name/from-uri "/dku/blog/post/_sync/v=1")
                                      (herald/payload-digest (payloads 1)))
                 3 (make-chain-record 3 (name/from-uri "/dku/blog/post/_sync/v=2")
                                      (herald/payload-digest (payloads 2)))}
        held {:seq 1 :digest (herald/payload-digest (payloads 1))}
        {:keys [result held]} (herald/check-and-advance
                               held base (records 3) (payloads 3)
                               (chain-store records payloads))]
    (is (= :apply result))
    (is (= 3 (:seq held)))
    (is (java.util.Arrays/equals (herald/payload-digest (payloads 3))
                                 (:digest held)))))

(deftest chain-gap-mismatch-rejected
  (let [payloads {1 (tlv/utf8 "p1") 2 (tlv/utf8 "p2") 3 (tlv/utf8 "p3")}
        records {1 (make-chain-record 1 nil (byte-array 32))
                 2 (make-chain-record 2 (name/from-uri "/dku/blog/post/_sync/v=1")
                                      (byte-array 32))  ; WRONG pred digest
                 3 (make-chain-record 3 (name/from-uri "/dku/blog/post/_sync/v=2")
                                      (herald/payload-digest (payloads 2)))}
        held {:seq 1 :digest (herald/payload-digest (payloads 1))}]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"history chain mismatch"
                          (herald/check-and-advance
                           held base (records 3) (payloads 3)
                           (chain-store records payloads))))))

(deftest chain-final-mismatch-rejected
  (let [payloads {1 (tlv/utf8 "p1") 2 (tlv/utf8 "p2")}
        records {1 (make-chain-record 1 nil (byte-array 32))
                 2 (make-chain-record 2 (name/from-uri "/dku/blog/post/_sync/v=9")
                                      (herald/payload-digest (payloads 1)))}
        held {:seq 1 :digest (herald/payload-digest (payloads 1))}]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"history chain mismatch"
                          (herald/check-and-advance held base (records 2)
                                                    (payloads 2) nil)))))
