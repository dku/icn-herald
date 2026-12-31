(ns herald.herald-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.packet :as pkt]
            [icn-clj.lp :as lp]
            [icn-clj.face.udp :as udp]
            [icn-clj.security :as sec]
            [icn-clj.consumer :as icn-consumer]
            [icn-clj.reflexive :as rf]
            [herald.core :as herald]
            [herald.producer :as producer]
            [herald.consumer :as consumer]))

(def prefix ["dku"])
(def path ["blog" "post"])
(def key-name ["dku" "blog" "post" "KEY" "test"])

(deftest udp-loopback-publish-discover-follow
  (let [psock (udp/open 0)
        pport (udp/port psock)
        key (sec/generate-key)
        producer (producer/make-producer
                  {:socket psock}
                  {:prefix prefix :path path :signer-key key
                   :key-locator-name key-name :group "demo" :epoch 1})
        serve-fut (future (producer/serve! producer {:timeout-ms 1000}))
        updates (atom [])
        csock (udp/open 0)
        sub (consumer/make-consumer
             {:socket csock :host "127.0.0.1" :port pport}
             {:prefix prefix :path path
              :verify (fn [parsed]
                        (sec/ed25519-verify (:pub-bytes key)
                                            (:signed-portion parsed)
                                            (:sig-value parsed)))
              :on-update #(swap! updates conj (:seq %))})]
    (try
      (testing "three releases before first contact (no notification peer yet)"
        (dotimes [i 3]
          (producer/publish-release!
           producer
           (name/from-uri (str "/dku/blog/post/v=rel" (inc i) "/manifest"))))
        (is (= 3 (:seq @(:state producer)))))

      (testing "bootstrap via discovery: gap-walks the chain to seq 3"
        (consumer/discover! sub)
        (is (= 3 (:seq (consumer/held sub))))
        (is (= [3] @updates))
        (is (= "/dku/blog/post/v=rel3/manifest"
               (name/uri (:manifest (consumer/held sub))))))

      (testing "a release after contact arrives via the one-way notification"
        (let [follow (future (consumer/follow! sub {:target-seq 4
                                                    :timeout-ms 500}))]
          (producer/publish-release!
           producer (name/from-uri "/dku/blog/post/v=rel4/manifest"))
          (deref follow 8000 :timeout)
          (is (= 4 (:seq (consumer/held sub))))
          (is (= [3 4] @updates))))

      (testing "a stale notification is ignored (anti-rollback)"
        (consumer/fetch-state! sub (herald/state-name prefix path 4))
        (is (= 4 (:seq (consumer/held sub))))
        (is (= [3 4] @updates)))

      (finally
        (udp/close! psock)
        (udp/close! csock)
        (try (deref serve-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))))))

(deftest confidential-state-round-trip
  (let [psock (udp/open 0)
        pport (udp/port psock)
        key (sec/generate-key)
        xor-beyond (fn [^bytes b]
                     (let [out (byte-array b)]
                       (dotimes [i (- (alength out) 2)]
                         (aset out (+ 2 i)
                               (unchecked-byte
                                (bit-xor (aget out (+ 2 i)) 0xAA))))
                       out))
        producer (producer/make-producer
                  {:socket psock}
                  {:prefix prefix :path path :signer-key key
                   :key-locator-name key-name :group "secret-group" :epoch 9
                   :confidential? true :encrypt-hook (fn [record _] (xor-beyond record))})
        serve-fut (future (producer/serve! producer {:timeout-ms 1000}))
        csock (udp/open 0)
        seen (atom nil)
        sub (consumer/make-consumer
             {:socket csock :host "127.0.0.1" :port pport}
             {:prefix prefix :path path
              :verify (fn [parsed]
                        (sec/ed25519-verify (:pub-bytes key)
                                            (:signed-portion parsed)
                                            (:sig-value parsed)))
              :decrypt-hook (fn [stored _] (xor-beyond stored))
              :on-update #(reset! seen %)})
        stored-fetch (fn []
                       (:content
                        (:parsed
                         (icn-consumer/fetch!
                          {:socket csock :host "127.0.0.1" :port pport
                           :interest (pkt/encode-interest
                                      {:name (herald/state-name prefix path 1)
                                       :lifetime 1000})
                           :retx 1 :timeout-ms 500}))))]
    (try
      (producer/publish-release!
       producer (name/from-uri "/dku/blog/post/v=rel1/manifest"))
      (consumer/discover! sub)
      (let [held (consumer/held sub)]
        (is (= 1 (:seq held)))
        (is (= "/dku/blog/post/v=rel1/manifest" (name/uri (:manifest held)))))
      (testing "the decrypted record carries the application group/epoch"
        (is (= "secret-group" (:group @seen)))
        (is (= 9 (:epoch @seen))))
      (testing "the stored payload keeps the CONFIDENTIAL flag cleartext"
        (let [stored (stored-fetch)]
          (is (= 1 (bit-and (aget stored 1) herald/FLAG-CONFIDENTIAL)))))
      (finally
        (udp/close! psock)
        (udp/close! csock)
        (try (deref serve-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))))))

(deftest bad-signature-is-rejected
  (let [psock (udp/open 0)
        pport (udp/port psock)
        good-key (sec/generate-key)
        bad-key (sec/generate-key)
        producer (producer/make-producer
                  {:socket psock}
                  {:prefix prefix :path path :signer-key good-key
                   :key-locator-name key-name})
        serve-fut (future (producer/serve! producer {:timeout-ms 1000}))
        csock (udp/open 0)
        sub (consumer/make-consumer
             {:socket csock :host "127.0.0.1" :port pport}
             {:prefix prefix :path path
              :verify (fn [parsed]
                        (sec/ed25519-verify (:pub-bytes bad-key)
                                            (:signed-portion parsed)
                                            (:sig-value parsed)))})]
    (try
      (producer/publish-release!
       producer (name/from-uri "/dku/blog/post/v=rel1/manifest"))
      (is (thrown? clojure.lang.ExceptionInfo (consumer/discover! sub)))
      (finally
        (udp/close! psock)
        (udp/close! csock)
        (try (deref serve-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))))))

(deftest notification-wire
  ;; The notification Interest: signed, AppParams = the state name TLV, name
  ;; ending with the params-sha256 digest component (NDNd's rule for signed
  ;; Interests: SHA-256 over AppParams..SignatureValue).
  (let [key (sec/generate-key)
        sync (herald/sync-prefix prefix path)
        state-wire (name/encode (herald/state-name prefix path 1))
        {:keys [interest sig-covered]} (producer/build-notification
                                        key key-name sync state-wire)
        parsed (pkt/parse-interest interest)
        md (java.security.MessageDigest/getInstance "SHA-256")
        sig-info-raw (tlv/tlv pkt/INTEREST-SIG-INFO
                              (tlv/cat-bytes
                               (tlv/tlv pkt/SIG-TYPE (tlv/nni 5))
                               (tlv/tlv pkt/KEY-LOCATOR (name/encode key-name))))]
    (is parsed)
    (is (= "/dku/blog/post/_sync" (name/uri (subvec (:name parsed) 0 4))))
    (is (= 2000 (:lifetime parsed)))
    (testing "the name ends with a 32-byte params-sha256 digest component"
      (let [digest-comp (peek (rf/interest-name-typed interest))]
        (is (= 2 (:type digest-comp)))
        (is (= 32 (alength (:value digest-comp))))))
    (testing "the digest covers AppParams..SignatureValue, as NDNd computes it"
      (let [app-tlv (tlv/tlv pkt/APP-PARAMS state-wire)
            sig-value-raw (tlv/tlv pkt/INTEREST-SIG-VALUE (:sig-value parsed))
            expected (.digest md (tlv/cat-bytes app-tlv sig-info-raw sig-value-raw))]
        (is (java.util.Arrays/equals
             expected (:value (peek (rf/interest-name-typed interest)))))))
    (testing "the signature covers Name..SignatureInfo"
      (is (sec/ed25519-verify (:pub-bytes key)
                              (tlv/cat-bytes sig-covered sig-info-raw)
                              (:sig-value parsed))))
    (testing "the AppParams carry the full state name TLV"
      (let [components (name/parse-typed (:value (tlv/read-tlv (:params parsed) 0)))]
        (is (= "/dku/blog/post/_sync/v=1" (name/uri components))))))
  (testing "a release with a forwarder-style transport sends it over the wire"
    (let [psock (udp/open 0)
          listener (udp/open 0)
          lport (udp/port listener)
          key (sec/generate-key)
          producer (producer/make-producer
                    {:socket psock :host "127.0.0.1" :port lport}
                    {:prefix prefix :path path :signer-key key
                     :key-locator-name key-name})]
      (try
        (producer/publish-release!
         producer (name/from-uri "/dku/blog/post/v=rel1/manifest"))
        (.setSoTimeout listener 2000)
        (let [{:keys [payload]} (udp/receive! listener)
              parsed (pkt/parse-interest (lp/unwrap payload))]
          (is parsed)
          (is (= "/dku/blog/post/_sync" (name/uri (subvec (:name parsed) 0 4))))
          (let [components (name/parse-typed (:value (tlv/read-tlv (:params parsed) 0)))]
            (is (= "/dku/blog/post/_sync/v=1" (name/uri components)))))
        (finally
          (udp/close! psock)
          (udp/close! listener))))))

(deftest producer-accepts-lp-wrapped-interests
  (let [psock (udp/open 0)
        pport (udp/port psock)
        key (sec/generate-key)
        producer (producer/make-producer
                  {:socket psock}
                  {:prefix prefix :path path :signer-key key
                   :key-locator-name key-name})
        serve-fut (future (producer/serve! producer {:timeout-ms 1000}))
        csock (udp/open 0)]
    (try
      (producer/publish-release!
       producer (name/from-uri "/dku/blog/post/v=rel1/manifest"))
      (udp/send! csock
                 (lp/wrap (pkt/encode-interest
                           {:name (herald/discovery-name prefix path)
                            :must-be-fresh? true :lifetime 2000}))
                 "127.0.0.1" pport)
      (.setSoTimeout csock 2000)
      (let [{:keys [payload]} (udp/receive! csock)
            parsed (pkt/parse-data (lp/unwrap payload))]
        (is (= "/dku/blog/post/_sync/latest" (name/uri (:name parsed))))
        (is (= 0 (:freshness (:meta parsed))))
        (let [state-name (name/parse-typed (:value (tlv/read-tlv (:content parsed) 0)))]
          (is (= "/dku/blog/post/_sync/v=1" (name/uri state-name)))))
      (finally
        (udp/close! psock)
        (udp/close! csock)
        (try (deref serve-fut 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch Exception _ nil))))))
