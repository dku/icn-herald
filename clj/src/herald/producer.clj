(ns herald.producer
  "HERALD/1 producer: signs one state record per release, serves state
  objects and the bootstrap alias, and sends one-way signed notification
  Interests to the dataset's sync prefix.

  Runs over any icn-clj transport: a stream face, or a UDP socket (a direct
  consumer, or a forwarder). Replies go to each datagram's source; the
  notification goes to the transport's :host/:port when set (forwarder mode)
  or to the most recent peer otherwise (direct mode)."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.packet :as pkt]
            [icn-clj.lp :as lp]
            [icn-clj.security :as sec]
            [icn-clj.face.udp :as udp]
            [icn-clj.face.stream :as stream]
            [herald.core :as herald])
  (:import [java.net DatagramSocket SocketException SocketTimeoutException]
           [java.security MessageDigest]
           [java.io EOFException]
           [java.nio.channels ClosedChannelException]))

(defn- transport-send! [t ^bytes data & [host port]]
  (if-let [face (:face t)]
    (stream/send! face data)
    (udp/send! ^DatagramSocket (:socket t) data
               (or host (:host t)) (int (or port (:port t))))))

(defn- transport-recv!
  [t timeout-ms]
  (if-let [face (:face t)]
    (let [face (stream/set-timeout! face timeout-ms)]
      (try
        (if-let [p (stream/receive! face)]
          {:payload p}
          {:closed true})
        (catch SocketTimeoutException _ nil)
        (catch EOFException _ {:closed true})
        (catch ClosedChannelException _ {:closed true})))
    (let [sock ^DatagramSocket (:socket t)]
      (.setSoTimeout sock (int timeout-ms))
      (try
        (udp/receive! sock)
        (catch SocketTimeoutException _ nil)
        (catch SocketException _ {:closed true})))))

(defn- closed? [recv] (:closed recv))

(defn- sha256 ^bytes [^bytes b]
  (.digest (MessageDigest/getInstance "SHA-256") b))

(defn make-producer
  "Create a HERALD producer for the dataset <prefix>/<path>.

  transport: {:face face} (stream) or {:socket sock :host h :port p} (UDP;
  :host/:port is the forwarder, and the notification target).
  opts:
    :signer-key       {:priv PrivateKey :pub-bytes raw-32B} (Ed25519)
    :key-locator-name components for the KeyLocator (e.g. the key name)
    :group            release group (default \"\")
    :epoch            release epoch (default 0)
    :confidential?    encrypt the record beyond ver+flags (default false)
    :encrypt-hook     (fn [record-bytes state-name] encrypted-bytes)
    :log              (fn [msg]) event tracer"
  [transport {:keys [prefix path signer-key key-locator-name group epoch
                     confidential? encrypt-hook log]}]
  {:transport transport
   :opts {:prefix prefix :path path :signer-key signer-key
          :key-locator-name key-locator-name
          :confidential? confidential? :encrypt-hook encrypt-hook
          :log (or log (fn [_] nil))}
   :state (atom {:seq 0
                 :last-state-name nil
                 :last-digest (byte-array herald/DIGEST-LENGTH)
                 :stored {}           ; uri(state-name) -> signed Data wire
                 :last-peer nil
                 :group (or group "")
                 :epoch (or epoch 0)})})

(defn set-epoch!
  "Update the group and epoch carried in subsequent state records."
  [producer group epoch]
  (swap! (:state producer) assoc :group group :epoch epoch))

(defn last-state-name
  "The current state object name (nil before the first release)."
  [producer]
  (:last-state-name @(:state producer)))

(defn build-notification
  "Build the one-way signed notification Interest announcing state-name.

  sync-prefix-components: the dataset's sync prefix name.
  state-name-wire: the new state object's full Name TLV bytes.

  Returns {:interest bytes :sig-covered bytes :name components}. The
  params-sha256 digest component is computed exactly as NDNd computes it for
  signed Interests: SHA-256 over the ApplicationParameters TLV followed by
  the SignatureInfo and SignatureValue TLVs. The signature covers
  Name..ApplicationParameters (with a zero digest placeholder, as NDNd's
  encoder does - the digest depends on the signature value)."
  [signer-key key-locator-name sync-prefix-components ^bytes state-name-wire]
  (let [app-tlv (tlv/tlv pkt/APP-PARAMS state-name-wire)
        nonce (pkt/random-nonce)
        lifetime-tlv (tlv/tlv pkt/INTEREST-LIFETIME
                              (tlv/nni herald/DEFAULT-NOTIFICATION-LIFETIME-MS))
        name0 (conj (vec sync-prefix-components)
                    {:type 2 :value (byte-array 32)})
        base (tlv/cat-bytes (name/encode name0)
                            (tlv/tlv pkt/NONCE nonce)
                            lifetime-tlv
                            app-tlv)
        {:keys [sig-info sig-value]}
        ((sec/interest-signer signer-key key-locator-name) base)
        digest (sha256 (tlv/cat-bytes app-tlv sig-info sig-value))
        name1 (conj (vec sync-prefix-components) {:type 2 :value digest})
        interest (tlv/tlv pkt/INTEREST-TYPE
                          (tlv/cat-bytes (name/encode name1)
                                         (tlv/tlv pkt/NONCE nonce)
                                         lifetime-tlv
                                         app-tlv
                                         sig-info
                                         sig-value))]
    {:interest interest :sig-covered base :name name1}))

(defn publish-release!
  "Sign and store the next state record and send the one-way notification.
  Returns the new state object name."
  [producer manifest-name]
  (let [{:keys [prefix path signer-key key-locator-name confidential?
                encrypt-hook log]} (:opts producer)
        log-fn (or log (fn [_] nil))
        {:keys [seq last-state-name last-digest] :as st} @(:state producer)
        seq (inc seq)
        state-name (herald/state-name prefix path seq)
        record {:flags (if confidential? herald/FLAG-CONFIDENTIAL 0)
                :seq seq
                :manifest-name manifest-name
                :pred-name (when (> seq 1) last-state-name)
                :pred-digest last-digest
                :group (:group st)
                :epoch (:epoch st)}
        stored (herald/encode-state-record record)
        stored (if (and confidential? encrypt-hook)
                 (encrypt-hook stored state-name)
                 stored)
        data (pkt/build-data {:name state-name
                              :meta {:content-type 0}
                              :content stored
                              :signer (sec/signer signer-key key-locator-name)})
        _ (swap! (:state producer)
                 assoc
                 :seq seq
                 :last-state-name state-name
                 :last-digest (herald/payload-digest stored)
                 :stored (assoc (:stored st) (name/uri state-name) data))
        {:keys [interest name]} (build-notification
                                 signer-key key-locator-name
                                 (herald/sync-prefix prefix path)
                                 (name/encode state-name))
        peer (or (not-empty (select-keys (:transport producer) [:host :port]))
                 (not-empty (select-keys (:last-peer st) [:host :port])))]
    (log-fn (str "HERALD-PUB: sent notification " (name/uri name)))
    (when (clojure.core/seq peer)
      (transport-send! (:transport producer) interest
                       (:host peer) (:port peer)))
    state-name))

(defn serve!
  "Serve the bootstrap alias and stored state objects on the producer's
  transport until EOF, socket close, or :stop?."
  [producer {:keys [stop? timeout-ms log]
             :or {timeout-ms 2000}}]
  (let [{:keys [prefix path]} (:opts producer)
        transport (:transport producer)
        log! (or log (:log (:opts producer)) (fn [_] nil))
        discovery (name/uri (herald/discovery-name prefix path))]
    (loop []
      (if (and stop? (stop?))
        nil
        (let [recv (transport-recv! transport timeout-ms)]
          (cond
            (closed? recv) nil
            (nil? recv) (recur)
            :else
            (let [{:keys [payload host port]} recv]
              (when (and host port)
                (swap! (:state producer) assoc
                       :last-peer {:host host :port port}))
              (let [parsed (pkt/parse-interest (lp/unwrap payload))]
                (when parsed
                  (let [uri (name/uri (:name parsed))
                        st @(:state producer)]
                    (cond
                      ;; bootstrap alias: FP=0, content = current state name
                      (= uri discovery)
                      (when-let [last-name (:last-state-name st)]
                        (transport-send!
                         transport
                         (pkt/build-data
                          {:name (herald/discovery-name prefix path)
                           :meta {:content-type 0 :freshness 0}
                           :content (name/encode last-name)
                           :signer (sec/signer
                                    (:signer-key (:opts producer))
                                    (:key-locator-name (:opts producer)))})
                         host port)
                        (log! (str "HERALD-PUB: served discovery -> "
                                   (name/uri last-name))))

                      ;; stored state object (immutable, cacheable)
                      (contains? (:stored st) uri)
                      (do
                        (transport-send! transport (get (:stored st) uri)
                                         host port)
                        (log! (str "HERALD-PUB: served state " uri)))

                      :else nil)))
                (recur)))))))))
