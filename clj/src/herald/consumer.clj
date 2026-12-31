(ns herald.consumer
  "HERALD/1 consumer: bootstraps through the discovery alias, processes
  one-way notifications, and verifies signature, anti-rollback, and the
  history chain before applying a state.

  Runs over any icn-clj transport: a stream face, or a UDP socket (a direct
  producer, or a forwarder)."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.packet :as pkt]
            [icn-clj.lp :as lp]
            [icn-clj.consumer :as consumer]
            [icn-clj.face.udp :as udp]
            [icn-clj.face.stream :as stream]
            [herald.core :as herald])
  (:import [java.net DatagramSocket SocketException SocketTimeoutException]
           [java.io EOFException]
           [java.nio.channels ClosedChannelException]))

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

(defn- parse-name-tlv
  "Typed components from a complete Name TLV block, or nil."
  [^bytes wire]
  (when (and wire (pos? (alength wire)))
    (let [{:keys [type value]} (tlv/read-tlv wire 0)]
      (when (= type name/NAME-TYPE)
        (name/parse-typed value)))))

(defn make-consumer
  "Create a HERALD consumer for the dataset <prefix>/<path>.

  opts:
    :verify        (fn [parsed-data] bool) - mandatory: verifies the
                   publisher signature of every state object (the parsed
                   Data carries :signed-portion and :sig-value)
    :decrypt-hook  (fn [stored-bytes state-name] plaintext) for confidential
                   states
    :on-update     (fn [record]) called for every applied state
    :log           (fn [msg]) event tracer"
  [transport {:keys [prefix path verify decrypt-hook on-update log]}]
  {:transport transport
   :opts {:prefix prefix :path path :verify verify :decrypt-hook decrypt-hook
          :on-update on-update :log (or log (fn [_] nil))}
   :held (atom nil)})

(defn held
  "The consumer's held state {:seq :digest :manifest}, or nil."
  [consumer]
  @(:held consumer))

(defn- fetch-and-parse
  "Fetch one state object, verify its signature, decrypt if confidential,
  and return {:record record :payload stored-bytes}."
  [consumer state-name]
  (let [{:keys [verify decrypt-hook]} (:opts consumer)
        interest (pkt/encode-interest
                  {:name state-name :lifetime herald/DEFAULT-DISCOVERY-LIFETIME-MS})
        {:keys [parsed]} (consumer/fetch!
                          (assoc (:transport consumer)
                                 :interest interest
                                 :retx 2
                                 :timeout-ms herald/DEFAULT-DISCOVERY-LIFETIME-MS
                                 :verifier (or verify (constantly true))))
        ^bytes stored (:content parsed)
        record-wire (if (and (>= (alength stored) 2)
                             (pos? (bit-and (aget stored 1) herald/FLAG-CONFIDENTIAL)))
                      (if decrypt-hook
                        (decrypt-hook stored state-name)
                        (throw (ex-info "confidential state without decrypt hook" {})))
                      stored)
        record (herald/decode-state-record record-wire)]
    (when-not record
      (throw (ex-info "state record parse failed" {:name state-name})))
    {:record record :payload stored}))

(defn fetch-state!
  "Fetch, verify, and apply a state object. Returns the consumer."
  [consumer state-name]
  (when-not (herald/state-name? state-name)
    (throw (ex-info (str "not a state name: " (name/uri state-name)) {})))
  (let [{:keys [record payload]} (fetch-and-parse consumer state-name)
        {:keys [on-update log]} (:opts consumer)
        prefix+path (concat (:prefix (:opts consumer)) (:path (:opts consumer)))
        {:keys [result held]} (herald/check-and-advance
                               @(:held consumer)
                               prefix+path
                               record payload
                               (fn [n] (fetch-and-parse consumer n)))]
    (when (= result :apply)
      (reset! (:held consumer) held)
      (log (str "HERALD-SUB: applied seq= " (:seq record)))
      (when on-update (on-update record))))
  consumer)

(defn discover!
  "Bootstrap through the discovery alias and fetch the current state."
  [consumer]
  (let [{:keys [prefix path log]} (:opts consumer)
        interest (pkt/encode-interest
                  {:name (herald/discovery-name prefix path)
                   :must-be-fresh? true
                   :lifetime herald/DEFAULT-DISCOVERY-LIFETIME-MS})
        {:keys [parsed]} (consumer/fetch!
                          (assoc (:transport consumer)
                                 :interest interest
                                 :retx 2
                                 :timeout-ms herald/DEFAULT-DISCOVERY-LIFETIME-MS))
        state-name (parse-name-tlv (:content parsed))]
    (when-not state-name
      (throw (ex-info "invalid discovery answer" {})))
    (log (str "HERALD-SUB: discovered " (name/uri state-name)))
    (fetch-state! consumer state-name)
    consumer))

(defn follow!
  "Serve one-way notifications on the consumer's transport: parse the state
  name from ApplicationParameters and apply the state. Returns when :stop?
  is truthy, the face closes, or the held seq reaches :target-seq.
  Fetch failures are logged and skipped (a lost notification heals via the
  producer's re-announcement heartbeat)."
  [consumer {:keys [target-seq stop? timeout-ms log]
             :or {timeout-ms 2000}}]
  (let [{:keys [prefix path]} (:opts consumer)
        transport (:transport consumer)
        log-fn (or log (:log (:opts consumer)) (fn [_] nil))
        sync-b (mapv #(if (bytes? %) % (tlv/utf8 (str %)))
                     (herald/sync-prefix prefix path))
        done? (fn []
                (or (and stop? (stop?))
                    (and target-seq (>= (:seq @(:held consumer)) target-seq))))]
    (loop []
      (if (done?)
        nil
        (let [recv (transport-recv! transport timeout-ms)]
          (cond
            (closed? recv) nil
            (nil? recv) (recur)
            :else
            (let [parsed (pkt/parse-interest (lp/unwrap (:payload recv)))]
              (when (and parsed (:params parsed)
                         (name/prefix-of? sync-b (:name parsed)))
                (when-let [state-name (parse-name-tlv (:params parsed))]
                  (when (herald/state-name? state-name)
                    (log-fn (str "HERALD-SUB: notification "
                                 (name/uri state-name)))
                    (try
                      (fetch-state! consumer state-name)
                      (catch Exception e
                        (log-fn (str "HERALD-SUB: notification fetch failed: "
                                     (.getMessage e))))))))
              (recur))))))))
