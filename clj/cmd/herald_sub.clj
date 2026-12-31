(ns herald-sub
  "HERALD demo subscriber: bootstraps via the discovery alias, then follows
  one-way notifications; verifies every state signature and the history
  chain.

  Usage:  clojure -M:herald-sub [bind-port] [fwd-host] [fwd-port]
              [base] [pubkey-hex] [target-seq]

  The interop script registers the subscriber with the forwarder so
  notifications reach it:
    ndnd fw route-add prefix=<base>/_sync face=udp4://127.0.0.1:<port>

  Mirrors the Go cmd/herald-sub output: HERALD-SUB-READY,
  HERALD-SUB: discovered seq= N, HERALD-UPDATE: seq= N manifest= <name>,
  HERALD-DONE: seq= N. Exits 0 when the held seq reaches target-seq."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.face.udp :as udp]
            [icn-clj.security :as sec]
            [herald.core :as herald]
            [herald.consumer :as consumer])
  (:gen-class))

(defn print-line [s]
  (println s)
  (flush))

(defn -main [& args]
  (let [port (Long/parseLong (or (first args) "16369"))
        fwd-host (or (second args) "127.0.0.1")
        fwd-port (Long/parseLong (or (nth args 2 nil) "16367"))
        base (or (nth args 3 nil) "/dku/blog/post")
        pubkey-hex (or (nth args 4 nil) "")
        target-seq (Long/parseLong (or (nth args 5 nil) "0"))
        components (name/from-uri base)
        prefix [(first components)]
        path (subvec components 1)
        pub-bytes (when (seq pubkey-hex) (tlv/hex->bytes pubkey-hex))
        sock (udp/open port)
        sub (consumer/make-consumer
             {:socket sock :host fwd-host :port fwd-port}
             {:prefix prefix :path path
              :verify (fn [parsed]
                        (sec/ed25519-verify pub-bytes
                                            (:signed-portion parsed)
                                            (:sig-value parsed)))
              :on-update (fn [record]
                           (print-line (str "HERALD-UPDATE: seq= " (:seq record)
                                            " manifest= "
                                            (name/uri (:manifest-name record)))))
              :log (fn [m] (when-not (.startsWith ^String m "HERALD-SUB: applied")
                              (print-line m)))})]
    (print-line "HERALD-SUB-READY")
    (try
      (consumer/discover! sub)
      (catch clojure.lang.ExceptionInfo e
        (if (zero? target-seq)
          (do (print-line (str "HERALD-SUB-FAILED: discovery " (.getMessage e)))
              (System/exit 1))
          ;; Bootstrap-only: notifications can carry us to the target.
          (print-line (str "HERALD-SUB: discovery deferred: " (.getMessage e))))))
    (print-line (str "HERALD-SUB: discovered seq= "
                     (:seq (consumer/held sub))))
    (if (pos? target-seq)
      (let [deadline-fut (future
                           (consumer/follow! sub {:target-seq target-seq
                                                  :timeout-ms 1000})
                           (print-line (str "HERALD-DONE: seq= " target-seq))
                           (System/exit 0))]
        (deref deadline-fut 15000 :timeout)
        (print-line (str "HERALD-SUB-FAILED: target seq " target-seq
                         " not reached"))
        (System/exit 1))
      @(promise))))
