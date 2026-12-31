(ns herald-pub
  "HERALD demo publisher: signs one state record per release, serves the
  discovery alias and state objects, and announces each release with a
  one-way signed notification Interest.

  Usage:  clojure -M:herald-pub [bind-port] [fwd-host] [fwd-port]
              [base] [group] [epoch] [count] [interval-ms]

  The interop script registers the publisher with the forwarder:
    ndnd fw route-add prefix=<base>/_sync face=udp4://127.0.0.1:<port>

  Mirrors the Go cmd/herald-pub output: HERALD-PUB-PUBKEY, HERALD-PUB-READY,
  HERALD-PUB: released seq= N state= <name>."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]
            [icn-clj.face.udp :as udp]
            [icn-clj.security :as sec]
            [herald.core :as herald]
            [herald.producer :as producer])
  (:gen-class))

(defn print-line [s]
  (println s)
  (flush))

(defn -main [& args]
  (let [port (Long/parseLong (or (first args) "16368"))
        fwd-host (or (second args) "127.0.0.1")
        fwd-port (Long/parseLong (or (nth args 2 nil) "16367"))
        base (or (nth args 3 nil) "/dku/blog/post")
        group (or (nth args 4 nil) "demo")
        epoch (Long/parseLong (or (nth args 5 nil) "1"))
        count (Long/parseLong (or (nth args 6 nil) "3"))
        interval-ms (Long/parseLong (or (nth args 7 nil) "300"))
        key (sec/generate-key)
        components (name/from-uri base)
        prefix [(first components)]
        path (subvec components 1)
        kn (conj (vec components) "KEY" "herald-demo")
        sock (udp/open port)
        pub (producer/make-producer
             {:socket sock :host fwd-host :port fwd-port}
             {:prefix prefix :path path :signer-key key :key-locator-name kn
              :group group :epoch epoch
              :log (fn [m] (when (.startsWith ^String m "HERALD-PUB: served")
                             (print-line m)))})]
    (print-line (str "HERALD-PUB-PUBKEY: " (tlv/bytes->hex (:pub-bytes key))))
    (print-line "HERALD-PUB-READY")
    (future
      (try
        (producer/serve! pub {})
        (print-line "HERALD-PUB: serve loop returned")
        (catch Exception e
          (print-line (str "HERALD-PUB: serve loop failed: " (.getMessage e)))
          (.printStackTrace e))))
    (dotimes [i count]
      (let [seq (inc i)
            manifest (conj (vec components) (str "v=rel" seq) "manifest")
            state-name (producer/publish-release! pub manifest)]
        (print-line (str "HERALD-PUB: released seq= " seq
                         " state= " (name/uri state-name)))
        (when (< (inc i) count)
          (Thread/sleep interval-ms))))
    @(promise)))  ; keep serving discovery and state fetches until killed
