(ns herald.test-runner
  (:require [clojure.test :as t]
            [herald.core-test]
            [herald.herald-test]))

(defn -main [& _]
  (let [{:keys [fail error]}
        (apply t/run-tests '[herald.core-test
                             herald.herald-test])]
    (shutdown-agents)
    (System/exit (if (and (zero? fail) (zero? error)) 0 1))))
