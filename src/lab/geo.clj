(ns lab.geo
  "Simulated geography. Each site owns a carrier-grade NAT /16 (100.64.0.0/10),
   so lab addresses are never real ones."
  (:require
   [clojure.string :as str]))

(def sites
  {"Zagreb" {:country "HR" :prefix "100.64"}
   "Varaždin" {:country "HR" :prefix "100.65"}
   "Split" {:country "HR" :prefix "100.66"}
   "Rijeka" {:country "HR" :prefix "100.67"}
   "Ljubljana" {:country "SI" :prefix "100.80"}
   "Frankfurt" {:country "DE" :prefix "100.90"}
   "Lagos" {:country "NG" :prefix "100.120"}
   "Hanoi" {:country "VN" :prefix "100.121"}})

(def by-prefix (into {} (for [[site {:keys [prefix country]}] sites] [prefix {:site site :country country}])))

(defn locate
  "{:site :country} of a lab address; loopback is \"local\", anything else \"unknown\"."
  [ip]
  (cond
    (nil? ip) {:site nil :country nil}
    (#{"127.0.0.1" "0:0:0:0:0:0:0:1" "::1"} ip) {:site "local" :country "local"}
    :else (or (by-prefix (str/join "." (take 2 (str/split ip #"\."))))
              {:site "unknown" :country "unknown"})))
