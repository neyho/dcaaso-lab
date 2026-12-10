(ns lab.ti
  "Simulated threat intelligence: the ATT&CK reference subset (attack.edn)
   and a lab indicator feed (ti-feed.edn). Names the technique behind a
   finding from its dominant contributions and adds matching indicators."
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.string :as str])
  (:import
   (java.time Instant)))

(defn read-resource [path] (edn/read-string (slurp (io/resource path))))

(def attack (read-resource "lab/attack.edn"))

(def feed (read-resource "lab/ti-feed.edn"))

(def catalog (into {} (map (juxt :attack-id identity)) (:techniques attack)))

(defn technique
  "{:id :name :tactics :url} of a technique id in the catalog, else nil."
  [id]
  (when-let [{:keys [name tactics url]} (catalog id)]
    {:id id :name name :tactics tactics :url url}))

(def by-feature
  "Techniques a dominant feature points to, most specific first; the first id
   present in the catalog is used."
  {"accounts_per_ip_1h" ["T1110.003"]
   "fails_ip_1h" ["T1110.003"]
   "fails_entity_1h" ["T1110.001" "T1110"]
   "token_ctx_mismatch" ["T1550.001" "T1528"]})

(def context-features
  "Unusual context of an authenticated entity: valid-account abuse (T1078)."
  #{"new_country" "new_site" "new_device" "hour_dev"})

(defn authenticated?
  "Did the scored event carry valid credentials (login/token success, or a
   gateway request with a valid token)?"
  [{:keys [event outcome]}]
  (if (= event "gateway.request")
    (and (some? outcome) (not= outcome "unauthorized"))
    (= outcome "success")))

(defn- ipv4 [s]
  (when-let [[_ & octets] (and s (re-matches #"(\d+)\.(\d+)\.(\d+)\.(\d+)" s))]
    (reduce (fn [a o] (+ (* a 256) (Long/parseLong o))) 0 octets)))

(defn in-cidr?
  [cidr ip]
  (let [[net bits] (str/split cidr #"/")
        bits (Long/parseLong bits)
        mask (bit-and 0xFFFFFFFF (bit-shift-left -1 (- 32 bits)))
        a (ipv4 ip)]
    (boolean (and a (= (bit-and a mask) (bit-and (ipv4 net) mask))))))

(defn hit?
  "Does indicator `i` match the address or user agent of `row` at its time :t?"
  [{:keys [indicator type valid-from valid-until]} {:keys [ip user_agent t]}]
  (and (case type
         :cidr (in-cidr? indicator ip)
         :user-agent (boolean (some-> user_agent str/lower-case (str/includes? (str/lower-case indicator))))
         false)
       (or (nil? t) (nil? valid-from) (>= t (.toEpochMilli (Instant/parse valid-from))))
       (or (nil? t) (nil? valid-until) (< t (.toEpochMilli (Instant/parse valid-until))))))

(defn hits
  [row]
  (vec (for [i (:indicators feed) :when (hit? i row)]
         (select-keys i [:indicator :type :techniques :confidence :source]))))

(defn technique-for
  "Technique of a finding: the first dominant contribution (positive, with
   the value above its training median) that maps to one, else the techniques
   of TI hits, else T1078 for authenticated activity and T1110 for failed
   authentication."
  [{:keys [contributions]} row ti-hits]
  (let [valid? (authenticated? row)]
    (or (some (fn [{:keys [feature value median contribution]}]
                (when (and (pos? contribution) (or (nil? median) (> value median)))
                  (some technique (or (by-feature feature)
                                      (when (and valid? (context-features feature)) ["T1078"])))))
              contributions)
        (some technique (mapcat :techniques ti-hits))
        (technique (if valid? "T1078" "T1110")))))

(defn enrich
  "`finding` with :technique {:id :name :tactics :url} and :ti indicator hits
   for the scored `row` (needs :event :outcome :ip :user_agent :t)."
  [finding row]
  (let [ti-hits (hits row)]
    (assoc finding
           :technique (technique-for finding row ti-hits)
           :ti ti-hits)))
