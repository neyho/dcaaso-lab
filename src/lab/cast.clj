(ns lab.cast
  "The lab population, read from the population file of dataset A1-DS-IAM-01
   (data/population.csv, written by the plan generator): people, the two
   machines and the users of the partner organisation. Credentials are not in
   the file; the lab derives them from the id."
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]))

(def population-file "data/population.csv")

(def user-agents
  ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"
   "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
   "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0"
   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"])

(defn csv-fields
  "Fields of one CSV line (RFC 4180 quoting)."
  [line]
  (loop [cs (seq line) field (StringBuilder.) quoted? false out []]
    (if-let [c (first cs)]
      (cond
        (and quoted? (= c \") (= (second cs) \")) (recur (nnext cs) (.append field \") true out)
        (= c \") (recur (next cs) field (not quoted?) out)
        (and (= c \,) (not quoted?)) (recur (next cs) (StringBuilder.) false (conj out (str field)))
        :else (recur (next cs) (.append field c) quoted? out))
      (conj out (str field)))))

(defn read-csv
  "Rows of a CSV file as maps keyed by the header's keywords."
  [f]
  (let [[header & rows] (remove str/blank? (str/split-lines (slurp (io/file f))))
        ks (mapv keyword (csv-fields header))]
    (mapv #(zipmap ks (csv-fields %)) rows)))

(defn password
  "The lab password of a person: derived from the id, never stored in the dataset."
  [id]
  (cond
    (str/starts-with? id "usr-") (str "Lab-" (subs id 4) "-pass!")
    (str/starts-with? id "ext-") (str "Ext-" (parse-long (subs id 4)) "-pass!")))

(defn identity-of
  "A population row as the lab uses it."
  [{:keys [entity_id entity_type name role roles department location ip user_agent work_start_utc work_hours
           daily_activity idp]}]
  (cond-> {:id entity_id
           :type (keyword entity_type)
           :name name
           :unit department
           :role (keyword role)
           :roles (vec (remove str/blank? (str/split roles #";")))
           :site location
           :ip ip
           :user-agent user_agent
           :idp idp}
    (= "HUMAN" entity_type) (assoc :password (password entity_id))
    (not (str/blank? work_start_utc)) (assoc :start-hour (parse-long work_start_utc)
                                             :hours (parse-long work_hours)
                                             :activity (parse-double daily_activity))))

(defn population
  "Every identity of the population file."
  ([] (population population-file))
  ([f] (mapv identity-of (read-csv f))))

(defn people
  "People of the lab IdP (HUMAN, idp lab), with their login, roles and working pattern."
  []
  (filterv #(and (= :HUMAN (:type %)) (= "lab" (:idp %))) (population)))

(defn external-people
  "Users of the partner organisation, who exist only at the external IdP."
  []
  (filterv #(= "external" (:idp %)) (population)))

(def machines
  "Confidential clients that act as themselves: client credentials."
  (filterv #(not= :HUMAN (:type %)) (population)))

(def web-client
  "Public client used by people: authorization code + PKCE."
  {:id "client-01" :type :public :redirect-uris ["http://127.0.0.1/callback"]})

(def redirect-uri (first (:redirect-uris web-client)))

(defn secret [client-id] (str "lab-secret-" client-id))

(defn otp-secret
  "Key of the second factor (TOTP, lab.idp/totp) of a person: derived from the id like the password, never stored in the dataset."
  [id]
  (.getBytes (str "lab-otp-" id) "UTF-8"))
