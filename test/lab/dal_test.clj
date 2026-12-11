(ns lab.dal-test
  "Data Access & Labeling: labels, proof level, attributes left out, the passive threshold, and the test matrix
   role x attribute x proof level against a table written by hand from the design."
  (:require
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.dal :as dal]
   [lab.engine :as engine]
   [lab.meta-security :as ms]
   [lab.service :as service]
   [lab.stepup-test :as st]
   [lab.system :as system]))

(def rules (engine/load-rules))
(def office {:ts "2026-10-05T09:00:00Z" :country "HR" :site "S1" :device "d" :method "GET"})
(defn token [roles acr] (cond-> {:sub "x" :roles roles :entity_type "HUMAN"} acr (assoc :acr acr)))
(defn rule-names [d] (mapv :rule (:reasons d)))

(deftest model
  (let [labelled (for [[_ as] (get-in rules [:model :entities]) [_ a] as :when (seq (:classification a))] a)]
    (testing "at least 20 attributes carry a label, and every label is on the scale"
      (is (<= 20 (count labelled)))
      (is (every? (set (get-in rules [:policy :labels])) (mapcat :classification labelled)))))
  (testing "every path of the model is a path of the service, and its defaults are attributes of its entity"
    (doseq [[path {:keys [entity fields]}] (get-in rules [:model :paths])]
      (is (contains? (service/data) path) path)
      (is (every? (set (keys (get-in rules [:model :entities entity]))) fields) path))))

(deftest labels-and-levels
  (let [labels (get-in rules [:policy :labels])]
    (testing "an attribute counts at its highest label, one without a label at the highest of the scale"
      (is (= "phi" (dal/label-of labels {:classification #{"pii" "phi"}})))
      (is (= "secret" (dal/label-of labels {})))
      (is (= "secret" (dal/label-of labels {:classification #{"not-on-the-scale"}}))))
    (testing "proof level: the acr claim, 1 when absent or not a number"
      (is (= [1 1 2 1] (map dal/acr-level [{} {:acr "1"} {:acr "2"} {:acr "pwd"}]))))
    (testing "?fields= names the attributes"
      (is (= ["name" "email"] (dal/fields-param "a=1&fields=name,%20email,name")))
      (is (= ["name" "email"] (dal/fields-param "fields=name,email")))
      (is (nil? (dal/fields-param nil)))
      (is (nil? (dal/fields-param "fields="))))))

(deftest engine-decisions
  (testing "the defaults of every path decide as before: no data reason, attributes and labels in the decision"
    (let [d (engine/decide rules (token ["analyst"] nil) (assoc office :resource "/api/resource-01"))]
      (is (= "ALLOW" (:decision d)))
      (is (= ["id" "name" "unit" "site"] (:fields d)))
      (is (= {"internal" 3 "pii" 1} (:labels d)))))
  (testing "a health attribute with a password asks for the second factor, and the second factor answers it"
    (let [ctx (assoc office :resource "/api/resource-01" :fields ["name" "health_note"])]
      (is (= ["CHALLENGE" ["sensitivity"]] ((juxt :decision rule-names) (engine/decide rules (token ["analyst"] "1") ctx))))
      (is (= "ALLOW" (:decision (engine/decide rules (token ["analyst"] "2") ctx))))))
  (testing "an attribute the role may not read is left out, and the rest is allowed"
    (let [d (engine/decide rules (token ["supervisor"] "2") (assoc office :resource "/api/resource-01" :fields ["name" "national_id"]))]
      (is (= ["ALLOW" ["name"] ["attribute-denied"]] ((juxt :decision :fields rule-names) d)))))
  (testing "an unknown attribute, or nothing left to read, is a DENY"
    (is (= ["DENY" ["unknown-attribute"]]
           ((juxt :decision rule-names) (engine/decide rules (token ["analyst"] "2") (assoc office :resource "/api/resource-01" :fields ["salary"]))))))
  (is (= "DENY" (:decision (engine/decide rules (token ["supervisor"] "2") (assoc office :resource "/api/resource-01" :fields ["national_id"])))))
  (testing "an attribute without a label counts as the highest"
    (is (= "CHALLENGE" (:decision (engine/decide rules (token ["analyst"] "1") (assoc office :resource "/api/resource-02" :fields ["notes"])))))))

(deftest passive-threshold
  (let [copy (ms/rules-copy (-> rules json/write-value-as-string (json/read-value json/keyword-keys-object-mapper)))
        d (fn [roles path fields] (ms/passive-decision copy (token roles nil) "GET" path fields))]
    (testing "the copy read back from JSON is the model of rules.edn"
      (is (= (:model rules) (update (:model copy) :entities update-vals
                                    (fn [as] (update-vals as #(cond-> % (:classification %) (update :classification set)
                                                                     (:denied-roles %) (update-in [:denied-roles :read] set))))))))
    (testing "up to the passive threshold allowed, above it refused, with no CHALLENGE"
      (is (= ["ALLOW" ["id" "name" "unit" "site"]] ((juxt :decision :fields) (d ["analyst"] "/api/resource-01" nil))))
      (is (= ["DENY" ["passive-label"]] ((juxt :decision rule-names) (d ["analyst"] "/api/resource-01" ["name" "health_note"]))))
      (is (= "DENY" (:decision (d ["analyst"] "/api/resource-02" ["notes"]))) "no label counts as the highest")
      (is (= ["ALLOW" ["name"]] ((juxt :decision :fields) (d ["supervisor"] "/api/resource-01" ["name" "national_id"])))))))

;; The test matrix: for every role, every attribute of the entities its permissions reach, and proof levels 1 and 2,
;; the decision the design asks for, written out from the label each attribute was given (not read from the model).
(def expected-label
  {"person" {"id" "internal" "name" "pii" "unit" "internal" "site" "internal" "email" "pii" "phone" "pii"
             "address" "pii" "birth_date" "pii" "health_note" "phi" "sick_leave_days" "phi" "national_id" "secret"}
   "record" {"owner" "internal" "kind" "internal" "since" "internal" "notes" "secret"}
   "item" {"id" "internal" "title" "internal"}
   "entry" {"owner" "internal" "period" "internal" "value" "pii" "bank_account" "secret"}
   "summary" {"batch" "internal" "records" "internal" "total" "internal"}})
(def denied {["person" "national_id"] #{"supervisor" "agt-01"} ["entry" "bank_account"] #{"user"}})

(defn expect [entity attr role level]
  (cond (contains? (get denied [entity attr]) role) "DENY"
        (and (#{"phi" "secret"} (get-in expected-label [entity attr])) (< level 2)) "CHALLENGE"
        :else "ALLOW"))

(deftest matrix
  (let [cases (for [[role perms] (:access rules)
                    p perms
                    :let [path (second (str/split p #" "))
                          entity (get-in rules [:model :paths path :entity])]
                    :when entity
                    attr (keys (expected-label entity))
                    level [1 2]]
                {:role role :path path :attr attr :level level :expected (expect entity attr role level)
                 :actual (:decision (engine/decide rules (token [role] (str level)) (assoc office :resource path :fields [attr])))})
        right (count (filter #(= (:expected %) (:actual %)) cases))]
    (testing "the matrix covers every role and at least 20 attributes"
      (is (= (set (keys (:access rules))) (set (map :role cases))))
      (is (<= 20 (count (distinct (map (juxt :path :attr) cases))))))
    (testing "the share of right decisions is above 90 % (all of them)"
      (is (< 0.9 (/ right (count cases))))
      (is (= [] (remove #(= (:expected %) (:actual %)) cases))))))

(def ports {:idp 18961 :engine 18962 :gateway 18963 :service 18964 :external 18965})

(deftest through-the-gateway
  (let [sys (system/start! {:ports ports})
        person (fn [role] (first (filter #(some #{role} (:roles %)) (cast/people))))
        headers (fn [p] {"X-Forwarded-For" (:ip p) "User-Agent" (:user-agent p) "X-Sim-Time" "2026-10-05T09:00:00Z"})
        call! (fn [p mfa? path]
                (st/send! {:url (str (get-in sys [:urls :gateway]) path)
                           :headers (assoc (headers p) "Authorization"
                                           (str "Bearer " (st/sign-in! (get-in sys [:urls :idp]) p (headers p) mfa?)))}))
        data (fn [r] (:data (json/read-value (:body r) json/keyword-keys-object-mapper)))]
    (try
      (testing "without ?fields= the service answers the path's defaults"
        (let [r (call! (person "analyst") false "/api/resource-01")]
          (is (= 200 (:status r)))
          (is (= #{:id :name :unit :site} (set (keys (first (data r))))))))
      (testing "a health attribute asks for the second factor, and with it only the named attributes come back"
        (is (= 401 (:status (call! (person "analyst") false "/api/resource-01?fields=name,health_note")))))
      (let [r (call! (person "analyst") true "/api/resource-01?fields=name,health_note")]
        (is (= 200 (:status r)))
        (is (= #{:name :health_note} (set (keys (first (data r)))))))
      (testing "an attribute the role may not read never reaches the caller"
        (let [r (call! (person "supervisor") true "/api/resource-01?fields=name,national_id")]
          (is (= 200 (:status r)))
          (is (= #{:name} (set (mapcat keys (data r)))))))
      (finally (system/stop! sys)))))
