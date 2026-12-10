(ns lab.engine-test
  (:require
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [jsonista.core :as json]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.jwt :as jwt]
   [org.httpkit.client :as client]
   [org.httpkit.server :as http]))

(def rules (engine/load-rules))

(def ana {:sub "ana" :roles ["user"] :entity_type "HUMAN"})
(def boss {:sub "boss" :roles ["user" "supervisor"] :entity_type "HUMAN"})
(def accountant {:sub "acc" :roles ["user" "auditor"] :entity_type "HUMAN"})
(def bank {:sub "svc-01" :roles ["svc-01"] :entity_type "MICROSERVICE"})

(def office {:ts "2026-10-05T09:15:00Z" :country "HR" :site "Zagreb" :device "Chrome/Windows"
             :resource "/api/me" :method "GET"})

(def ana-profile {:hours [7 17] :countries #{"HR"} :sites #{"Zagreb"} :devices #{"Chrome/Windows"}})

(def learned (assoc-in rules [:profiles :by-entity "ana"] ana-profile))

(defn rule-names [r] (mapv :rule (:reasons r)))

(deftest access-matrix
  (is (= "ALLOW" (:decision (engine/decide rules ana office))))
  (is (= "ALLOW" (:decision (engine/decide rules ana (assoc office :resource "/api/resource-04/me?month=9")))))
  (testing "not-permitted"
    (let [r (engine/decide rules ana (assoc office :resource "/api/resource-02"))]
      (is (= "DENY" (:decision r)))
      (is (= [{:rule "not-permitted" :attribute "permission" :expected "GET /api/resource-02" :actual ["user"]}]
             (:reasons r))))
    (is (= "DENY" (:decision (engine/decide rules ana (assoc office :method "POST")))))
    (is (= "DENY" (:decision (engine/decide rules ana (assoc office :resource "/api/meta"))))
        "prefixes match whole path segments")
    (is (= "DENY" (:decision (engine/decide rules bank (assoc office :resource "/api/resource-01"))))))
  (testing "roles add permissions"
    (is (= "ALLOW" (:decision (engine/decide rules boss (assoc office :resource "/api/resource-01")))))
    (is (= "ALLOW" (:decision (engine/decide rules accountant (assoc office :resource "/api/resource-04")))))
    (is (= "DENY" (:decision (engine/decide rules boss (assoc office :resource "/api/resource-04")))))))

(deftest context-profiles
  (testing "no profile"
    (let [r (engine/decide rules bank {:resource "/api/resource-05" :method "GET" :ts "2026-10-05T02:00:00Z"})]
      (is (= "ALLOW" (:decision r)))
      (is (= ["no-profile"] (rule-names r)))
      (is (= 1.0 (:confidence r)))))
  (testing "type profile"
    (is (= {:level "type" :key "HUMAN"} (:profile (engine/decide rules ana office))))
    (is (= ["unusual-country"] (rule-names (engine/decide rules ana (assoc office :country "NG"))))))
  (testing "entity profile"
    (let [r (engine/decide learned ana office)]
      (is (= ["ALLOW" [] 1.0 {:level "entity" :key "ana"}] ((juxt :decision :reasons :confidence :profile) r)))))
  (testing "one unusual attribute -> CHALLENGE"
    (let [r (engine/decide learned ana (assoc office :ts "2026-10-05T23:10:00Z"))]
      (is (= "CHALLENGE" (:decision r)))
      (is (= [{:rule "unusual-hour" :attribute "hour" :expected [7 17] :actual 23}] (:reasons r)))))
  (testing "two or more unusual -> DENY"
    (is (= "DENY" (:decision (engine/decide learned ana (assoc office :ts "2026-10-05T23:10:00Z" :device "Firefox/macOS")))))
    (is (= ["unusual-hour" "unusual-country" "unusual-site" "unusual-device"]
           (rule-names (engine/decide learned ana {:ts "2026-10-05T02:00:00Z" :country "VN" :site "Hanoi"
                                                    :device "python-requests" :resource "/api/me"})))))
  (testing "missing attribute -> policy :missing"
    (let [r (engine/decide learned ana (dissoc office :device))]
      (is (= "CHALLENGE" (:decision r)))
      (is (= [{:rule "missing-context" :attribute "device" :expected #{"Chrome/Windows"} :actual nil}] (:reasons r)))
      (is (= 0.75 (:confidence r))))
    (is (= 0.5 (:confidence (engine/decide learned ana (dissoc office :device :ts)))))
    (is (= "DENY" (:decision (engine/decide learned ana (assoc (dissoc office :device) :country "NG" :site "Lagos"))))))
  (testing "precedence entity -> role -> type"
    (let [r (-> learned
                (assoc-in [:profiles :by-role "supervisor"] {:countries #{"SI"}})
                (assoc-in [:profiles :by-entity "ana"] {:countries #{"DE"}}))
          si (assoc office :country "SI")]
      (is (= ["ALLOW" {:level "role" :key "supervisor"}] ((juxt :decision :profile) (engine/decide r boss si))))
      (is (= ["CHALLENGE" {:level "entity" :key "ana"}] ((juxt :decision :profile) (engine/decide r ana si))))
      (is (= {:level "type" :key "HUMAN"} (:profile (engine/decide r accountant si)))))))

(deftest step-up
  (let [mfa (assoc ana :acr "mfa" :amr ["pwd" "otp"])
        abroad (assoc office :country "NG")
        two (assoc office :country "NG" :site "Lagos")]
    (testing "a CHALLENGE is answered by a token that says a second factor was given, and the reasons stay"
      (is (= "CHALLENGE" (:decision (engine/decide rules ana abroad))))
      (let [r (engine/decide rules mfa abroad)]
        (is (= "ALLOW" (:decision r)))
        (is (= ["unusual-country" "step-up"] (rule-names r)))))
    (testing "a token with another acr does not answer it"
      (is (= "CHALLENGE" (:decision (engine/decide rules (assoc ana :acr "pwd") abroad)))))
    (testing "DENY and what the role does not grant stay denied, a usual request has no step-up reason"
      (is (= "DENY" (:decision (engine/decide learned mfa two))))
      (is (= ["unusual-country" "unusual-site"] (rule-names (engine/decide learned mfa two))))
      (is (= "DENY" (:decision (engine/decide rules mfa (assoc abroad :resource "/api/resource-02")))))
      (is (= [] (rule-names (engine/decide rules mfa office)))))
    (testing "a risk that asks for a CHALLENGE is answered as well, a risk that asks for DENY is not"
      (is (= "ALLOW" (:decision (engine/decide rules mfa (assoc office :risk 0.75)))))
      (is (= "DENY" (:decision (engine/decide rules mfa (assoc office :risk 0.95))))))))

(deftest hours
  (is (= 9 (engine/hour "2026-10-05T09:59:59Z")))
  (is (= 7 (engine/hour "2026-10-05T09:30:00+02:00")))
  (is (nil? (engine/hour "yesterday")))
  (let [night (assoc-in rules [:profiles :by-entity "svc-01"] {:hours [22 6]})
        at #(:decision (engine/decide night bank {:resource "/api/resource-05" :ts (str "2026-10-05T" % ":00:00Z")}))]
    (is (= ["ALLOW" "ALLOW" "CHALLENGE" "ALLOW" "CHALLENGE"] (map at ["23" "03" "12" "22" "06"])))))

(deftest risk-escalates-only
  (let [at (fn [r risk ctx] (engine/decide r ana (assoc ctx :risk risk)))]
    (is (= "ALLOW" (:decision (at learned 0.2 office))))
    (is (= "CHALLENGE" (:decision (at learned 0.75 office))))
    (is (= [{:rule "risk" :attribute "risk" :expected "< 0.9" :actual 0.95}] (:reasons (at learned 0.95 office))))
    (is (= "DENY" (:decision (at learned 0.95 office))))
    (is (= "CHALLENGE" (:decision (at learned 0.0 (assoc office :site "Split")))) "low risk never relaxes")
    (is (= "DENY" (:decision (at learned 0.95 (assoc office :site "Split")))))
    (is (= "DENY" (:decision (at learned 0.0 (assoc office :resource "/api/resource-02")))))))

(defn ev
  [event outcome entity hour & {:keys [country site device day] :or {country "HR" site "Zagreb" device "Chrome/Windows" day 5}}]
  {:event event :outcome outcome :entity_id entity
   :ts (format "2026-10-%02dT%02d:20:00Z" day hour) :country country :site site :device device})

(def history
  (concat
   ;; ana: 20 successful events between 08 and 16, one from Split, one odd device
   (for [h [8 9 9 10 10 11 11 12 12 13 13 14 14 15 15 16 9 10 11 12]]
     (ev (if (even? h) "auth.token" "gateway.request") (if (even? h) "success" "forwarded") "ana" h))
   [(ev "gateway.request" "forwarded" "ana" 10 :site "Split")
    (ev "auth.token" "success" "ana" 11 :device "Firefox/Windows")]
   ;; not learnable
   [(ev "auth.token" "failure" "ana" 3 :country "NG" :site "Lagos")
    (ev "gateway.request" "challenged" "ana" 2)
    (ev "auth.login" "success" "ana" 4)]
   ;; svc-01: nightly at 02 for 12 days
   (for [d (range 1 13)] (ev "auth.token" "success" "svc-01" 2 :country "DE" :site "Frankfurt" :device "svc-01" :day d))
   ;; too few events
   (for [h [9 10 11]] (ev "auth.token" "success" "rare" h))))

(deftest learning
  (testing "hours window"
    (is (= [9 11] (engine/hours-window (concat (repeat 10 9) (repeat 10 10) [3]) 0.9)))
    (is (= [23 2] (engine/hours-window (concat (repeat 5 23) (repeat 5 0) (repeat 5 1) [12]) 0.9)))
    (is (nil? (engine/hours-window [] 0.9)))
    (is (nil? (engine/hours-window (range 24) 1.0))))
  (testing "propose"
    (let [p (engine/propose history {:rules rules})]
      (is (= #{"ana" "svc-01"} (set (keys (:profiles p)))))
      (is (= {:events 37 :entities 2 :observed 3} (:basis p)))
      (is (= {:hours [9 16] :countries #{"HR"} :sites #{"Zagreb"} :devices #{"Chrome/Windows"}}
             (get-in p [:profiles "ana"]))
          "Split and Firefox seen once (< k); 08 and 16 fall outside the central 90%")
      (is (= {:hours [2 3] :countries #{"DE"} :sites #{"Frankfurt"} :devices #{"svc-01"}}
             (get-in p [:profiles "svc-01"])))
      (is (= ["add" "add"] (mapv :op (:changes p))))
      (is (= [] (:changes (engine/propose history {:rules (assoc-in rules [:profiles :by-entity] (:profiles p))}))))
      (is (= #{"ana" "svc-01" "rare"} (set (keys (:profiles (engine/propose history {:min-events 3})))))))))

(deftest propose-confirm
  (events/clear!)
  (let [e (engine/start! {:jwks {:keys []}})
        p (engine/propose! e history {})]
    (is (= 1 (:version @(:rules e))))
    (is (nil? (engine/confirm! e "nope" "lab-operator")))
    (is (nil? (engine/confirm! e (:id p) "")) "a person must confirm")
    (is (= {:by "lab-operator" :version 2} (select-keys (:confirmed (engine/confirm! e (:id p) "lab-operator")) [:by :version])))
    (is (nil? (engine/confirm! e (:id p) "lab-operator")) "confirmed once")
    (is (= 2 (:version @(:rules e))))
    (is (= "CHALLENGE" (:decision (engine/decide @(:rules e) ana (assoc office :ts "2026-10-05T20:00:00Z")))))
    (is (= "CHALLENGE" (:decision (engine/decide @(:rules e) bank {:resource "/api/resource-05" :ts "2026-10-05T14:00:00Z"
                                                                   :country "DE" :site "Frankfurt" :device "svc-01"}))))
    (is (= [["engine.rules_proposed" (:id p)] ["engine.rules_confirmed" (:id p)]]
           (mapv (juxt :event :proposal_id) (events/events))))
    (is (= "lab-operator" (:approver (last (events/events)))))
    (testing "optional :ts (simulated time) for the proposal, its confirmation and both events"
      (events/clear!)
      (let [p (engine/propose! e history {:ts "2025-09-22T00:00:00Z"})
            c (engine/confirm! e (:id p) "lab-operator" {:ts "2025-09-22T00:00:01Z"})]
        (is (= ["2025-09-22T00:00:00Z" "2025-09-22T00:00:01Z"] [(:created p) (get-in c [:confirmed :at])]))
        (is (= ["2025-09-22T00:00:00Z" "2025-09-22T00:00:01Z"] (mapv :ts (events/events))))))))

(deftest reject
  (events/clear!)
  (let [e (engine/start! {:jwks {:keys []}})
        [p1 p2] [(engine/propose! e history {}) (engine/propose! e history {})]]
    (is (nil? (engine/reject! e "nope" "lab-operator")))
    (is (nil? (engine/reject! e (:id p1) "")) "a person must reject too")
    (let [r (engine/reject! e (:id p1) "lab-operator" {:ts "2025-09-22T00:00:02Z" :reason "too few events"})]
      (is (= {:by "lab-operator" :at "2025-09-22T00:00:02Z" :reason "too few events"} (:rejected r))))
    (is (= 1 (:version @(:rules e))) "the rules stay as they were")
    (is (nil? (engine/reject! e (:id p1) "lab-operator")) "decided once")
    (is (nil? (engine/confirm! e (:id p1) "lab-operator")) "a rejected proposal cannot be confirmed")
    (engine/confirm! e (:id p2) "lab-operator")
    (is (nil? (engine/reject! e (:id p2) "lab-operator")) "a confirmed proposal cannot be rejected")
    (is (= [["engine.rules_proposed" (:id p1)] ["engine.rules_proposed" (:id p2)]
            ["engine.rules_rejected" (:id p1)] ["engine.rules_confirmed" (:id p2)]]
           (mapv (juxt :event :proposal_id) (events/events))))))

;; HTTP decision service with a locally signed token and a tiny JWKS endpoint

(def iss "http://127.0.0.1:18202")

(defn token [signer claims]
  (let [now (quot (System/currentTimeMillis) 1000)]
    (jwt/sign signer (merge {:iss iss :aud "dcaaso-lab" :iat now :exp (+ now 600) :jti (str (random-uuid))
                             :client_id "client-01" :scope "openid"}
                            claims))))

(defn post [path body & [headers]]
  (let [{:keys [status body]} @(client/post (str "http://127.0.0.1:18201" path)
                                            {:headers (merge {"Content-Type" "application/json"} headers)
                                             :body (some-> body json/write-value-as-string)
                                             :as :text})]
    [status (json/read-value body json/keyword-keys-object-mapper)]))

(deftest http-decision-service
  (events/clear!)
  (let [s (jwt/signer)
        jwks-stop (http/run-server (fn [_] {:status 200 :headers {"Content-Type" "application/json"}
                                            :body (json/write-value-as-string (jwt/jwks s))})
                                   {:ip "127.0.0.1" :port 18202})
        e (engine/start! {:port 18201 :rules learned :jwks-url (str iss "/jwks.json") :issuer iss
                          :risk-fn (fn [_ ctx] (if (= "100.120.9.9" (:ip ctx)) 0.95 0.1))})]
    (try
      (let [t (token s ana)
            ctx (assoc office :request_id "r-1" :ip "100.64.1.2")
            [status r] (post "/decide" {:token t :context ctx})]
        (testing "valid token"
          (is (= 200 status))
          (is (= ["ALLOW" "ana" "HUMAN" "client-01" 0.1 1] ((juxt :decision :entity_id :entity_type :client_id :risk :rules_version) r)))
          (is (number? (:latency_ms r))))
        (testing "risk-fn escalates"
          (is (= "DENY" (:decision (second (post "/decide" {:token t :context (assoc ctx :ip "100.120.9.9")}))))))
        (testing "a client cannot set risk"
          (is (= "ALLOW" (:decision (second (post "/decide" {:token t :context (assoc ctx :risk 1.0)}))))))
        (testing "invalid tokens"
          (doseq [bad [(token (jwt/signer) ana)
                       (token s (assoc ana :aud "other"))
                       (token s (assoc ana :iss "http://evil"))
                       (token s (assoc ana :exp (- (quot (System/currentTimeMillis) 1000) 10)))
                       "not.a.token"
                       nil]]
            (let [[status r] (post "/decide" {:token bad :context ctx})]
              (is (= [401 "DENY" "invalid_token" ["invalid-token"]] [status (:decision r) (:error r) (rule-names r)])))))
        (testing "decisions are logged"
          (let [d (first (filter #(= "engine.decision" (:event %)) (events/events)))]
            (is (= ["ALLOW" "r-1" "ana" "/api/me" "GET" "2026-10-05T09:15:00Z" "100.64.1.2"]
                   ((juxt :outcome :request_id :entity_id :resource :method :ts :ip) d)))
            (is (number? (:latency_ms d)))
            (is (= ["ALLOW" "DENY" "ALLOW" "DENY"]
                   (mapv :outcome (take 4 (filter #(= "engine.decision" (:event %)) (events/events)))))))))
      (testing "rules, proposals, confirmation"
        (let [{:keys [status body]} @(client/get "http://127.0.0.1:18201/rules" {:as :text})
              r (json/read-value body json/keyword-keys-object-mapper)]
          (is (= 200 status))
          (is (= ["GET /api/me" "GET /api/resource-04/me"] (get-in r [:access :user]))))
        (events/clear!)
        (run! events/log! history)
        (let [[status p] (post "/rules/proposals" {:min_events 3} {"X-Sim-Time" "2025-09-22T00:00:00Z"})]
          (is (= 201 status))
          (is (= 3 (get-in p [:basis :entities])))
          (is (= [400 "approver_required"] (update (post (str "/rules/proposals/" (:id p) "/confirm") {}) 1 :error)))
          (is (= 404 (first (post "/rules/proposals/xyz/confirm" {:approver "lab-operator"}))))
          (let [[status c] (post (str "/rules/proposals/" (:id p) "/confirm") {:approver "lab-operator"} {"X-Sim-Time" "2025-09-22T00:00:00Z"})]
            (is (= 200 status))
            (is (= ["lab-operator" 2] ((juxt :by :version) (:confirmed c))))
            (is (= ["2025-09-22T00:00:00Z" "2025-09-22T00:00:00Z"] [(:created p) (get-in c [:confirmed :at])]))
            (is (= [["engine.rules_proposed" "2025-09-22T00:00:00Z"] ["engine.rules_confirmed" "2025-09-22T00:00:00Z"]]
                   (keep #(when (str/starts-with? (:event %) "engine.rules") ((juxt :event :ts) %)) (events/events)))
                "X-Sim-Time of the trusted loopback caller")
            (is (= #{"ana" "svc-01" "rare"} (set (keys (get-in @(:rules e) [:profiles :by-entity])))))
            (is (= #{"ana" "svc-01" "rare"}
                   (->> @(client/get "http://127.0.0.1:18201/rules" {:as :text})
                        :body
                        (#(json/read-value % json/keyword-keys-object-mapper))
                        :profiles :by-entity keys (map name) set))))))
      (finally
        ((:stop e))
        (jwks-stop)))))
