(ns lab.gateway-test
  "End to end: locally signed token -> gateway -> engine (in-process and HTTP) -> service."
  (:require
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.gateway :as gateway]
   [lab.jwt :as jwt]
   [lab.service :as service]
   [org.httpkit.client :as client]
   [org.httpkit.server :as http]))

(def iss "http://127.0.0.1:18206")

(def chrome (nth cast/user-agents 0))
(def firefox (nth cast/user-agents 2))

(def rules (assoc-in (engine/load-rules) [:profiles :by-entity "ana"]
                     {:hours [7 17] :countries #{"HR"} :sites #{"Zagreb"} :devices #{"Chrome/Windows"}}))

(defn token [signer claims]
  (let [now (quot (System/currentTimeMillis) 1000)]
    (jwt/sign signer (merge {:iss iss :aud "dcaaso-lab" :iat now :exp (+ now 600) :jti (str (random-uuid))
                             :sub "ana" :roles ["user"] :entity_type "HUMAN" :client_id "client-01"}
                            claims))))

(defn call
  [port path {:keys [token ts ip ua rid] :or {ts "2026-10-05T09:15:00Z" ip "100.64.3.4" ua chrome}}]
  (let [{:keys [status headers body]}
        @(client/get (str "http://127.0.0.1:" port path)
                     {:headers (cond-> {"X-Sim-Time" ts "X-Forwarded-For" ip "User-Agent" ua}
                                 token (assoc "Authorization" (str "Bearer " token))
                                 rid (assoc "X-Request-Id" rid))
                      :as :text})]
    {:status status :headers headers :body (some-> body not-empty (json/read-value json/keyword-keys-object-mapper))}))

(defn gateway-events [] (filterv #(= "gateway.request" (:event %)) (events/events)))

(defn check-gateway
  [port signer]
  (events/clear!)
  (let [t (token signer {})]
    (testing "ALLOW -> forwarded with X-Entity-Id"
      (let [{:keys [status headers body]} (call port "/api/me?x=1" {:token t :rid "req-allow"})]
        (is (= 200 status))
        (is (= ["ana" "req-allow"] ((juxt :x-entity-id :x-request-id) headers)))
        (is (= ["/api/me" "ana" "ana"] [(:resource body) (:entity_id body) (get-in body [:data :id])]))))
    (testing "CHALLENGE -> 401 step-up (RFC 9470)"
      (let [{:keys [status headers body]} (call port "/api/me" {:token t :ts "2026-10-05T23:10:00Z"})]
        (is (= 401 status))
        (is (str/starts-with? (:www-authenticate headers) "Bearer error=\"insufficient_user_authentication\""))
        (is (str/includes? (:www-authenticate headers) "acr_values=\"mfa\""))
        (is (str/includes? (:www-authenticate headers) "unusual-hour"))
        (is (= ["unusual-hour"] (mapv :rule (:reasons body))))))
    (testing "DENY -> 403 with reasons"
      (let [{:keys [status body]} (call port "/api/resource-02" {:token t})]
        (is (= [403 "access_denied" ["not-permitted"]] [status (:error body) (mapv :rule (:reasons body))])))
      (let [{:keys [status body]} (call port "/api/me" {:token t :ts "2026-10-05T23:10:00Z" :ua firefox :ip "100.121.7.7"})]
        (is (= 403 status))
        (is (= ["unusual-hour" "unusual-country" "unusual-site" "unusual-device"] (mapv :rule (:reasons body))))))
    (testing "unauthorized"
      (let [{:keys [status headers]} (call port "/api/me" {})]
        (is (= [401 "Bearer"] [status (:www-authenticate headers)])))
      (let [{:keys [status headers]} (call port "/api/me" {:token (token (jwt/signer) {})})]
        (is (= [401 "Bearer error=\"invalid_token\""] [status (:www-authenticate headers)])))
      (is (= 401 (:status (call port "/api/me" {:token (token signer {:aud "someone-else"})})))))
    (testing "machine entity without a profile"
      (let [{:keys [status body]} (call port "/api/resource-05" {:token (token signer {:sub "svc-01" :roles ["svc-01"]
                                                                                        :entity_type "MICROSERVICE"})
                                                                 :ts "2026-10-05T02:00:00Z" :ip "100.90.10.10"
                                                                 :ua "svc-01/2.3 (Java 21)"})]
        (is (= [200 "svc-01"] [status (:entity_id body)]))))
    (testing "not an API path"
      (is (= 404 (:status (call port "/health" {})))))
    (testing "gateway.request events"
      (let [es (gateway-events)
            allow (first es)]
        (is (= ["forwarded" "challenged" "denied" "denied" "unauthorized" "unauthorized" "unauthorized" "forwarded"]
               (mapv :outcome es)))
        (is (= [200 401 403 403 401 401 401 200] (mapv :status es)))
        (is (= ["req-allow" "ana" "HUMAN" "GET" "/api/me" "2026-10-05T09:15:00Z" "100.64.3.4" "Zagreb" "HR" "Chrome/Windows"]
               ((juxt :request_id :entity_id :entity_type :method :resource :ts :ip :site :country :device) allow)))
        (is (every? number? ((juxt :decision_ms :upstream_ms :latency_ms) allow)))
        (is (nil? (:decision_ms (nth es 4))) "no token, no decision")
        (is (= "missing_token" (:reason (nth es 4))))
        (is (= "invalid_token" (:reason (nth es 5))))
        (is (some #(and (= "engine.decision" (:event %)) (= "req-allow" (:request_id %)) (= (:jti allow) (:jti %)))
                  (events/events))
            "engine decision shares request_id and jti with the gateway request")))))

(deftest unsafe-paths
  (is (every? gateway/unsafe-path? ["/api/me/../resource-04" "//api/me" "/api//me" "/api/./me" "/api/me/.." "/api/me/."
                                    "/api/me/%2e%2e/resource-04" "/api/me/%2E%2E/resource-04" "/api/me%2Fresource-04"
                                    "/api/me%5c..%5cresource-04" "/../api/me"]))
  (is (not-any? gateway/unsafe-path? ["/api/me" "/api/me/" "/api/resource-04/me" "/api/..me" "/api/me..x" "/api/v1.2/me"])))

(defn check-unsafe-paths
  "Unsafe paths: 400 before the token or the permission is checked, logged, never forwarded."
  [port signer]
  (events/clear!)
  (let [t (token signer {})
        paths ["/api/me/../resource-04" "//api/me" "/api/me/%2e%2e/resource-04" "/api/me/./" "/api/me%2fresource-04"]]
    (doseq [p paths]
      (let [{:keys [status headers body]} (call port p {:token t})]
        (is (= [400 "invalid_path" nil] [status (:error body) (:x-entity-id headers)]) p)))
    (is (= [400 "invalid_path"] ((juxt :status (comp :error :body)) (call port "/api/me/../resource-04" {}))) "without a token too")
    (let [es (gateway-events)]
      (is (= (conj paths "/api/me/../resource-04") (mapv :resource es)))
      (is (every? #(= ["denied" "invalid_path" 400] ((juxt :outcome :reason :status) %)) es))
      (is (not-any? :upstream_ms es) "never forwarded")
      (is (not-any? #(= "engine.decision" (:event %)) (events/events)) "no decision asked"))))

(deftest end-to-end
  (let [s (jwt/signer)
        jwks-stop (http/run-server (fn [_] {:status 200 :headers {"Content-Type" "application/json"}
                                            :body (json/write-value-as-string (jwt/jwks s))})
                                   {:ip "127.0.0.1" :port 18206})
        svc (service/start! {:port 18204})
        eng-http (engine/start! {:port 18205 :rules rules :jwks-url (str iss "/jwks.json") :issuer iss})
        gw-http (gateway/start! {:port 18203 :upstream "http://127.0.0.1:18204" :engine-url "http://127.0.0.1:18205"})
        eng (engine/start! {:rules rules :jwks (jwt/jwks s) :issuer iss})
        gw (gateway/start! {:port 18207 :upstream "http://127.0.0.1:18204" :engine eng})
        gw-down (gateway/start! {:port 18208 :upstream "http://127.0.0.1:18204" :engine-url "http://127.0.0.1:18209"})]
    (try
      (testing "service echoes the entity"
        (let [{:keys [status headers body]} @(client/get "http://127.0.0.1:18204/api/resource-01"
                                                         {:headers {"X-Entity-Id" "agt-01"} :as :text})
              body (json/read-value body json/keyword-keys-object-mapper)]
          (is (= [200 "agt-01" "agt-01" 32] [status (:x-entity-id headers) (:entity_id body) (count (:data body))]))))
      (testing "gateway with HTTP engine" (check-gateway 18203 s))
      (testing "gateway with in-process engine" (check-gateway 18207 s))
      (testing "unsafe paths, HTTP engine" (check-unsafe-paths 18203 s))
      (testing "unsafe paths, in-process engine" (check-unsafe-paths 18207 s))
      (testing "engine unreachable -> fail closed"
        (events/clear!)
        (is (= 503 (:status (call 18208 "/api/me" {:token (token s {})}))))
        (is (= ["denied" "engine_unavailable"] ((juxt :outcome :reason) (first (gateway-events))))))
      (finally
        (run! #((:stop %)) [gw-down gw gw-http eng-http svc])
        (jwks-stop)))))
