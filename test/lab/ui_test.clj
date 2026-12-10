(ns lab.ui-test
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [jsonista.core :as json]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.gateway :as gateway]
   [lab.service :as service]
   [lab.ui :as ui]
   [org.httpkit.client :as client])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(defn request [method path & [{:keys [form headers]}]]
  @(client/request {:method method :url (str "http://127.0.0.1:18903" path) :as :text :follow-redirects false
                    :headers (cond-> (or headers {}) form (assoc "Content-Type" "application/x-www-form-urlencoded"))
                    :body form}))

(def history
  (vec (for [i (range 30)]
         {:event "gateway.request" :outcome "forwarded" :component "gateway" :entity_id "ana" :ts (format "2026-10-0%dT09:%02d:00Z" (inc (mod i 5)) i)
          :site "Zagreb" :country "HR" :device "Chrome/Windows"})))

(deftest dashboard
  (events/clear!)
  (let [dir (.toFile (Files/createTempDirectory "ui" (make-array FileAttribute 0)))
        svc (service/start! {:port 18901})
        eng (engine/start! {:port 18902 :jwks {:keys []}})
        gw (gateway/start! {:port 18904 :upstream "http://127.0.0.1:18901" :engine eng})
        dash (ui/start! {:dir dir :port 18903 :engine-url "http://127.0.0.1:18902" :gateway-url "http://127.0.0.1:18904"})
        [p1 p2] [(engine/propose! eng history {}) (engine/propose! eng history {})]]
    (spit (io/file dir "events-gateway.ndjson")
          (str (json/write-value-as-string {:event "gateway.request" :component "gateway" :ts "2026-10-05T09:00:00Z" :logged "2026-12-10T10:00:00.000001Z"
                                            :request_id "q1" :entity_id "ana" :method "GET" :resource "/api/me" :decision "DENY" :mode "passive"
                                            :reasons [{:rule "passive-not-permitted"}]}) "\n"
               (json/write-value-as-string {:event "anomaly.finding" :component "anomaly" :ts "2026-10-05T09:00:00Z" :logged "2026-12-10T10:00:00.5Z"
                                            :request_id "q1" :technique {:id "T1078" :name "Valid Accounts" :url "https://attack.mitre.org/techniques/T1078"}}) "\n"))
    (try
      (testing "the page shows mode, proposals with accept and reject, and the decision with rule, mode and technique"
        (let [{:keys [status body]} (request :get "/")]
          (is (= 200 status))
          (is (str/includes? body "proactive"))
          (is (str/includes? body (:id p1)))
          (is (str/includes? body "Accept"))
          (is (str/includes? body "passive-not-permitted"))
          (is (str/includes? body "T1078"))))
      (testing "accept: the engine records who confirmed and the rules version moves"
        (let [{:keys [status headers]} (request :post (str "/proposals/" (:id p1) "/confirm") {:form "approver=Ana+Horvat"})]
          (is (= [303 "/"] [status (:location headers)]))
          (is (= {:by "Ana Horvat"} (select-keys (:confirmed (get @(:proposals eng) (:id p1))) [:by])))
          (is (= 2 (:version @(:rules eng))))))
      (testing "reject: recorded, the rules stay"
        (is (= 303 (:status (request :post (str "/proposals/" (:id p2) "/reject") {:form "approver=Ana+Horvat"}))))
        (is (= "Ana Horvat" (get-in @(:proposals eng) [(:id p2) :rejected :by])))
        (is (= 2 (:version @(:rules eng)))))
      (testing "a decided proposal cannot be decided again, a form without a name or from another origin is refused"
        (is (= 404 (:status (request :post (str "/proposals/" (:id p2) "/confirm") {:form "approver=Ana"}))))
        (is (= 400 (:status (request :post (str "/proposals/" (:id p2) "/reject") {:form "approver="}))))
        (is (= 403 (:status (request :post (str "/proposals/" (:id p2) "/reject")
                                     {:form "approver=Ana" :headers {"Origin" "http://evil.example"}})))))
      (testing "the state as JSON"
        (let [s (json/read-value (:body (request :get "/api/state")) json/keyword-keys-object-mapper)]
          (is (= "proactive" (get-in s [:gateway :mode])))
          (is (= 2 (:rules-version s)))
          (is (= ["q1" "passive" "T1078"] ((juxt (comp :request_id first :decisions) (comp :mode first :decisions) (comp :id :technique first :decisions)) s)))))
      (testing "text from events is escaped"
        (spit (io/file dir "events-x.ndjson") (str (json/write-value-as-string {:event "gateway.request" :component "gateway" :ts "2026-10-05T10:00:00Z"
                                                                                 :request_id "q2" :entity_id "<script>x</script>" :method "GET" :resource "/api/me" :decision "ALLOW"}) "\n"))
        (is (not (str/includes? (:body (request :get "/")) "<script>x"))))
      (testing "without the engine the page says so and shows the version of the gateway's copy of the rules"
        ((:stop eng))
        (let [body (:body (request :get "/"))]
          (is (str/includes? body "engine: not reachable"))
          (is (str/includes? body "The engine is not reachable."))
          (is (str/includes? body "rules version 1 (the gateway's copy)") "the copy the gateway holds, not a version it has not fetched")))
      (finally ((:stop dash)) ((:stop gw)) ((:stop svc))))))
