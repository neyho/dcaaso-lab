(ns lab.stepup-test
  "A CHALLENGE completed (RFC 9470): the gateway asks for acr mfa, the person signs in again with the second
   factor, and the same request is allowed."
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.cast :as cast]
   [lab.events :as events]
   [lab.idp :as idp]
   [lab.sim :as sim]
   [lab.system :as system]
   [org.httpkit.client :as http])
  (:import
   (java.time Instant)))

(def ports {:idp 18951 :engine 18952 :gateway 18953 :service 18954 :external 18955})

(defn send! [m] @(http/request (merge {:follow-redirects false :as :text :timeout 10000} m)))

(defn sign-in!
  "Authorization code + PKCE sign-in of `person` at `idp-url` from the browser described by `headers`, with the
   second factor when `mfa?`; the access token."
  [idp-url person headers mfa?]
  (let [verifier (idp/random-token)
        a (send! {:url (str idp-url "/oauth/authorize") :headers headers
                  :query-params (cond-> {"response_type" "code" "client_id" (:id cast/web-client) "redirect_uri" cast/redirect-uri
                                         "scope" "openid" "state" "s" "nonce" "n"
                                         "code_challenge" (idp/s256 verifier) "code_challenge_method" "S256"}
                                  mfa? (assoc "acr_values" "mfa"))})
        l (send! {:method :post :url (str idp-url "/oauth/login") :headers (assoc headers "Accept" "application/json")
                  :form-params (cond-> {"txn" (get (sim/query-of (get-in a [:headers :location])) "txn")
                                        "username" (:id person) "password" (:password person)}
                                 mfa? (assoc "otp" (idp/totp (cast/otp-secret (:id person))
                                                             (.getEpochSecond (Instant/parse (get headers "X-Sim-Time"))))))})
        t (send! {:method :post :url (str idp-url "/oauth/token")
                  :form-params {"grant_type" "authorization_code" "client_id" (:id cast/web-client)
                                "code" (get (sim/query-of (:redirect (sim/body l))) "code")
                                "redirect_uri" cast/redirect-uri "code_verifier" verifier}})]
    (:access_token (sim/body t))))

(deftest step-up-completes
  (events/clear!)
  (let [sys (system/start! {:ports ports})
        person (first (filter #(some #{"user"} (:roles %)) (cast/people)))
        browser (fn [ip] {"X-Forwarded-For" ip "User-Agent" (:user-agent person) "X-Sim-Time" "2026-10-05T09:00:00Z"})
        home (browser (:ip person))
        lagos (browser "100.120.7.7")
        call! (fn [token headers path]
                (send! {:url (str (get-in sys [:urls :gateway]) path) :headers (assoc headers "Authorization" (str "Bearer " token))}))]
    (try
      (let [plain-home (sign-in! (get-in sys [:urls :idp]) person home false)
            plain-lagos (sign-in! (get-in sys [:urls :idp]) person lagos false)
            mfa-lagos (sign-in! (get-in sys [:urls :idp]) person lagos true)]
        (testing "from the usual country a password is enough"
          (is (= 200 (:status (call! plain-home home "/api/me")))))
        (testing "from another country the gateway asks for acr mfa, and says why"
          (let [r (call! plain-lagos lagos "/api/me")]
            (is (= 401 (:status r)))
            (is (re-find #"insufficient_user_authentication.*acr_values=\"mfa\"" (get-in r [:headers :www-authenticate])))))
        (testing "the same request with the token of the second-factor sign-in is allowed, and the log says it was a step-up"
          (is (= 200 (:status (call! mfa-lagos lagos "/api/me"))))
          (let [e (last (filter #(and (= "gateway.request" (:event %)) (= "ALLOW" (:decision %))) (events/events)))]
            (is (= ["unusual-country" "step-up"] (mapv :rule (:reasons e))))))
        (testing "the second factor does not widen what the role grants"
          (is (= 403 (:status (call! mfa-lagos lagos "/api/resource-02"))))))
      (finally (system/stop! sys)))))
