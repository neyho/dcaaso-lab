(ns lab.idp-test
  (:require
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing use-fixtures]]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.events :as events]
   [lab.idp :as idp]
   [lab.jwt :as jwt]
   [org.httpkit.client :as http]
   [org.httpkit.server :as server]
   [ring.middleware.params :refer [wrap-params]]
   [ring.util.codec :as codec]))

(def port 18101)
(def ext-port 18102)
(def fake-port 18103)
(def base (str "http://127.0.0.1:" port))
(def ext-base (str "http://127.0.0.1:" ext-port))
(def fake-base (str "http://127.0.0.1:" fake-port))
(def redirect-uri cast/redirect-uri)

(def sim-time "2026-10-05T08:30:00Z")
(def browser {"X-Forwarded-For" "100.64.7.9" "X-Sim-Time" sim-time
              "User-Agent" (first cast/user-agents)})

;; A misbehaving OIDC provider: what its token endpoint returns depends on `fake-mode`.
(def fake-mode (atom :ok))
(def fake-nonce (atom nil))

(defn fake-provider []
  (let [good (jwt/signer)
        evil (assoc (jwt/signer) :kid (:kid good))
        json-resp (fn [m] {:status 200 :headers {"Content-Type" "application/json"} :body (json/write-value-as-string m)})]
    (server/run-server
     (wrap-params
      (fn [{:keys [uri params]}]
        (case uri
          "/.well-known/openid-configuration"
          (json-resp {:issuer fake-base :authorization_endpoint (str fake-base "/authorize")
                      :token_endpoint (str fake-base "/token") :jwks_uri (str fake-base "/jwks")})
          "/jwks" (json-resp (jwt/jwks good))
          "/authorize" (do (reset! fake-nonce (params "nonce"))
                           {:status 302 :headers {"Location" (idp/with-query (params "redirect_uri") {"code" "c1" "state" (params "state")})}})
          "/token" (let [now (quot (System/currentTimeMillis) 1000)
                         claims {:iss fake-base :sub "mallory" :aud "lab-rp" :iat now :exp (+ now 60)
                                 :nonce @fake-nonce :name "Mallory"}
                         mode @fake-mode]
                     (json-resp {:id_token (jwt/sign (if (= mode :signature) evil good)
                                                     (case mode
                                                       :nonce (assoc claims :nonce "replayed")
                                                       :aud (assoc claims :aud "someone-else")
                                                       :iss (assoc claims :iss "http://evil.example")
                                                       :exp (assoc claims :exp (- now 10))
                                                       claims))}))
          {:status 404})))
     {:ip "127.0.0.1" :port fake-port})))

(def ^:dynamic *idp* nil)

(defn with-idps [f]
  (let [ext (idp/start! (merge (idp/external-seed [(str base "/federation/external/callback")
                                                   (str base "/federation/mismatch/callback")])
                               {:port ext-port :component "external-idp"}))
        stop-fake (fake-provider)
        lab (idp/start! (merge (idp/seed)
                               {:port port
                                :providers (assoc (idp/providers ext-base base)
                                                  "mismatch" {:issuer "http://127.0.0.1:18109"
                                                              :discovery (str ext-base "/.well-known/openid-configuration")
                                                              :client-id idp/federation-client
                                                              :client-secret (cast/secret idp/federation-client)
                                                              :redirect-uri (str base "/federation/mismatch/callback")}
                                                  "fake" {:issuer fake-base
                                                          :discovery (str fake-base "/.well-known/openid-configuration")
                                                          :client-id "lab-rp" :client-secret "x"
                                                          :redirect-uri (str base "/federation/fake/callback")
                                                          :default-roles ["user"]})}))]
    (try
      (binding [*idp* lab] (f))
      (finally ((:stop lab)) ((:stop ext)) (stop-fake :timeout 100)))))

(use-fixtures :once with-idps)
(use-fixtures :each (fn [f] (events/clear!) (f)))

;; --- helpers

(defn req! [opts] @(http/request (merge {:follow-redirects false :as :text :timeout 10000} opts)))

(defn body [resp] (json/read-value (:body resp) json/keyword-keys-object-mapper))

(defn location [resp] (get-in resp [:headers :location]))

(defn query [url] (let [q (second (str/split url #"\?" 2))] (if q (codec/form-decode q) {})))

(defn absolute [b url] (if (str/starts-with? url "/") (str b url) url))

(defn evs [event] (filter #(= event (:event %)) (events/events)))

(defn authorize! [b {:keys [client-id challenge state nonce scope headers acr-values]
                     :or {client-id (:id cast/web-client) scope "openid"}}]
  (req! {:url (str b "/oauth/authorize") :headers headers
         :query-params (into {} (remove (comp nil? val))
                             {"response_type" "code" "client_id" client-id "redirect_uri" redirect-uri
                              "state" state "nonce" nonce "scope" scope "acr_values" acr-values
                              "code_challenge" challenge "code_challenge_method" (when challenge "S256")})}))

(defn login! [b txn username password & [headers]]
  (req! {:url (str b "/oauth/login") :method :post :headers (assoc headers "Accept" "application/json")
         :form-params {"txn" txn "username" username "password" password}}))

(defn exchange! [code verifier & [{:keys [client-id headers] :or {client-id (:id cast/web-client)}}]]
  (req! {:url (str base "/oauth/token") :method :post :headers headers
         :form-params {"grant_type" "authorization_code" "client_id" client-id "code" code
                       "redirect_uri" redirect-uri "code_verifier" verifier}}))

(defn start-flow!
  "Authorization request at the lab IdP; {:txn :verifier :state :nonce}."
  []
  (let [verifier (idp/random-token) state (idp/random-token 8) nonce (idp/random-token 8)
        r (authorize! base {:challenge (idp/s256 verifier) :state state :nonce nonce :headers browser})]
    (assert (= 302 (:status r)) (pr-str r))
    {:txn (get (query (location r)) "txn") :verifier verifier :state state :nonce nonce}))

(defn code-of [url] (get (query url) "code"))

(defn pkce-login!
  "Full authorization code + PKCE flow of a person; returns the token response."
  [username password]
  (let [{:keys [txn verifier state]} (start-flow!)
        r (login! base txn username password browser)
        url (:redirect (body r))]
    (assert (= 200 (:status r)) (pr-str r))
    (assert (= state (get (query url) "state")))
    (exchange! (code-of url) verifier {:headers browser})))

(defn verify [token] (jwt/verify token (jwt/fetch-jwks (str base "/jwks.json")) {:iss base :aud "dcaaso-lab"}))

(defn client-credentials! [form & [headers]]
  (req! {:url (str base "/oauth/token") :method :post :headers headers
         :form-params (assoc form "grant_type" "client_credentials")}))

(defn basic [id secret] (str "Basic " (.encodeToString (java.util.Base64/getEncoder) (.getBytes (str id ":" secret)))))

;; --- tests

(deftest discovery-and-jwks
  (let [d (body (req! {:url (str base "/.well-known/openid-configuration")}))
        ks (body (req! {:url (:jwks_uri d)}))]
    (is (= base (:issuer d)))
    (is (= ["S256"] (:code_challenge_methods_supported d)))
    (is (= (str base "/oauth/token") (:token_endpoint d)))
    (is (= 1 (count (:keys ks))))
    (is (= "RS256" (-> ks :keys first :alg)))))

(deftest authorize-validation
  (testing "unknown client or redirect URI -> 400, no redirect"
    (is (= 400 (:status (authorize! base {:client-id "nope" :challenge (idp/s256 (idp/random-token))}))))
    (is (= 400 (:status (req! {:url (str base "/oauth/authorize")
                               :query-params {"response_type" "code" "client_id" "client-01"
                                              "redirect_uri" "http://evil.example/cb"
                                              "code_challenge" (idp/s256 (idp/random-token)) "code_challenge_method" "S256"}})))))
  (testing "missing PKCE -> error back to the client"
    (let [r (authorize! base {:state "s1"})]
      (is (= 302 (:status r)))
      (is (= {"error" "invalid_request" "error_description" "PKCE S256 required" "state" "s1"} (query (location r))))))
  (testing "login page lists every federation provider"
    (let [{:keys [txn]} (start-flow!)
          html (:body (req! {:url (str base "/oauth/login?txn=" txn)}))]
      (is (str/includes? html "name=\"password\""))
      (doseq [p ["external" "fake" "mismatch"]]
        (is (str/includes? html (str "/federation/" p "/start?txn=" txn)))))))

(deftest pkce-flow-every-human
  (let [jwks (jwt/fetch-jwks (str base "/jwks.json"))]
    (doseq [{:keys [id password roles name]} (cast/people)]
      (let [r (pkce-login! id password)
            {:keys [access_token id_token token_type expires_in scope]} (body r)
            claims (jwt/verify access_token jwks {:iss base :aud "dcaaso-lab"})
            idc (jwt/verify id_token jwks {:iss base :aud "client-01"})]
        (is (= 200 (:status r)) id)
        (is (= ["Bearer" 3600 "openid"] [token_type expires_in scope]))
        (is (= {:sub id :entity_type "HUMAN" :roles roles :client_id "client-01" :scope "openid"}
               (select-keys claims [:sub :entity_type :roles :client_id :scope])))
        (is (string? (:jti claims)))
        (is (= {:sub id :name name :entity_type "HUMAN"} (select-keys idc [:sub :name :entity_type])))
        (is (nil? (:idp claims))))))
  (let [logins (evs "auth.login") tokens (evs "auth.token")
        ms (sort (map :latency_ms logins))]
    (is (= 32 (count logins) (count tokens)))
    (is (every? #(= "success" (:outcome %)) (concat logins tokens)))
    (testing "events carry the request context and latency"
      (is (every? #(= {:ts sim-time :ip "100.64.7.9" :site "Zagreb" :country "HR" :device "Chrome/Windows"
                       :component "idp" :client_id "client-01"}
                      (select-keys % [:ts :ip :site :country :device :component :client_id]))
                  (concat logins tokens)))
      (is (every? (comp string? :request_id) logins))
      (is (= 32 (count (set (map :jti tokens)))))
      (is (every? (comp number? :latency_ms) (concat logins tokens))))
    (testing "password login well under 100 ms"
      (println "login latency_ms median" (nth ms (quot (count ms) 2)) "max" (last ms)
               "| token latency_ms median" (nth (sort (map :latency_ms tokens)) 16))
      (is (< (nth ms (quot (count ms) 2)) 100)))))

(deftest request-id-from-trusted-proxy
  (let [{:keys [txn]} (start-flow!)
        p (first (cast/people))]
    (login! base txn (:id p) (:password p) (assoc browser "X-Request-Id" "req-42"))
    (is (= "req-42" (:request_id (first (evs "auth.login")))))))

(deftest client-credentials
  (testing "MICROSERVICE with HTTP Basic, AI_AGENT with form secret"
    (doseq [[{:keys [id type roles]} r]
            [[(first cast/machines) (client-credentials! {"scope" "openid export"} {"Authorization" (basic "svc-01" (cast/secret "svc-01"))})]
             [(second cast/machines) (client-credentials! {"client_id" "agt-01" "client_secret" (cast/secret "agt-01")})]]]
      (let [{:keys [access_token id_token scope]} (body r)
            claims (verify access_token)]
        (is (= 200 (:status r)))
        (is (nil? id_token))
        (is (not (str/includes? scope "openid")))
        (is (= {:sub id :client_id id :entity_type (name type) :roles roles}
               (select-keys claims [:sub :client_id :entity_type :roles]))))))
  (testing "failures"
    (let [wrong (client-credentials! {"client_id" "svc-01" "client_secret" "guess"})
          public (client-credentials! {"client_id" "client-01"})]
      (is (= [401 "invalid_client"] [(:status wrong) (:error (body wrong))]))
      (is (= [400 "unauthorized_client"] [(:status public) (:error (body public))]))
      (is (= ["invalid_client_secret" "public_client"]
             (map :reason (filter #(= "failure" (:outcome %)) (evs "auth.token"))))))))

(deftest wrong-password-and-unknown-entity
  (let [{:keys [txn]} (start-flow!)
        p (first (cast/people))
        wrong (login! base txn (:id p) "Lab-000-pass!" browser)
        unknown (login! base txn "nobody.999" "x" browser)
        html (req! {:url (str base "/oauth/login") :method :post
                    :form-params {"txn" txn "username" (:id p) "password" "nope"}})]
    (is (= [401 {:ok false :error "invalid_credentials"}] [(:status wrong) (body wrong)]))
    (is (= [401 {:ok false :error "invalid_credentials"}] [(:status unknown) (body unknown)]))
    (is (= 401 (:status html)))
    (is (str/includes? (:body html) "Wrong username or password."))
    (is (= [["failure" "invalid_credentials" (:id p) "HUMAN"]
            ["failure" "unknown_entity" "nobody.999" nil]
            ["failure" "invalid_credentials" (:id p) "HUMAN"]]
           (map (juxt :outcome :reason :entity_id :entity_type) (evs "auth.login"))))
    (testing "the transaction survives failed attempts"
      (is (= 200 (:status (login! base txn (:id p) (:password p))))))))

(deftest html-login-redirects
  (let [{:keys [txn state]} (start-flow!)
        p (first (cast/people))
        r (req! {:url (str base "/oauth/login") :method :post
                 :form-params {"txn" txn "username" (:id p) "password" (:password p)}})]
    (is (= 302 (:status r)))
    (is (str/starts-with? (location r) redirect-uri))
    (is (= state (get (query (location r)) "state")))))

(deftest wrong-verifier-and-code-reuse
  (let [p (second (cast/people))
        flow (fn [] (let [{:keys [txn verifier]} (start-flow!)]
                      [(code-of (:redirect (body (login! base txn (:id p) (:password p))))) verifier]))]
    (testing "wrong verifier"
      (let [[code] (flow)
            r (exchange! code (idp/random-token))]
        (is (= [400 "invalid_grant"] [(:status r) (:error (body r))]))))
    (testing "code is single-use"
      (let [[code verifier] (flow)
            first-use (exchange! code verifier)
            second-use (exchange! code verifier)]
        (is (= 200 (:status first-use)))
        (is (= [400 "invalid_grant"] [(:status second-use) (:error (body second-use))]))))
    (testing "the code of a failed exchange is spent too"
      (let [[code verifier] (flow)]
        (exchange! code (idp/random-token))
        (is (= 400 (:status (exchange! code verifier))))))
    (is (= ["invalid_verifier" "code_reused" "invalid_verifier" "code_reused"]
           (keep :reason (evs "auth.token"))))))

(deftest disabled-entities
  (let [p (nth (cast/people) 2)
        {:keys [txn]} (start-flow!)]
    (try
      (idp/set-status! *idp* (:id p) :disabled)
      (idp/set-status! *idp* "svc-01" :disabled)
      (let [login (login! base txn (:id p) (:password p))
            cc (client-credentials! {"client_id" "svc-01" "client_secret" (cast/secret "svc-01")})]
        (is (= [403 "access_denied"] [(:status login) (:error (body login))]))
        (is (= [400 "unauthorized_client"] [(:status cc) (:error (body cc))])))
      (testing "an entity disabled between login and code exchange gets no token"
        (idp/set-status! *idp* (:id p) :active)
        (let [{:keys [txn verifier]} (start-flow!)
              code (code-of (:redirect (body (login! base txn (:id p) (:password p)))))]
          (idp/set-status! *idp* (:id p) :disabled)
          (is (= 400 (:status (exchange! code verifier))))))
      (finally
        (idp/set-status! *idp* (:id p) :active)
        (idp/set-status! *idp* "svc-01" :active)))
    (is (= [[(:id p) "disabled" "active"] ["svc-01" "disabled" "active"]]
           (take 2 (map (juxt :entity_id :status :previous_status) (evs "entity.status_changed")))))
    (is (= ["disabled" "disabled" "disabled"]
           (keep :reason (concat (evs "auth.login") (evs "auth.token")))))
    (is (= 200 (:status (pkce-login! (:id p) (:password p)))))))

(deftest repl-api
  (testing "register! a person and a machine; both get tokens"
    (idp/register! *idp* {:id "new.hire" :type :HUMAN :name "New Hire" :roles ["user"] :password "Hire-1-pass!"})
    (idp/register! *idp* {:id "report-bot" :type :AI_AGENT :roles ["agt-01"] :secret "bot-secret"})
    (is (thrown? clojure.lang.ExceptionInfo (idp/register! *idp* {:id "new.hire" :type :HUMAN})))
    (is (= "new.hire" (:sub (verify (:access_token (body (pkce-login! "new.hire" "Hire-1-pass!")))))))
    (is (= "AI_AGENT" (:entity_type (verify (:access_token (body (client-credentials! {"client_id" "report-bot" "client_secret" "bot-secret"}))))))))
  (testing "set-roles! applies to the next token"
    (idp/set-roles! *idp* "new.hire" ["user" "analyst"])
    (is (= ["user" "analyst"] (:roles (verify (:access_token (body (pkce-login! "new.hire" "Hire-1-pass!"))))))))
  (is (= [["new.hire" "HUMAN" "provisioned"] ["report-bot" "AI_AGENT" "provisioned"]]
         (map (juxt :entity_id :entity_type :reason) (evs "entity.registered"))))
  (is (= [{:entity_id "new.hire" :roles ["user" "analyst"] :previous_roles ["user"]}]
         (map #(select-keys % [:entity_id :roles :previous_roles]) (evs "entity.roles_changed"))))
  (is (thrown? clojure.lang.ExceptionInfo (idp/set-roles! *idp* "nobody" [])))
  (is (thrown? AssertionError (idp/set-status! *idp* "new.hire" :deleted))))

(defn federated-login!
  "Browser walk: lab authorize -> provider link -> external IdP login -> lab
   callback -> client redirect. Returns {:callback resp :verifier :state}."
  [provider username password]
  (let [{:keys [txn verifier state]} (start-flow!)
        start (req! {:url (str base "/federation/" provider "/start?txn=" txn) :headers browser})
        ext-authz (req! {:url (location start)})
        ext-txn (get (query (location ext-authz)) "txn")
        ext-login (login! ext-base ext-txn username password)
        callback-url (:redirect (body ext-login))]
    {:start start :ext-login ext-login :verifier verifier :state state
     :callback (when callback-url (req! {:url callback-url :headers browser}))}))

(deftest federation-via-second-idp
  (let [{:keys [id password name]} (first (idp/external-people))]
    (testing "first login: just-in-time registration"
      (let [{:keys [start callback verifier state]} (federated-login! "external" id password)
            ext-params (query (location start))
            url (location callback)
            r (exchange! (code-of url) verifier)
            claims (verify (:access_token (body r)))]
        (is (str/starts-with? (location start) (str ext-base "/oauth/authorize?")))
        (is (= {"client_id" "dcaaso-lab" "code_challenge_method" "S256" "response_type" "code"}
               (select-keys ext-params ["client_id" "code_challenge_method" "response_type"])))
        (is (every? (comp not str/blank? ext-params) ["state" "nonce" "code_challenge"]))
        (is (= 302 (:status callback)))
        (is (str/starts-with? url redirect-uri))
        (is (= state (get (query url) "state")))
        (is (= 200 (:status r)))
        (is (= {:sub (str "external:" id) :idp ext-base :entity_type "HUMAN" :roles ["user"]}
               (select-keys claims [:sub :idp :entity_type :roles])))
        (is (= {:id (str "external:" id) :name name :federated [{:provider "external" :issuer ext-base :sub id}]}
               (select-keys (get @(:entities *idp*) (str "external:" id)) [:id :name :federated])))))
    (testing "second login: linked to the same entity"
      (let [{:keys [callback verifier]} (federated-login! "external" id password)]
        (is (= (str "external:" id) (:sub (verify (:access_token (body (exchange! (code-of (location callback)) verifier)))))))))
    (testing "wrong password at the external IdP stays there"
      (let [{:keys [ext-login callback]} (federated-login! "external" id "wrong")]
        (is (= 401 (:status ext-login)))
        (is (nil? callback))))
    (testing "a disabled federated entity is refused"
      (idp/set-status! *idp* (str "external:" id) :disabled)
      (let [{:keys [callback]} (federated-login! "external" id password)]
        (is (= 401 (:status callback))))
      (idp/set-status! *idp* (str "external:" id) :active))
    (let [fed (evs "auth.federation")]
      (is (= [["success" nil] ["success" nil] ["failure" "disabled"]] (map (juxt :outcome :reason) fed)))
      (is (every? #(= {:provider "external" :external_issuer ext-base :external_subject id :entity_id (str "external:" id)
                       :ip "100.64.7.9" :site "Zagreb" :ts sim-time :component "idp"}
                      (select-keys % [:provider :external_issuer :external_subject :entity_id :ip :site :ts :component]))
                  fed))
      (is (every? (comp number? :latency_ms) fed))
      (println "federation callback latency_ms (code exchange + id_token checks)" (mapv :latency_ms fed)))
    (is (= 1 (count (evs "entity.registered"))))
    (is (= "jit" (:reason (first (evs "entity.registered")))))
    (is (= #{"external-idp"} (set (map :component (filter #(= "success" (:outcome %)) (evs "auth.login"))))))
    (testing "the federated entity has no local password"
      (let [{:keys [txn]} (start-flow!)]
        (is (= 401 (:status (login! base txn (str "external:" id) password))))))))

(deftest federation-rejects-bad-id-tokens
  (doseq [[mode reason] [[:signature "invalid_id_token"] [:aud "invalid_id_token"] [:iss "invalid_id_token"]
                         [:exp "invalid_id_token"] [:nonce "nonce_mismatch"] [:ok nil]]]
    (reset! fake-mode mode)
    (let [{:keys [txn verifier]} (start-flow!)
          start (req! {:url (str base "/federation/fake/start?txn=" txn) :headers browser})
          authz (req! {:url (location start)})
          callback (req! {:url (location authz) :headers browser})
          e (last (evs "auth.federation"))]
      (testing (name mode)
        (if reason
          (do (is (= 401 (:status callback)))
              (is (= ["failure" reason] [(:outcome e) (:reason e)])))
          (let [claims (verify (:access_token (body (exchange! (code-of (location callback)) verifier))))]
            (is (= ["success" "fake:mallory" fake-base] [(:outcome e) (:sub claims) (:idp claims)])))))))
  (is (= ["signature" "aud" "iss" "exp"] (keep :detail (evs "auth.federation")))))

(deftest federation-protocol-errors
  (let [{:keys [txn]} (start-flow!)]
    (testing "discovery issuer must match the configured issuer"
      (is (= 502 (:status (req! {:url (str base "/federation/mismatch/start?txn=" txn)}))))
      (is (= "discovery_issuer_mismatch" (:reason (last (evs "auth.federation"))))))
    (testing "unknown provider, unknown txn"
      (is (= 404 (:status (req! {:url (str base "/federation/nope/start?txn=" txn)}))))
      (is (= 400 (:status (req! {:url (str base "/federation/external/start?txn=bogus")})))))
    (testing "forged or replayed state"
      (is (= 400 (:status (req! {:url (str base "/federation/external/callback?code=x&state=forged")}))))
      (is (= "invalid_state" (:reason (last (evs "auth.federation"))))))
    (testing "provider error (user cancelled) returns to the login page"
      (let [start (req! {:url (str base "/federation/external/start?txn=" txn)})
            state (get (query (location start)) "state")
            r (req! {:url (str base "/federation/external/callback?error=access_denied&state=" state)})]
        (is (= 401 (:status r)))
        (is (str/includes? (:body r) "name=\"password\""))
        (is (= ["provider_error" "access_denied"] ((juxt :reason :detail) (last (evs "auth.federation")))))))
    (is (= ["discovery_issuer_mismatch" "unknown_provider" "invalid_txn" "invalid_state" "provider_error"]
           (map :reason (evs "auth.federation"))))))

(deftest second-factor
  (let [{:keys [id password]} (first (cast/people))
        at (.getEpochSecond (java.time.Instant/parse sim-time))
        code (fn [t] (idp/totp (cast/otp-secret id) t))
        sign-in (fn [acr-values otp]
                  (let [verifier (idp/random-token)
                        a (authorize! base {:challenge (idp/s256 verifier) :state "s" :nonce "n" :acr-values acr-values :headers browser})
                        l (req! {:url (str base "/oauth/login") :method :post :headers (assoc browser "Accept" "application/json")
                                 :form-params (cond-> {"txn" (get (query (location a)) "txn") "username" id "password" password}
                                                otp (assoc "otp" otp))})]
                    {:status (:status l) :error (:error (body l))
                     :claims (when (= 200 (:status l))
                               (let [t (body (exchange! (code-of (:redirect (body l))) verifier {:headers browser}))]
                                 {:access (verify (:access_token t))
                                  :id (jwt/verify (:id_token t) (jwt/fetch-jwks (str base "/jwks.json")) {:iss base :aud (:id cast/web-client)})}))}))]
    (testing "RFC 6238 test vectors (SHA-1, key 12345678901234567890, last six digits)"
      (is (= ["287082" "081804" "050471" "005924" "279037" "353130"]
             (map #(idp/totp (.getBytes "12345678901234567890") %) [59 1111111109 1111111111 1234567890 2000000000 20000000000]))))
    (testing "without acr_values the password is enough and the tokens say nothing about a second factor"
      (let [r (sign-in nil nil)]
        (is (= 200 (:status r)))
        (is (not-any? #(contains? % :acr) (vals (:claims r))))))
    (testing "with acr_values=mfa the code is required: missing, wrong and two steps old are refused"
      (doseq [otp [nil "000000" (code (- at 60))]]
        (is (= [401 "invalid_otp"] ((juxt :status :error) (sign-in "mfa" otp))) (str "otp " otp)))
      (is (= #{"invalid_otp"} (set (map :reason (filter #(= "failure" (:outcome %)) (evs "auth.login")))))))
    (testing "the current code and the one of the step before are accepted, and both tokens say acr mfa, amr pwd and otp"
      (doseq [otp [(code at) (code (- at 30))]]
        (let [r (sign-in "mfa" otp)]
          (is (= 200 (:status r)))
          (is (every? #(= ["mfa" ["pwd" "otp"]] ((juxt :acr :amr) %)) (vals (:claims r)))))))
    (testing "the sign-in is logged with its level"
      (is (= "mfa" (:acr (last (filter #(= "success" (:outcome %)) (evs "auth.login")))))))
    (testing "the wrong password is refused before the code matters"
      (let [verifier (idp/random-token)
            a (authorize! base {:challenge (idp/s256 verifier) :acr-values "mfa" :headers browser})
            l (login! base (get (query (location a)) "txn") id "wrong" browser)]
        (is (= [401 "invalid_credentials"] [(:status l) (:error (body l))]))))))
