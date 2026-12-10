(ns lab.entra-check
  "Manual check of federation with Microsoft Entra ID: starts the lab, prints a
   sign-in link, waits for a person to sign in with a tenant account, then
   exchanges the lab code for a lab token and records what happened in
   runs/<id>/. Needs ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET (and
   ENTRA_REDIRECT_URI when the IdP is not on 8101)."
  (:require
   [clojure.java.io :as io]
   [clojure.pprint :as pprint]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.events :as events]
   [lab.idp :as idp]
   [lab.jwt :as jwt]
   [lab.system :as system]
   [org.httpkit.server :as http]
   [ring.util.codec :as codec])
  (:import
   (java.net URI)
   (java.net.http HttpClient HttpClient$Redirect HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
   (java.time Instant)))

(def client-id "entra-check")

(def http-client (delay (-> (HttpClient/newBuilder) (.followRedirects HttpClient$Redirect/NEVER) .build)))

(defn send! [^HttpRequest req] (.send ^HttpClient @http-client req (HttpResponse$BodyHandlers/ofString)))

(defn txn!
  "Starts an authorization at the lab IdP and returns the transaction id of its login page."
  [idp-url redirect-uri challenge state]
  (let [q (codec/form-encode {:response_type "code" :client_id client-id :redirect_uri redirect-uri
                              :scope "openid" :state state :nonce (idp/random-token 16)
                              :code_challenge challenge :code_challenge_method "S256"})
        resp (send! (.build (HttpRequest/newBuilder (URI/create (str idp-url "/oauth/authorize?" q)))))
        location (.orElse (.firstValue (.headers resp) "location") "")]
    (get (codec/form-decode (second (re-find #"\?(.*)$" location))) "txn")))

(defn token!
  [idp-url redirect-uri code verifier]
  (let [form (codec/form-encode {:grant_type "authorization_code" :client_id client-id :code code
                                 :redirect_uri redirect-uri :code_verifier verifier})
        resp (send! (-> (HttpRequest/newBuilder (URI/create (str idp-url "/oauth/token")))
                        (.header "Content-Type" "application/x-www-form-urlencoded")
                        (.POST (HttpRequest$BodyPublishers/ofString form))
                        .build))]
    (json/read-value (.body resp) json/keyword-keys-object-mapper)))

(defn check!
  "Runs the check; returns the result map. Blocks up to `wait-min` minutes for the sign-in."
  [{:keys [id ports callback-port wait-min] :or {id "entra-check" wait-min 15 callback-port 18699}}]
  (when-not (config/entra) (throw (ex-info "ENTRA_* environment variables are not set" {})))
  (let [dir (io/file (:runs-dir config/config) id)
        _ (events/start-run! dir)
        sys (system/start! {:ports ports})
        idp-url (get-in sys [:urls :idp])
        redirect-uri (str "http://127.0.0.1:" callback-port "/callback")
        got (promise)
        cb (http/run-server (fn [{:keys [query-string]}]
                              (deliver got (codec/form-decode (or query-string "")))
                              {:status 200 :headers {"Content-Type" "text/plain; charset=utf-8"}
                               :body "Prijava je zaprimljena. Prozor se može zatvoriti."})
                            {:ip "127.0.0.1" :port callback-port})
        verifier (idp/random-token 32)
        state (idp/random-token 16)]
    (swap! (get-in sys [:idp :clients]) assoc client-id
           (idp/client {:id client-id :type :public :redirect-uris [redirect-uri]}))
    (try
      (let [txn (txn! idp-url redirect-uri (idp/s256 verifier) state)
            start (str (str/replace idp-url "127.0.0.1" "localhost") "/federation/entra/start?txn=" txn)]
        (println "Open in a browser and sign in with a tenant account:")
        (println start)
        (flush)
        (let [{:strs [code error] :as q} (deref got (long (* wait-min 60000)) nil)
              token (when code (token! idp-url redirect-uri code verifier))
              claims (when-let [t (:access_token token)]
                       (jwt/verify t (jwt/fetch-jwks (str idp-url "/jwks.json"))
                                   {:iss idp-url :aud (:audience config/config)}))
              result {:checked-at (str (Instant/now))
                      :entra-issuer (:issuer (config/entra))
                      :redirect-uri (:redirect-uri (config/entra))
                      :callback (cond code "code received" error (str "error " error) :else "timeout")
                      :state-ok (= state (get q "state"))
                      :token (when token (if (:access_token token) "issued" token))
                      :claims (some-> claims (select-keys [:sub :entity_type :roles :idp :client_id :scope]))
                      :events (vec (for [e (events/events)
                                         :when (#{"auth.federation" "entity.registered" "auth.token"} (:event e))]
                                     (select-keys e [:event :outcome :reason :provider :external_issuer :entity_id
                                                     :entity_type :latency_ms])))}]
          (spit (io/file dir "result.edn") (with-out-str (pprint/pprint result)))
          (pprint/pprint result)
          result))
      (finally
        (cb)
        (system/stop! sys)
        (events/stop-run!)))))

(defn -main
  "clojure -M -m lab.entra-check [idp-port]"
  [& [idp-port]]
  (let [p (some-> idp-port parse-long)]
    (check! (cond-> {} p (assoc :ports {:idp p :engine (+ p 1) :gateway (+ p 2) :service (+ p 3) :external (+ p 4)})))
    (shutdown-agents)
    (System/exit 0)))
