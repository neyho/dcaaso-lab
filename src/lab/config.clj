(ns lab.config
  "Ports, URLs and paths of the lab components. The defaults put every component on loopback of one
   machine; in containers the environment sets them:
     LAB_<COMPONENT>_PORT, LAB_<COMPONENT>_URL   COMPONENT is IDP, EXTERNAL, ENGINE, SERVICE, GATEWAY, DETECTOR or UI;
                                                 the URL is how the other components reach it (for the two IdPs it is also their issuer)
     LAB_BIND             address the components listen on (default 127.0.0.1)
     LAB_TRUSTED_PROXIES  addresses or CIDR ranges whose X-Forwarded-For, X-Request-Id and X-Sim-Time headers are
                          taken as given (default: loopback)
     LAB_RUNS_DIR         where runs write their files (default runs)
     LAB_SERVICE_DELAY_MS how long the test service takes to answer (default 0)
     LAB_DETECTOR_POLL_MS how often the detector reads new events (default 200)
     LAB_NOTIFY_WEBHOOK   URL the notifications are posted to, besides notifications.ndjson (default none)
   Entra ID settings come from ENTRA_* and stay nil until the app is registered in the tenant."
  (:require
   [clojure.string :as str]))

(defn env
  "Value of environment variable `k`, nil when unset or blank."
  [k]
  (let [v (System/getenv k)] (when-not (str/blank? v) v)))

(defn- component
  [k default-port]
  (let [prefix (str "LAB_" (str/upper-case (name k)))
        port (or (some-> (env (str prefix "_PORT")) parse-long) default-port)]
    {:port port :url (or (env (str prefix "_URL")) (str "http://127.0.0.1:" port))}))

(def config
  (let [with-issuer (fn [c] (assoc c :issuer (:url c)))]
    {:idp (with-issuer (component :idp 8101))
     :engine (component :engine 8102)
     :gateway (component :gateway 8103)
     :service (component :service 8104)
     :external (with-issuer (component :external 8105))
     :ui (component :ui 8107)
     :audience "dcaaso-lab"
     :token-ttl 3600
     :code-ttl 120
     :runs-dir (or (env "LAB_RUNS_DIR") "runs")}))

(defn get-in-config [& ks] (get-in config ks))

(defn url [component] (get-in config [component :url]))

(defn bind [] (or (env "LAB_BIND") "127.0.0.1"))

(defn trusted-proxies
  "Addresses and CIDR ranges of the proxies in front of the components."
  []
  (if-let [v (env "LAB_TRUSTED_PROXIES")]
    (vec (remove str/blank? (map str/trim (str/split v #","))))
    ["127.0.0.0/8" "::1"]))

(defn entra
  "OIDC settings for Microsoft Entra ID (v2.0 endpoints), or nil when the
   ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET variables are unset.
   ENTRA_REDIRECT_URI overrides the redirect URI when the IdP runs on another port."
  []
  (let [tenant (env "ENTRA_TENANT_ID")
        client-id (env "ENTRA_CLIENT_ID")
        secret (env "ENTRA_CLIENT_SECRET")]
    (when (and tenant client-id secret)
      {:name "entra"
       :issuer (str "https://login.microsoftonline.com/" tenant "/v2.0")
       :discovery (str "https://login.microsoftonline.com/" tenant "/v2.0/.well-known/openid-configuration")
       :client-id client-id
       :client-secret secret
       :redirect-uri (or (env "ENTRA_REDIRECT_URI")
                         (str "http://localhost:" (get-in config [:idp :port]) "/federation/entra/callback"))})))
