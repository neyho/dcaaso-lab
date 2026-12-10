(ns lab.config
  "Ports, issuer and paths of the lab components. Entra ID settings come from
   the environment and stay nil until the app is registered in the tenant.")

(def config
  {:idp {:port 8101 :issuer "http://127.0.0.1:8101"}
   :engine {:port 8102}
   :gateway {:port 8103}
   :service {:port 8104}
   :external {:port 8105 :issuer "http://127.0.0.1:8105"}
   :audience "dcaaso-lab"
   :token-ttl 3600
   :code-ttl 120
   :runs-dir "runs"})

(defn get-in-config [& ks] (get-in config ks))

(defn url [component] (str "http://127.0.0.1:" (get-in config [component :port])))

(defn entra
  "OIDC settings for Microsoft Entra ID (v2.0 endpoints), or nil when the
   ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET variables are unset.
   ENTRA_REDIRECT_URI overrides the redirect URI when the IdP runs on another port."
  []
  (let [tenant (System/getenv "ENTRA_TENANT_ID")
        client-id (System/getenv "ENTRA_CLIENT_ID")
        secret (System/getenv "ENTRA_CLIENT_SECRET")]
    (when (and tenant client-id secret)
      {:name "entra"
       :issuer (str "https://login.microsoftonline.com/" tenant "/v2.0")
       :discovery (str "https://login.microsoftonline.com/" tenant "/v2.0/.well-known/openid-configuration")
       :client-id client-id
       :client-secret secret
       :redirect-uri (or (System/getenv "ENTRA_REDIRECT_URI")
                         (str "http://localhost:" (get-in config [:idp :port]) "/federation/entra/callback"))})))
