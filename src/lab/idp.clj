(ns lab.idp
  "Identity provider (A1, 1.2): one registry for HUMAN, AI_AGENT and
   MICROSERVICE entities; authorization code + PKCE for people, client
   credentials for machines, RS256 tokens verifiable against /jwks.json, and
   OpenID Connect federation to external providers (another lab IdP, Microsoft
   Entra ID). Every outcome is an event carrying the request context and the
   server-side latency."
  (:require
   [buddy.core.codecs :as codecs]
   [buddy.core.hash :as hash]
   [buddy.core.nonce :as nonce]
   [buddy.hashers :as hashers]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.events :as events]
   [lab.jwt :as jwt]
   [org.httpkit.client :as http]
   [org.httpkit.server :as server]
   [ring.middleware.params :refer [wrap-params]]
   [ring.util.codec :as codec])
  (:import
   (java.nio ByteBuffer)
   (java.security MessageDigest)
   (java.time Instant)
   (java.util Base64 Random UUID)
   (javax.crypto Mac)
   (javax.crypto.spec SecretKeySpec)))

;; --- credentials

(def work-factor
  "bcrypt cost (2^8 rounds): ~25 ms per password check on the lab machine,
   cost 9 ~50 ms, 10 ~95 ms."
  8)

(defn hash-password [pw] (hashers/derive pw {:alg :bcrypt+sha512 :iterations work-factor}))

(def dummy-hash (delay (hash-password (str (UUID/randomUUID)))))

(defn check-password
  "Constant-work check: unknown entities still cost one bcrypt."
  [pw pw-hash]
  (boolean (hashers/check (or pw "") (or pw-hash @dummy-hash))))

(defn b64url [^bytes bs] (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn random-token
  "URL-safe random string of `n` bytes (default 32 -> 43 chars, a valid PKCE verifier)."
  ([] (random-token 32))
  ([n] (b64url (nonce/random-bytes n))))

(defn s256 [verifier] (b64url (hash/sha256 verifier)))

(defn digest [secret] (codecs/bytes->hex (hash/sha256 secret)))

(defn same? [^String a ^String b]
  (boolean (and a b (MessageDigest/isEqual (.getBytes a "UTF-8") (.getBytes b "UTF-8")))))

(defn totp
  "Time-based one-time password (RFC 6238; HMAC-SHA1, 30 s steps, 6 digits) of `secret` (bytes) at epoch second `t`."
  [^bytes secret t]
  (let [h (.doFinal (doto (Mac/getInstance "HmacSHA1") (.init (SecretKeySpec. secret "HmacSHA1")))
                    (.array (.putLong (ByteBuffer/allocate 8) (quot t 30))))
        o (bit-and (aget h 19) 0xf)
        n (reduce (fn [acc i] (bit-or (bit-shift-left acc 8) (bit-and (aget h (+ o i)) 0xff))) 0 (range 4))]
    (format "%06d" (mod (bit-and n 0x7fffffff) 1000000))))

(defn check-otp
  "Does `code` match the TOTP of `secret` at epoch second `t`, or one step before or after it."
  [secret code t]
  (boolean (and secret (some #(same? (totp secret (+ t (* 30 %))) (str code)) [-1 0 1]))))

;; --- registry

(defn entity
  "Registry entry of `m`; a plain :password is replaced by its bcrypt hash."
  [{:keys [id type roles status password password-hash federated otp-secret] :as m}]
  {:id id
   :type (keyword type)
   :name (or (:name m) id)
   :roles (vec roles)
   :status (or status :active)
   :password-hash (or password-hash (some-> password hash-password))
   :otp-secret otp-secret
   :federated (vec federated)})

(defn client
  "Client entry: :public (PKCE, redirect URIs) or :confidential (secret kept as
   SHA-256; with the id of a machine entity it may use client credentials)."
  [{:keys [id type secret secret-digest redirect-uris]}]
  {:id id
   :type (keyword type)
   :redirect-uris (vec redirect-uris)
   :secret-digest (or secret-digest (some-> secret digest))})

(defn by-id [xs] (into {} (map (juxt :id identity)) xs))

(defn seed
  "Entities and clients of lab.cast: people with the public web client, machines
   with their confidential clients."
  []
  {:entities (vec (pmap #(entity (cond-> % (= :HUMAN (:type %)) (assoc :otp-secret (cast/otp-secret (:id %)))))
                        (concat (cast/people) cast/machines)))
   :clients (into [(client cast/web-client)]
                  (for [{:keys [id]} cast/machines]
                    (client {:id id :type :confidential :secret (cast/secret id)})))})

(def federation-client "Client id the lab IdP holds at the external IdP." "dcaaso-lab")

(defn external-people
  "People of the partner organisation that signs in through its own IdP (from the population file)."
  []
  (cast/external-people))

(defn external-seed
  "Entities and clients of the external IdP: its own people, and the lab IdP as
   a confidential relying party with `redirect-uris`."
  ([] (external-seed [(str (config/url :idp) "/federation/external/callback")]))
  ([redirect-uris]
   {:entities (vec (pmap entity (external-people)))
    :clients [(client {:id federation-client :type :confidential :secret (cast/secret federation-client)
                       :redirect-uris redirect-uris})]}))

(defn providers
  "Federation providers of the lab IdP: the lab's external IdP, plus Entra ID
   when lab.config/entra is set."
  ([] (providers (config/get-in-config :external :issuer) (config/url :idp)))
  ([external-issuer idp-base]
   (cond-> {"external" {:issuer external-issuer
                        :discovery (str external-issuer "/.well-known/openid-configuration")
                        :client-id federation-client
                        :client-secret (cast/secret federation-client)
                        :redirect-uri (str idp-base "/federation/external/callback")
                        :default-roles ["user"]}}
     (config/entra) (assoc "entra" (assoc (config/entra) :default-roles ["user"])))))

;; --- events

(defn ms-since [t0] (/ (Math/round (/ (- (System/nanoTime) t0) 1e3)) 1e3))

(defn log!
  "Logs event `m` of `idp` with the context and latency of `req` (nil outside a request)."
  [idp req m]
  (events/log! (merge (::ctx req)
                      {:component (:component idp)}
                      (into {} (remove (comp nil? val)) m)
                      (when req {:latency_ms (ms-since (::t0 req))}))))

(defn type-name [e] (some-> e :type name))

(defn register!
  "Adds entity `m` (see `entity`); with a :secret also a confidential client of
   the same id. Logs entity.registered. Throws when the id is taken."
  ([idp m] (register! idp m nil))
  ([idp m req]
   (let [e (entity m)
         [old] (swap-vals! (:entities idp) #(cond-> % (not (contains? % (:id e))) (assoc (:id e) e)))]
     (when (contains? old (:id e))
       (throw (ex-info "Entity exists" {:id (:id e)})))
     (when (:secret m)
       (swap! (:clients idp) assoc (:id e) (client {:id (:id e) :type :confidential :secret (:secret m)})))
     (log! idp req {:event "entity.registered" :outcome "success" :entity_id (:id e) :entity_type (type-name e)
                    :roles (:roles e) :status (name (:status e)) :reason (if req "jit" "provisioned")})
     e)))

(defn- change!
  [idp id k v event]
  (let [[old new] (swap-vals! (:entities idp) #(cond-> % (contains? % id) (assoc-in [id k] v)))
        e (or (get new id) (throw (ex-info "Unknown entity" {:id id})))]
    (log! idp nil (merge {:event event :outcome "success" :entity_id id :entity_type (type-name e)}
                         (if (= k :roles)
                           {:roles v :previous_roles (get-in old [id :roles])}
                           {:status (name v) :previous_status (some-> (get-in old [id :status]) name)})))
    e))

(defn set-roles! [idp id roles] (change! idp id :roles (vec roles) "entity.roles_changed"))

(defn set-status!
  [idp id status]
  {:pre [(#{:active :disabled} status)]}
  (change! idp id :status status "entity.status_changed"))

;; --- short-lived state: sign-in transactions, codes, federation states

(def txn-ttl 600)

(defn now-ms [] (System/currentTimeMillis))

(defn live? [v] (and v (> (:expires v) (now-ms))))

(defn put! [a k v ttl-s]
  (let [t (now-ms)]
    (swap! a #(-> (into {} (filter (comp live? val)) %)
                  (assoc k (assoc v :expires (+ t (* 1000 ttl-s))))))
    k))

(defn live [a k] (let [v (get @a k)] (when (live? v) v)))

(defn take-live! [a k] (let [[old] (swap-vals! a dissoc k) v (get old k)] (when (live? v) v)))

;; --- HTTP plumbing

(def no-store {"Cache-Control" "no-store" "Pragma" "no-cache"})

(defn json-resp
  ([status body] (json-resp status body nil))
  ([status body headers]
   {:status status
    :headers (merge {"Content-Type" "application/json"} no-store headers)
    :body (json/write-value-as-string body)}))

(defn html-resp [status body]
  {:status status
   :headers (merge {"Content-Type" "text/html; charset=utf-8"
                    "X-Frame-Options" "DENY"
                    "Content-Security-Policy" "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"}
                   no-store)
   :body body})

(defn redirect [url] {:status 302 :headers (assoc no-store "Location" url)})

(defn with-query [url params]
  (str url (if (str/includes? url "?") "&" "?")
       (codec/form-encode (into (sorted-map) (remove (comp nil? val)) params))))

(defn read-json [s] (json/read-value s json/keyword-keys-object-mapper))

(defn esc [s] (str/escape (str s) {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;" \' "&#39;"}))

(defn scope-of
  "Normalized scope string, without the scopes in `drop`."
  ([s] (scope-of s #{}))
  ([s drop] (str/join " " (distinct (remove #(or (str/blank? %) (drop %)) (str/split (or s "") #"\s+"))))))

(defn scopes [s] (set (str/split (or s "") #" ")))

(def messages
  {"invalid_credentials" "Wrong username or password."
   "unknown_entity" "Wrong username or password."
   "invalid_otp" "Wrong or missing code."
   "disabled" "This account is disabled."})

(defn page
  "Sign-in form of transaction `txn-id`, with one link per federation provider."
  [idp txn-id t reason]
  (html-resp
   (if reason 401 200)
   (str "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign in</title>"
        "<meta name=\"viewport\" content=\"width=device-width\"></head>"
        "<body style=\"font:16px system-ui;max-width:24rem;margin:3rem auto\">"
        "<h1>Sign in</h1><p>to <b>" (esc (:client_id t)) "</b></p>"
        (when reason (str "<p role=\"alert\">" (esc (messages reason "Sign-in failed.")) "</p>"))
        "<form method=\"post\" action=\"/oauth/login\">"
        "<input type=\"hidden\" name=\"txn\" value=\"" (esc txn-id) "\">"
        "<p><label>Username<br><input name=\"username\" autocomplete=\"username\" required></label></p>"
        "<p><label>Password<br><input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label></p>"
        (when (:mfa t)
          "<p><label>Code of the second factor<br><input name=\"otp\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required></label></p>")
        "<p><button>Sign in</button></p></form>"
        (str/join (for [p (sort (keys (:providers idp)))]
                    (str "<p><a href=\"/federation/" (codec/url-encode p) "/start?txn=" (codec/url-encode txn-id)
                         "\">Sign in with " (esc p) "</a></p>")))
        "</body></html>")))

(defn error-page [status reason]
  (html-resp status (str "<!doctype html><html><head><meta charset=\"utf-8\"><title>Sign-in error</title></head>"
                         "<body><h1>Sign-in error</h1><p>" (esc reason) "</p></body></html>")))

;; --- OAuth 2.0 / OpenID Connect provider

(defn discovery [{:keys [issuer]}]
  {:issuer issuer
   :authorization_endpoint (str issuer "/oauth/authorize")
   :token_endpoint (str issuer "/oauth/token")
   :jwks_uri (str issuer "/jwks.json")
   :response_types_supported ["code"]
   :grant_types_supported ["authorization_code" "client_credentials"]
   :code_challenge_methods_supported ["S256"]
   :token_endpoint_auth_methods_supported ["none" "client_secret_basic" "client_secret_post"]
   :subject_types_supported ["public"]
   :id_token_signing_alg_values_supported ["RS256"]
   :acr_values_supported ["1" "2"]
   :scopes_supported ["openid" "profile"]
   :claims_supported ["iss" "sub" "aud" "iat" "exp" "nonce" "name" "entity_type" "acr" "amr"]})

(defn authorize
  "Validates the request and opens a sign-in transaction. Unknown client or
   redirect URI -> 400; other errors go back to the client (RFC 6749 4.1.2.1)."
  [idp {:keys [params]}]
  (let [{:strs [response_type client_id redirect_uri state code_challenge code_challenge_method scope nonce acr_values]} params
        c (get @(:clients idp) client_id)]
    (cond
      (not (and c (some #{redirect_uri} (:redirect-uris c))))
      (json-resp 400 {:error "invalid_request" :error_description "unknown client_id or redirect_uri"})

      (not= "code" response_type)
      (redirect (with-query redirect_uri {"error" "unsupported_response_type" "state" state}))

      (not (and (= "S256" code_challenge_method) (re-matches #"[A-Za-z0-9_-]{43}" (str code_challenge))))
      (redirect (with-query redirect_uri {"error" "invalid_request" "error_description" "PKCE S256 required" "state" state}))

      :else
      (let [txn (put! (:txns idp) (random-token 16)
                      {:client_id client_id :redirect_uri redirect_uri :state state
                       :code_challenge code_challenge :scope (scope-of scope) :nonce nonce
                       :mfa (boolean (some #{"2"} (str/split (str acr_values) #"\s+")))}
                      txn-ttl)]
        (redirect (str "/oauth/login?txn=" txn))))))

(defn finish!
  "Ends sign-in transaction `txn` for entity `e` with a single-use code bound to
   the txn's client, redirect URI, PKCE challenge, scope and nonce, and to
   `proof` ({:acr :amr}, how the person proved their identity) when given. Returns the
   client redirect URL, or nil when the txn is gone."
  [idp txn e external-issuer & [proof]]
  (when-let [t (take-live! (:txns idp) txn)]
    (let [code (put! (:codes idp) (random-token)
                     (assoc (merge (select-keys t [:client_id :redirect_uri :code_challenge :scope :nonce]) proof)
                            :entity_id (:id e) :idp external-issuer)
                     (:code-ttl idp))]
      (with-query (:redirect_uri t) {"code" code "state" (:state t)}))))

(defn login-page [idp {:keys [params]}]
  (let [txn (get params "txn")]
    (if-let [t (live (:txns idp) txn)]
      (page idp txn t nil)
      (error-page 400 "Unknown or expired sign-in request."))))

(defn login
  "Password sign-in of a transaction; when the authorization request asked for acr_values=2 also the code of the
   second factor (`otp`, TOTP at the time of the request). The token says how: acr \"1\" and amr pwd, or with the
   second factor acr \"2\" and amr pwd and otp.
   JSON (Accept: application/json) or HTML/302."
  [idp {:keys [params headers] :as req}]
  (let [{:strs [txn username password otp]} params
        json? (str/includes? (str (get headers "accept")) "application/json")
        t (live (:txns idp) txn)
        e (get @(:entities idp) username)
        ok-password? (check-password password (:password-hash e))
        reason (cond (nil? t) "invalid_txn"
                     (nil? e) "unknown_entity"
                     (not ok-password?) "invalid_credentials"
                     (not= :active (:status e)) "disabled"
                     (and (:mfa t) (not (check-otp (:otp-secret e) otp (.getEpochSecond (Instant/parse (:ts (::ctx req))))))) "invalid_otp")
        url (when-not reason (finish! idp txn e nil (if (:mfa t) {:acr "2" :amr ["pwd" "otp"]} {:acr "1" :amr ["pwd"]})))
        reason (or reason (when-not url "invalid_txn"))]
    (log! idp req {:event "auth.login" :outcome (if reason "failure" "success") :reason reason
                   :client_id (:client_id t) :entity_id username :entity_type (type-name e)
                   :acr (when-not reason (if (:mfa t) "2" "1"))})
    (cond
      url (if json? (json-resp 200 {:ok true :redirect url}) (redirect url))
      json? (let [[status error] (case reason
                                   "invalid_txn" [400 "invalid_request"]
                                   "disabled" [403 "access_denied"]
                                   "invalid_otp" [401 "invalid_otp"]
                                   [401 "invalid_credentials"])]
              (json-resp status {:ok false :error error}))
      (= reason "invalid_txn") (error-page 400 "Unknown or expired sign-in request.")
      :else (page idp txn t reason))))

(defn basic-credentials [req]
  (when-let [[_ b64] (some->> (get-in req [:headers "authorization"]) (re-matches #"(?i)Basic\s+(\S+)"))]
    (try
      (let [[id secret] (str/split (String. (.decode (Base64/getDecoder) ^String b64) "UTF-8") #":" 2)]
        [(codec/form-decode-str id) (codec/form-decode-str (or secret ""))])
      (catch IllegalArgumentException _ [nil nil]))))

(defn client-auth
  "{:client c} for the token request, or an invalid_client error. Confidential
   clients present their secret (HTTP Basic or form); public ones only their id."
  [idp {:keys [form-params] :as req}]
  (let [[id secret] (or (basic-credentials req) [(get form-params "client_id") (get form-params "client_secret")])
        c (get @(:clients idp) id)]
    (cond
      (nil? c) {:error "invalid_client" :reason "unknown_client" :client_id id}
      (and (= :confidential (:type c)) (not (same? (some-> secret digest) (:secret-digest c))))
      {:error "invalid_client" :reason "invalid_client_secret" :client_id id}
      :else {:client c :client_id id})))

(defn code-grant
  [idp {:strs [code redirect_uri code_verifier]} c]
  (let [[old] (swap-vals! (:codes idp) #(cond-> % (contains? % code) (assoc-in [code :used] true)))
        g (get old code)
        e (get @(:entities idp) (:entity_id g))
        reason (cond (nil? g) "invalid_code"
                     (:used g) "code_reused"
                     (not (live? g)) "code_expired"
                     (not= (:id c) (:client_id g)) "client_mismatch"
                     (not= redirect_uri (:redirect_uri g)) "redirect_mismatch"
                     (not (and (re-matches #"[A-Za-z0-9._~-]{43,128}" (str code_verifier))
                               (same? (s256 code_verifier) (:code_challenge g)))) "invalid_verifier"
                     (nil? e) "unknown_entity"
                     (not= :active (:status e)) "disabled")]
    (cond-> {:entity e :scope (:scope g) :nonce (:nonce g) :idp (:idp g) :acr (:acr g) :amr (:amr g)}
      reason (assoc :error "invalid_grant" :reason reason))))

(defn client-grant
  [idp {:strs [scope]} c]
  (let [e (get @(:entities idp) (:id c))
        reason (cond (not= :confidential (:type c)) "public_client"
                     (or (nil? e) (= :HUMAN (:type e))) "no_machine_entity"
                     (not= :active (:status e)) "disabled")]
    (cond-> {:entity e :scope (scope-of scope #{"openid"})}
      reason (assoc :error "unauthorized_client" :reason reason))))

(defn tokens
  "Signed access token (and id_token for an openid code grant) for entity `e`."
  [idp grant c {e :entity external :idp :keys [scope nonce acr amr]}]
  (let [now (quot (now-ms) 1000)
        exp (+ now (:token-ttl idp))
        jti (str (UUID/randomUUID))
        access (cond-> {:iss (:issuer idp) :sub (:id e) :aud (:audience idp) :iat now :exp exp :jti jti
                        :client_id (:id c) :entity_type (type-name e) :roles (:roles e) :scope scope}
                 external (assoc :idp external)
                 acr (assoc :acr acr :amr amr))]
    {:jti jti
     :body (cond-> {:access_token (jwt/sign (:signer idp) access) :token_type "Bearer"
                    :expires_in (:token-ttl idp) :scope scope}
             (and (= grant "authorization_code") ((scopes scope) "openid"))
             (assoc :id_token (jwt/sign (:signer idp) (cond-> {:iss (:issuer idp) :sub (:id e) :aud (:id c) :iat now :exp exp
                                                               :name (:name e) :entity_type (type-name e)}
                                                        nonce (assoc :nonce nonce)
                                                        acr (assoc :acr acr :amr amr)))))}))

(defn token
  "Token endpoint: authorization_code (PKCE S256) and client_credentials."
  [idp {:keys [form-params] :as req}]
  (let [grant (get form-params "grant_type")
        {c :client :as auth} (client-auth idp req)
        r (cond
            (:error auth) auth
            (= grant "authorization_code") (code-grant idp form-params c)
            (= grant "client_credentials") (client-grant idp form-params c)
            :else {:error "unsupported_grant_type" :reason "unsupported_grant_type"})
        e (:entity r)
        {:keys [jti body]} (when-not (:error r) (tokens idp grant c r))]
    (log! idp req {:event "auth.token" :outcome (if (:error r) "failure" "success") :reason (:reason r)
                   :grant_type grant :client_id (or (:id c) (:client_id auth)) :entity_id (:id e)
                   :entity_type (type-name e) :roles (:roles e) :scope (:scope r) :idp (:idp r) :jti jti})
    (if-let [error (:error r)]
      (json-resp (if (= error "invalid_client") 401 400)
                 {:error error :error_description (:reason r)}
                 (when (= error "invalid_client") {"WWW-Authenticate" "Basic realm=\"token\""}))
      (json-resp 200 body))))

;; --- federation (OpenID Connect relying party)

(defn fail! [reason & [data]] (throw (ex-info reason (assoc data ::reason reason))))

(defn get-json [url]
  (let [{:keys [status body error]} @(http/request {:url url :timeout 5000 :as :text})]
    (when (or error (not= 200 status)) (fail! "discovery_failed" {:url url :status status}))
    (read-json body)))

(defn provider-meta
  "Discovery document of provider `p`, fetched once per instance; its issuer
   must be the configured one (OIDC Discovery 4.3)."
  [idp pname p]
  (or (get @(:discovery idp) pname)
      (let [d (get-json (:discovery p))]
        (when (not= (:issuer p) (:issuer d)) (fail! "discovery_issuer_mismatch" {:issuer (:issuer d)}))
        (swap! (:discovery idp) assoc pname d)
        d)))

(defn federation-start
  "Redirects the browser to provider `pname` (code + PKCE + state + nonce)."
  [idp req pname]
  (let [p (get-in idp [:providers pname])
        txn (get-in req [:params "txn"])
        t (live (:txns idp) txn)]
    (try
      (when-not p (fail! "unknown_provider"))
      (when-not t (fail! "invalid_txn"))
      (let [d (provider-meta idp pname p)
            [nonce verifier] (repeatedly random-token)
            state (put! (:federation idp) (random-token)
                        {:provider pname :txn txn :nonce nonce :verifier verifier} txn-ttl)]
        (redirect (with-query (:authorization_endpoint d)
                    {"response_type" "code" "client_id" (:client-id p) "redirect_uri" (:redirect-uri p)
                     "scope" (or (:scope p) "openid profile email") "state" state "nonce" nonce
                     "code_challenge" (s256 verifier) "code_challenge_method" "S256"})))
      (catch clojure.lang.ExceptionInfo ex
        (let [reason (or (::reason (ex-data ex)) (throw ex))]
          (log! idp req {:event "auth.federation" :outcome "failure" :provider pname :reason reason
                         :client_id (:client_id t) :external_issuer (:issuer p)})
          (error-page (case reason "unknown_provider" 404 "invalid_txn" 400 502) reason))))))

(defn external-claims
  "Verified id_token claims for authorization `code` from provider `p`:
   signature against the provider JWKS, iss, aud, exp, nonce. `ctx` (the
   callback's context) passes the simulated time on to the back channel."
  [idp pname p {:keys [nonce verifier]} code ctx]
  (let [d (provider-meta idp pname p)
        {:keys [status body error]} @(http/request {:method :post :url (:token_endpoint d)
                                                 :form-params {"grant_type" "authorization_code" "code" code
                                                               "redirect_uri" (:redirect-uri p) "code_verifier" verifier
                                                               "client_id" (:client-id p) "client_secret" (:client-secret p)}
                                                 :headers (cond-> {"Accept" "application/json"}
                                                            (:ts ctx) (assoc "X-Sim-Time" (:ts ctx)))
                                                 :timeout 5000 :as :text})
        _ (when (or error (not= 200 status)) (fail! "token_exchange_failed" {:status status}))
        id-token (or (:id_token (read-json body)) (fail! "missing_id_token"))
        claims (try
                 (jwt/verify id-token (jwt/cached-jwks (:jwks_uri d) (:kid (jwt/header id-token)))
                             {:iss (:issuer p) :aud (:client-id p)})
                 (catch Exception ex
                   (fail! "invalid_id_token" {:detail (or (some-> ex ex-data :cause name) (ex-message ex))})))]
    (cond
      (not (number? (:exp claims))) (fail! "invalid_id_token" {:detail "exp"})
      (and (coll? (:aud claims)) (next (:aud claims)) (not= (:client-id p) (:azp claims))) (fail! "invalid_id_token" {:detail "azp"})
      (not (same? nonce (:nonce claims))) (fail! "nonce_mismatch")
      (str/blank? (:sub claims)) (fail! "invalid_id_token" {:detail "sub"})
      :else claims)))

(defn linked [idp iss sub]
  (some (fn [e] (when (some #(and (= iss (:issuer %)) (= sub (:sub %))) (:federated e)) e))
        (vals @(:entities idp))))

(defn link!
  "Local HUMAN entity of the external identity (iss, sub): the one linked by
   :federated, else registered just in time with the provider's :default-roles."
  [idp req pname p {:keys [iss sub] :as claims}]
  (or (linked idp iss sub)
      (try
        (register! idp {:id (str pname ":" sub) :type :HUMAN
                        :name (or (:name claims) (:preferred_username claims) sub)
                        :roles (:default-roles p [])
                        :federated [{:provider pname :issuer iss :sub sub}]}
                   req)
        (catch clojure.lang.ExceptionInfo _
          (or (linked idp iss sub) (fail! "entity_conflict"))))))

(defn federation-callback
  "Completes a federated sign-in: code exchange, id_token checks, entity
   mapping, then the pending transaction ends with a code for the client."
  [idp req pname]
  (let [{:strs [code state error]} (:params req)
        p (get-in idp [:providers pname])
        f (take-live! (:federation idp) state)
        t (some->> (:txn f) (live (:txns idp)))
        claims (volatile! nil)
        e (volatile! nil)]
    (try
      (cond
        (nil? p) (fail! "unknown_provider")
        (not= pname (:provider f)) (fail! "invalid_state")
        (nil? t) (fail! "invalid_txn")
        error (fail! "provider_error" {:provider_error error}))
      (vreset! claims (external-claims idp pname p f code (::ctx req)))
      (vreset! e (link! idp req pname p @claims))
      (when-not (= :active (:status @e)) (fail! "disabled"))
      (let [url (or (finish! idp (:txn f) @e (:iss @claims)) (fail! "invalid_txn"))]
        (log! idp req {:event "auth.federation" :outcome "success" :provider pname :client_id (:client_id t)
                       :external_issuer (:iss @claims) :external_subject (:sub @claims)
                       :entity_id (:id @e) :entity_type (type-name @e)})
        (redirect url))
      (catch clojure.lang.ExceptionInfo ex
        (let [{::keys [reason] :as data} (ex-data ex)]
          (when-not reason (throw ex))
          (log! idp req {:event "auth.federation" :outcome "failure" :provider pname :reason reason
                         :detail (or (:detail data) (:provider_error data)) :client_id (:client_id t)
                         :external_issuer (or (:iss @claims) (:issuer p)) :external_subject (:sub @claims)
                         :entity_id (:id @e)})
          (if (live (:txns idp) (:txn f))
            (page idp (:txn f) t reason)
            (error-page (if (= reason "unknown_provider") 404 400) reason)))))))

;; --- server

(defn route [idp {:keys [request-method uri] :as req}]
  (if-let [[_ pname step] (and (= :get request-method) (re-matches #"/federation/([^/]+)/(start|callback)" uri))]
    ((if (= step "start") federation-start federation-callback) idp req (codec/url-decode pname))
    (case [request-method uri]
      [:get "/.well-known/openid-configuration"] (json-resp 200 (discovery idp))
      [:get "/jwks.json"] (json-resp 200 (jwt/jwks (:signer idp)) {"Cache-Control" "max-age=300"})
      [:get "/oauth/authorize"] (authorize idp req)
      [:get "/oauth/login"] (login-page idp req)
      [:post "/oauth/login"] (login idp req)
      [:post "/oauth/token"] (token idp req)
      (json-resp 404 {:error "not_found"}))))

(defn handler [idp]
  (wrap-params
   (fn [req]
     (let [req (assoc req ::t0 (System/nanoTime) ::ctx (ctx/context req))]
       (try
         (route idp req)
         (catch Exception ex
           (binding [*out* *err*] (println "lab.idp" (:uri req) ex))
           (json-resp 500 {:error "server_error"})))))))

(defn start!
  "IdP instance on :port. :entities and :clients are seqs (see `seed`),
   :providers {name provider-config} (see `providers`), :component defaults to
   \"idp\", :threads sets the http-kit worker pool. Returns the instance: its
   config, state atoms and :stop."
  [{:keys [port ip threads issuer component entities clients providers audience token-ttl code-ttl]}]
  (let [port (or port (config/get-in-config :idp :port))
        idp {:port port
             :issuer (or issuer (str "http://127.0.0.1:" port))
             :component (or component "idp")
             :audience (or audience (:audience config/config))
             :token-ttl (or token-ttl (:token-ttl config/config))
             :code-ttl (or code-ttl (:code-ttl config/config))
             :signer (jwt/signer)
             :providers (into {} (for [[k v] providers :when v] [(name k) v]))
             :entities (atom (by-id (map entity entities)))
             :clients (atom (by-id (map client clients)))
             :txns (atom {})
             :codes (atom {})
             :federation (atom {})
             :discovery (atom {})}
        srv (server/run-server (handler idp) (cond-> {:ip (or ip (config/bind)) :port port :legacy-return-value? false}
                                               threads (assoc :thread threads)))]
    (assoc idp :server srv :stop #(some-> (server/server-stop! srv {:timeout 100}) deref))))
