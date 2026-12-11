(ns lab.gateway
  "Policy enforcement point in front of the test service: each /api request
   needs a Bearer token and a decision before it is forwarded. CHALLENGE is
   answered as an RFC 9470 step-up. A path the service could resolve to another
   resource than the one decided on is rejected before any of that.

   Proactive mode: the engine decides (in-process or over HTTP). When it does
   not answer in :timeout-ms, answers with something that is not a decision, or
   says it is degraded, the gateway switches to passive mode (lab.meta-security):
   the token is verified here and the request is allowed only if the last copy of
   the engine's rules grants the roles that method and path and no attribute read is
   labelled above the passive threshold; there is no CHALLENGE. The attributes the
   decision allows go to the service in X-Fields, which answers with only those.
   A probe asks the engine's /health every :probe-ms and switches back after the
   first good answer. Every decision, and every switch, is written to the decision
   log before the request is forwarded or refused."
  (:require
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.dal :as dal]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.jwt :as jwt]
   [lab.meta-security :as ms]
   [org.httpkit.client :as client]
   [org.httpkit.server :as http])
  (:import
   (java.io InputStream)))

(defn bearer [req]
  (some->> (ctx/header req "authorization") (re-matches #"(?i)Bearer\s+(\S+)\s*") second))

(defn- respond [status headers body]
  {:status status
   :headers (merge {"Content-Type" "application/json"} headers)
   :body (json/write-value-as-string body)})

(defn mode [gw] (:mode @(:state gw)))

(defn ask
  "Engine decision for `token` in `context`: in-process when the gateway has an :engine, else POST <engine-url>/decide.
   Throws when the engine does not answer (ex-data :status, :invalid when the body is not JSON)."
  [{:keys [engine engine-url timeout-ms]} token context]
  (if engine
    (engine/decision engine token context)
    (let [{:keys [status body error]} @(client/request {:method :post
                                                        :url (str engine-url "/decide")
                                                        :headers {"Content-Type" "application/json"}
                                                        :body (json/write-value-as-string {:token token :context context})
                                                        :as :text
                                                        :timeout (or timeout-ms 2000)})]
      (if (or error (not (#{200 401} status)))
        (throw (ex-info "Engine unavailable" {:status status} error))
        (try (json/read-value body json/keyword-keys-object-mapper)
             (catch Exception e (throw (ex-info "Engine answer is not JSON" {:status status :invalid true} e))))))))

(defn forward
  "Upstream response to `req`, sent on behalf of `entity-id`."
  [upstream req {:keys [request_id ts]} entity-id fields]
  (let [{:keys [status headers body error]}
        @(client/request {:method (:request-method req)
                          :url (cond-> (str upstream (:uri req)) (:query-string req) (str "?" (:query-string req)))
                          :headers (merge (select-keys (:headers req) ["content-type" "accept" "user-agent"])
                                          {"x-entity-id" (str entity-id) "x-request-id" request_id "x-sim-time" ts}
                                          (when fields {"x-fields" (str/join "," fields)}))
                          :body (some-> ^InputStream (:body req) .readAllBytes)
                          :as :byte-array
                          :timeout 10000})]
    (if error
      (respond 502 {"X-Request-Id" request_id} {:error "bad_gateway"})
      {:status status
       :headers (cond-> {"X-Request-Id" request_id}
                  (:content-type headers) (assoc "Content-Type" (:content-type headers))
                  (:x-entity-id headers) (assoc "X-Entity-Id" (:x-entity-id headers)))
       :body body})))

(defn unsafe-path?
  "True for a path with a dot segment (/./, /../, a trailing /. or /..), an
   empty segment (//) or a percent-encoded '.', '/' or '\\': the engine
   checks the path as written, the service might resolve it to another one."
  [path]
  (boolean (or (str/includes? path "//")
               (re-find #"(?i)%(2e|2f|5c)" path)
               (some #{"." ".."} (str/split path #"/")))))

(defn- unauthorized [error]
  (respond 401 {"WWW-Authenticate" (cond-> "Bearer" error (str " error=\"" error "\""))}
           {:error (or error "unauthorized")}))

(defn- step-up [reasons]
  (let [description (str "Step-up authentication required: " (str/join ", " (distinct (map :rule reasons))))]
    (respond 401 {"WWW-Authenticate" (str "Bearer error=\"insufficient_user_authentication\", error_description=\""
                                          description "\", acr_values=\"2\"")}
             {:error "insufficient_user_authentication" :error_description description :reasons reasons})))

;; --- Meta-Security: mode, rules copy, decision log

(defn- switch!
  "Changes the mode (once; a repeat is ignored), logs meta.mode_changed and writes the switch to the decision log."
  [{:keys [state decision-log]} to reason ts]
  (let [ts (or ts (events/now))
        [old new] (swap-vals! state #(if (= to (:mode %)) % (assoc % :mode to :since ts)))]
    (when (not= (:mode old) (:mode new))
      (let [change {:from (name (:mode old)) :to (name to) :reason (str reason)}]
        (ms/append! decision-log (merge {:kind "mode_change" :ts ts} change))
        (events/log! (merge {:event "meta.mode_changed" :component "gateway" :ts ts} change))))))

(defn- refresh-copy!
  "Takes the engine's confirmed rules as the copy the passive layer uses (and, over HTTP, warms the key cache)."
  [{:keys [engine engine-url state timeout-ms jwks-url]}]
  (try
    (let [rules (if engine
                  @(:rules engine)
                  (let [{:keys [status body error]} @(client/request {:url (str engine-url "/rules") :as :text :timeout (or timeout-ms 2000)})]
                    (when (and (nil? error) (= 200 status)) (json/read-value body json/keyword-keys-object-mapper))))]
      (when rules (swap! state assoc :copy (ms/rules-copy rules)))
      (when-not engine (jwt/cached-jwks jwks-url)))
    (catch Exception _ nil)))

(defn- sync-copy!
  "Renews the copy when the engine decided under a newer rules version."
  [{:keys [engine state] :as gw} d]
  (when (not= (:rules_version d) (:version (:copy @state)))
    (if engine (refresh-copy! gw) (future (refresh-copy! gw)))))

(defn- healthy?
  "Whether the engine answers /health and does not report itself degraded."
  [{:keys [engine engine-url timeout-ms]}]
  (try
    (if engine
      (not (engine/degraded? engine))
      (let [{:keys [status body error]} @(client/request {:url (str engine-url "/health") :as :text :timeout (or timeout-ms 2000)})]
        (boolean (and (nil? error) (= 200 status)
                      (let [h (json/read-value body json/keyword-keys-object-mapper)]
                        (and (= "ok" (:status h)) (not (:degraded h))))))))
    (catch Exception _ false)))

(defn- start-probe!
  "Background check of the engine while the gateway is passive; returns the function that stops it."
  [{:keys [state probe-ms] :as gw}]
  (let [running (atom true)
        f (future
            (try
              (while @running
                (Thread/sleep (long probe-ms))
                (when (and @running (= :passive (:mode @state)) (healthy? gw))
                  (refresh-copy! gw)
                  (switch! gw :proactive "engine_responded" nil)))
              (catch InterruptedException _ nil)))]
    #(do (reset! running false) (future-cancel f))))

(defn- valid-decision? [d]
  (and (map? d) (contains? #{"ALLOW" "CHALLENGE" "DENY"} (:decision d)) (sequential? (:reasons d))))

(defn- engine-decision
  "[:ok decision], or [:fail reason] when the engine did not answer with a usable decision."
  [gw token context]
  (try
    (let [d (ask gw token context)]
      (cond (not (valid-decision? d)) [:fail "invalid_response"]
            (:degraded d) [:fail "engine_degraded"]
            :else [:ok d]))
    (catch Exception e
      (let [{:keys [status invalid]} (ex-data e)]
        [:fail (cond invalid "invalid_response" status (str "status_" status) :else "no_response")]))))

(defn- passive
  "Decision of the passive layer; without a rules copy it refuses everything."
  [{:keys [state verify]} token context]
  (if-let [copy (:copy @state)]
    (let [[claims err] (try [(verify token)] (catch Exception e [nil (or (ex-message e) (str e))]))]
      (if claims
        (ms/passive-decision copy claims (:method context) (:resource context) (:fields context))
        {:decision "DENY" :error "invalid_token" :confidence 1.0 :mode "passive"
         :reasons [{:rule "invalid-token" :attribute "token" :expected "valid signature, iss, aud, exp" :actual err}]}))
    {:decision "DENY" :error "engine_unavailable" :confidence 1.0 :mode "passive"
     :reasons [{:rule "no-rules-copy" :attribute "rules" :expected "confirmed copy of the rules" :actual nil}]}))

(defn- decide
  "Decision for `token` in the current mode; a failing engine switches the gateway to passive and this request is decided there."
  [gw token context]
  (if (= :passive (mode gw))
    (passive gw token context)
    (let [[tag x] (engine-decision gw token context)]
      (if (= :ok tag)
        (do (sync-copy! gw x) (assoc x :mode "proactive"))
        (do (switch! gw :passive x (:ts context))
            (passive gw token context))))))

(defn- record!
  "Writes the decision `d` (an engine or passive decision, or {:decision :decided_by :reasons} of the gateway itself)."
  [{:keys [decision-log] :as gw} context d]
  (ms/append! decision-log
              {:kind "decision" :ts (:ts context) :request_id (:request_id context)
               :method (:method context) :resource (:resource context)
               :mode (or (:mode d) (name (mode gw)))
               :decided_by (or (:decided_by d) (if (= "passive" (:mode d)) "passive" "engine"))
               :decision (:decision d) :entity_id (:entity_id d) :entity_type (:entity_type d)
               :reasons (mapv :rule (:reasons d)) :rules_version (:rules_version d) :labels (:labels d)}))

;; --- requests

(defn- enforce
  "[response log-keys] for one /api request."
  [{:keys [upstream] :as gw} req context]
  (if-let [token (bearer req)]
    (let [t0 (System/nanoTime)
          d (decide gw token context)
          logged (merge (select-keys d [:entity_id :entity_type :client_id :jti :confidence :risk :reasons :mode :permission :fields :labels])
                        {:decision (:decision d) :decision_ms (engine/ms t0)})]
      (record! gw context d)
      (cond
        (= "invalid_token" (:error d))
        [(unauthorized "invalid_token") (assoc logged :outcome "unauthorized" :reason "invalid_token")]

        (= "engine_unavailable" (:error d))
        [(respond 503 {} {:error "engine_unavailable"}) (assoc logged :outcome "denied" :reason "engine_unavailable")]

        (= "ALLOW" (:decision d))
        (let [t1 (System/nanoTime)
              resp (forward upstream req context (:entity_id d) (:fields d))]
          [resp (assoc logged :outcome "forwarded" :upstream_ms (engine/ms t1))])

        (= "CHALLENGE" (:decision d))
        [(step-up (:reasons d)) (assoc logged :outcome "challenged")]

        :else
        [(respond 403 {} (cond-> {:error "access_denied" :decision "DENY" :reasons (:reasons d)}
                           (= "passive" (:mode d)) (assoc :mode "passive")))
         (assoc logged :outcome "denied")]))
    (do (record! gw context {:decision "DENY" :decided_by "gateway" :reasons [{:rule "missing-token"}]})
        [(unauthorized nil) {:outcome "unauthorized" :reason "missing_token"}])))

(defn status
  "What the gateway reports about itself: its mode, since when, and the version of the rules copy."
  [gw]
  (let [{:keys [mode since copy]} @(:state gw)]
    {:status "ok" :mode (name mode) :since since :rules_version (:version copy) :decisions (:seq @(:state (:decision-log gw)))}))

(defn handler
  [gw]
  (fn [{:keys [uri request-method] :as req}]
    (if-not (or (unsafe-path? uri) (str/starts-with? uri "/api/"))
      (if (and (= :get request-method) (= "/gateway/status" uri))
        (respond 200 {} (status gw))
        (respond 404 {} {:error "not_found"}))
      (let [t0 (System/nanoTime)
            context (cond-> (assoc (ctx/context req)
                                   :resource uri
                                   :method (str/upper-case (name (:request-method req))))
                      (dal/fields-param (:query-string req)) (assoc :fields (dal/fields-param (:query-string req))))
            [resp logged] (if (unsafe-path? uri)
                            (do (record! gw context {:decision "DENY" :decided_by "gateway" :reasons [{:rule "invalid-path"}]})
                                [(respond 400 {} {:error "invalid_path"}) {:outcome "denied" :reason "invalid_path"}])
                            (enforce gw req context))]
        (events/log! (merge {:mode (name (mode gw))} context logged
                            {:event "gateway.request" :component "gateway"
                             :status (:status resp) :latency_ms (engine/ms t0)}))
        (assoc-in resp [:headers "X-Request-Id"] (:request_id context))))))

(defn- verifier
  "Fn token -> claims for the passive layer: the engine's own check in-process, else against the IdP's key set."
  [{:keys [engine jwks-url issuer audience]}]
  (if engine
    #(engine/verify engine %)
    (let [o {:jwks-url (or jwks-url (str (config/url :idp) "/jwks.json"))
             :issuer (or issuer (config/get-in-config :idp :issuer))
             :audience (or audience (config/get-in-config :audience))}]
      #(engine/verify {:opts o} %))))

(defn start!
  "Gateway instance on :port (default from lab.config) in front of :upstream
   (default the service URL). The engine is :engine (in-process instance) or
   :engine-url (default the engine URL). Meta-Security options: :timeout-ms
   (engine answer, default 2000), :probe-ms (default 1000), :decision-log (see
   lab.meta-security/open-log, default in memory), :jwks-url :issuer :audience
   (for the passive layer's token check over HTTP; default the lab IdP)."
  [{:keys [port ip engine engine-url upstream timeout-ms probe-ms decision-log jwks-url] :as opts}]
  (let [gw (assoc opts
                  :port (or port (config/get-in-config :gateway :port))
                  :upstream (or upstream (config/url :service))
                  :engine-url (when-not engine (or engine-url (config/url :engine)))
                  :jwks-url (or jwks-url (str (config/url :idp) "/jwks.json"))
                  :timeout-ms (or timeout-ms 2000)
                  :probe-ms (or probe-ms 1000)
                  :state (atom {:mode :proactive :since nil :copy nil})
                  :decision-log (or decision-log (ms/open-log nil))
                  :verify (verifier opts))
        _ (refresh-copy! gw)
        stop-probe (start-probe! gw)
        stop (http/run-server (handler gw) {:ip (or ip (config/bind)) :port (:port gw)})]
    (assoc gw :stop #(do (stop-probe) (stop :timeout 100)))))
