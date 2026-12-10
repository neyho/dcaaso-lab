(ns lab.gateway
  "Policy enforcement point in front of the test service: each /api request
   needs a Bearer token and an engine decision (in-process or over HTTP)
   before it is forwarded. CHALLENGE is answered as an RFC 9470 step-up. A
   path the service could resolve to another resource than the one decided on
   is rejected before any of that."
  (:require
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.engine :as engine]
   [lab.events :as events]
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

(defn ask
  "Engine decision for `token` in `context`: in-process when the gateway has an :engine, else POST <engine-url>/decide."
  [{:keys [engine engine-url]} token context]
  (if engine
    (engine/decision engine token context)
    (let [{:keys [status body error]} @(client/request {:method :post
                                                        :url (str engine-url "/decide")
                                                        :headers {"Content-Type" "application/json"}
                                                        :body (json/write-value-as-string {:token token :context context})
                                                        :as :text
                                                        :timeout 5000})]
      (if (or error (not (#{200 401} status)))
        (throw (ex-info "Engine unavailable" {:status status} error))
        (json/read-value body json/keyword-keys-object-mapper)))))

(defn forward
  "Upstream response to `req`, sent on behalf of `entity-id`."
  [upstream req {:keys [request_id ts]} entity-id]
  (let [{:keys [status headers body error]}
        @(client/request {:method (:request-method req)
                          :url (cond-> (str upstream (:uri req)) (:query-string req) (str "?" (:query-string req)))
                          :headers (merge (select-keys (:headers req) ["content-type" "accept" "user-agent"])
                                          {"x-entity-id" (str entity-id) "x-request-id" request_id "x-sim-time" ts})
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
                                          description "\", acr_values=\"mfa\"")}
             {:error "insufficient_user_authentication" :error_description description :reasons reasons})))

(defn- enforce
  "[response log-keys] for one /api request."
  [{:keys [upstream] :as gw} req context]
  (if-let [token (bearer req)]
    (let [t0 (System/nanoTime)
          d (try (ask gw token context)
                 (catch Exception e
                   {:decision "DENY" :error "engine_unavailable"
                    :reasons [{:rule "engine-unavailable" :attribute "engine" :expected "decision" :actual (ex-message e)}]}))
          logged (merge (select-keys d [:entity_id :entity_type :client_id :jti :confidence :risk :reasons])
                        {:decision (:decision d) :decision_ms (engine/ms t0)})]
      (cond
        (= "invalid_token" (:error d))
        [(unauthorized "invalid_token") (assoc logged :outcome "unauthorized" :reason "invalid_token")]

        (= "engine_unavailable" (:error d))
        [(respond 503 {} {:error "engine_unavailable"}) (assoc logged :outcome "denied" :reason "engine_unavailable")]

        (= "ALLOW" (:decision d))
        (let [t1 (System/nanoTime)
              resp (forward upstream req context (:entity_id d))]
          [resp (assoc logged :outcome "forwarded" :upstream_ms (engine/ms t1))])

        (= "CHALLENGE" (:decision d))
        [(step-up (:reasons d)) (assoc logged :outcome "challenged")]

        :else
        [(respond 403 {} {:error "access_denied" :decision "DENY" :reasons (:reasons d)}) (assoc logged :outcome "denied")]))
    [(unauthorized nil) {:outcome "unauthorized" :reason "missing_token"}]))

(defn handler
  [gw]
  (fn [{:keys [uri] :as req}]
    (if-not (or (unsafe-path? uri) (str/starts-with? uri "/api/"))
      (respond 404 {} {:error "not_found"})
      (let [t0 (System/nanoTime)
            context (assoc (ctx/context req)
                           :resource uri
                           :method (str/upper-case (name (:request-method req))))
            [resp logged] (if (unsafe-path? uri)
                            [(respond 400 {} {:error "invalid_path"}) {:outcome "denied" :reason "invalid_path"}]
                            (enforce gw req context))]
        (events/log! (merge context logged {:event "gateway.request" :component "gateway"
                                            :status (:status resp) :latency_ms (engine/ms t0)}))
        (assoc-in resp [:headers "X-Request-Id"] (:request_id context))))))

(defn start!
  "Gateway instance on :port (default from lab.config) in front of :upstream
   (default the service URL). The engine is :engine (in-process instance) or
   :engine-url (default the engine URL)."
  [{:keys [port ip engine engine-url upstream] :as opts}]
  (let [gw (assoc opts
                  :port (or port (config/get-in-config :gateway :port))
                  :upstream (or upstream (config/url :service))
                  :engine-url (when-not engine (or engine-url (config/url :engine))))
        stop (http/run-server (handler gw) {:ip (or ip "127.0.0.1") :port (:port gw)})]
    (assoc gw :stop #(stop :timeout 100))))
