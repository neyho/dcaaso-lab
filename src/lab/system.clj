(ns lab.system
  "The whole lab on one machine: the partner's IdP (external OIDC provider),
   the lab IdP federating to it (and to Entra ID when configured), the
   decision engine, the test service, and the gateway asking the engine over
   HTTP."
  (:require
   [lab.config :as config]
   [lab.engine :as engine]
   [lab.gateway :as gateway]
   [lab.idp :as idp]
   [lab.service :as service]))

(def components [:external :idp :engine :service :gateway])

(defn default-ports [] (into {} (for [k components] [k (config/get-in-config k :port)])))

(defn base [port] (str "http://127.0.0.1:" port))

(defn start!
  "Starts every component, in dependency order. :ports overrides the lab.config
   ports; :rules and :risk-fn go to the engine; :decision-log and :gateway
   (more gateway options, e.g. :timeout-ms) go to the gateway. Returns {:ports :urls
   <component instance>... :stop}. A component that fails to start stops the
   ones already running."
  [{:keys [ports rules risk-fn decision-log gateway]}]
  (let [ports (merge (default-ports) ports)
        urls (update-vals ports base)
        starts {:external #(idp/start! (merge (idp/external-seed [(str (:idp urls) "/federation/external/callback")])
                                              {:port (:external ports) :component "external-idp"}))
                :idp #(idp/start! (merge (idp/seed)
                                         {:port (:idp ports) :providers (idp/providers (:external urls) (:idp urls))}))
                :engine #(engine/start! {:port (:engine ports) :rules rules :risk-fn risk-fn
                                         :issuer (:idp urls) :jwks-url (str (:idp urls) "/jwks.json")})
                :service #(service/start! {:port (:service ports)})
                :gateway #(gateway/start! (merge {:port (:gateway ports) :upstream (:service urls) :engine-url (:engine urls)
                                                 :jwks-url (str (:idp urls) "/jwks.json") :issuer (:idp urls)
                                                 :decision-log decision-log}
                                                gateway))}
        stop-all (fn [system] (doseq [k (reverse components)] (some-> (get-in system [k :stop]) (apply []))))
        system (reduce (fn [system k]
                         (try
                           (assoc system k ((starts k)))
                           (catch Exception e
                             (stop-all system)
                             (throw (ex-info (str "Could not start " (name k)) {:component k :port (ports k)} e)))))
                       {:ports ports :urls urls}
                       components)]
    (assoc system :stop #(stop-all system))))

(defn stop! [system] ((:stop system)))
