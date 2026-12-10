(ns lab.ctx
  "Context of an HTTP request as the lab components record it. Requests from a
   trusted proxy (lab.config/trusted-proxies, by default loopback) come through
   the simulator, which acts as the proxy: their X-Forwarded-For, X-Request-Id
   and X-Sim-Time headers are taken as given."
  (:require
   [clojure.string :as str]
   [lab.config :as config]
   [lab.geo :as geo])
  (:import
   (java.net InetAddress)
   (java.time Instant)
   (java.util UUID)))

(defn- literal-address
  "Bytes of an IPv4 or IPv6 literal, nil for anything else (a host name is never resolved here)."
  [s]
  (when (and (string? s) (re-matches #"[0-9a-fA-F:.]+" s))
    (try (.getAddress (InetAddress/getByName s)) (catch Exception _ nil))))

(defn cidr
  "Fn address -> boolean: whether the address lies in `spec`, an address or a CIDR range (10.0.0.0/8, ::1)."
  [spec]
  (let [[addr bits] (str/split spec #"/")
        net (or (literal-address addr) (throw (ex-info "Not an address or CIDR range" {:spec spec})))
        n (if bits (parse-long bits) (* 8 (alength ^bytes net)))]
    (fn [peer]
      (let [^bytes a (literal-address peer)]
        (boolean
         (and a (= (alength a) (alength ^bytes net))
              (let [full (quot n 8) rest-bits (mod n 8)]
                (and (every? #(= (aget a %) (aget ^bytes net %)) (range full))
                     (or (zero? rest-bits)
                         (let [mask (bit-and 0xff (bit-shift-left 0xff (- 8 rest-bits)))]
                           (= (bit-and (aget a full) mask) (bit-and (aget ^bytes net full) mask))))))))))))

(defonce ^{:doc "Whether a socket peer address is one of the trusted proxies."} trusted-peer?
  (let [ms (mapv cidr (config/trusted-proxies))]
    (fn [addr] (boolean (some #(% addr) ms)))))

(defn header [req h] (get-in req [:headers h]))

(defn socket-peer
  "`req` with :remote-addr set to the socket peer. http-kit puts the
   X-Forwarded-For address there, which would hide (or fake) the trusted
   loopback proxy."
  [req]
  (if-let [addr (some->> (:async-channel req) str (re-find #"<->[^/]*/\[?([^\]]+?)\]?:\d+$") second)]
    (assoc req :remote-addr addr)
    req))

(defn trusted? [req] (trusted-peer? (:remote-addr req)))

(defn client-ip
  [req]
  (let [xff (header req "x-forwarded-for")]
    (if (and xff (trusted? req))
      (str/trim (first (str/split xff #",")))
      (:remote-addr req))))

(defn device
  "Device family from a user agent: browser/OS for browsers, product name for programs."
  [ua]
  (when-not (str/blank? ua)
    (if (str/starts-with? ua "Mozilla/")
      (let [browser (cond
                      (str/includes? ua "Edg/") "Edge"
                      (str/includes? ua "Firefox/") "Firefox"
                      (str/includes? ua "Chrome/") "Chrome"
                      (str/includes? ua "Safari/") "Safari"
                      :else "Browser")
            os (cond
                 (str/includes? ua "iPhone") "iOS"
                 (str/includes? ua "Android") "Android"
                 (str/includes? ua "Windows") "Windows"
                 (str/includes? ua "Mac OS X") "macOS"
                 (str/includes? ua "Linux") "Linux"
                 :else "other")]
        (str browser "/" os))
      (first (str/split ua #"[/ ]")))))

(defn sim-time
  "X-Sim-Time of a trusted request, else wall-clock time (ISO-8601)."
  [req]
  (or (when (trusted? req)
        (let [t (header req "x-sim-time")]
          (when (and t (try (Instant/parse t) true (catch Exception _ false))) t)))
      (str (Instant/now))))

(defn request-id
  [req]
  (or (when (trusted? req) (header req "x-request-id"))
      (str (UUID/randomUUID))))

(defn context
  "Keys every event of this request carries."
  [req]
  (let [req (socket-peer req)
        ip (client-ip req)
        ua (header req "user-agent")
        {:keys [site country]} (geo/locate ip)]
    {:ts (sim-time req)
     :request_id (request-id req)
     :ip ip
     :user_agent ua
     :device (device ua)
     :site site
     :country country}))
