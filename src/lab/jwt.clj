(ns lab.jwt
  "RS256 tokens and JWKS: the identity provider signs, everyone else verifies
   against the published key set."
  (:require
   [buddy.core.keys :as keys]
   [buddy.sign.jws :as jws]
   [buddy.sign.jwt :as jwt]
   [jsonista.core :as json])
  (:import
   (java.net URI)
   (java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers)
   (java.security KeyPairGenerator)
   (java.util UUID)))

(defn signer
  "Fresh RSA-2048 key pair with a key id."
  []
  (let [g (doto (KeyPairGenerator/getInstance "RSA") (.initialize 2048))
        kp (.generateKeyPair g)]
    {:kid (subs (str (UUID/randomUUID)) 0 8)
     :private (.getPrivate kp)
     :public (.getPublic kp)}))

(defn jwks
  [& signers]
  {:keys (vec (for [{:keys [kid public]} signers]
                (assoc (keys/public-key->jwk public) :kid kid :alg "RS256" :use "sig")))})

(defn sign [{:keys [kid private]} claims]
  (jwt/sign claims private {:alg :rs256 :header {:kid kid}}))

(defn header [token] (jws/decode-header token))

(defn verify
  "Claims of `token` if its signature matches a key in `jwks` and it is valid
   now (exp, nbf) for `opts` (:iss, :aud); throws otherwise."
  [token jwks opts]
  (let [{:keys [kid]} (header token)
        jwk (or (some #(when (= kid (:kid %)) %) (:keys jwks))
                (throw (ex-info "Unknown key id" {:type :validation :cause :kid :kid kid})))]
    (jwt/unsign token (keys/jwk->public-key jwk) (merge {:alg :rs256} opts))))

(def http (delay (HttpClient/newHttpClient)))

(defn fetch-jwks
  [url]
  (let [resp (.send ^HttpClient @http (.build (HttpRequest/newBuilder (URI/create url))) (HttpResponse$BodyHandlers/ofString))]
    (json/read-value (.body resp) json/keyword-keys-object-mapper)))

(defonce cache (atom {}))

(defn cached-jwks
  "JWKS from `url`, fetched once and again when a token names an unknown key id."
  ([url] (cached-jwks url nil))
  ([url kid]
   (let [ks (get @cache url)]
     (if (and ks (or (nil? kid) (some #(= kid (:kid %)) (:keys ks))))
       ks
       (get (swap! cache assoc url (fetch-jwks url)) url)))))
