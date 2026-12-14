# DCAASO laboratorij: detalji

Istraživački prototipovi Aktivnosti 1 projekta DCAASO: 1.2 (upravljanje identitetima), 1.3 (kontekstualne
odluke o pristupu), 1.4 (detekcija anomalija sa simuliranim podacima o prijetnjama), 1.5 (stub moduli:
Data Access & Labeling, Integration Gateway, Meta-Security, UI & Communication), 1.6 (laboratorij u
kontejnerima: konfiguracija iz okruženja, jedna slika, Docker Compose, Kubernetes, CI) i 1.7 (iterativno
testiranje: verzija 1 je laboratorij u jednom procesu iz 1.2–1.4, verzija 2 isti sustav kao zasebne
komponente s detekcijom uživo, obavijestima i nadzornom pločom). To su tanki programi u Clojureu koji rade
na jednom računalu i daju mjerljive rezultate. Nisu proizvod: bez ojačavanja, samo sintetički podaci.

## Arhitektura

```
  lab.sim: odigrava plan sjednica (data/plan-<run>.ndjson, kopija iz paketa podataka A1)
  osoba, strojeva, partnera i napadača kroz pouzdani lokalni proxy
  (X-Forwarded-For, User-Agent, X-Sim-Time, X-Request-Id)
         |                                      |
         | auth code + PKCE,                    | GET /api/* + Bearer token
         | client_credentials                   v
         v                              +----------------+  ALLOW: proslijedi +----------------+
  +----------------+                    | gateway  :8103 |------------------->| service  :8104 |
  | lab IdP  :8101 |                    | provedba       |                    | testni API     |
  | 1.2            |                    +----------------+                    +----------------+
  | HUMAN,AI_AGENT,|                            |  POST /decide (ili u istom procesu)
  | MICROSERVICE   |      /jwks.json            v  CHALLENGE: 401 step-up (RFC 9470), DENY: 403
  |                |------------------> +----------------+
  +----------------+                    | engine   :8102 |  rules.edn: uloge -> dozvole,
     |        ^                         | 1.3            |  profili konteksta (sat, zemlja, lokacija,
     | OIDC   |                         +----------------+  uređaj); naučene profile engine predlaže,
     v        |                                             potvrđuju se preko njegovog API-ja
  +----------------+
  | vanjski IdP    |  drugi laboratorijski IdP (partnerov);
  | :8105          |  Microsoft Entra ID kad je konfiguriran
  +----------------+

  svaka komponenta --> lab.events --> runs/<id>/events.ndjson
                                         |
                                         v
         lab.features (redovi u toku) --> lab.anomaly (Isolation Forest, 1.4)
           --> lab.ti (podskup ATT&CK v19.2 + simulirani feed) --> anomaly.finding
```

### Režimi gatewaya (1.5)

U proaktivnom režimu engine odlučuje o svakom zahtjevu (preko HTTP-a ili u istom procesu). Gateway prelazi u
pasivni režim kad engine ne odgovori unutar `:timeout-ms` (zadano 2000 ms), odgovori nečim što nije odluka ili
javi da radi degradirano (`GET /health`). U pasivnom režimu gateway sam provjerava token i odlučuje iz zadnje
kopije pravila enginea (`lab.meta-security`): ALLOW samo kad uloge iz tokena dopuštaju metodu i putanju i nijedan
čitani atribut nema oznaku iznad `:passive-max` (`pii`), inače DENY, nikad CHALLENGE; bez kopije odbija sve (503
`engine_unavailable`). Provjera pita `/health` svakih `:probe-ms` i vraća gateway u proaktivni režim nakon prvog
dobrog odgovora. Svaka odluka i svaka promjena režima upisuje se u dnevnik odluka (`decisions.ndjson`) prije nego
što se zahtjev proslijedi ili odbije; svaki redak nosi SHA-256 prethodnog retka, pa
`lab.meta-security/verify-chain` nalazi promijenjen, uklonjen ili premješten redak. `GET /gateway/status`
pokazuje režim.

### Kontejneri (1.6) i druga verzija sustava (1.7)

```
  sim (odigrava plan) --> gateway --> service       svaka komponenta je proces iste slike
                              |  ^                    (lab.main <komponenta>), konfiguriran varijablama LAB_*
                     decide   v  |  /health
  external, idp, engine   dnevnik odluka     svaka piše runs/<id>/events-<komponenta>.ndjson na jedan volumen
                                             (lab.events/read-dir ih spaja redom kojim su se dogodili)
                                                   |
  detector: čita spojene događaje kako nastaju, uči kad počnu testni dani,
            zapisuje anomaly.finding s reaction_ms; notify piše notifications.ndjson (+ webhook po želji)
  ui: nadzorna ploča :8107 (režim, obavijesti, prijedlozi za prihvaćanje/odbijanje, zadnje odluke s pravilom i tehnikom)
```

## Namespaceovi

| namespace | dio | što je |
|---|---|---|
| `lab.config` | zajedničko | portovi, URL-ovi, adresa vezanja, issuer, audience, trajanje tokena i koda, mapa izvođenja; iz zadanih vrijednosti ili okruženja `LAB_*` (popis u docstringu); `(entra)` čita varijable za Entra ID |
| `lab.events` | zajedničko | dnevnik događaja: u memoriji te `runs/<id>/events.ndjson` za vrijeme izvođenja; u kontejnerima jedna datoteka po procesu (`events-<komponenta>.ndjson`), koje `read-dir` spaja redom kojim su se događaji dogodili (`:ts`, zatim `:logged`, stvarno vrijeme zapisa) |
| `lab.ctx` | zajedničko | kontekst zahtjeva (simulirano vrijeme, identifikator zahtjeva, IP, uređaj, lokacija, zemlja); pouzdani proxyji su loopback ili CIDR rasponi iz `LAB_TRUSTED_PROXIES` |
| `lab.geo` | zajedničko | simulirane lokacije, svaka s vlastitim /16 iz 100.64.0.0/10 |
| `lab.jwt` | zajedničko | potpis RS256, JWKS, provjera, priručna memorija JWKS-a |
| `lab.cast` | zajedničko | populacija iz `data/population.csv` (A1-DS-IAM-01): 32 osobe, svc-01 (MICROSERVICE), agt-01 (AI_AGENT), 4 vanjska korisnika; web klijent; vjerodajnice i ključevi drugog faktora izvedeni iz identifikatora |
| `lab.idp` | 1.2 | pružatelj identiteta: jedan registar za tri tipa identiteta, authorization code + PKCE, client credentials, OIDC federacija (drugi laboratorijski IdP, Entra ID), registracija pri prvoj prijavi; drugi faktor (TOTP, RFC 6238) kad zahtjev za autorizaciju ima `acr_values=2`: tokeni tada nose `acr` `2` i `amr` `pwd`, `otp` (prijava lozinkom: `acr` `1`, `amr` `pwd`) |
| `lab.engine` | 1.3 | čista funkcija `decide` (pristup, profil konteksta, rizik), HTTP `/decide` i `/health`, prijedlog, potvrda i odbijanje profila (preko HTTP-a u X-Sim-Time pouzdanog pozivatelja; odbijeni prijedlog ne može se potvrditi); CHALLENGE se zadovoljava tokenom s `acr` `2` (ALLOW s razlozima i pravilom `step-up`), DENY ne; čitane atribute procjenjuje `lab.dal` |
| `lab.dal` | 1.5 | Data Access & Labeling (stub): model podataka u `rules.edn` (`:model`: atributi s oznakama osjetljivosti i zabranama čitanja po ulozi, zadani atributi svake putanje); atribut vrijedi kao njegova najviša oznaka, atribut bez oznake kao najviša oznaka; oznaka traži razinu dokaza identiteta (`acr`), a ako je nema, CHALLENGE; zabranjeni atributi se izostavljaju; servis vraća samo atribute koje odluka dopušta (`X-Fields`); `?fields=a,b` traži druge |
| `lab.gateway` | 1.3 | točka provedbe ispred servisa; engine u istom procesu ili preko HTTP-a; putanja s točkastim ili praznim segmentom ili kodiranim `.`, `/` ili `\` dobiva 400 `invalid_path` prije provjere tokena i dozvola (zapisano kao `denied`/`invalid_path`, nikad proslijeđeno); proaktivni i pasivni režim, dnevnik odluka (1.5) |
| `lab.service` | 1.3 | testni API sa statičnim sintetičkim podacima, bez sigurnosne logike; vraća samo atribute iz `X-Fields` (zadano: zadani atributi putanje) |
| `lab.forest` | 1.4 | Isolation Forest (Liu, Ting, Zhou 2008), deterministički za seed; `:constant-split` `:both` (zadano: konstantan atribut izolira svaku drugu vrijednost) ili `:one-sided` (kao u članku: samo manje vrijednosti) |
| `lab.features` | 1.4 | redovi značajki u toku (odstupanje sata, nova zemlja/lokacija/uređaj, neuspjesi, računi po adresi, token iz drugog konteksta, učestalost) |
| `lab.anomaly` | 1.4 | učenje bez oznaka i prag, ocjena s doprinosom po značajki, nalazi, evaluacija |
| `lab.ti` | 1.4 | podskup ATT&CK v19.2 (`resources/lab/attack.edn`) i simulirani feed indikatora (`ti-feed.edn`); imenuje tehniku nalaza |
| `lab.system` | integracija | pokreće vanjski IdP, laboratorijski IdP, engine, servis i gateway redom ovisnosti |
| `lab.sim` | integracija | odigrava `data/plan-<run>.ndjson` (kopija plana iz paketa podataka A1, generiran iz seeda prije izvođenja): radni dani na simuliranom kalendaru s bezopasnim šumom i tri napada s poznatim ishodom (scenarij, tehnika, varijanta): password spray (T1110.003), zlouporaba valjanog računa (T1078), ponovna upotreba tokena (T1550.001/T1528). Simulator sam ništa ne izvlači slučajno. Profili napada generatora (`--attacks`): `:foreign` (zadano; Lagos, Hanoi, adresa izvan svih lokacija, skripta ili tuđi preglednik, noć ili kasna večer) i `:in-context` (spray sa zagrebačke adrese s uobičajenim preglednikom u radno vrijeme; zlouporaba iz raspona žrtvine matične lokacije s žrtvinim preglednikom u radno vrijeme; ponovna upotreba tokena s druge frankfurtske adrese s agentovim preglednikom i s agentove točne adrese i preglednika) |
| `lab.run` | integracija | jedan eksperiment od početka do kraja: dani učenja (po želji s istim napadima u zadnjih `:train-attack-days`), prijedlog i potvrda profila (skripta, kao `lab-operator`, na simulirani kraj dana učenja), testni dani, učenje i evaluacija detektora, ablacija pravila dijeljenja, osnovno pravilo bez ML-a (IP ili uređaj neviđen u danima učenja), odluke enginea kao detekcije (DENY; DENY ili CHALLENGE), detekcija po incidentu (jedan scenarij, varijanta i akter u jednom danu), izvješće |
| `lab.meta-security` | 1.5 | pasivna odluka iz kopije pravila enginea, modela podataka i praga oznake; dnevnik odluka povezan lancem sažetaka (`open-log`, `append!`, `verify-chain`, `coverage`) |
| `lab.outage` | 1.5 | eksperiment: engine padne, zatim zastane, pa se vrati dok zahtjevi i dalje stižu; mjeri vrijeme do pasivne odluke, pasivne odluke, povratak i dnevnik |
| `lab.main` | 1.6 | jedna komponenta po procesu (`external`, `idp`, `engine`, `service`, `gateway`, `detector`, `ui`) i naredbe `sim`, `verify`, `smoke`; ono što slika pokreće |
| `lab.sandbox` | 1.6 | odigrava plan prema komponentama u drugim procesima, spaja zahtjeve gatewaya s odlukama enginea, uspoređuje spojene događaje s referentnim izvođenjem |
| `lab.gate` | 1.7 | brojke izvođenja prema `data/reference-numbers.edn` (iz izvođenja za ZNS2); izlazni kod 1 kad se neka razlikuje |
| `lab.detector` | 1.7 | detektor anomalija kao proces: ocjenjivanje spojenih događaja uživo, `reaction_ms` po nalazu |
| `lab.notify` | 1.7 | obavijesti iz događaja (uzbuna po nalazu, obavijest po promjeni režima), `notifications.ndjson`, webhook po želji |
| `lab.ui` | 1.7 | nadzorna ploča: režim gatewaya, obavijesti, prijedlozi (prihvati/odbij uz ime osobe koja odlučuje), zadnje odluke |
| `lab.iteration` | 1.7 | varijante detektora (prag, dodane značajke) uspoređene na spremljenim izvođenjima |
| `lab.entra-check` | 1.2 | ručna provjera federacije sa stvarnim Entra ID tenantom: ispisuje poveznicu za prijavu, rezultat zapisuje u `runs/entra-check/` |
| `lab.bench` | mjerenja | latencija prijave, odluka, dodatno kašnjenje gatewaya (istodobnost 1/8/32/64; prema servisu koji odgovara odmah te za 5 i 20 ms) i ocjenjivanje detektora |

Resursi: `resources/lab/rules.edn` (početna matrica pristupa i grubi profili), `attack.edn`, `ti-feed.edn`.

## Pokretanje bez Dockera

Potrebni su JDK 21 i Clojure CLI. Sve se pokreće iz korijena repozitorija.

### Korak po korak

1. Provjeri alate: `java -version` (21) i `clojure --version` (1.12). Nativni arm64 JDK na Apple siliconu daje
   niže i stabilnije latencije od x86_64 JDK-a pod Rosettom.
2. Pokreni testove: `clojure -M:test`. Zadnji redak mora reći `0 failures, 0 errors`.
3. Provjeri slobodne portove. Zadani su 8101–8105. Kad su zauzeti, `lsof -nP -iTCP:8101 -sTCP:LISTEN` pokazuje
   tko ih drži; tada zadaj `:ports` (REPL) ili koristi skupove 184xx/185xx niže.
4. Ulazni podaci: populaciju i popise zahtjeva (grupirane u planove sjednica) daje paket podataka A1
   (`A1-synthetic-data`, njegov `generators/plan/generate_plan.py`), koji je zaseban projekt.
   Njegov `data/A1-DS-IAM-01/v1.0/data.csv` kopira se ovdje kao `data/population.csv`, a
   `data/A1-DS-SEC-01/v1.0/plan-<run>.ndjson` i `requests-<run>.csv` (r1, r2) u `data/`. Kad postoji datoteka
   zahtjeva, izvođenje provjerava da je poslalo točno navedene zahtjeve. Pokusi iz 1.4 koji nisu dio skupa
   (`r3`: napadi i u zadnja 2 dana učenja; `r1-seed2`, `r1-seed3`) dolaze iz istog generatora:
   `python3 generate_plan.py --run r3 --out <ova mapa>/data`, `--run r1 --seed 2 --out ...` itd.
   Laboratorij iz paketa ne čita ništa drugo.
5. Pokreni eksperimente iz ljuske (svaki traje oko 15 s i piše `runs/<id>/`):

   ```sh
   clojure -M -m lab.run r1      # napadi iz stranog konteksta
   clojure -M -m lab.run r2      # napadi iz žrtvinog uobičajenog konteksta
   clojure -M -m lab.run r3      # napadi i u zadnja 2 dana učenja
   ```

   Samo na zadanim portovima; kad su zauzeti, pokreni ih iz REPL-a s `:ports` (niže).
6. Otvori `runs/<id>/report.md` i čitaj ga uz [Čitanje rezultata](#čitanje-rezultata).
7. Po želji: mjerenja latencije (`lab.bench`, oko minutu, prije toga zatvori zahtjevne programe) i ručna provjera
   Entra ID-a (`lab.entra-check`, treba tenant).
8. `events.ndjson` izvođenja je A1-DS-EVENT-01 tog izvođenja; ostaje ovdje uz izvješće.

Isti plan daje iste brojke u svim tablicama odluka i detekcije; od izvođenja do izvođenja mijenjaju se samo
latencije i identifikatori tokena.

REPL (nREPL s CIDER middlewareom, port u `.nrepl-port`):

```sh
clojure -M:nrepl
```

Testovi (cognitect test-runner; poslužitelji testova koriste portove od 18101 naviše, nijedan zadani;
`lab.sim-test` i `lab.run-test` ne trebaju nijedan):

```sh
clojure -M:test                    # svi namespaceovi
clojure -M:test -n lab.engine-test # jedan namespace
```

Eksperiment iz REPL-a. Zadani portovi su oni iz `lab.config` (8101–8105); kad su zauzeti, zadaj `:ports`:

```clojure
(require '[lab.run :as run])
(run/run! {:run-id "r1" :plan "data/plan-r1.ndjson"
           :ports {:idp 18411 :engine 18412 :gateway 18413 :service 18414 :external 18415}})
```

`:plan` je zadano `data/plan-<run-id>.ndjson`. Dani, dani učenja, seed, profil napada i zagađeni dani učenja
dolaze iz zaglavlja plana. Izvođenja u `runs/`:

```clojure
(def ports {:idp 18411 :engine 18412 :gateway 18413 :service 18414 :external 18415})
(doseq [r ["r1" "r2" "r3" "r1-seed2" "r1-seed3"]] (run/run! {:run-id r :ports ports}))
```

Iz ljuske, na zadanim portovima: `clojure -M -m lab.run <run-id> [plan-datoteka]`.

Mjerenja (oko minutu sa zadanim N; `:n` i `:concurrency` ih mijenjaju, `:events-file` daje dijelu za detektor
dnevnik događaja nekog izvođenja):

```clojure
(require '[lab.bench :as bench])
(bench/bench! {:id "bench-1" :events-file "runs/r1/events.ndjson"
               :ports {:idp 18511 :engine 18512 :gateway 18513 :service 18514 :external 18515}
               :gateway-inproc-port 18516})
```

Iz ljuske, na zadanim portovima: `clojure -M -m lab.bench bench-1 runs/r1/events.ndjson`.

Sam sustav, npr. za ručno isprobavanje:

```clojure
(require '[lab.system :as system])
(def sys (system/start! {}))   ; {:ports :urls :idp :engine ... :stop}
(system/stop! sys)
```

### Meta-Security, kontejneri, evaluacija (1.5–1.7)

Ispad enginea (1.5). Engine padne, a zatim zastane dok servisni račun šalje zahtjeve; gateway prelazi u pasivni
režim i natrag. Portovi 18721–18725 (ne zadani: eksperiment zaustavlja engine, pa bi odgovarao onaj tko nakon toga
sluša na njegovom portu), oko 20 s; piše `runs/outage/` (`report.md`, `results.edn`, `decisions.ndjson`):

```sh
clojure -M -m lab.outage
```

Iste brojke kao u izvješću (1.7). `lab.gate` uspoređuje brojke izvođenja (detektor, osnovno pravilo, odluke
enginea, incidenti po scenariju) s `data/reference-numbers.edn`; izlazni kod 1 kad se neka razlikuje.
`write` zamjenjuje referencu brojkama navedenih izvođenja; radi to samo kad se neka brojka namjerno mijenja.

```sh
clojure -M -m lab.gate check r1 r2 r3
clojure -M -m lab.gate write r1 r2 r3
```

Varijante detektora (1.7): niži prag i dodane značajke, na spremljenim izvođenjima; piše `runs/iteration/`:

```sh
clojure -M -m lab.iteration r1 r2 r3
```

Kontejneri (1.6). Jedna slika pokreće svaku komponentu (`lab.main <komponenta>`); konfiguracija su varijable
`LAB_*` iz `lab.config` (postavljene u `docker-compose.yml` i `k8s/config.yaml`). Sve komponente pišu na jedan
volumen, `/runs/$LAB_RUN_ID`. Gateway i ploča objavljeni su na 127.0.0.1 (8103, 8107); ostale komponente
dostupne su samo unutar laboratorijske mreže (10.89.0.0/24). Naredbe su u [README.md](../README.md).

`sim` (naredba `smoke`) odigrava plan kroz gateway i zatim provjerava događaje svih komponenti: svaki zahtjev
gatewaya ima odluku enginea (spojeno po identifikatoru zahtjeva i tokena), dnevnik odluka je ulančan i pokriva
svaki zahtjev, nalazi detektora uživo jednaki su nalazima koje detektor daje naknadno nad istim događajima, svako
vrijeme reakcije je ispod 2 s, a uz zadanu referencu događaji su događaji tog izvođenja (`:ok true` i izlazni
kod 0 kad sve vrijedi).

Kubernetes (1.6). Manifesti u `k8s/` pokreću istu sliku kao Deploymente sa Serviceima i jednim ReadWriteOnce
volumenom za izvođenja (laboratorijski klaster s jednim čvorom). `smoke-job.yaml` je `sim` iz Compose datoteke.
Nakon izgradnje slike i učitavanja u klaster (`kind load docker-image dcaaso-lab:dev`):

```sh
kubectl apply -k k8s && kubectl -n dcaaso-lab wait --for=condition=available deploy --all --timeout=180s
kubectl apply -f k8s/smoke-job.yaml && kubectl -n dcaaso-lab wait --for=condition=complete job/smoke --timeout=300s
```

CI (`.github/workflows/ci.yml`): testovi; izvođenja r1–r3 i `lab.gate check` te Compose okruženje sa svih 14 dana
r1 uspoređeno s njima; isti smoke job u kind klasteru; slika u GHCR pri pushu na main.

### Microsoft Entra ID

Federacija s Entra ID-om konfigurira se iz okruženja i isključena je kad nedostaje bilo koja varijabla:

```sh
export ENTRA_TENANT_ID=<directory (tenant) id>
export ENTRA_CLIENT_ID=<application (client) id>
export ENTRA_CLIENT_SECRET=<vrijednost client secreta>
export ENTRA_REDIRECT_URI=http://localhost:<port IdP-a>/federation/entra/callback   # samo kad IdP nije na 8101
```

U tenantu registriraj aplikaciju (u Entri: „Web“, s client secretom) i dodaj redirect URI

```
http://localhost:8101/federation/entra/callback
```

Laboratorijski IdP tada na stranici za prijavu prikazuje poveznicu `entra` i korisnika Entre pri prvoj prijavi
registrira kao `entra:<sub>` s ulogom `user`. Redirect URI gradi se iz konfiguriranog porta IdP-a (8101), pa
federacija s Entrom radi samo kad je IdP na tom portu (ili postavi `ENTRA_REDIRECT_URI` i registriraj i taj URI).
Federacija sa stvarnim tenantom provjerena je 22.10.2026 s `lab.entra-check`: korisnik tenanta se prijavio i
laboratorij je izdao lokalni token (`runs/entra-check/`). Pokreće se s
`clojure -M -m lab.entra-check [port-idp-a]`. Njezin put kroz kod (discovery, code + PKCE, client_secret_post,
potpis/iss/aud/exp/nonce id_tokena, povezivanje i registracija pri prvoj prijavi) testiran je s drugim
laboratorijskim IdP-om kao vanjskim pružateljem (`lab.idp-test`, `lab.system-test`).

## Izlazi (`runs/`)

Datumi događaja, ishoda i izvješća su na simuliranom kalendaru `lab.sim`, a ne datumi kad su izvođenja pokrenuta.

| datoteka | piše je | sadržaj |
|---|---|---|
| `runs/<id>/events.ndjson` | svaka komponenta za vrijeme `run!` | jedan događaj po retku (`auth.*`, `entity.*`, `engine.*`, `gateway.request`, `anomaly.finding`) |
| `runs/<id>/plan.ndjson` | `lab.run` (kopija) | plan koji je izvođenje odigralo (zaglavlje + jedna sjednica po retku) |
| `runs/<id>/truth.ndjson` | `lab.sim` | poznati ishod po simuliranom zahtjevu: akter, scenarij, tehnika, varijanta, is_anomaly |
| `runs/<id>/results.edn` | `lab.run` | svi rezultati: profil napada i zagađenje, brojevi identiteta, prijedlog, odluke prije/poslije, protučinjenični slučaj, osjetljivost pokrivenosti, odluke enginea kao detekcije, evaluacija detektora, osnovno pravilo, redovi i zahtjevi po varijanti napada, incidenti, ablacija pravila dijeljenja, latencije iz dnevnika |
| `runs/<id>/report.md` | `lab.run` | isto kao čitljivo izvješće |
| `runs/<id>/decisions.ndjson` | gateway | svaka odluka gatewaya i promjena režima, ulančano (zapisano prije prosljeđivanja zahtjeva) |
| `runs/<id>/events-<komponenta>.ndjson`, `notifications.ndjson`, `plan.ndjson` | kontejneri | događaji svake komponente, obavijesti, odigrani plan |
| `runs/outage/`, `runs/iteration/` | `lab.outage`, `lab.iteration` | izvješća i rezultati tih eksperimenata |
| `runs/<id>/bench.edn`, `bench.md` | `lab.bench` | tablice latencija (medijan, p95, p99, max; N, istodobnost, računalo) |

Izvođenja (14 dana, 10 za učenje): `r1`, `r1-seed2`, `r1-seed3` (seedovi 1–3, strani napadi), `r2` (seed 1,
napadi iz konteksta), `r3` (seed 1, strani napadi i u zadnja 2 dana učenja); `bench-1`; `entra-check`.
Mapa `runs/` nije u gitu.

## Čitanje rezultata

### Pojmovi

| pojam | značenje |
|---|---|
| zahtjev | jedan poziv kroz gateway; o njemu odlučuje engine (ALLOW / CHALLENGE / DENY) |
| red / događaj | jedan ocijenjeni redak dnevnika događaja (prijava, izdavanje tokena, zahtjev gatewaya); ocjenjuje ga detektor |
| incident | jedna napadačka sjednica u poznatom ishodu: jedan scenarij i varijanta, jedan akter, jedan simulirani dan; otkriven ako je označen bilo koji njegov red ili zahtjev |
| TP, FP, TN, FN | označen napad, označen normalan promet (lažna uzbuna), neoznačen normalan promet, promašen napad |
| preciznost | TP / (TP + FP): koliko je uzbuna stvarnih napada |
| odziv | TP / (TP + FN): koliko je napada podiglo uzbunu |
| F1 | harmonijska sredina preciznosti i odziva |
| FPR | FP / (FP + TN): udio normalnog prometa koji je podigao uzbunu |
| medijan, p95, p99 | vrijeme unutar kojeg je završilo 50 %, 95 %, 99 % poziva; p99 i max ovise o malo poziva i jako variraju |

Preciznost i odziv čitaju se zajedno: detektor koji ništa ne označi nema lažnih uzbuna i ništa ne nalazi;
onaj koji označi sve nalazi svaki napad i beskoristan je.

### `report.md`, odjeljak po odjeljak

1. **Zaglavlje.** Simulirano razdoblje, seed, profil napada (`:foreign` / `:in-context`), jesu li napadi bili i u
   danima učenja, portovi, broj zahtjeva. Provjeri prvo to: dva su izvješća usporediva samo kad se dani, dani
   učenja i seed poklapaju.
2. **Identitet (1.2).** Broj prijava i tokena po ishodu. `auth.login failure` sadrži password spray i krivo
   upisane lozinke korisnika. `auth.federation` i broj registracija pri prvoj prijavi pokazuju da je federacija
   s drugim laboratorijskim IdP-om radila.
3. **Profili konteksta.** Koliko je profila engine naučio iz dana učenja i koji identiteti nisu dobili nijedan
   (manje od 10 uspješnih pristupa). Primjeri profila pokazuju što je „uobičajeno“ za osobu, posao stroja i AI
   agenta. Prijedlog potvrđuje skripta, a ne osoba.
4. **Odluke prije i poslije potvrde.** Ključna tablica za 1.3.
   - *Dani učenja, početna pravila (v1)*: gruba početna pravila; gotovo sve je ALLOW.
   - *Testni dani, naučeni profili (v2)*: što naučeni profili rade. Dobro je kad su redovi napada u DENY (ili barem
     CHALLENGE), a normalni redovi većinom ALLOW.
   - Redovi `normal/*` pokazuju cijenu: svaki CHALLENGE na normalnom prometu je dodatni step-up za legitimnog
     korisnika. Usporedi broj normalnih CHALLENGE-a s tablicom v1.
   - *Protučinjenični slučaj*: isti testni zahtjevi pod početnim pravilima, da se izdvoji učinak učenja.
   - *Osjetljivost*: isto s pokrivenošću raspona sati 0,9 / 0,95 / 1,0. Širi rasponi daju manje step-upa za
     korisnike; provjeri da napadi i dalje završavaju u DENY.
   - *Odluke enginea kao detekcije*: preciznost/odziv ako se DENY (ili DENY ili CHALLENGE) broji kao uzbuna.
     Password spray nikad ne stiže do gatewaya, pa ga ovdje nema.
5. **Detekcija anomalija (1.4).** Prag je kvantil 0,99 ocjena iz učenja (oznake se za njega nikad ne koriste).
   Čitaj tablicu zabune, zatim odziv po scenariju.
6. **Osnovno pravilo bez ML-a.** Pravilo u jednom retku: uzbuna kad adresa ili uređaj nisu viđeni u učenju. Ako se
   osnovno pravilo poklapa sa šumom, napadi se od normalnog prometa razlikuju samo kontekstom. Šuma opravdava
   svoje mjesto ondje gdje ima znatno manje lažnih uzbuna (FP) ili hvata ono što pravilo promaši.
7. **Ablacija.** Isti detektor s izvornim pravilom dijeljenja iz članka. Velik pad odziva znači da rezultat ovisi o
   izmjeni u `lab.forest`.
8. **Incidenti.** Je li svaka napadačka sjednica uhvaćena barem jednom, šumom, osnovnim pravilom i engineom.
   Korisno za „jesmo li uopće primijetili napad“, i kad je odziv po redovima nizak.
9. **Latencija na poslužitelju.** Vremena izmjerena unutar komponenti za vrijeme izvođenja (jedan sekvencijalni
   klijent). Za ponašanje pod opterećenjem koristi `lab.bench`.
10. **Čitanje ovih brojki.** Ograde koje vrijede za svako izvođenje.

### Čemu služe tri izvođenja i što očekivati

| izvođenje | pitanje | očekivana slika (seed 1) |
|---|---|---|
| `r1` strani kontekst | radi li cijeli lanac? | engine: oba napada kroz gateway DENY (79/79); preciznost i odziv detektora oko 0,99; osnovno pravilo isto hvata sve, uz oko 20 puta više lažnih uzbuna (43 prema 2) |
| `r2` žrtvin uobičajeni kontekst | što ako napad izgleda kao normalan rad? | engine ne daje nijedan DENY za napad; detektor i dalje nalazi spray (računi po adresi) i ponovnu upotrebu tokena s druge adrese, promašuje zlouporabu valjanog računa (0/52); odziv oko 0,69 |
| `r3` zagađeno učenje | što ako je napadač bio tu dok smo učili? | odziv detektora pada na oko 0,08 (napadi naučeni kao normalni); profil AI agenta upije napadačevu zemlju i uređaj, pa ponovljeni token dobije ALLOW |

`r1` pokazuje da lanac radi; `r2` i `r3` pokazuju granice. Izmjena značajki, profila ili detektora je
poboljšanje samo ako pomaže `r2`/`r3` bez novih lažnih uzbuna u `r1`. Seedovi 2 i 3 (`r1-seed2`, `r1-seed3`)
provjeravaju da `r1` nije sretan seed.

### `bench.md`

- *Autentikacija*: cijeli PKCE tok prema njegovim koracima. Korak lozinke prevladava (bcrypt); latenciju prijave
  određuje njegov faktor cijene, a ne protokol. Cilj u prijavi: ispod 300 ms.
- *Odluka*: čista odluka, u istom procesu s provjerom tokena i dnevnikom te preko HTTP-a uz 1/8/32 klijenta. Rast
  p95/p99 s istodobnošću je čekanje u redu na jednom računalu, a ne logika pravila.
- *Dodatno kašnjenje gatewaya*: isti API poziv izravno i kroz gateway; zadnji stupac je dodani medijan / p95. Cilj u
  prijavi: ispod 50 %. Relativni broj izgleda velik jer testni servis odgovara za oko 0,3 ms.
- *Detektor*: vrijeme ocjene po redu, bez i s doprinosima značajki.
- Zaglavlje bilježi računalo i njegovo opterećenje; uspoređuj samo mjerenja iz sličnih uvjeta.

### `runs/entra-check/result.edn`

Uspjeh izgleda kao `:callback "code received"`, `:state-ok true`, `:token "issued"`, claimovi s `:idp` = issuer
tenanta i `:sub "entra:<id>"`, te događaji `entity.registered` (`jit`) i `auth.federation` (`success`) s
latencijama. `:callback "timeout"` znači da se nitko nije prijavio unutar čekanja; vrijednost `error` dolazi od
Entre (krivi redirect URI ili secret). Koristi *vrijednost* client secreta, a ne njegov ID.

### Rješavanje problema

| simptom | uzrok i rješenje |
|---|---|
| `Address already in use` | port je zauzet; pokreni s `:ports` (REPL) ili zaustavi drugi proces |
| Entra `AADSTS50011` | redirect URI u registraciji aplikacije se ne poklapa; postavi `ENTRA_REDIRECT_URI` i registriraj isti URI |
| Entra `AADSTS7000215` | zadan je ID secreta umjesto vrijednosti |
| latencije znatno više nego u `bench-1` | računalo je opterećeno ili JDK radi emulirano (x86_64); provjeri `java -version` i zatvori druge programe |
| `docker compose ... --wait` padne na healthchecku | `docker compose logs <komponenta>`; port na hostu je zauzet (8103, 8107: `LAB_GATEWAY_HOST_PORT`, `LAB_UI_HOST_PORT`) |
| `smoke` završi s `:ok false` | pročitaj mapu koju ispiše (`:gateway`, `:decision-log`, `:detector`, `:reference`); datoteke su u `/runs/<run>` volumena `runs` |
| zahtjev gatewaya dobije 503 `engine_unavailable` | pasivni režim bez kopije pravila: engine je pao prije nego što su pravila ijednom dohvaćena |
| druge brojke odluka ili detekcije nego u spremljenim izvođenjima | drugi seed, dani ili opcije, ili se kod promijenio; usporedi zaglavlja izvješća |
