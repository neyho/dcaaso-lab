# DCAASO laboratorij

Laboratorijski prototipovi sustava DCAASO: pružatelj identiteta, engine za odluke, gateway s pasivnim
režimom, oznake osjetljivosti podataka, detektor anomalija i nadzorna ploča, kao sedam kontejnera iste slike.
Svi su podaci sintetički. Detalji (arhitektura, namespaceovi, REPL, izlazi, čitanje izvješća):
[docs/DETALJI.md](docs/DETALJI.md).

## Kako je zamišljeno testiranje

Laboratorij promet ne izmišlja. Generator u Pythonu (paket podataka A1, izvan ovog repozitorija) piše
**plan**: tko se prijavljuje, kada, s koje adrese i iz kojeg preglednika, koje API-je poziva i koje su sjednice
napadi (s ATT&CK tehnikom). Plan je u `data/plan-r*.ndjson`, osobe u `data/population.csv`.

Kontejner `sim` odigrava plan kao stvarne HTTP zahtjeve kroz gateway. Svaka komponenta zapisuje svoje
događaje, a `sim` ih na kraju provjerava:

- svaki zahtjev gatewaya ima odluku enginea (spojeno po identifikatoru zahtjeva),
- svaka je odluka u dnevniku odluka i lanac sažetaka dnevnika je ispravan,
- nalazi detektora uživo jednaki su nalazima istog detektora pokrenutog naknadno nad istim događajima,
- uz zadanu referencu: događaji su isti kao u izvođenju u jednom procesu (`lab.run`).

Plan ima 14 dana: dani 1–10 služe za učenje (samo normalan rad), dani 11–14 sadrže napade.
Očekivani ishod svakog zahtjeva zapisan je u planu, pa je rezultat prebrojavanje, a ne dojam.

### Tri izvođenja

| izvođenje | napadi dolaze | pitanje |
|---|---|---|
| `r1` | iz strane zemlje, s nepoznate adrese i uređaja | radi li cijeli lanac? |
| `r2` | iz žrtvinog uobičajenog konteksta (lokacija, adresa, preglednik) | što ako napad izgleda kao normalan rad? |
| `r3` | kao `r1`, ali i u zadnja 2 dana učenja | što ako je napadač bio tu dok smo učili? |

`r1` pokazuje da lanac radi, `r2` i `r3` pokazuju granice. Kontejneri izvode `r1`; sva tri izvode se u CI-ju
kroz `lab.run` i uspoređuju sa zamrznutim referentnim brojkama (`lab.gate`).

### Napadi

| napad | tehnika |
|---|---|
| password spray: jedna adresa, jedna lozinka, mnogo računa | T1110.003 |
| zlouporaba valjanog računa | T1078 |
| ponovna upotreba ukradenog tokena AI agenta | T1550.001 / T1528 |

Detektor (Isolation Forest) i profili enginea uče samo iz dana učenja i bez oznaka. Oznake iz plana
(`is_anomaly`) koriste se samo za ocjenu (TP, FP, TN, FN).

## Pokretanje

Potreban je Docker s Composeom. Iz ove mape:

```sh
# 1. podigni laboratorij (7 kontejnera); --build prvi put ili nakon promjene koda
docker compose up -d --build --wait

# 2a. kratka provjera: 2 dana učenja, bez napada
docker compose --profile sim run --rm sim

# 2b. svih 14 dana: napadi, nalazi, uzbune
docker compose --profile sim run --rm -e LAB_DAYS=14 sim

# 2c. kao 2b, uz usporedbu s referentnim izvođenjem (treba runs/r1/events.ndjson iz lab.run, nije u gitu)
docker compose --profile sim run --rm -e LAB_DAYS=14 \
  -v "$PWD/runs/r1/events.ndjson:/ref/events.ndjson:ro" \
  -e LAB_REFERENCE=/ref/events.ndjson sim

# 3. nadzorna ploča
open http://127.0.0.1:8107

# 4. zaustavi i obriši podatke
docker compose down -v
```

- `sim` ispisuje mapu koja završava s `:ok true` kad su sve provjere prošle.
- Zahtjevi se zbrajaju: za čistu ploču `docker compose down -v` pa ponovno korak 1.
- Portovi su vezani samo na 127.0.0.1: ploča 8107, gateway 8103. Zauzeti? Prije koraka 1
  `LAB_UI_HOST_PORT=9107` ili `LAB_GATEWAY_HOST_PORT=9103`.

Očekivani rezultat koraka 2b (`r1`, 14 dana): 1 917 zahtjeva, 799 odluka gatewaya, sve u dnevniku, lanac
ispravan, 231 nalaz detektora (229 točnih, 2 lažne uzbune, 2 promašena napada), medijan reakcije oko 220 ms.

## Nadzorna ploča

- **Gornja linija**: režim gatewaya (`proactive`, ili `passive` kad engine ne radi), stanje enginea, verzija
  pravila, broj odluka u dnevniku.
- **Obavijesti**: uzbune detektora (tko, odakle, rizik prema pragu, ATT&CK tehnika) i promjene režima.
- **Prijedlozi profila**: što je engine naučio u danima učenja; osoba ih prihvaća ili odbija
  („AI predlaže, čovjek potvrđuje“). U `sim` ih potvrđuje skriptirani operater.
- **Zadnje odluke**: tko, što, ALLOW / CHALLENGE / DENY, režim, pravilo ili razlozi
  (npr. `unusual-country, unusual-device`) i tehnika nalaza na istom zahtjevu.

## Podaci u repozitoriju

Repozitorij je dovoljan za pokretanje laboratorija i ponavljanje izvođenja `r1`–`r3`. Sadrži kopije skupova
koje laboratorij čita, ne cijeli paket podataka A1.

| skup | u repozitoriju | gdje |
|---|---|---|
| A1-DS-IAM-01, identiteti | da | `data/population.csv` |
| A1-DS-SEC-01, zahtjevi i planovi (`r1`, `r2`, `r3`) | da | `data/requests-r*.csv`, `data/plan-r*.ndjson` |
| A1-DS-TI-01, tehnike ATT&CK i simulirani indikatori | podskup | `resources/lab/attack.edn`, `resources/lab/ti-feed.edn` |
| A1-DS-TI-01, CVE zapisi | ne | paket podataka A1 |
| A1-DS-EVENT-01, događaji | ne, nastaju pri izvođenju | volumen `runs` (Docker) ili `runs/<id>/events.ndjson` |

Generator plana (Python), sheme, validacije i kartice skupova dio su paketa podataka A1, koji je zaseban
projekt: <https://github.com/neyho/dcaaso-data>. Novi promet i novi napadi dodaju se u generator;
laboratorij samo odigrava plan.

## Bez Dockera

JDK 21 i Clojure CLI: testovi `clojure -M:test`, jedno izvođenje `clojure -M -m lab.run r1`
(izvješće u `runs/r1/report.md`). Vidi [docs/DETALJI.md](docs/DETALJI.md).
