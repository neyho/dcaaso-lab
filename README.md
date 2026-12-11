# DCAASO A1 lab prototypes

Research prototypes for activity A1 of the DCAASO project: 1.2 (identity and entity management),
1.3 (contextual access decisions), 1.4 (anomaly detection with simulated threat intelligence),
1.5 (Meta-Security: the gateway keeps deciding when the decision engine cannot be used),
1.6 (the lab as containers: configuration from the environment, one image, Docker Compose, Kubernetes manifests, CI)
and 1.7 (iterative testing: version 1 is the in-process lab of 1.2-1.4, version 2 the same system as separate
components with live detection, notifications and a dashboard). They are thin Clojure programs that run on one
machine and produce measurable results. They are not a product: no hardening, synthetic data only.

## Architecture

```
  lab.sim: replays the session plan (data/plan-<run>.ndjson, copied from the A1 data package)
  of people, machines, partners and attackers through a trusted loopback proxy
  (X-Forwarded-For, User-Agent, X-Sim-Time, X-Request-Id)
         |                                      |
         | auth code + PKCE,                    | GET /api/* + Bearer token
         | client_credentials                   v
         v                              +----------------+  ALLOW: forward  +----------------+
  +----------------+                    | gateway  :8103 |----------------->| service  :8104 |
  | lab IdP  :8101 |                    | enforcement    |                  | test API       |
  | 1.2            |                    +----------------+                  +----------------+
  | HUMAN,AI_AGENT,|                            |  POST /decide (or in-process)
  | MICROSERVICE   |      /jwks.json            v  CHALLENGE: 401 step-up (RFC 9470), DENY: 403
  |                |------------------> +----------------+
  +----------------+                    | engine   :8102 |  rules.edn: roles -> permissions,
     |        ^                         | 1.3            |  context profiles (hour, country, site,
     | OIDC   |                         +----------------+  device); learned profiles are proposed
     v        |                                             by the engine, confirmed over its API
  +----------------+
  | external IdP   |  a second lab IdP (the partner's);
  | :8105          |  Microsoft Entra ID when configured
  +----------------+

  every component --> lab.events --> runs/<id>/events.ndjson
                                         |
                                         v
         lab.features (streaming rows) --> lab.anomaly (Isolation Forest, 1.4)
           --> lab.ti (ATT&CK v19.2 subset + simulated feed) --> anomaly.finding
```

### Gateway modes (1.5)

In proactive mode the engine decides every request (over HTTP or in-process). The gateway switches to passive
mode when the engine does not answer within `:timeout-ms` (2000 ms by default), answers with something that is
not a decision, or reports itself degraded (`GET /health`). In passive mode the gateway verifies the token itself
and decides from the last copy of the engine's rules (`lab.meta-security`): ALLOW only when the token's roles
grant the method and path and no attribute read is labelled above `:passive-max` (`pii`), DENY otherwise, never CHALLENGE; without a copy it denies everything (503
`engine_unavailable`). A probe asks `/health` every `:probe-ms` and returns the gateway to proactive mode after
the first good answer. Every decision, and every change of mode, is appended to the decision log
(`decisions.ndjson`) before the request is forwarded or refused; each line carries the SHA-256 of the line before
it, so `lab.meta-security/verify-chain` finds a changed, removed or reordered line. `GET /gateway/status` shows
the mode.

### Containers (1.6) and the second version of the system (1.7)

```
  sim (plays the plan) --> gateway --> service           every component is a process of the same image
                              |  ^                         (lab.main <component>), configured by LAB_* variables
                     decide   v  |  /health
  external, idp, engine   decision log       each writes runs/<id>/events-<component>.ndjson to one volume
                                             (lab.events/read-dir merges them in the order they happened)
                                                   |
  detector: reads the merged events as they are written, trains once the test days start,
            logs anomaly.finding with reaction_ms; notify writes notifications.ndjson (+ optional webhook)
  ui: dashboard :8107 (mode, notifications, proposals to accept/reject, latest decisions with rule and technique)
```

## Namespaces

| namespace | part | what it is |
|---|---|---|
| `lab.config` | shared | ports, URLs, bind address, issuer, audience, token/code TTL, runs dir, from the defaults or the `LAB_*` environment (list in its docstring); `(entra)` reads the Entra ID env vars |
| `lab.events` | shared | event log: in memory, plus `runs/<id>/events.ndjson` during a run; one file per process (`events-<component>.ndjson`) in containers, merged by `read-dir` in the order the events happened (`:ts`, then `:logged`, the wall-clock time of writing) |
| `lab.ctx` | shared | request context (simulated time, request id, ip, device, site, country); trusted proxies are loopback or the CIDR ranges of `LAB_TRUSTED_PROXIES` |
| `lab.geo` | shared | simulated sites, each owning a /16 of 100.64.0.0/10 |
| `lab.jwt` | shared | RS256 signing, JWKS, verification, JWKS cache |
| `lab.cast` | shared | the population read from `data/population.csv` (A1-DS-IAM-01): 32 people, svc-01 (MICROSERVICE), agt-01 (AI_AGENT), 4 external users; web client; credentials derived from the id; second-factor keys derived from the id |
| `lab.idp` | 1.2 | identity provider: one registry for the three entity types, authorization code + PKCE, client credentials, OIDC federation (another lab IdP, Entra ID), just-in-time registration; second factor (TOTP, RFC 6238) when the authorization request has `acr_values=2`: the tokens then carry `acr` `2` and `amr` `pwd`, `otp` (a password sign-in: `acr` `1`, `amr` `pwd`) |
| `lab.engine` | 1.3 | pure `decide` (access, context profile, risk), HTTP `/decide` and `/health`, profile proposal, confirmation and rejection (over HTTP at the trusted caller's X-Sim-Time; a rejected proposal cannot be confirmed); a CHALLENGE is answered by a token with `acr` `2` (ALLOW with the reasons and the rule `step-up`), a DENY is not; the attributes read are assessed by `lab.dal` |
| `lab.dal` | 1.5 | Data Access & Labeling (stub): the data model in `rules.edn` (`:model`: attributes with classification labels and per-role read denies, the default attributes of each path); an attribute counts at its highest label, one without a label at the highest; the label asks for a proof level (`acr`), short of it a CHALLENGE; denied attributes are left out; the service answers only the attributes the decision allows (`X-Fields`); `?fields=a,b` names others |
| `lab.gateway` | 1.3 | enforcement point in front of the service; engine in-process or over HTTP; a path with a dot segment, an empty segment or a percent-encoded `.`, `/` or `\` gets 400 `invalid_path` before the token and permission checks (logged `denied`/`invalid_path`, never forwarded); proactive and passive mode, decision log (1.5) |
| `lab.service` | 1.3 | test API with static synthetic data and no security logic; answers only the attributes in `X-Fields` (default: the path's defaults) |
| `lab.forest` | 1.4 | Isolation Forest (Liu, Ting, Zhou 2008), deterministic for a seed; `:constant-split` `:both` (default: a constant attribute isolates any other value) or `:one-sided` (the paper: only smaller values) |
| `lab.features` | 1.4 | streaming feature rows (hour deviation, new country/site/device, failures, accounts per ip, token reuse from another context, rate) |
| `lab.anomaly` | 1.4 | unsupervised training and threshold, scoring with per-feature contributions, findings, evaluation |
| `lab.ti` | 1.4 | ATT&CK v19.2 subset (`resources/lab/attack.edn`) and simulated indicator feed (`ti-feed.edn`); names the technique of a finding |
| `lab.system` | integration | starts external IdP, lab IdP, engine, service, gateway in dependency order |
| `lab.sim` | integration | plays `data/plan-<run>.ndjson` (a copy of the A1 data package's plan, generated from a seed before the run): business days on a simulated calendar with benign noise and three attacks with ground truth (scenario, technique, variant): password spray (T1110.003), valid-account abuse (T1078), token replay (T1550.001/T1528). The simulator draws nothing itself. Attack profiles of the generator (`--attacks`): `:foreign` (default; Lagos, Hanoi, an address outside every site, script or other user agents, night or late evening) and `:in-context` (spray from a Zagreb address with a common browser in working hours; abuse from the victim's home site range with the victim's user agent in working hours; replay from another Frankfurt address with the agent's user agent and from the agent's exact address and user agent) |
| `lab.run` | integration | one experiment end to end: train days (optionally with the same attacks on the last `:train-attack-days`), profile proposal + confirmation (by the script, as `lab-operator`, at the simulated end of the training days), test days, detector training and evaluation, split-rule ablation, a baseline rule without ML (ip or device never seen on training days), engine decisions as detections (DENY; DENY or CHALLENGE), per-incident detection (one scenario, variant and actor on one day), report |
| `lab.meta-security` | 1.5 | passive decision from a copy of the engine's rules, data model and label threshold; the hash-chained decision log (`open-log`, `append!`, `verify-chain`, `coverage`) |
| `lab.outage` | 1.5 | experiment: the engine goes down, then hangs, then returns while requests keep arriving; measures the time to the passive decision, the passive decisions, the return, and the log |
| `lab.main` | 1.6 | one component per process (`external`, `idp`, `engine`, `service`, `gateway`, `detector`, `ui`) and the commands `sim`, `verify`, `smoke`; what the image runs |
| `lab.sandbox` | 1.6 | plays a plan against components in other processes, joins gateway requests to engine decisions, compares the merged events with a reference run |
| `lab.gate` | 1.7 | the numbers of a run against `data/reference-numbers.edn` (taken from the ZNS2 runs); exit 1 when one differs |
| `lab.detector` | 1.7 | the anomaly detector as a process: live scoring of the merged events, `reaction_ms` per finding |
| `lab.notify` | 1.7 | notifications derived from the events (alert per finding, notice per change of mode), `notifications.ndjson`, optional webhook |
| `lab.ui` | 1.7 | dashboard: gateway mode, notifications, proposals (accept/reject with a named approver), latest decisions |
| `lab.iteration` | 1.7 | detector variants (threshold, added features) compared on the stored runs |
| `lab.entra-check` | 1.2 | manual check of federation with a real Entra ID tenant: prints a sign-in link, records the result in `runs/entra-check/` |
| `lab.bench` | measurements | latency of sign-in, decisions, gateway overhead (concurrency 1/8/32/64; against a service that answers at once and against ones that take 5 and 20 ms) and detector scoring |

Resources: `resources/lab/rules.edn` (initial access matrix and coarse profiles),
`attack.edn`, `ti-feed.edn`.

## How to run

Requires a JDK 21 and the Clojure CLI. Run everything from this directory.

### Quick start (step by step)

1. Check the tools: `java -version` (21) and `clojure --version` (1.12). A native
   arm64 JDK on Apple silicon gives lower, steadier latencies than an x86_64 JDK under Rosetta.
2. Run the tests: `clojure -M:test`. The last line must say `0 failures, 0 errors`.
3. Check which ports are free. The defaults are 8101-8105. When they are taken,
   `lsof -nP -iTCP:8101 -sTCP:LISTEN` shows by whom; then pass `:ports` (REPL) or
   use the 184xx/185xx sets used below.
4. Get the inputs: the population and the request lists (grouped into session plans for the player)
   are made by the A1 data package (`A1-synthetic-data`, its `generators/plan/generate_plan.py`),
   which is a separate project.
   Copy its `data/A1-DS-IAM-01/v1.0/data.csv` here as `data/population.csv`, and its
   `data/A1-DS-SEC-01/v1.0/plan-<run>.ndjson` and `requests-<run>.csv` (r1, r2) into `data/`. With the
   requests file present, the run checks that it sent exactly the listed requests. The 1.4 experiments
   that are not part of the dataset (`r3`: attacks also on the last 2 training days; `r1-seed2`,
   `r1-seed3`) come from the same generator: `python3 generate_plan.py --run r3 --out <this>/data`,
   `--run r1 --seed 2 --out ...` etc.
   The lab reads nothing else from the package.
5. Run the experiments from the shell (each takes about 15 s and writes `runs/<id>/`):

   ```sh
   clojure -M -m lab.run r1      # attacks from a foreign context
   clojure -M -m lab.run r2      # attacks from the victim's usual context
   clojure -M -m lab.run r3      # attacks also in the last 2 training days
   ```

   On the default ports only; when they are taken, run them from the REPL with `:ports` (below).
6. Open `runs/<id>/report.md` and read it with the guide in
   [Interpreting the results](#interpreting-the-results).
7. Optional: the latency measurements (`lab.bench`, about a minute, close other heavy
   programs first) and the manual Entra ID check (`lab.entra-check`, needs a tenant).
8. The run's `events.ndjson` is the A1-DS-EVENT-01 of that run; it stays here with the report.

The same plan gives the same numbers in every decision and detection table; only the
latencies and token identifiers change from run to run.

REPL (nREPL with CIDER middleware, port in `.nrepl-port`):

```sh
clojure -M:nrepl
```

Tests (cognitect test-runner; the servers of the tests use ports from 18101 up, none of the defaults; `lab.sim-test` and `lab.run-test` need none):

```sh
clojure -M:test                    # all namespaces
clojure -M:test -n lab.engine-test # one namespace
```

An experiment (from the REPL). The default ports are those of `lab.config`
(8101-8105); pass `:ports` when they are taken:

```clojure
(require '[lab.run :as run])
(run/run! {:run-id "r1" :plan "data/plan-r1.ndjson"
           :ports {:idp 18411 :engine 18412 :gateway 18413 :service 18414 :external 18415}})
```

`:plan` defaults to `data/plan-<run-id>.ndjson`. Days, training days, seed, attack
profile and contaminated training days come from the plan's header. The runs in `runs/`:

```clojure
(def ports {:idp 18411 :engine 18412 :gateway 18413 :service 18414 :external 18415})
(doseq [r ["r1" "r2" "r3" "r1-seed2" "r1-seed3"]] (run/run! {:run-id r :ports ports}))
```

From the shell, on the default ports: `clojure -M -m lab.run <run-id> [plan-file]`.

Measurements (about one minute with the default N; `:n` and `:concurrency`
override them, `:events-file` gives the detector part a run's event log):

```clojure
(require '[lab.bench :as bench])
(bench/bench! {:id "bench-1" :events-file "runs/r1/events.ndjson"
               :ports {:idp 18511 :engine 18512 :gateway 18513 :service 18514 :external 18515}
               :gateway-inproc-port 18516})
```

From the shell, on the default ports: `clojure -M -m lab.bench bench-1 runs/r1/events.ndjson`.

The system alone, e.g. to try it by hand:

```clojure
(require '[lab.system :as system])
(def sys (system/start! {}))   ; {:ports :urls :idp :engine ... :stop}
(system/stop! sys)
```

### Meta-Security, containers, evaluation (1.5-1.7)

Engine outage (1.5). The engine goes down and then hangs while a service account sends requests; the
gateway switches to passive mode and back. Ports 18721-18725 (not the defaults: the experiment stops the engine, and
whatever listens on its port afterwards would answer instead), about 20 s; writes `runs/outage/` (`report.md`,
`results.edn`, `decisions.ndjson`):

```sh
clojure -M -m lab.outage
```

The same numbers as the report (1.7). `lab.gate` compares the counts of a run (detector, baseline rule, engine
decisions, incidents per scenario) with `data/reference-numbers.edn`; exit code 1 when one differs.
`write` replaces the reference from the runs named; do that only when a number is meant to change.

```sh
clojure -M -m lab.gate check r1 r2 r3
clojure -M -m lab.gate write r1 r2 r3
```

Detector variants (1.7): a lower threshold and added features, on the stored runs; writes `runs/iteration/`:

```sh
clojure -M -m lab.iteration r1 r2 r3
```

Containers (1.6). One image runs every component (`lab.main <component>`); configuration is the `LAB_*`
variables of `lab.config` (set in `docker-compose.yml` and `k8s/config.yaml`). All components write to one
volume, `/runs/$LAB_RUN_ID`. The gateway and the UI are published on 127.0.0.1 (8103, 8107); the other
components are reachable only inside the lab network (10.89.0.0/24).

```sh
docker compose up -d --build --wait                     # external, idp, engine, service, gateway, detector, ui
docker compose --profile sim run --rm sim               # plays 2 days of plan r1, then checks the events
docker compose --profile sim run --rm -e LAB_DAYS=14 \
  -v "$PWD/runs/r1/events.ndjson:/ref/events.ndjson:ro" -e LAB_REFERENCE=/ref/events.ndjson sim   # all 14 days, compared with a run of lab.run
docker compose down -v
```

`sim` (the `smoke` command) plays the plan through the gateway and then checks the events of all components:
every gateway request has an engine decision (joined by request id and token id), the decision log is
chained and covers every request, the detector's live findings equal the findings the detector gives
on the same events afterwards, every reaction time is below 2 s, and, when a reference is given, the events are
the events of that run (`:ok true` and exit code 0 when all hold). The dashboard is at <http://127.0.0.1:8107>.

Kubernetes (1.6). The manifests in `k8s/` run the same image as Deployments with Services and one
ReadWriteOnce volume for the runs (a one-node lab cluster). `smoke-job.yaml` is the `sim` of the Compose file.
After building the image and loading it into the cluster (`kind load docker-image dcaaso-lab:dev`):

```sh
kubectl apply -k k8s && kubectl -n dcaaso-lab wait --for=condition=available deploy --all --timeout=180s
kubectl apply -f k8s/smoke-job.yaml && kubectl -n dcaaso-lab wait --for=condition=complete job/smoke --timeout=300s
```

CI (`.github/workflows/ci.yml`): the tests; the runs r1-r3 and `lab.gate check` and the Compose sandbox with all 14 days
of r1 compared with them; the same smoke job in a kind cluster; the image to GHCR on a push to main.

### Microsoft Entra ID

Federation to Entra ID is configured from the environment and stays off when
any variable is missing:

```sh
export ENTRA_TENANT_ID=<directory (tenant) id>
export ENTRA_CLIENT_ID=<application (client) id>
export ENTRA_CLIENT_SECRET=<client secret value>
export ENTRA_REDIRECT_URI=http://localhost:<idp port>/federation/entra/callback   # only when the IdP is not on 8101
```

Register an app in the tenant (platform "Web", with a client secret) and add the redirect URI

```
http://localhost:8101/federation/entra/callback
```

The lab IdP then shows an `entra` link on its login page and
registers a first-time Entra user just in time as `entra:<sub>` with role
`user`. The redirect URI is built from the configured IdP port (8101), so
Entra federation works only when the IdP runs on that port (or set
`ENTRA_REDIRECT_URI` and register that URI too). Federation with a real tenant was checked on
22.10.2026 with `lab.entra-check`: a tenant user signed in and the lab issued a local token
(`runs/entra-check/`). Run it with `clojure -M -m lab.entra-check [idp-port]`. Its code path (discovery, code + PKCE, client_secret_post,
id_token signature/iss/aud/exp/nonce, linking and just-in-time registration)
is tested with a second lab IdP as the external provider (`lab.idp-test`, `lab.system-test`).

## Outputs (`runs/`)

Event, truth and report dates are on lab.sim's simulated calendar, not the dates the runs were executed.

| file | written by | content |
|---|---|---|
| `runs/<id>/events.ndjson` | every component during `run!` | one event per line (`auth.*`, `entity.*`, `engine.*`, `gateway.request`, `anomaly.finding`) |
| `runs/<id>/plan.ndjson` | copied by `lab.run` | the plan the run played (header + one session per line) |
| `runs/<id>/truth.ndjson` | `lab.sim` | ground truth per simulated request: actor, scenario, technique, variant, is_anomaly |
| `runs/<id>/results.edn` | `lab.run` | all results: attack profile and contamination, identity counts, proposal, decisions before/after, counterfactual, coverage sensitivity, engine decisions as detections, detector evaluation, baseline rule, rows and requests per attack variant, incidents, split-rule ablation, latencies from the log |
| `runs/<id>/report.md` | `lab.run` | the same as a readable report |
| `runs/<id>/decisions.ndjson` | gateway | every gateway decision and change of mode, hash-chained (written before the request is forwarded) |
| `runs/<id>/events-<component>.ndjson`, `notifications.ndjson`, `plan.ndjson` | containers | the events of each component, the notifications, the plan that was played |
| `runs/outage/`, `runs/iteration/` | `lab.outage`, `lab.iteration` | reports and results of those experiments |
| `runs/<id>/bench.edn`, `bench.md` | `lab.bench` | latency tables (median, p95, p99, max; N, concurrency, machine) |

Present (14 days, 10 for training): `r1`, `r1-seed2`, `r1-seed3` (seeds 1-3, foreign attacks), `r2` (seed 1,
in-context attacks), `r3` (seed 1, foreign attacks also on the last 2 training days); `bench-1`; `entra-check`.

## Interpreting the results

### Vocabulary

| term | meaning |
|---|---|
| request | one call through the gateway; judged by the engine (ALLOW / CHALLENGE / DENY) |
| row / event | one scored line of the event log (login, token issue, gateway request); judged by the detector |
| incident | one attack session in truth: one scenario and variant, one actor, one simulated day; detected if any of its rows or requests is flagged |
| TP, FP, TN, FN | attack flagged, normal flagged (false alarm), normal not flagged, attack missed |
| precision | TP / (TP + FP): how many of the alarms are real attacks |
| recall | TP / (TP + FN): how many of the attacks raised an alarm |
| F1 | harmonic mean of precision and recall |
| FPR | FP / (FP + TN): share of normal traffic that raised an alarm |
| median, p95, p99 | the time within which 50 %, 95 %, 99 % of the calls finished; p99 and max rest on a few calls and move a lot between runs |

Precision and recall must be read together: a detector that flags nothing has no false
alarms and finds nothing; one that flags everything finds every attack and is useless.

### `report.md`, section by section

1. **Header.** Simulated period, seed, attack profile (`:foreign` / `:in-context`), whether
   attacks also ran on training days, ports, request counts. Check these first: two reports
   are comparable only when days, train days and seed match.
2. **Identity (1.2).** Login and token counts by outcome. `auth.login failure` contains the
   password spray and the users' mistyped passwords. `auth.federation` and the number of
   just-in-time registrations show that federation with the second lab IdP ran.
3. **Context profiles.** How many profiles the engine learned from the training days and
   which identities got none (fewer than 10 successful accesses). The example profiles show
   what "usual" means for a person, the machine job and the AI agent. The proposal is
   confirmed by the script, not by a person.
4. **Decisions before and after confirmation.** The key table for 1.3.
   - *Training days, initial rules (v1)*: the coarse starting rules; almost everything is ALLOW.
   - *Test days, learned profiles (v2)*: what the learned profiles do. Good means attack rows
     in DENY (or at least CHALLENGE) and normal rows mostly ALLOW.
   - The `normal/*` rows show the price: each CHALLENGE on normal traffic is an extra
     step-up for a legitimate user. Compare the normal CHALLENGE count with the v1 table.
   - *Counterfactual*: the same test requests under the initial rules, to isolate the effect
     of learning.
   - *Sensitivity*: the same with hour-window coverage 0.9 / 0.95 / 1.0. Wider windows give
     fewer step-ups for users; check that the attacks still end in DENY.
   - *Engine decisions as detections*: precision/recall if DENY (or DENY or CHALLENGE) is
     counted as an alarm. The password spray never reaches the gateway, so it is not here.
5. **Anomaly detection (1.4).** The threshold is the 0.99 quantile of training scores
   (labels are never used for it). Read the confusion table, then recall per scenario.
6. **Baseline without ML.** A one-line rule: alarm when the address or device was never
   seen in training. If the baseline matches the forest, the attacks differ from normal
   traffic by context alone. The forest earns its place where it has far fewer false alarms
   (FP) or catches what the rule misses.
7. **Ablation.** The same detector with the paper's original split rule. A large drop in
   recall means the result depends on the modification in `lab.forest`.
8. **Incidents.** Whether each attack session was caught at least once, by forest, baseline
   and engine. Useful for "did we notice the attack at all", even when row recall is low.
9. **Server-side latency.** Times measured inside the components during the run (one
   sequential client). For load behaviour use `lab.bench`.
10. **Reading these numbers.** The caveats that apply to every run.

### What the three runs are for, and what to expect

| run | question | expected picture (seed 1) |
|---|---|---|
| `r1` foreign context | does the whole chain work? | engine: both gateway attacks DENY (79/79); detector precision and recall about 0.99; baseline catches everything too, with about 20 times more false alarms (43 vs 2) |
| `r2` victim's usual context | what if the attack looks like normal work? | engine gives no attack DENY; detector still finds the spray (accounts per address) and token reuse from another address, misses valid-account abuse (0/52); recall about 0.69 |
| `r3` contaminated training | what if the attacker was already there while we learned? | detector recall falls to about 0.08 (attacks learned as normal); the AI agent profile absorbs the attacker's country and device, so the replayed token gets ALLOW |

`r1` shows the plumbing; `r2` and `r3` show the limits. A change to features, profiles or
the detector is an improvement only if it helps `r2`/`r3` without raising false alarms in `r1`.
Seeds 2 and 3 (`r1-seed2`, `r1-seed3`) check that `r1` is not a lucky seed.

### `bench.md`

- *Authentication*: PKCE full flow vs its steps. The password step dominates (bcrypt); its
  cost factor, not the protocol, sets the login latency. Target in the application: under 300 ms.
- *Decision*: pure decision, in-process with token check and log, and over HTTP at 1/8/32
  clients. Rising p95/p99 with concurrency is queueing on one machine, not the rule logic.
- *Gateway overhead*: the same API call direct and through the gateway; the last column is
  the added median / p95. Target in the application: under 50 %. The relative number looks
  large because the test service answers in about 0.3 ms.
- *Detector*: scoring time per row, without and with feature contributions.
- The header records the machine and its load; compare benches only from similar conditions.

### `runs/entra-check/result.edn`

Success looks like `:callback "code received"`, `:state-ok true`, `:token "issued"`, claims
with `:idp` = the tenant's issuer and `:sub "entra:<id>"`, plus `entity.registered` (`jit`)
and `auth.federation` (`success`) events with their latencies. `:callback "timeout"` means
nobody signed in within the wait; an `error` value comes from Entra (wrong redirect URI or
secret). Use the client secret *value*, not the secret ID.

### Troubleshooting

| symptom | cause and fix |
|---|---|
| `Address already in use` | a port is taken; run with `:ports` (REPL) or stop the other process |
| Entra `AADSTS50011` | the redirect URI in the app registration does not match; set `ENTRA_REDIRECT_URI` and register the same URI |
| Entra `AADSTS7000215` | the secret ID was given instead of the secret value |
| latencies much higher than in `bench-1` | machine under load or an emulated (x86_64) JDK; check `java -version` and close other programs |
| `docker compose ... --wait` fails on a healthcheck | `docker compose logs <component>`; a port on the host is taken (8103, 8107: `LAB_GATEWAY_HOST_PORT`, `LAB_UI_HOST_PORT`) |
| `smoke` ends with `:ok false` | read the map it prints (`:gateway`, `:decision-log`, `:detector`, `:reference`); the files are in `/runs/<run>` of the `runs` volume |
| a gateway request answered 503 `engine_unavailable` | passive mode without a copy of the rules: the engine was down before any rules were fetched |
| different decision or detection numbers than the stored runs | different seed, days or options, or the code changed; compare the report headers |
