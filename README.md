# Trust-Aware Multi-Agent Cyber Defense System

An academic cyber defense platform in which seven agents collect network evidence, detect threats, enrich them with threat intelligence, score how trustworthy the evidence is, decide what to do under a fixed policy, act (in simulation by default), and write reports. Trust scores and decisions are computed by deterministic Python code. No language model scores, decides or acts. The full design is in [docs/phase1_technical_design.md](docs/phase1_technical_design.md).

> **Status: version 1.0.0. All seven phases of the roadmap are built.** What was tested, how and with what results is in [docs/test_report.md](docs/test_report.md). Read **[Limitations](#limitations)** before relying on any number. In short: no ML model has been trained on real data, the Phase 6 experiment has only been run on synthetic data as a pipeline check, live intel services and Neo4j were not reachable where this was built, and the Windows steps below were written for Windows but executed on Linux.

## Contents

1. [What it does](#what-it-does)
2. [Quick start on Windows (PowerShell + VS Code)](#quick-start-on-windows-powershell--vs-code)
3. [Run everything in Docker instead](#run-everything-in-docker-instead)
4. [Using the system](#using-the-system)
5. [Real, cached, mock, demo and historical data](#real-cached-mock-demo-and-historical-data)
6. [Configuration](#configuration)
7. [Knowledge base, ML model and the Phase 6 experiment](#knowledge-base-ml-model-and-the-phase-6-experiment)
8. [Operations](#operations)
9. [Tests](#tests)
10. [Security notes](#security-notes)
11. [API](#api)
12. [Troubleshooting](#troubleshooting)
13. [Limitations](#limitations)
14. [Project layout](#project-layout)

## What it does

```
 upload (PCAP, Zeek, Suricata, JSON)
        │
 1 Log Collection ──► 2 Threat Detection ──► for each alert:
   isolated parser       rules, Suricata,      3 Threat Analysis & Intel  (VirusTotal, OTX, NVD, ATT&CK, graph history)
   redaction             ML (when trained)        └► knowledge retrieval  (ChromaDB: ATT&CK, your documents, past incidents)
                                               4 Trust Evaluation         (7 factors, versioned weights, coverage)
                                               5 Decision                 (policy rules R0–R9, first match wins)
                                               6 Response                 (simulation / dry run / authorized, admin approval)
                                                  └► graph projection     (Neo4j)
                                               7 Report Generation        (JSON / Markdown / PDF, redacted by default)
```

- **Workflow:** LangGraph runs the agents in order under one execution id. Every message between agents is validated. If an agent before Decision fails or sends an invalid message, the decision is forced to **R0 Investigate**. Each run can be replayed to check that it reproduces the same trust scores and decisions.
- **Trust score** = 100 × Σ(weight × factor) ÷ Σ(weight) over the factors that are available. The seven factors are source reliability, detection confidence, historical detector precision, source reputation, agent consensus, evidence quality and information freshness.
  - **Coverage** is the share of weight that was available. Below 0.6, the policy only investigates.
  - **Confidence** is shown as *not yet quantified*. It is never invented.
  - The five measures (trust score, coverage, confidence, detection confidence and severity) are always shown separately.
- **Data stores:**
  - **PostgreSQL** is the source of truth: 22 tables and a hash-chained audit log.
  - **Neo4j** holds the knowledge graph.
  - **ChromaDB** holds the knowledge base and incident memory.
- **Frontend:** React, with 11 pages and live updates over a WebSocket. When the socket drops, the badge shows *polling* and the pages refresh every 10 seconds.

## Quick start on Windows (PowerShell + VS Code)

### Prerequisites

- Windows 10 or 11 with PowerShell 5.1 or 7
- **Python 3.12** from python.org (3.11 also works). Tick "Add python.exe to PATH" and keep the `py` launcher.
- **Node.js 22 LTS** from nodejs.org (Vite needs 20.19+ or 22.12+)
- **Docker Desktop**, running
- **VS Code** with the Python extension (VS Code offers the recommended extensions when you open the folder)
- About 4 GB of free RAM and 6 GB of disk

### 1. Extract and open

Extract `trust-aware-cyber-defense-complete-project.zip`, for example to `C:\Projects\`. Then:

```powershell
cd C:\Projects\trust-aware-cyber-defense
code .
```

Use VS Code's terminal (**Terminal → New Terminal**) for the commands below. Each block says which folder it starts in.

### 2. Create `.env` (project folder)

```powershell
Copy-Item .env.example .env
# Run this four times; paste one value each into JWT_SECRET, POSTGRES_PASSWORD, POSTGRES_APP_PASSWORD and NEO4J_PASSWORD:
python -c "import secrets; print(secrets.token_urlsafe(32))"
code .env
```

Set `NEO4J_PASSWORD` **before** the first start. Neo4j keeps the first password it sees.

### 3. Start the databases (project folder)

```powershell
docker compose up -d
docker compose ps        # wait until postgres and neo4j show "healthy"; Neo4j can take a minute
```

### 4. Backend: install, migrate, create an admin (project folder)

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt

.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m app.cli provision-app-role          # rerun after every "alembic upgrade"
.\.venv\Scripts\python.exe -m app.cli create-admin --username admin --email admin@example.org
```

`create-admin` asks for the password twice. Passwords need at least 12 characters and must not contain the username.

Optional, but recommended: load MITRE ATT&CK into the knowledge base. This downloads about 50 MB from MITRE's GitHub. With the default `EMBEDDING_MODEL=minilm`, Chroma also downloads its MiniLM model (about 80 MB) the first time.

```powershell
.\.venv\Scripts\python.exe -m app.cli kb-load-attack --download
.\.venv\Scripts\python.exe -m app.cli kb-status
```

### 5. Start the backend (backend folder)

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --port 8000
```

Leave it running. API documentation is at http://localhost:8000/api/v1/docs.

### 6. Start the frontend (new terminal, project folder)

```powershell
cd frontend
npm ci
npm run dev
```

Open **http://localhost:5173** and sign in as `admin`.

### 7. Run the full workflow on the sample data

1. Go to **Network Monitoring**.
2. For each file in `datasets\sample_logs\`:
   - choose its **Source type** (`sample_traffic.pcap` → pcap, `conn.log` and `ssh.json` → zeek, `eve.json` → suricata, `events.json` → json);
   - set **Data mode** to **demo**;
   - leave **run the full workflow** ticked;
   - click **Upload**.
3. Watch the **Main Dashboard**. With the live badge showing *live*, counts update as each workflow finishes.
4. Open **Incident Management** and click an incident. It shows the five measures, every factor with its basis, the decision rule and the response actions.
5. Go to **Reports**, enter the incident id, choose **pdf** and click **Generate**, then **Download**.

Expected results on the five samples (measured in this exact order on a fresh database, with mock intel):

| File | Events | Alert | Detection confidence | Severity | Trust score | Coverage | Decision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| sample_traffic.pcap | 45 | Port scan (rule, PCAP) | 0.6464 | low | 67.04 | 0.70 | R8 Warn |
| conn.log | 43 | Port scan (rule, Zeek) | 0.6464 | low | 67.04 | 0.70 | R8 Warn |
| ssh.json | 12 | Brute force (rule, Zeek) | 0.9116 | high | 69.97 | 0.70 | R7 Escalate |
| eve.json | 5 | Port scan (Suricata) | 0.70 | low | 73.24 | 0.85 | R8 Warn |
| eve.json | 5 | SQL injection (Suricata) | 0.90 | high | 67.86 | 0.70 | R7 Escalate |
| events.json | 6 | (no alert) | | | | | |

Each alert gets an incident and a redacted JSON report. Response actions are recorded in **simulation** mode only (alert, admin notification, status update). Nothing touches a network.

- **Brute force severity:** the base severity is medium; a later successful login raises it to high.
- **Duplicates:** uploading the same file again stores nothing new, because every event is rejected as a duplicate.
- **Neo4j:** if it is not running, the graph status shows *degraded* and graph history is treated as missing. The decisions above do not change.

### 8. Check everything (optional)

```powershell
.\scripts\verify_env.ps1                     # project folder; tools, .env, containers, backend health
cd backend
.\.venv\Scripts\python.exe -m pytest -q      # about 4 minutes; needs PostgreSQL running
cd ..\frontend
npm run typecheck; npm test
```

If PowerShell blocks the script, run `powershell -ExecutionPolicy Bypass -File .\scripts\verify_env.ps1`.

### VS Code shortcuts

`.vscode/` is included:

- **Terminal → Run Task** offers:
  - *Databases: start*
  - *Backend: migrate*
  - *Backend: run API*
  - *Frontend: dev server*
  - *Run backend + frontend*
  - *Backend: tests*
  - *Frontend: tests and type check*
- **Run and Debug (F5) → "Backend: API (debug)"** runs the API under the debugger, with breakpoints in any agent.
- **"Backend: current test file"** debugs the open test file.
- The interpreter is preset to `backend\.venv\Scripts\python.exe`. On macOS or Linux, change it in `.vscode/settings.json` to `backend/.venv/bin/python`.

## Run everything in Docker instead

The `app` profile adds the backend and frontend containers to the three databases:

```powershell
Copy-Item .env.example .env; code .env       # fill in the CHANGE_ME values as in step 2
docker compose --profile app up -d --build
docker compose --profile app run --rm backend alembic upgrade head
docker compose --profile app run --rm backend python -m app.cli provision-app-role
docker compose --profile app run --rm backend python -m app.cli create-admin --username admin --email admin@example.org
docker compose --profile app restart backend
```

Open **http://localhost:8080**. nginx serves the frontend and forwards `/api` and the WebSocket to the backend.

- **Data:** uploads, reports, models and the knowledge base are kept in the `app_data` volume.
- **ATT&CK:** load it with `docker compose --profile app run --rm backend python -m app.cli kb-load-attack --download`.
- **Not tested:** the Dockerfiles and nginx config were written and the compose file was validated (`docker compose config`), but images could not be built where this project was made. See [Limitations](#limitations).

## Using the system

| Page | What you can do | Role |
| --- | --- | --- |
| Main Dashboard | Counts split by data mode, attack distribution, trust bands, alerts per day, agent activity | viewer |
| Network Monitoring | Upload files (with or without the full workflow), see jobs, accepted/rejected counts and reasons | analyst uploads |
| Threat Detection | Alerts with detection confidence, severity and detector; run detection over jobs | analyst runs |
| Threat Intelligence | Each provider's answer with mode (live/cached/mock), age and staleness; ATT&CK techniques; CVE lookup | analyst |
| Trust Evaluation | Every factor with its value or missing reason, coverage, band, weights in use; evaluate again | analyst evaluates |
| Incident Management | Incidents, status changes, similar past incidents, analyst feedback (true/false positive), legal hold | analyst |
| Response Center | Decide on an alert, preview commands, approve or reject network actions, policy rules R0–R9 | admin approves |
| Knowledge Graph | Neighbourhood of an address and paths between addresses (Neo4j) | viewer; paths analyst |
| Reports | Generate JSON, Markdown or PDF; redacted (default) or full; download with an SHA-256 check | full reports analyst |
| Agent Monitoring | Status of the seven agents, every workflow execution and its agent records; replay | admin replays |
| Settings | Service health, trust weights (read-only), knowledge-base status, users and roles | admin manages users |

Roles: **viewer** (read-only; internal addresses partly masked), **analyst** (investigate, upload, generate full reports), **admin** (approve network actions, manage users, audit).

**Response modes** (`RESPONSE_MODE` in `.env`):

- **simulation** (default): records what would be done and executes nothing.
- **dry_run**: also produces the exact commands, for preview.
- **authorized**: network actions (block an address, isolate a host) run only when **all** of these hold:
  - `RESPONSE_EXECUTION_ENABLED=true`;
  - an admin approves the action;
  - the target is inside `RESPONSE_LAB_CIDRS`;
  - the target is not in `RESPONSE_PROTECTED_TARGETS`;
  - an executor is configured. The only one shipped is `docker_iptables`, which adds a DROP rule inside one named lab container.

## Real, cached, mock, demo and historical data

The system labels where every piece of data came from and never mixes the labels.

| Label | Where it appears | Meaning |
| --- | --- | --- |
| **uploaded** | data mode of events, alerts, incidents | Files you upload as real traffic or logs |
| **historical** | data mode | Older data you import for analysis |
| **demo** | data mode | Sample or synthetic data, such as `datasets/sample_logs` |
| **live** | data mode | Reserved for live capture, which this version does not have (file-based only, as designed) |
| **live** intel | each intel finding | Fetched from VirusTotal, OTX or NVD during this run |
| **cached** intel | each intel finding | Taken from the local cache, with its age; marked **stale** when expired and the refetch failed |
| **mock** intel | each intel finding | From the built-in mock providers. These count toward trust **only for demo data** |
| graph / incident history | trust evaluation context, incident page | Past incidents from Neo4j and incident memory. Context only, **never part of the score** |

- **Runs and dashboards:** a workflow or detection run covers one data mode, and the dashboard splits every count by data mode.
- **Experiment output:** results from `evaluation/` carry their dataset hashes, and any run on synthetic data opens with a **SYNTHETIC** banner.

## Configuration

All settings live in `.env`. `.env.example` lists every setting with a comment. The backend refuses to start with an invalid value and names the problem.

| Group | Main settings |
| --- | --- |
| Security | `JWT_SECRET`, `ACCESS_TOKEN_MINUTES`, `ALLOW_SELF_REGISTRATION`, login limits |
| Databases | `POSTGRES_*` (owner, for migrations), `POSTGRES_APP_USER`/`PASSWORD` (the API's least-privilege role), `NEO4J_*`, `CHROMA_MODE` (`http` or `embedded`), `CHROMA_HOST`/`PORT`, `EMBEDDING_MODEL` (`minilm` or `hashing`) |
| Uploads | size limits, parser CPU/memory limits, concurrent jobs, uploads per user per hour |
| Detection | `CRITICAL_ASSETS`, `DETECTION_RULES_FILE`, `ML_MODEL_ID`, `MODEL_DIR` |
| Trust | `TRUST_CONFIG_FILE` (default `backend/app/trust/trust.yaml`) |
| Response | `RESPONSE_MODE`, `RESPONSE_EXECUTION_ENABLED`, `RESPONSE_LAB_CIDRS`, `RESPONSE_PROTECTED_TARGETS`, `RESPONSE_EXECUTOR` |
| Intel | `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `NVD_API_KEY` (all optional), `INTEL_LIVE_ENABLED`, `INTEL_TIMEOUT_SECONDS` |

**Versioned rule files.** These files are versioned. A version that has been used is never silently changed, so to change any of them, edit the values **and** the version together:

| File | Contents |
| --- | --- |
| `backend/app/detection/rules.yaml` | Detection thresholds, confidence parameters, severity table |
| `backend/app/intel/intel.yaml` | Reputation table, cache lifetimes, ATT&CK mapping |
| `backend/app/trust/trust.yaml` | Trust weights, source priors, thresholds. Invalid weights stop the backend |
| `backend/app/decision/policy.yaml` | Decision rules R0–R9 |

Every value in these files is **provisional** until the Phase 6 experiment is run on real data.

**LLM settings.** `LLM_PROVIDER` is validated and logged, but no language model is called in this version. Every explanation comes from deterministic templates. By design, an LLM may only ever word explanations; it never scores, decides or acts.

## Knowledge base, ML model and the Phase 6 experiment

All commands below run in the `backend` folder.

### Knowledge base (ChromaDB)

```powershell
.\.venv\Scripts\python.exe -m app.cli kb-load-attack --download                 # or --file C:\path\enterprise-attack.json
.\.venv\Scripts\python.exe -m app.cli kb-add-document --file C:\docs\nist-800-61r3.txt --title "NIST SP 800-61r3" --version r3 --licence "US public domain (NIST)"
.\.venv\Scripts\python.exe -m app.cli kb-status
.\.venv\Scripts\python.exe -m app.cli kb-rebuild                                 # after changing EMBEDDING_MODEL
```

- **Lookups:** retrieval uses an exact technique-id match first and similarity search second.
- **Manifest:** the manifest in `data/kb/` records each source's version, licence and SHA-256.
- **Switching embeddings:** the two embedding models are not interchangeable. Switching needs `kb-rebuild`, and the backend refuses a collection built with the other one.

### Training the ML detector

The design uses CICIDS2017 with the corrected DistriNet labelling:

- **Get the data:** download it from https://intrusion-detection.distrinet-research.be/CNS2022/ (original: https://www.unb.ca/cic/datasets/ids-2017.html).
- **Train:**
  ```powershell
  .\.venv\Scripts\python.exe -m app.cli train-model --version 2026.12-sample --max-rows-per-class 50000 `
    --csv D:\cicids2017\Monday.csv --csv D:\cicids2017\Tuesday.csv --csv D:\cicids2017\Wednesday.csv `
    --csv D:\cicids2017\Thursday.csv --csv D:\cicids2017\Friday.csv
  .\.venv\Scripts\python.exe -m app.cli list-models
  ```
- **Activate:** set `ML_MODEL_ID` in `.env` to the printed id, then restart the backend.
- **What training does:**
  - The model is a HistGradientBoosting classifier with balanced class weights.
  - Data is split by whole 5-minute time blocks, 60/20/20.
  - Probabilities are calibrated on the validation split (isotonic when every class has 1,000 or more validation flows, otherwise sigmoid).
  - The command reports the test split: precision, recall, F1, false-positive rate, Brier score and ECE.
- **Model files:** stored as `data/models/<sha256>.joblib` and loaded only if the hash and the scikit-learn version match. Never load model files from elsewhere: loading one runs code.

### Phase 6 experiment (baseline vs trust-aware)

```powershell
.\.venv\Scripts\python.exe -m evaluation.experiment hash D:\cicids2017\*.csv          # paste the lines into evaluation\datasets.yaml
.\.venv\Scripts\python.exe -m evaluation.experiment run --dataset cicids2017_distrinet `
  --data D:\cicids2017\Monday.csv D:\cicids2017\Tuesday.csv D:\cicids2017\Wednesday.csv D:\cicids2017\Thursday.csv D:\cicids2017\Friday.csv `
  --max-rows-per-class 200000 --out ..\results\experiment
.\.venv\Scripts\python.exe -m evaluation.experiment synthetic-check --out ..\results\synthetic   # pipeline check only
.\.venv\Scripts\python.exe -m evaluation.latency --database tacd_bench --out ..\results\latency
```

The experiment implements the design's methodology:

- **Data:** one frozen 5-minute block split and five model seeds.
- **Systems compared:** the conventional baseline (decisions from severity alone) and the full trust-aware pipeline.
- **Ablations:** no consensus, equal weights, calibrated weights, and uncalibrated detection confidence.
- **Sensitivity study:** simulated intel with 10% and 30% wrong verdicts.
- **Weight calibration:** a search over all 230,230 weight sets in steps of 0.05, on the validation split.
- **Metrics:** per-class detection measures, calibration, trust ROC-AUC and reliability, decision accuracy against the frozen table in `evaluation/reference_decisions.yaml`, false and missed escalation rates, and workload.
- **Statistics:** 95% bootstrap intervals, and a determinism check.

It writes `results.json` and `results.md`. Calibrated weights are reported, never written into `trust.yaml`; adopting them is your decision, with a new version.

`evaluation.latency` creates the named database and refuses one that already exists. It measures per-agent and end-to-end p50/p95, throughput and peak memory on your machine.

## Operations

All commands below run in the `backend` folder.

```powershell
.\.venv\Scripts\python.exe -m app.cli verify-audit                 # audit chain + every archive file
.\.venv\Scripts\python.exe -m app.cli retention --dry-run          # what retention would change
.\.venv\Scripts\python.exe -m app.cli retention                    # apply (schedule daily with Task Scheduler)
.\.venv\Scripts\python.exe -m app.cli retention-history
.\.venv\Scripts\python.exe -m app.cli recover-archives --dry-run
```

**Retention and audit evidence**

- Retention never deletes open or investigating incidents, or incidents on legal hold.
- Audit rows are archived before removal, and the archives stay verifiable. Audit evidence is never deleted automatically.

**Other routine work**

- **Backups:** follow [docs/backup_and_restore.md](docs/backup_and_restore.md).
- **Production:** HTTPS, secrets and admin access are covered in [docs/security_deployment.md](docs/security_deployment.md).
- **Logs:** they rotate daily in `data/logs/`.

## Tests

| What | Command (folder) | Result where this was built |
| --- | --- | --- |
| Backend suite | `.\.venv\Scripts\python.exe -m pytest -q` (backend) | 422 passed, 1 skipped (live three-database check), also from a clean install of this ZIP |
| Live databases | `$env:TACD_INTEGRATION="1"; .\.venv\Scripts\python.exe -m pytest -k real_services -s` (backend) | PostgreSQL and ChromaDB ok; Neo4j unavailable (not runnable there) |
| Real ATT&CK file | `$env:TACD_ATTACK_FILE="C:\path\enterprise-attack.json"; ...pytest -k real_attack` (backend) | passed |
| Frontend | `npm run typecheck; npm test; npm run build` (frontend) | type check clean, 6 passed, build ok |
| Browser walk-through | login, upload, all 11 pages, report download in Chrome | passed |

The suite includes fault injection for the five failures the design names: intel timeout, agent exception, invalid message, Neo4j down and PostgreSQL down (a real outage). It also covers the evaluation scripts. Database tests create and delete their own database, `<POSTGRES_DB>_test`. If PostgreSQL is unreachable they are **skipped** and listed, which is not a pass. Full details and measured numbers: [docs/test_report.md](docs/test_report.md).

## Security notes

**Database roles**

- Migrations use the owner account. The API connects as `POSTGRES_APP_USER`, which can only read and insert on audit tables.
- Rerun `provision-app-role` after every migration.

**Uploads are treated as hostile**

- Uploads are checked for extension, signature and size. They are stored under server-generated names.
- Parsing runs in a separate process with CPU, memory and wall-clock limits.
- PCAP payloads are never stored, and credentials and tokens are redacted.

**Viewers**

- Viewers see internal addresses partly masked, such as `10.0.x.x`, including inside text.
- Analysts and admins see full addresses, and raw downloads are audited.

**Single process**

- The login limiter and the upload job pool live in memory, so run **one** backend process (no `--workers`).

**Errors**

- When PostgreSQL is down, the API answers **503 `database_unavailable`** with `Retry-After`: nothing was processed, so retry.
- Errors never contain stack traces or database messages.

**Known vulnerabilities in chromadb 1.5.9**

- pip-audit reports five advisories against the Chroma *server* API, with no fixed release yet.
- The container is bound to 127.0.0.1 only. `CHROMA_MODE=embedded` avoids the network endpoint entirely.
- See [docs/security_deployment.md](docs/security_deployment.md) §7.

## API

All paths start with `/api/v1`. Interactive documentation is at `/api/v1/docs`, which lists 65 routes. Errors always look like `{"error": {"code", "message", "request_id", "details"?}}`.

| Area | Routes | Who |
| --- | --- | --- |
| System | `GET /system/live`, `/system/health`, `/system/agents` | anyone; agents: viewer |
| Auth | `POST /auth/register`, `/auth/login`, `/auth/logout`; `GET /auth/me`; admin: `GET /auth/users`, `PATCH /auth/users/{id}/role`, `POST /auth/users/{id}/deactivate\|reactivate` | — |
| Audit | `GET /audit/logs`, `/audit/verify`, `/audit/retention-runs` | admin |
| Monitoring | `POST /events/upload?source_type=&filename=&data_mode=&run_workflow=` (raw body), `POST /events` (JSON), `GET /events`, `/events/{id}`, `/events/jobs`, `/events/jobs/{id}`, `POST /events/jobs/{id}/reprocess`, `GET\|DELETE /events/jobs/{id}/raw` | viewer reads (masked); analyst writes; admin deletes |
| Detection | `POST /detection/run`; `GET /detection/alerts`, `/detection/alerts/{id}`, `/detection/statistics` | analyst runs |
| Intel | `POST /intel/assess/{alert_id}`, `/intel/investigate`; `GET /intel/assessments/{alert_id}`, `/intel/cve/{id}`, `/intel/mitre/{category}` | analyst |
| Trust | `POST /trust/evaluate/{alert_id}`; `GET /trust/evaluations`, `/trust/evaluations/{id}`, `/trust/weights`, `/trust/sources` | analyst evaluates |
| Response | `POST /response/decide/{alert_id}`; `GET /response/decisions`, `/response/actions`, `/response/actions/{id}/preview`, `/response/policy`; `POST /response/actions/{id}/approve\|reject` | admin approves |
| Incidents | `GET\|POST /incidents`, `GET /incidents/{id}`, `PATCH /incidents/{id}/status`, `GET /incidents/{id}/similar`, `POST /incidents/{id}/feedback`, `POST /incidents/feedback/{id}/void`, `PATCH /incidents/{id}/legal-hold` | analyst |
| Reports | `GET\|POST /reports`, `GET /reports/{id}/download` | full reports: analyst |
| Graph | `GET /graph/status`, `/graph/neighbourhood`, `/graph/path`; `POST /graph/project/{alert_id}` | viewer; path/project: analyst |
| Knowledge | `GET /knowledge/status`, `/knowledge/search`, `/knowledge/alerts/{id}` | analyst |
| Workflow | `POST /workflow/run`; `GET /workflow/executions`, `/workflow/executions/{id}`, `/workflow/replay/{id}` | analyst runs; admin replays |
| Dashboard | `GET /dashboard/summary`, `/dashboard/distributions`, `/dashboard/trends` | viewer |
| Live events | WebSocket `/ws/events`: send `{"token": "<access token>"}` as the first message | signed in |

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `Invalid configuration: ...` at backend start | The message names each bad setting, most often a `CHANGE_ME` value left in `.env` |
| `Trust settings: ...` at backend start | `trust.yaml` (or `TRUST_CONFIG_FILE`) has weights that do not sum to 1 or name an unknown factor |
| `py` is not recognised | Reinstall Python from python.org with the launcher, or use `python -m venv .venv` |
| `npm` is blocked by "running scripts is disabled" | Use `npm.cmd ci` and `npm.cmd run dev`, or run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| A port is already in use | Change `POSTGRES_PORT`, `NEO4J_*_PORT` or `CHROMA_PORT` in `.env` and run `docker compose up -d` again. For the backend, use `--port 8001` and change the proxy target in `frontend/vite.config.ts` |
| An image cannot be pulled | Set `NEO4J_IMAGE` or `CHROMA_IMAGE` in `.env` to an available tag |
| Neo4j refuses the password | It kept the first password. `docker compose down -v` resets it but deletes **all** database data |
| Graph page says *degraded* | Neo4j is not reachable. The system keeps working, and graph history is treated as missing |
| Knowledge base *unavailable* | Start the Chroma container (`docker compose up -d`) or set `CHROMA_MODE=embedded`; then run `kb-load-attack` |
| MiniLM download fails (offline) | Set `EMBEDDING_MODEL=hashing` (offline, lexical) and run `kb-rebuild` |
| Database tests are skipped | Start Docker Desktop and `docker compose up -d`, then rerun pytest |
| API answers 503 `database_unavailable` | PostgreSQL is down; nothing was processed. Start it and retry the request (uploads too) |
| Badge shows *polling* instead of *live* | The WebSocket is blocked (proxy or VPN). Pages still refresh every 10 seconds |
| Upload refused with 429 | `UPLOADS_PER_USER_PER_HOUR` reached (default 10); refused uploads count too |
| No ML alerts | Expected until you train a model and set `ML_MODEL_ID`; the ML detector then reports *unavailable* |

## Limitations

These are stated plainly so that no result is over-read.

**Not verified where this was built**

- **Windows.** Development and every test run used Linux (Python 3.12, PostgreSQL 16, Node 22). The PowerShell, VS Code and Windows-specific code paths were written for Windows but not executed there. That includes the parser's watchdog limits, which replace `setrlimit` on Windows.
- **Docker images.** No Docker daemon was available. The compose file was validated, but the backend and frontend images, nginx and the full `--profile app` stack were not built or run.
- **Neo4j.** It could not run. Graph projection was tested against a recording driver and the degraded mode against a real, unreachable driver, but no query has run against a live Neo4j.
- **Live intel.** VirusTotal, OTX and NVD were never called live (no keys, no outbound access). The clients were tested with mocked HTTP: success, timeout, 429, bad key and stale cache.
- **MiniLM embeddings.** They could not be downloaded. The knowledge base was tested with the offline `hashing` embeddings, in embedded mode and against a real Chroma HTTP server.
- **The `docker_iptables` executor.** Only its command building and the five-condition gate are tested; it was never run against a container.

**Not yet done (needs your data or your decision)**

- **No ML model has been trained on real data.** The ML pipeline is tested on synthetic flows only.
- **The Phase 6 experiment has not been run on CICIDS2017.** The scripts run end to end on synthetic data, which is a pipeline check, not a result. Every trust weight, prior, threshold and detection parameter is still provisional.
- **One finding from the synthetic run applies to the real experiment too.** Offline, with one detector and no intel, the constant factors put a floor of about 64 under the trust score. Even at detection confidence 0, trust stays near 64, so R4 (deprioritize) cannot fire and every ML alert is warned or escalated. Whether calibrated weights fix this is a Phase 6 question.
- **No LLM is used.** Explanations are templates (see Configuration).
- **No live capture.** Input is file-based, as designed.

**Design limits to keep in mind**

- **Single process.** Run one backend process: the login limiter and job pool are in memory.
- **chromadb 1.5.9** carries five published advisories with no fixed release (see Security notes).

## Project layout

```
trust-aware-cyber-defense/
├── backend/
│   ├── app/
│   │   ├── agents/       the seven agents and BaseAgent (validated messages, execution records)
│   │   ├── api/          routes: auth, audit, monitoring, detection, intel, trust, response, incidents,
│   │   │                 reports, graph, knowledge, workflow, dashboard, live (WebSocket), system
│   │   ├── collection/   parsers (PCAP, Zeek, Suricata, JSON), redaction, isolated parser worker, samples
│   │   ├── detection/    rules.yaml, confidence formula, severity, evidence roots, rule engine
│   │   ├── ml/           features, training and calibration, model registry, ML detector
│   │   ├── intel/        intel.yaml, VirusTotal/OTX/NVD clients, mocks, cache, ATT&CK mapping
│   │   ├── trust/        trust.yaml, deterministic engine, factor inputs
│   │   ├── decision/     policy.yaml (R0–R9), deterministic policy
│   │   ├── response/     action planning, safety gate, executor
│   │   ├── reports/      JSON, Markdown and PDF builder
│   │   ├── knowledge/    ChromaDB store and sources (ATT&CK, documents, incident memory)
│   │   ├── graph/        Neo4j projection and queries, degraded mode
│   │   ├── workflow/     LangGraph workflow and replay
│   │   ├── core/ models/ schemas/ services/   security, 22 tables, message envelope, audit, ingestion, retention
│   │   ├── cli.py config.py database.py main.py
│   ├── evaluation/       Phase 6 experiment, latency benchmark, reference table, dataset manifest
│   ├── migrations/       Alembic 0001–0003
│   ├── tests/            pytest suite (backend, workflow, fault injection, evaluation)
│   ├── Dockerfile
│   └── requirements.txt, requirements-dev.txt
├── frontend/             React 19 + Vite + TypeScript + Tailwind (11 pages), Dockerfile, nginx.conf
├── datasets/sample_logs/ synthetic PCAP, Zeek, Suricata and JSON samples (documentation IP ranges only)
├── docs/                 technical design, test report, backup/restore, security and deployment
├── scripts/              environment verification (PowerShell and Python)
├── .vscode/              tasks, launch configurations, settings, extensions
├── docker-compose.yml    databases; the "app" profile adds backend and frontend
└── .env.example
```
