# Test report — version 1.0.0

Everything below was executed on 6 December 2026, in the environment where the project was built. Nothing is estimated or copied from elsewhere. Where something could not be run, this report says so instead of reporting a result.

**Environment.** Linux x86_64 with 2 CPUs and 7 GB RAM. Python 3.12.3, PostgreSQL 16, Node.js 22.23.5 and Chrome (headless, driven by Playwright).

Not available there:
- a Docker daemon;
- Neo4j;
- outbound access to VirusTotal, OTX, NVD and Hugging Face.

A real ChromaDB 1.5.9 server was started from the pinned Python package for the HTTP-mode checks.

## 1. Clean-room install from the delivered ZIP

The ZIP was extracted into an empty folder, and every step below ran from that copy only:

1. `.env` was created from `.env.example` by replacing the `CHANGE_ME` values. `POSTGRES_DB` pointed at a new, empty database.
2. A new virtual environment was created, and `pip install -r requirements.txt -r requirements-dev.txt` ran. `pip check` reported no broken requirements.
3. `alembic upgrade head` (0001→0003), `provision-app-role` (no problems), `create-admin`, and `kb-load-attack --file` with the real `enterprise-attack.json` all ran. That loaded 706 passages into the Chroma **server**, with no mapping problems.
4. **The full backend suite ran from the extracted copy: 422 passed, 1 skipped.** The skipped test is the live three-database check, which is opt-in.
5. `npm ci`, `tsc --noEmit` and `vitest` ran: the type check was clean and 6 of 6 tests passed.
6. The backend and frontend were started with the README commands, then Chrome was driven as the admin:
   - **Login:** the badge shows **live**, so the WebSocket works through the Vite proxy.
   - **Uploads:** all five samples went up as *demo* with *run the full workflow* ticked.
   - **Dashboard:** 111 demo events and 5 alerts. **Incident Management** lists 5 incidents.
   - **Incident page:** the brute-force incident shows the five measures separately (trust 69.97, coverage 0.7, confidence *Not yet quantified*, detection confidence 0.9116, severity high), rule R7 and its reasons, and the response actions.
   - **Report:** a PDF was generated on the Reports page, downloaded through the authenticated API and checked to be a valid PDF.
   - **Errors:** no browser console errors and no HTTP 4xx/5xx responses during the whole walk-through.

   Screenshots: [docs/screenshots/](screenshots/).

On the first attempt from the extracted copy, step 4 gave **1 failed, 421 passed, 1 error**. Both problems were in the test set-up, not the application, and were fixed (see section 7). The numbers above come from the rerun after the fix.

## 2. Backend tests

| Run | Result |
| --- | --- |
| Clean venv from the pinned requirements, real ATT&CK file enabled | 424 passed, 1 skipped (before two obsolete dependency tests were removed) |
| Extracted ZIP (final code), real ATT&CK file enabled, live Chroma server reachable | **422 passed, 1 skipped** |
| Live three-database check (`TACD_INTEGRATION=1`) | PostgreSQL **ok**, ChromaDB **ok** (real server), Neo4j **unavailable**, so the test **fails here by design**: it asserts all three are up. Run it on your PC with `docker compose up -d` |

The suite has 423 tests. The largest groups are:

| Area | Tests |
| --- | --- |
| Configuration | 39 |
| Intel providers | 32 |
| Detection rules | 28 |
| ML pipeline | 26 |
| Security | 21 |
| Parsers | 21 |
| Auth API | 21 |
| Detection foundation | 19 |
| Collection | 19 |
| Ingestion isolation | 18 |
| Trust engine | 16 |
| Database | 16 |
| Audit archives | 16 |

The phase 3.9–6 additions:

| Area | Tests |
| --- | --- |
| Workflow | 8 |
| Knowledge and graph | 8 |
| Intel agent | 8 |
| Evaluation scripts | 7 |
| Decision policy | 7 |
| Trust agent | 7 |
| Fault injection | 6 |
| Response | 6 |
| Reports | 4 |
| Live events and end to end | 2 |

The test fixtures are **hermetic**: the result does not depend on what your `.env` can reach.
- Neo4j points at a closed port.
- ChromaDB runs embedded in a temporary folder.
- Intel keys are cleared, and outbound intel HTTP is refused.

The only exceptions are tests that inject their own mock, and the opt-in live checks.

## 3. Frontend

| Check | Result |
| --- | --- |
| `tsc --noEmit` | clean |
| `vitest run` | 6 passed: the five measures under separate labels, missing values shown as "—" (never 0), data-mode labels, backend error messages with request id |
| `npm run build` | built: 371 kB JS (117 kB gzip), 20 kB CSS |
| API paths used by the pages | 41 paths checked against the backend's OpenAPI schema: all exist |
| Browser walk-through | see section 1; also run earlier as analyst over all 11 pages and as viewer over 5, with no errors |

## 4. Fault injection (design: Metrics › Failure handling)

Every fault the design names is injected into the real workflow (`tests/test_fault_injection.py`), and each is handled as the policy requires: **6 of 6 tests pass, covering 5 of 5 faults**.

| Fault | How it is injected | What the design requires | Result |
| --- | --- | --- | --- |
| Intel timeout | Both providers raise a read timeout | Provider unavailable, reputation missing (never filled), coverage drops, run continues | pass |
| Agent exception | The Trust Evaluation agent raises | Branch stops; decision R0 Investigate; no network action | pass |
| Invalid message | The analysis message carries an unsupported schema version | Envelope rejected; decision Investigate | pass |
| Neo4j down | Graph on a closed port | Degraded mode recorded; graph history missing (not "none"); decisions still made | pass |
| PostgreSQL down before a run | Database stops accepting connections and existing ones are killed | 503 `database_unavailable`; upload refused; health shows it; nothing stored; retry works afterwards | pass |
| PostgreSQL lost during a run | Database killed after the first analysis | 503; no decision and no response action stored | pass |

`tests/test_workflow.py` also covers failures of the analysis, decision and response agents, and an unusable batch.

## 5. Security checks

| Check | Result |
| --- | --- |
| Bandit (`app/`, `evaluation/`, 11,013 lines) | 0 findings |
| pip-audit (`requirements.txt`) | 5 advisories, all in **chromadb 1.5.9** (server API), no fixed release; documented in docs/security_deployment.md §7 |
| npm audit | 0 vulnerabilities |
| ZIP contents | no `.env`, virtual environments, `node_modules`, build output or runtime data; `.env.example` present |

## 6. Performance (`evaluation/latency.py`)

These figures describe a 2-CPU Linux build machine, not your PC. Raw output: [results/latency-build-environment/latency.json](../results/latency-build-environment/latency.json).

**Setup**
- 5 repetitions. Each upload is a new PCAP of 20,600 packets: 5,000 background TCP sessions and 10 port-scan sources. That gives 5,300 flow events and 10 alerts per run, 50 alerts in total.
- Intel mocks only. Neo4j unreachable (degraded mode). Embedded Chroma.
- The in-process API was used, so request handling is included and network latency is not.

**Per agent (ms)**

| Agent | n | p50 | p95 |
| --- | --- | --- | --- |
| Threat Detection (one run per upload) | 5 | 439 | 470 |
| Threat Analysis | 50 | 53 | 66 |
| Trust Evaluation | 50 | 16 | 22 |
| Decision | 50 | 9 | 12.5 |
| Response | 50 | 7 | 9 |
| Report Generation | 50 | 11 | 16 |

**End to end (s)**

| Stage | p50 | p95 |
| --- | --- | --- |
| Collection (upload, isolated parsing, storage) | 7.8 | 8.3 |
| Workflow (10 alerts) | 1.7 | 1.8 |
| Upload to last report | 9.5 | 10.1 |

**Throughput and memory**
- **Throughput:** 671.5 events/s through collection, and 554.2 events/s end to end.
- **Peak memory** of the API process: 503 MB. Parser workers are not reported, because Linux carries the parent's peak into a spawned child, which makes that figure meaningless.
- **Decisions:** all 50 alerts were decided **R1 Investigate**. These scan sources have no intel, there is one detector and no feedback history, so coverage is 0.55, below the 0.6 minimum. That is the policy working as designed, not an error.

## 7. Defects found and fixed in this final round

| Defect | Found by | Fix |
| --- | --- | --- |
| A PostgreSQL outage returned a generic 500 "unexpected error" | New fault-injection test | Connection-level database errors now return 503 `database_unavailable` with `Retry-After`; driver text only in the log |
| An envelope with an unsupported `schema_version` (for example `9.9`) was accepted | New fault-injection test | The envelope accepts only supported versions; others are rejected at the boundary like any invalid message |
| Two workflow tests depended on what the developer's `.env` could reach. With a live Chroma server (as on your PC), `knowledge_retrieval` became `ok` and the test failed. Real intel keys in `.env` could also have reached the real services from tests | Clean-room run from the ZIP | Test fixtures made hermetic (section 2) |
| Intermittent `DROP DATABASE ... WITH (FORCE)` "permission denied to terminate process" in test teardown, most likely a passing autovacuum worker (possible only where the owner is not a superuser) | Clean-room run from the ZIP | The test helper retries the drop for up to 10 s |
| The event-order assertion in the workflow test predated upload events on the live bus | Full suite | Test updated: upload events first, then the workflow's own events |
| The browser asked for `/favicon.ico` and got a 404 | Browser walk-through | Inline icon in `index.html` |

## 8. Phase 6 experiment — pipeline check on SYNTHETIC data only

> **Not a result.** The design's experiment needs CICIDS2017, which could not be downloaded here. The scripts were run on generated flows only to prove they work end to end. These numbers say nothing about real traffic. Full output, with a SYNTHETIC banner: [results/synthetic-check/results.md](../results/synthetic-check/results.md).

**Run settings**
- 40,000 generated flows with deliberately overlapping classes.
- One frozen split, five model seeds (42–46) and 1,000 bootstrap resamples.
- The test split held 2,834 alerts: 2,431 true and 403 false.
- 0 determinism mismatches.

**What worked**
- Every system and ablation ran: baseline, proposed, no consensus, equal weights, calibrated weights, uncalibrated detection confidence, and simulated intel with 10% and 30% wrong verdicts.
- The weight search covered all 230,230 sets.
- Metrics and bootstrap intervals were written for each seed.

**One structural observation.** It follows from the formula and the provisional weights, not from the synthetic data, so check it on CICIDS2017:
- In this offline setting, with one detector and no intel, the factors that do not vary (source reliability 0.65, seeded precision, evidence quality 1 and freshness 1) put a floor of about 64 under the trust score.
- So no ML alert can fall below 50 or 25. Every alert is warned or escalated, and R4 (deprioritize) never fires.
- On the synthetic data, the proposed system therefore warned on every false alert, while the severity-only baseline logged most of them. H1 came out negative there.
- With simulated intel, the false escalation rate dropped to about 0.12 (10% wrong) and about 0.31 (30% wrong).
- Calibrated weights changed decisions in only some seeds.

Whether calibrated weights fix this on real data is exactly what the Phase 6 experiment has to answer.

## 9. Not verified here

| Item | Status |
| --- | --- |
| Windows and PowerShell | All commands were written for Windows; none were executed on Windows. That includes the parser worker's Windows watchdog limits (Linux uses `setrlimit`) |
| Docker images and the `--profile app` stack | Compose file validated with `docker compose config`; images not built (no daemon) |
| Neo4j | Not runnable. Projection tested with a recording driver and degraded mode with the real driver; no query has run against a live Neo4j |
| Live VirusTotal, OTX and NVD | Not called (no keys, no outbound access); clients tested with mocked HTTP |
| MiniLM embeddings | Not downloadable; the knowledge base was tested with the offline `hashing` embeddings |
| `docker_iptables` executor | Command building and the five-condition gate tested; never executed against a container |
| ML on real data and the Phase 6 experiment on CICIDS2017 | Not run; see section 8 |
