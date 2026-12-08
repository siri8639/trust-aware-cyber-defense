# Trust-Aware Multi-Agent Cyber Defense System — Phase 1 Technical Design

> **Document status:** approved Phase 1 design, revision 2 (6 December 2026). This is the design record; it is kept as approved.
> Current implementation status is in the project [README](../README.md).
> One later, approved addition is not in the body below: the Phase 3.1 review added three supporting tables
> (`audit_checkpoints`, `retention_runs`, `pending_file_deletions`) in migration `0002`. See `backend/migrations/versions/0002_review_hardening.py`.

Author: Krishna · First issued 5 December 2026

## Summary

Phase 1 settles the architecture, the agent contracts, the trust model and the order of work. No project code has been written yet, and Phase 2 starts only after your approval.

Revision 2 (6 December 2026) applies the review corrections listed in the change log at the end. This is still a design document: no project code has been written or tested.

The system reads recorded network evidence (PCAP, Zeek logs, Suricata eve.json, JSON events). Seven agents, run as one LangGraph workflow, turn that evidence into a trust-scored, explained decision. Responses run in simulation mode by default.

Six design choices shape everything else:

- **Deterministic core.** The trust engine and the decision rules are plain, testable Python. An LLM may only write explanations. It never decides, scores or executes.
- **Files first.** Initial operation uses uploaded files, not live capture. This works on Windows without capture drivers and keeps results reproducible.
- **Honest data labels.** Every event, intel result and dashboard number carries a mode: live, uploaded, historical, cached, mock or demo.
- **Missing data stays missing.** Unknown trust factors are left out and reported, never filled with a guess.
- **Separate measures.** Trust score, coverage, confidence, detection confidence and severity are reported as separate values. Confidence is not yet quantified, and the system says so.
- **Postgres is the source of truth.** Neo4j and ChromaDB are derived stores that can be rebuilt from Postgres.

## Architecture

```mermaid
flowchart TB
    IN["PCAP, Zeek, Suricata, JSON files"] --> A1
    subgraph WF["LangGraph workflow"]
        A1["1 · Log Collection"] --> A2["2 · Threat Detection"]
        A2 --> A3["3 · Threat Analysis and Intel"]
        A3 --> A4["4 · Trust Evaluation"]
        A4 --> A5["5 · Decision"]
        A5 --> A6["6 · Response"]
        A6 --> A7["7 · Report Generation"]
    end
    A7 --> UI["SOC dashboard (React)"]
    RAG["Knowledge retrieval (RAG)<br/>ChromaDB · MITRE, NIST and CVE text"] --> A3
    INTEL["Threat intel providers<br/>live, cached or mock · rate-limited"] --> A3
    KG["Neo4j graph + incident memory<br/>past incidents for the same IP"] --> A4
    POL["Decision policy (YAML)<br/>rules R0–R9, first match wins"] --> A5
    A6 -. "lab targets only · admin approval" .-> EXE["Response executor"]
    WF --> PG["PostgreSQL<br/>source of truth for all agent output"]
    style A4 stroke-width:3px
```

*Trust is scored before any decision, and every step lands in Postgres.*

Agents run top to bottom inside one LangGraph workflow. The dashed link to the executor is closed by default: it opens only for approved actions on lab targets. Neo4j and ChromaDB are rebuilt from Postgres if lost.

## Agent contracts

Each agent is a class with a fixed name, a typed Pydantic input and output, structured logging and a status record. Agents never call each other directly. They read from and write to the shared workflow state.

The unit of work is an **alert**, not a single packet or log line. Port scans, brute force and DoS only show up across many events in a time window. So the Collector and Detector run over an ingestion batch, and each resulting alert then runs through the rest of the graph.

| # | Agent | Input | Output | If it fails |
| --- | --- | --- | --- | --- |
| 1 | Log Collection | Uploaded file or JSON events | `NormalizedEvent[]`: id, timestamp (original event time, or marked absent), IPs, ports, protocol, event type, source, provenance (file hash, record offset), data mode | Bad records are rejected with a reason. The batch reports accepted vs rejected counts. |
| 2 | Threat Detection | Normalized events for a time window | `Alert[]`: category, detection confidence with its basis, severity with its basis, method (rule, IDS, ML, anomaly), detector, rule and model versions, evidence references, evidence root ids | No alert is produced. Detector errors are logged and shown, never treated as "clean". |
| 3 | Threat Analysis and Intelligence | One alert | `ThreatAssessment`: indicators, intel findings with provider, mode, fetch time and staleness, ATT&CK techniques with mapping basis, CVEs, severity adjustment, conflicts, missing items | Each unavailable provider is recorded as unavailable. Nothing is invented. |
| — | Knowledge Retrieval (tool node) | Alert category and techniques | Retrieved passages with document and section references | Explanation falls back to templates. |
| 4 | Trust Evaluation | Alert, assessment, history | `TrustEvaluation`: trust score, coverage, confidence status, per-factor values and basis, weight-set version, flags, explanation | Decision is forced to Investigate. |
| 5 | Decision | All of the above | `Decision`: action, rule id, policy version, reasons, approval needed | Defaults to Investigate. Never Deprioritize, Block or Isolate. |
| 6 | Response | Decision | `ResponseAction[]` with mode, target, authorization and execution status | Action recorded as failed. Nothing retried automatically. |
| 7 | Report Generation | Stored incident id | Report as JSON, Markdown and PDF, in redacted and full variants | Report marked incomplete, listing missing parts. |

The spec lists threat intelligence both as part of Agent 3 and as its own item on the monitoring page. This design keeps it inside Agent 3, which the spec allows, so there are seven agents.

### Shared state and messages

The LangGraph state holds: execution id, event ids, normalized events, detection result, threat assessment, retrieved knowledge, trust evaluation, decision, response, report, a status entry per agent, the versions in force (detector, model, weight set, policy) and an error list.

Every agent output is wrapped in a message envelope: message id, execution id, sender agent, schema version, timestamp, payload and evidence references. The envelope is validated at each node boundary. An invalid message stops that branch and is recorded.

**Safety rule:** if any agent before Decision fails or returns invalid data, the Decision agent can only choose Investigate. One broken agent can never silently produce Deprioritize, Block or Isolate.

## Detection confidence, severity and trust

Three values describe every alert, and each answers a different question. None of them is computed from another.

| Measure | Question it answers | Produced by | Range |
| --- | --- | --- | --- |
| Detection confidence | How strongly does this detector's own evidence match the attack pattern? | Detection agent | 0–1 |
| Threat severity | How much harm if the alert is real? | Detection agent, adjusted by Agent 3 | low, medium, high, critical |
| Trust score | How reliable is the whole body of evidence behind the alert? | Trust agent | 0–100 |

Detection confidence is one of the seven trust inputs. Severity never enters the trust score; only the decision policy uses it. Every alert stores a `confidence_basis` and a `severity_basis` saying how each value was produced and whether it is provisional.

### Rule-based detection

Each rule defines a measurement x over a time window and a threshold θ greater than 0. An alert is raised only when x ≥ θ. The excess ratio is r = x ÷ θ, so r ≥ 1 for every alert.

```latex
DC = c_0 + (1 - c_0)\left(1 - 2^{-(r-1)/h}\right), \qquad r \ge 1
```

Here c0 is the confidence exactly at the threshold, and h is how many extra multiples of θ close half of the remaining gap to 1. DC starts at c0 when r = 1 and rises toward 1 without reaching it. The result is clamped to the range 0 to 0.99 as a numeric safeguard.

The defaults c0 = 0.5 and h = 1 are **provisional**. At exactly the threshold a rule sits on its own decision boundary, so 0.5 states no lean either way. With h = 1, twice the threshold gives 0.75 and three times gives 0.875. These numbers are not measured. Phase 6 fits c0 and h per rule on the validation split and stores the fitted values with the rule version.

| Rule | Measurement x | Window | θ (provisional) |
| --- | --- | --- | --- |
| Port scan | Distinct destination ports from one source to one host | 60 s | 20 |
| Brute force (SSH, FTP, web login) | Failed logins from one source to one service | 5 min | 10 |
| DoS | Connections or requests from one source to one service | 10 s | 500 |
| DDoS | Distinct sources each exceeding a per-source rate to one service | 10 s | 50 |

All thresholds are starting values, kept in the rule file and tuned on the validation split. For example, a port scan touching 60 ports gives r = 3 and DC = 0.875.

Signature-style rules, such as an SQL injection pattern in a URI, either match or do not, so there is no ratio to scale. Each such rule has a provisional prior of 0.6, replaced in Phase 6 by the rule's measured precision on the validation split. Statistical anomaly rules use the same formula, with x as a z-score against the training baseline and a provisional θ of 3.

### Suricata alerts

Suricata priority 1, 2 and 3 is mapped to 0.9, 0.7 and 0.5. This mapping is **provisional** and has known limits:

- Priority ranks how important a classification is. It comes from the ruleset's classification config or a signature override. It is not a probability that the alert is correct.
- One priority level covers signatures of very different accuracy.
- Rulesets and local tuning change priorities, so the same traffic can get different values.

Phase 6 runs Suricata over the dataset PCAPs and replaces the mapping with measured precision per priority level, and per signature where there are enough samples. Until then, each Suricata alert's basis says the value is provisional.

### ML detection

The classifier is trained on the training split and then frozen. Its scores are calibrated with scikit-learn's CalibratedClassifierCV, fitted on the validation split. Isotonic calibration is used when a class has at least 1,000 validation samples; otherwise sigmoid (Platt) scaling, because isotonic calibration overfits small samples.

Calibration is checked on the test split with the Brier score, expected calibration error and a reliability diagram. Detection confidence is the calibrated probability of the predicted attack class. If expected calibration error exceeds 0.05 (provisional acceptance level), ML alerts carry an "uncalibrated" basis and a low-detection-confidence flag.

### Severity

Each category has a base severity in a configuration table: port scan low, brute force medium, DoS medium, DDoS high, SQL injection high, malware-related high. These are **provisional** and need your review.

Severity rises one level per condition, up to critical: the target is on the configured critical-asset list; a brute force is followed by a successful login from the same source; or intel confirms an internal host is talking to known malware infrastructure. Severity never depends on detection confidence or trust.

## Trust scoring methodology

The trust score measures how reliable the available evidence behind an alert is. It is the spec's weighted sum, computed only over the factors that have real data. **Coverage**, reported beside it, is the share of the total intended factor weight that had data.

```latex
T = 100 \times \frac{\sum_{i \in A} w_i f_i}{\sum_{i \in A} w_i}, \qquad C = \sum_{i \in A} w_i
```

Here A is the set of factors with data, each factor f is between 0 and 1, and the weights w are non-negative and sum to 1. When coverage is below 0.6, the alert is flagged as having insufficient evidence. Missing factors are never filled with a guessed value such as 0.5.

### Trust score, coverage and confidence

These are three different quantities. The API, dashboard and reports always show them separately.

- **Trust score** (0–100) measures how reliable the available evidence is, using the formula above.
- **Coverage** (0–1) is how much of the intended factor weight had real data. It says how much of the picture the score rests on. Below 0.6 the alert is flagged as having insufficient evidence.
- **Confidence** would say how certain the system is that its own assessment is right. There is no defensible independent way to compute it yet, so it is **not yet quantified**. Every score is shown with "confidence: not yet quantified", and confidence is never shown as equal to coverage.

The example below is illustrative. Alert A is a JSON event with no original timestamp, from an unknown sensor type, with no intel, no feedback history and one evidence root.

|  | Alert A | Alert B |
| --- | --- | --- |
| Factors with data | Detection confidence 0.90, evidence quality 0.90 | All seven, each 0.90 |
| Coverage | 0.30 | 1.00 |
| Trust score | (0.18 + 0.09) ÷ 0.30 × 100 = 90 | 90 |
| Decision | R1: Investigate | Can reach R6 (Recommend blocking) if severity is high and the source is external |

Both score 90, but A's score rests on one detector's opinion of itself and the completeness of one record. Nothing independent supports it. B's 90 is backed by sensor reliability, the detector's track record, threat intel, an independent second evidence root and fresh data. A high score with low coverage only says that the little evidence available looks consistent. That is why coverage is shown next to every score and enforced by rule R1.

### Factor definitions

| Factor | Default weight | How it is measured | When it is null |
| --- | --- | --- | --- |
| Source reliability | 0.15 | Configured prior per sensor class (Suricata signature, Zeek notice, custom rule, ML model). Provisional, documented and editable in Settings. | Sensor class not in the configuration |
| Detection confidence | 0.20 | From the detector, using the methods in the detection confidence section | Never; every alert has one |
| Historical detector precision | 0.15 | Share of this detector's verified alerts that were real attacks: the Beta(1 + TP, 1 + FP) mean, explained below | Fewer than 10 verified outcomes |
| Source reputation | 0.15 | Reputation of the suspicious indicator from live or cached intel (VirusTotal detection ratio, OTX pulses), mapped to 0–1 by a provisional documented table. Stale cached intel is used and flagged. | No intel, or only mock intel outside demo mode |
| Agent consensus | 0.15 | Agreeing independent evidence roots ÷ all independent roots that assessed the same entity and category | Only one independent root |
| Evidence quality | 0.10 | 0.5 × required-field completeness + 0.3 × min(1, observations ÷ the rule's required count) + 0.2 × raw evidence retained (1 or 0). Sub-weights provisional. | Never |
| Information freshness | 0.10 | 2^(−age ÷ half-life), using the older of the event age (half-life 1 hour) and the intel age (half-life 7 days). Half-lives provisional. | The source record has no original event time; collection time is never used as a stand-in |

Detection confidence and evidence quality are always present, so coverage is never below 0.30.

These weights are a starting point. Phase 6 calibrates them on a labelled validation split and reports the result on a separate test split.

### Historical detector precision

This factor measures precision: of the alerts a detector raised that an analyst later verified, what share were real attacks. It is not accuracy. Alert feedback never reveals missed attacks or correctly ignored benign traffic, so accuracy cannot be estimated from it.

Counts are kept per detector, rule and rule version. TP is the number of verified true positives and FP the number of verified false positives, both from feedback an analyst or admin marked as verified.

```latex
\hat{p} = \frac{1 + TP}{2 + TP + FP}
```

This is the mean of Beta(1 + TP, 1 + FP): a uniform prior updated by each verified outcome. Updates follow these rules:

- New verified feedback adds 1 to TP or FP for that detector, rule and rule version.
- A corrected verdict moves one count from one side to the other. The earlier record stays in the audit log.
- Feedback voided by an admin is removed from the counts.
- Feedback is stored as dated records. Each evaluation uses only feedback recorded before it, so old trust scores stay reproducible.
- A new rule version starts again from zero.
- Unverified comments never change the counts.

The factor stays null until TP + FP reaches 10, as the spec asks. With only 10 outcomes the estimate is still rough, so Phase 6 reports its stability and reviews the threshold.

### Correlated evidence

Every piece of evidence carries an **evidence root id**: a hash of the raw observation it came from, such as a Suricata alert id or a flow fingerprint. Consensus counts roots, not agents. If the rule engine and the ML model both fire on the same flow, that is one root and one vote.

Consensus is agreeing roots ÷ (agreeing + contradicting roots). A root contradicts the alert when it assigns a different category to the same entity in the same window, or when verified intel marks the entity benign. Any contradicting root raises the conflict flag.

One limit remains. Two intel providers might share an upstream feed, and the system cannot detect that. This is documented as a known limitation.

### Bands and flags

Scores map to bands: High 75 and above, Medium 50–74, Low 25–49, Very low under 25. The engine also raises flags: low detection confidence (below 0.5), conflicting evidence, unreliable source (reliability below 0.4), unknown source, stale intel and insufficient evidence (coverage below 0.6). Every evaluation stores the weight-set version used, so old scores stay reproducible after weights change.

### Worked example (illustrative)

An SSH brute-force alert from a Zeek-based rule has: source reliability 0.80, detection confidence 0.85, historical detector precision null (only 3 verified outcomes), reputation 0.90 (live OTX), consensus null (one root), evidence quality 0.90, freshness 0.95.

Available weight is 0.70. The weighted sum is 0.61. The score is 0.61 ÷ 0.70 × 100 = 87.1, with coverage 0.70 and confidence not yet quantified. The explanation names both missing factors and why they are missing.

### Trust engine test cases

The trust engine is a pure function of its inputs and the weight-set version, with no clock reads or randomness inside. These cases are written as unit tests in Phase 3.5.

| # | Case | Input | Expected result |
| --- | --- | --- | --- |
| 1 | All seven factors available | Every factor has a value | Score equals the exact weighted sum × 100; coverage 1.00 |
| 2 | Some factors missing | Historical detector precision and consensus null | Score renormalised over the other five; coverage 0.70; both listed as missing with reasons |
| 3 | All optional factors missing | Only detection confidence and evidence quality | Coverage 0.30; insufficient-evidence flag; decision R1 Investigate |
| 4 | One independent root | A single Zeek-based alert | Consensus null, never 1.0 |
| 5 | Several detectors, one root | Rule and ML model fire on the same flow | Counted as one root; consensus null |
| 6 | Conflicting evidence | A second root gives a different category for the same entity | Consensus below 1; conflict flag; decision R3 |
| 7 | Stale threat intel | Cached intel past expiry, refetch failed | Reputation used and flagged stale; freshness uses the intel age |
| 8 | Unknown source type | Sensor class not in the configuration | Source reliability null; unknown-source flag |
| 9 | Manipulated feedback | Unverified, voided and post-evaluation feedback added | Score unchanged; only verified feedback recorded before the evaluation counts |
| 10 | Invalid or negative weights | A weight of −0.1, or a non-number | Weight set rejected with a clear error; at startup the app refuses to start |
| 11 | Weights not summing to 1 | Sum of 0.95 | Rejected (tolerance 1e-6); never silently rescaled |
| 12 | Score boundaries | All available factors 0, then all 1 | Exactly 0 and exactly 100; never NaN or outside 0–100 |
| 13 | Coverage boundary | Coverage 0.59, then 0.60 | 0.59 flagged as insufficient; 0.60 passes |
| 14 | Reproducibility | Same inputs and weight-set version, run in a separate process | Identical score, factors and explanation text |

Randomised tests add a general check: for any factor values in 0–1 and any valid weight set, the score stays within 0–100 and coverage equals the sum of the available weights.

## Decision policy and response safety

Decisions come from an ordered rule list in a versioned YAML policy file. Rules are checked from top to bottom and the first match wins. The rule id and policy version are stored with every decision. Safety rules come first, so failed checks, thin evidence, critical alerts and conflicts are never set aside because of a low trust score. An LLM can describe a decision but cannot change it.

1. **R0** Any upstream agent failed or sent invalid data → Investigate.
2. **R1** Coverage below 0.6 → Investigate.
3. **R2** Critical severity with trust below 50 → Investigate.
4. **R3** Conflicting evidence → Investigate, or Escalate if severity is high or critical.
5. **R4** Trust below 25, with none of the conditions above → Deprioritize — Pending Review.
6. **R5** Critical severity, trust 75 or more, malware category involving an internal host → Recommend isolation.
7. **R6** High or critical severity, trust 75 or more, external source IP → Recommend blocking.
8. **R7** High or critical severity, trust 50 or more → Escalate.
9. **R8** Low or medium severity, trust 50 or more → Warn.
10. **R9** Anything else (trust 25–49 with no safety condition) → Investigate.

```yaml
policy_version: "1.0.0"
rules:
  - {id: R0, when: {pipeline_complete: false}, action: investigate}
  - {id: R1, when: {coverage_lt: 0.6}, action: investigate}
  - {id: R2, when: {severity: critical, trust_lt: 50}, action: investigate}
  - {id: R3, when: {flag: conflict}, action: investigate,
     escalate_if_severity_in: [high, critical]}
  - {id: R4, when: {trust_lt: 25}, action: deprioritize_pending_review}
  - {id: R5, when: {severity: critical, trust_gte: 75, category: malware,
     internal_host_involved: true}, action: recommend_isolation}
  - {id: R6, when: {severity_in: [high, critical], trust_gte: 75,
     source_external: true}, action: recommend_block}
  - {id: R7, when: {severity_in: [high, critical], trust_gte: 50}, action: escalate}
  - {id: R8, when: {severity_in: [low, medium], trust_gte: 50}, action: warn}
  - {id: R9, when: {}, action: investigate}
```

The policy loader rejects a file whose last rule is not an unconditional catch-all, or whose rule ids repeat. Each version is stored with its hash and never edited in place.

Rule priority is tested directly. For every pair of rules that can both match, a test builds an alert matching both and checks that the higher rule wins. One example is a conflict with trust 20: R3 must win over R4.

### Decision examples (illustrative)

| Alert | Severity | Trust | Coverage | Flags | Rule | Action |
| --- | --- | --- | --- | --- | --- | --- |
| Detection agent timed out | — | — | — | agent failure | R0 | Investigate |
| Malware beacon from an internal host; intel unavailable, no feedback history | critical | 40 | 0.70 | none | R2 | Investigate |
| ML reports DDoS; an independent Suricata root reports DoS | high | 55 | 0.85 | conflict | R3 | Escalate |
| DoS alert from an unknown sensor class, no feedback history | medium | 18 | 0.70 | unknown source | R4 | Deprioritize — Pending Review |
| SSH brute force from the worked example | high | 87.1 | 0.70 | none; external source | R6 | Recommend blocking (simulation mode) |
| Port scan seen by a rule and by Suricata, no feedback history | low | 82 | 0.85 | none | R8 | Warn |

With the default weights, coverage can only take values made from the optional weights that are missing (for example 1.00, 0.85, 0.70, 0.55). The coverage values above follow from the missing factors listed.

**Deprioritize — Pending Review** moves an alert down the queue. The alert, its evidence and its trust record are kept unchanged and stay visible under a filter. No alert is ever deleted or closed because of a trust score. Only verified analyst feedback can mark an alert as a false positive, and that feedback is what updates historical detector precision.

Recommend blocking and Recommend isolation are recommendations only. Any execution still has to pass the authorization checks below.

### Response modes

| Mode | What happens | Default |
| --- | --- | --- |
| Simulation | Records what would be done. No commands are generated. | Yes |
| Dry run | Builds the exact firewall rule or command and checks it against the allowed scope, but does not run it | No |
| Authorized | Runs the action through an executor adapter | No |

Authorized execution needs all five of these at once: execution enabled in config, a target inside the configured lab CIDR ranges, approval through the API by an admin, a target not on the protected list (gateway, DNS, the server itself), and a configured executor.

The first executor will only act on a lab VM or container you name. The LLM has no access to the executor at all.

### Roles

- **Viewer** sees dashboards and reports.
- **Analyst** also updates incidents and gives verified feedback.
- **Admin** also approves response actions and changes trust weights and settings.

## Threat model and security boundaries

The system handles hostile input by design, so it is itself a target. The trust boundary sits at every input: uploaded files, sensor alerts, intel responses, retrieved documents, LLM output and user requests are all untrusted until validated.

| Threat | Potential impact | Mitigation | Remaining limitation |
| --- | --- | --- | --- |
| Malicious or malformed uploads: crafted PCAPs or logs that exploit parser bugs, compression bombs, path-traversal file names | Parser crash, code execution in the parser, disk exhaustion | Extension and file-signature checks; size limits; server-generated file names in a private directory; parsing in a separate worker process with CPU-time and memory limits, running as a non-root user; no shell calls on file content; dependency scanning | An unknown flaw in a parsing library could still be exploited inside the worker. The isolation limits, but does not remove, the damage. |
| Compromised or unreliable detection sources: a sensor injects fake alerts or suppresses real ones | False incidents, or missed attacks | Source reliability prior; evidence roots, so one source cannot fake consensus; unknown sensor classes get null reliability and a flag; sensor identity recorded on every alert | Suppressed alerts leave nothing to analyse. Trust scoring cannot recover evidence that never arrived. |
| False or manipulated threat intel | A benign IP is blocked, or a malicious one is trusted | Reputation is one factor at weight 0.15 and never decides alone; provider and mode recorded; response recommendations need trust 75 or more, coverage 0.6 or more and admin approval; protected-target list | Several providers fed by the same poisoned upstream source can still raise trust together. |
| Prompt injection through retrieved documents or intel text | A misleading generated explanation | The LLM has no tools and no write access; its output cannot change a score, rule or action; retrieved text is passed as delimited, quoted data; numbers in explanations come from stored records; generated text is labelled as generated | A misleading explanation can still mislead a human reader. The stored numbers remain authoritative. |
| Manipulated analyst feedback or historical trust data | A detector is trusted or distrusted wrongly | Only analyst and admin roles can give verified feedback; every entry is audit-logged with its author; corrections and voids are tracked; feedback counts as-of evaluation time; the factor's weight is 0.15 | An insider with analyst rights can still bias counts slowly. Audit review is the only control. |
| Unauthorized response execution | A real network change on the wrong target | Simulation by default; five checks for authorized mode; admin approval; lab-only target ranges; protected list; full audit trail; no LLM access to the executor | A stolen admin token could approve actions inside the lab scope until it expires or is revoked. |
| Credential and API key exposure | Account takeover, intel quota abuse | Secrets only in .env or Docker environment variables, never in the repository or API responses; log scrubbing; slow salted password hashing; JWT secret length checked at startup; short token lifetime and revocation | Anyone with access to the host can read .env. Host security is out of scope. |
| Database or external service failure | Lost records or wrong decisions | Postgres down: processing stops and reports; nothing is decided without stored inputs. Neo4j or ChromaDB down: degraded mode is flagged and graph-based history is treated as missing. Intel timeout: provider marked unavailable, so coverage drops. Retries with backoff only for reads that are safe to repeat. | While Postgres is down, nothing is processed and uploads must be retried. |
| Resource exhaustion from oversized uploads or expensive processing | Service slowdown or outage | Upload size limits, per-user upload rate limits, a cap on events per job, worker time and memory caps, a limit on concurrent jobs, intel rate limiting and caching | An authenticated user can still slow a single-node deployment within those limits. |

### What the project does not guarantee

- Detection of unknown or zero-day attacks, or of attacks outside the six categories.
- That a high trust score means an attack is real. It measures how reliable the evidence is.
- The correctness of third-party threat intel.
- The security of the host operating system, Docker or the network the system runs on.
- Safe use against production networks. Response execution is designed for lab targets only.
- That results measured on public datasets carry over to your network.

## Data design

All ten tables from the spec are kept. Nine supporting tables are added and some columns are extended, because the trust, audit and retention rules need them. One spec column is renamed: `trust_evaluations.historical_accuracy` becomes `historical_detector_precision`, because the value is a precision. Final DDL arrives with the Alembic migration in Phase 3.

### PostgreSQL: added tables

| Table | Why it is needed |
| --- | --- |
| ingestion\_jobs | Upload status, file hash, private storage path, accepted and rejected counts, retention date |
| evidence\_items | One row per evidence root with its hash, so consensus counts independent sources |
| incident\_alerts | Links several alerts to one incident (the spec has one alert per incident) |
| trust\_weight\_sets | Versioned, immutable weight sets; each evaluation names the one it used |
| decisions | One row per decision: action, rule id, policy version, reasons, input hash |
| decision\_policy\_versions | Every policy file version with its text and hash |
| model\_versions | ML model artifacts with their hash, dataset file hashes, training settings and evaluation metrics |
| reports | Generated reports, their format and redaction level |
| revoked\_tokens | Makes logout actually invalidate a token |

### PostgreSQL: extended columns

| Table | Added or changed columns |
| --- | --- |
| network\_events | event\_hash (unique, for duplicates), data\_mode, ingestion\_job\_id, original\_time\_present, redacted |
| alerts | detector\_id, detector\_version, rule\_id, rule\_version, model\_version\_id, detection\_method, confidence\_basis, severity\_basis, evidence\_root\_ids; status includes deprioritized\_pending\_review |
| trust\_evaluations | historical\_detector\_precision (renamed); all seven factors nullable; coverage; confidence\_status; flags; weight\_set\_id; factor\_basis (JSONB); input\_hash |
| threat\_intelligence | mode (live, cached, mock); stale flag; unique on indicator and source |
| response\_actions | mode, decision\_id, trust\_score, approved\_by, executed\_at |
| agent\_executions | agent\_version, input\_hash, output\_hash, started\_at, finished\_at |
| analyst\_feedback | detector\_id, rule\_version, voided, voided\_by (so precision counts are exact) |
| audit\_logs | prev\_hash, row\_hash (tamper-evident chain) |
| incidents | legal\_hold (exempt from retention deletion) |

IP addresses use the Postgres `inet` type. Raw data, evidence and intel payloads use JSONB. All queries go through SQLAlchemy with bound parameters.

### Neo4j graph

Neo4j is a projection of Postgres, written with idempotent MERGE at the end of each workflow run.

- **Nodes:** Agent, IP, Host, Event, Alert, Incident, Malware, Technique, Vulnerability, Indicator, ResponseAction.
- **Spec relationships:** IP GENERATED Event; Event TARGETS Host or IP; Agent DETECTED Alert; Alert ASSOCIATED\_WITH Event; Alert USES Technique; Indicator RELATED\_TO IP, Malware or Vulnerability; Agent INVESTIGATED Alert; ResponseAction RESPONDED\_TO Incident.
- **One addition:** Alert PART\_OF Incident.

The graph is used inside the workflow, not only for display. The Analysis agent asks it for indicators already linked to an IP. The Trust agent asks it for past incidents involving the same IP and technique.

### ChromaDB collections

- **kb\_documents** holds MITRE ATT&CK technique text, NIST guidance and CVE descriptions. Each chunk keeps its document, version and section.
- **incident\_memory** holds summaries of closed incidents, keyed by incident id, for similar-incident lookup.

Embeddings use Chroma's built-in local MiniLM model. It is free, runs offline and needs no PyTorch.

## API groups and frontend pages

All routes live under `/api/v1` and use JWT bearer auth. Lists are paginated. Errors use one JSON shape that never contains secrets or stack traces. FastAPI generates the OpenAPI docs automatically.

| API group | Prefix | Main endpoints | Lowest role | Frontend page |
| --- | --- | --- | --- | --- |
| Auth | /auth | register, login, logout, me | Public | Login / Registration |
| Monitoring | /events | upload PCAP, upload logs, submit JSON, list events, job status | Analyst to upload | Network Monitoring |
| Detection | /detection | run, list alerts, statistics | Viewer | Threat Detection |
| Intelligence | /intel | investigate indicator, MITRE mapping, CVE lookup | Analyst | Threat Intelligence |
| Trust | /trust | evaluate, list, explanation, source history | Viewer | Trust Evaluation |
| Incidents | /incidents | create, list, detail, update status, feedback | Analyst to edit | Incident Management |
| Decision and response | /response | decide, preview, approve, execute, history | Admin to approve | Response Center |
| Knowledge graph | /graph | neighbourhood of an entity, path between entities | Viewer | Knowledge Graph |
| Reports | /reports | generate, list, download | Viewer | Reports |
| Dashboard | /dashboard | summary, recent alerts, attack and trust distribution, agent activity, trends | Viewer | Main Dashboard, Agent Monitoring |
| System | /system | health, agent status, database status, external services | Viewer | Settings |

The Settings page also shows trust weights and detection settings; only admins can change them.

Admins also get an audit group under `/audit`: read an execution's full record, and replay it to check that stored inputs reproduce the stored trust score and decision.

### Real-time updates

A WebSocket at `/ws/events` pushes events from the real workflow: alert created, agent started or finished, trust evaluated, incident updated, response status. If the socket drops, the frontend polls every 10 seconds and shows a "polling" badge. Nothing on screen is simulated activity presented as live traffic.

### Response models and dashboard terms

Trust evaluations are returned in this shape (values illustrative, from the worked example):

```json
{
  "alert_id": 1042,
  "trust_score": 87.1,
  "coverage": 0.70,
  "confidence": {"status": "not_quantified", "value": null},
  "band": "high",
  "factors": [
    {"name": "detection_confidence", "value": 0.85, "weight": 0.20,
     "basis": "rule ssh_bruteforce v1: r = 2.74, provisional c0 and h"},
    {"name": "historical_detector_precision", "value": null, "weight": 0.15,
     "basis": "3 verified outcomes; 10 required"}
  ],
  "flags": [],
  "weight_set_version": "ws-1",
  "evaluated_at": "2026-12-05T18:30:00Z"
}
```

Decisions return the action, `rule_id`, `policy_version` and reasons. The action is one of `investigate`, `deprioritize_pending_review`, `warn`, `escalate`, `recommend_block` and `recommend_isolation`.

The dashboard, incident pages and reports use five separate labels: **Trust score**, **Coverage**, **Confidence** (shown as "Not yet quantified"), **Detection confidence** and **Severity**. They are never merged into one number. Each report's Trust Evaluation section lists every factor value with its basis, the missing factors, coverage and confidence status. In the incident list, "Deprioritized — pending review" is a visible status filter, not a hidden state.

## Auditability and reproducibility

Every workflow execution leaves enough stored data to reconstruct how its decision was reached. All timestamps are stored in UTC with ISO 8601 format.

| Recorded for each execution | Stored in |
| --- | --- |
| Execution id, start and end times | agent\_executions, decisions |
| Original evidence references and SHA-256 hashes: file hash, record offset, event hash, evidence root ids | ingestion\_jobs, network\_events, evidence\_items |
| Each agent's full input and output, with their hashes | agent\_executions |
| Agent status, errors, duration and agent version | agent\_executions |
| Detection method, detector and rule versions, confidence basis | alerts |
| Model and dataset versions: model artifact hash, dataset file hashes, training settings | model\_versions |
| Trust factor values with each calculation basis, coverage, confidence status | trust\_evaluations |
| Trust weight-set version | trust\_evaluations, trust\_weight\_sets |
| Decision rule id, policy version and reasons | decisions, decision\_policy\_versions |
| Intel provider, data mode, fetch and expiry times | threat\_intelligence |
| Response mode, authorization status, approver, execution status and result | response\_actions |
| Every user action, including feedback, approvals, downloads and settings changes | audit\_logs |

Weight sets and policy files are immutable once used; any change creates a new version. Each audit-log row stores the hash of the previous row, and the application's database role can only insert into that table. This makes tampering evident, but not impossible for a database administrator.

### Reconstructing a decision

The replay function loads an execution's stored trust inputs, weight-set version and policy version. It recomputes the trust score and decision, then compares the result with the stored output hash. A mismatch is reported, never silently corrected.

Re-running detection also needs the stored model artifact. Re-running from raw evidence is possible only while the raw file is within its retention period. After that, decisions can still be reconstructed from the stored normalized inputs and hashes.

## Privacy and data retention

Network evidence can contain personal data, credentials and internal addresses. The system therefore treats every upload as sensitive, keeps the minimum and shows each role only what it needs.

### Handling uploaded evidence

- Uploads go to a private storage volume outside any web-served folder, under server-generated names, with their SHA-256 recorded. They are never executed.
- By default only packet headers and metadata are stored. Payload snippets are kept only as signature evidence, cut to 512 bytes and marked sensitive.
- Encryption at rest relies on host disk encryption, such as BitLocker on Windows. The installation guide will recommend turning it on.

### Upload and processing limits (provisional, configurable)

| Limit | Default |
| --- | --- |
| PCAP upload | 200 MB |
| Log file upload | 100 MB |
| JSON submission | 5 MB and 10,000 events per request |
| Parser worker | 120 s CPU time and 1 GB memory per job |
| Concurrent ingestion jobs | 2 |
| Upload rate | 10 uploads per user per hour |

### Retention and deletion (provisional, configurable)

| Data | Kept for | Then |
| --- | --- | --- |
| Raw uploaded files | 30 days | File deleted; its hash is kept |
| Raw data of normalized events | 90 days | Raw data cleared; the event row is kept |
| Alerts, trust evaluations, decisions, incidents, feedback and reports | 1 year | Deleted, along with their Neo4j and ChromaDB entries |
| Audit logs | 1 year | Exported to an archive file, then deleted |
| Application logs | 14 days | Rotated |

A daily job applies these rules. Incidents marked with a legal hold are exempt. Each deletion run is itself recorded in the audit log. Admins can also delete a single upload early.

### Redaction and access

- Authorization, Cookie and Set-Cookie headers, passwords in URLs and form bodies, and long query strings are redacted during normalization.
- Viewers see aggregates and redacted reports, with internal IP addresses partly masked. Analysts and admins see full addresses.
- Raw evidence downloads and full (unredacted) reports need the Analyst role or higher, and every download is audit-logged.
- Exported reports are redacted by default.

### Secrets and logs

- API keys and secrets live only in .env (excluded from Git) or Docker environment variables. `.env.example` holds placeholders only.
- The API never returns secret values; Settings only shows whether each one is configured. Required secrets are checked at startup.
- Application logs are structured JSON and contain ids, not content: no raw payloads, request bodies, tokens or keys. A log filter scrubs known secret names and token patterns as a second line of defence.
- With a local Ollama model, evidence never leaves the machine. With the Anthropic API, only redacted summaries are sent: no raw payloads and masked internal addresses. Neither is used unless configured.

## Technology versions and environment

The spec's stack is kept with no substitutions. Versions below are the latest on PyPI and npm as of 5 December 2026. Exact pins are set in Phase 2, only after a clean install and test on both machines.

| Area | Package | Latest found |
| --- | --- | --- |
| Runtime | Python | 3.11 or 3.12 (final choice after Windows wheel check) |
| API | FastAPI / Pydantic / SQLAlchemy | 0.165.2 / 2.14.4 / 2.1.10 |
| Orchestration | LangGraph | 1.2.25 |
| ML | scikit-learn | 1.9.1 |
| Vector store | chromadb | 1.5.9 |
| Graph driver | neo4j (Python) | 6.4.1 |
| Frontend | React / Vite / Tailwind CSS | 19.3.1 / 8.4.1 / 4.3.5 |
| Charts and graph | Recharts / React Flow (@xyflow/react) | 3.11.3 / 13.0.3 |
| Databases | PostgreSQL / Neo4j Community | 16 / pinned in Phase 2 |

PCAP files are read with Scapy, which needs no capture driver for offline files. PyShark is optional because it needs Wireshark's tshark installed. Zeek and Suricata run as Docker containers that turn a PCAP into logs; the app only reads their output.

### What was checked

**Your PC.** Windows x64 with the Claude desktop app linked to this chat. No project folder is connected yet. Your home folder shows Anaconda, Ollama and VirtualBox installs. Ollama means a free, local LLM is possible. I could not read your Python, Node or Docker versions from here, so Phase 2 starts with a PowerShell check.

**My workspace.** Linux with Python 3.13, Node 22, PostgreSQL 16 and npm and PyPI access. Docker is installed, but its image downloads are blocked by the network rules. So here I can run and test the backend, Postgres, embedded ChromaDB and the frontend. Neo4j and the full Docker Compose stack can only be verified on your PC.

## Requirement traceability matrix

Each requirement is tied to the components that implement it, the phase that builds it and the test that proves it. Phase numbers are your seven phases.

| Req | Requirement | Components | Phase | Verified by |
| --- | --- | --- | --- | --- |
| FR-01 | Network monitoring | Collector agent, parsers, ingestion API | 3 | Parser unit tests on sample PCAP, Zeek, Suricata and JSON files; malformed-file and size-limit tests |
| FR-02 | Threat detection | Detection agent, rules, ML pipeline | 3 | Rule tests per attack type; detection-confidence formula tests; ML precision, recall, F1 and FPR on the test split; calibration (Brier, ECE) |
| FR-03 | Threat intelligence | Analysis agent, MITRE, NVD, VirusTotal, OTX clients | 3 | Mocked HTTP tests for success, timeout, 429, bad key and stale cache; live smoke test if you supply keys |
| FR-04 | Trust evaluation | Trust engine, factors, weight sets | 3 | The 14 trust engine test cases plus randomised range tests |
| FR-05 | Multi-agent collaboration | LangGraph workflow, message envelope | 3, 5 | Integration tests for each failure path listed in spec section 6 |
| FR-06 | Decision making | Decision agent, versioned YAML policy | 3 | One test per rule R0–R9, priority tests for every overlapping pair, policy-loader rejection tests |
| FR-07 | Incident response | Response agent, executor adapter | 3 | Tests that unauthorized or out-of-scope actions are refused |
| FR-08 | Reports | Report agent and service | 3, 4 | Report built from stored incident; separate trust score, coverage and confidence fields; redacted and full variants; PDF opens |
| FR-09 | Historical memory | Postgres records, incident\_memory collection | 3 | Historical detector precision null below 10 verified outcomes; as-of-time counting; voided feedback excluded |
| FR-10 | Knowledge graph | Neo4j projection and queries | 3, 5 | Graph contents match Postgres after a run; rebuild test |
| FR-11 | RAG | Ingestion, chunking, retrieval, cited generation | 3 | Retrieval returns cited chunks; answers without sources are refused |
| FR-12 | Dashboard | React pages | 4, 5 | Component tests; each page checked against a live API; five measures shown with separate labels |
| NFR | Security and threat model | Auth, RBAC, upload isolation, rate limits, audit log | 3, 6 | Auth tests, upload fuzzing, bandit, pip-audit, npm audit; one test per threat-model mitigation |
| NFR | Auditability and reproducibility | Execution records, version tables, hash-chained audit log, replay | 3, 6 | Replay of stored executions reproduces the stored trust score and decision |
| NFR | Privacy and retention | Redaction, role-based masking, retention job, secret handling | 3, 6 | Redaction tests; viewer cannot fetch raw evidence; retention job test; log scan finds no secrets |
| NFR | Real-time | WebSocket and polling fallback | 5 | Socket test plus a forced-disconnect test |
| NFR | Experimental evaluation | Evaluation scripts, dataset manifest | 6 | Baseline vs proposed results on the frozen test split, with hashes, commits and seeds |
| NFR | Testing and metrics | pytest, Vitest, evaluation scripts | 6 | Test report with input, expected, actual and pass/fail |
| NFR | Deployment and docs | Docker Compose, README, docs folder | 2, 7 | Fresh clone to running stack on your PC |

## Experimental evaluation methodology

Phase 6 compares a conventional baseline with the trust-aware system on the same detections and the same data. No experiment has been run yet. Every number in this document is a provisional parameter or an illustration, not a result.

### Datasets

**Primary: CICIDS2017, corrected version.** It ships both raw PCAPs and labelled flow CSVs with more than 80 CICFlowMeter features, so the same traffic can drive Zeek, Suricata and the ML model ([UNB](https://unb.ca/cic/datasets/ids-2017.html)). Its attacks cover brute force, DoS, DDoS, web attacks including SQL injection, botnet, infiltration and port scanning. The original release has roughly 2.8 million flows ([XG-NID paper](https://arxiv.org/pdf/2408.16021)).

The original labels contain documented errors. Engelen et al. reconstructed or relabelled over 20% of the traces ([KU Leuven](https://lirias.kuleuven.be/retrieve/713070)), and Lanvin et al. report further labelling and capture flaws ([HAL](https://hal.archives-ouvertes.fr/hal-03775466)). The project therefore uses the corrected DistriNet labelling ([code](https://www.github.com/GintsEngelen/CNS2022_Code)). The exact version is pinned by file SHA-256 in a dataset manifest. Record counts for that version are measured after download and reported, not copied from papers.

**Secondary, optional: UNSW-NB15.** Its official partition has 175,341 training and 82,332 test records across nine attack categories ([UNSW](https://research.unsw.edu.au/projects/unsw-nb15-data-set)). Academic use is free with citation ([UNSW](https://research.unsw.edu.au/node/134656)). Its categories only partly match this project's six, so it is used only to check whether the ML detector generalises.

| Project category | CICIDS2017 labels used |
| --- | --- |
| DDoS | DDoS |
| DoS | DoS Hulk, GoldenEye, slowloris, Slowhttptest |
| Port scanning | PortScan |
| Brute force | FTP-Patator, SSH-Patator, Web Attack Brute Force |
| SQL injection | Web Attack SQL Injection |
| Malware-related | Bot |

XSS, infiltration and Heartbleed are kept as an "other attack" class and excluded from per-category claims. SQL injection has only 21 flows in the original labels ([review, Table 3](https://arxiv.org/pdf/2506.02438)). Its per-class metrics will be reported with counts and wide intervals and treated as inconclusive. SQL injection detection is mainly checked through rule and Suricata tests.

### Preprocessing and features

- Remove exact duplicate flows before splitting, and log how many were removed.
- Drop rows with infinite or missing values, and log the counts.
- Drop fields that let a model memorise the testbed instead of the attack: flow id, source and destination IP, timestamp and source port. Destination port is tested both included and excluded, because it can act as a shortcut.
- Fit scaling and feature selection on the training split only, inside one scikit-learn pipeline saved with the model. Inference uses the same saved pipeline.
- Handle class imbalance with class weights, and report results per class as well as overall.

### Splits and leakage control

Flows are grouped into 5-minute time blocks, and each whole block goes into one split. This keeps flows from the same attack burst out of more than one split. The split is 60% training, 20% validation and 20% test, stratified by attack type where block sizes allow.

The validation split is used for model selection, probability calibration, rule thresholds, detection-confidence parameters, trust weights and any decision thresholds. The test split is frozen, never used for tuning, and evaluated once after everything is fixed.

Threat intel cannot be used honestly in this offline experiment. The testbed attacker addresses are fixed, so any "reputation" lookup would leak the labels. The main experiment therefore runs with source reputation null. A separate, clearly labelled sensitivity study simulates intel with set error rates (10% and 30% wrong verdicts).

Historical detector precision is seeded from validation-split labels, standing in for verified analyst feedback, and then applied unchanged to the test split. It is labelled as seeded in every result.

### Systems compared

- **Baseline:** the same detectors and inputs, with decisions from severity alone. Critical and high alerts are escalated, with a blocking recommendation for an external source. Medium alerts produce a warning. Low alerts are logged. There is no trust evaluation, consensus or evidence weighting.
- **Proposed:** the full pipeline with trust evaluation and rules R0–R9.
- **Ablations:** the proposed system without consensus; with equal weights; with calibrated weights; and with and without calibrated detection confidence. The last one tests whether calibrated detection confidence and historical detector precision double-count the same information.

### Metrics

| Area | Metrics |
| --- | --- |
| Detection | Precision, recall and F1 per class and macro-averaged; false-positive rate; false-negative rate; confusion matrix |
| ML calibration | Brier score, expected calibration error, reliability diagram |
| Trust | ROC-AUC of the trust score for separating true from false alerts; reliability diagram of trust ÷ 100 against the observed true-alert rate; score distribution per class; determinism check |
| Decisions | Decision accuracy against a reference table; false escalation rate (benign alerts warned, escalated or recommended for blocking); missed escalation rate (high-severity true attacks deprioritized); analyst workload (alerts needing review) |
| False-positive handling | Share of false alerts reaching Warn or higher, baseline vs proposed; share of true alerts deprioritized, which is the cost of any reduction |
| Latency | Per-agent and end-to-end p50 and p95, throughput in events per second, peak memory; intel in mock mode to remove network delay |
| Failure handling | Fault injection (intel timeout, agent exception, invalid message, Neo4j down, Postgres down); share handled exactly as the policy requires |

The reference decision table maps each true label and severity to the set of acceptable actions. It is written and frozen before any test-split run. For example, benign traffic expects Deprioritize or Investigate, and a high-severity true attack expects Escalate or a response recommendation.

Test-split metrics are reported with 95% bootstrap confidence intervals. ML results are averaged over 5 random seeds, with the standard deviation.

### Trust weight calibration

Weights are fitted on the validation split only. The search runs over weight sets in steps of 0.05 that are non-negative and sum to 1. It picks the set with the lowest Brier score of trust ÷ 100 against whether each alert was a real attack. Missing factors are handled exactly as at runtime. On ties, the set closest to the defaults wins. The chosen set is versioned and frozen before the single test-split run.

### Reporting rules

- **Measured results** are only numbers produced by scripts in the evaluation folder. Each carries the dataset hash, code commit and random seed.
- **Expected outcomes** are stated as hypotheses. H1: the proposed system has a lower false escalation rate than the baseline. H2: it deprioritizes some true alerts that the baseline would have escalated. Either may turn out false.
- **Illustrative examples**, such as the worked example and the decision examples, are labelled as illustrative wherever they appear.

No claim of improved detection or fewer false positives will be made unless the test-split results support it.

## Ambiguity register

Items 1–10 come from spec section 24. Items 11–21 were found while writing and reviewing this design. Each has a recommended default that applies unless you choose otherwise.

| # | Open point | Recommended default | Consequence |
| --- | --- | --- | --- |
| 1 | Trust weights | Weights in the trust section, calibrated on the validation split in Phase 6 | Early scores are provisional and labelled so |
| 2 | Detection method | Rules for scan, brute force, DoS and DDoS; Suricata for SQL injection and malware; one scikit-learn model trained on a public dataset. Confidence formulas provisional until Phase 6. | ML results apply to that dataset, not to your network |
| 3 | Runtime LLM | Pluggable: none, Ollama (local, free) or Anthropic API | The app works fully with no LLM; explanations use templates |
| 4 | Intel API keys | Mock providers by default; live when VirusTotal or OTX keys are in .env | Mock results never affect trust outside demo mode |
| 5 | Monitoring input | File-based only at first; live capture as a later option | No live capture drivers needed on Windows |
| 6 | Historical detector precision | Null until 10 verified outcomes per detector, rule and rule version; seeded from validation labels in experiments | Usually null in early demos |
| 7 | Agent independence | Evidence root ids; consensus counts roots | Two detectors on one flow give one vote |
| 8 | RAG documents | MITRE ATT&CK Enterprise STIX data (MITRE terms of use, attribution required), NIST SP 800-61 and CSF 2.0 (US public domain), NVD CVE text | Versions and licences recorded in the knowledge-base manifest |
| 9 | Response target | Simulation only until you name a lab VM or container | No real network changes in early phases |
| 10 | Deployment | Local Docker Compose; cloud documented, not deployed | No paid cloud needed |
| 11 | "Source reputation" meaning | Reputation of the suspicious indicator from threat intel. Sensor trust is covered by source reliability. | Avoids counting sensor trust twice |
| 12 | Unit of processing | Alerts from windowed detection, not single events | Needed for scan, brute force and DoS detection |
| 13 | Agent count | Seven; intel lives inside Agent 3 | Agent Monitoring page shows seven cards plus an intel panel |
| 14 | Spec has 14 phases, you asked for 7 | Your 7 phases, with spec phases 3–10 as gated sub-steps of your Phase 3 | See the roadmap below |
| 15 | Where code is built | Built and tested in my workspace, copied to a folder on your PC after each step, rechecked on Windows | You need to connect a folder in the desktop app |
| 16 | Assessment confidence | Not quantified; shown as "not yet quantified" | A defensible method (for example, intervals from factor uncertainty) needs calibration data first |
| 17 | Detection-confidence parameters | c0 = 0.5, h = 1, Suricata 0.9/0.7/0.5, signature prior 0.6, all provisional | Early detection confidences are labelled provisional until fitted |
| 18 | Severity table | Base severity per category plus three raise conditions | Needs your review; affects which rules fire |
| 19 | Datasets | Corrected CICIDS2017 as primary; UNSW-NB15 optional | SQL injection has too few flows for firm ML conclusions |
| 20 | Retention periods and upload limits | Defaults in the privacy section | Adjust to your disk space and institution's rules |
| 21 | Intel in experiments | Reputation null in the main experiment; separate simulated-error study | Avoids label leakage through fixed testbed addresses |

## Architectural risks

The biggest risk is scope: this is several months of work for one person, so each step must end in something that runs.

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Scope too large to finish | Half-built modules everywhere | Strict phase gates; each sub-step ends runnable and tested |
| Trust weights tuned on the data used to report results | Inflated, unpublishable results | Weights fitted on the validation split only; test split used once (see evaluation methodology) |
| No real analyst feedback early on | Historical detector precision stays null | Seed from validation labels, clearly marked as seeded |
| Provisional detection-confidence parameters and severity table | Early trust scores rest on unmeasured numbers | Every provisional value is labelled in its basis field; fitted in Phase 6 |
| Calibrated detection confidence and historical detector precision overlap | The same precision evidence is counted twice | Ablation in Phase 6; weights adjusted if the overlap shows |
| Users read the trust score as certainty | Over-reliance on single scores | Coverage and "confidence: not yet quantified" shown beside every score; rule R1 |
| Dataset label errors and shortcut features | Inflated detection metrics | Corrected CICIDS2017 labels; identifiers dropped; destination-port ablation |
| Very small classes (21 SQL injection flows) | Unreliable per-class metrics | Report counts and intervals; rely on rule and Suricata tests for SQL injection |
| Neo4j and Compose cannot run in my workspace | Integration bugs found late | Graph code behind an interface with an in-memory test double; real checks on your PC each step |
| Your PC's RAM is unknown | Postgres, Neo4j, Chroma and the backend together need roughly 3–4 GB | Neo4j memory capped in Compose; RAM checked in Phase 2 |
| Public datasets are large and need registration | Slow downloads, disk use | Start with a small sample and synthetic fixtures; you download full sets yourself |
| Prompt injection through intel or RAG text | LLM output could mislead | See threat model: LLM has no tools and cannot change decisions |
| Uploaded files are hostile | Parser crashes or resource exhaustion | See threat model: isolated worker with limits, no execution |

## Phased roadmap

Your seven phases are the main gates. Spec phases 3–10 become sub-steps of Phase 3, each one approved separately and ending in passing tests. Nothing moves on while a critical failure is open.

1. **Requirements and architecture** (spec phase 1). This document, revision 2.
   - Gate: your approval of revision 2 and answers to the decisions below.
2. **Folder structure and setup** (spec phase 2). Repository layout with only purposeful files, pinned requirements, Vite scaffold, Docker Compose for Postgres, Neo4j and ChromaDB, a private upload volume, .env.example, startup config validation, a health endpoint and a `verify_env.ps1` script.
   - Gate: all three databases report healthy on your PC.
3. **Backend modules** (spec phases 3–10), in nine sub-steps:
   1. Foundation: config, models (including version, decision and audit tables), Alembic migration, auth and roles, logging with secret scrubbing, error handling, hash-chained audit log, retention job.
   2. Log Collection agent: parsers, upload limits, isolated parser worker, redaction.
   3. Threat Detection agent: rules with the confidence formula, Suricata alert import, severity table, ML training on a dataset sample with calibration.
   4. Threat Analysis and Intelligence agent: MITRE, NVD, VirusTotal and OTX clients, mocks, cache and staleness handling.
   5. Trust engine and Trust agent, with the 14 trust test cases.
   6. Decision and Response agents: versioned policy, rule-priority tests, safety checks.
   7. Report agent with redacted and full variants.
   8. Memory, knowledge graph and RAG.
   9. LangGraph workflow joining all agents, with execution records, replay and failure-path tests.
   - Gate per sub-step: its unit tests pass here and on your PC.
4. **Frontend** (spec phase 11). Layout, auth pages and the eleven other pages, built against the real API, with the five measures under separate labels.
   - Gate: each page loads real backend data.
5. **Integration** (spec phase 12). WebSockets, upload-to-report end-to-end flow, graph and RAG used inside the live workflow.
   - Gate: a sample PCAP goes from upload to downloadable report on your PC.
6. **Testing and validation** (spec phase 13). Full test suites, edge-case matrix, threat-model tests, security scans, performance numbers, and the experiment in the evaluation methodology: baseline vs proposed, ablations, calibration on validation only, one test-split run.
   - Gate: test report with measured results only, each tied to a dataset hash, code commit and seed.
7. **Documentation and deployment** (spec phase 14). README with limitations and threat model, architecture and API docs, install guide, research methodology, cloud deployment notes.
   - Gate: a fresh clone runs on your PC by following the README.

After each step you get a completion report: files created or changed, what was built, commands run, test results, known issues and exact commands to rerun the checks.

## Decisions needed before Phase 2

If any of these stay unanswered, the recommended default in the ambiguity register applies.

- [x] Approve building and testing in my workspace, then copying each verified step to a folder on your PC.
- [x] Connect a project folder in the Claude desktop app, for example Documents\\trust-aware-cyber-defense.
- [x] Run the PowerShell check below and share the output.
- [x] Choose the runtime LLM: none, Ollama or Anthropic API.
- [x] Say whether you have, or will get, free VirusTotal and OTX API keys.
- [x] Accept or change the default trust weights and the coverage rule.
- [ ] Approve revision 2 of this design before Phase 2 starts.
- [ ] Accept "confidence: not yet quantified" for now.
- [ ] Review the provisional detection-confidence parameters and the severity table.
- [ ] Confirm the dataset plan: corrected CICIDS2017 as primary, UNSW-NB15 optional.
- [ ] Confirm the retention periods and upload limits.
- [ ] Confirm that source reputation is left out of the main experiment.

```powershell
python --version; py -0p; node --version; npm --version; git --version
docker --version; docker compose version; wsl --status
ollama --version
"RAM (GB): " + [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)
"Free disk C: (GB): " + [math]::Round((Get-PSDrive C).Free/1GB,1)
```

## Change log

Revision 2, 6 December 2026. No technology, agent or database was added, and PostgreSQL remains the source of truth.

| # | Where | Change |
| --- | --- | --- |
| 1 | Trust scoring | Historical accuracy renamed Historical detector precision; Beta update rules and as-of-time counting defined; 10-outcome minimum kept |
| 2 | Trust scoring, API, dashboard, reports | Trust score, coverage and confidence separated; confidence marked not yet quantified; 90-at-30% vs 90-at-100% example added |
| 3 | Decision policy | Conflict rule (R3) now precedes very-low-trust rule (R4); Ignore renamed Deprioritize — Pending Review; R7 and R8 widened so every case is covered; YAML policy, loader checks, priority tests and examples added |
| 4 | New: Detection confidence, severity and trust | Rule formula with provisional parameters and thresholds, Suricata limits, ML calibration, severity table; the three measures distinguished |
| 5 | New: Threat model and security boundaries | Nine threats with impact, mitigation and remaining limitation; list of what is not guaranteed |
| 6 | New: Experimental evaluation methodology | Datasets, preprocessing, time-block splits, baseline, ablations, metrics, weight calibration on validation only, reporting rules |
| 7 | Trust scoring | 14 trust engine test cases and randomised range tests |
| 8 | New: Auditability and reproducibility | Per-execution records, immutable versions, hash-chained audit log, replay |
| 9 | New: Privacy and data retention | Evidence handling, limits, retention, redaction, role-based access, secrets, logs, LLM data flow |
| 10 | Trust factors | Freshness is null when the source has no original event time, so minimum coverage is 0.30; consensus and conflict defined precisely; flags extended |
| 11 | Data design | Tables added: decisions, decision\_policy\_versions, model\_versions. Columns added for versions, hashes, confidence status, retention and voided feedback. One spec column renamed. |
| 12 | Agent contracts, API | Outputs carry bases, versions, coverage and confidence status; response models, five separate labels and an `/audit` group |
| 13 | Traceability, ambiguity register, risks, roadmap, decisions | Updated to match; ambiguity items 16–21 and five risks added |

## Sources

Found by web search on 6 December 2026.

- [CICIDS2017 dataset page, Canadian Institute for Cybersecurity](https://unb.ca/cic/datasets/ids-2017.html)
- [Engelen, Rimmer and Joosen, Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study](https://lirias.kuleuven.be/retrieve/713070)
- [Lanvin et al., Errors in the CICIDS2017 Dataset and the Significant Differences in Detection Performances It Makes](https://hal.archives-ouvertes.fr/hal-03775466)
- [CNS2022 corrected labelling code for CIC-IDS-2017](https://www.github.com/GintsEngelen/CNS2022_Code)
- [XG-NID paper, CICIDS2017 description](https://arxiv.org/pdf/2408.16021)
- [A Review of Various Datasets for ML-Based IDS, Table 3](https://arxiv.org/pdf/2506.02438)
- [UNSW-NB15 dataset page](https://research.unsw.edu.au/projects/unsw-nb15-data-set)
- [UNSW-NB15 licence and citation terms](https://research.unsw.edu.au/node/134656)
