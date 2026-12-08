# Production security and deployment

This guide covers running the backend beyond a single developer machine. It applies to the Phase 3.1 backend. Points that depend on later phases are marked as such.

## 1. HTTPS termination and network layout

The backend speaks plain HTTP and must never be exposed directly. Put a reverse proxy in front of it to terminate TLS.

```
browser --HTTPS--> reverse proxy (TLS, HSTS, size limits) --HTTP on 127.0.0.1--> uvicorn (backend)
                                                                                  |
                                                    PostgreSQL / Neo4j / Chroma on 127.0.0.1 only
```

- **Proxy.** Use any maintained reverse proxy (for example nginx or Caddy; IIS with Application Request Routing on Windows Server). Serve only HTTPS with TLS 1.2 or later. Redirect HTTP to HTTPS and send `Strict-Transport-Security`.
- **Bind the backend to loopback.** Uvicorn's default `--host` is `127.0.0.1`; keep it. The database ports in `docker-compose.yml` are already bound to `127.0.0.1`.
- **Forwarded client address.** The login limiter keys on the client address. Behind a proxy, every request appears to come from the proxy unless uvicorn trusts the proxy's `X-Forwarded-For` header.
  - Uvicorn trusts forwarded headers only from addresses listed in `--forwarded-allow-ips` (or the `FORWARDED_ALLOW_IPS` environment variable), which defaults to `127.0.0.1,::1`. A proxy on the same machine therefore works as is.
  - For a proxy on another host, start uvicorn with `--forwarded-allow-ips=<proxy address>`. Never use `*`, which lets any client forge its address.
- **CORS.** Set `CORS_ORIGINS` to the exact HTTPS origin of the frontend, for example `https://soc.example.org`.
- **API documentation.** `/api/v1/docs` and `/api/v1/openapi.json` describe every route. In production, restrict them at the proxy to administrator networks.
- **Request size.** The upload limits in `.env` are enforced by the application from Phase 3.2. Also set a body-size limit at the proxy (slightly above `MAX_PCAP_UPLOAD_MB`) so oversized requests are rejected before they reach Python.
- **Settings.** Set `APP_ENV=production`. This disables self-registration by default and is logged at startup.

## 2. JWT handling and secret management

**How tokens work now**

- Access tokens are HS256 JWTs signed with `JWT_SECRET`. The backend refuses to start with a secret under 32 characters or with the `.env.example` placeholder.
- A token carries the user id, role, a unique id (`jti`), issue time and expiry. It is signed, not encrypted, so it must not hold secrets, and it does not.
- Lifetime is `ACCESS_TOKEN_MINUTES` (default 30). There are no refresh tokens; users sign in again.
- Logout stores the `jti` in `revoked_tokens`, and every request checks that table.
- Every request also reloads the user's role and active flag from the database. Deactivation and role changes therefore apply immediately, whatever the token says.
- Tokens are accepted only in the `Authorization: Bearer` header, never in URLs. Log output is scrubbed of bearer tokens and JWT-shaped strings.
- Phase 4 decision, recorded now: the frontend keeps the token in memory, not in `localStorage`, so injected scripts cannot read it from storage.

**Managing the secret**

- Generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Use a different value for every environment and never reuse it elsewhere.
- Rotating `JWT_SECRET` and restarting the backend ends every session immediately. Rotate after any suspected exposure, and when an administrator leaves.

**Other secrets in `.env`**

- `.env` holds every secret and is excluded from Git. Keep it readable only by the account that runs the backend. On Windows: `icacls .env /inheritance:r /grant:r "%USERNAME%:(R,W)"`. This is a standard Windows command but was not run in the development workspace.
- **Docker visibility.** Docker Compose passes the database passwords to the containers as environment variables. Anyone who can run `docker inspect` can read them. Treat Docker access as administrator access.
- **Larger deployments.** Docker secrets or an external secret store would be the next step; they are outside this project's scope.

## 3. Protecting database backups

The procedure is in [backup_and_restore.md](backup_and_restore.md). A dump contains:

- every account, with Argon2 password hashes;
- the full audit trail;
- incident records, and, from Phase 3.2, network evidence metadata.

Protect it like the live database:

- Store backups on an encrypted volume, such as a BitLocker-protected drive, with access limited to administrators.
- Keep `.env` apart from the dumps. A dump plus the secrets is a complete compromise.
- Record SHA-256 checksums (the backup procedure does this) and test a restore regularly with `verify-audit`.
- Backups extend retention. Data that the retention job deletes still exists in older backups until those backups are deleted. Set a backup expiry period consistent with the retention periods in `.env`, and delete expired backups.
- Keep `data/audit_archive/` (including `quarantine/`) with the dumps. Without it, archived audit history cannot be verified.

## 4. Administrative access

- **First administrator.** Create it only with `python -m app.cli create-admin` on the server. The API can never create an admin: self-registration always creates Viewers, and no account can change its own role.
- **Self-registration.** Keep it off in production (the default with `APP_ENV=production`). Admins grant Analyst or Admin roles explicitly.
- **Least privilege.** Use a separate admin account for administration and a Viewer or Analyst account for daily work. Keep the number of admins small.
- **Leavers.** Deactivate departing users (`POST /api/v1/auth/users/{id}/deactivate`). Deactivation applies on their next request.
- **Network restriction.** If possible, allow the admin routes (`/api/v1/auth/users*`, `/api/v1/audit/*`) only from administrator networks at the proxy.
- **Audit review.** Review the audit log regularly, for example `GET /api/v1/audit/logs?action_prefix=auth.` covering logins, failures, blocks, role changes and deactivations. Run `python -m app.cli verify-audit` after every backup and after any incident.
- **Quarantined archives.** Files under `data/audit_archive/quarantine/` were moved there automatically after a crash or an unexplained file. Each has a `.reason.json` sidecar. Review them by hand; the system never deletes them.

**Not yet implemented:** multi-factor authentication, self-service password reset and alerts on repeated failed logins. Until then, use long unique passwords and review `auth.login_failed` and `auth.login_blocked` entries.

## 5. Limits of the in-memory login rate limiter

The limiter counts failed logins per client address and username (default 10 in 15 minutes), and per address across all usernames (5x that). Its state is held in the memory of one backend process.

| Deployment | Effect |
| --- | --- |
| One backend process (the supported setup) | Works as designed. |
| Backend restart | All counters reset; an attacker gets a fresh allowance. |
| `uvicorn --workers N` or several processes | Each process counts on its own, so the effective limit is up to N times higher. |
| Several machines or containers behind a load balancer | Same as above, per instance. |
| Behind a proxy without trusted forwarded headers | All clients share the proxy's address. The per-address limit (50 failures by default) then blocks every user at once. Configure forwarded headers as in section 1. |

**What to do:**

- Run exactly one backend process.
- Keep the memory bound (`LOGIN_LIMITER_MAX_KEYS`, default 10,000 tracked keys) at its default unless you have a reason to change it.
- Also enable rate limiting at the reverse proxy as an outer layer. That layer survives backend restarts and covers every route, not just login.
- Scaling to several processes would need a shared counter store, which is deliberately out of scope for this project.

## 6. Database roles

- **Owner account** (`POSTGRES_USER`). Owns the schema. Runs `alembic`, `retention`, `recover-archives` and the other CLI commands. Never used by the running API when an app role is configured.
- **API role** (`POSTGRES_APP_USER`).
  - Created and reset by `python -m app.cli provision-app-role`; required when `APP_ENV=production`.
  - May SELECT, INSERT, UPDATE and DELETE on ordinary tables.
  - May only SELECT and INSERT on `audit_logs`, `audit_checkpoints` and `retention_runs`, and only SELECT on `alembic_version`.
  - Owns nothing, so it cannot alter tables or disable the append-only triggers.
  - Grants are per table: rerun `provision-app-role` after every `alembic upgrade`. The API checks the grants at startup and logs every mismatch.
- **After a restore** into a new server, run `provision-app-role` again. The role is server-wide and is not part of a database dump.

## 7. Known third-party vulnerabilities

`pip-audit` (run 6 December 2026) reports five published advisories for **chromadb 1.5.9**, with no fixed version available:

| Advisory | Summary |
| --- | --- |
| CVE-2026-45829 (PYSEC-2026-311) | Unauthenticated code execution through the server's collections endpoint (`trust_remote_code`) |
| CVE-2026-45833 | Authenticated code execution through collection updates |
| CVE-2026-45831, CVE-2026-45830 | Missing tenant and collection authorization checks |

**Who is exposed.** All four affect the Chroma **server** HTTP API (the `chroma` container). The backend acts only as a client and never requests remote model code.

**Current mitigation.**
- The container's port is bound to `127.0.0.1`, so only processes on the same machine can reach it. In the Docker deployment the backend reaches it over the compose network; port 8100 is still published only on `127.0.0.1`.
- Never publish port 8100 to the network or through the reverse proxy.
- Since Phase 3.8 the container holds the knowledge base and incident memory. Incident memory holds incident summaries with internal addresses, so treat the Chroma volume like the database.

**Embedded mode (no network endpoint).** The approved design uses the Chroma server (`CHROMA_MODE=http`, the default). `CHROMA_MODE=embedded` runs Chroma inside the backend process with its data in `CHROMA_PATH`, which removes the server API and with it the exposure above. Both modes run the same code and were tested (embedded throughout the suite; http against a real Chroma 1.5.9 server). Choosing embedded for a deployment does not change the agents or the data flow; it only removes the container. Re-run `pip-audit` before each deployment and upgrade as soon as a fixed release exists.

## 8. What this setup does not protect against

- **A database superuser or the owner account.** The API role cannot touch audit history, but the owner and any superuser can disable triggers and rewrite rows. The hash chain makes that detectable (`verify-audit` reports the break), not impossible. Keep the owner password out of the API's environment.
- **A compromised host.** Anyone with control of the server can read `.env`, the database files and the upload folder.
- **Phishing and password reuse.** Without MFA, a stolen password grants that account's role until the account is deactivated or the password changed.
- **A flaw in a parsing library (scapy, Python's JSON reader).** A crafted file could still exploit an unknown bug *inside* the parser process. The process limits (CPU, memory, time, no shell calls, output re-validated by the API) contain the damage but do not remove it. See section 9.

## 9. Uploaded evidence and the parser worker

Every upload is treated as hostile and as sensitive.

| Step | Control |
| --- | --- |
| Before storage | Analyst role required; 10 uploads per user per hour (refused uploads count); size limits checked from `Content-Length` and again while streaming (PCAP 200 MB, logs 100 MB, JSON 5 MB and 10,000 events) |
| Storage | Streamed to `UPLOAD_DIR/incoming/<random>.part`, hashed while written; after the checks, moved to `UPLOAD_DIR/raw/<random><ext>`. The user's file name is display-only and never used in a path. |
| Checks | Extension must fit the declared type; file signature must match (PCAP/PCAPNG magic numbers, or UTF-8 text with no NUL bytes that starts like JSON or a Zeek header); compressed archives refused |
| Parsing | A fresh Python process per job, with no shell calls: 120 s CPU, 1 GB memory, wall-clock limit twice the CPU limit, at most `MAX_EVENTS_PER_JOB` events. Linux and macOS: `setrlimit` plus a watchdog. Windows: a watchdog thread in the worker checks its own memory (Win32 `GetProcessMemoryInfo`) and CPU time every 0.2 s. |
| After parsing | The API validates every event again, then inserts all of a job's events in one savepoint (all or nothing) |
| Content kept | PCAP: headers and flow statistics only, never payloads. Suricata alert payloads: at most 512 bytes, marked sensitive. Passwords, cookies, authorization headers, tokens and URL query secrets are redacted before storage. |
| Access | Viewers: internal addresses partly masked, no raw data, no downloads. Analysts: full events and raw-file download (audited). Admins: early raw-file deletion through the retention queue (audited). |
| Retention | Raw files 30 days, then deleted with the hash kept; raw event data 90 days |

**What to do in deployment:**

- **Run the backend as an unprivileged OS user** that owns only the `data/` folder. The parser worker runs as the same user as the API; it does not switch users itself.
- **Turn on disk encryption** (BitLocker on Windows) for the volume that holds `data/uploads`.
- **Never serve `UPLOAD_DIR` through a web server.** Raw files are downloadable only through the audited API route.
- **Run one backend process.** The pool of ingestion jobs lives in that process, like the login limiter; jobs left unfinished by a restart are marked failed at the next start and can be reprocessed.
- **Verify the Windows limits on your machine:** `python -m pytest tests/test_ingestion_isolation.py` runs the memory, CPU and wall-clock limit tests. They have been verified on Linux only so far.

## 10. ML model files

A trained model is a scikit-learn pipeline saved with joblib. **Loading such a file runs code**, so model files are treated like programs:

- **Origin:** only load models trained on your own machine with `python -m app.cli train-model`.
- **Integrity:** the file is named after its SHA-256 and the hash is recorded in `model_versions`. The backend refuses a file whose hash no longer matches, or one trained with a different scikit-learn version.
- **Access:** keep `MODEL_DIR` (default `data/models`) writable only by the user that runs the backend.
- **Back up** `data/models` together with the database. A restored `model_versions` row is useless without its file.
- **Never** download model files, or copy them from another machine, and point `ML_MODEL_ID` at them.

## 11. Threat-intelligence lookups

- **What leaves the network:** only public IP addresses and CVE ids, sent to VirusTotal, OTX and NVD. Internal addresses (RFC 1918, CGNAT, loopback, link-local, IPv6 unique-local) are refused before any request is made.
- **Audit:** every manual investigation and CVE lookup is audit-logged with its user.
- **API keys:** they live only in `.env`, travel only in request headers, and are scrubbed from logs.
- **Responses are untrusted input.** They are validated against the documented shape and reduced to a small summary. The raw body is never stored, and a body that does not match is reported as `unexpected_response`.
- **Influence on trust:** reputation is one trust factor at weight 0.15 and never decides alone (design, threat model). Mock data never counts outside demo data.
- **Known limitation:** two providers fed by the same upstream source can agree for the same wrong reason; the system cannot detect that.

## 12. Docker deployment (`--profile app`)

- **Images.** The backend runs as an unprivileged user (uid 10001) in `python:3.12-slim`. The frontend is built in `node:22-alpine` and served by `nginx:1.29-alpine`. `.dockerignore` keeps `.env`, `data/`, backups, virtual environments and `node_modules` out of the images. Secrets reach the backend only through `env_file: .env` at run time.
- **Ports.** Every published port binds to `127.0.0.1`. To serve other machines, put a TLS reverse proxy in front of the frontend port as in section 1; do not change the bindings to `0.0.0.0`.
- **nginx** forwards `/api/` and the WebSocket (`/api/v1/ws/`) to the backend, allows request bodies up to 110 MB (the upload limits are enforced by the backend) and sets `nosniff`, `DENY` framing and `no-referrer` headers. Add HSTS and a Content-Security-Policy at your TLS proxy.
- **One backend container.** As in section 5, the login limiter and job pool are in memory: do not scale the backend service beyond one replica.
- **Status.** These files were validated with `docker compose config` but no image was built in the environment where the project was made (no Docker daemon). Build and test them on your machine before relying on them.

## 13. Database outages

When PostgreSQL is unreachable, every request that needs it ends with HTTP 503, code `database_unavailable` and a `Retry-After: 30` header. The driver's message (which can contain host names) goes only to the log. No agent decides anything without its stored inputs: a workflow that loses the database part way returns 503 and leaves no decision or response action behind (tests/test_fault_injection.py). Uploads made during an outage are refused and must be retried. `/system/health` still answers and shows PostgreSQL as unavailable.

