# Backup and restore

PostgreSQL is the source of truth. A complete backup has four parts:

| Part | Where | Why it matters |
| --- | --- | --- |
| PostgreSQL dump | `docker compose exec postgres pg_dump` | All records, audit chain, checkpoints, retention history |
| Audit archive files | `data/audit_archive/` | Audit rows removed by retention; checkpoints in the database point to them by name and SHA-256 |
| Uploaded evidence | `data/uploads/` | Raw files still inside their retention period |
| Your `.env` | project folder | Passwords and keys. Store it separately and securely, never next to the dump |

Also copy these folders if you use them. They are not needed to verify the audit chain, but they are slow or impossible to recreate:

| Folder | Holds | If lost |
| --- | --- | --- |
| `data/reports/` | Generated report files (their SHA-256 is in the database) | Generate the reports again; the new files get new hashes |
| `data/models/` | Trained ML models (named by SHA-256) | Retrain; `ML_MODEL_ID` must then point to the new model |
| `data/kb/` | Knowledge-base source files and their manifest | Load ATT&CK and your documents again |

**Neo4j and ChromaDB are derived stores** and are not part of the routine backup:
- The knowledge base (`kb_documents`) is rebuilt from `data/kb/` with `python -m app.cli kb-rebuild`.
- Incident memory (similar past incidents) is written when an incident is resolved or closed. It is not rebuilt automatically, so after losing the Chroma volume it starts empty and refills as incidents close. Back up the Chroma volume if you rely on it.
- The Neo4j graph is re-projected per alert with `POST /api/v1/graph/project/{alert_id}`; there is no bulk command. While the graph is empty or down, graph history is treated as missing, never as "no history".

Restoring only the database without `data/audit_archive/` still works, but `verify-audit` will then report the archive files as missing.

## Back up (PowerShell, project folder)

The dump is written inside the container and copied out with `docker compose cp`. Do not redirect `pg_dump` output with `>` in Windows PowerShell 5.1: it re-encodes the stream and corrupts the binary dump.

```powershell
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
New-Item -ItemType Directory -Force "backups\$stamp" | Out-Null

# 1. Database (custom format: compressed, restorable table by table)
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc -f /tmp/tacd.dump'
docker compose cp postgres:/tmp/tacd.dump "backups\$stamp\tacd.dump"
docker compose exec -T postgres rm /tmp/tacd.dump

# 2. Audit archives and uploads
if (Test-Path data\audit_archive) { Compress-Archive data\audit_archive "backups\$stamp\audit_archive.zip" }
if (Test-Path data\uploads)       { Compress-Archive data\uploads       "backups\$stamp\uploads.zip" }

# 3. Checksums, to detect a damaged backup later
Get-FileHash "backups\$stamp\*" -Algorithm SHA256 | Format-Table Hash, Path -AutoSize | Out-File "backups\$stamp\SHA256SUMS.txt"
```

`backups/`, `data/` and `.env` are listed in `.gitignore`, so none of them can be committed by accident. Copy each backup to a second location, such as an external drive.

## Restore and verify into a separate database first

Never restore straight over the live database. Restore into `tacd_restore`, verify it, then switch.

```powershell
$backup = "backups\20261206-120000"   # the folder to restore

docker compose cp "$backup\tacd.dump" postgres:/tmp/restore.dump
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" --if-exists tacd_restore && createdb -U "$POSTGRES_USER" tacd_restore && pg_restore -U "$POSTGRES_USER" -d tacd_restore --no-owner --exit-on-error /tmp/restore.dump'
docker compose exec -T postgres rm /tmp/restore.dump

# Put the archive files back (if the live folder was lost)
if (Test-Path "$backup\audit_archive.zip") { Expand-Archive "$backup\audit_archive.zip" data -Force }

# Verify the restored copy: environment variables override .env for this window only
cd backend
$env:POSTGRES_DB = "tacd_restore"
.\.venv\Scripts\python.exe -m alembic current          # expect: 0002 (head)
.\.venv\Scripts\python.exe -m app.cli verify-audit     # expect: "ok": true
.\.venv\Scripts\python.exe -m app.cli retention-history
Remove-Item Env:POSTGRES_DB
cd ..
```

While `tacd_restore` shares the project's `data/audit_archive/` folder, run only the read-only commands above against it. Do not run `retention` or `recover-archives` against it. If the backup is older than the live archives, the newer archive files look like orphans to the restored copy, and recovery would move them into quarantine. It would not delete them, but it is still unwanted.

`verify-audit` recomputes the hash of every remaining audit row, checks that the oldest one links to the newest checkpoint, and checks each archive file against its checkpoint. A failure names the first broken row or archive.

## Switch the restored copy live

Stop the backend first (Ctrl+C in its window). The old database is kept under a new name until you are sure.

```powershell
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -c "ALTER DATABASE \"$POSTGRES_DB\" RENAME TO tacd_old" -c "ALTER DATABASE tacd_restore RENAME TO \"$POSTGRES_DB\""'
```

If the restore went to a different PostgreSQL server, or the API role does not exist there yet, run `python -m app.cli provision-app-role` from `backend` first. Start the backend again and open the status page. When everything checks out, remove the old copy:

```powershell
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" tacd_old'
```

## What was tested

On 6 December 2026 the dump and restore path was run on PostgreSQL 16 in the development workspace. It used `pg_dump -Fc`, `createdb` and `pg_restore --no-owner --exit-on-error` against a database holding an archived and checkpointed audit chain. After the restore:

- `verify-audit` returned `ok: true` (4 rows, 1 checkpoint).
- `alembic current` showed `0002 (head)`.
- The append-only triggers were present and refused an UPDATE.
- The retention history was intact.

The PowerShell wrappers above (`docker compose exec/cp`, `Compress-Archive`, `Get-FileHash`) could not be run in that workspace. Run them once on your PC and keep the output with your first backup.
