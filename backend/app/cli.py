"""Command-line tools. Run from the backend folder:

    python -m app.cli create-admin --username admin --email admin@example.org
    python -m app.cli retention [--dry-run]
    python -m app.cli verify-audit [--skip-archives]
    python -m app.cli retention-history [--limit 10]
    python -m app.cli recover-archives [--dry-run]
    python -m app.cli provision-app-role      (run after every `alembic upgrade head`)

create-admin asks for the password twice (or reads TACD_ADMIN_PASSWORD for scripted setup).
Schedule `retention` daily, for example with Windows Task Scheduler. Each run also
retries file deletions that failed in earlier runs.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from sqlalchemy import select

from app.config import ConfigurationError, load_settings
from app.core.errors import AppError
from app.core.logging import setup_logging
from app.database import build_engine, build_session_factory
from app.models import ModelVersion, RetentionRun
from app.models.enums import UserRole
from app.services.db_roles import check_app_role_privileges, provision_app_role
from app.services.audit import append_audit, recover_archive_folder, scan_archive_folder, verify_archives, verify_chain
from app.services.retention import run_retention
from app.services.users import create_user

DEFAULT_SAMPLE_DIR = Path(__file__).resolve().parents[2] / "datasets" / "sample_logs"


def _read_password() -> str:
    password = os.environ.get("TACD_ADMIN_PASSWORD")
    if password is None:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise SystemExit("Passwords do not match.")
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="create an admin user")
    admin.add_argument("--username", required=True)
    admin.add_argument("--email", required=True)
    retention = sub.add_parser("retention", help="apply the data retention rules and retry pending file deletions")
    retention.add_argument("--dry-run", action="store_true", help="report what would change, change nothing")
    verify = sub.add_parser("verify-audit", help="check the audit chain and its archive files")
    verify.add_argument("--skip-archives", action="store_true", help="check only the rows in the database")
    history = sub.add_parser("retention-history", help="show recent retention runs")
    history.add_argument("--limit", type=int, default=10)
    recover = sub.add_parser("recover-archives",
                             help="finalize committed .partial archives and quarantine orphans (never deletes)")
    recover.add_argument("--dry-run", action="store_true", help="report only, move nothing")
    sub.add_parser("provision-app-role",
                   help="create/update the least-privilege API database role and its grants (run as owner)")
    train = sub.add_parser("train-model", help="train and register the ML detector from CICFlowMeter CSV files")
    train.add_argument("--csv", type=Path, action="append", required=True, help="a flow CSV (repeat for several)")
    train.add_argument("--name", default="cicids2017")
    train.add_argument("--version", required=True, help="model version label, e.g. 2026.12-sample")
    train.add_argument("--seed", type=int, default=42)
    train.add_argument("--max-rows-per-class", type=int, default=None, help="train on a sample: at most N flows per class")
    train.add_argument("--exclude-destination-port", action="store_true", help="leave destination port out of the features")
    sub.add_parser("list-models", help="list registered ML models with their key metrics")
    kb_attack = sub.add_parser("kb-load-attack", help="load MITRE ATT&CK Enterprise (STIX) into the knowledge base")
    kb_attack.add_argument("--file", type=Path, help="a downloaded enterprise-attack.json")
    kb_attack.add_argument("--download", action="store_true", help="download it from MITRE's GitHub repository")
    kb_doc = sub.add_parser("kb-add-document", help="add a .txt or .md document (e.g. NIST guidance saved as text)")
    kb_doc.add_argument("--file", type=Path, required=True)
    kb_doc.add_argument("--title", required=True)
    kb_doc.add_argument("--version", required=True)
    kb_doc.add_argument("--licence", required=True, help='e.g. "US public domain (NIST)"')
    sub.add_parser("kb-rebuild", help="recreate the ChromaDB knowledge base from the manifest's stored sources")
    sub.add_parser("kb-status", help="show the knowledge base, its manifest and the ATT&CK mapping check")
    make_samples = sub.add_parser("make-samples", help="write the synthetic sample files (PCAP, Zeek, Suricata, JSON)")
    make_samples.add_argument("--out", type=Path, default=DEFAULT_SAMPLE_DIR,
                              help=f"output folder (default: {DEFAULT_SAMPLE_DIR})")
    args = parser.parse_args(argv)

    if args.command in ("kb-load-attack", "kb-add-document", "kb-rebuild", "kb-status"):
        try:
            return _knowledge_command(args, load_settings())
        except ConfigurationError as error:
            raise SystemExit(str(error)) from None

    if args.command == "make-samples":  # needs no database or settings
        from app.collection.samples import write_all
        for name, count in write_all(args.out).items():
            print(f"{args.out / name}  ({count} records)")
        return 0

    try:
        settings = load_settings()
    except ConfigurationError as error:
        raise SystemExit(str(error)) from None
    setup_logging(settings)
    engine = build_engine(settings)
    session = build_session_factory(engine)()
    try:
        if args.command == "create-admin":
            try:
                user = create_user(session, username=args.username, email=args.email, password=_read_password(),
                                   role=UserRole.ADMIN, audit_action="auth.admin_created_cli")
            except AppError as error:
                details = "; ".join(d["message"] for d in error.details or [])
                raise SystemExit(f"{error.message} {details}".strip()) from None
            session.commit()
            print(f"Admin user '{user.username}' created (id {user.id}).")
        elif args.command == "retention":
            report = run_retention(session, settings, dry_run=args.dry_run, triggered_by="cli")
            print(json.dumps(asdict(report), indent=2))
            return 0 if not report.failures else 2
        elif args.command == "verify-audit":
            result = {"chain": asdict(verify_chain(session))}
            if not args.skip_archives:
                result["archives"] = asdict(verify_archives(session, settings.audit_archive_dir))
                # Orphans are reported as a warning: they are extra files, not a broken chain.
                result["archive_folder"] = asdict(scan_archive_folder(session, settings.audit_archive_dir))
            ok = result["chain"]["ok"] and result.get("archives", {"ok": True})["ok"]
            print(json.dumps({"ok": ok, **result}, indent=2))
            return 0 if ok else 1
        elif args.command == "provision-app-role":
            if not settings.uses_app_role:
                raise SystemExit("Set POSTGRES_APP_USER and POSTGRES_APP_PASSWORD in .env first.")
            role = settings.postgres_app_user or ""
            with engine.begin() as conn:
                provision_app_role(conn, role=role, password=settings.postgres_app_password.get_secret_value(),  # type: ignore[union-attr]
                                   database=settings.postgres_db)
                check = check_app_role_privileges(conn, role)
            print(json.dumps({"role": role, **asdict(check)}, indent=2))
            return 0 if check.ok else 1
        elif args.command == "recover-archives":
            recovery = recover_archive_folder(session, settings.audit_archive_dir, dry_run=args.dry_run)
            session.commit()
            print(json.dumps(asdict(recovery), indent=2))
            return 0 if not recovery.errors else 2
        elif args.command == "train-model":
            from app.ml.registry import register
            from app.ml.training import TrainingError, TrainingOptions, train
            options = TrainingOptions(name=args.name, version=args.version, seed=args.seed,
                                      max_rows_per_class=args.max_rows_per_class,
                                      include_destination_port=not args.exclude_destination_port)
            try:
                result = train(args.csv, settings.model_dir, options)
            except TrainingError as error:
                raise SystemExit(f"Training stopped: {error}") from None
            record = register(session, result, args.name, args.version)
            append_audit(session, action="ml.model_registered", entity_type="model_version", entity_id=record.id,
                         details={"name": args.name, "version": args.version, "sha256": result.artifact_sha256})
            session.commit()
            calibration = result.metrics["calibration"]
            print(json.dumps({"model_id": record.id, "artifact": str(result.artifact_path),
                              "sha256": result.artifact_sha256, "preprocessing": result.report,
                              "test_macro_f1": result.metrics["macro_f1"],
                              "benign_false_positive_rate": result.metrics["benign_false_positive_rate"],
                              "calibration": {k: calibration[k] for k in ("method", "ece", "brier", "calibrated")}},
                             indent=2, default=str))
            print(f"To use it: set ML_MODEL_ID={record.id} in .env and restart the backend.")
        elif args.command == "list-models":
            for model in session.scalars(select(ModelVersion).order_by(ModelVersion.id)).all():
                metrics = model.metrics or {}
                calibration = metrics.get("calibration", {})
                print(f"#{model.id} {model.name}:{model.version} sha256={model.artifact_sha256[:12]} "
                      f"macro_f1={metrics.get('macro_f1')} ece={calibration.get('ece')} "
                      f"calibrated={calibration.get('calibrated')} created={model.created_at:%Y-%m-%d %H:%M}")
        elif args.command == "retention-history":
            runs = session.scalars(select(RetentionRun).order_by(RetentionRun.id.desc()).limit(args.limit)).all()
            for run in runs:
                report = run.report or {}
                print(f"#{run.id} {run.started_at:%Y-%m-%d %H:%M} {run.status.value:9} dry_run={run.dry_run} "
                      f"files_deleted={report.get('files_deleted', 0)} pending={report.get('files_still_pending', 0)} "
                      f"audit_archived={report.get('audit_rows_archived', 0)}" + (f" error={run.error}" if run.error else ""))
        return 0
    finally:
        session.close()
        engine.dispose()

def _knowledge_command(args: argparse.Namespace, settings: object) -> int:
    from app.intel.config import load_intel_config
    from app.knowledge.sources import (ATTACK_URL, SourceError, check_mapping, load_attack, load_document,
                                       parse_attack, read_manifest, rebuild)
    from app.knowledge.store import KnowledgeStore, KnowledgeUnavailable
    store = KnowledgeStore(settings)  # type: ignore[arg-type]
    try:
        if args.command == "kb-load-attack":
            if bool(args.file) == bool(args.download):
                raise SystemExit("Give exactly one of --file or --download.")
            path = args.file
            if args.download:
                import httpx
                path = settings.kb_dir / "enterprise-attack.download.json"  # type: ignore[attr-defined]
                path.parent.mkdir(parents=True, exist_ok=True)
                with httpx.stream("GET", ATTACK_URL, timeout=120, follow_redirects=True) as response:
                    response.raise_for_status()
                    with path.open("wb") as handle:
                        for block in response.iter_bytes():
                            handle.write(block)
            result = load_attack(settings, store, path)  # type: ignore[arg-type]
            _, index, _ = parse_attack(path)
            config = load_intel_config()
            mapped = {t.id: t.name for m in config.attack.categories.values()
                      for t in (*m.any, *m.external_source, *m.internal_source, *[x for v in m.services.values() for x in v])}
            result["mapping_problems"] = check_mapping(index, mapped)
            print(json.dumps(result, indent=2))
            return 1 if result["mapping_problems"] else 0
        if args.command == "kb-add-document":
            print(json.dumps(load_document(settings, store, args.file, args.title, args.version, args.licence), indent=2))  # type: ignore[arg-type]
        elif args.command == "kb-rebuild":
            print(json.dumps(rebuild(settings, store), indent=2))  # type: ignore[arg-type]
        else:
            print(json.dumps({**store.status(), "manifest": read_manifest(settings)}, indent=2))  # type: ignore[arg-type]
        return 0
    except (SourceError, KnowledgeUnavailable) as error:
        raise SystemExit(str(error)) from None

if __name__ == "__main__":
    sys.exit(main())
