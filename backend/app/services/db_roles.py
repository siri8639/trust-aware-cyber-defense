"""Least-privilege database role for the running API (design: Auditability).

The owner account (POSTGRES_USER) owns the schema and runs migrations, retention
and other maintenance. The API connects as POSTGRES_APP_USER, which:
  - can read and write ordinary tables (SELECT, INSERT, UPDATE, DELETE);
  - can only SELECT and INSERT on the append-only tables;
  - can only SELECT alembic_version;
  - cannot create objects, alter tables or disable triggers (it owns nothing).

Grants are per table, so provisioning must be re-run after every migration that
adds a table: `python -m app.cli provision-app-role`. The API checks the grants
at startup and logs any problem.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from psycopg import sql
from sqlalchemy import Connection, text

APPEND_ONLY_TABLES = ("audit_logs", "audit_checkpoints", "retention_runs")
READ_ONLY_TABLES = ("alembic_version",)


def _driver(conn: Connection):  # noqa: ANN202 - psycopg connection
    return conn.connection.driver_connection


def provision_app_role(conn: Connection, *, role: str, password: str, database: str) -> None:
    """Create or update the API role and reset its privileges. Run as the owner; idempotent."""
    raw = _driver(conn)
    ident = sql.Identifier(role)
    exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar()
    # New roles default to NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION. Those keywords are not
    # spelled out because PostgreSQL 16 lets only superusers mention them; check_app_role_privileges
    # verifies the attributes instead.
    verb = "ALTER" if exists else "CREATE"
    raw.execute(sql.SQL(verb + " ROLE {} LOGIN PASSWORD {}").format(ident, sql.Literal(password)))
    raw.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), ident))
    raw.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(ident))
    raw.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(ident))
    raw.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(ident))
    restricted = [sql.Identifier(t) for t in (*APPEND_ONLY_TABLES, *READ_ONLY_TABLES)]
    raw.execute(sql.SQL("REVOKE UPDATE, DELETE, TRUNCATE ON {} FROM {}").format(sql.SQL(", ").join(restricted), ident))
    raw.execute(sql.SQL("REVOKE INSERT ON {} FROM {}").format(
        sql.SQL(", ").join(sql.Identifier(t) for t in READ_ONLY_TABLES), ident))
    raw.execute(sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(ident))
    raw.execute(sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(ident))


@dataclass
class PrivilegeCheck:
    ok: bool
    problems: list[str] = field(default_factory=list)


def check_app_role_privileges(conn: Connection, role: str) -> PrivilegeCheck:
    """Compare the role's actual privileges with the policy above."""
    problems: list[str] = []
    attributes = conn.execute(
        text("SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = :r"),
        {"r": role},
    ).first()
    if attributes is None:
        return PrivilegeCheck(False, [f"role {role} does not exist; run: python -m app.cli provision-app-role"])
    if any(attributes):
        problems.append("role has superuser, createrole, createdb or bypassrls attributes")
    tables = conn.execute(text(
        "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'"
    )).all()
    for table, owner in tables:
        if owner == role:
            problems.append(f"{table}: owned by the app role (it could disable triggers)")
        allowed = {"SELECT"} if table in READ_ONLY_TABLES else \
            {"SELECT", "INSERT"} if table in APPEND_ONLY_TABLES else {"SELECT", "INSERT", "UPDATE", "DELETE"}
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            has = conn.execute(text("SELECT has_table_privilege(:r, :t, :p)"),
                               {"r": role, "t": f"public.{table}", "p": privilege}).scalar()
            if has and privilege not in allowed:
                problems.append(f"{table}: has {privilege}, which the policy forbids")
            elif not has and privilege in allowed:
                problems.append(f"{table}: missing {privilege}; run provision-app-role after migrations")
    return PrivilegeCheck(not problems, problems)


def revoke_app_role(conn: Connection, *, role: str, database: str) -> None:
    """Revoke every grant the role holds in this database (run as owner, then commit)."""
    raw = _driver(conn)
    ident = sql.Identifier(role)
    raw.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(ident))
    raw.execute(sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(ident))
    raw.execute(sql.SQL("REVOKE USAGE ON SCHEMA public FROM {}").format(ident))
    raw.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(database), ident))


def drop_role(conn: Connection, role: str) -> None:
    """Drop a role whose grants were revoked (and committed) in every database. Needs CREATEROLE."""
    _driver(conn).execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
