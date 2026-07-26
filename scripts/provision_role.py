#!/usr/bin/env python3
"""Idempotently provision (or rotate the password of) the read-only
Postgres role used by the threatmap dashboard. Run against the CrowdSec
Postgres instance with admin credentials. Never grants write access.

Usage:
    ADMIN_DATABASE_URL=postgres://crowdsec:***@localhost:5432/crowdsec \
    ROLE_PASSWORD=$(openssl rand -base64 24) \
    python3 scripts/provision_role.py
"""
import os
import sys

import psycopg
from psycopg import sql

ROLE = "threatmap_reader"


def main() -> None:
    admin_url = os.environ["ADMIN_DATABASE_URL"]
    password = os.environ["ROLE_PASSWORD"]
    if len(password) < 16:
        sys.exit("ROLE_PASSWORD must be at least 16 characters")

    with psycopg.connect(admin_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (ROLE,))
            exists = cur.fetchone() is not None
            role_ident = sql.Identifier(ROLE)

            if exists:
                cur.execute(
                    sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                        role_ident, sql.Literal(password)
                    )
                )
                print(f"rotated password for existing role {ROLE!r}")
            else:
                cur.execute(
                    sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        role_ident, sql.Literal(password)
                    )
                )
                print(f"created role {ROLE!r}")

            # Belt-and-suspenders: even if a future bug ever let a query
            # write, the role itself cannot; a slow/runaway query is
            # killed after 5s; at most 5 concurrent connections (matches
            # the Go pool's MaxConns).
            cur.execute(sql.SQL("ALTER ROLE {} CONNECTION LIMIT 5").format(role_ident))
            cur.execute(
                sql.SQL("ALTER ROLE {} SET default_transaction_read_only = on").format(role_ident)
            )
            cur.execute(
                sql.SQL("ALTER ROLE {} SET statement_timeout = '5s'").format(role_ident)
            )
            cur.execute(sql.SQL("GRANT CONNECT ON DATABASE crowdsec TO {}").format(role_ident))
            cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role_ident))
            cur.execute(sql.SQL("REVOKE ALL ON alerts, decisions FROM {}").format(role_ident))
            cur.execute(sql.SQL("GRANT SELECT ON alerts, decisions TO {}").format(role_ident))

    print("done")


if __name__ == "__main__":
    main()
