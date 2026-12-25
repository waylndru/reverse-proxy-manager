import tempfile
import unittest
from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from app.migrations import run_migrations


class MigrationTests(unittest.TestCase):
    def test_auth_migration_upgrades_existing_database_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "legacy.db"
            engine = create_engine(f"sqlite:///{database}")
            with engine.begin() as connection:
                connection.execute(
                    text("CREATE TABLE frontends (id INTEGER PRIMARY KEY, name TEXT)")
                )

            run_migrations(engine)
            run_migrations(engine)

            tables = set(inspect(engine).get_table_names())
            self.assertIn("frontends", tables)
            self.assertIn("users", tables)
            self.assertIn("user_sessions", tables)
            self.assertIn("security_events", tables)
            self.assertIn("dns_providers", tables)
            self.assertIn("schema_migrations", tables)
            with engine.connect() as connection:
                versions = connection.execute(
                    text("SELECT version FROM schema_migrations ORDER BY version")
                ).scalars().all()
            self.assertEqual(versions, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
            engine.dispose()

    def test_dns_migration_backfills_existing_letsencrypt_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "legacy-cert.db"
            engine = create_engine(f"sqlite:///{database}")
            with engine.begin() as connection:
                connection.execute(text("""
                    CREATE TABLE certificates (
                        id INTEGER PRIMARY KEY,
                        domain VARCHAR(255) NOT NULL,
                        cert_type VARCHAR(20) NOT NULL,
                        auto_renew BOOLEAN NOT NULL DEFAULT 0
                    )
                """))
                connection.execute(text("""
                    INSERT INTO certificates(id, domain, cert_type, auto_renew)
                    VALUES (1, 'existing.example.com', 'letsencrypt', 0)
                """))

            run_migrations(engine)
            run_migrations(engine)

            columns = {item["name"] for item in inspect(engine).get_columns("certificates")}
            self.assertTrue({
                "challenge_type", "dns_provider_id", "lineage_name",
                "propagation_seconds",
            }.issubset(columns))
            with engine.connect() as connection:
                row = connection.execute(text("""
                    SELECT challenge_type, lineage_name, auto_renew
                    FROM certificates WHERE id = 1
                """)).one()
            self.assertEqual(tuple(row), ("http-01", "existing.example.com", 1))
            engine.dispose()

    def test_certificate_set_migration_backfills_legacy_crt_list(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "legacy-crt-list.db"
            engine = create_engine(f"sqlite:///{database}")
            with engine.begin() as connection:
                connection.execute(text("""
                    CREATE TABLE certificates (
                        id INTEGER PRIMARY KEY,
                        domain VARCHAR(255) NOT NULL,
                        cert_type VARCHAR(20) NOT NULL,
                        auto_renew BOOLEAN NOT NULL DEFAULT 0
                    )
                """))
                connection.execute(text("""
                    CREATE TABLE frontends (
                        id INTEGER PRIMARY KEY,
                        name VARCHAR(100) NOT NULL,
                        ssl_crt_list BOOLEAN NOT NULL DEFAULT 0,
                        ssl_cert_id INTEGER
                    )
                """))
                connection.execute(text("""
                    CREATE TABLE routing_rules (
                        id INTEGER PRIMARY KEY,
                        frontend_id INTEGER NOT NULL,
                        rule_type VARCHAR(20) NOT NULL,
                        match_value VARCHAR(255) NOT NULL
                    )
                """))
                connection.execute(text("""
                    INSERT INTO certificates(id, domain, cert_type, auto_renew)
                    VALUES
                        (1, 'default.example.com', 'upload', 0),
                        (2, 'app.example.com', 'upload', 0)
                """))
                connection.execute(text("""
                    INSERT INTO frontends(id, name, ssl_crt_list, ssl_cert_id)
                    VALUES (10, 'https', 1, 1)
                """))
                connection.execute(text("""
                    INSERT INTO routing_rules(id, frontend_id, rule_type, match_value)
                    VALUES (20, 10, 'host', 'app.example.com')
                """))

            run_migrations(engine)
            run_migrations(engine)

            columns = {
                item["name"] for item in inspect(engine).get_columns("frontends")
            }
            self.assertIn("ssl_strict_sni", columns)
            self.assertIn("certificate_set_id", columns)
            with engine.connect() as connection:
                rows = connection.execute(text("""
                    SELECT certificate_id, is_default, sort_order
                    FROM frontend_certificates
                    WHERE frontend_id = 10
                    ORDER BY certificate_id
                """)).all()
                named_set = connection.execute(text("""
                    SELECT cs.name, cs.default_certificate_id, f.certificate_set_id
                    FROM frontends f
                    JOIN certificate_sets cs ON cs.id = f.certificate_set_id
                    WHERE f.id = 10
                """)).one()
                named_items = connection.execute(text("""
                    SELECT csc.certificate_id, csc.sort_order
                    FROM certificate_set_certificates csc
                    JOIN frontends f
                      ON f.certificate_set_id = csc.certificate_set_id
                    WHERE f.id = 10
                    ORDER BY csc.certificate_id
                """)).all()
            self.assertEqual(
                [tuple(row) for row in rows],
                [(1, 1, 0), (2, 0, 2)],
            )
            self.assertEqual(
                tuple(named_set),
                ("https certificates #10", 1, named_set[2]),
            )
            self.assertIsNotNone(named_set[2])
            self.assertEqual(
                [tuple(row) for row in named_items],
                [(1, 0), (2, 2)],
            )
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
