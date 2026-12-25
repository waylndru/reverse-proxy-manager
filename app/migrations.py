from collections.abc import Iterable

from sqlalchemy import Engine


MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = (
    (
        1,
        (
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username VARCHAR(64) NOT NULL UNIQUE,
                display_name VARCHAR(100) NOT NULL,
                password_hash VARCHAR(512) NOT NULL,
                role VARCHAR(20) NOT NULL DEFAULT 'owner',
                is_active BOOLEAN NOT NULL DEFAULT 1,
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until DATETIME,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                last_login_at DATETIME,
                password_changed_at DATETIME NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash VARCHAR(64) NOT NULL UNIQUE,
                csrf_token_hash VARCHAR(64) NOT NULL,
                created_at DATETIME NOT NULL,
                last_seen_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                revoked_at DATETIME,
                ip_address VARCHAR(64) NOT NULL DEFAULT '',
                user_agent VARCHAR(512) NOT NULL DEFAULT ''
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                username VARCHAR(64) NOT NULL DEFAULT '',
                event_type VARCHAR(50) NOT NULL,
                ip_address VARCHAR(64) NOT NULL DEFAULT '',
                user_agent VARCHAR(512) NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT '',
                created_at DATETIME NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS ix_user_sessions_user_id ON user_sessions(user_id)",
            "CREATE INDEX IF NOT EXISTS ix_user_sessions_token_hash ON user_sessions(token_hash)",
            "CREATE INDEX IF NOT EXISTS ix_security_events_user_id ON security_events(user_id)",
            "CREATE INDEX IF NOT EXISTS ix_security_events_created_at ON security_events(created_at)",
        ),
    ),
    (
        2,
        (
            """
            CREATE TABLE IF NOT EXISTS dns_providers (
                id INTEGER PRIMARY KEY,
                name VARCHAR(100) NOT NULL UNIQUE,
                provider VARCHAR(30) NOT NULL,
                credential_ref VARCHAR(32) NOT NULL UNIQUE,
                zones_json TEXT NOT NULL DEFAULT '[]',
                token_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
                verified_at DATETIME,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """,
            "ALTER TABLE certificates ADD COLUMN challenge_type VARCHAR(20)",
            "ALTER TABLE certificates ADD COLUMN dns_provider_id INTEGER REFERENCES dns_providers(id) ON DELETE RESTRICT",
            "ALTER TABLE certificates ADD COLUMN lineage_name VARCHAR(255)",
            "ALTER TABLE certificates ADD COLUMN propagation_seconds INTEGER NOT NULL DEFAULT 30",
            """
            UPDATE certificates
            SET challenge_type = 'http-01',
                lineage_name = domain,
                auto_renew = 1
            WHERE cert_type = 'letsencrypt'
            """,
            "CREATE INDEX IF NOT EXISTS ix_certificates_dns_provider_id ON certificates(dns_provider_id)",
        ),
    ),
    (
        3,
        (
            "ALTER TABLE frontends ADD COLUMN ssl_strict_sni BOOLEAN NOT NULL DEFAULT 0",
            """
            CREATE TABLE IF NOT EXISTS frontend_certificates (
                frontend_id INTEGER NOT NULL
                    REFERENCES frontends(id) ON DELETE CASCADE,
                certificate_id INTEGER NOT NULL
                    REFERENCES certificates(id) ON DELETE RESTRICT,
                is_default BOOLEAN NOT NULL DEFAULT 0,
                sort_order INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (frontend_id, certificate_id)
            )
            """,
            """
            INSERT OR IGNORE INTO frontend_certificates(
                frontend_id, certificate_id, is_default, sort_order
            )
            SELECT id, ssl_cert_id, 1, 0
            FROM frontends
            WHERE ssl_crt_list = 1 AND ssl_cert_id IS NOT NULL
            """,
            """
            INSERT OR IGNORE INTO frontend_certificates(
                frontend_id, certificate_id, is_default, sort_order
            )
            SELECT DISTINCT f.id, c.id, 0, c.id
            FROM frontends f
            JOIN routing_rules r
                ON r.frontend_id = f.id AND r.rule_type = 'host'
            JOIN certificates c ON lower(c.domain) = lower(r.match_value)
            WHERE f.ssl_crt_list = 1
            """,
            """
            UPDATE frontend_certificates
            SET is_default = 1
            WHERE (frontend_id, certificate_id) IN (
                SELECT frontend_id, MIN(certificate_id)
                FROM frontend_certificates
                GROUP BY frontend_id
                HAVING SUM(CASE WHEN is_default = 1 THEN 1 ELSE 0 END) = 0
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS ix_frontend_certificates_certificate_id
            ON frontend_certificates(certificate_id)
            """,
        ),
    ),
    (
        4,
        (
            """
            CREATE TABLE IF NOT EXISTS certificate_sets (
                id INTEGER PRIMARY KEY,
                name VARCHAR(100) NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                default_certificate_id INTEGER NOT NULL
                    REFERENCES certificates(id) ON DELETE RESTRICT,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS certificate_set_certificates (
                certificate_set_id INTEGER NOT NULL
                    REFERENCES certificate_sets(id) ON DELETE CASCADE,
                certificate_id INTEGER NOT NULL
                    REFERENCES certificates(id) ON DELETE RESTRICT,
                sort_order INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (certificate_set_id, certificate_id)
            )
            """,
            """
            ALTER TABLE frontends
            ADD COLUMN certificate_set_id INTEGER
                REFERENCES certificate_sets(id) ON DELETE RESTRICT
            """,
            """
            INSERT OR IGNORE INTO certificate_sets(
                name, description, default_certificate_id, created_at, updated_at
            )
            SELECT
                substr(f.name, 1, 72) || ' certificates #' || f.id,
                'Migrated from the frontend-owned certificate set',
                COALESCE(
                    MAX(CASE WHEN fc.is_default = 1 THEN fc.certificate_id END),
                    MIN(fc.certificate_id)
                ),
                strftime('%Y-%m-%d %H:%M:%f', 'now'),
                strftime('%Y-%m-%d %H:%M:%f', 'now')
            FROM frontends f
            JOIN frontend_certificates fc ON fc.frontend_id = f.id
            WHERE f.ssl_crt_list = 1
              AND f.certificate_set_id IS NULL
            GROUP BY f.id, f.name
            """,
            """
            INSERT OR IGNORE INTO certificate_set_certificates(
                certificate_set_id, certificate_id, sort_order
            )
            SELECT cs.id, fc.certificate_id, fc.sort_order
            FROM frontends f
            JOIN frontend_certificates fc ON fc.frontend_id = f.id
            JOIN certificate_sets cs
              ON cs.name = substr(f.name, 1, 72) || ' certificates #' || f.id
            WHERE f.ssl_crt_list = 1
            """,
            """
            UPDATE frontends
            SET certificate_set_id = (
                SELECT cs.id
                FROM certificate_sets cs
                WHERE cs.name =
                    substr(frontends.name, 1, 72)
                    || ' certificates #'
                    || frontends.id
            )
            WHERE ssl_crt_list = 1
              AND certificate_set_id IS NULL
              AND EXISTS (
                SELECT 1
                FROM certificate_sets cs
                WHERE cs.name =
                    substr(frontends.name, 1, 72)
                    || ' certificates #'
                    || frontends.id
              )
            """,
            """
            CREATE INDEX IF NOT EXISTS ix_frontends_certificate_set_id
            ON frontends(certificate_set_id)
            """,
            """
            CREATE INDEX IF NOT EXISTS ix_certificate_set_certificates_certificate_id
            ON certificate_set_certificates(certificate_id)
            """,
        ),
    ),
    (
        5,
        (
            "ALTER TABLE backends ADD COLUMN ssl_verify BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN ssl_server_name VARCHAR(253) NOT NULL DEFAULT ''",
            """
            CREATE TABLE IF NOT EXISTS login_throttles (
                client VARCHAR(64) PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until DATETIME,
                updated_at DATETIME NOT NULL
            )
            """,
            # Account-wide locks were replaced by per-client throttling.
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL",
        ),
    ),
    (
        6,
        (
            "ALTER TABLE backends ADD COLUMN forward_headers BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN security_headers BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN compression BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN maintenance BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN maintenance_message TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN rate_limit INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN allow_networks TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN auth_users TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE routing_rules ADD COLUMN match_host VARCHAR(255) NOT NULL DEFAULT ''",
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key VARCHAR(100) PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            )
            """,
        ),
    ),
    (
        7,
        (
            "ALTER TABLE backends ADD COLUMN title VARCHAR(80) NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN sso BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN sso_users TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN sso_open_paths TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN status_page BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE users ADD COLUMN totp_secret VARCHAR(64) NOT NULL DEFAULT ''",
            "ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT '[]'",
        ),
    ),
    (
        8,
        (
            "ALTER TABLE frontends ADD COLUMN extra_nginx TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE frontends ADD COLUMN extra_caddy TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN extra_nginx TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE backends ADD COLUMN extra_caddy TEXT NOT NULL DEFAULT ''",
        ),
    ),
    (
        9,
        (
            "ALTER TABLE frontends ADD COLUMN http3 BOOLEAN NOT NULL DEFAULT 0",
            "ALTER TABLE backends ADD COLUMN udp_timeout INTEGER NOT NULL DEFAULT 60",
        ),
    ),
    (10, ("ALTER TABLE frontends ADD COLUMN rdp BOOLEAN NOT NULL DEFAULT 0",)),
    (11, ("ALTER TABLE servers ADD COLUMN container VARCHAR(150) NOT NULL DEFAULT ''",)),
)


def _applied_versions(connection) -> set[int]:
    rows: Iterable[tuple[int]] = connection.exec_driver_sql(
        "SELECT version FROM schema_migrations"
    )
    return {row[0] for row in rows}


def _column_names(connection, table: str) -> set[str]:
    return {
        row[1]
        for row in connection.exec_driver_sql(f"PRAGMA table_info({table})")
    }


def _table_exists(connection, table: str) -> bool:
    return connection.exec_driver_sql(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).first() is not None


def run_migrations(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at DATETIME NOT NULL
                    DEFAULT (strftime('%Y-%m-%d %H:%M:%f', 'now'))
            )
            """
        )
        applied = _applied_versions(connection)
        for version, statements in MIGRATIONS:
            if version in applied:
                continue
            for statement in statements:
                normalized = " ".join(statement.split())
                upper = normalized.upper()
                if version == 2 and not _table_exists(connection, "certificates") and "CERTIFICATES" in upper:
                    continue
                if version == 3:
                    has_frontends = _table_exists(connection, "frontends")
                    has_certificates = _table_exists(connection, "certificates")
                    has_links = _table_exists(connection, "frontend_certificates")
                    has_rules = _table_exists(connection, "routing_rules")
                    if upper.startswith("ALTER TABLE FRONTENDS") and not has_frontends:
                        continue
                    if upper.startswith("CREATE TABLE IF NOT EXISTS FRONTEND_CERTIFICATES"):
                        if not (has_frontends and has_certificates):
                            continue
                    elif upper.startswith("INSERT OR IGNORE INTO FRONTEND_CERTIFICATES"):
                        if not (has_links and has_frontends and has_certificates):
                            continue
                        if "JOIN ROUTING_RULES" in upper and not has_rules:
                            continue
                    elif upper.startswith("UPDATE FRONTEND_CERTIFICATES") and not has_links:
                        continue
                    elif (
                        upper.startswith("CREATE INDEX IF NOT EXISTS IX_FRONTEND_CERTIFICATES")
                        and not has_links
                    ):
                        continue
                if version == 4:
                    has_frontends = _table_exists(connection, "frontends")
                    has_certificates = _table_exists(connection, "certificates")
                    has_legacy_links = _table_exists(connection, "frontend_certificates")
                    has_sets = _table_exists(connection, "certificate_sets")
                    has_set_links = _table_exists(
                        connection,
                        "certificate_set_certificates",
                    )
                    if upper.startswith("CREATE TABLE IF NOT EXISTS CERTIFICATE_SETS"):
                        if not has_certificates:
                            continue
                    elif upper.startswith(
                        "CREATE TABLE IF NOT EXISTS CERTIFICATE_SET_CERTIFICATES"
                    ):
                        if not (has_sets and has_certificates):
                            continue
                    elif upper.startswith("ALTER TABLE FRONTENDS"):
                        if not (has_frontends and has_sets):
                            continue
                    elif upper.startswith("INSERT OR IGNORE INTO CERTIFICATE_SETS"):
                        if not (
                            has_sets
                            and has_frontends
                            and has_legacy_links
                            and "certificate_set_id" in _column_names(
                                connection,
                                "frontends",
                            )
                        ):
                            continue
                    elif upper.startswith(
                        "INSERT OR IGNORE INTO CERTIFICATE_SET_CERTIFICATES"
                    ):
                        if not (
                            has_set_links
                            and has_sets
                            and has_frontends
                            and has_legacy_links
                        ):
                            continue
                    elif upper.startswith("UPDATE FRONTENDS"):
                        if not (
                            has_frontends
                            and has_sets
                            and "certificate_set_id" in _column_names(
                                connection,
                                "frontends",
                            )
                        ):
                            continue
                    elif upper.startswith(
                        "CREATE INDEX IF NOT EXISTS IX_FRONTENDS_CERTIFICATE_SET_ID"
                    ):
                        if not (
                            has_frontends
                            and "certificate_set_id" in _column_names(
                                connection,
                                "frontends",
                            )
                        ):
                            continue
                    elif upper.startswith(
                        "CREATE INDEX IF NOT EXISTS IX_CERTIFICATE_SET_CERTIFICATES"
                    ) and not has_set_links:
                        continue
                if (
                    version >= 5
                    and upper.startswith("ALTER TABLE")
                    and not _table_exists(connection, normalized.split()[2])
                ):
                    continue
                alter_match = normalized.split()
                if (
                    len(alter_match) >= 6
                    and alter_match[0].upper() == "ALTER"
                    and alter_match[1].upper() == "TABLE"
                    and alter_match[3].upper() == "ADD"
                    and alter_match[4].upper() == "COLUMN"
                    and alter_match[5] in _column_names(connection, alter_match[2])
                ):
                    continue
                connection.exec_driver_sql(statement)
            connection.exec_driver_sql(
                "INSERT INTO schema_migrations(version) VALUES (?)",
                (version,),
            )
