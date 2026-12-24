import unittest
import tempfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.routes import backends as backends_routes
from app.routes import bulk_delete as bulk_delete_routes
from app.routes import certificate_sets as certificate_sets_routes
from app.routes import certificates as certificates_routes
from app.routes import frontends as frontends_routes
from app.routes import imports as imports_routes
from app.routes import passthrough as passthrough_routes
from app import models, schemas, ssl_manager, storage
from app.engines import haproxy


class ManagementOperationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        models.Base.metadata.create_all(self.engine)
        self.db = Session(self.engine)
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()
        self.temp_dir.cleanup()

    def _pem_path(self, name):
        pem_path = Path(self.temp_dir.name) / name
        pem_path.write_text("test pem", encoding="utf-8")
        return str(pem_path)

    def test_active_frontend_bind_conflict_is_rejected(self):
        self.db.add(models.Frontend(
            name="public",
            bind_address="*",
            bind_port=80,
            mode="http",
            enabled=True,
        ))
        self.db.commit()
        with self.assertRaises(HTTPException) as raised:
            frontends_routes.create_frontend(
                schemas.FrontendCreate(
                    name="duplicate",
                    bind_address="127.0.0.1",
                    bind_port=80,
                    enabled=True,
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.detail["code"], "bind_conflict")

    def test_frontend_clone_is_disabled_and_keeps_rules(self):
        backend = models.Backend(name="app", mode="http", enabled=True)
        self.db.add(backend)
        self.db.flush()
        frontend = models.Frontend(
            name="public",
            bind_address="*",
            bind_port=80,
            mode="http",
            enabled=True,
        )
        self.db.add(frontend)
        self.db.flush()
        self.db.add(models.RoutingRule(
            frontend_id=frontend.id,
            backend_id=backend.id,
            rule_type="host",
            match_value="example.com",
            priority=0,
        ))
        self.db.commit()

        clone = frontends_routes.clone_frontend(frontend.id, self.db)
        self.assertEqual(clone.name, "public-copy")
        self.assertFalse(clone.enabled)
        self.assertEqual(len(clone.routing_rules), 1)

    def test_frontend_certificate_set_is_saved_and_cloned(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            default_path = Path(temp_dir) / "default.pem"
            app_path = Path(temp_dir) / "app.pem"
            default_path.write_text("default", encoding="utf-8")
            app_path.write_text("app", encoding="utf-8")
            default_cert = models.Certificate(
                domain="default.example.net",
                cert_type="upload",
                cert_path=str(default_path),
                key_path=str(default_path),
                combined_path=str(default_path),
            )
            app_cert = models.Certificate(
                domain="app.example.com",
                cert_type="upload",
                cert_path=str(app_path),
                key_path=str(app_path),
                combined_path=str(app_path),
            )
            backend = models.Backend(name="cert-app", mode="http", enabled=True)
            self.db.add_all([default_cert, app_cert, backend])
            self.db.commit()

            frontend = frontends_routes.create_frontend(
                schemas.FrontendCreate(
                    name="https-set",
                    bind_port=8443,
                    ssl_enabled=True,
                    ssl_crt_list=True,
                    ssl_certificate_ids=[app_cert.id, default_cert.id],
                    ssl_default_certificate_id=default_cert.id,
                    ssl_strict_sni=True,
                    routing_rules=[
                        schemas.RoutingRuleCreate(
                            rule_type="host",
                            match_value="app.example.com",
                            backend_id=backend.id,
                        )
                    ],
                ),
                self.db,
            )
            self.assertIsNone(frontend.ssl_cert_id)
            self.assertEqual(
                set(frontend.ssl_certificate_ids),
                {default_cert.id, app_cert.id},
            )
            self.assertEqual(
                frontend.ssl_default_certificate_id,
                default_cert.id,
            )

            clone = frontends_routes.clone_frontend(frontend.id, self.db)
            self.assertFalse(clone.enabled)
            self.assertTrue(clone.ssl_strict_sni)
            self.assertEqual(
                set(clone.ssl_certificate_ids),
                {default_cert.id, app_cert.id},
            )
            self.assertEqual(
                clone.ssl_default_certificate_id,
                default_cert.id,
            )

    def test_certificate_delete_is_blocked_when_used_in_set(self):
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path="/tmp/app.crt",
            key_path="/tmp/app.key",
            combined_path="/tmp/app.pem",
        )
        frontend = models.Frontend(
            name="https-set",
            bind_address="*",
            bind_port=8443,
            mode="http",
            ssl_enabled=True,
            ssl_crt_list=True,
        )
        self.db.add_all([certificate, frontend])
        self.db.flush()
        frontend.certificate_links.append(models.FrontendCertificate(
            certificate_id=certificate.id,
            is_default=True,
            sort_order=0,
        ))
        self.db.commit()

        with self.assertRaises(HTTPException) as raised:
            certificates_routes.delete_certificate(certificate.id, self.db)
        self.assertEqual(raised.exception.status_code, 400)

    def test_named_certificate_set_is_shared_by_frontend_clone(self):
        pem_path = self._pem_path("shared-app.pem")
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path=pem_path,
            key_path=pem_path,
            combined_path=pem_path,
        )
        backend = models.Backend(name="named-set-app", mode="http", enabled=True)
        self.db.add_all([certificate, backend])
        self.db.commit()
        certificate_set = certificate_sets_routes.create_certificate_set(
            schemas.CertificateSetCreate(
                name="Public applications",
                certificate_ids=[certificate.id],
                default_certificate_id=certificate.id,
            ),
            self.db,
        )

        frontend = frontends_routes.create_frontend(
            schemas.FrontendCreate(
                name="named-set-https",
                bind_port=8444,
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_certificate_set_id=certificate_set.id,
                routing_rules=[
                    schemas.RoutingRuleCreate(
                        rule_type="host",
                        match_value="app.example.com",
                        backend_id=backend.id,
                    )
                ],
            ),
            self.db,
        )
        clone = frontends_routes.clone_frontend(frontend.id, self.db)

        self.assertEqual(frontend.certificate_set_id, certificate_set.id)
        self.assertEqual(clone.certificate_set_id, certificate_set.id)
        self.assertEqual(
            schemas.FrontendOut.model_validate(frontend).ssl_certificate_set_id,
            certificate_set.id,
        )
        self.assertEqual(
            sorted(certificate_set.frontend_names),
            ["named-set-https", "named-set-https-copy"],
        )

    def test_named_certificate_set_update_checks_all_consumers(self):
        app_pem_path = self._pem_path("consumer-app.pem")
        other_pem_path = self._pem_path("consumer-other.pem")
        app_certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path=app_pem_path,
            key_path=app_pem_path,
            combined_path=app_pem_path,
        )
        other_certificate = models.Certificate(
            domain="other.example.com",
            cert_type="upload",
            cert_path=other_pem_path,
            key_path=other_pem_path,
            combined_path=other_pem_path,
        )
        backend = models.Backend(name="consumer-app", mode="http", enabled=True)
        self.db.add_all([app_certificate, other_certificate, backend])
        self.db.commit()
        certificate_set = certificate_sets_routes.create_certificate_set(
            schemas.CertificateSetCreate(
                name="Shared HTTPS",
                certificate_ids=[app_certificate.id],
                default_certificate_id=app_certificate.id,
            ),
            self.db,
        )
        frontends_routes.create_frontend(
            schemas.FrontendCreate(
                name="consumer-https",
                bind_port=8445,
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_certificate_set_id=certificate_set.id,
                routing_rules=[
                    schemas.RoutingRuleCreate(
                        rule_type="host",
                        match_value="app.example.com",
                        backend_id=backend.id,
                    )
                ],
            ),
            self.db,
        )

        with self.assertRaises(HTTPException) as raised:
            certificate_sets_routes.update_certificate_set(
                certificate_set.id,
                schemas.CertificateSetCreate(
                    name="Shared HTTPS",
                    certificate_ids=[other_certificate.id],
                    default_certificate_id=other_certificate.id,
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 400)
        self.assertIn("consumer-https", str(raised.exception.detail))
        self.assertEqual(certificate_set.certificate_ids, [app_certificate.id])

    def test_migrated_legacy_link_does_not_block_removed_named_set_certificate(self):
        active_path = self._pem_path("active.pem")
        obsolete_path = self._pem_path("obsolete.pem")
        active = models.Certificate(
            domain="active.example.com",
            cert_type="upload",
            cert_path=active_path,
            key_path=active_path,
            combined_path=active_path,
        )
        obsolete = models.Certificate(
            domain="obsolete.example.com",
            cert_type="upload",
            cert_path=obsolete_path,
            key_path=obsolete_path,
            combined_path=obsolete_path,
        )
        self.db.add_all([active, obsolete])
        self.db.commit()
        certificate_set = certificate_sets_routes.create_certificate_set(
            schemas.CertificateSetCreate(
                name="Migrated set",
                certificate_ids=[active.id, obsolete.id],
                default_certificate_id=active.id,
            ),
            self.db,
        )
        frontend = models.Frontend(
            name="migrated-https",
            bind_address="*",
            bind_port=8447,
            mode="http",
            ssl_enabled=True,
            ssl_crt_list=True,
            certificate_set_id=certificate_set.id,
        )
        self.db.add(frontend)
        self.db.flush()
        frontend.certificate_links.append(models.FrontendCertificate(
            certificate_id=obsolete.id,
            is_default=False,
            sort_order=1,
        ))
        self.db.commit()

        certificate_sets_routes.update_certificate_set(
            certificate_set.id,
            schemas.CertificateSetCreate(
                name="Migrated set",
                certificate_ids=[active.id],
                default_certificate_id=active.id,
            ),
            self.db,
        )
        with patch.object(ssl_manager, "delete_cert_files"):
            result = certificates_routes.delete_certificate(obsolete.id, self.db)
        self.assertTrue(result["ok"])

    def test_named_certificate_set_and_its_certificate_are_protected_while_used(self):
        pem_path = self._pem_path("protected.pem")
        certificate = models.Certificate(
            domain="protected.example.com",
            cert_type="upload",
            cert_path=pem_path,
            key_path=pem_path,
            combined_path=pem_path,
        )
        self.db.add(certificate)
        self.db.commit()
        certificate_set = certificate_sets_routes.create_certificate_set(
            schemas.CertificateSetCreate(
                name="Protected set",
                certificate_ids=[certificate.id],
                default_certificate_id=certificate.id,
            ),
            self.db,
        )
        frontend = models.Frontend(
            name="protected-https",
            bind_address="*",
            bind_port=8446,
            mode="http",
            ssl_enabled=True,
            ssl_crt_list=True,
            certificate_set_id=certificate_set.id,
        )
        self.db.add(frontend)
        self.db.commit()

        with self.assertRaises(HTTPException) as set_error:
            certificate_sets_routes.delete_certificate_set(certificate_set.id, self.db)
        self.assertEqual(set_error.exception.status_code, 409)
        self.assertEqual(
            set_error.exception.detail["frontends"],
            ["protected-https"],
        )

        with self.assertRaises(HTTPException) as certificate_error:
            certificates_routes.delete_certificate(certificate.id, self.db)
        self.assertEqual(certificate_error.exception.status_code, 400)

    def test_frontend_can_be_disabled_without_applying_config(self):
        frontend = models.Frontend(
            name="public",
            bind_address="*",
            bind_port=80,
            mode="http",
            enabled=True,
        )
        self.db.add(frontend)
        self.db.commit()

        updated = frontends_routes.set_frontend_enabled(
            frontend.id,
            schemas.FrontendEnabledUpdate(enabled=False),
            self.db,
        )
        self.assertFalse(updated.enabled)

    def test_frontend_enable_rechecks_bind_conflict(self):
        active = models.Frontend(
            name="public",
            bind_address="*",
            bind_port=80,
            mode="http",
            enabled=True,
        )
        disabled = models.Frontend(
            name="draft",
            bind_address="127.0.0.1",
            bind_port=80,
            mode="http",
            enabled=False,
        )
        self.db.add_all([active, disabled])
        self.db.commit()

        with self.assertRaises(HTTPException) as raised:
            frontends_routes.set_frontend_enabled(
                disabled.id,
                schemas.FrontendEnabledUpdate(enabled=True),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 409)
        self.assertFalse(disabled.enabled)

    def test_passthrough_domain_conflict_is_rejected(self):
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path="/tmp/app.crt",
            key_path="/tmp/app.key",
            combined_path="/tmp/app.pem",
        )
        self.db.add(certificate)
        self.db.flush()
        frontend = models.Frontend(
            name="https",
            bind_address="*",
            bind_port=443,
            mode="http",
            ssl_enabled=True,
            ssl_cert_id=certificate.id,
            enabled=True,
        )
        self.db.add(frontend)
        self.db.flush()
        passthrough_routes.create_passthrough_route(
            schemas.PassthroughRouteCreate(
                name="wildcard",
                frontend_id=frontend.id,
                domains=["*.example.com"],
                target_address="10.0.0.20",
            ),
            self.db,
        )
        with self.assertRaises(HTTPException) as raised:
            passthrough_routes.create_passthrough_route(
                schemas.PassthroughRouteCreate(
                    name="mail",
                    frontend_id=frontend.id,
                    domains=["mail.example.com"],
                    target_address="10.0.0.21",
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.detail["code"], "passthrough_domain_conflict")

    def test_frontend_delete_is_blocked_by_passthrough(self):
        certificate = models.Certificate(
            domain="app.example.com",
            cert_type="upload",
            cert_path="/tmp/app.crt",
            key_path="/tmp/app.key",
            combined_path="/tmp/app.pem",
        )
        self.db.add(certificate)
        self.db.flush()
        frontend = models.Frontend(
            name="https",
            bind_address="*",
            bind_port=443,
            mode="http",
            ssl_enabled=True,
            ssl_cert_id=certificate.id,
            enabled=True,
        )
        self.db.add(frontend)
        self.db.flush()
        route = models.PassthroughRoute(
            name="mail",
            frontend_id=frontend.id,
            target_address="10.0.0.20",
            enabled=True,
        )
        route.domains = ["mail.example.com"]
        self.db.add(route)
        self.db.commit()
        with self.assertRaises(HTTPException) as raised:
            frontends_routes.delete_frontend(frontend.id, self.db)
        self.assertEqual(raised.exception.status_code, 409)

    def test_backend_clone_is_disabled_and_keeps_servers(self):
        backend = models.Backend(name="app", mode="http", enabled=True)
        backend.servers.append(
            models.Server(name="app-1", address="127.0.0.1", port=9000)
        )
        self.db.add(backend)
        self.db.commit()
        clone = backends_routes.clone_backend(backend.id, self.db)
        self.assertEqual(clone.name, "app-copy")
        self.assertFalse(clone.enabled)
        self.assertEqual(len(clone.servers), 1)

    def test_frontend_bulk_delete_requires_preview_token(self):
        first = models.Frontend(name="one", bind_address="*", bind_port=8001, mode="http")
        second = models.Frontend(name="two", bind_address="*", bind_port=8002, mode="http")
        self.db.add_all([first, second])
        self.db.commit()
        preview = bulk_delete_routes.preview_frontend_bulk_delete(
            schemas.BulkSelection(ids=[first.id, second.id]),
            self.db,
        )
        result = bulk_delete_routes.confirm_frontend_bulk_delete(
            schemas.BulkDeleteConfirm(
                token=preview["token"],
                confirmation=preview["confirmation_phrase"],
            ),
            self.db,
        )
        self.assertEqual(len(result["deleted"]), 2)
        self.assertEqual(self.db.query(models.Frontend).count(), 0)

    def test_referenced_backend_bulk_delete_is_blocked(self):
        backend = models.Backend(name="app", mode="http")
        self.db.add(backend)
        self.db.flush()
        self.db.add(models.Frontend(
            name="public",
            bind_address="*",
            bind_port=8080,
            mode="http",
            default_backend_id=backend.id,
        ))
        self.db.commit()
        preview = bulk_delete_routes.preview_backend_bulk_delete(
            schemas.BulkSelection(ids=[backend.id]),
            self.db,
        )
        self.assertFalse(preview["deletable"])
        self.assertEqual(preview["blockers"][0]["default_for"], ["public"])

    def test_import_accepts_ssl_frontends_without_stored_certificates(self):
        config = (
            "global\n"
            "    maxconn 4000\n"
            "defaults\n"
            "    timeout connect 5s\n"
            "frontend https-in\n"
            "    bind *:8443 ssl crt-list /tmp/rpm-crt-lists/set-1.txt strict-sni\n"
            "    mode http\n"
            "    default_backend app\n"
            "frontend plain-in\n"
            "    bind *:8080\n"
            "    mode http\n"
            "    default_backend app\n"
            "backend app\n"
            "    mode http\n"
            "    server app 127.0.0.1:9000 check\n"
        )
        result = imports_routes.import_config(
            schemas.ConfigImportRequest(config=config, clear_existing=True),
            self.db,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["imported_frontends"], 2)
        imported = self.db.query(models.Frontend).all()
        https = next(fe for fe in imported if fe.name == "https-in")
        self.assertTrue(https.ssl_enabled)
        self.assertTrue(https.ssl_crt_list)
        self.assertIsNone(https.ssl_cert_id)
        self.assertEqual(https.bind_port, 8443)
        plain = next(fe for fe in imported if fe.name == "plain-in")
        self.assertFalse(plain.ssl_enabled)

    def test_tcp_frontend_inline_crt_list_is_saved_and_rendered(self):
        first_path = self._pem_path("tcp-first.pem")
        second_path = self._pem_path("tcp-second.pem")
        first = models.Certificate(
            domain="first.example.com",
            cert_type="upload",
            cert_path=first_path,
            key_path=first_path,
            combined_path=first_path,
        )
        second = models.Certificate(
            domain="second.example.com",
            cert_type="upload",
            cert_path=second_path,
            key_path=second_path,
            combined_path=second_path,
        )
        self.db.add_all([first, second])
        self.db.commit()

        frontend = frontends_routes.create_frontend(
            schemas.FrontendCreate(
                name="tls-tcp",
                bind_port=8443,
                mode="tcp",
                ssl_enabled=True,
                ssl_crt_list=True,
                ssl_certificate_ids=[first.id, second.id],
                ssl_default_certificate_id=first.id,
            ),
            self.db,
        )
        self.assertEqual(
            set(frontend.ssl_certificate_ids),
            {first.id, second.id},
        )
        self.assertEqual(frontend.ssl_default_certificate_id, first.id)

        crt_list_dir = Path(self.temp_dir.name) / "crt-lists"
        with patch.object(storage, "CRT_LIST_DIR", crt_list_dir):
            config = haproxy.generate_config(self.db)
        self.assertIn("mode tcp", config)
        self.assertIn("ssl crt-list", config)
        self.assertEqual(len(list(crt_list_dir.glob("frontend-*.txt"))), 1)

    def test_frontend_rejects_unknown_default_backend(self):
        with self.assertRaises(HTTPException) as raised:
            frontends_routes.create_frontend(
                schemas.FrontendCreate(
                    name="public",
                    bind_port=8080,
                    default_backend_id=4242,
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 400)

    def test_frontend_rejects_routing_rule_with_unknown_backend(self):
        with self.assertRaises(HTTPException) as raised:
            frontends_routes.create_frontend(
                schemas.FrontendCreate(
                    name="public",
                    bind_port=8080,
                    routing_rules=[
                        schemas.RoutingRuleCreate(
                            rule_type="host",
                            match_value="example.com",
                            backend_id=4242,
                        )
                    ],
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 400)

    def test_frontend_update_rejects_unknown_default_backend(self):
        frontend = frontends_routes.create_frontend(
            schemas.FrontendCreate(name="public", bind_port=8080),
            self.db,
        )
        with self.assertRaises(HTTPException) as raised:
            frontends_routes.update_frontend(
                frontend.id,
                schemas.FrontendCreate(
                    name="public",
                    bind_port=8080,
                    default_backend_id=4242,
                ),
                self.db,
            )
        self.assertEqual(raised.exception.status_code, 400)


    def test_list_certificates_does_not_rewrite_unchanged_expiry(self):
        cert = models.Certificate(
            domain="example.com",
            cert_type="upload",
            cert_path="/tmp/example.pem",
            key_path="/tmp/example.key",
            combined_path="/tmp/example.pem",
            expires_at=datetime(2027, 2, 26, 1, 4, 6),
        )
        self.db.add(cert)
        self.db.commit()
        with (
            patch.object(
                ssl_manager,
                "get_cert_expiry",
                return_value=datetime(2027, 2, 26, 1, 4, 6),
            ),
            patch.object(self.db, "commit") as commit,
        ):
            rows = certificates_routes.list_certificates(self.db)
        self.assertEqual(len(rows), 1)
        commit.assert_not_called()

    def test_list_certificates_updates_changed_expiry(self):
        cert = models.Certificate(
            domain="example.com",
            cert_type="upload",
            cert_path="/tmp/example.pem",
            key_path="/tmp/example.key",
            combined_path="/tmp/example.pem",
            expires_at=datetime(2027, 1, 1, 0, 0, 0),
        )
        self.db.add(cert)
        self.db.commit()
        with patch.object(
            ssl_manager,
            "get_cert_expiry",
            return_value=datetime(2027, 2, 26, 1, 4, 6),
        ):
            certificates_routes.list_certificates(self.db)
        self.assertEqual(cert.expires_at, datetime(2027, 2, 26, 1, 4, 6))


if __name__ == "__main__":
    unittest.main()
