import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.orm import Session

from app import engines, models, schemas, ssl_manager
from app.routes import certificates, frontends
from tests.test_seams import SeamFixture


class CertificateFixture(SeamFixture):
    def setUp(self):
        super().setUp()
        self.root = self.folder / "certs"
        for patcher in (
            patch.object(ssl_manager, "CERT_DIR", self.root), patch.object(ssl_manager, "TMP_DIR", self.folder / "tmp"),
            patch.object(engines, "uses_file", return_value=False),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def issued(self, folder, lineage):
        """A record as Let's Encrypt certificates have it, with files."""
        (self.root / folder).mkdir(parents=True, exist_ok=True)
        paths = [self.root / folder / f"{name}.pem" for name in ("fullchain", "privkey", "combined")]
        for path in paths:
            path.write_text("x")
        certificate = models.Certificate(
            domain="app.example.com", cert_type="letsencrypt", lineage_name=lineage, challenge_type="http-01",
            cert_path=str(paths[0]), key_path=str(paths[1]), combined_path=str(paths[2]),
        )
        self.db.add(certificate)
        self.db.commit()
        return certificate


class DeletionTests(CertificateFixture):
    def test_nobody_can_choose_a_certificate_that_is_being_deleted(self):
        certificate = self.issued("one", "app.example.com-1")
        number, path = certificate.id, Path(certificate.combined_path)

        def choose(_lineage):
            with Session(self.engine) as other:
                self.refused(400, frontends.create_frontend, schemas.FrontendCreate(
                    name="tls", bind_port=443, ssl_enabled=True, ssl_cert_id=number
                ), other)

        with patch.object(ssl_manager, "delete_letsencrypt_lineage", side_effect=choose) as delete:
            certificates.delete_certificate(number, self.db)
        delete.assert_called_once_with("app.example.com-1")
        self.assertFalse(path.exists())

    def test_a_certificate_certbot_could_not_delete_stays(self):
        certificate = self.issued("one", "app.example.com-1")
        with patch.object(ssl_manager, "delete_letsencrypt_lineage", side_effect=RuntimeError("busy")):
            self.assertEqual(self.refused(500, certificates.delete_certificate, certificate.id, self.db), "busy")
        kept = self.db.query(models.Certificate).one()
        self.assertEqual(kept.lineage_name, "app.example.com-1")
        self.assertTrue(Path(kept.combined_path).exists())

    def test_files_shared_with_another_record_stay(self):
        first, second = self.issued("app.example.com", "app.example.com"), self.issued("app.example.com", "app.example.com")
        path = Path(first.combined_path)
        with patch.object(ssl_manager, "delete_letsencrypt_lineage") as delete:
            certificates.delete_certificate(first.id, self.db)
            delete.assert_not_called()
            self.assertTrue(path.exists())
            certificates.delete_certificate(second.id, self.db)
            delete.assert_called_once_with("app.example.com")
        self.assertFalse(path.exists())


class CreationTests(CertificateFixture):
    def test_a_certificate_without_a_record_is_removed_again(self):
        provider = models.DNSProvider(name="cloudflare", credential_ref="a" * 32)
        provider.zones = ["example.com"]
        self.db.add(provider)
        self.db.commit()
        self.db.execute(text("PRAGMA foreign_keys=ON"))
        number, made = provider.id, ssl_manager.generate_self_signed("app.example.com")

        def issue(*_values):
            with Session(self.engine) as other:
                other.delete(other.get(models.DNSProvider, number))
                other.commit()
            return {**made, "lineage_name": "app.example.com-1"}

        body = schemas.CertificateCreate(
            domain="app.example.com", cert_type="letsencrypt", challenge_type="dns-01", dns_provider_id=number,
            email="admin@example.com",
        )
        with (
            patch.object(ssl_manager, "test_cloudflare_credentials"),
            patch.object(ssl_manager, "request_letsencrypt", side_effect=issue),
            patch.object(ssl_manager, "delete_letsencrypt_lineage") as delete,
        ):
            self.refused(409, certificates.create_certificate, body, self.db)
        delete.assert_called_once_with("app.example.com-1")
        self.assertFalse(Path(made["combined_path"]).exists())
        self.assertEqual(self.db.query(models.Certificate).count(), 0)

    def upload(self, domain, certificate, key):
        return certificates.upload_certificate(schemas.CertUpload(
            domain=domain, cert_pem=Path(certificate["cert_path"]).read_text(), key_pem=Path(key["key_path"]).read_text(),
        ), self.db)

    def test_an_uploaded_certificate_has_to_fit_its_name(self):
        star, other = ssl_manager.generate_self_signed("*.example.com"), ssl_manager.generate_self_signed("example.org")
        before = set(self.root.iterdir())
        self.assertIn("*.example.com", self.refused(400, self.upload, "shop.example.org", star, star))
        self.refused(400, self.upload, "shop.example.com", star, other)
        self.assertEqual(set(self.root.iterdir()), before)
        for domain in ("shop.example.com", "*.example.com"):
            self.assertEqual(self.upload(domain, star, star).domain, domain)


if __name__ == "__main__":
    unittest.main()
