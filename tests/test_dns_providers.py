import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.routes import certificates as certificates_routes
from app import auth, main, models, schemas, ssl_manager
from app.database import get_db


class DNSProviderApiTests(unittest.TestCase):
    def setUp(self):
        with certificates_routes.CERTIFICATE_JOB_LOCK:
            certificates_routes.CERTIFICATE_JOBS.clear()
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        models.Base.metadata.create_all(self.engine)
        self.factory = sessionmaker(bind=self.engine)
        self.original_session_local = main.SessionLocal
        main.SessionLocal = self.factory
        certificates_routes.SessionLocal = self.factory

        def override_db():
            with self.factory() as db:
                yield db

        main.app.dependency_overrides[get_db] = override_db
        now = auth.utcnow()
        with self.factory() as db:
            db.add(models.User(
                username="admin",
                display_name="Administrator",
                password_hash=auth.hash_password("ValidPass1!"),
                role="owner",
                is_active=True,
                failed_login_attempts=0,
                created_at=now,
                updated_at=now,
                password_changed_at=now,
            ))
            db.commit()
        self.client = TestClient(main.app)
        response = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "ValidPass1!"},
        )
        self.assertEqual(response.status_code, 200)
        self.headers = {"X-CSRF-Token": self.client.cookies.get(auth.CSRF_COOKIE)}

    def tearDown(self):
        self.client.close()
        main.SessionLocal = self.original_session_local
        certificates_routes.SessionLocal = self.original_session_local
        main.app.dependency_overrides.clear()
        with certificates_routes.CERTIFICATE_JOB_LOCK:
            certificates_routes.CERTIFICATE_JOBS.clear()
        self.engine.dispose()

    def test_token_is_verified_but_never_returned_or_stored_in_database(self):
        token = "cloudflare-test-token-value-123456"
        with patch.object(
            ssl_manager,
            "store_dns_credentials",
            return_value={"zones": ["example.com"]},
        ) as store:
            response = self.client.post(
                "/api/dns-providers",
                headers=self.headers,
                json={
                    "name": "cloudflare-home",
                    "zones": ["example.com"],
                    "api_token": token,
                },
            )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(token, response.text)
        self.assertNotIn("credential_ref", response.json())
        store.assert_called_once()
        with self.factory() as db:
            provider = db.query(models.DNSProvider).one()
            self.assertEqual(provider.zones, ["example.com"])
            self.assertNotIn(token, provider.token_fingerprint)
            event = db.query(models.SecurityEvent).filter_by(
                event_type="dns_provider_created"
            ).one()
            self.assertNotIn(token, event.details)

    def test_provider_deletion_is_blocked_when_certificate_depends_on_it(self):
        now = auth.utcnow()
        with self.factory() as db:
            provider = models.DNSProvider(
                name="cloudflare-home",
                provider="cloudflare",
                credential_ref="a" * 32,
                token_fingerprint="sha256:test",
                verified_at=now,
                created_at=now,
                updated_at=now,
            )
            provider.zones = ["example.com"]
            db.add(provider)
            db.flush()
            db.add(models.Certificate(
                domain="example.com",
                san_domains="*.example.com",
                cert_type="letsencrypt",
                cert_path="/tmp/fullchain.pem",
                key_path="/tmp/privkey.pem",
                combined_path="/tmp/combined.pem",
                auto_renew=True,
                challenge_type="dns-01",
                dns_provider_id=provider.id,
                lineage_name="example.com",
                propagation_seconds=30,
            ))
            db.commit()
            provider_id = provider.id
        with patch.object(ssl_manager, "delete_dns_credentials") as delete:
            response = self.client.delete(
                f"/api/dns-providers/{provider_id}",
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 409)
        delete.assert_not_called()

    def test_certificate_job_exposes_safe_progress_status(self):
        with patch.object(certificates_routes.threading, "Thread") as thread:
            response = self.client.post(
                "/api/certificates/jobs",
                headers=self.headers,
                json={
                    "domain": "new.example.com",
                    "cert_type": "letsencrypt",
                    "challenge_type": "http-01",
                    "email": "admin@example.com",
                },
            )
        self.assertEqual(response.status_code, 202, response.text)
        thread.return_value.start.assert_called_once()
        job_id = response.json()["job_id"]
        status = self.client.get(f"/api/certificates/jobs/{job_id}")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json()["status"], "queued")
        self.assertEqual(status.json()["job_id"], job_id)
        self.assertNotIn("user_id", status.json())

    def test_certificate_job_worker_records_completion(self):
        now = auth.utcnow().isoformat()
        job_id = "job-test"
        with certificates_routes.CERTIFICATE_JOB_LOCK:
            certificates_routes.CERTIFICATE_JOBS[job_id] = {
                "id": job_id,
                "user_id": 1,
                "domain": "new.example.com",
                "challenge_type": "http-01",
                "status": "queued",
                "stage": "Preparing certificate request",
                "detail": "",
                "progress": 5,
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
                "certificate_id": None,
            }
        certificate = MagicMock(id=42)
        with patch.object(certificates_routes, "_create_certificate_record", return_value=certificate):
            certificates_routes._run_certificate_job(
                job_id,
                schemas.CertificateCreate(
                    domain="new.example.com",
                    cert_type="letsencrypt",
                ),
            )
        with certificates_routes.CERTIFICATE_JOB_LOCK:
            job = certificates_routes.CERTIFICATE_JOBS[job_id]
        self.assertEqual(job["status"], "completed")
        self.assertEqual(job["progress"], 100)
        self.assertEqual(job["certificate_id"], 42)

    def test_hostinger_keeps_the_zones_its_certificates_need(self):
        with patch.object(ssl_manager, "run_helper_json", side_effect=lambda command, json_input, timeout: {"zones": json_input["zones"]}) as helper:
            body = {"name": "friend", "provider": "hostinger", "zones": ["example.com"], "api_token": "t" * 40}
            self.assertEqual(self.client.post("/api/dns-providers", headers=self.headers, json={**body, "provider": "other"}).status_code, 422)
            made = self.client.post("/api/dns-providers", headers=self.headers, json=body)
            self.assertEqual((made.status_code, made.json()["provider"], helper.call_args.args), (200, "hostinger", ("hostinger-store",)))
            with self.factory() as db:
                db.add(models.Certificate(
                    domain="example.com", san_domains="*.example.com", cert_type="letsencrypt", cert_path="c", key_path="k",
                    combined_path="b", dns_provider_id=made.json()["id"],
                ))
                db.commit()
            twice = self.client.post("/api/dns-providers", headers=self.headers, json={**body, "name": "second"})
            self.assertEqual(twice.status_code, 409, twice.text)
            path = f"/api/dns-providers/{made.json()['id']}/token"
            answer = self.client.put(path, headers=self.headers, json={"zones": ["other.org"], "api_token": "n" * 40})
            self.assertEqual(answer.status_code, 409, answer.text)
            answer = self.client.put(path, headers=self.headers, json={"zones": ["other.org", "example.com"], "api_token": "n" * 40})
            self.assertEqual((answer.status_code, helper.call_args.args), (200, ("hostinger-store",)))


if __name__ == "__main__":
    unittest.main()
