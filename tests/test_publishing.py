"""Names and addresses that cannot work are refused when they are saved."""

import threading
import unittest

from app import engines, locks, models, schemas, trace
from app.routes import backends, bulk_delete, frontends, passthrough, services
from app.routes.common import rule_hides
from tests.test_seams import SeamFixture


class PublishingFixture(SeamFixture):
    def encrypt(self, *names):
        """The entry point gets HTTPS with a certificate for these names."""
        certificate = self.certificate(names[0], ",".join(names[1:]))
        self.web.ssl_enabled, self.web.ssl_cert_id, self.web.bind_port = True, certificate.id, 443
        self.db.commit()
        return certificate

    def route(self, value, kind="host", host="", backend=None):
        return services.add_route(schemas.RouteCreate(
            frontend_id=self.web.id, backend_id=(backend or self.shop).id, rule_type=kind, match_value=value, match_host=host,
        ), self.db)

    def pass_through(self, name, *domains, **values):
        return schemas.PassthroughRouteCreate(
            name=name, frontend_id=self.web.id, domains=list(domains), target_address="10.0.0.7", **values
        )

    def save_entry(self, *rules):
        value = self.entry_as_the_page_sends_it(self.web)
        value["routing_rules"] += rules
        return frontends.update_frontend(self.web.id, schemas.FrontendCreate(**value), self.db)


class ReservedNameTests(PublishingFixture):
    def test_a_site_does_not_take_the_name_of_the_statistics_page(self):
        self.assertEqual(self.publish("stats.example.com")["name"], "stats-2")

    def test_reserved_names_are_refused_everywhere(self):
        with self.assertRaisesRegex(ValueError, "choose another one"):
            self.publish("a.example.com", name="Stats")
        with self.assertRaisesRegex(ValueError, "choose another one"):
            schemas.PortPublish(name="rpm_portal", port=7000, address="10.0.0.9", target_port=7000)
        self.refused(400, backends.create_backend, schemas.BackendCreate(name="acme_challenge", servers=[]), self.db)
        self.refused(400, frontends.create_frontend, schemas.FrontendCreate(name="stats", bind_port=81), self.db)

    def test_a_service_that_has_such_a_name_can_still_be_saved(self):
        old = self.backend("stats")
        saved = backends.update_backend(old.id, self.service_as_the_page_sends_it(old, title="Numbers"), self.db)
        self.assertEqual((saved.name, saved.title), ("stats", "Numbers"))


class LostAddressTests(PublishingFixture):
    def test_a_name_is_published_or_passed_through(self):
        self.encrypt("*.example.com")
        self.publish("shop.example.com")
        self.db.refresh(self.web)
        for domain in ("shop.example.com", "*.example.com"):
            self.assertIn("shop", self.refused(
                409, passthrough.create_passthrough_route, self.pass_through("mail", domain), self.db
            ))
        passthrough.create_passthrough_route(self.pass_through("mail", "mail.example.com"), self.db)
        self.assertIn("mail", self.refused(409, self.publish, "mail.example.com", "/a"))
        self.refused(409, self.route, "mail.example.com")
        rule = {"backend_id": self.shop.id, "rule_type": "host", "match_value": "Mail.example.com"}
        self.refused(409, self.save_entry, rule)
        # Everything but this one name may still go to a service.
        self.route("*.example.com")

    def test_an_overlap_from_before_can_still_be_edited(self):
        self.encrypt("*.example.com")
        route = passthrough.create_passthrough_route(self.pass_through("mail", "mail.example.com"), self.db)
        self.rule(self.shop, "mail.example.com")
        self.rule(self.shop, "shop.example.com")
        self.save_entry()
        passthrough.update_passthrough_route(route.id, self.pass_through("post", "mail.example.com"), self.db)
        self.refused(409, passthrough.update_passthrough_route, route.id,
                     self.pass_through("post", "mail.example.com", "shop.example.com"), self.db)

    def test_pages_of_the_manager_keep_their_names(self):
        self.db.add_all(models.GlobalConfig(key=key, value=value) for key, value in (
            ("portal_host", "auth.example.com"), ("status_host", "status.example.com"), ("mcp_host", "ai.example.com"),
        ))
        self.db.commit()
        self.publish("status.example.com")  # these pages are only served with HTTPS
        self.db.query(models.RoutingRule).delete()
        self.encrypt("*.example.com")
        self.db.refresh(self.web)
        for host in ("auth.example.com", "status.example.com", "ai.example.com"):
            self.refused(409, self.publish, host)
            self.refused(409, self.route, "/a", "path_prefix", host)
        self.refused(409, passthrough.create_passthrough_route, self.pass_through("all", "*.example.com"), self.db)

    def test_a_set_of_certificates_has_to_cover_the_name(self):
        certificate = self.encrypt("shop.example.com")
        self.web.ssl_crt_list, self.web.ssl_cert_id = True, None
        self.web.certificate_links.append(models.FrontendCertificate(certificate_id=certificate.id, is_default=True))
        self.db.commit()
        self.publish("shop.example.com")
        self.assertIn("new.example.com", self.refused(400, self.publish, "new.example.com"))
        self.refused(400, self.route, "new.example.com")
        self.db.refresh(self.web)
        engines.generate(self.db)

    def test_a_udp_service_gets_no_address_of_a_web_entry(self):
        game = self.backend("game")
        game.mode = "udp"
        self.db.commit()
        self.refused(400, self.route, "game.example.com", "host", "", game)
        self.refused(400, self.save_entry, {"backend_id": game.id, "rule_type": "host", "match_value": "game.example.com"})

    def test_the_bind_check_knows_the_statistics_page(self):
        self.assertFalse(frontends.check_frontend_bind("*", 8404, None, False, self.db)["available"])
        self.assertTrue(frontends.check_frontend_bind("*", 8404, None, True, self.db)["available"])


class RuleOrderTests(PublishingFixture):
    def test_which_rule_hides_which(self):
        def rule(kind, value, host=""):
            return models.RoutingRule(rule_type=kind, match_value=value, match_host=host)

        for earlier, later, hidden in (
            (rule("sni", "*.example.com"), rule("sni", "app.example.com"), True),
            (rule("sni", "app.example.com"), rule("sni", "*.example.com"), False),
            (rule("host", "*.example.com"), rule("path", "/a", "app.example.com"), True),
            (rule("path_prefix", "/a"), rule("path", "/A/b", "app.example.com"), True),
            (rule("path_prefix", "/"), rule("host", "app.example.com"), True),
            (rule("path_prefix", "/a"), rule("host", "app.example.com"), False),
            (rule("path_prefix", "/a", "app.example.com"), rule("path_prefix", "/a"), False),
            (rule("path", "/a"), rule("path", "/a", "app.example.com"), True),
            (rule("path", "/a"), rule("path_prefix", "/a"), False),
        ):
            with self.subTest(earlier=(earlier.rule_type, earlier.match_value), later=(later.rule_type, later.match_value)):
                self.assertEqual(rule_hides(earlier, later), hidden)

    def test_an_exact_path_is_not_covered_by_a_new_prefix(self):
        self.route("/a", "path", "x.example.com", self.api)
        self.route("/a", "path_prefix", "x.example.com", self.shop)
        self.db.refresh(self.web)
        for path, name in (("/a", "api"), ("/a/b", "shop")):
            self.assertEqual(trace.trace(self.db, f"http://x.example.com{path}", live=False)["backend"]["name"], name)


class WriteLockTests(PublishingFixture):
    def test_every_write_waits_for_a_running_apply(self):
        """The routes only see an id that does not exist; what matters is that they wait first."""
        new = schemas.BackendCreate(name="shop", servers=[])
        token = bulk_delete.preview_backend_bulk_delete(schemas.BulkSelection(ids=[self.api.id]), self.db)
        confirm = schemas.BulkDeleteConfirm(token=token["token"], confirmation=token["confirmation_phrase"])
        for action, values in (
            (backends.create_backend, (new,)), (backends.update_backend, (999, new)), (backends.delete_backend, (999,)),
            (backends.clone_backend, (999,)), (frontends.delete_frontend, (999,)),
            (passthrough.create_passthrough_route, (self.pass_through("a", "a.example.com"),)),
            (passthrough.update_passthrough_route, (999, self.pass_through("a", "a.example.com"))),
            (passthrough.set_passthrough_route_enabled, (999, schemas.FrontendEnabledUpdate(enabled=True))),
            (passthrough.delete_passthrough_route, (999,)), (bulk_delete.confirm_backend_bulk_delete, (confirm,)),
        ):
            class Touched(Exception):
                pass

            class Database:
                def __getattr__(self, _name):
                    raise Touched

            done = threading.Event()

            def run():
                try:
                    action(*values, Database())
                except Touched:
                    done.set()

            with self.subTest(action=action.__name__):
                with locks.FRONTEND_WRITE_LOCK:
                    thread = threading.Thread(target=run)
                    thread.start()
                    self.assertFalse(done.wait(0.05))
                thread.join(5)
                self.assertTrue(done.is_set())


if __name__ == "__main__":
    unittest.main()
