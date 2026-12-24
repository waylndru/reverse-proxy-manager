"""Taking over a haproxy.cfg next to what is saved already."""

from app import engines, models, schemas, topology
from app.routes import imports
from tests.test_services import ServiceFixture


class ImportTests(ServiceFixture):
    def load(self, config, clear=False):
        return imports.import_config(schemas.ConfigImportRequest(config=config, clear_existing=clear), self.db)

    def names(self, kind):
        return {name for name, in self.db.query(kind.name)}

    def test_names_of_saved_objects_and_of_the_manager(self):
        result = self.load("""
frontend shop
    bind *:81
    mode http
    default_backend stats
    http-request deny if { nbsrv(stats) lt 1 }
    use_backend stats if { src 10.0.0.1 }
backend stats
    mode http
    server a 10.0.0.1:80
backend web
    mode http
    server a 10.0.0.2:80
""")
        self.assertEqual(self.names(models.Backend), {"shop", "api", "service-stats", "service-web"})
        self.assertEqual(self.names(models.Frontend), {"web", "front-shop"})
        entry = self.db.query(models.Frontend).filter_by(name="front-shop").one()
        self.assertEqual(entry.default_backend.name, "service-stats")
        self.assertIn("nbsrv(service-stats)", entry.extra_config)
        self.assertIn("use_backend service-stats if", entry.extra_config)
        self.assertEqual(sum("renamed" in item for item in result["warnings"]), 3)
        self.assertIn("backend service-stats", engines.generate(self.db, "haproxy"))

    def test_importing_twice_adds_nothing(self):
        config = "frontend site\n bind *:81\n default_backend site\nbackend site\n server a 10.0.0.1:80\n"
        self.load(config)
        before = self.names(models.Frontend) | self.names(models.Backend)
        self.load(config)
        self.assertEqual(self.names(models.Frontend) | self.names(models.Backend), before)

    def test_the_port_of_the_statistics_page(self):
        result = self.load("frontend late\n bind *:8404\n")
        self.assertFalse(self.db.query(models.Frontend).filter_by(name="late").one().enabled)
        self.assertTrue(any("statistics" in item for item in result["warnings"]))
        topology.collect(self.db)

    def test_replaced_settings_are_named(self):
        self.db.add(models.GlobalConfig(key="global_extra", value="nbthread 2"))
        self.db.commit()
        config = "global\n nbthread 4\ndefaults\n timeout client 50s\n timeout server 0\n"
        warnings = self.load(config)["warnings"]
        self.assertTrue(any("global_extra" in item and "nbthread 2" in item for item in warnings))
        self.assertFalse(any("timeout_client" in item for item in warnings))
        self.assertTrue(any("timeout_server" in item and "24d" in item for item in warnings))
        self.assertEqual(topology.get_global_defaults(self.db)["timeout_server"], "24d")


class ReservedNameTests(ServiceFixture):
    def test_names_the_server_would_refuse(self):
        self.api.name = "acme_challenge"
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "acme_challenge.*another name"):
            topology.collect(self.db)
        topology.collect(self.db, "nginx")
        self.web.bind_port = 8080  # no certificates are asked for here
        self.db.commit()
        topology.collect(self.db)

    def test_an_entry_called_stats(self):
        self.api.name = "stats"
        self.db.commit()
        topology.collect(self.db)  # works, with a warning of HAProxy
        self.api.name, self.web.name = "api", "stats"
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "entry point another name"):
            topology.collect(self.db)
        self.db.add(models.GlobalConfig(key="stats_enabled", value="false"))
        self.db.commit()
        topology.collect(self.db)

    def test_nginx_does_not_see_the_case(self):
        self.api.name = "Shop"
        self.db.commit()
        topology.collect(self.db)
        self.db.add(models.GlobalConfig(key="engine", value="nginx"))
        self.db.commit()
        with self.assertRaisesRegex(ValueError, "'shop' and 'Shop'"):
            topology.collect(self.db)
