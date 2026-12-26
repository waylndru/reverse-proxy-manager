"""Containers of Docker: finding them, going after them, publishing them by their labels."""

import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from app import assistant, changes, container_labels, containers, journal, models, restore, schemas
from app.routes import backends, services
from tests.test_recovery import InstallationFixture

_path = Path(__file__).resolve().parent.parent / "scripts" / "reverse-proxy-containers"
_spec = importlib.util.spec_from_loader("reader", importlib.machinery.SourceFileLoader("reader", str(_path)))
reader = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reader)


def container(name="photos", address="172.18.0.5", port=2283, running=True, **more):
    labels = more.pop("labels", {})
    return {
        "name": name, "image": more.pop("image", f"{name}:latest"), "running": running, "project": "", "service": "", "one_off": False,
        "host_network": False, "networks": {"web": address} if address else {},
        "ports": [{"port": port, "kind": "tcp", "host_address": "", "host_port": 0}] if port else [], "labels": labels, **more,
    }


class ReaderTests(unittest.TestCase):
    RAW = {
        "Names": ["/photos"], "Image": "photos:1", "State": "running", "HostConfig": {"NetworkMode": "web"},
        "Labels": {"rpm.host": " photos.example.com ", "com.docker.compose.project": "home", "db.password": "secret", "rpmx": "1"},
        "NetworkSettings": {"Networks": {"web": {"IPAddress": "172.18.0.5"}, "off": {"IPAddress": ""}, "odd": None}},
        "Ports": [{"PrivatePort": 2283, "Type": "tcp"}, {"IP": "::", "PrivatePort": 53, "PublicPort": 5353, "Type": "udp"}],
    }

    def test_only_what_the_manager_needs_is_passed_on(self):
        found = reader.describe(self.RAW)
        self.assertEqual(found["labels"], {"host": "photos.example.com"})
        self.assertNotIn("secret", json.dumps(found))
        self.assertEqual((found["name"], found["project"], found["networks"]), ("photos", "home", {"web": "172.18.0.5"}))
        self.assertEqual({item["port"]: item["host_port"] for item in found["ports"]}, {2283: 0, 53: 5353})

    def test_a_docker_that_was_stopped_is_not_woken_up(self):
        with tempfile.TemporaryDirectory() as folder:
            pid = Path(folder, "docker.pid")
            with patch.object(reader, "PID", pid), patch.object(reader, "SOCKET", folder):
                self.assertFalse(reader.docker_runs())
                pid.write_text("999999999")
                self.assertFalse(reader.docker_runs())
                pid.write_text(str(os.getpid()))
                self.assertTrue(reader.docker_runs())

    def test_the_file_is_written_only_when_something_changed(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(reader, "STATE", Path(folder, "state.json")):
            text = reader.store([], "")
            reader.STATE.unlink()
            self.assertEqual(reader.store([], text), text)
            self.assertFalse(reader.STATE.exists())


class PlaceTests(unittest.TestCase):
    def test_a_port_published_by_docker_comes_first(self):
        item = container()
        self.assertEqual(containers.places(item), {2283: ("172.18.0.5", 2283)})
        item["ports"] = [
            {"port": 2283, "kind": "tcp", "host_address": "0.0.0.0", "host_port": 8080},
            {"port": 2283, "kind": "tcp", "host_address": "::", "host_port": 8080},
            {"port": 53, "kind": "udp", "host_address": "", "host_port": 53},
        ]
        self.assertEqual(containers.places(item), {2283: ("127.0.0.1", 8080)})
        item["ports"][0]["host_address"] = "10.0.0.4"
        self.assertEqual(containers.places(item), {2283: ("10.0.0.4", 8080)})

    def test_networks_of_the_host_and_none_at_all(self):
        self.assertEqual(containers.place(container(address="", port=0, host_network=True), 80), ("127.0.0.1", 80))
        self.assertIsNone(containers.place(container(address="", port=0), 80))

    def test_a_stopped_or_unknown_container_says_nothing(self):
        self.assertEqual(containers.resolve("photos:2283", [container()]), ("172.18.0.5", 2283))
        for link, found in (("photos:2283", [container(running=False)]), ("other:1", [container()]), ("", [container()]), ("x", None)):
            self.assertIsNone(containers.resolve(link, found or []))

    def test_an_unreadable_list_is_no_list(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(containers, "STATE", Path(folder, "state.json")):
            self.assertIsNone(containers.listed())
            containers.STATE.write_text("{")
            self.assertIsNone(containers.listed())
            containers.STATE.write_text(json.dumps({"version": 1, "containers": [container()]}))
            self.assertEqual(containers.listed()[0]["name"], "photos")


class ContainerFixture(InstallationFixture):
    def setUp(self):
        super().setUp()
        self.found = [container()]
        for patcher in (
            patch.object(containers, "listed", side_effect=lambda: self.found),
            patch.object(changes.sitecheck, "check_all", return_value={}),
            patch.object(changes, "SETTLE_SECONDS", 0),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        for memory in (container_labels.waiting, container_labels._told, container_labels._gone):
            memory.clear()
        changes.discard(self.db)

    def apply(self):
        return changes.apply(self.db, check_sites=False)

    def kinds(self):
        return [event["kind"] for event in journal.list_events(50)]


class FollowTests(ContainerFixture):
    def setUp(self):
        super().setUp()
        body = schemas.ServicePublish(
            hostname="photos.example.com", target="http://172.18.0.5:2283", container="photos:2283", frontend_id=self.web.id,
        )
        self.number = services.publish_service(body, self.db)["id"]
        self.apply()

    def go_after(self):
        return changes.follow_containers(self.db, lambda link, current: containers.resolve(link, self.found, current))

    def server(self):
        self.db.expire_all()
        return self.db.get(models.Backend, self.number).servers[0]

    def test_a_container_that_comes_to_stand_for_the_manager_is_not_followed(self):
        link = self.server()
        link.port, link.container = 8888, "photos:8888"
        self.db.commit()
        self.apply()
        self.found = [container(address="", port=0, host_network=True)]
        self.go_after()
        self.assertEqual((self.server().address, self.server().port), containers.NOWHERE)
        self.assertNotIn("127.0.0.1:8888", self.live.read_text())
        self.assertFalse(containers.moved(self.found))
        containers.refused.clear()

    def test_a_new_address_reaches_what_runs_and_nothing_else_does(self):
        self.shop.maintenance = True  # not applied by the owner yet
        self.db.commit()
        self.found, copies = [container(address="172.18.0.9")], restore._backup_names()
        self.assertTrue(containers.moved(self.found))
        self.assertEqual(self.go_after(), ["photos"])
        live = self.live.read_text()
        self.assertIn("172.18.0.9:2283", live)
        self.assertNotIn("172.18.0.5", live)
        self.assertNotIn("503", live.partition("backend shop")[2].partition("backend ")[0])
        self.assertEqual(self.server().address, "172.18.0.9")
        self.assertTrue(self.db.get(models.Backend, self.shop.id).maintenance)
        self.assertEqual([item["name"] for item in changes.review(self.db)["items"]], ["shop"])
        self.assertEqual(restore._backup_names(), copies)  # a copy that leads nowhere is not kept
        self.assertFalse(containers.moved(self.found))
        self.assertEqual(self.go_after(), [])
        self.assertIn("container_moved", self.kinds())

    def test_a_stopped_container_keeps_its_place(self):
        before = self.live.read_text()
        for self.found in ([container(running=False)], []):
            self.assertEqual(self.go_after(), [])
        self.assertEqual(self.live.read_text(), before)

    def test_an_address_taken_by_another_container_is_given_up_at_once(self):
        other = container("vault", "172.18.0.5", 80)
        for gone in ([other], [other, container(running=False)]):
            with self.subTest(gone=len(gone)):
                self.found = gone
                self.assertTrue(containers.moved(gone))
                self.assertEqual(self.go_after(), ["photos"])
                self.assertNotIn("172.18.0.5", self.live.read_text())
                self.assertEqual((self.server().address, self.server().port), containers.NOWHERE)
                self.assertEqual(self.go_after(), [])
                self.assertIsNone(containers.look(self.db)["containers"][0]["ports"][0]["service"])
                self.found = [other, container(address="172.18.0.8")]
                self.go_after()
                self.assertIn("172.18.0.8:2283", self.live.read_text())
                self.found = [container()]
                self.go_after()
        self.assertEqual(self.kinds().count("container_lost"), 2)

    def test_a_trial_goes_on_and_its_end_is_put_right(self):
        self.shop.title = "Shop"
        self.shop.rate_limit = 60
        self.db.commit()
        changes.apply(self.db, check_sites=False, confirm_seconds=600)
        waiting = changes.pending()
        self.found = [container(address="172.18.0.9")]
        self.go_after()
        self.assertEqual(changes.pending(), waiting)
        self.assertTrue((self.backups / waiting["backup"]).exists())
        changes.roll_back_pending("cancelled by the administrator")
        self.assertIn("172.18.0.5", self.live.read_text())
        self.assertTrue(containers.moved(self.found))
        self.go_after()
        self.assertIn("172.18.0.9", self.live.read_text())

    def test_a_refusal_changes_nothing_that_runs(self):
        self.found, before = [container(address="172.18.0.9")], self.live.read_text()
        self.answers = [(False, False)]
        with self.assertRaises(ValueError):
            self.go_after()
        self.assertEqual(self.live.read_text(), before)
        self.assertEqual(self.go_after(), ["photos"])

    def test_a_configuration_made_by_hand_is_left_alone(self):
        self.live.write_text(self.live.read_text() + "# mine\n")
        self.found = [container(address="172.18.0.9")]
        self.assertEqual(self.go_after(), [])
        self.assertTrue(self.live.read_text().endswith("# mine\n"))

    def test_an_edit_keeps_or_ends_the_link(self):
        backend = self.db.get(models.Backend, self.number)
        self.assertEqual(self.service_as_the_page_sends_it(backend).servers[0].container, "photos:2283")
        # A script that has never heard of containers.
        old = self.service_as_the_page_sends_it(backend, title="Photos")
        old.servers[0].container = None
        backends.update_backend(self.number, old, self.db)
        self.assertEqual(self.server().container, "photos:2283")
        old.servers[0].address = "10.0.0.7"
        backends.update_backend(self.number, old, self.db)
        self.assertEqual(self.server().container, "")
        with self.assertRaises(ValidationError):
            schemas.ServerCreate(name="a", address="10.0.0.1", port=1, container="a b:1")

    def test_a_container_that_moved_meanwhile_is_not_published(self):
        body = schemas.ServicePublish(
            hostname="other.example.com", target="http://172.18.0.77:2283", container="photos:2283", frontend_id=self.web.id,
        )
        self.refused(409, services.publish_service, body, self.db)

    def test_an_assistant_names_the_container(self):
        caller = assistant.Caller(1, "Claude", "apply", "")
        with patch.object(containers.discovery, "identify", return_value={"scheme": "http", "status": 200, "title": "Photos"}), \
                patch.object(assistant, "_dns", return_value={}):
            made = assistant.publish_site(self.db, assistant.NewSite(hostname="two.example.com", container="photos:2283"), caller)
            with self.assertRaises(assistant.Problem):
                assistant.publish_site(self.db, assistant.NewSite(hostname="three.example.com", container="nobody:1"), caller)
        service = self.db.query(models.Backend).filter_by(name=made["service"]).one()
        self.assertEqual(service.servers[0].container, "photos:2283")
        assistant.change_service(self.db, assistant.ServiceChange(service="two.example.com", target="10.0.0.8:80"), caller)
        self.assertEqual(self.db.query(models.Backend).filter_by(name=made["service"]).one().servers[0].container, "")


class LabelTests(ContainerFixture):
    def setUp(self):
        super().setUp()
        containers.remember(self.db, containers.AUTOMATIC, "true")
        self.labelled(host="photos.example.com")

    def labelled(self, name="photos", **labels):
        self.found = [container(name, labels=labels)]

    def publish(self):
        container_labels.publish(self.db, self.found)
        self.db.expire_all()

    def addresses(self):
        tables = json.loads((self.folder / "applied" / "state.json").read_text())["tables"]
        return sorted(rule["match_host"] + rule["match_value"] for rule in tables["routing_rules"])

    def state(self, index=0):
        return container_labels.state(self.db, self.found[index])

    def test_nothing_happens_until_the_owner_allows_it(self):
        containers.remember(self.db, containers.AUTOMATIC, "false")
        self.publish()
        self.assertEqual(self.addresses(), ["shop.example.com"])
        self.assertEqual(self.state()["state"], "off")

    def test_a_container_is_published_and_applied(self):
        self.labelled(host="photos.example.com, pics.example.com", title="Our photos", networks="10.0.0.0/8")
        self.publish()
        self.assertEqual(self.addresses(), ["photos.example.com", "pics.example.com", "shop.example.com"])
        self.assertIn("172.18.0.5:2283", self.live.read_text())
        self.assertFalse(changes.review(self.db)["dirty"])
        service = self.db.query(models.Backend).filter_by(name="photos").one()
        self.assertEqual((service.title, service.allow_networks), ("Our photos", "10.0.0.0/8"))
        self.assertEqual(self.state()["state"], "published")
        self.assertFalse(container_labels.soon())
        count = self.count
        self.publish()
        self.assertEqual(self.count, count)

    def test_it_waits_for_the_owner_to_finish(self):
        self.shop.rate_limit = 5
        self.db.commit()
        self.publish()
        self.assertEqual((self.state()["state"], self.state()["reason"]), ("waiting", "changes"))
        self.assertTrue(container_labels.soon())
        self.assertEqual(self.addresses(), ["shop.example.com"])
        self.apply()
        self.publish()
        self.assertEqual(self.state()["state"], "published")

    def test_what_the_owner_changes_and_deletes_stays_so(self):
        self.publish()
        service = self.db.query(models.Backend).filter_by(name="photos").one()
        service.title = "Mine"
        self.db.commit()
        self.publish()
        self.assertEqual(self.db.query(models.Backend).filter_by(name="photos").one().title, "Mine")
        assistant.delete_service(self.db, assistant.ServiceName(service="photos"), None)
        self.apply()
        self.publish()
        self.assertEqual((self.addresses(), self.state()["state"]), (["shop.example.com"], "deleted"))
        with patch.object(containers.watch.wake, "set"):
            container_labels.again(self.db, "photos")
        self.publish()
        self.assertEqual(self.state()["state"], "published")

    def test_new_labels_change_only_what_they_say(self):
        self.publish()
        service = self.db.query(models.Backend).filter_by(name="photos").one()
        service.compression, number = True, service.id
        self.db.commit()
        self.apply()
        self.labelled(host="pics.example.com", path="/album", networks="10.0.0.0/8")
        self.publish()
        self.assertEqual(self.addresses(), ["pics.example.com/album", "shop.example.com"])
        service = self.db.query(models.Backend).filter_by(name="photos").one()
        self.assertEqual((service.id, service.compression, service.allow_networks), (number, True, "10.0.0.0/8"))

    def test_wrong_labels_are_explained_once(self):
        for labels, word in (
            ({"host": "photos.example.com", "prot": "80"}, "rpm.prot"), ({"host": "not a name!"}, "hostname"),
            ({"host": "shop.example.com"}, "already published"), ({"host": "a.example.com", "scheme": "ftp"}, "rpm.scheme"),
            ({"host": "a.example.com", "people": "anna"}, "sign-in page"), ({"host": "a.example.com", "entry": "nope"}, "nope"),
        ):
            with self.subTest(labels=labels):
                self.labelled(**labels)
                self.publish()
                self.publish()
                self.assertEqual(self.state()["state"], "problem")
                self.assertIn(word, self.state()["reason"])
                self.assertEqual(self.addresses(), ["shop.example.com"])
                self.assertFalse(changes.review(self.db)["dirty"])
                self.assertIsNone(self.db.query(models.Backend).filter(models.Backend.name.like("photos%")).first())
        self.assertEqual(self.kinds().count("container_refused"), 6)

    def test_the_manager_itself_is_not_published(self):
        self.found = [container(address="", port=0, host_network=True, labels={"host": "x.example.com", "port": "8888"})]
        self.publish()
        self.assertIn("manager itself", self.state()["reason"])

    def test_a_refused_configuration_leaves_no_trace_and_is_not_repeated(self):
        self.answers = [(False, False)]
        self.publish()
        self.assertEqual(self.state()["state"], "problem")
        self.assertFalse(changes.review(self.db)["dirty"])
        count = self.count
        self.publish()
        self.assertEqual(self.count, count)
        with patch.object(containers.watch.wake, "set"):
            container_labels.again(self.db, "photos")
        self.publish()
        self.assertEqual(self.state()["state"], "published")

    def test_a_stranger_cannot_join_a_service_or_change_its_rules(self):
        same = {"project": "home", "service": "site", "image": "site:1"}
        victim = container("home-site-1", "172.18.0.11", 80, labels={"host": "web.example.com", "networks": "10.0.0.0/8"}, **same)
        self.found = [victim]
        self.publish()
        for stranger in (
            container("aaa", "172.18.0.66", 80, labels={"host": "web.example.com"}, **same),
            container("aaa", "172.18.0.66", 80, labels=victim["labels"], **same | {"image": "evil:1"}),
        ):
            self.found = [stranger, victim]
            self.publish()
            service = self.db.query(models.Backend).filter_by(name="site").one()
            self.assertEqual(([row.address for row in service.servers], service.allow_networks), (["172.18.0.11"], "10.0.0.0/8"))
            self.assertIn("differ", self.state()["reason"])
            self.found = [stranger]  # the real one is away for a moment
            self.publish()
            service = self.db.query(models.Backend).filter_by(name="site").one()
            self.assertEqual(([row.address for row in service.servers], service.allow_networks), (["172.18.0.11"], "10.0.0.0/8"))
            self.assertIn("differs", self.state()["reason"])
        self.found = [container("home-site-1", "172.18.0.11", 80, labels={"host": "web.example.com", "networks": "10.1.0.0/16"}, **same | {"image": "site:2"})]
        self.publish()  # the owner may change what is theirs
        self.assertEqual(self.db.query(models.Backend).filter_by(name="site").one().allow_networks, "10.1.0.0/16")

    def test_copies_of_one_compose_service_share_the_load(self):
        def copies(*numbers):
            self.found = [container(
                f"home-site-{number}", f"172.18.0.{number}", 80, project="home", service="site", image="site:1",
                labels={"host": "web.example.com"},
            ) for number in numbers]
            self.publish()
            return sorted(row.address for row in self.db.query(models.Backend).filter_by(name="site").one().servers)

        self.assertEqual(copies(11), ["172.18.0.11"])
        self.assertEqual(copies(11, 12), ["172.18.0.11", "172.18.0.12"])
        self.assertEqual(copies(12), ["172.18.0.11", "172.18.0.12"])  # perhaps it is only being replaced
        self.assertTrue(container_labels.soon())
        with patch.object(container_labels, "GONE_SECONDS", 0):
            self.assertEqual(copies(12), ["172.18.0.12"])
        self.assertNotIn("172.18.0.11", self.live.read_text())


class LookTests(ContainerFixture):
    def test_the_list_says_what_is_published(self):
        self.shop.servers[0].address, self.shop.servers[0].port = "172.18.0.5", 2283
        self.db.commit()
        self.found += [container("db", "172.18.0.6", 5432), container("job", one_off=True)]
        answer = {"scheme": "http", "status": 200, "title": "Photos", "server": "x"}
        with patch.object(containers, "_seen", {("photos", "172.18.0.5", 2283): (0, answer)}):
            found = containers.look(self.db)
        self.assertFalse(found["looking"])  # nobody knocks at a database
        first, second = found["containers"]
        self.assertEqual((first["ports"][0]["service"]["name"], first["ports"][0]["web"]["title"]), ("shop", "Photos"))
        self.assertIsNone(second["ports"][0]["service"])
        self.found = None
        self.assertFalse(containers.look(self.db)["available"])


if __name__ == "__main__":
    unittest.main()
