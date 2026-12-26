"""Parts of the shell scripts, run in temporary folders with stand-ins for what changes a system."""

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def function(name: str) -> str:
    return re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", INSTALL, re.MULTILINE | re.DOTALL)[0]


def between(first: str, last: str) -> str:
    start = INSTALL.index(first)
    return INSTALL[start:INSTALL.index(last, start)]


class ScriptFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "log"
        self.log.touch()

    def bash(self, script: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", "-c", f"set -Eeuo pipefail\nLOG={self.log}\n{script}"],
            capture_output=True, text=True, timeout=30, check=False, cwd=cwd or self.root,
        )


class InstallerTests(ScriptFixture):
    def test_the_directory_of_the_caller_is_left(self):
        (self.root / "colorsys.py").write_text("raise SystemExit('planted')")
        script = self.root / "start.sh"
        script.write_text(INSTALL[:INSTALL.index("PORT_ARG=")] + 'python3 -c "import colorsys"\necho "$SOURCE_DIR"\n')
        result = self.bash("bash ./start.sh")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, str(self.root.resolve())), result.stderr)

    def test_where_the_service_is_asked(self):
        for settings, address in (
            ("", "https://127.0.0.1:8888/"),
            ("PORT=9000\nRPM_TLS=false\n", "http://127.0.0.1:9000/"),
            ("RPM_TLS=no\nRPM_HOST=0.0.0.0\n", "http://127.0.0.1:8888/"),
            ('RPM_TLS="True" \nRPM_HOST=::\n', "https://[::1]:8888/"),
            ("RPM_TLS=on\nRPM_HOST=2001:db8::1\n", "https://[2001:db8::1]:8888/"),
            ("HPM_TLS=false\nHPM_HOST=192.0.2.1\nRPM_TLS_CERT=/a\n", "http://192.0.2.1:8888/"),
        ):
            with self.subTest(settings=settings):
                (self.root / "environment").write_text(settings)
                self.log.write_text("")
                result = self.bash(
                    f'ENV_FILE={self.root}/environment\ncurl() {{ echo "${{@: -1}}" >> "$LOG"; }}\n'
                    + function("setting") + function("service_answers") + "service_answers"
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.log.read_text().strip(), f"{address}healthz")

    def options(self, *options: str) -> subprocess.CompletedProcess:
        return self.bash(
            f"set -- {' '.join(options)}\n" + between('PORT_ARG=""\n', "BACKUP_DIR=") + function("die")
            + between("while (($#)); do", "(( EUID == 0 ))") + 'echo "$NON_INTERACTIVE $ASSUME_YES $TLS_ARG $MANAGED"'
        )

    def test_a_managed_server_asks_nothing_and_uses_https(self):
        self.assertEqual(self.options("--port", "9000").stdout, "false false  false\n")
        for options in (("--managed",), ("--tls", "--managed", "--yes")):
            self.assertEqual(self.options(*options).stdout, "true true true true\n")
        for options in (("--managed", "--no-tls"), ("--no-tls", "--managed")):
            result = self.options(*options)
            self.assertEqual((result.returncode, result.stdout), (1, ""))
            self.assertIn("--no-tls", result.stderr)

    def test_the_joining_code_comes_last_and_may_fail(self):
        block = INSTALL[INSTALL.index('if [[ "$MANAGED" == true ]]; then\n    echo\n'):]
        command = self.root / "ctl"
        command.touch(mode=0o755)
        block = block.replace("/usr/local/sbin/reverse-proxy-managerctl", str(command))
        for managed, body, end in (
            ("true", "echo rpm1.abc; echo why >&2", "\n\nrpm1.abc\n\n"),
            ("true", "echo reason >&2; exit 1", "=== Joining code ===\n"),
            ("false", "echo rpm1.abc", ""),
        ):
            command.write_text(f"#!/bin/bash\n{body}\n")
            result = self.bash(f"PORT=8888\nMANAGED={managed}\n{block}")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.endswith(end) if end else not result.stdout, result.stdout)
            self.assertEqual("sudo reverse-proxy-managerctl join-code" in result.stderr, "reason" in body)

    def test_what_counts_as_an_update(self):
        block = between('ACTION="Install"\n', 'EXISTING_TLS=""').replace(
            "/etc/systemd/system/", f"{self.root}/units/"
        )
        unit = "units/reverse-proxy-manager.service"
        for files, active, moving, action in (
            ((), False, False, "Install"),
            (("app/main.py", unit), False, False, "Update"),
            (("app/main.py", unit), True, False, "Update"),
            (("app/main.py", ".installing"), False, False, "Install"),
            (("app/main.py", ".installing", unit), False, False, "Install"),
            # Started by hand after a failure and in use since then.
            (("app/main.py", ".installing", unit), True, False, "Update"),
            (("app/main.py",), False, False, "Install"),  # only a clone
            ((), False, True, "Update"),
        ):
            with self.subTest(files=files, active=active, moving=moving):
                place = Path(tempfile.mkdtemp(dir=self.root))
                shutil.rmtree(self.root / "units", ignore_errors=True)
                for name in files:
                    path = (self.root if name == unit else place) / name
                    path.parent.mkdir(exist_ok=True)
                    path.touch()
                result = self.bash(
                    f"INSTALL_DIR={place}\nMOVING={str(moving).lower()}\nsystemctl() {{ {str(active).lower()}; }}\n"
                    + block + 'echo "$ACTION"'
                )
                self.assertEqual(result.stdout.strip(), action, result.stderr)

    def test_a_missing_unit_is_not_stopped(self):
        line = between("! systemctl cat", "if [[ ")
        for known in ("true", "false"):
            self.log.write_text("")
            result = self.bash(
                f'PREVIOUS_SERVICE=x\nsystemctl() {{ if [[ $1 == cat ]]; then {known}; else echo "$1" >> "$LOG"; fi; }}\n{line}'
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.log.read_text(), "stop\n" if known == "true" else "")
        self.assertNotEqual(self.bash(f"PREVIOUS_SERVICE=x\nsystemctl() {{ [[ $1 == cat ]]; }}\n{line}").returncode, 0)

    def test_root_touches_nothing_inside_the_data(self):
        block = between('install -d -m 0750 -o "$SERVICE_USER"', "# Also without HAProxy")
        result = self.bash(
            f"INSTALL_DIR={self.root}/x\nSERVICE_USER=u\nSERVICE_GROUP=g\n"
            'install() { echo "root ${*: -1} $#" >> "$LOG"; mkdir -p "${@: -1}"; }\n'
            'runuser() { echo "$2" >> "$LOG"; shift 3; "$@"; }\n' + block
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text(), f"root {self.root}/x/data 8\nu\n")
        self.assertEqual({path.name for path in (self.root / "x/data").iterdir()}, {"certs", "backups", "tmp"})

    @unittest.skipUnless(shutil.which("rsync"), "needs rsync")
    def test_the_program_does_not_take_over_the_mode_of_a_clone(self):
        source, target = self.root / "source", self.root / "target"
        for path in (source, target, target / "data"):
            path.mkdir()
        (source / "new").touch()
        for name in (".updating", ".installing", "old", "data/kept"):
            (target / name).touch()
        source.chmod(0o700)
        block = between('if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then', 'if [[ "$MOVING" == true ]]')
        self.assertIn("--chown=root:root", block)
        result = self.bash(f"SOURCE_DIR={source}\nINSTALL_DIR={target}\n{block}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        self.assertEqual({path.name for path in target.iterdir()}, {".updating", ".installing", "new", "data"})
        self.assertTrue((target / "data/kept").exists())


@unittest.skipUnless(shutil.which("rsync"), "needs rsync")
class InterruptedUpdateTests(ScriptFixture):
    def setUp(self):
        super().setUp()
        self.app, self.backup = self.root / "app-dir", self.root / "backup"
        for path in (self.app / "data", self.app / "venv", self.app / "venv.old", self.backup):
            path.mkdir(parents=True)
        (self.app / "version").write_text("previous")
        self.bash(f"tar -czf {self.backup}/project.tar.gz -C {self.app} --exclude=./data --exclude='./venv*' .")
        (self.app / "version").write_text("half of the next")
        (self.app / "venv.old/previous").touch()
        self.database = self.app / "data/reverse_proxy_manager.db"
        self.database.write_text("data")
        (self.backup / "reverse_proxy_manager.db").write_text("data")
        self.mark = self.app / ".updating"
        self.mark.write_text(f"{self.backup}\ntrue\n")
        os.utime(self.database, (1000, 1000))

    def finish(self) -> list[str]:
        result = self.bash(
            f"INSTALL_DIR={self.app}\nUPDATE_MARK={self.mark}\nENV_FILE={self.root}/environment\n"
            "MOVING=false\nWAS_ACTIVE=false\nSERVICE_USER=u\nSERVICE_GROUP=g\n"
            'die() { echo "$*" >&2; exit 1; }\ninstall_system_files() { :; }\n'
            'systemctl() { echo "$1" >> "$LOG"; }\n'
            'install() { cp -- "${@: -2:1}" "${@: -1}"; }\n'
            + function("restore_previous") + function("finish_interrupted_update")
            + 'finish_interrupted_update\necho "$WAS_ACTIVE:$BACKUP_DIR"'
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.mark.exists())
        return result.stdout.splitlines()

    def test_the_previous_version_comes_back_and_runs(self):
        self.assertEqual(self.finish()[-1], "true:")
        self.assertEqual((self.app / "version").read_text(), "previous")
        self.assertTrue((self.app / "venv/previous").exists())
        self.assertEqual(self.log.read_text().split(), ["stop", "start"])

    def test_newer_data_is_never_replaced(self):
        for name in (self.database.name, f"{self.database.name}-wal"):
            with self.subTest(name=name):
                self.mark.write_text(f"{self.backup}\ntrue\n")
                os.utime(self.mark, (2000, 2000))
                (self.app / "data" / name).write_text("newer")
                self.assertEqual(self.finish(), ["false:"])
                self.assertEqual((self.app / "data" / name).read_text(), "newer")
                self.assertEqual((self.app / "version").read_text(), "half of the next")
                self.database.write_text("data")
                os.utime(self.database, (1000, 1000))

    def test_without_the_backup_the_update_goes_on(self):
        for content in (f"{self.root}/deleted\ntrue\n", ""):
            self.mark.write_text(content)
            self.assertEqual(self.finish(), ["false:"])


class BootstrapTests(ScriptFixture):
    def run_with(self, answer: str) -> subprocess.CompletedProcess:
        script = (ROOT / "bootstrap.sh").read_text(encoding="utf-8").replace("(( EUID == 0 ))", "true")
        # Answers the question for the latest release and fails the download.
        return self.bash(
            "unset GH_TOKEN RPM_REF RPM_REPO\n"
            f"curl() {{ if [[ \" $* \" == *' --head '* ]]; then printf '{answer}'; [[ '{answer}' == 200* ]]; else false; fi; }}\n{script}"
        )

    def test_which_version_is_downloaded(self):
        page = "https://github.com/waylndru/reverse-proxy-manager/releases"
        for answer, ref in (
            (f"200 {page}/tag/v9.8.7", "v9.8.7"), (f"200 {page}", "main"), (f"404 {page}/latest", "main"),
        ):
            self.assertIn(f"({ref})...", self.run_with(answer).stdout)

    def test_the_options_reach_the_installer(self):
        source = self.root / "source"
        source.mkdir()
        (source / "install.sh").write_text('echo "options: $*"\n')
        self.bash("tar -czf archive.tar.gz source")
        script = (ROOT / "bootstrap.sh").read_text(encoding="utf-8").replace("(( EUID == 0 ))", "true")
        result = self.bash(
            "unset GH_TOKEN RPM_REPO\nRPM_REF=main\nset -- --managed --port 9000\n"
            f'curl() {{ cp {self.root}/archive.tar.gz "${{@: -1}}"; }}\n{script}'
        )
        self.assertIn("options: --managed --port 9000\n", result.stdout, result.stderr)

    def test_a_failure_does_not_lead_to_unreleased_code(self):
        for answer in ("000 https://github.com/", "503 https://github.com/", ""):
            result = self.run_with(answer)
            self.assertEqual((result.returncode, result.stdout), (1, ""))
            self.assertIn("RPM_REF", result.stderr)


class RestoreCommandTests(ScriptFixture):
    def start(self, during: str) -> subprocess.Popen:
        for name, body in (("systemctl", f'echo "$1" >> {self.log}'), ("runuser", during)):
            (self.root / name).write_text(f"#!/bin/bash\n{body}\n")
            (self.root / name).chmod(0o755)
        copy = self.root / "copy"
        copy.touch()
        script = (ROOT / "scripts/reverse-proxy-managerctl").read_text(encoding="utf-8")
        script = script.replace('"${EUID}" -ne 0', "1 -ne 1").replace("/usr/sbin/runuser", f"{self.root}/runuser")
        script = script.replace("cd /opt/reverse-proxy-manager\n", "cd /\n")
        (self.root / "ctl").write_text(script)
        return subprocess.Popen(
            ["bash", str(self.root / "ctl"), "copy", "restore", str(copy)], start_new_session=True,
            env=os.environ | {"PATH": f"{self.root}:{os.environ['PATH']}"},
        )

    def test_the_manager_starts_again(self):
        process = self.start("exit 3")
        self.assertEqual(process.wait(10), 3)
        self.assertEqual(self.log.read_text().split(), ["stop", "reset-failed", "start"])

    def test_the_manager_starts_again_after_a_lost_connection(self):
        process = self.start(f"touch {self.root}/asked; exec sleep 20")
        for _ in range(100):
            if (self.root / "asked").exists():
                break
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGHUP)
        self.assertEqual(process.wait(10), 129)
        self.assertEqual(self.log.read_text().split(), ["stop", "reset-failed", "start"])


if __name__ == "__main__":
    unittest.main()
