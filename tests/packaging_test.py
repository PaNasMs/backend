import shutil
import base64
import json
import os
import shlex
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from maintenance_fixture import MaintenanceFixture

ROOT = Path(__file__).resolve().parents[1]


class PackagingTest(unittest.TestCase):
    def test_pending_module_transaction_blocks_package_before_any_calls(self):
        # A crash during a repository change leaves only the source intent; it
        # must block package changes like a pending module journal does.
        markers = ('var/lib/panasms-modules/.transaction', 'etc/panasms/module-sources.pending.json', 'var/lib/panasms-agent/smart/pending.json')
        for script_name, action in [('preinst', 'upgrade'), ('prerm', 'upgrade'), ('prerm', 'remove'), ('prerm', 'deconfigure')]:
            for marker, symlink in [(marker, symlink) for marker in markers for symlink in (False, True)]:
                with self.subTest(script=script_name, action=action, marker=marker, symlink=symlink), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    pending = root / marker
                    pending.parent.mkdir(parents=True)
                    if symlink:
                        pending.symlink_to('missing-evidence')
                    else:
                        pending.mkdir(mode=0o700)
                    fixture = MaintenanceFixture(root)
                    script = fixture.rebase((ROOT / 'packaging' / script_name).read_text())
                    result = subprocess.run([str(fixture.bin / 'sh'), '-c', script, script_name, action],
                                            env=fixture.env, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Recover the SMART schedule transaction' if '/smart/' in marker else 'Recover pending module transactions', result.stderr)
                    self.assertEqual(fixture.calls(), [])
                    self.assertTrue(pending.is_symlink() if symlink else pending.is_dir())

    def test_abort_upgrade_finishes_sharing_before_smart_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture = MaintenanceFixture(root)
            helper = root / 'usr/lib/panasms/panasms-system-helper'
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FIXTURE_SERVICE_LOG"\n[ "$1" != smart ]\n')
            helper.chmod(0o755)
            compat = helper.parent / 'panasms-package-hook'
            compat.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$FIXTURE_SERVICE_LOG"\n')
            compat.chmod(0o755)
            script = fixture.rebase((ROOT / 'packaging/postinst').read_text())
            result = subprocess.run([str(fixture.bin / 'sh'), '-c', script, 'postinst', 'abort-upgrade'], env=fixture.env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(fixture.calls(), ['systemctl enable --now panasms-raid-downgrade.timer', 'clear-bridge', 'sharing abort-activation', 'sharing republish', 'package-abort', 'smart migrate'])
            self.assertIn('SMART schedule recovery is incomplete', result.stderr)

    def test_upgrade_accepts_empty_gecos_fields_but_rejects_other_accounts(self):
        script = (ROOT / "packaging/postinst").read_text()
        check = script.split('  install -d -o root -g panasms', 1)[0] + ' ;;\nesac\n'
        for gecos, home, shell, expected in [
            ("PaNasMs prototype service", "/nonexistent", "/usr/sbin/nologin", 0),
            ("PaNasMs prototype service,,,", "/nonexistent", "/usr/sbin/nologin", 0),
            ("PaNasMs prototype service,,,,", "/nonexistent", "/usr/sbin/nologin", 0),
            ("PaNasMs prototype service,Other", "/nonexistent", "/usr/sbin/nologin", 1),
            ("Other account", "/nonexistent", "/usr/sbin/nologin", 1),
            ("PaNasMs prototype service", "/home/panasms", "/usr/sbin/nologin", 1),
            ("PaNasMs prototype service", "/nonexistent", "/bin/bash", 1),
        ]:
            with self.subTest(gecos=gecos, home=home, shell=shell), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                fixture = MaintenanceFixture(root)
                for name, body in {
                    "getent": '#!/bin/sh\nprintf "%s\\n" "$TEST_ACCOUNT"\n',
                    "usermod": '#!/bin/sh\nprintf "%s\\n" "$*" > "$TEST_NORMALIZED"\n',
                }.items():
                    fixture.mock(name, body.removeprefix("#!/bin/sh\n"))
                hook = root / "usr/lib/panasms/panasms-package-hook"
                hook.parent.mkdir(parents=True, exist_ok=True)
                hook.symlink_to(shutil.which("true"))
                normalized = root / "normalized"
                result = subprocess.run([str(fixture.bin / "sh"), "-c", fixture.rebase(check), "postinst", "configure"],
                    env=dict(fixture.env,
                        TEST_ACCOUNT=f"panasms:x:111:112:{gecos}:{home}:{shell}", TEST_NORMALIZED=str(normalized)), capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 0:
                    self.assertEqual(normalized.read_text().strip(), "--comment PaNasMs prototype service panasms")
                else:
                    self.assertFalse(normalized.exists())

    def test_manual_start_hint_is_skipped_under_the_public_installer(self):
        script = (ROOT / "packaging/postinst").read_text()
        start = script.index('  if [ "${PANASMS_INSTALLER:-}" != 1 ]; then')
        hint = "set -eu\n" + script[start:script.index("  fi\n", start) + len("  fi\n")]
        self.assertIn("Installed, not started.", hint)
        environment = {key: value for key, value in os.environ.items() if key != "PANASMS_INSTALLER"}
        for value, shown in [(None, True), ("0", True), ("1", False)]:
            with self.subTest(value=value):
                env = dict(environment) if value is None else dict(environment, PANASMS_INSTALLER=value)
                result = subprocess.run(["sh", "-c", hint], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("Installed, not started." in result.stdout, shown)

    def test_invalid_ci_versions_fail_before_building(self):
        with tempfile.TemporaryDirectory() as folder:
            assets = Path(folder)
            (assets / "index.html").write_text("frontend")
            for script, variable, arguments in [
                ("build-deb.sh", "PANASMS_PACKAGE_VERSION", [str(assets)]),
                ("build-cooling-deb.sh", "PANASMS_COOLING_VERSION", []),
            ]:
                with self.subTest(script=script):
                    result = subprocess.run(
                        ["sh", str(ROOT / "scripts" / script), *arguments],
                        env=dict(os.environ, **{variable: "../../not-a-version"}),
                        capture_output=True,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"version", result.stderr)

    def test_core_runtime_dependencies_are_mandatory(self):
        script = (ROOT / "scripts/build-deb.sh").read_text()
        depends = next(line for line in script.splitlines() if line.startswith("Depends: "))
        packages = set(depends.removeprefix("Depends: ").split(", "))
        self.assertTrue(packages.isdisjoint({"python3", "python3-dbus"}))
        required = {
            "raid": {"mdadm", "initramfs-tools"},
            "storage": {"fdisk", "mount", "util-linux", "parted", "smartmontools", "hdparm"},
            "network": {"hostapd | network-manager", "wpasupplicant", "iw", "dnsmasq-base", "nftables"},
            "sharing": {"samba", "samba-common-bin", "smbclient", "cifs-utils", "nfs-common", "nfs-kernel-server", "acl"},
            "accounts": {"passwd", "libpam-modules", "libpam-systemd", "rsync"},
            "registry": {"ca-certificates", "openssl"},
        }
        for feature, dependencies in required.items():
            with self.subTest(feature=feature):
                self.assertFalse(dependencies - packages, dependencies - packages)

    def test_network_manager_is_not_required_or_started(self):
        script = (ROOT / "scripts/build-deb.sh").read_text()
        depends = next(line for line in script.splitlines() if line.startswith("Depends: "))
        self.assertNotIn("network-manager", depends.removeprefix("Depends: ").split(", "))
        for name in ("panasms-network-access.service", "panasms-network-sharing.service", "panasms-network-recovery.service"):
            for line in (ROOT / "packaging" / name).read_text().splitlines():
                if line.startswith(("Wants=", "Requires=")):
                    self.assertNotIn("NetworkManager", line)

    def test_shell_syntax(self):
        for name in ["preinst", "postinst", "prerm", "postrm", "panasms-configure", "start-agent"]:
            subprocess.run(["sh", "-n", str(ROOT / "packaging" / name)], check=True)
        subprocess.run(["sh", "-n", str(ROOT / "scripts/build-deb.sh")], check=True)

    def test_legacy_installation_blocks_both_packages_without_changes(self):
        for component in ("packaging", "cooling"):
            with self.subTest(component=component), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                state = root / "etc/pinas"
                state.mkdir(parents=True)
                sentinel = state / "pinas.env"
                sentinel.write_text("existing configuration")
                fixture = MaintenanceFixture(root)
                script = fixture.rebase((ROOT / component / "preinst").read_text())
                path = root / "preinst"
                path.write_text(script)
                result = subprocess.run([str(fixture.bin / "sh"), str(path), "install"],
                                        env=fixture.env, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"Existing legacy NAS installation", result.stderr)
                self.assertEqual(sentinel.read_text(), "existing configuration")
                self.assertEqual(fixture.calls(), [])

    def test_installer_syntax(self):
        subprocess.run(["bash", "-n", str(ROOT / "scripts/install-prototype.sh")], check=True)

    def purge_script(self, fixture, verifier="true"):
        # Shell cleanup and native verification have independent fixtures. dpkg
        # embeds the native executable during the package build.
        script = (ROOT / "packaging/postrm").read_text()
        start = script.index(" # BEGIN embedded purge verifier")
        end = script.index(" # END embedded purge verifier", start)
        registry = fixture.root / "var/lib/panasms-modules/registry.json"
        ids = " ".join(json.loads(registry.read_text())) if registry.is_file() else ""
        return fixture.rebase(script[:start] + f" finish_purge() {{ true; }}\n {verifier}\n module_ids={shlex.quote(ids)}\n" + script[end:])

    def test_purge_verifier_failure_precedes_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture = MaintenanceFixture(root)
            keep = root / "etc/panasms/tls.key"
            keep.parent.mkdir(parents=True)
            keep.write_bytes(b"retained")
            result = subprocess.run([str(fixture.bin / "sh"), "-c", self.purge_script(fixture, "false"),
                                     "postrm", "purge"], env=fixture.env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(keep.read_bytes(), b"retained")

    def test_purge_preserves_unmanaged_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for p in [
                "etc/panasms",
                "var/lib/panasms",
                "var/lib/panasms-installer",
                "var/lib/panasms-agent/backups",
                "usr/lib/panasms/management/__pycache__",
                "etc/systemd/system",
                "run/panasms-filesystems",
                "bin",
                "data",
            ]:
                (root / p).mkdir(parents=True)
            owned = [
                root / "etc/panasms/panasms.env",
                root / "etc/panasms/tls.key",
                root / "etc/panasms/tls.crt",
                root / "etc/panasms/https.enabled",
                root / "var/lib/panasms/state.db",
            ]
            for p in owned:
                p.write_text("owned")
            for name in ["jobs.db", "jobs.db-wal", "jobs.db-shm", "sharing.lock"]:
                p = root / "var/lib/panasms-agent" / name
                p.write_text("owned")
                owned.append(p)
            records = [root / "var/lib/panasms-installer" / name for name in
                       ("sharing-compat-v1.json", "sharing-native-v1.json", "hardware.json", "generated-files")]
            for record in records:
                record.write_text("completed package state")
            retained_account = root / "var/lib/panasms-installer/created-user"
            retained_account.touch()
            backup = root / "var/lib/panasms-agent/backups/fstab.123456"
            backup.write_text("old config")
            pycache = root / "usr/lib/panasms/management/__pycache__/main.cpython-313.pyc"
            pycache.write_text("cache")
            for suffix in ["timer", "service"]:
                p = root / ("etc/systemd/system/panasms-smart-0123456789abcdef." + suffix)
                p.write_text("owned")
                owned.append(p)
            preserved = root / "etc/systemd/system/panasms-cooling.service"
            preserved.write_text("independent cooling")
            sentinel = root / "var/lib/panasms/do-not-delete"
            sentinel.write_text("user data")
            data = root / "data/important"
            data.write_text("storage")
            fixture = MaintenanceFixture(root)
            runtime = root / "run/panasms-filesystems/sde1.json"
            runtime.write_text("cache")
            preserved_runtime = root / "run/panasms-filesystems/user-note"
            preserved_runtime.write_text("keep")
            script = self.purge_script(fixture)
            path = root / "postrm"
            path.write_text(script)
            env = fixture.env
            subprocess.run([str(fixture.bin / "sh"), str(path), "purge"], env=env, check=True, capture_output=True)
            self.assertIn("systemctl try-restart avahi-daemon.service", fixture.calls())
            self.assertIn("udevadm control --reload-rules", fixture.calls())
            self.assertTrue(all(not p.exists() for p in owned))
            self.assertEqual(sentinel.read_text(), "user data")
            self.assertEqual(data.read_text(), "storage")
            self.assertEqual(preserved.read_text(), "independent cooling")
            for record in records:
                self.assertEqual(record.exists(), os.geteuid() != 0)
            self.assertTrue(retained_account.is_file())
            self.assertEqual(backup.exists(), os.geteuid() != 0)
            self.assertEqual(pycache.exists(), os.geteuid() != 0)
            self.assertEqual(runtime.exists(), os.geteuid() != 0)
            self.assertEqual(preserved_runtime.read_text(), "keep")
            subprocess.run([str(fixture.bin / "sh"), str(path), "purge"], env=env, check=True, capture_output=True)

    def test_purge_revokes_orphan_publishers_and_keeps_holds_for_reinstall(self):
        # A publisher PEM without a source row is still trusted by direct module
        # verification; a reinstall must not inherit it. Holds fence publishers
        # across reinstall, so they survive the purge.
        sys.path.insert(0, str(ROOT / "management"))
        import module_catalog
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            keys = root / "etc/panasms/module-keys"
            modules = root / "var/lib/panasms-modules"
            for p in (keys, modules / "fixture", root / "var/lib/panasms-installer"):
                p.mkdir(parents=True)
            official = {name: (ROOT / "packaging" / name).read_bytes() for name in ("panasms-local.pem", "panasms-ci.pem")}
            for name, raw in official.items():
                (keys / name).write_bytes(raw)
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(root / "orphan.key")], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(root / "orphan.key"), "-pubout", "-out", str(keys / "orphan.pem")], check=True)
            operator = keys / "README.operator"
            operator.write_text("operator notes")
            (root / "etc/panasms/module-sources.json").write_text(json.dumps([
                {"id": "panasms-official", "url": "https://panasms.github.io/module-registry/",
                 "signers": ["panasms-local", "panasms-ci"], "official": True}]))
            hold = modules / (".source-add-hold-orphan." + "ab" * 16)
            hold.write_text("H panasms source-add hold v1\n" + hold.name + "\n")
            (modules / "registry.json").write_text('{"fixture": {}}')
            extra = modules / "operator-note"
            extra.write_text("keep")
            (modules / "fixture/manifest.json").write_text("{}")
            fixture = MaintenanceFixture(root)
            script = root / "postrm"
            script.write_text(self.purge_script(fixture))
            subprocess.run([str(fixture.bin / "sh"), str(script), "purge"], env=fixture.env, check=True, capture_output=True)
            self.assertFalse((keys / "orphan.pem").exists())
            self.assertEqual({name: (keys / name).read_bytes() for name in official}, official)
            self.assertEqual(operator.read_text(), "operator notes")
            self.assertEqual(hold.read_text(), "H panasms source-add hold v1\n" + hold.name + "\n")
            self.assertFalse((modules / "registry.json").exists())
            self.assertFalse((modules / "fixture").exists())
            self.assertEqual(extra.read_text(), "keep")
            # Reinstall ships only the official keys; the orphan publisher stays untrusted.
            for name, raw in official.items():
                (keys / name).write_bytes(raw)
            data = root / "catalog.json"
            data.write_bytes(b'{"schemaVersion":1}')
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(root / "orphan.key"), "-rawin",
                            "-in", str(data), "-out", str(root / "sig")], check=True)
            envelope = {"algorithm": "Ed25519", "signer": "orphan",
                        "signature": base64.b64encode((root / "sig").read_bytes()).decode()}
            with self.assertRaises(module_catalog.Rejected):
                module_catalog.verify(data.read_bytes(), envelope, allowed=["orphan"], keys=keys)
            self.assertEqual(sorted(p.name for p in keys.iterdir()), sorted([*official, operator.name]))

    def test_active_job_blocks_package_change(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            dbpath = root / "jobs.db"
            fixture = MaintenanceFixture(root)
            log = fixture.log
            with sqlite3.connect(dbpath) as db:
                db.execute("create table jobs(status text)")
                db.execute("insert into jobs values ('running')")
            db.close()
            script = fixture.rebase((ROOT / "packaging/prerm").read_text())
            gate = root / "usr/lib/panasms/panasms-package-hook"
            gate.parent.mkdir(parents=True)
            gate.write_text(f'#!{sys.executable}\n' + """import os, sqlite3, sys
from pathlib import Path
home = Path(os.environ["HOME"])
if sys.argv[1:] == ["removal-check"]:
    with sqlite3.connect(home / "jobs.db") as db:
        busy = db.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
    sys.exit(bool(busy))
if sys.argv[1:] == ["remove-transactions"]:
    sys.exit((home / "pending-transaction").exists())
sys.exit(1)
""")
            gate.chmod(0o755)
            helper = root / "usr/lib/panasms/panasms-system-helper"
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text('#!/bin/sh\nprintf "%s\\n" "helper $*" >> "$FIXTURE_SERVICE_LOG"\n')
            helper.chmod(0o755)
            for name in ("management/storage_reshape.py", "management/wifi.py", "management/sharing.py", "sharing-install.py"):
                stub = helper.parent / name
                stub.parent.mkdir(parents=True, exist_ok=True)
                stub.write_text("")
            policies = root / "etc/NetworkManager/conf.d"
            policies.mkdir(parents=True)
            owned = policies / "90-panasms-wifi-001122334455.conf"
            unowned = policies / "10-user.conf"
            owned.write_text("managed=0")
            unowned.write_text("keep")
            path = root / "prerm"
            path.write_text(script)
            env = fixture.env
            result = subprocess.run([str(fixture.bin / "sh"), str(path), "remove"], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(log.exists())
            with sqlite3.connect(dbpath) as db:
                db.execute("update jobs set status='succeeded'")
            db.close()
            pending = root / "pending-transaction"
            pending.touch()
            result = subprocess.run([str(fixture.bin / "sh"), str(path), "remove"], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(log.exists())
            pending.unlink()
            (root / "activating").touch()
            fixture.mock("sleep", "exit 0\n")
            subprocess.run([str(fixture.bin / "sh"), str(path), "remove"], env=env, capture_output=True, check=True)
            calls = fixture.calls()
            self.assertEqual(calls.count("systemctl show --value --property=ActiveState panasms-raid-downgrade.service"), 2)
            self.assertLess(calls.index("systemctl stop panasms-raid-downgrade.timer"),
                            calls.index("systemctl show --value --property=ActiveState panasms-raid-downgrade.service"))
            self.assertLess(calls.index("systemctl show --value --property=ActiveState panasms-raid-downgrade.service"),
                            calls.index("systemctl stop panasms-core.service panasms-agent.service"))
            self.assertIn("helper network-access remove", log.read_text())
            self.assertTrue(owned.exists())
            env["FIXTURE_INACTIVE"] = "1"
            subprocess.run([str(fixture.bin / "sh"), str(path), "remove"], env=env, capture_output=True, check=True)
            self.assertFalse(owned.exists())
            self.assertEqual(unowned.read_text(), "keep")

    def test_purge_refuses_symlink_parent(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "etc").mkdir()
            (root / "outside").mkdir()
            (root / "outside/tls.key").write_text("preserve")
            (root / "etc/panasms").symlink_to(root / "outside", target_is_directory=True)
            fixture = MaintenanceFixture(root)
            p = root / "script"
            p.write_text(self.purge_script(fixture))
            result = subprocess.run([str(fixture.bin / "sh"), str(p), "purge"],
                                    env=fixture.env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Refusing purge through symlink:", result.stderr)
            self.assertEqual(fixture.calls(), ["systemctl daemon-reload",
                             "systemctl try-restart avahi-daemon.service", "udevadm control --reload-rules"])
            self.assertEqual((root / "outside/tls.key").read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
