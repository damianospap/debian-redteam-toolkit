"""Unit tests. They need no root, network or Debian:  python3 -m unittest discover -s tests"""

import hashlib
import io
import json
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rtk import apt, archive, cli, config, fetch, host, pin, smoke, store  # noqa: E402
from rtk.system import Failed, Refused  # noqa: E402

SHA = "0" * 64


class Temporary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)


class ConfigTests(Temporary):
    def load(self, old="", new=""):
        text = (ROOT / "manifest.toml").read_text()
        self.assertIn(old, text)
        path = self.tmp / "manifest.toml"
        path.write_text(text.replace(old, new, 1))
        return config.load_manifest(path)

    def test_shipped_manifest_is_valid(self):
        manifest = self.load()
        self.assertEqual(manifest.codename, "trixie")
        self.assertNotIn("amass", [tool.name for tool in manifest.releases])
        self.assertNotIn("linpeas.sh", manifest.commands)
        # Ships with no source signer configured: toolkit.sig is not required or checked.
        self.assertEqual(manifest.source.fingerprints, frozenset())

    def test_mistakes_are_refused(self):
        cases = {
            "unknown key": ('codename = "trixie"', 'codename = "trixie"\ncodname = "x"'),
            "short fingerprint": ('"04B54C3CDCA79751B16BC6B5225629DF75B188BD"', '"04B54C3C"'),
            "path in file name": ('install_as = "nuclei"', 'install_as = "../nuclei"'),
            "archive without member": ('member = "nuclei"\n', ""),
            "path traversal in member": ('member = "nuclei"\n', 'member = "../nuclei"\n'),
            "relative start command": ('"/usr/bin/nmap", "--version"', '"nmap", "--version"'),
            "duplicate file": ('install_as = "katana"', 'install_as = "nuclei"'),
            "wrong type": ("min_age_days = 7", 'min_age_days = "7"'),
            "missing trust.source": (
                'keyring = "/opt/redteam-toolkit/trust/release-keyring.pgp"  '
                '# a keyring you create yourself\nsigners = []\n',
                "",
            ),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name), self.assertRaises(Refused):
                self.load(old, new)
        # amass (disabled by default) nests one directory deep ('amass_Linux_amd64/amass');
        # test_shipped_manifest_is_valid parsing it without error already covers that the
        # tightened 'member' pattern still accepts legitimate nested paths.

    def test_missing_and_outdated_pins_are_refused(self):
        manifest = self.load()
        lock = self.tmp / "lock.json"
        pins = {t.name: config.Pin(t.version, t.asset, 1, SHA, SHA, "x") for t in manifest.releases}
        lock.write_text(config.lock_text(pins))
        self.assertEqual(config.load_pins(lock, manifest), pins)
        pins["nuclei"] = config.Pin("3.9.0", "nuclei_3.9.0_linux_amd64.zip", 1, SHA, SHA, "x")
        del pins["ffuf"]
        lock.write_text(config.lock_text(pins))
        with self.assertRaisesRegex(Refused, "(?s)nuclei: pinned.*ffuf: not pinned"):
            config.load_pins(lock, manifest)


class ArchiveTests(Temporary):
    def zip(self, *entries):
        path = self.tmp / "a.zip"
        with zipfile.ZipFile(path, "w") as bundle, mock.patch("warnings.warn"):
            for name, data, mode in entries:
                info = zipfile.ZipInfo(name)
                info.external_attr = mode << 16
                bundle.writestr(info, data)
        return path

    def extract(self, source, kind="zip", member="tool", **kw):
        target = self.tmp / "out"
        target.unlink(missing_ok=True)
        archive.extract(source, kind, member, target, **kw)
        return target.read_bytes()

    def test_only_the_named_file_is_written(self):
        source = self.zip(("tool", b"ok", stat.S_IFREG | 0o4755), ("../escape", b"x", stat.S_IFREG))
        self.assertEqual(self.extract(source), b"ok")
        self.assertEqual((self.tmp / "out").stat().st_mode & 0o7777, 0o600)
        self.assertFalse((self.tmp.parent / "escape").exists())

    def test_hostile_zip_entries_are_rejected(self):
        for source in (
            self.zip(("tool", b"/etc/shadow", stat.S_IFLNK | 0o777)),
            self.zip(("tool", b"one", 0), ("tool", b"two", 0)),
            self.zip(("other", b"x", 0)),
        ):
            with self.assertRaises(Failed):
                self.extract(source)

    def test_size_limit_and_corruption(self):
        with self.assertRaisesRegex(Failed, "expands"):
            self.extract(self.zip(("tool", b"A" * 100, 0)), limit=10)
        broken = self.tmp / "broken.gz"
        broken.write_bytes(b"not gzip")
        with self.assertRaisesRegex(Failed, "cannot unpack"):
            self.extract(broken, kind="gz")

    def test_tar_links_are_rejected(self):
        path = self.tmp / "a.tar.gz"
        with tarfile.open(path, "w:gz") as bundle:
            link = tarfile.TarInfo("tool")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
            bundle.addfile(link)
        with self.assertRaisesRegex(Failed, "not a regular file"):
            self.extract(path, kind="tar.gz")


class FakeOpener:
    def __init__(self, body):
        self.body, self.calls = body, 0

    def open(self, url, timeout):
        self.calls += 1
        return io.BytesIO(self.body)


class FetchTests(Temporary):
    body = b"release bytes"
    digest = hashlib.sha256(body).hexdigest()

    def download(self, opener, **changes):
        expected = {"size": len(self.body), "sha256": self.digest} | changes
        fetch.download(opener, "https://example.test/f", self.tmp / "f", **expected)

    def test_verified_download_is_cached(self):
        opener = FakeOpener(self.body)
        self.download(opener)
        self.download(opener)
        self.assertEqual(opener.calls, 1)

    def test_wrong_or_oversized_content_leaves_nothing(self):
        for changes in ({"sha256": SHA}, {"size": 3}, {"size": 99}):
            with self.assertRaises(Failed):
                self.download(FakeOpener(self.body), **changes)
            self.assertEqual(list(self.tmp.iterdir()), [])

    def test_https_only(self):
        with self.assertRaisesRegex(Failed, "non-HTTPS"):
            fetch.save(FakeOpener(b""), "http://example.test/f", self.tmp / "f", limit=1)
        with self.assertRaisesRegex(Failed, "redirect"):
            fetch._HttpsRedirects().redirect_request(None, None, 302, "", {}, "http://example.test/f")


class AptPolicyTests(unittest.TestCase):
    def release(self, origin="Debian", suite="trixie", vendor="Debian", extra=""):
        text = f"Origin: {origin}\nCodename: {suite}\n{extra}SHA256:\n {SHA} 5 main/binary-amd64/Packages\n"
        return apt.read_release(text, vendor, "F" * 40, "trixie", "src")

    def test_accepted(self):
        self.assertEqual(self.release().hashes["main/binary-amd64/Packages"], (SHA, 5))
        self.release(suite="trixie-security", extra="Valid-Until: Sat, 01 Jan 2101 00:00:00 UTC\n")
        self.release(origin="Debian Backports", suite="trixie-backports")
        self.release(origin="Qubes", vendor="Qubes")

    def test_rejected(self):
        for case in (
            {"suite": "forky"},
            {"suite": "trixie-proposed-updates"},
            {"origin": "Kali"},
            {"vendor": "Qubes", "suite": "trixie-testing"},
            {"extra": "Valid-Until: Sat, 01 Jan 2000 00:00:00 UTC\n"},
        ):
            with self.subTest(case), self.assertRaises(Failed):
                self.release(**case)

    def test_index_names(self):
        index = Path("/l/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.lz4")
        self.assertEqual(
            apt.release_file(index, "main/binary-amd64/Packages").name,
            "deb.debian.org_debian_dists_trixie_InRelease",
        )
        data = b"Package: a\nVersion: 1\nArchitecture: amd64\n\nPackage: b\n"
        self.assertEqual(list(apt.packages_in(data)), [("a", "1", "amd64")])


class HostTests(unittest.TestCase):
    def verify(self, output):
        done = mock.Mock(returncode=0, stdout=output, stderr="")
        with mock.patch.object(host, "installed_version"), mock.patch.object(host, "run", return_value=done):
            return host.require_unmodified(["util-linux"])

    def test_configuration_and_documentation_may_differ(self):
        self.verify("??5?????? c /etc/x.conf\nmissing     /usr/share/doc/util-linux/README\n")

    def test_changed_programs_and_unreadable_lines_fail(self):
        for output in ("??5??????   /usr/bin/unshare\n", "something unexpected\n"):
            with self.assertRaises(Failed):
                self.verify(output)

    def test_versions_match_whole(self):
        pattern = smoke.version_pattern("1.2.0")
        self.assertRegex("tool v1.2.0 (linux)", pattern)
        self.assertRegex("version 1.2.0-dev.", pattern)
        for other in ("11.2.0", "1.2.01", "1.2.0.1"):
            self.assertNotRegex(other, pattern)


class StoreTests(Temporary):
    def build(self, releases, name, content, fail=False):
        with releases.staging(name) as work:
            (work / "bin" / "tool").write_text(content)
            store.write_record(work, {"files": {"bin/tool": {"sha256": hashlib.sha256(content.encode()).hexdigest()}}})
            if fail:
                raise Failed("broken")
        releases.activate(releases.releases / name)

    def test_failed_build_changes_nothing(self):
        releases = store.Store(self.tmp)
        self.build(releases, "1", "one")
        with self.assertRaises(Failed):
            self.build(releases, "2", "two", fail=True)
        self.assertEqual(releases.active().name, "1")
        self.assertEqual([path.name for path in releases.releases.iterdir()], ["1"])

    def test_history_rollback_prune_and_differences(self):
        releases = store.Store(self.tmp)
        with self.assertRaises(Failed):
            releases.active()
        for name in "12345":
            self.build(releases, name, name)
        releases.prune(keep=3)
        self.assertEqual([path.name for path in releases.history()], ["3", "4", "5"])
        previous = releases.previous()
        self.assertEqual(previous.name, "4")
        expected = store.recorded_files(previous)
        self.assertEqual(store.differences(previous, expected), [])
        (previous / "bin" / "tool").write_text("changed")
        (previous / "bin" / "extra").write_text("x")
        self.assertEqual(len(store.differences(previous, expected)), 2)


class PinTests(Temporary):
    tool = config.ReleaseTool("t", "o/r", "1.0", "v1.0", "t.bin", None, "raw", "", "t", ("-v",))
    body = b"program"

    def pin(self, age_days=30, digest=None, minimum=7):
        digest = digest or hashlib.sha256(self.body).hexdigest()
        asset = {"name": "t.bin", "size": len(self.body), "digest": f"sha256:{digest}",
                 "updated_at": (datetime.now(UTC) - timedelta(days=age_days)).isoformat()}
        answer = {"tag_name": "v1.0", "assets": [asset]}
        with mock.patch.object(fetch, "get_json", return_value=answer):
            return pin.pin_tool(self.tool, self.tmp, FakeOpener(self.body), None, timedelta(days=minimum))

    def test_pin_records_the_bytes(self):
        self.assertEqual(self.pin().sha256, hashlib.sha256(self.body).hexdigest())

    def test_fresh_upload_and_wrong_digest_are_refused(self):
        with self.assertRaisesRegex(Failed, "less than 7 days"):
            self.pin(age_days=1)
        with self.assertRaisesRegex(Failed, "do not match"):
            self.pin(digest=SHA)


class CliTests(Temporary):
    """fingerprint() and require_toolkit_signature(): no root, no real sqv, no real sources."""

    SIGNER, STRANGER = "F" * 40, "A" * 40
    empty = config.Signers(Path("/nonexistent"), frozenset())

    def manifest(self, trusted=frozenset()):
        return config.Manifest(
            release="13", codename="trixie", integrity_packages=(),
            debian=self.empty, qubes=self.empty,
            source=config.Signers(self.tmp / "keyring.pgp", trusted),
            min_age_days=7, unverified_allowed=frozenset(), apt=(), releases=(),
        )

    def sqv(self, text, signer=SIGNER, returncode=0):
        """A stand-in for 'run([SQV, ...])' that writes to --output like the real sqv."""
        def fake(argv, **_kw):
            Path(argv[argv.index("--output") + 1]).write_text(text, encoding="utf-8")
            return mock.Mock(returncode=returncode, stdout=f"{signer}\n" if returncode == 0 else "",
                              stderr="" if returncode == 0 else "no valid signature")
        return fake

    def test_fingerprint_excludes_its_own_signature(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            (self.tmp / "a.py").write_text("x")
            bare = cli.fingerprint()
            (self.tmp / cli.TOOLKIT_SIGNATURE).write_text("-----BEGIN PGP SIGNED MESSAGE-----\n")
            self.assertEqual(cli.fingerprint(), bare, "toolkit.sig must not change what it certifies")

    def test_unconfigured_trust_is_a_noop(self):
        with mock.patch.object(cli, "SOURCE", self.tmp), mock.patch.object(cli, "run") as fake:
            cli.require_toolkit_signature(self.manifest())  # no signers listed; no toolkit.sig either
        fake.assert_not_called()

    def test_missing_signature_file_is_refused(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            with self.assertRaisesRegex(Refused, "toolkit.sig"):
                cli.require_toolkit_signature(self.manifest(trusted=frozenset({self.SIGNER})))

    def test_good_signature_is_accepted(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            (self.tmp / "a.py").write_text("x")
            (self.tmp / cli.TOOLKIT_SIGNATURE).write_text("placeholder")
            good = f"redteam-toolkit fingerprint 1\nsha256 {cli.fingerprint()}\n"
            with mock.patch.object(cli, "run", side_effect=self.sqv(good)):
                cli.require_toolkit_signature(self.manifest(trusted=frozenset({self.SIGNER})))

    def test_signature_from_an_untrusted_signer_is_refused(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            (self.tmp / cli.TOOLKIT_SIGNATURE).write_text("placeholder")
            good = f"redteam-toolkit fingerprint 1\nsha256 {cli.fingerprint()}\n"
            with mock.patch.object(cli, "run", side_effect=self.sqv(good, signer=self.STRANGER)):
                with self.assertRaisesRegex(Refused, "not by a fingerprint listed"):
                    cli.require_toolkit_signature(self.manifest(trusted=frozenset({self.SIGNER})))

    def test_signed_but_altered_fingerprint_is_refused(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            (self.tmp / cli.TOOLKIT_SIGNATURE).write_text("placeholder")
            stale = "redteam-toolkit fingerprint 1\nsha256 " + "0" * 64 + "\n"
            with mock.patch.object(cli, "run", side_effect=self.sqv(stale)):
                with self.assertRaisesRegex(Refused, "does not match"):
                    cli.require_toolkit_signature(self.manifest(trusted=frozenset({self.SIGNER})))

    def test_sqv_failure_is_refused(self):
        with mock.patch.object(cli, "SOURCE", self.tmp):
            (self.tmp / cli.TOOLKIT_SIGNATURE).write_text("placeholder")
            with mock.patch.object(cli, "run", side_effect=self.sqv("", returncode=1)):
                with self.assertRaisesRegex(Refused, "no valid signature"):
                    cli.require_toolkit_signature(self.manifest(trusted=frozenset({self.SIGNER})))

    def test_reports_chain_to_the_previous_ones_hash(self):
        self.assertIsNone(cli.chained_to_previous_report(self.tmp), "nothing to chain to on the first run")
        first = self.tmp / "20260101T000000000000Z-verify.json"
        first.write_text('{"outcome": "ready", "previous_sha256": null}')
        second_chain = cli.chained_to_previous_report(self.tmp)
        self.assertEqual(second_chain, hashlib.sha256(first.read_bytes()).hexdigest())
        second = self.tmp / "20260102T000000000000Z-verify.json"
        second.write_text(json.dumps({"outcome": "ready", "previous_sha256": second_chain}))
        # Picks up the chronologically later file by name, not by directory listing order.
        self.assertEqual(cli.chained_to_previous_report(self.tmp), hashlib.sha256(second.read_bytes()).hexdigest())
        # An old report edited after the fact no longer matches what the next one recorded.
        first.write_text('{"outcome": "REFUSED", "previous_sha256": null}')
        self.assertNotEqual(hashlib.sha256(first.read_bytes()).hexdigest(), json.loads(second.read_text())["previous_sha256"])


if __name__ == "__main__":
    unittest.main()
