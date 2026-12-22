"""python3 -m unittest discover cve/tests   (needs git, dpkg and ansible-core)"""
import datetime as dt
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

CVE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(CVE)
CRIT = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
LOW = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}, {"type": "Ubuntu", "score": "low"}]
V4 = [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]
TODAY = dt.datetime.now(dt.timezone.utc).date()
Y = TODAY.year


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(*args, cwd):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True, capture_output=True)


def affected(eco, name, fixed=None):
    ev = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": ev}]}


class Sync(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = t.name
        self.feed, self.remote = self.tmp + "/feed", self.tmp + "/remote.git"
        os.makedirs("%s/osv/cve/%d" % (self.feed, Y))
        git("init", "-q", "-b", "main", ".", cwd=self.feed)
        git("config", "uploadpack.allowFilter", "true", cwd=self.feed)
        git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=self.feed)
        subprocess.run(["git", "init", "-q", "--bare", self.remote], check=True)
        self.deb = {}
        self.record(1, CRIT, [affected("Ubuntu:24.04:LTS", "openssl", "3.0.13-0ubuntu3.9")])
        self.record(2, V4, [affected("Ubuntu:Pro:24.04:LTS", "mbedtls", "2.28.8-1ubuntu0.1~esm3")])
        self.record(3, LOW, [affected("Ubuntu:24.04:LTS", "bash")])
        self.record(4, CRIT, [affected("Ubuntu:24.04:LTS", "curl")], days=400)
        self.debian("openssl", 1, bookworm=("resolved", "3.0.17-1~deb12u3"), trixie=("resolved", "0"))
        self.debian("bash", 3, bookworm=("open", None))

    def cve(self, n):
        return "CVE-%d-%d" % (Y, 9000000 + n)

    def record(self, n, severity, aff, days=5, **extra):
        rec = {"schema_version": "1.7.0", "id": "UBUNTU-" + self.cve(n), "details": 'Has "affected": in {{ text }}',
               "severity": severity, "published": (TODAY - dt.timedelta(days=days)).isoformat() + "T00:00:00Z", **extra,
               "affected": aff}
        with open("%s/osv/cve/%d/%s.json" % (self.feed, Y, rec["id"]), "w") as f:
            json.dump(rec, f)

    def debian(self, source, n, **rel):
        self.deb.setdefault(source, {})[self.cve(n)] = {"releases": {
            r: {"status": s, "urgency": "x", **({"fixed_version": f} if f else {})} for r, (s, f) in rel.items()}}

    def run_sync(self, ok=True, min_records=1, min_cvss=9):
        git("add", "-A", cwd=self.feed)
        git("commit", "-q", "--allow-empty", "-m", "x", cwd=self.feed)
        with open(self.tmp + "/deb.json", "w") as f:
            json.dump(self.deb, f)
        p = subprocess.run(
            [sys.executable, CVE + "/scripts/cve_sync.py", "--repo=me/x", "--remote-url=" + self.remote,
             "--ubuntu-feed=file://" + self.feed, "--debian-feed=" + self.tmp + "/deb.json",
             "--min-records=%d" % min_records, "--min-cvss=%s" % min_cvss, "--result=" + self.tmp + "/r.json"],
            capture_output=True, text=True, env={**os.environ, "CVE_GITHUB_TOKEN": "s3cret"})
        self.assertNotIn("s3cret", p.stdout + p.stderr)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        if not ok:
            return p.stderr
        with open(self.tmp + "/r.json") as f:
            return json.load(f)

    def show(self, n):
        return json.loads(subprocess.run(["git", "show", "cve-definitions:cves/%s.json" % self.cve(n)], cwd=self.remote,
                                         check=True, capture_output=True).stdout)

    def test_only_recent_criticals_from_both_distros(self):
        r = self.run_sync()
        self.assertEqual(r["added"], [self.cve(1), self.cve(2)])
        one = self.show(1)
        self.assertEqual(one["ubuntu"]["24.04"], [{"source": "openssl", "channel": "main", "fixed": "3.0.13-0ubuntu3.9"}])
        self.assertEqual(one["debian"], {"bookworm": [{"source": "openssl", "channel": "main", "fixed": "3.0.17-1~deb12u3"}]})
        self.assertEqual(self.show(2)["ubuntu"]["24.04"][0]["channel"], "pro")

    def test_second_run_is_quiet_then_reports_updates_and_removals(self):
        ref = self.run_sync()["ref"]
        r = self.run_sync()
        self.assertEqual((r["added"], r["updated"], r["removed"], r["ref"]), ([], [], [], ref))
        self.record(2, V4, [affected("Ubuntu:24.04:LTS", "mbedtls", "2.28.9-1")])
        self.record(1, CRIT, [affected("Ubuntu:24.04:LTS", "openssl")], withdrawn="2026-01-01T00:00:00Z")
        r = self.run_sync()
        self.assertEqual((r["added"], r["updated"], r["removed"]), ([], [self.cve(2)], [self.cve(1)]))

    def test_old_definitions_stay_current_after_leaving_the_window(self):
        self.run_sync()
        self.record(2, V4, [affected("Ubuntu:24.04:LTS", "mbedtls", "2.28.9-1")], days=300)
        self.assertEqual(self.run_sync()["updated"], [self.cve(2)])

    def test_refuses_broken_feeds(self):
        self.assertIn("layout may have changed", self.run_sync(ok=False, min_records=500))
        self.record(1, CRIT, [affected("Ubuntu:24.04:LTS", "openssl", "1.0; rm -rf /")])
        self.assertIn("unexpected version", self.run_sync(ok=False))
        self.record(1, CRIT, [affected("Ubuntu:24.04:LTS", "openssl", "1.0")])
        self.debian("openssl", 1, bookworm=("mystery", None))
        self.assertIn("unknown Debian status", self.run_sync(ok=False))

    def test_raising_the_cutoff_removes_lower_scores(self):
        self.record(5, [{"type": "Ubuntu", "score": "critical"}], [affected("Ubuntu:24.04:LTS", "tar")])
        for n in range(10, 14):
            self.record(n, V4, [affected("Ubuntu:24.04:LTS", "vim")])  # 9.3
        self.assertEqual(self.run_sync()["total"], 7)
        r = self.run_sync(min_cvss=9.8)  # drops more than half, which is fine here
        self.assertEqual((r["total"], len(r["removed"]), r["added"]), (2, 5, []))
        self.assertEqual(self.show(5)["cvss"], None)

    def test_refuses_a_sudden_drop_at_the_same_cutoff(self):
        for n in range(10, 14):
            self.record(n, CRIT, [affected("Ubuntu:24.04:LTS", "vim")])
        self.run_sync()
        for n in range(10, 14):
            self.record(n, LOW, [affected("Ubuntu:24.04:LTS", "vim")])
        self.record(1, LOW, [affected("Ubuntu:24.04:LTS", "openssl")])
        self.assertIn("refusing", self.run_sync(ok=False))

    def test_selection_writes_one_file_per_release(self):
        self.run_sync()
        subprocess.run(["git", "clone", "-q", "-b", "cve-definitions", self.remote, self.tmp + "/d"], check=True)

        def select(ids):
            return subprocess.run([sys.executable, CVE + "/scripts/select_checks.py", self.tmp + "/d", self.tmp, ids],
                                  capture_output=True, text=True)
        p = select("all")
        self.assertEqual(json.loads(p.stdout)["checked"], 2)
        with open(self.tmp + "/debian-bookworm.json") as f:
            self.assertEqual([c["cve"] for c in json.load(f)], [self.cve(1)])
        self.assertIn("not rated critical", select(self.cve(3)).stderr)
        self.assertIn("Not a CVE ID", select("../../etc").stderr)


class Check(unittest.TestCase):
    """The host-side module, with a made-up package list but the real dpkg version comparison."""

    def check(self, packages, entries, uname="6.8.0-90-generic", gone=()):
        mod = load("cve_check", "library/cve_check.py")
        result = {}

        class Fake:
            def __init__(self, **kw):
                self.params = {"checks": [{"cve": "CVE-2026-1", "cvss": 9.8, "entries": [
                    {"source": s, "channel": c, "fixed": f} for s, c, f in entries]}]}

            def run_command(self, args, check_rc=False, environ_update=None):
                if args[0] == "apt-cache":
                    return 0, "".join("%s:\n  Installed: x\n%s        100 /var/lib/dpkg/status\n" % (
                        n, "" if n in gone else "        500 http://archive noble/main\n") for n in args[2:]), ""
                if args[0] == "dpkg-query":
                    return 0, "".join("%s\t%s\t%s\t%s\t%s\n" % p for p in packages), ""
                p = subprocess.run(args, capture_output=True, text=True)
                return p.returncode, p.stdout, p.stderr

            def exit_json(self, **kw):
                result.update(kw)

            def fail_json(self, **kw):
                raise AssertionError(kw)
        with mock.patch.object(mod, "AnsibleModule", Fake), \
                mock.patch.object(mod, "os", types.SimpleNamespace(uname=lambda: ("Linux", "h", uname))):
            mod.main()
        self.third_party, self.groups = result["third_party"], result["groups"]
        return next(k for k, v in result["counts"].items() if v)

    def pkg(self, name, source, version, status="ii "):
        return (status, name, source, version, version)

    def test_packages(self):
        ssl = self.pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.4")
        self.assertEqual(self.check([ssl], [("openssl", "main", "3.0.13-0ubuntu3.9")]), "update_available")
        self.assertEqual(self.check([ssl], [("openssl", "main", "3.0.13-0ubuntu3.4")]), "patched")
        self.assertEqual(self.check([ssl], [("openssl", "main", None)]), "no_fix")
        self.assertEqual(self.check([ssl], [("openssl", "pro", "3.0.13-0ubuntu3.4+esm1")]), "pro_required")
        self.assertEqual(self.check([ssl], [("curl", "main", "8.0")]), "not_affected")
        removed = self.pkg("libssl3t64", "openssl", "1.0", "rc ")
        self.assertEqual(self.check([removed], [("openssl", "main", "3.0")]), "not_affected")

    def test_fips_builds_are_never_compared_with_standard_ones(self):
        p = self.pkg("libssl3", "openssl", "3.0.2-0ubuntu1.18+Fips1")
        self.assertEqual(self.check([p], [("openssl", "main", "3.0.2-0ubuntu1.20")]), "unknown")
        self.assertEqual(self.check([p], [("openssl", "main", "3.0.2-0ubuntu1.17"),
                                          ("openssl", "fips-updates", "3.0.2-0ubuntu1.20+Fips1")]), "pro_required")

    def test_leftovers_of_an_older_release(self):
        base = self.pkg("base-files", "base-files", "13")
        old, new = self.pkg("libperl5.34", "perl", "5.34.0-3"), self.pkg("perl", "perl", "5.38.2-9")
        fix = [("perl", "main", "5.38.2-9")]
        self.assertEqual(self.check([base, old, new], fix, gone=["libperl5.34"]), "leftover")
        self.assertEqual(self.groups[0]["names"], ["libperl5.34"])
        self.assertEqual(self.check([base, old, new], fix), "update_available")
        self.assertEqual(self.check([base, old], fix, gone=["base-files", "libperl5.34"]), "update_available")  # no lists

    def test_sury_and_ppa_builds_are_not_judged(self):
        for v in ("8.3.30-1+ubuntu24.04.1+deb.sury.org+1", "8.3.30-1+0~20261201.80+debian12~1.gbp0a1b2c", "8.3.9-1~ppa1"):
            p = self.pkg("php8.3-cli", "php8.3", v)
            self.assertEqual(self.check([p], [("php8.3", "main", "8.3.6-0ubuntu0.24.04.15")]), "unknown", v)
            self.assertEqual(self.check([p], [("curl", "main", "8.0")]), "not_affected")
            self.assertEqual(self.third_party, ["php8.3 " + v])  # listed even without a definition
        own = self.pkg("php8.3-cli", "php8.3", "8.3.6-0ubuntu0.24.04.14")
        self.assertEqual(self.check([own], [("php8.3", "main", "8.3.6-0ubuntu0.24.04.15")]), "update_available")
        self.assertEqual(self.third_party, [])

    def ubuntu_kernel(self, abi):
        v = "6.8.0-%d.%d" % (abi, abi + 1)
        return [self.pkg("linux-image-6.8.0-%d-generic" % abi, "linux-signed", v),
                self.pkg("linux-modules-6.8.0-%d-generic" % abi, "linux", v)]

    def test_only_the_running_kernel_counts(self):
        fix = [("linux", "main", "6.8.0-90.91"), ("linux-aws", "main", "6.8.0-1050.52")]
        self.assertEqual(self.check(self.ubuntu_kernel(80) + self.ubuntu_kernel(90), fix), "patched")
        self.assertEqual(self.check(self.ubuntu_kernel(80), fix, "6.8.0-80-generic"), "update_available")
        self.assertEqual(self.check(self.ubuntu_kernel(80) + self.ubuntu_kernel(90), fix, "6.8.0-80-generic"),
                         "reboot_required")
        headers = [self.pkg("linux-libc-dev", "linux", "6.8.0-10.10")]
        self.assertEqual(self.check(headers, fix, "custom"), "unknown")

    def test_debian_kernel_uses_the_binary_version(self):
        image = [("ii ", "linux-image-6.1.0-26-amd64", "linux-signed-amd64", "6.1.112+1", "6.1.112-1")]
        self.assertEqual(self.check(image, [("linux", "main", "6.1.112-1")], "6.1.0-26-amd64"), "patched")
        self.assertEqual(self.check(image, [("linux", "main", "6.1.115-1")], "6.1.0-26-amd64"), "update_available")


class Report(unittest.TestCase):
    def report(self, *results):
        return load("cve_report", "filter_plugins/cve_report.py").cve_report(list(results), checked=390, today="2026-12-22")

    def host(self, name, *groups, no_fix=0, third_party=()):
        return {"host": name, "release": "ubuntu-24.04", "result": {
            "counts": {"no_fix": no_fix}, "third_party": list(third_party),
            "groups": [dict(zip(("status", "package", "installed", "fixed", "cves", "names"), g)) for g in groups]}}

    def test_groups_hosts_by_action(self):
        r = self.report(
            self.host("a", ("reboot_required", "linux", "1", "2", ["x"] * 8, [])),
            self.host("b", ("reboot_required", "linux", "1", "2", ["x"] * 86, []), ("update_available", "perl", "1", "2", ["x"], [])),
            self.host("c", ("leftover", "tomcat9", "9.0.43", "9.0.70", ["x"] * 5, ["tomcat9"]), no_fix=3),
            self.host("d", no_fix=2, third_party=["php8.3 1"]),
            {"host": "e", "release": "debian-bullseye", "result": {"skipped": True}},
            {"host": "<f>", "release": "", "result": {}})
        self.assertEqual(r["subject"], "CVE report: 5 of 6 hosts need attention")
        for expected in ("b (86), a (8)", "perl to 2 (1 CVE)", "tomcat9 9.0.43 (5 CVEs): tomcat9",
                         "debian-bullseye has no security data", "Not reachable (1 host)", "update them separately: d."):
            self.assertIn(expected, r["text"])
        self.assertIn("&lt;f&gt;", r["html"])
        self.assertNotIn("<f>", r["html"])

    def test_teams_card(self):
        teams = load("teams_report", "cve/scripts/teams_report.py")
        small = self.report(self.host("a", ("reboot_required", "linux", "1", "2", ["x"], [])))
        card = json.loads(teams.payload(small))["attachments"][0]["content"]
        self.assertEqual(card["body"][0]["text"], small["subject"])
        self.assertIn("a (1)", json.dumps(card))
        big = self.report(*[self.host("server-with-a-long-name-%04d" % i, ("reboot_required", "linux", "1", "2", ["x"], []))
                            for i in range(2000)])
        data = teams.payload(big)
        self.assertLessEqual(len(data), teams.LIMIT)
        self.assertIn(b"more", data)

    def test_teams_address_must_be_microsofts(self):
        for url in ("", "https://evil.example/x", "http://a.logic.azure.com/x", "https://a.logic.azure.com.evil.example/x"):
            p = subprocess.run([sys.executable, CVE + "/scripts/teams_report.py"], input="{}", capture_output=True, text=True,
                               env={**os.environ, "CVE_TEAMS_WEBHOOK": url})
            self.assertEqual(p.returncode, 1)
            self.assertIn("not a Teams Workflows webhook", p.stderr)

    def test_all_ok(self):
        self.assertEqual(self.report(self.host("a"))["subject"], "CVE report: all 1 hosts OK")


if __name__ == "__main__":
    unittest.main()
