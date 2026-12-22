#!/usr/bin/env python3
"""Fetch critical Ubuntu/Debian CVEs and publish them as check definitions.

Reads:   Canonical's security data (Git) and the Debian Security Tracker (JSON)
Writes:  cves/CVE-*.json and index.json on one branch of a GitHub repository

Only public CVE data is written. Nothing about your hosts passes through here.
The definitions are data, never code: playbook-CVE-check.yml validates and compares them.

Standard library only (plus the bundled cvss package) so it runs in a stock
AWX execution environment.
"""
import argparse
import base64
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor"))
from cvss import CVSS3, CVSS4  # noqa: E402

UBUNTU_FEED = "https://github.com/canonical/ubuntu-security-notices.git"
DEBIAN_FEED = "https://security-tracker.debian.org/tracker/data/json"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
SOURCE_RE = re.compile(r"[a-z0-9][a-z0-9.+-]*")
VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~:-]*")
RELEASE_RE = re.compile(r"\d\d\.\d\d")
CODENAME_RE = re.compile(r"[a-z]+")
REPO_RE = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")


class SyncError(Exception):
    pass


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def git(args, cwd=None, stdin=None, env=None, check=True):
    p = subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0", **(env or {})})
    if check and p.returncode:
        raise SyncError("git %s failed: %s" % (args[0], p.stderr.decode(errors="replace").strip()[-800:]))
    return p


# --------------------------------------------------------------------- Ubuntu

def severity(record):
    """Highest CVSS base score (v3 or v4) and Canonical's own priority."""
    score, priority = 0.0, None
    for s in record.get("severity") or []:
        try:
            if s["type"] == "CVSS_V3":
                score = max(score, float(CVSS3(s["score"]).base_score))
            elif s["type"] == "CVSS_V4":
                score = max(score, float(CVSS4(s["score"]).base_score))
            elif s["type"] == "Ubuntu":
                priority = s["score"]
        except Exception:  # a malformed vector must not stop the other records
            log("warning: unreadable %s score on %s" % (s.get("type"), record.get("id")))
    return score, priority


def is_critical(record, min_cvss):
    """Canonical's own rating only decides when a CVE has no CVSS score."""
    score, priority = severity(record)
    return score >= min_cvss if score else priority == "critical"


def header(raw):
    """Parse only the fields before "affected": kernel records run to megabytes."""
    cut = raw.find(b'"affected":')
    if cut > 0:
        try:
            return json.loads(raw[:cut].rstrip().rstrip(b",") + b"}")
        except ValueError:
            pass
    return json.loads(raw)


def parse_ecosystem(eco):
    """'Ubuntu:Pro:FIPS-updates:22.04:LTS' -> ('22.04', 'fips-updates')"""
    parts = [p for p in eco.split(":") if p != "LTS"][1:]
    release = next((p for p in parts if RELEASE_RE.fullmatch(p)), None)
    rest = [p.lower() for p in parts if not RELEASE_RE.fullmatch(p)]
    if not release:
        return None, None
    if not rest:
        return release, "main"
    return release, "pro" if rest == ["pro"] else "-".join(p for p in rest if p != "pro")


def ubuntu_entries(record):
    out = {}
    for a in record.get("affected") or []:
        release, channel = parse_ecosystem(a["package"]["ecosystem"])
        source = a["package"]["name"]
        if not release or not SOURCE_RE.fullmatch(source):
            continue
        fixed = [e["fixed"] for r in a.get("ranges") or [] for e in r.get("events") or [] if "fixed" in e]
        fixed = fixed[-1] if fixed else None
        if fixed is not None and not VERSION_RE.fullmatch(fixed):
            raise SyncError("unexpected version %r in %s" % (fixed, record["id"]))
        out.setdefault(release, {})[(source, channel)] = fixed
    return {rel: [{"source": s, "channel": c, "fixed": f} for (s, c), f in sorted(e.items())]
            for rel, e in sorted(out.items())}


def read_blobs(repo, oids):
    p = subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE)
    try:
        for oid in oids:
            p.stdin.write(oid.encode() + b"\n")
            p.stdin.flush()
            head = p.stdout.readline().split()
            if len(head) != 3:
                raise SyncError("could not read record %s from the Ubuntu feed" % oid)
            raw = p.stdout.read(int(head[2]))
            p.stdout.read(1)
            yield raw
    finally:
        p.stdin.close()
        p.stdout.close()
        p.wait()


def ubuntu(feed, workdir, cutoff, today, existing, min_records, min_cvss):
    """Critical CVEs published since cutoff, plus any existing one still critical."""
    repo = os.path.join(workdir, "ubuntu.git")
    log("Ubuntu: listing records")
    # No checkout: unpacked, two years of records take over 9 GB.
    git(["clone", "-q", "--bare", "--depth", "1", "--filter=blob:none", feed, repo])
    years = {str(y) for y in range(cutoff.year - 1, today.year + 1)}
    wanted = {}
    for line in git(["ls-tree", "-r", "HEAD", "osv/cve/"], cwd=repo).stdout.decode().splitlines():
        meta, path = line.split("\t")
        m = re.search(r"UBUNTU-(CVE-(\d{4})-\d+)\.json$", path)
        if m and (m.group(2) in years or m.group(1) in existing):
            wanted[m.group(1)] = meta.split()[2]
    if len(wanted) < min_records:
        raise SyncError("Ubuntu feed returned only %d records; its layout may have changed" % len(wanted))
    log("Ubuntu: downloading %d records (takes a few minutes)" % len(wanted))
    git(["-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags",
         "--no-write-fetch-head", "--filter=blob:none", "--stdin"],
        cwd=repo, stdin="\n".join(wanted.values()).encode() + b"\n")
    found = {}
    for cve, raw in zip(wanted, read_blobs(repo, wanted.values())):
        head = header(raw)
        if head.get("withdrawn") or not is_critical(head, min_cvss):
            continue
        if cve not in existing and head["published"][:10] < cutoff.isoformat():
            continue
        record = json.loads(raw)
        if record.get("withdrawn"):
            continue
        score, priority = severity(record)
        text = " ".join("".join(c if c.isprintable() else " " for c in record.get("details") or "").split())
        found[cve] = {
            "cve": cve, "cvss": score or None, "ubuntu_priority": priority,
            "published": record["published"][:10],
            "summary": text[:297] + "..." if len(text) > 300 else text,
            "url": "https://ubuntu.com/security/" + cve,
            "ubuntu": ubuntu_entries(record), "debian": {},
        }
    return found


# --------------------------------------------------------------------- Debian

def debian_packages(text):
    """Yield (source, cves) one package at a time, to keep memory use down."""
    dec, pos = json.JSONDecoder(), text.index("{") + 1
    skip = re.compile(r"[\s,]*")
    while True:
        pos = skip.match(text, pos).end()
        if text[pos] == "}":
            return
        name, pos = dec.raw_decode(text, pos)
        pos = re.compile(r"\s*:\s*").match(text, pos).end()
        body, pos = dec.raw_decode(text, pos)
        yield name, body


def debian(feed, found, min_records):
    log("Debian: downloading tracker data")
    if feed.startswith("https://"):
        req = urllib.request.Request(feed, headers={"User-Agent": "linux-cve-checks"})
        with urllib.request.urlopen(req, timeout=300) as r:
            text = r.read().decode()
    else:
        with open(feed, encoding="utf-8") as f:
            text = f.read()
    seen, releases = 0, set()
    for source, cves in debian_packages(text):
        for cve, info in cves.items():
            seen += 1
            rels = info["releases"]
            releases.update(rels)
            if cve not in found or not SOURCE_RE.fullmatch(source):
                continue
            for rel, r in rels.items():
                if not CODENAME_RE.fullmatch(rel):
                    continue
                if r["status"] == "resolved":
                    fixed = r.get("fixed_version")
                    if fixed in (None, "0"):  # "0": this release was never affected
                        continue
                    if not VERSION_RE.fullmatch(fixed):
                        raise SyncError("unexpected version %r in %s" % (fixed, cve))
                elif r["status"] in ("open", "undetermined"):
                    fixed = None
                else:
                    raise SyncError("unknown Debian status %r in %s" % (r["status"], cve))
                found[cve]["debian"].setdefault(rel, []).append(
                    {"source": source, "channel": "main", "fixed": fixed})
    if seen < min_records:
        raise SyncError("Debian feed returned only %d entries; its layout may have changed" % seen)
    for d in found.values():
        d["debian"] = {k: sorted(v, key=lambda e: e["source"]) for k, v in sorted(d["debian"].items())}
    return sorted(r for r in releases if CODENAME_RE.fullmatch(r))


# --------------------------------------------------------------------- Publish

def dump(obj):
    """Pretty JSON with one package per line, so a changed fix is a one-line diff."""
    text = json.dumps(obj, indent=1, ensure_ascii=False)
    return re.sub(r"\{\s+(\"source\": [^\n]+)\s+(\"channel\": [^\n]+)\s+(\"fixed\": [^\n]+)\s+\}",
                  r"{\1 \2 \3}", text) + "\n"


def github_auth(token):
    if not token:
        return {}
    # Passed by environment, so the token is never in a URL, argv or .git/config.
    cred = base64.b64encode(("x-access-token:" + token).encode()).decode()
    n = int(os.environ.get("GIT_CONFIG_COUNT") or 0)  # keep settings that are already there
    return {"GIT_CONFIG_COUNT": str(n + 1),
            "GIT_CONFIG_KEY_%d" % n: "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_%d" % n: "Authorization: Basic " + cred}


def open_branch(url, branch, path, env):
    p = git(["ls-remote", "--heads", url, "refs/heads/" + branch], env=env, check=False)
    if p.returncode:
        raise SyncError("cannot open %s. Check that the repository exists and that the GitHub token is valid, "
                        "not expired and allowed on it. Git said: %s" % (url, p.stderr.decode(errors="replace").strip()))
    heads = p.stdout.strip()
    if heads:
        git(["clone", "-q", "--depth", "1", "--single-branch", "--branch", branch, url, path], env=env)
    else:
        git(["init", "-q", path])
        git(["checkout", "-q", "--orphan", branch], cwd=path)
        git(["remote", "add", "origin", url], cwd=path)
    d = os.path.join(path, "cves")
    os.makedirs(d, exist_ok=True)
    return {f[:-5] for f in os.listdir(d) if CVE_RE.fullmatch(f[:-5]) and f.endswith(".json")}


def previous_cutoff(path):
    try:
        with open(os.path.join(path, "index.json"), encoding="utf-8") as f:
            return json.load(f).get("min_cvss", 9.0)
    except FileNotFoundError:
        return None


def write(path, text):
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return False
    except FileNotFoundError:
        pass
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, help="owner/name on GitHub")
    ap.add_argument("--branch", default="cve-definitions")
    ap.add_argument("--lookback-days", type=int, default=120)
    ap.add_argument("--min-cvss", type=float, default=9.8, help="lowest CVSS base score to include")
    ap.add_argument("--result", required=True, help="file for the machine-readable result")
    ap.add_argument("--dry-run", action="store_true", help="commit locally, do not push")
    ap.add_argument("--ubuntu-feed", default=UBUNTU_FEED)
    ap.add_argument("--debian-feed", default=DEBIAN_FEED)
    ap.add_argument("--remote-url", help="override the push target (testing)")
    ap.add_argument("--min-records", type=int, default=5000, help="refuse feeds smaller than this")
    a = ap.parse_args()
    if not REPO_RE.fullmatch(a.repo) or a.branch in ("main", "master") or not re.fullmatch(r"[a-z0-9-]+", a.branch):
        raise SyncError("bad --repo or --branch (the sync never writes to main or master)")
    if not 7 <= a.min_cvss <= 10:
        raise SyncError("--min-cvss must be between 7 and 10")
    env = github_auth(os.environ.get("CVE_GITHUB_TOKEN"))
    url = a.remote_url or "https://github.com/%s.git" % a.repo
    today = dt.datetime.now(dt.timezone.utc).date()
    cutoff = today - dt.timedelta(days=a.lookback_days)

    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "out")
        existing = open_branch(url, a.branch, out, env)
        found = ubuntu(a.ubuntu_feed, tmp, cutoff, today, existing, a.min_records, a.min_cvss)
        debian_releases = debian(a.debian_feed, found, a.min_records)
        # Only releases Canonical is still publishing for count as covered. On any
        # other release "not listed" would not mean "not affected".
        recent = (today - dt.timedelta(days=60)).isoformat()
        ubuntu_releases = sorted({r for d in found.values() if d["published"] >= recent for r in d["ubuntu"]})
        found = {c: d for c, d in found.items() if d["ubuntu"] or d["debian"]}
        # A sudden drop means a broken feed, unless the cut-off itself was changed.
        same_cutoff = previous_cutoff(out) == a.min_cvss
        if same_cutoff and existing and len(found) < len(existing) / 2:
            raise SyncError("would drop %d of %d definitions; refusing" % (len(existing) - len(found), len(existing)))

        added, updated = [], []
        for cve, d in sorted(found.items()):
            if write(os.path.join(out, "cves", cve + ".json"), dump(d)):
                (updated if cve in existing else added).append(cve)
        removed = sorted(existing - set(found))
        for cve in removed:
            os.remove(os.path.join(out, "cves", cve + ".json"))
        write(os.path.join(out, "index.json"), dump(
            {"critical_means": "CVSS base score >= %s (or rated critical by Canonical when there is no score)" % a.min_cvss,
             "min_cvss": a.min_cvss,
             "covered": {"ubuntu": ubuntu_releases, "debian": debian_releases}, "count": len(found)}))
        write(os.path.join(out, "README.md"),
              "# CVE check definitions\n\nGenerated by `playbook-CVE-sync.yml` on `master`. Do not edit by hand.\n\n"
              "Sources: Canonical ubuntu-security-notices and the Debian Security Tracker.\n")

        git(["add", "-A"], cwd=out)
        old = git(["rev-parse", "-q", "--verify", "HEAD"], cwd=out, check=False).stdout.decode().strip()
        dirty = git(["status", "--porcelain"], cwd=out).stdout.strip()
        if dirty:
            git(["-c", "user.name=cve-sync", "-c", "user.email=cve-sync@users.noreply.github.com", "commit", "-q",
                 "-m", "CVE definitions: %d new, %d updated, %d removed" % (len(added), len(updated), len(removed))],
                cwd=out)
            if not a.dry_run:
                git(["push", "-q", "origin", "HEAD:refs/heads/" + a.branch], cwd=out, env=env)
        head = git(["rev-parse", "HEAD"], cwd=out).stdout.decode().strip()

    base = "https://github.com/%s/" % a.repo
    result = {"total": len(found), "added": added, "updated": updated, "removed": removed, "ref": head,
              "review_url": base + ("compare/%s...%s" % (old, head) if old and dirty else "tree/" + head)}
    with open(a.result, "w", encoding="utf-8") as f:
        json.dump(result, f)
    print("CHANGED" if dirty else "UNCHANGED")
    log("Done: %d definitions, %d new, %d updated, %d removed" % (len(found), len(added), len(updated), len(removed)))


if __name__ == "__main__":
    try:
        main()
    except SyncError as e:
        sys.exit("ERROR: %s" % e)
