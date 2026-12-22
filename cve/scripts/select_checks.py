#!/usr/bin/env python3
"""Turn the chosen CVE definitions into one small file per OS release.

Usage: select_checks.py DEFINITIONS_DIR OUTPUT_DIR "all" | "CVE-1,CVE-2"
Hosts then receive only the checks for their own release.
"""
import json
import os
import re
import sys

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
ENTRY = {"source": re.compile(r"[a-z0-9][a-z0-9.+-]*"), "channel": re.compile(r"[a-z0-9-]+"),
         "fixed": re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~:-]*")}
RELEASE = re.compile(r"\d\d\.\d\d|[a-z]+")


def entry(e, cve):
    for k, rx in ENTRY.items():
        if not (k == "fixed" and e[k] is None) and not rx.fullmatch(e[k]):
            sys.exit("Invalid %s in definition of %s" % (k, cve))
    return {k: e[k] for k in ENTRY}


def main(src, dst, wanted):
    have = {f[:-5] for f in os.listdir(os.path.join(src, "cves")) if CVE_RE.fullmatch(f[:-5])}
    if wanted.strip().lower() == "all":
        ids = have
    else:
        ids = {c.strip().upper() for c in wanted.split(",") if c.strip()}
        bad = sorted(c for c in ids if not CVE_RE.fullmatch(c))
        if bad or not ids:
            sys.exit("Not a CVE ID: %s" % ", ".join(bad or ["(empty)"]))
        if ids - have:
            sys.exit("No definition for %s. It is not rated critical, does not affect Ubuntu or Debian, "
                     "or was published before the sync window." % ", ".join(sorted(ids - have)))
    with open(os.path.join(src, "index.json"), encoding="utf-8") as f:
        covered = json.load(f)["covered"]
    out = {(d, r): [] for d in ("ubuntu", "debian") for r in covered[d] if RELEASE.fullmatch(r)}
    for cve in sorted(ids):
        with open(os.path.join(src, "cves", cve + ".json"), encoding="utf-8") as f:
            d = json.load(f)
        for (distro, rel), checks in out.items():
            entries = [entry(e, cve) for e in d[distro].get(rel, [])]
            if entries:
                checks.append({"cve": cve, "cvss": d["cvss"], "entries": entries})
    for (distro, rel), checks in out.items():
        with open(os.path.join(dst, "%s-%s.json" % (distro, rel)), "w", encoding="utf-8") as f:
            json.dump(checks, f)
    print(json.dumps({"checked": len(ids), "releases": sorted("%s-%s" % k for k in out)}))


if __name__ == "__main__":
    main(*sys.argv[1:4])
