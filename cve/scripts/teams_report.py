#!/usr/bin/env python3
"""Post the report given as JSON on stdin to Teams, through a Workflows webhook.

The webhook address comes from CVE_TEAMS_WEBHOOK. It is a secret: anyone who
has it can post, so it is never printed.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

LIMIT = 27000  # Teams refuses messages over 28 KB
# The report names vulnerable hosts, so it may only go to Microsoft's workflow service.
ALLOWED = re.compile(r"[a-z0-9.-]+\.(logic\.azure\.com|api\.powerplatform\.com)")


def block(text, **kw):
    return dict({"type": "TextBlock", "text": text, "wrap": True}, **kw)


def shorten(where, length):
    if length is None or len(where) <= length:
        return where
    names, kept = where.split(", "), []
    for n in names:
        if len(", ".join(kept + [n])) > length:
            break
        kept.append(n)
    return "%s and %d more" % (", ".join(kept), len(names) - len(kept)) if kept else "%d hosts" % len(names)


def card(report, length=None):
    body = [block(report["subject"], size="Large", weight="Bolder")]
    for name, why, lines in report["sections"]:
        body.append(block("**%s** - %s" % (name, why), separator=True, spacing="Medium"))
        for what, where in lines:
            body.append(block("**%s**" % what, spacing="Small"))
            body.append(block(shorten(where, length), spacing="None", isSubtle=True))
    body += [block(n, size="Small", isSubtle=True, separator=i == 0) for i, n in enumerate(report["notes"])]
    if length is not None:
        body.append(block("Host lists are shortened; the AWX job has the full report.", size="Small", isSubtle=True))
    content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
               "version": "1.4", "msteams": {"width": "Full"}, "body": body}
    return json.dumps({"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": content}]}).encode()


def payload(report):
    for length in (None, 800, 300, 100, 0):
        data = card(report, length)
        if len(data) <= LIMIT:
            return data
    return card(dict(report, sections=[]), 0)


def main():
    url = os.environ.get("CVE_TEAMS_WEBHOOK", "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not ALLOWED.fullmatch(parts.hostname or ""):
        sys.exit("CVE_TEAMS_WEBHOOK is not a Teams Workflows webhook address")
    req = urllib.request.Request(url, data=payload(json.load(sys.stdin)),
                                 headers={"Content-Type": "application/json", "User-Agent": "cve-report"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                print("Accepted by Teams Workflows (HTTP %d)" % r.status)
                return
        except urllib.error.HTTPError as e:
            if e.code not in (429, 502, 503, 504) or attempt == 3:
                sys.exit("Teams Workflows refused the report (HTTP %d)" % e.code)
        except (urllib.error.URLError, OSError) as e:
            if attempt == 3:
                sys.exit("Cannot reach %s: %s" % (parts.hostname, getattr(e, "reason", e)))
        time.sleep(2 ** attempt)


if __name__ == "__main__":
    main()
