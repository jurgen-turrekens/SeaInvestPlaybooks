#!/usr/bin/env python3
"""Mail the report given as JSON on stdin ({subject, text, html}).

Uses STARTTLS when the server offers it, and logs in when CVE_SMTP_USER and
CVE_SMTP_PASSWORD are set.
"""
import argparse
import json
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=25)
    ap.add_argument("--from", dest="sender", required=True)
    ap.add_argument("--to", required=True)
    a = ap.parse_args()
    to = [t.strip() for t in a.to.split(",") if t.strip()]
    if not (a.host and a.sender and to):
        sys.exit("Set mail_host, mail_from and mail_to")
    report = json.load(sys.stdin)
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = report["subject"], a.sender, ", ".join(to)
    msg.set_content(report["text"])
    msg.add_alternative(report["html"], subtype="html")
    user, password = os.environ.get("CVE_SMTP_USER"), os.environ.get("CVE_SMTP_PASSWORD")
    with smtplib.SMTP(a.host, a.port, timeout=30) as s:
        s.ehlo()
        if s.has_extn("starttls"):
            s.starttls(context=ssl.create_default_context())
            s.ehlo()
        elif user:
            sys.exit("The server offers no encryption; not sending the password")
        if user:
            s.login(user, password or "")
        refused = s.send_message(msg)
    if refused:
        sys.exit("Refused for: %s" % ", ".join(refused))
    print("Sent to %d recipient(s)" % len(to))


if __name__ == "__main__":
    try:
        main()
    except (OSError, smtplib.SMTPException) as e:
        sys.exit("Mail not sent: %s" % e)
