#!/usr/bin/env python3
#
# How to run in cmd (Windows):
#
#   1. Put this file and the email (message.eml) into one folder.
#   2. Open cmd and go to that folder:   cd C:\path\to\folder
#   3. Run:                              python spoof_detector.py message.eml
#
#   If cmd says 'python' is not recognized, use:   py spoof_detector.py message.eml

import argparse
import re
import sys
import textwrap
from dataclasses import dataclass
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from enum import IntEnum


WATCHED_DOMAINS = [
    "maloonbaloon.com",
    "duscripto.com",
    "voidsolutions.eu",
    "seznam.cz",
    "google.com",
    "paypal.com",
    "microsoft.com",
]

KNOWN_BRANDS = {
    "seznam":    ["seznam.cz", "email.cz"],
    "google":    ["google.com"],
    "paypal":    ["paypal.com"],
    "microsoft": ["microsoft.com", "outlook.com"],
    "apple":     ["apple.com", "icloud.com"],
}

TRUST_WORDS = ["security", "support", "account", "service", "helpdesk",
               "administrator", "admin", "billing", "verification"]

FREE_PROVIDERS = ["gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
                  "yahoo.com", "icloud.com", "seznam.cz", "zoho.com", "proton.me"]

SIMILARITY_THRESHOLD = 0.81
THRESHOLD_HIGH = 49
THRESHOLD_MEDIUM = 19


class Level(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2


@dataclass
class Alert:
    weight: int
    severity: Level
    note: str


@dataclass
class SenderInfo:
    author: str
    shown_name: str
    author_domain: str
    bounce_addr: str
    bounce_domain: str
    reply_addr: str
    answer_domain: str


@dataclass
class ReceiverVerdicts:
    spf: str
    dkim: str
    dmarc: str
    dmarc_policy: str
    envelope_from: str
    visible_from: str
    signing_domain: str


@dataclass
class Assessment:
    alerts: list
    total: int
    level: Level


def host_part(address):
    mailbox = parseaddr(address or "")[1]
    if "@" not in mailbox:
        return ""
    return mailbox.rsplit("@", 1)[1].strip(" <>").lower()


def base_domain(domain):
    labels = domain.split(".") if domain else []
    return ".".join(labels[-2:])


def same_owner(first_domain, second_domain):
    return base_domain(first_domain) == base_domain(second_domain)


def open_message(path):
    reader = BytesParser(policy=policy.default)
    if path == "-":
        return reader.parsebytes(sys.stdin.buffer.read())
    with open(path, "rb") as stream:
        return reader.parse(stream)


def collect_sender(message):
    author = message["From"] or ""
    bounce = message["Return-Path"] or ""
    answers = [box for _, box in getaddresses(message.get_all("Reply-To", []))]
    return SenderInfo(
        author=author.strip(),
        shown_name=parseaddr(author)[0],
        author_domain=host_part(author),
        bounce_addr=bounce.strip(),
        bounce_domain=host_part(bounce),
        reply_addr=", ".join(answers),
        answer_domain=host_part(answers[0]) if answers else "",
    )


def collect_verdicts(message):
    found = message.get_all("Authentication-Results") or []
    if not found:
        return None
    header = " ".join(str(found[0]).split())

    def pick(pattern):
        hit = re.search(pattern, header, re.IGNORECASE)
        return hit.group(1).lower() if hit else ""

    return ReceiverVerdicts(
        spf=pick(r"\bspf=(\w+)"),
        dkim=pick(r"\bdkim=(\w+)"),
        dmarc=pick(r"\bdmarc=(\w+)"),
        dmarc_policy=pick(r"dmarc=\w+\s*\(\s*p=(\w+)"),
        envelope_from=pick(r"smtp\.mailfrom=([^\s;>]+)"),
        visible_from=pick(r"header\.from=([^\s;>]+)"),
        signing_domain=pick(r"header\.(?:d|i)=@?([^\s;>]+)"),
    )


def inspect_authentication(sender, verdicts):
    if verdicts is None:
        return [Alert(10, Level.MEDIUM,
                      "No Authentication-Results header present (message not "
                      "evaluated by a receiver, or sent directly). Falling "
                      "back to structural checks only - the DMARC verdict, "
                      "the strongest signal, is unavailable.")]

    def judge_dmarc():
        claimed = verdicts.visible_from or sender.author_domain
        if verdicts.dmarc == "fail":
            return Alert(50, Level.HIGH,
                         f"DMARC FAILED (header.from={claimed}, policy "
                         f"p={verdicts.dmarc_policy or '?'}). The visible From "
                         f"is not backed by an aligned, passing authentication "
                         f"- strong spoofing indicator.")
        if verdicts.dmarc == "pass":
            return Alert(-30, Level.LOW,
                         f"DMARC passed - the From domain {claimed} is "
                         f"authenticated and aligned.")
        return Alert(15, Level.MEDIUM,
                     f"DMARC result is '{verdicts.dmarc or 'missing'}' - the "
                     f"From domain publishes no DMARC policy, or it could not "
                     f"be evaluated.")

    def judge_spf():
        if verdicts.spf not in ("fail", "softfail"):
            return None
        return Alert(15, Level.MEDIUM,
                     f"SPF {verdicts.spf} for the envelope sender "
                     f"({verdicts.envelope_from or '?'}).")

    results = [judge_dmarc(), judge_spf()]
    return [alert for alert in results if alert is not None]


def inspect_display_name(sender, verdicts):
    name, origin = sender.shown_name, sender.author_domain
    if not name or not origin:
        return []
    lowered = name.lower()

    def brand_in_name():
        return next((brand for brand in KNOWN_BRANDS if brand in lowered), None)

    def is_genuine_sender(brand):
        return any(same_owner(origin, real) for real in KNOWN_BRANDS[brand])

    brand = brand_in_name()
    if brand and not is_genuine_sender(brand):
        severity = Level.HIGH if origin in FREE_PROVIDERS else Level.MEDIUM
        return [Alert(35, severity,
                      f"Display-name impersonation: the name '{name}' claims "
                      f"the brand '{brand}', but the real sending domain is "
                      f"{origin} (not an official {brand} domain). "
                      f"Authentication can still pass - only the name lies.")]

    if any(word in lowered for word in TRUST_WORDS) and origin in FREE_PROVIDERS:
        return [Alert(25, Level.MEDIUM,
                      f"Display name uses an authority word ({name}) while "
                      f"sending from a free mailbox ({origin}) - typical of "
                      f"display-name phishing.")]
    return []


def inspect_domain_similarity(sender, verdicts):
    origin = sender.author_domain
    if not origin or any(same_owner(origin, w) for w in WATCHED_DOMAINS):
        return []

    def resemblance(watched):
        score = SequenceMatcher(None, origin, watched).ratio()
        if score >= SIMILARITY_THRESHOLD:
            return f"similarity {score:.0%}"
        core = base_domain(watched).split(".")[0]
        if core in origin:
            return f"contains the name '{core}'"
        return None

    for watched in WATCHED_DOMAINS:
        reason = resemblance(watched)
        if reason:
            return [Alert(40, Level.HIGH,
                          f"Lookalike domain: {origin} imitates the protected "
                          f"domain {watched} ({reason}). Such a cousin domain "
                          f"can be fully authenticated, so DMARC alone will "
                          f"not catch it.")]
    return []


def inspect_header_consistency(sender, verdicts):
    def foreign(domain):
        return bool(domain) and not same_owner(domain, sender.author_domain)

    raised = []
    if foreign(sender.bounce_domain):
        raised.append(Alert(10, Level.LOW,
                            f"From/Return-Path mismatch: "
                            f"From={sender.author_domain} vs "
                            f"Return-Path={sender.bounce_domain}. Weak signal "
                            f"(common in legitimate bulk mail), combined with "
                            f"the above."))
    if foreign(sender.answer_domain):
        raised.append(Alert(10, Level.LOW,
                            f"Reply-To points to a different domain "
                            f"({sender.answer_domain}) than From "
                            f"({sender.author_domain}). Weak signal - attackers "
                            f"redirect replies while keeping a trusted From."))
    return raised


INSPECTIONS = (inspect_authentication, inspect_display_name,
               inspect_domain_similarity, inspect_header_consistency)


def assess(message):
    sender = collect_sender(message)
    verdicts = collect_verdicts(message)
    alerts = [alert for inspection in INSPECTIONS
              for alert in inspection(sender, verdicts)]

    def final_level(total):
        if total >= THRESHOLD_HIGH:
            from_total = Level.HIGH
        elif total >= THRESHOLD_MEDIUM:
            from_total = Level.MEDIUM
        else:
            from_total = Level.LOW
        strongest = max((a.severity for a in alerts), default=Level.LOW)
        return max(from_total, strongest)

    total = sum(a.weight for a in alerts)
    return sender, verdicts, Assessment(alerts, total, final_level(total))


BADGES = {Level.LOW: "   .", Level.MEDIUM: "  !!", Level.HIGH: " !!!"}


def render(path, sender, verdicts, assessment):
    divider = "=" * 70

    def line(label, value):
        print(f" {label:<14}{value or '(none)'}")

    def verdict_block():
        if verdicts is None:
            print(" Authentication-Results: (not present)")
            return
        spf_extra = (f"(smtp.mailfrom={verdicts.envelope_from})"
                     if verdicts.envelope_from else "")
        dkim_extra = (f"(d={verdicts.signing_domain})"
                      if verdicts.signing_domain else "")
        dmarc_extra = (f"(p={verdicts.dmarc_policy or '?'}, "
                       f"header.from={verdicts.visible_from})"
                       if verdicts.visible_from else "")
        print(" Authentication-Results (recorded by the receiver):")
        print(f"   SPF   : {verdicts.spf or '?':<8} {spf_extra}")
        print(f"   DKIM  : {verdicts.dkim or '?':<8} {dkim_extra}")
        print(f"   DMARC : {verdicts.dmarc or '?':<8} {dmarc_extra}")

    def alert_block():
        print(" Signals:")
        if not assessment.alerts:
            print("   (none)")
        for alert in assessment.alerts:
            rows = textwrap.wrap(alert.note, 64, break_on_hyphens=False,
                                 break_long_words=False)
            print(BADGES[alert.severity], ("\n" + " " * 6).join(rows))

    print(divider)
    print(f" Spoofing / phishing analysis: {path}")
    print(divider)
    line("From:", sender.author)
    line("Return-Path:", sender.bounce_addr)
    line("Reply-To:", sender.reply_addr)
    print()
    verdict_block()
    print()
    alert_block()
    print()
    print(f" RISK: {assessment.level.name}  (score {assessment.total})")
    print(divider)
    print()


def run():
    cli = argparse.ArgumentParser(
        description="Detect spoofed / phishing e-mail from its headers.")
    cli.add_argument("files", nargs="*", default=["-"],
                     help="one or more .eml files, or '-' for stdin")
    for path in cli.parse_args().files or ["-"]:
        try:
            render(path, *assess(open_message(path)))
        except OSError as problem:
            print(f"Cannot read {path}: {problem}", file=sys.stderr)


if __name__ == "__main__":
    run()
