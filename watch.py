"""watch.py — continuous monitoring of the higher-risk part of a Clipeus audit.

A full audit is slow and runs rarely; a claimable record can be taken over the day
after it. Watch mode re-audits only the hosts whose last record shows higher risk,
compares each new record with the previous one, and raises an alert on a
significant change. Run it from cron or a systemd timer, e.g. the high tier every
30 minutes and the elevated tier every few hours; a full audit (the baseline)
still runs on its own schedule and can be fed back in with --watch.

Tiers are derived from the evidence in each record, not from a host list:
  high      a takeover or hijack is possible or observed, the page serves search
            spam, a nameserver's domain is unregistered, a CNAME dangles towards
            a target whose claimability is unknown, the page loads a script, style
            or iframe someone else could serve, or an MX sits in an unregistered domain
  elevated  a provider binding to review, a cloud IP that answers on nothing, a lame
            delegation, a dangling record nobody can reclaim, an MX that does not
            resolve, DMARC reports to an unregistered domain, or exposure at or above
            the tuning value watch_elevated_exposure (default 40)
A host whose risk clears stays in the elevated tier for watch_keep_days (default 7),
so a record that is fixed and broken again is still watched. A host that gives no
result within watch_host_timeout seconds (default 300; slow, filtered or tarpitted)
is skipped for that run with its state kept, so a tarpit neither hangs the run nor
raises false alerts; three timeouts in a row are logged.

To keep alerts meaningful: address and nameserver lists are compared as sets; a DNS
field that comes back empty once keeps its last value until a second run agrees; and
a move inside the provider the name already uses (same first CNAME hop, or addresses
in the same ASN, still resolving) is logged as info rather than alerted.

Alerts go to every configured sink at once: an append-only JSONL log (always), any
number of webhooks (one JSON POST per run, accepted by Slack, Teams, Discord and
generic receivers), and email over SMTP (STARTTLS, SSL or plain; with credentials,
or without for an IP-allow-listed relay; smtp_connect dials another address while
TLS is verified against smtp_host). Temporary failures (greylisting, a busy relay,
webhook 429/5xx) are retried; anything still undelivered is kept in an outbox and
re-sent on the next run. Secrets are read only from the environment: the SMTP password from
CLIPEUS_SMTP_PASSWORD (or the variable named by password_env), each webhook URL from
the variable named by url_env. A password or URL in the config file is an error.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import smtplib
import ssl
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any, Callable, Dict, List, Optional, Tuple

SEVERITIES = ("info", "warning", "critical")
_SEV = {s: i for i, s in enumerate(SEVERITIES)}

HIGH_OUTCOMES = {"potentially-reclaimable", "claimable-by-policy", "claimable-by-signature",
                 "claimable-ns-domain", "claimable-cname-domain", "hijack-suspected", "verified"}
ELEVATED_OUTCOMES = {"provider-binding-review", "protected", "dangling-reserved"}
ELEVATED_CLASSES = {"unresponsive-cloud-ip", "lame-delegation", "orphan-risk"}

# Fields compared between two records of the same host. Anything else may change
# freely (latency, scan time, ...) without an alert.
SNAPSHOT_FIELDS = ("dns_status", "cname", "a_records", "ipv6", "ns_servers", "ns_registration",
                   "http_status", "https_status", "final_url", "page_title", "body_sha256",
                   "cert_sha256", "cert_issuer", "cert_not_before", "disposition",
                   "dangling_status", "dangling_class", "dangling_detail", "takeover_risk", "takeover_outcome",
                   "content_abuse", "ports", "risk_score", "risk_exposure", "asn", "cdn",
                   "resource_takeover", "mx_dangling", "dmarc_rua_risk", "tls_pq_kex", "scanned_at")

# List-valued fields: compared as sets, so a resolver returning the same records in
# another order is not a change.
SET_FIELDS = ("a_records", "ipv6", "ns_servers", "ports")
# DNS fields where one empty answer is more often a failed lookup than a real change:
# an empty value replaces a known one only when two runs in a row agree.
CONFIRM_EMPTY_FIELDS = ("cname", "a_records", "ipv6", "ns_servers")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _present(v: Any) -> bool:
    return v not in (None, "", "None", "N/A") and not str(v).startswith("N/A")


def tier_of(rec: Dict[str, Any], elevated_exposure: int = 40) -> Optional[str]:
    """'high', 'elevated' or None, from the record's own evidence.
    High means someone else could take the name now or already has: a takeover
    risk or claimable outcome, search spam on the page, an unregistered nameserver
    domain, a dangling CNAME whose claimability is unknown, a claimable page
    resource, or an MX in an unregistered domain. Stale records nobody
    else can claim (protected, reserved, a dead nameserver in a registered domain)
    are elevated: still watched, so a change is seen, but not as an emergency. So is
    orphan-risk (a live name held only while the owner keeps a re-registrable provider
    resource): its deletion shows up as a dangling CNAME, which alerts."""
    outcome = rec.get("takeover_outcome", "N/A")
    if (rec.get("takeover_risk") in ("Yes", "Possibly") or outcome in HIGH_OUTCOMES
            or rec.get("content_abuse", "None") not in ("None", "", "N/A")
            or "not-registered" in str(rec.get("ns_registration", ""))
            or _present(rec.get("resource_takeover"))
            or any(m in str(rec.get("mx_dangling", "")) for m in ("domain-unregistered", "provider-released"))
            or rec.get("dangling_class") == "dangling-cname" and outcome in ("none", "N/A", "")):
        return "high"
    try:
        exposure = int(rec.get("risk_exposure") or 0)
    except (TypeError, ValueError):
        exposure = 0
    if (outcome in ELEVATED_OUTCOMES or rec.get("dangling_class") in ELEVATED_CLASSES
            or _present(rec.get("mx_dangling")) or "unregistered(" in str(rec.get("dmarc_rua_risk", ""))
            or rec.get("dangling_status") in ("Yes", "Possibly") or exposure >= elevated_exposure):
        return "elevated"
    return None


# Snapshot field -> the check in the record's `checks` column that produces it. A
# field whose check did not run this time (e.g. a watch run with --ports none) or did
# not complete (timeout, error) is left out, so "not looked at" never reads as "gone".
# `failed` is a verdict (the check ran and found something: a dangling MX, an exposed
# port, an unhealthy certificate), so its value is exactly what must be compared.
FIELD_CHECK = {"ports": "ports", "cert_sha256": "tls", "cert_issuer": "tls", "cert_not_before": "tls",
               "ns_registration": "rdap", "resource_takeover": "resources", "mx_dangling": "mx",
               "dmarc_rua_risk": "dmarc", "tls_pq_kex": "pq"}
CHECK_NO_RESULT = ("not_run", "timeout", "error")
# Snapshots from before 26.12.4 dropped these fields whenever their check found something,
# so the stored value can be stale. The first run after the upgrade adopts the fresh value
# silently instead of alerting on a "change" that is only the bug going away.
SNAPSHOT_VERSION = 2


def _empty(v: Any) -> bool:
    return v is None or str(v).strip() in ("", "N/A", "None")


def _norm(field: str, v: Any) -> str:
    if field in SET_FIELDS and not _empty(v):
        return ",".join(sorted({x.strip() for x in str(v).split(",") if x.strip()}))
    return str(v if v is not None else "N/A")


# Ports are not scanned behind a CDN (its edge's ports are not the site's). Saying so
# keeps "not scanned" apart from "scanned, nothing open" in the log and in alerts.
PORTS_CDN = "not scanned (CDN)"


def snapshot(rec: Dict[str, Any]) -> Dict[str, Any]:
    checks = dict(p.split("=", 1) for p in str(rec.get("checks", "")).split(";") if "=" in p)
    snap = {k: (_norm(k, rec.get(k, "N/A")) if k in SET_FIELDS else rec.get(k, "N/A"))
            for k in SNAPSHOT_FIELDS
            if not (k in FIELD_CHECK and checks.get(FIELD_CHECK[k]) in CHECK_NO_RESULT)}
    if ("ports" in snap and checks.get("ports") == "not_applicable"
            and str(rec.get("cdn", "No")) not in ("No", "", "N/A", "None")):
        snap["ports"] = PORTS_CDN
    if rec.get("score_notes") not in (None, "", "N/A"):
        snap["score_notes"] = rec["score_notes"]    # explains risk changes; never compared
    if "tls_pq_kex" in snap and rec.get("tls_pq_group") not in (None, "", "N/A"):
        snap["tls_pq_group"] = rec["tls_pq_group"]  # explains a pq-kex change; never compared
    return snap


_NOTE_SPLIT = re.compile(r";\s+(?![^()]*\))")
_NOTE_POINTS = re.compile(r"\s*\(\+\d+[^()]*\)$")


def score_reasons(old_notes: Any, new_notes: Any) -> List[str]:
    """What moved the risk score, in words: '+ <reason> (+N)' for each reason scored now
    but not before, '- <reason> (+N)' for each one that went. Reasons are matched without
    their points. With no earlier breakdown (state from an older version) the whole
    current breakdown is listed as '= <reason>'."""
    def parse(v: Any) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for n in _NOTE_SPLIT.split(str(v or "")):
            n = n.strip()
            if n and n not in ("N/A", "None"):
                out[_NOTE_POINTS.sub("", n)] = n
        return out
    new = parse(new_notes)
    if old_notes is None:
        return [f"= {n}" for n in new.values()]
    old = parse(old_notes)
    return ([f"+ {n}" for k, n in new.items() if k not in old]
            + [f"- {n}" for k, n in old.items() if k not in new])


_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))


def private_only(snap: Dict[str, Any]) -> bool:
    """True when every published address is private (RFC 1918, CGNAT, loopback, link-local, ULA):
    what answers there depends on the scanning host's own network, not the Internet."""
    addrs = [a.strip() for f in ("a_records", "ipv6") if not _empty(snap.get(f))
             for a in str(snap.get(f)).split(",") if a.strip()]
    try:
        return bool(addrs) and all(any(ipaddress.ip_address(a) in n for n in _LOCAL_NETS)
                                   for a in addrs)
    except ValueError:
        return False


def adopt_fixed_fields(entry: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """For a snapshot older than SNAPSHOT_VERSION, take the check-backed fields from `new`
    without comparing them (see SNAPSHOT_VERSION). Mutates entry; returns the fields adopted."""
    if int(entry.get("snap_v", 1)) >= SNAPSHOT_VERSION:
        return []
    old = entry.setdefault("snapshot", {})
    took = [f for f in FIELD_CHECK if f in new and old.get(f) != new[f]]
    for f in took:
        old[f] = new[f]
    entry["snap_v"] = SNAPSHOT_VERSION
    return took


def hold_empty(entry: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """Keep the last known value of a DNS field that came back empty once.
    The empty value is accepted when the next run sees it too. Mutates `new`
    and entry['pending_empty']; returns the fields held this run."""
    old = entry.get("snapshot", {})
    pending = set(entry.get("pending_empty", []))
    held = []
    for f in CONFIRM_EMPTY_FIELDS:
        if f in old and f in new and _empty(new[f]) and not _empty(old[f]):
            if f in pending:
                pending.discard(f)          # second empty answer in a row: real
            else:
                pending.add(f)
                new[f] = old[f]
                held.append(f)
        else:
            pending.discard(f)
    entry["pending_empty"] = sorted(pending)
    return held


DEAD_DISPOSITIONS = ("dead-dns", "dead-nohttp")


def hold_dead(entry: Dict[str, Any], new: Dict[str, Any]) -> bool:
    """A host that answered last run and looks dead now, with its takeover verdict
    unchanged and DNS either still answering or timing out (a lookup that got no
    answer, not an answer saying the name is gone), is more often a dropped connection
    than a real outage. Keep the last snapshot until the next run agrees. Mutates entry['pending_dead'];
    returns True when this run's result is held back."""
    old = entry.get("snapshot", {})
    suspect = (new.get("disposition") in DEAD_DISPOSITIONS
               and old.get("disposition") not in (None, *DEAD_DISPOSITIONS)
               and old.get("dns_status") == "OK" and new.get("dns_status") in ("OK", "TIMEOUT")
               and new.get("takeover_outcome") == old.get("takeover_outcome")
               and new.get("takeover_risk") == old.get("takeover_risk"))
    if suspect and not entry.get("pending_dead"):
        entry["pending_dead"] = True
        return True
    entry["pending_dead"] = False
    return False


def _same_v6_allocation(a: Any, b: Any) -> bool:
    """All IPv6 addresses on both sides in one /32: one registry allocation, i.e.
    one network operator (CDN anycast rotation), even with no ASN data at hand."""
    nets = set()
    for v in (a, b):
        for x in str(v or "").split(","):
            x = x.strip()
            if not x or x in ("N/A", "None"):
                continue
            try:
                nets.add(ipaddress.ip_network(f"{x}/32", strict=False))
            except ValueError:
                return False
    return len(nets) == 1


def _first_hop(chain: Any) -> str:
    return "" if _empty(chain) else str(chain).split("->")[0].strip().lower().rstrip(".")


def _registered_ns(value: str) -> Dict[str, str]:
    out = {}
    for part in str(value or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def compare(host: str, tier: str, old: Dict[str, Any], new: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Significant changes between two snapshots of one host, as alert events."""
    ev: List[Dict[str, Any]] = []

    def add(sev: str, kind: str, detail: str, field: str = "", before: Any = None, after: Any = None):
        ev.append({"host": host, "tier": tier, "severity": sev, "kind": kind, "detail": detail,
                   "field": field, "before": before, "after": after})

    def changed(f: str) -> bool:
        if f not in old or f not in new:      # not observed on one side: no comparison
            return False
        if f == "ports" and {str(old[f]), str(new[f])} == {"", PORTS_CDN}:
            return False                      # state from before the marker existed
        return _norm(f, old.get(f, "N/A")) != _norm(f, new.get(f, "N/A"))

    high = tier == "high"
    risk_rank = {"No": 0, "N/A": 0, "Possibly": 1, "Yes": 2}
    r0, r1 = risk_rank.get(old.get("takeover_risk"), 0), risk_rank.get(new.get("takeover_risk"), 0)
    if r1 > r0 or (changed("takeover_outcome") and new.get("takeover_outcome") in HIGH_OUTCOMES):
        add("critical", "takeover-risk",
            f"takeover {old.get('takeover_outcome')} -> {new.get('takeover_outcome')}",
            "takeover_outcome", old.get("takeover_outcome"), new.get("takeover_outcome"))
    if new.get("content_abuse", "None") not in ("None", "", "N/A") and changed("content_abuse"):
        add("critical", "abusive-content", f"page serves {new.get('content_abuse')}",
            "content_abuse", old.get("content_abuse"), new.get("content_abuse"))
    if changed("resource_takeover") and _present(new.get("resource_takeover")):
        add("critical", "claimable-resource",
            f"page loads a resource someone else could serve: {new.get('resource_takeover')}",
            "resource_takeover", old.get("resource_takeover"), new.get("resource_takeover"))
    if changed("mx_dangling") and any(m in str(new.get("mx_dangling", ""))
                                      for m in ("domain-unregistered", "provider-released")):
        add("critical", "claimable-mx", f"mail exchange someone else could take: {new.get('mx_dangling')}",
            "mx_dangling", old.get("mx_dangling"), new.get("mx_dangling"))
    elif changed("mx_dangling") and _present(new.get("mx_dangling")):
        add("warning", "mx-dangling", f"mail exchange does not resolve: {new.get('mx_dangling')}",
            "mx_dangling", old.get("mx_dangling"), new.get("mx_dangling"))
    dangling = ("Yes", "Possibly")
    if (new.get("dangling_status") in dangling and changed("dangling_class")
            and not any(e["kind"] == "takeover-risk" for e in ev)):
        # Dangling that nobody else can claim (a dead nameserver in a registered domain, a
        # lame delegation, a cloud IP answering on nothing): no takeover alert covers it.
        was = old.get("dangling_status") in dangling
        # orphan-risk re-labels a name that still resolves (and an idle cloud address
        # behind a provider name): logged, not mailed; losing the name alerts as dangling.
        quiet = new.get("dangling_class") == "orphan-risk"
        add("info" if quiet else "warning", "dangling-changed" if was else "became-dangling",
            f"{'dangling ' + str(old.get('dangling_class')) + ' -> ' if was else 'now dangling: '}"
            f"{new.get('dangling_class')} ({new.get('dangling_detail', 'no detail')})",
            "dangling_class", old.get("dangling_class"), new.get("dangling_class"))
    if changed("dmarc_rua_risk") and "unregistered(" in str(new.get("dmarc_rua_risk", "")):
        add("warning", "dmarc-report-domain", f"DMARC reports go to {new.get('dmarc_rua_risk')}",
            "dmarc_rua_risk", old.get("dmarc_rua_risk"), new.get("dmarc_rua_risk"))
    if changed("tls_pq_kex"):
        # Losing post-quantum key exchange is a configuration regression; gaining it is news
        # but nothing to act on. Other moves (to or from N/A) follow serving changes above.
        pq0, pq1 = old.get("tls_pq_kex"), new.get("tls_pq_kex")
        if pq0 == "yes" and pq1 in ("no", "supported-not-preferred", "no-tls13"):
            add("warning", "pq-kex-lost", f"post-quantum key exchange gone: {pq1} (group {new.get('tls_pq_group', 'N/A')})",
                "tls_pq_kex", pq0, pq1)
        elif pq1 == "yes":
            add("info", "pq-kex-gained", f"post-quantum key exchange now offered (was {pq0})", "tls_pq_kex", pq0, pq1)
    was_dead = old.get("dns_status") != "OK" or (old.get("http_status") in ("0", 0, "N/A")
                                                and old.get("https_status") in ("0", 0, "N/A"))
    now_up = new.get("dns_status") == "OK" and (new.get("http_status") not in ("0", 0, "N/A")
                                                or new.get("https_status") not in ("0", 0, "N/A"))
    if was_dead and now_up:
        add("critical" if high else "warning", "started-serving",
            f"now answers: {new.get('https_status') or new.get('http_status')} '{new.get('page_title')}'",
            "disposition", old.get("disposition"), new.get("disposition"))
    if changed("cert_sha256") and new.get("cert_sha256") not in ("N/A", "", None):
        add("critical" if high else "warning", "new-certificate",
            f"certificate {new.get('cert_issuer')} from {new.get('cert_not_before')}",
            "cert_sha256", old.get("cert_sha256"), new.get("cert_sha256"))
    reg0, reg1 = _registered_ns(old.get("ns_registration")), _registered_ns(new.get("ns_registration"))
    for dom, res in reg1.items():
        if reg0.get(dom, "").startswith("not-registered") and not res.startswith("not-registered"):
            add("critical", "ns-domain-registered",
                f"nameserver domain {dom} is now registered ({res})", "ns_registration",
                reg0.get(dom), res)
    # Moves inside the provider the name already points at (traffic-manager failover,
    # CDN address rotation) are the provider's business, not a new target: the name's
    # own CNAME is unchanged, or the addresses stay in the same network (ASN), and it
    # still resolves. Logged as info; a takeover or dangling change is judged above.
    resolves = new.get("dns_status") == "OK"
    same_hop = bool(_first_hop(old.get("cname"))) and _first_hop(old.get("cname")) == _first_hop(new.get("cname"))
    same_asn = not _empty(old.get("asn")) and str(old.get("asn")) == str(new.get("asn"))
    same_v6 = _same_v6_allocation(old.get("ipv6"), new.get("ipv6"))
    # A record removed from a name that no longer exists at all, and does not dangle, is a
    # clean-up (often the fix for a dangling record, confirmed a run after the risk cleared
    # because one empty answer is held back): logged, not mailed.
    gone = (new.get("dns_status") == "NXDOMAIN" and new.get("dangling_status") not in dangling
            and new.get("takeover_risk") not in dangling)
    for f, kind in (("cname", "dns-target-changed"), ("a_records", "address-changed"),
                    ("ipv6", "address-changed"), ("ns_servers", "nameservers-changed"),
                    ("ports", "ports-changed")):
        if changed(f) and gone and f != "ports" and _empty(new.get(f)):
            add("info", "record-removed", f"{f} removed: {old.get(f)} (name no longer exists)",
                f, old.get(f), new.get(f))
        elif changed(f):
            internal = resolves and (same_hop if f == "cname" else
                                     f in ("a_records", "ipv6") and (same_hop or same_asn
                                                                     or (f == "ipv6" and same_v6)))
            add("info" if internal else "warning", kind + ("-within-provider" if internal else ""),
                f"{f}: {old.get(f)} -> {new.get(f)}", f, old.get(f), new.get(f))
    if changed("disposition") and not (was_dead and now_up):
        add("warning", "disposition-changed", f"{old.get('disposition')} -> {new.get('disposition')}",
            "disposition", old.get("disposition"), new.get("disposition"))
    if changed("page_title"):
        add("warning" if high else "info", "title-changed",
            f"title '{old.get('page_title')}' -> '{new.get('page_title')}'",
            "page_title", old.get("page_title"), new.get("page_title"))
    elif changed("body_sha256") and new.get("body_sha256") not in ("N/A", "", None):
        add("warning" if high else "info", "content-changed", "page content changed", "body_sha256",
            old.get("body_sha256"), new.get("body_sha256"))
    try:
        d = int(new.get("risk_score") or 0) - int(old.get("risk_score") or 0)
    except (TypeError, ValueError):
        d = 0
    if d >= 20:
        reasons = score_reasons(old.get("score_notes") if "score_notes" in old else None, new.get("score_notes"))
        # A rise that only re-labels a still-resolving name as orphan-risk is not news.
        added = [r for r in reasons or [] if r.startswith("+")]
        orphan_only = bool(added) and all(r.startswith("+ Orphan risk") for r in added)
        add("info" if orphan_only else "warning", "risk-increased",
            f"risk score +{d} ({old.get('risk_score')} -> {new.get('risk_score')})",
            "risk_score", old.get("risk_score"), new.get("risk_score"))
        ev[-1]["reasons"] = reasons
    if private_only(new) and not any(e["kind"] in ("takeover-risk", "abusive-content", "ns-domain-registered",
                                                   "claimable-resource", "claimable-mx")
                                     for e in ev):
        # Only the scanning host's own network can reach a private address; what
        # answers there says nothing about the Internet-facing posture.
        for e in ev:
            if e["severity"] != "info":
                e["severity"] = "info"
                e["detail"] += " (private address: seen from the scanning host's network only)"
    cleared = r1 < r0 or (old.get("dangling_status") in ("Yes", "Possibly") and new.get("dangling_status") == "No")
    if cleared and not any(e["severity"] == "critical" for e in ev):
        # The record was fixed: the DNS/disposition changes are how the fix looks,
        # not new problems. Keep them in the log, out of the alerts.
        for e in ev:
            e["severity"] = "info"
    if cleared:
        add("info", "risk-cleared",
            f"takeover {old.get('takeover_outcome')} -> {new.get('takeover_outcome')}; "
            f"dangling {old.get('dangling_class')} -> {new.get('dangling_class')}",
            "takeover_outcome", old.get("takeover_outcome"), new.get("takeover_outcome"))
    return ev


# ---------------------------------------------------------------- state

@contextmanager
def locked(path: str):
    """Exclusive lock on `path`.lock for a short read-modify-write. Watch runs of different
    tiers overlap (an elevated run takes far longer than the high-tier interval), so each
    run holds the lock only while it reads and writes the state, never while it audits."""
    try:
        import fcntl
    except ImportError:                  # no fcntl (Windows): runs are not serialised
        yield
        return
    with open(path + ".lock", "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def load_state(path: str) -> Dict[str, Any]:
    if not os.path.isfile(path):
        return {"version": 1, "hosts": {}}
    with open(path, encoding="utf-8") as fh:
        st = json.load(fh)
    if not isinstance(st, dict) or not isinstance(st.get("hosts"), dict):
        raise ValueError(f"{path}: not a Clipeus watch state file")
    return st


def save_state(path: str, st: Dict[str, Any]) -> None:
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".watch-", dir=d)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(st, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


# Changes a fresh full audit can show that must not vanish into a silent refresh.
BASELINE_ALERT_KINDS = {"takeover-risk", "became-dangling", "dangling-changed", "ns-domain-registered",
                        "claimable-mx", "claimable-resource", "abusive-content"}


def seed_from_baselines(st: Dict[str, Any], paths: List[str], elevated_exposure: int,
                        events: Optional[List[Dict[str, Any]]] = None) -> Tuple[int, int]:
    """Add the tiered hosts of each baseline audit; a baseline record newer than the
    host's last check replaces its snapshot (a fresh full audit supersedes the state).
    With `events`, what the audit found is reported instead of absorbed: a host new to an
    existing watch that is at risk (high: critical; elevated and dangling: warning), and
    takeover/dangling changes on a watched host whose snapshot the audit replaces. The
    first seed of an empty state reports nothing (everything would be "new")."""
    added = refreshed = 0
    report = events is not None and bool(st["hosts"])
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                host = rec.get("domain")
                t = tier_of(rec, elevated_exposure)
                if not host:
                    continue
                cur = st["hosts"].get(host)
                if cur is None:
                    if t:
                        st["hosts"][host] = {"tier": t, "snapshot": snapshot(rec), "since": _iso(_now()),
                                             "last_checked": "", "cleared_at": "", "snap_v": SNAPSHOT_VERSION}
                        added += 1
                        dangling = rec.get("dangling_status") in ("Yes", "Possibly")
                        if report and (t == "high" or dangling):
                            orphan = rec.get("dangling_class") == "orphan-risk"
                            events.append({
                                "host": host, "tier": t,
                                "severity": "critical" if t == "high" else "info" if orphan else "warning",
                                "kind": "new-at-risk-host" if t == "high" else "became-dangling",
                                "detail": (f"found by the full audit: takeover {rec.get('takeover_outcome')}, "
                                           f"dangling {rec.get('dangling_class')}"
                                           + (f" ({rec.get('dangling_detail')})" if dangling else "")),
                                "field": "tier", "before": None, "after": t})
                    continue
                seen = _parse(rec.get("scanned_at", ""))
                last = _parse(cur.get("snapshot", {}).get("scanned_at", ""))
                if seen and (last is None or seen > last):
                    if report and cur.get("snapshot"):
                        adopt_fixed_fields(cur, snapshot(rec))
                        events.extend(e for e in compare(host, t or cur.get("tier", ""), cur["snapshot"],
                                                         snapshot(rec))
                                      if e["kind"] in BASELINE_ALERT_KINDS and e["severity"] != "info")
                    cur["snapshot"], cur["snap_v"] = snapshot(rec), SNAPSHOT_VERSION
                    if t:
                        cur["tier"], cur["cleared_at"] = t, ""
                    refreshed += 1
    return added, refreshed


# ---------------------------------------------------------------- alerts

DEFAULT_PASSWORD_ENV = "CLIPEUS_SMTP_PASSWORD"


def _env_secret(conf: Dict[str, Any], key: str, default_env: str = "") -> str:
    """Secrets come only from the environment: `<key>_env` names the variable."""
    env = conf.get(key + "_env") or default_env
    return os.environ.get(env, "") if env else ""


def summary_text(events: List[Dict[str, Any]], label: str) -> str:
    worst = max((e["severity"] for e in events), key=lambda s: _SEV[s], default="info")
    lines = [f"Clipeus watch{(' ' + label) if label else ''}: {len(events)} change(s), worst {worst}"]
    for e in sorted(events, key=lambda e: (-_SEV[e["severity"]], e["host"])):
        lines.append(f"[{e['severity']}] {e['host']} ({e['tier']}): {e['kind']} — {e['detail']}"
                     + (f" [{e['issue_id']}]" if e.get("issue_id") else ""))
    return "\n".join(lines)


def send_webhook(conf: Dict[str, Any], text: str, events: List[Dict[str, Any]], timeout: float = 15) -> None:
    import requests
    url = _env_secret(conf, "url")
    if not url:
        raise ValueError(f"webhook: environment variable {conf.get('url_env')!r} is empty or unset")
    fmt = conf.get("format", "generic")
    if fmt == "slack":
        body: Dict[str, Any] = {"text": text}
    elif fmt == "discord":
        body = {"content": text[:1990]}
    elif fmt == "teams":
        body = {"@type": "MessageCard", "@context": "https://schema.org/extensions",
                "summary": text.splitlines()[0], "text": text.replace("\n", "  \n")}
    else:
        body = {"text": text, "events": events}
    r = requests.post(url, json=body, timeout=timeout, headers=conf.get("headers") or {})
    if r.status_code >= 300:
        raise RuntimeError(f"webhook HTTP {r.status_code}")


def email_body(text: str, events: List[Dict[str, Any]]) -> str:
    """Plain-text mail: the summary, then one readable block per change."""
    out = [text, "", "Details", "======="]
    for e in sorted(events, key=lambda e: (-_SEV[e["severity"]], e["host"])):
        out += ["", f"{e['host']}  [{e['severity']}, {e['tier']} tier]", f"  {e['kind']}: {e['detail']}"]
        if e.get("issue_id"):
            out.append(f"  issue: {e['issue_id']}" + (f" (opened {e['opened']})" if e.get("opened") else ""))
        if e.get("field") and (e.get("before") is not None or e.get("after") is not None):
            out += [f"  {e['field']} before: {e.get('before')}", f"  {e['field']} after:  {e.get('after')}"]
        if e.get("reasons"):
            out += ["  why:"] + [f"    {r}" for r in e["reasons"]]
    out += ["", "--", "Sent by Clipeus watch mode. The full event log is kept on the scanning host."]
    return "\n".join(out)


_SEV_STYLE = {"critical": ("#ffffff", "#b42318"), "warning": ("#3d2a00", "#f5b83d"),
              "info": ("#344054", "#e4e7ec"), "resolved": ("#ffffff", "#067647")}


def _list_delta(before: Any, after: Any) -> str:
    """'+added  -removed' for list fields, so a changed address set reads at a glance."""
    b = {x.strip() for x in str(before or "").split(",") if x.strip() and x.strip() not in ("N/A", "None")}
    a = {x.strip() for x in str(after or "").split(",") if x.strip() and x.strip() not in ("N/A", "None")}
    parts = [f"+{x}" for x in sorted(a - b)] + [f"\u2212{x}" for x in sorted(b - a)]
    return "  ".join(parts)


def email_html(text: str, events: List[Dict[str, Any]]) -> str:
    """HTML alternative of email_body: one card per host, changes as rows, before and
    after side by side. Every value is escaped: titles, URLs and banners come from
    the scanned sites. Inline styles and tables only, which mail clients render."""
    from html import escape as h
    evs = sorted(events, key=lambda e: (-_SEV[e["severity"]], e["host"]))
    head = text.splitlines()[0] if text else "Clipeus watch"
    counts = {s: sum(1 for e in evs if e["severity"] == s) for s in ("critical", "warning", "info")}
    font = "font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif"
    mono = "font-family:SFMono-Regular,Consolas,Menlo,monospace;font-size:12px"

    def badge(sev: str) -> str:
        fg, bg = _SEV_STYLE.get(sev, _SEV_STYLE["info"])
        return (f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;background:{bg};'
                f'color:{fg};font-size:11px;font-weight:600;text-transform:uppercase">{h(sev)}</span>')

    pills = " ".join(f"{badge(s)} <span style=\"color:#475467;font-size:13px\">{n}</span>&nbsp;&nbsp;"
                     for s, n in counts.items() if n)
    out = [f'<!doctype html><html><body style="margin:0;padding:16px;background:#f2f4f7;{font};color:#101828">',
           '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
           'style="max-width:760px;margin:0 auto">',
           f'<tr><td style="padding:4px 0 12px"><div style="font-size:18px;font-weight:600">{h(head)}</div>'
           f'<div style="margin-top:6px">{pills}</div></td></tr>']
    hosts: Dict[str, List[Dict[str, Any]]] = {}
    for e in evs:
        hosts.setdefault(e["host"], []).append(e)
    for host, hev in hosts.items():
        out.append('<tr><td style="padding:0 0 12px"><table role="presentation" width="100%" cellpadding="0" '
                   'cellspacing="0" style="background:#ffffff;border:1px solid #e4e7ec;border-radius:8px">')
        out.append(f'<tr><td style="padding:12px 16px;border-bottom:1px solid #e4e7ec">'
                   f'<span style="font-size:15px;font-weight:600;word-break:break-all">{h(host)}</span>'
                   f'&nbsp; <span style="color:#667085;font-size:12px">{h(str(hev[0].get("tier")))} tier</span>'
                   f'</td></tr>')
        for e in hev:
            row = [f'<tr><td style="padding:10px 16px;border-bottom:1px solid #f2f4f7">',
                   f'{badge("resolved" if e["kind"] == "resolved" else e["severity"])} '
                   f'<span style="font-weight:600;font-size:13px">{h(e["kind"])}</span>'
                   + (f' <span style="color:#667085;font-size:12px">{h(e["issue_id"])}</span>'
                      if e.get("issue_id") else ""),
                   f'<div style="margin-top:4px;font-size:13px;color:#344054;word-break:break-word">'
                   f'{h(str(e["detail"]))}</div>']
            if e.get("field") and (e.get("before") is not None or e.get("after") is not None):
                b, a = e.get("before"), e.get("after")
                cell = f"padding:4px 8px;{mono};vertical-align:top;word-break:break-all"
                row.append('<table role="presentation" cellpadding="0" cellspacing="0" width="100%" '
                           'style="margin-top:8px;border-collapse:collapse;background:#f9fafb">'
                           f'<tr><td style="{cell};color:#667085;width:70px">before</td>'
                           f'<td style="{cell}">{h(str(b)) if not _empty(b) else "<i>(empty)</i>"}</td></tr>'
                           f'<tr><td style="{cell};color:#667085">after</td>'
                           f'<td style="{cell}">{h(str(a)) if not _empty(a) else "<i>(empty)</i>"}</td></tr>')
                if e["field"] in SET_FIELDS and PORTS_CDN not in (str(b), str(a)):
                    delta = _list_delta(b, a)
                    if delta:
                        row.append(f'<tr><td style="{cell};color:#667085">delta</td>'
                                   f'<td style="{cell}">{h(delta)}</td></tr>')
                row.append('</table>')
            if e.get("reasons"):
                head = ("score made of (earlier breakdown not recorded)"
                        if e["reasons"][0].startswith("=") else "why")
                items = "".join(
                    f'<li style="margin:2px 0;color:{"#b42318" if r[0] == "+" else "#067647" if r[0] == "-" else "#344054"}">'
                    f'{h({"+": "added: ", "-": "gone: "}.get(r[0], "") + r[2:])}</li>' for r in e["reasons"])
                row.append(f'<div style="margin-top:8px;font-size:13px;color:#667085">{h(head)}</div>'
                           f'<ul style="margin:4px 0 0 18px;padding:0;font-size:13px">{items}</ul>')
            row.append('</td></tr>')
            out.append("".join(row))
        out.append('</table></td></tr>')
    out.append('<tr><td style="padding:4px 0;color:#667085;font-size:12px">Sent by Clipeus watch mode. '
               'The full event log is kept on the scanning host.</td></tr></table></body></html>')
    return "\n".join(out)


class _VerifiedSMTPSSL(smtplib.SMTP_SSL):
    """SMTP over implicit TLS that verifies the certificate against `tls_name`
    whatever address it connects to."""
    def __init__(self, tls_name: str, **kw):
        self.tls_name = tls_name
        super().__init__(**kw)

    def _get_socket(self, host, port, timeout):
        import socket as _socket
        raw = _socket.create_connection((host, port), timeout, self.source_address)
        return self.context.wrap_socket(raw, server_hostname=self.tls_name)


def send_email(conf: Dict[str, Any], to: List[str], subject: str, text: str,
               events: List[Dict[str, Any]], timeout: float = 30, body: Optional[str] = None) -> None:
    """`body` given: sent as is, plain text only (the roll-up); else built from the events."""
    host = conf.get("smtp_host")
    if not host or not to:
        raise ValueError("email needs smtp_host and at least one recipient")
    security = conf.get("security", "starttls")
    port = int(conf.get("smtp_port") or {"ssl": 465, "starttls": 587}.get(security, 25))
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = conf.get("from") or f"clipeus@{host}"
    msg["Date"] = formatdate(localtime=True)          # RFC 5322 requires Date; filters penalise its absence
    msg["Message-ID"] = make_msgid(domain=str(msg["From"]).rsplit("@", 1)[-1].strip("> ") or None)
    msg["To"] = ", ".join(to)
    msg.set_content(body if body is not None else email_body(text, events))
    if body is None and conf.get("format", "html") != "text":   # plain text stays as the first part
        msg.add_alternative(email_html(text, events), subtype="html")
    ctx = ssl.create_default_context()
    # smtp_connect: the address to dial when it differs from the certificate's name
    # (e.g. a relay that allow-lists a VPN address). TLS is still verified against
    # smtp_host, so the certificate must name smtp_host.
    addr = conf.get("smtp_connect") or host
    if security == "ssl":
        s: smtplib.SMTP = _VerifiedSMTPSSL(host, timeout=timeout, context=ctx)
    else:
        s = smtplib.SMTP(timeout=timeout)
    s.connect(addr, port)
    s._host = host                    # smtplib verifies STARTTLS against _host
    try:
        if security == "starttls":
            s.starttls(context=ctx)
        user = conf.get("username")
        if user:                      # no username: an IP-allow-listed relay
            pw = _env_secret(conf, "password", DEFAULT_PASSWORD_ENV)
            if not pw:
                raise ValueError(f"email: login {user!r} set but environment variable "
                                 f"{conf.get('password_env') or DEFAULT_PASSWORD_ENV} is empty or unset")
            s.login(user, pw)
        s.send_message(msg)
    finally:
        try:
            s.quit()
        except Exception:
            pass


def _transient(exc: Exception) -> bool:
    """Worth retrying: SMTP 4xx (greylisting, busy), network errors, webhook 429/5xx."""
    if isinstance(exc, smtplib.SMTPResponseException):
        return 400 <= exc.smtp_code < 500
    if isinstance(exc, (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError, OSError, TimeoutError)):
        return True
    msg = str(exc)
    return "webhook HTTP 429" in msg or "webhook HTTP 5" in msg


def _deliver(send: Callable[[], None], waits: List[int], log: Callable[[str], None], what: str) -> None:
    """Call `send`; on a transient failure wait and retry (waits in seconds)."""
    for i, wait in enumerate([0] + list(waits)):
        if wait:
            log(f"[watch] {what}: retrying in {wait}s")
            time.sleep(wait)
        try:
            send()
            return
        except Exception as exc:
            if not _transient(exc) or i == len(waits):
                raise
            log(f"[watch] {what}: temporary failure ({type(exc).__name__}: {str(exc)[:80]})")


def _outbox_add(path: str, item: Dict[str, Any]) -> None:
    with locked(path):
        _outbox_add_unlocked(path, item)


def _outbox_add_unlocked(path: str, item: Dict[str, Any]) -> None:
    box = []
    if os.path.isfile(path):
        try:
            box = json.load(open(path, encoding="utf-8"))
        except ValueError:
            box = []
    box.append(item)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(box, fh, indent=1)


def flush_outbox(alerts: Dict[str, Any], log: Callable[[str], None]) -> int:
    """Re-send alerts a previous run could not deliver. Returns how many remain."""
    path = alerts.get("outbox")
    if not path or not os.path.isfile(path):
        return 0
    with locked(path):
        return _flush_outbox_unlocked(path, alerts, log)


def _flush_outbox_unlocked(path: str, alerts: Dict[str, Any], log: Callable[[str], None]) -> int:
    if not os.path.isfile(path):
        return 0
    try:
        box = json.load(open(path, encoding="utf-8"))
    except ValueError:
        box = []
    keep = []
    for item in box:
        try:
            if item["sink"] == "email":
                delayed = f"Delayed: first attempted {item['time']}\n\n"
                send_email(alerts.get("email") or {}, item["to"], item["subject"] + " (delayed)",
                           delayed + item["text"], item["events"],
                           body=(delayed + item["body"]) if item.get("body") else None)
            else:
                hook = next((h for h in alerts.get("webhooks", []) if h.get("id") == item["sink"]), None)
                if hook is None:
                    raise ValueError("webhook no longer configured")
                send_webhook(hook, f"(delayed, first attempted {item['time']})\n" + item["text"], item["events"])
            log(f"[watch] delivered delayed alert from {item['time']} via {item['sink']}")
        except Exception as exc:
            keep.append(item)
            log(f"[watch] delayed alert via {item['sink']} still undelivered ({type(exc).__name__})")
    if keep:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(keep, fh, indent=1)
    else:
        os.remove(path)
    return len(keep)


def dispatch(events: List[Dict[str, Any]], alerts: Dict[str, Any], log: Callable[[str], None],
             label: str = "") -> int:
    """Log every event; send webhooks and email when an event reaches min_severity.
    Transient failures are retried (alerts.retry_waits, default 60 and 180 s); what
    still fails goes to the outbox and is re-sent at the start of the next run.
    Returns the number of failed sinks (a failed sink never stops the others)."""
    failed = 0
    waits = [int(w) for w in alerts.get("retry_waits", [60, 180])]
    stamp = _iso(_now())
    log_path = alerts.get("log")
    if log_path and events:
        with open(log_path, "a", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps({"time": stamp, **e}, ensure_ascii=False) + "\n")
    floor = _SEV.get(alerts.get("min_severity", "warning"), 1)
    loud = [e for e in events if _SEV[e["severity"]] >= floor]
    if not loud:
        return _send_resolved(events, alerts, log, label, waits, stamp)
    text = summary_text(loud, label)
    for hook in alerts.get("webhooks", []):
        try:
            _deliver(lambda: send_webhook(hook, text, loud), waits, log, f"webhook {hook.get('id')}")
            log(f"[watch] webhook sent ({hook.get('format', 'generic')})")
        except Exception as exc:
            failed += 1
            log(f"[watch] webhook FAILED: {type(exc).__name__}: {exc}")
            if alerts.get("outbox"):
                _outbox_add(alerts["outbox"], {"time": stamp, "sink": hook.get("id"), "text": text,
                                               "events": loud})
    email = alerts.get("email") or {}
    if email.get("to"):
        worst = max((e["severity"] for e in loud), key=lambda s: _SEV[s])
        subject = f"{email.get('subject_prefix', '[Clipeus watch]')} {worst}: {len(loud)} change(s)"
        try:
            _deliver(lambda: send_email(email, list(email["to"]), subject, text, loud), waits, log, "email")
            log(f"[watch] email sent to {len(email['to'])} recipient(s)")
        except Exception as exc:
            failed += 1
            log(f"[watch] email FAILED: {type(exc).__name__}: {exc}")
            if alerts.get("outbox"):
                _outbox_add(alerts["outbox"], {"time": stamp, "sink": "email", "to": list(email["to"]),
                                               "subject": subject, "text": text, "events": loud})
    return failed + _send_resolved(events, alerts, log, label, waits, stamp)


def _send_resolved(events: List[Dict[str, Any]], alerts: Dict[str, Any], log: Callable[[str], None],
                   label: str, waits: List[int], stamp: str) -> int:
    """One RESOLVED mail closing the issues earlier alerts opened (alerts.email.resolved,
    default on). Returns 1 when it could not be delivered (queued in the outbox)."""
    done = [e for e in events if e["kind"] == "resolved"]
    email = alerts.get("email") or {}
    if not done or not email.get("to") or not email.get("resolved", True):
        return 0
    text = "\n".join([f"Clipeus watch{(' ' + label) if label else ''}: {len(done)} issue(s) resolved"]
                     + [f"[resolved] {e['host']}: {e['detail']} [{e['issue_id']}, opened {e['opened']}]"
                        for e in sorted(done, key=lambda e: e["host"])])
    subject = f"{email.get('subject_prefix', '[Clipeus watch]')} RESOLVED: {len(done)} issue(s)"
    try:
        _deliver(lambda: send_email(email, list(email["to"]), subject, text, done), waits, log, "email")
        log(f"[watch] resolved mail sent ({len(done)} issue(s))")
        return 0
    except Exception as exc:
        log(f"[watch] resolved mail FAILED: {type(exc).__name__}: {exc}")
        if alerts.get("outbox"):
            _outbox_add(alerts["outbox"], {"time": stamp, "sink": "email", "to": list(email["to"]),
                                           "subject": subject, "text": text, "events": done})
        return 1


def merge_alert_config(cfg_alerts: Dict[str, Any], args: Any, state_path: str) -> Dict[str, Any]:
    """Config file 'alerts' block, with CLI flags added on top."""
    a = json.loads(json.dumps(cfg_alerts or {}))
    if not isinstance(a, dict):
        raise ValueError("'alerts' must be an object")
    a.setdefault("webhooks", [])
    if not isinstance(a["webhooks"], list):
        raise ValueError("'alerts.webhooks' must be a list")
    for w in a["webhooks"]:
        if not isinstance(w, dict) or "url" in w or not w.get("url_env"):
            raise ValueError("alerts.webhooks entries must be objects with url_env (the name of an "
                             "environment variable holding the URL); a webhook URL is a secret and "
                             "is not read from the config file")
    for env in getattr(args, "alert_webhook_env", None) or []:
        a["webhooks"].append({"url_env": env})
    for i, w in enumerate(a["webhooks"]):
        w.setdefault("id", f"webhook-{i + 1}")
    email = a.get("email") or {}
    if not isinstance(email, dict):
        raise ValueError("'alerts.email' must be an object")
    if "password" in email:
        raise ValueError("alerts.email.password is not read from the config file: put the password "
                         f"in an environment variable ({DEFAULT_PASSWORD_ENV} by default, or the name "
                         "given in password_env)")
    for k, v in (("smtp_host", getattr(args, "alert_smtp_host", None)),
                 ("smtp_port", getattr(args, "alert_smtp_port", None)),
                 ("security", getattr(args, "alert_smtp_security", None)),
                 ("username", getattr(args, "alert_smtp_user", None)),
                 ("from", getattr(args, "alert_email_from", None))):
        if v:
            email[k] = v
    to = list(email.get("to") or [])
    to += list(getattr(args, "alert_email", None) or [])
    if to:
        email["to"] = sorted(set(to))
    a["email"] = email
    if getattr(args, "alert_log", None):
        a["log"] = args.alert_log
    a.setdefault("log", state_path + ".alerts.log")
    a.setdefault("outbox", state_path + ".outbox.json")
    if getattr(args, "alert_min_severity", None):
        a["min_severity"] = args.alert_min_severity
    if a.get("min_severity", "warning") not in _SEV:
        raise ValueError(f"alerts.min_severity must be one of {', '.join(SEVERITIES)}")
    return a


# ---------------------------------------------------------------- run

def audit_with_deadline(hosts: List[str], audit_host: Callable[[str], Any], workers: int,
                        host_timeout: int) -> Tuple[List[Tuple[str, Any]], List[str]]:
    """Audit hosts in parallel; a host still running after `host_timeout` seconds is
    abandoned (a tarpit can drip bytes under every per-request timeout). Returns
    (finished results, timed-out hosts). Abandoned threads are left behind; the
    caller must end the process without waiting for them."""
    started: Dict[str, float] = {}

    def one(h: str):
        started[h] = time.monotonic()
        return audit_host(h)
    ex = ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts) or 1)))
    futs = {ex.submit(one, h): h for h in hosts}
    results: List[Tuple[str, Any]] = []
    timed_out: List[str] = []
    pending = set(futs)
    while pending:
        done = {f for f in pending if f.done()}
        for f in done:
            try:
                results.append((futs[f], f.result()))
            except Exception as exc:
                results.append((futs[f], {"error": f"{type(exc).__name__}: {exc}"}))
        pending -= done
        now = time.monotonic()
        for f in list(pending):
            h = futs[f]
            if h in started and now - started[h] > host_timeout:
                timed_out.append(h)
                pending.discard(f)
        if pending:
            time.sleep(0.5)
    ex.shutdown(wait=False, cancel_futures=True)
    return results, timed_out


def run(args: Any, alerts_cfg: Dict[str, Any], log: Callable[[str], None],
        audit_host: Callable[[str], Any], elevated_exposure: int = 40, keep_days: int = 7,
        workers: int = 8, host_timeout: int = 300) -> int:
    """One watch cycle. Returns the process exit code: 0 quiet, 4 alerts raised,
    5 a sink failed (alerts may not have been delivered)."""
    state_path = args.watch_state or os.path.join(
        os.path.dirname(os.path.abspath(args.watch[0])) if args.watch else ".", "clipeus-watch.json")
    alerts = merge_alert_config(alerts_cfg, args, state_path)
    if getattr(args, "alert_test", False):
        ev = [{"host": "example.com", "tier": "high", "severity": "critical", "kind": "test",
               "detail": "Clipeus watch test alert: every configured sink should receive this",
               "field": "", "before": None, "after": None}]
        failed = dispatch(ev, {**alerts, "min_severity": "info", "retry_waits": [], "outbox": ""}, log, "test")
        log(f"[watch] test alert sent; {failed} sink(s) failed; log -> {alerts['log']}")
        return 5 if failed else 0

    left = flush_outbox(alerts, log)
    want = {"high": ("high",), "elevated": ("elevated",), "all": ("high", "elevated")}[args.watch_tiers]
    # Short lock: seed and pick the due hosts, then let go while auditing, so a long
    # elevated run never holds up the high tier. Results are merged into a fresh read.
    with locked(state_path):
        st = load_state(state_path)
        seed_events: List[Dict[str, Any]] = []
        if args.watch:
            added, refreshed = seed_from_baselines(st, args.watch, elevated_exposure, seed_events)
            log(f"[watch] baseline: +{added} hosts, {refreshed} refreshed, {len(seed_events)} finding(s) "
                f"-> {state_path}")
            save_state(state_path, st)
        if not st["hosts"]:
            log("[watch] nothing to watch: no host in the baseline is high or elevated")
            save_state(state_path, st)
            return 0
        due = sorted(h for h, v in st["hosts"].items() if v.get("tier") in want)
    log(f"[watch] checking {len(due)} host(s), tiers {','.join(want)} "
        f"({sum(1 for v in st['hosts'].values() if v.get('tier') == 'high')} high, "
        f"{sum(1 for v in st['hosts'].values() if v.get('tier') == 'elevated')} elevated watched)")

    events: List[Dict[str, Any]] = list(seed_events)
    now = _now()
    results, timed_out = audit_with_deadline(due, audit_host, workers, host_timeout)
    with locked(state_path):
        st = load_state(state_path)      # another run may have saved while we audited
        retired = _merge_results(st, results, timed_out, events, log, now, elevated_exposure,
                                 keep_days, host_timeout,
                                 floor=_SEV.get(alerts.get("min_severity", "warning"), 1))
        st["last_run"] = {"at": _iso(now), "tiers": list(want), "checked": len(due), "events": len(events)}
        save_state(state_path, st)

    for e in sorted(events, key=lambda e: (-_SEV[e["severity"]], e["host"])):
        log(f"[watch] [{e['severity']}] {e['host']} ({e['tier']}): {e['kind']} — {e['detail']}"
            + (f" — why: {'; '.join(e['reasons'])}" if e.get("reasons") else ""))
    failed = dispatch(events, alerts, log, ",".join(want))
    floor = _SEV.get(alerts.get("min_severity", "warning"), 1)
    loud = sum(1 for e in events if _SEV[e["severity"]] >= floor)
    log(f"[watch] done: {len(events)} change(s), {loud} alerted, {len(retired)} retired; "
        f"log -> {alerts['log']}")
    if failed or left:
        return 5
    return 4 if loud else 0


def _merge_results(st: Dict[str, Any], results: List[Tuple[str, Any]], timed_out: List[str],
                   events: List[Dict[str, Any]], log: Callable[[str], None], now: datetime,
                   elevated_exposure: int, keep_days: int, host_timeout: int, floor: int = 1) -> List[str]:
    """Fold one run's audit results into the state (under the state lock). Each host is
    compared with the newest snapshot, so a host another run checked meanwhile is not
    alerted twice; a host removed meanwhile is skipped. Tracks open issues: an alert that
    reaches `floor` opens one per host, and it is resolved when the host no longer meets a
    watch tier or its takeover/dangling risk clears. Returns the hosts retired."""
    adopt_open_issues(st, now)
    for host in timed_out:
        entry = st["hosts"].get(host)
        if entry is None:
            continue
        entry["timeouts"] = int(entry.get("timeouts", 0)) + 1
        log(f"[watch] {host}: no result within {host_timeout}s (slow or tarpitted); state kept, "
            f"{entry['timeouts']} timeout(s) in a row")
        if entry["timeouts"] == 3:
            events.append({"host": host, "tier": entry.get("tier"), "severity": "info",
                           "kind": "repeated-timeout",
                           "detail": f"no result within {host_timeout}s on 3 runs in a row "
                                     "(slow, filtered or tarpitted); nothing compared",
                           "field": "", "before": None, "after": None})
    for host, rec in results:
        entry = st["hosts"].get(host)
        if entry is None:
            continue
        entry["timeouts"] = 0
        if rec is None or rec.get("error"):
            log(f"[watch] {host}: audit error ({(rec or {}).get('error', 'none returned')}); state kept")
            continue
        new = snapshot(rec)
        if hold_dead(entry, new):
            log(f"[watch] {host}: looks {new.get('disposition')} after answering last run; "
                "last state kept until the next run confirms")
            entry["last_checked"] = _iso(now)
            continue
        for f in hold_empty(entry, new):
            log(f"[watch] {host}: {f} came back empty; last value kept until the next run confirms")
        took = adopt_fixed_fields(entry, new)
        if took:
            log(f"[watch] {host}: adopted {','.join(took)} without comparing (snapshot from before 26.12.4)")
        old_tier = entry.get("tier")
        first = len(events)
        events += compare(host, old_tier, entry.get("snapshot", {}), new)
        t = tier_of(rec, elevated_exposure)
        if entry.get("open") and (t is None or any(e["kind"] == "risk-cleared" for e in events[first:])):
            _resolve_issue(st, host, entry, now, _now_words(new), old_tier or "", events)
        if t:
            entry["tier"], entry["cleared_at"] = t, ""
            if t != old_tier:
                events.append({"host": host, "tier": t, "severity": "warning" if t == "high" else "info",
                               "kind": "tier-changed", "detail": f"tier {old_tier} -> {t}",
                               "field": "tier", "before": old_tier, "after": t})
        else:
            cleared = _parse(entry.get("cleared_at", "")) or now
            entry["cleared_at"] = _iso(cleared)
            entry["tier"] = "elevated" if now - cleared < timedelta(days=keep_days) else "retired"
        entry["snapshot"], entry["last_checked"] = new, _iso(now)
    retired = [h for h, v in st["hosts"].items() if v.get("tier") == "retired"]
    for h in retired:
        entry = st["hosts"].pop(h)
        _resolve_issue(st, h, entry, now, "left the watch list", "retired", events)
        _log_closed(st, now, {"id": "", "host": h, "opened": entry.get("since", ""), "resolved": _iso(now),
                              "status": "retired", "issue": "", "last": "",
                              "reason": f"no watch criteria met for {keep_days} days"})
        events.append({"host": h, "tier": "retired", "severity": "info", "kind": "retired",
                       "detail": f"no longer watched: no watch criteria met for {keep_days} days",
                       "field": "", "before": None, "after": None})
    for e in events:
        entry = st["hosts"].get(e["host"])
        if entry is not None and _SEV.get(e["severity"], 0) >= floor and e["kind"] not in CLOSING_KINDS:
            e["issue_id"] = _open_issue(entry, e, now)
    return retired


# ---------------------------------------------------------------- open issues and roll-up
# An alert opens an issue for its host (one per host at a time, with a stable id that every
# later alert, the RESOLVED mail and each roll-up repeat), so a reader of the mailbox (a
# person or an agent) can pair what was raised with what was fixed.
CLOSING_KINDS = ("resolved", "retired", "risk-cleared", "record-removed")
CLOSED_LOG_DAYS = 90
OPEN_ISSUES_VERSION = 1


def issue_id(host: str, since: str) -> str:
    return "CLP-" + hashlib.sha256(f"{host}|{since}".encode()).hexdigest()[:6]


def _open_issue(entry: Dict[str, Any], e: Dict[str, Any], now: datetime) -> str:
    op = entry.get("open")
    if not op:
        op = entry["open"] = {"id": issue_id(e["host"], _iso(now)), "since": _iso(now), "first_kind": e["kind"]}
    op.update({"kind": e["kind"], "detail": str(e["detail"])[:300], "severity": e["severity"], "last": _iso(now)})
    return op["id"]


def _now_words(new: Dict[str, Any]) -> str:
    if new.get("dns_status") == "NXDOMAIN" and new.get("dangling_status") not in ("Yes", "Possibly"):
        return "the name no longer exists in DNS"
    return (f"now {new.get('disposition', 'N/A')}, dangling {new.get('dangling_class', 'N/A')}, "
            f"takeover {new.get('takeover_outcome', 'N/A')}")


def _log_closed(st: Dict[str, Any], now: datetime, row: Dict[str, Any]) -> None:
    cutoff = now - timedelta(days=CLOSED_LOG_DAYS)
    st["closed_log"] = [r for r in st.get("closed_log", []) if (_parse(r.get("resolved", "")) or now) >= cutoff]
    st["closed_log"].append(row)


def _resolve_issue(st: Dict[str, Any], host: str, entry: Dict[str, Any], now: datetime, reason: str,
                   tier: str, events: List[Dict[str, Any]]) -> None:
    op = entry.pop("open", None)
    if not op:
        return
    events.append({"host": host, "tier": tier, "severity": "info", "kind": "resolved",
                   "detail": f"{op.get('first_kind')} cleared: {reason}", "issue_id": op["id"],
                   "opened": op["since"][:10], "field": "", "before": None, "after": None})
    _log_closed(st, now, {"id": op["id"], "host": host, "opened": op["since"], "resolved": _iso(now),
                          "status": "resolved", "issue": op.get("first_kind", ""), "last": op.get("kind", ""),
                          "reason": reason})


def adopt_open_issues(st: Dict[str, Any], now: datetime) -> int:
    """Once per state file: open an issue for each host earlier versions would have alerted
    on (high tier; elevated and dangling, except orphan-risk, which is never mailed), so a
    fix made after the upgrade still gets its RESOLVED mail. Returns the issues opened."""
    if int(st.get("open_v", 0)) >= OPEN_ISSUES_VERSION:
        return 0
    n = 0
    for host, entry in st["hosts"].items():
        snap = entry.get("snapshot", {})
        dangling = snap.get("dangling_status") in ("Yes", "Possibly") and snap.get("dangling_class") != "orphan-risk"
        if entry.get("open") or not (entry.get("tier") == "high" or (entry.get("tier") == "elevated" and dangling)):
            continue
        since = entry.get("since") or _iso(now)
        entry["open"] = {"id": issue_id(host, since), "since": since, "first_kind": f"watched-{entry['tier']}",
                         "kind": f"watched-{entry['tier']}", "severity": "warning", "last": _iso(now),
                         "detail": f"takeover {snap.get('takeover_outcome', 'N/A')}, "
                                   f"dangling {snap.get('dangling_class', 'N/A')}"}
        n += 1
    st["open_v"] = OPEN_ISSUES_VERSION
    return n


def _cell(v: Any) -> str:
    return str(v if v not in (None, "") else "-").replace("|", "/").replace("\n", " ")


def rollup_text(st: Dict[str, Any], now: datetime, label: str = "") -> str:
    """The roll-up: every open issue, what was opened, resolved and retired since the last
    roll-up, and the same as a pipe-separated table for a program to read."""
    since = _parse(st.get("last_rollup", ""))
    after = lambda ts: since is None or (_parse(ts or "") or now) > since   # noqa: E731
    open_ = sorted(((h, e) for h, e in st["hosts"].items() if e.get("open")),
                   key=lambda he: ({"high": 0}.get(he[1].get("tier"), 1), he[1]["open"]["since"], he[0]))
    closed = sorted((r for r in st.get("closed_log", []) if after(r.get("resolved"))),
                    key=lambda r: (r["status"], r["resolved"], r["host"]))
    resolved = [r for r in closed if r["status"] == "resolved"]
    retired = [r for r in closed if r["status"] == "retired"]
    new = [he for he in open_ if after(he[1]["open"]["since"])]
    tiers = {t: sum(1 for e in st["hosts"].values() if e.get("tier") == t) for t in ("high", "elevated")}
    period = f"since {since.strftime('%Y-%m-%d %H:%M')} UTC" if since else "(first roll-up)"
    out = [f"Clipeus watch roll-up{(' ' + label) if label else ''}: {len(open_)} open issue(s), "
           f"{len(new)} new, {len(resolved)} resolved {period}",
           f"Watched: {tiers['high']} high, {tiers['elevated']} elevated host(s). Generated "
           f"{now.strftime('%Y-%m-%d %H:%M')} UTC.",
           "A host not listed under Open has no open issue. Issue ids match the alert and RESOLVED mails.",
           "", f"Open ({len(open_)})", "----"]
    for h, e in open_:
        op = e["open"]
        out += [f"{op['id']}  {h}  [{e.get('tier')}]  open since {op['since'][:10]}"
                + ("  NEW" if after(op["since"]) else ""),
                f"    latest: {op.get('kind')} — {op.get('detail')}"]
    out += ["", f"Resolved {period} ({len(resolved)})", "--------"]
    out += [f"{r['id']}  {r['host']}  resolved {r['resolved'][:10]} (opened {r['opened'][:10]}): {r['reason']}"
            for r in resolved] or ["(none)"]
    out += ["", f"Retired from watch {period} ({len(retired)})", "------------------"]
    out += [f"{r['host']}  retired {r['resolved'][:10]}" for r in retired] or ["(none)"]
    out += ["", "BEGIN CLIPEUS ROLLUP TABLE", "issue_id|host|status|tier|opened|resolved|issue"]
    for h, e in open_:
        op = e["open"]
        out.append("|".join(_cell(x) for x in (op["id"], h, "new" if after(op["since"]) else "open", e.get("tier"),
                                                op["since"][:10], "", f"{op.get('kind')}: {op.get('detail')}")))
    for r in closed:
        out.append("|".join(_cell(x) for x in (r["id"], r["host"], r["status"], "", r["opened"][:10],
                                                r["resolved"][:10], r.get("reason"))))
    out += ["END CLIPEUS ROLLUP TABLE", "", "--", "Sent by Clipeus watch mode (weekly roll-up)."]
    return "\n".join(out)


def rollup(args: Any, alerts_cfg: Dict[str, Any], log: Callable[[str], None]) -> int:
    """Send the roll-up for --watch-state. 0 sent (or switched off), 5 not delivered."""
    if not args.watch_state:
        raise ValueError("--watch-rollup needs --watch-state")
    alerts = merge_alert_config(alerts_cfg, args, args.watch_state)
    email = alerts.get("email") or {}
    if alerts.get("rollup", True) is False or not email.get("to"):
        log("[watch] roll-up: switched off (alerts.rollup false) or no email recipients")
        return 0
    now = _now()
    with locked(args.watch_state):
        st = load_state(args.watch_state)
        if adopt_open_issues(st, now):
            save_state(args.watch_state, st)
        body = rollup_text(st, now, getattr(args, "rollup_label", "") or "")
    first = body.splitlines()[0]
    subject = f"{email.get('subject_prefix', '[Clipeus watch]')} Weekly roll-up {now.strftime('%G-W%V')}: " \
              f"{first.split(': ', 1)[1].split(' resolved')[0]} resolved"
    try:
        _deliver(lambda: send_email(email, list(email["to"]), subject, first, [], body=body),
                 [int(w) for w in alerts.get("retry_waits", [60, 180])], log, "roll-up")
    except Exception as exc:
        log(f"[watch] roll-up FAILED: {type(exc).__name__}: {exc}")
        if alerts.get("outbox"):
            _outbox_add(alerts["outbox"], {"time": _iso(now), "sink": "email", "to": list(email["to"]),
                                           "subject": subject, "text": first, "events": [], "body": body})
        return 5
    with locked(args.watch_state):
        st = load_state(args.watch_state)
        st["last_rollup"] = _iso(now)
        save_state(args.watch_state, st)
    log(f"[watch] roll-up sent: {first}")
    return 0
