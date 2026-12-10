#!/usr/bin/env python3
"""dangling-sweep.py — a cheap, DNS-only pass over every known name to find new danglers.

Watch mode re-checks only the hosts it already holds; the full audit that finds new risk
runs rarely. This sweep fills the gap between full audits: it asks DNS only (no HTTP, no
TLS, no port scan; nothing connects to the hosts themselves) and applies the same
judgement as the full audit: a CNAME whose target is gone, a delegation to nameservers
that do not exist, a parent referral to a nonexistent nameserver, a nameserver or CNAME
domain that is not registered.

It writes the names that dangle now and are not already watched. Feed those to a normal
`clipeus` audit and pass that audit to watch with `--watch`: the full audit confirms the
verdict (a one-off DNS failure does not), and watch alerts what is new.

Usage:
  dangling-sweep.py --input names.txt --candidates new.txt [--watch-state state.json]
                    [--jsonl verdicts.jsonl] [--workers 32] [--max-candidates 500]
Exit codes: 0 done, 3 more candidates than --max-candidates (likely a resolver problem;
nothing written to --candidates).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), ".."))
import brand_config  # noqa: E402
import clipeus as C  # noqa: E402

DANGLING = ("Yes", "Possibly")


def verdict(name: str, use_whois: bool) -> dict:
    """The DNS half of a full audit's dangling/takeover judgement for one name."""
    rec = C.AuditRecord(domain=name)
    try:
        bits = C.get_dns_audit(name, rec)
        status, detail, cls = C.detect_dangling(name, bits["chain"], bits["ns"], bits["has_resolution"],
                                                rec.dns_status, bits["zone_ns"])
        ns_ev = C.delegation_evidence(name, bits["ns"], bits["zone"], bits["zone_ns"],
                                      bits["has_resolution"], rec.dns_status, use_whois=use_whois)
        status, detail, cls = C.parent_ns_dangling(status, detail, cls, ns_ev)
        if cls == "ok":
            # DNS alone cannot tell idle from live: record it as live; the audit decides.
            orphan = C.orphan_risk(name, bits["chain"], idle=False)
            if orphan:
                (status, detail), cls = orphan, "orphan-risk"
        lapsed = (C.lapsed_cname_domain(name, bits["chain"], use_whois=use_whois)
                  if cls == "dangling-cname" else "")
        risk, rdetail = C.detect_takeover(bits["chain"], "")
        tk = C.assess_takeover(name, bits["chain"], risk, rdetail, ns_ev, lapsed=lapsed,
                               dead_ns=C.dead_delegation_ns(cls, status, detail, ns_ev))
    except Exception as exc:          # one bad name never stops the sweep
        return {"domain": name, "error": f"{type(exc).__name__}: {exc}"[:200]}
    return {"domain": name, "dns_status": rec.dns_status, "cname": rec.cname,
            "dangling_status": status, "dangling_class": cls, "dangling_detail": detail,
            "takeover_risk": tk["risk"], "takeover_outcome": tk["outcome"]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", required=True, help="known names, one per line")
    ap.add_argument("--candidates", required=True, help="write names that dangle and are not watched here")
    ap.add_argument("--watch-state", help="watch state file; names it already holds are skipped")
    ap.add_argument("--jsonl", help="also write every name's DNS verdict here")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--max-candidates", type=int, default=500,
                    help="refuse to write more candidates than this (a resolver outage looks like mass dangling)")
    ap.add_argument("--no-whois", action="store_true", help="RDAP only for registration lookups")
    ap.add_argument("--resolvers", help="resolver file (default: the shared Clipeus lookup)")
    a = ap.parse_args()

    C.RESOLVER.nameservers = brand_config.resolvers_or_exit(a.resolvers)
    with open(a.input, encoding="utf-8") as fh:
        names = sorted({n.strip().lower().rstrip(".") for n in fh if n.strip() and not n.startswith("#")})
    watched = set()
    if a.watch_state and os.path.exists(a.watch_state):
        with open(a.watch_state, encoding="utf-8") as fh:
            watched = set(json.load(fh).get("hosts", {}))

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        results = list(ex.map(lambda n: verdict(n, not a.no_whois), names))
    errors = [r for r in results if "error" in r]
    dangling = [r for r in results if r.get("dangling_status") in DANGLING or r.get("takeover_risk") in DANGLING]
    new = sorted(r["domain"] for r in dangling if r["domain"] not in watched)

    if a.jsonl:
        with open(a.jsonl, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(r, sort_keys=True) + "\n" for r in results)
    print(f"[sweep] {len(names)} names in {time.time() - t0:.0f}s: {len(dangling)} dangling, "
          f"{len(dangling) - len(new)} already watched, {len(new)} new candidate(s), {len(errors)} error(s)",
          file=sys.stderr)
    if len(new) > a.max_candidates:
        print(f"[sweep] {len(new)} candidates > --max-candidates {a.max_candidates}: not written "
              f"(check the resolvers)", file=sys.stderr)
        return 3
    with open(a.candidates, "w", encoding="utf-8") as fh:
        fh.writelines(f"{n}\n" for n in new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
