# CLAUDE.md — operating Clipeus

Guidance for Claude / agents working in this repo. Read before changing or running anything.

## What this is
Clipeus is an **external attack-surface audit & subdomain-enumeration toolkit**. Given apex domains or hosts it produces a per-host security record (DNS, TLS/cert, mail authentication, HTTP/content, hosting, subdomain-takeover posture). Entry point: `clipeus.py` (or the `./clipeus` wrapper, or `clipeus` after `pip install -e .`).

## The intended workflow (three stages — assume all three)
1. **Enumerate** (breadth, a *mix* of tools — never one source): `recon/enum-bulk.sh -i apexes.txt -o out/enum` runs subfinder (~30 passive sources incl. CT) + a dedicated crt.sh pass + optional amass/assetfinder + dnsx validation, chunked/parallel, each source skipped if absent.
2. **Audit**: build targets from the apexes plus the *raw* enumeration output (non-resolving names are the takeover candidates): `cat apexes.txt out/enum/subdomains.txt.all | sort -u > out/targets.txt`, then `clipeus --input out/targets.txt --output out/audit.jsonl --format jsonl --raw-dir out/evidence`. Resolvers come from the shared lookup; only pass `--resolvers FILE` to override.
3. **Analyse** (human or AI/Claude CLI): read the JSONL. It is **raw and not pre-scored for you** — it records observed facts plus the tool's own `risk_score` as *one column*. Re-derive severity independently; do **not** inherit `risk_score` as truth. Verify any takeover/critical by hand (`dig`/`openssl`) before reporting it. Use the evidence columns rather than verdicts alone: `takeover_outcome` / `takeover_evidence` / `takeover_binding_protected`, `ns_parent` / `ns_resolution` / `ns_registration`, `rdap_result` (a failed lookup is not "unregistered"), `dangling_class`, `resource_takeover` / `resource_stale` (page scripts, styles and iframes someone else could serve), `mx_dangling`, `dmarc_rua_risk`, `cname_domain_lapsed`, `cert_defects`, `port_services` (`?` = port guess, not a confirmed service), `managed_by` (network location is not management), `risk_confidence`, and `checks` (`not_run` is not "nothing found"). Each run writes `<output>.manifest.json`; cite counts with their unit (hostnames vs distinct IPs/certificates/sites) and reconcile populations with its `input.inventory` and `run` counts. Record findings confirmed by hand in an `--overrides` file (with evidence and date), not only in the report.

## Running it
- `clipeus --help` — all flags. `clipeus --version` → CalVer. `clipeus --selftest` — internal checks (run this after any code change; it must print `ALL PASS`).
- `clipeus --show-config` — prints the effective merged configuration as JSON (use for introspection before a run).
- Pipeline: `subfinder -dL scope.txt -silent | clipeus --input - --output - --format jsonl | jq ...`; `--emit <artifact> --emit-file -` streams one artifact type; `--ingest nuclei.jsonl --ingest httpx.json` folds external results back in.
- Big lists: chunk via `recon/enum-bulk.sh`, don't run one giant `subfinder -dL`.
- **Check enumeration coverage.** If `crt-failed.txt` exists in the enum output dir (or `<out>.failed` from `crtsh-enum.py`), crt.sh failed for those apexes: an empty result is a coverage gap, not "no subdomains". Re-run them (`recon/crtsh-enum.py --input crt-failed.txt ...`) before drawing conclusions. Very large apexes (thousands of certificates) are the usual casualties; a suspiciously small subdomain count for a big brand domain is the tell. When crt.sh's web API is rate-limiting or truncating, use its database instead: `enum-bulk.sh --crtsh-db`, `crtsh-enum.py --source db`, or `clipeus --ct-source db` (one connection; be gentle with the shared service).

## Watch mode
`clipeus --watch out/audit.jsonl --watch-state out/watch.json --watch-tiers high|elevated` re-audits only the higher-risk hosts and alerts on change (log always; webhook/email per config). Secrets (SMTP password, webhook URLs) come only from the environment — never write them into a config file or the repo. Use `--alert-test` to check sinks. Exit codes: 0 quiet, 4 alerts, 5 delivery problem. See README "Watch mode".

## Configuration (policy lives OUTSIDE the code)
Precedence, highest first: **CLI flags** → **brand/engagement config** (`--config` / `$CLIPEUS_CONFIG` / `brand.json` beside `clipeus.py` / `~/.config/clipeus/brand.json`) → **tuning file** (`$CLIPEUS_TUNING` / `clipeus.tuning.json` / `~/.config/clipeus/tuning.json`) → **in-code defaults** (always runs standalone). Examples to copy: `brand.example.json`, `clipeus.tuning.example.json`.

## DNS integrity (important)
Resolve with **unfiltered** resolvers only — default is Cloudflare + Google (`1.1.1.1/1.0.0.1/8.8.8.8/8.8.4.4`). Never use a filtering/NXDOMAIN-rewriting resolver: it masks the dangling-delegation and takeover conditions the audit exists to find.
DNS is **one configuration item for every tool**: all Python tools call `brand_config.effective_resolvers()` and the shell scripts call `python3 brand_config.py --resolvers` (passed to `dnsx -r`). Precedence: `--resolvers FILE` / `$CLIPEUS_RESOLVERS` > `brand.json` `resolvers` > tuning `dns_servers` > default. Never hardcode a resolver list in a script; never let `dnsx` fall back to its built-in list.

## Versioning
Single source of truth: `__version__` in `clipeus.py` (CalVer `YY.MM.patch`). The banner, `--version`, User-Agent strings, and `pyproject.toml` (dynamic `attr = "clipeus.__version__"`) all read it. **To bump: change that one line, then re-tag** (`git tag -a vYY.MM.patch`). Don't hardcode a version anywhere else.

## Guardrails (do not violate)
- **Never commit** `brand.json` or `clipeus.tuning.json` (real engagement policy; gitignored). Only the `*.example.json` files are tracked.
- **Keep the code brand-neutral**: no client names, real client domains, personal paths (`/home/...`), or emails in code, comments, examples, or test fixtures. Use `example.com` and generic strings.
- **Authorized use only**: scan only targets the user owns or has explicit written permission to assess. The audit stage is *active* (HTTP/TLS connections, a top-ports scan by default, AXFR attempts) — never add targets on your own initiative (e.g. third-party hosts discovered in results, CDNs, providers), and if scope is unclear, ask before running. The resource check is the one exception by design: it requests only the exact URLs an audited page makes a browser load (resources at takeover-class providers, and iframe documents), never audits those hosts; `--no-resources` turns it off. Enumeration here is passive; don't add intrusive/exploitation behaviour by default.
- **Outputs are confidential**: audit results (`*.jsonl`, `*.csv`, `evidence/`) stay local and gitignored — never push them or upload to shared/public hosting.
- Before any commit, run `clipeus --selftest` and scan the diff for the above leaks.

## Layout
```
clipeus.py                     entrypoint; __version__ lives here
brand_config.py  classify.py   support modules
crtsh_db.py                    crt.sh PostgreSQL client (--ct-source db)
watch.py                       watch mode: tiers, change detection, alert sinks
thirdparty.py                  page resources (scripts/styles/iframes), MX and DMARC-destination judgement
brand.example.json             example engagement policy (copy -> brand.json)
clipeus.tuning.example.json    example operational tuning (copy -> clipeus.tuning.json)
clipeus.platforms.json         end-of-life / non-enterprise rules behind the platform_risk column (review `_as_of` regularly)
clipeus                        venv-aware launcher
pyproject.toml  requirements.txt
recon/                         enum-bulk.sh + crtsh/nsec3/wildcard/posture/dns-exists/censys-ip-names/dangling-sweep helpers
```
