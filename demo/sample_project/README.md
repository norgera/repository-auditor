# Repository Auditor demo repo

A fake project with known problems planted for every scanner, plus a clean counterpart for each, so every
verdict can be shown. All secrets are random fakes made by `make_demo.py`. **Never push this repo to GitHub**
(push protection would also block it). Run `python3 make_demo.py` to regenerate the files at any time.

`start.sh` in the repository-auditor folder generates this project and points `.vscode/settings.json` at the
registries it starts (or at Azure with `--azure`). The settings also set the custom profile's required keys.

## Whole-repository audit

Click **Audit repository (all scanners)** at the top of the sidebar. Expected under **staging**: Release blocked,
4 of 4 scans block (S2 2 high; S3 2 high, 2 medium, 2 low; S4 3 high, 2 medium; S5 9 critical, 21 high, 26 medium, 4 low),
73 findings in total. S1 compares two chosen files, so it runs from its own panel.

**Fixing a finding:** in the S2 results, click *Preview adding env files to .gitignore*, then **Apply** in the
Refactor Preview panel at the bottom. Rescan: S2 drops to 1 finding. `config/.env` is no longer shipped, because repository
scans cover only files git would commit. The Stripe key in `src/payments.js` stays: it is in source code, so the only
fix is removing it. (If a `.env` file was already committed, the extension warns that `.gitignore` alone does not help.)
`git checkout .gitignore` resets the demo.

Each scanner panel also has **Scan repository** (all matching files) and **Select files…** (a chosen subset).

## Expected results per file (verified against the Azure deployment, Dec 2)

Verdicts use the **staging** profile (blocks at high or above) unless noted.

| Scanner | Select | Status | Findings | Verdict |
|---|---|---|---|---|
| S1 Configuration Drift | baseline `release/config.base.yaml`, target `release/config.target.yaml`, profile **custom** | complete | 6: 2 high (`service.replicas`, `service.tls.enabled` are required keys), 4 info | Blocked |
| S1 | baseline `release/config.base.yaml`, target `release/config.target-safe.yaml`, profile **custom** | complete | 1 info (image tag) | Ready |
| S2 Secret Exposure | `config/.env`, `src/payments.js` | complete | 2 high: github-pat (`config/.env` line 2), stripe-access-token (`src/payments.js` line 2); secret values never returned | Blocked |
| S2 | `config/app.env.example`, `src/util.js` | complete | 0 | Ready |
| S3 Container Security | `Dockerfile` | complete | 6: 2 high (root user, ...), 2 medium (`:latest`, port 22), 2 low | Blocked |
| S3 | `docker/Dockerfile.hardened` | complete | 0 | Ready |
| S3 | `notes/README-ops.txt` | unsupported | 0 | Incomplete (never "ready") |
| S4 CI/CD Pipeline | `.github/workflows/ci.yml` | complete | 5: 3 high (dangerous-triggers, template-injection, unpinned-uses), 2 medium | Blocked |
| S4 | `.github/workflows/release.yml` | complete | 0 | Ready |
| S4 | `.github/workflows/broken.yml` (invalid YAML) | error | 0 | Incomplete |
| S5 Dependency Vulnerability | `requirements.txt`, `web/package-lock.json` | complete | 60: 9 critical, 21 high, 26 medium, 4 low | Blocked |
| S5 | `tools/requirements.txt` | complete | 0 | Ready |

Try the same S5 or S3 scan under **development** (blocks only at critical) and **production** (blocks at medium)
to show the verdict changing while the scan result stays the same.

`python3 make_demo.py --large` adds `big/large.log` (6 MB): selecting it for S2 returns **too_large**.

## Architecture scenarios

Open **System view** from the sidebar (first click asks for the token: `start.sh` prints it; on Azure, `./deploy/azure.sh token`
copies it). Use its buttons: take a registry down and restore it, stop / crash / start a
scanner. Each step shows in the diagram, the event log and the sidebar. On Azure, `./deploy/azure.sh add s6` (a real new deployment) appears
on its own. `python3 deploy/smoke_test.py <registry A URL> <registry B URL>` checks every scanner end to end.
