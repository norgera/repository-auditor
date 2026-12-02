# Repository Auditor (CS4471A Group 4)

A VS Code extension that discovers five scanner microservices through a pair of registries.

**To install and run it, see [RUN_GUIDE.md](RUN_GUIDE.md).**

| Folder | Purpose |
|---|---|
| `contracts/` | JSON schemas for service metadata and scan responses |
| `registry_service/` | Registry: registration, leases, search, health |
| `scanner_kit/` | Shared scanner code: registration agent, input guard, sandbox, redaction |
| `scanners/` | S1 dyff, S2 Gitleaks, S3 Trivy, S4 zizmor, S5 OSV-Scanner, S6 test service |
| `extension/` | TypeScript VS Code extension (the service consumer) |
| `demo/` | Automated demo, VS Code host test, sample-project generator |
| `deploy/` | Dockerfiles, `azure.sh`, `run_local.sh`, `smoke_test.py` |

The backend uses only the Python standard library (3.10 or later).

## Run

Install the scanners you want to use. Without one, its service still registers and returns status `error`.

    brew install dyff gitleaks trivy zizmor osv-scanner

    python3 -m unittest discover -s tests     # backend tests
    python3 demo/run_demo.py                  # scenarios D1 to D6, about 40 s
    (cd extension && npm install && npm test) # extension logic against real registries
    python3 demo/host_test.py                 # extension inside VS Code
    python3 demo/real_scan_test.py            # real tools on synthetic files (S5 contacts osv.dev)

One command for everything: `./start.sh` (Windows: `start.ps1`). `./deploy/run_local.sh` starts only the services.

### Using the cloud deployment instead of local services

| Who | Command | Needs |
|---|---|---|
| Anyone (for example a TA) | `./start.sh --cloud <registry A URL> <registry B URL>` (Windows: `.\start.ps1 -Cloud <A URL>,<B URL>`) | Only the two registry URLs, which the deployer shares |
| Whoever deployed it | `./start.sh --azure` (Windows: `.\start.ps1 -Azure`) | `az login` to the Azure account that runs it; looks up the URLs and copies the registration token |

Both point the sample project at the cloud registries, check every scanner, and open VS Code; no local services
start. Scanning and live updates need no token. The System view's control buttons do: the deployer gets it with
`./deploy/azure.sh token` and shares it only if others should be able to stop and crash the services. The URLs work
for as long as the deployment runs (`./deploy/azure.sh down` removes it; a new `up` gives new URLs).

Extension: `dist/repository-auditor-0.1.0.vsix` installs with `code --install-extension <file>`. To rebuild it:
`cd extension && npm install && npm run compile && npx --yes -p node@20 -p @vscode/vsce@2.32.0 -- vsce package --skip-license --allow-missing-repository -o ../dist/repository-auditor-0.1.0.vsix`

Manual run, each in its own terminal from this folder, with the same `REGISTRY_TOKEN` exported in all of them:

    REGISTRY_NAME=A PORT=8701 python3 -m registry_service.app
    REGISTRY_NAME=B PORT=8702 python3 -m registry_service.app
    python3 -m scanners.run s1                # repeat for s2 to s5, and s6

Then open `extension/` in VS Code and press F5.

## System view (live services and demo controls)

Sidebar → **System view** (or the command *Repository Auditor: Open System View*) shows the extension, both
registries and every scanner, refreshed every second, with a log of the events each registry publishes. Its buttons
stage the presentation scenarios on the real services:

| Button | Effect | Expected |
|---|---|---|
| Registry: Take down / Restore | the registry rejects every request (simulated outage) and closes event streams | extension fails over to B; returns to A when restored; scanners re-register |
| Scanner: Stop | clean shutdown: deregisters from both registries | `deregistered` event, gone at once |
| Scanner: Crash | stops renewing without deregistering | still listed until its lease lapses (≤15 s), then `expired` |
| Scanner: Start | registers again | `registered` event, appears at once |
| Both registries down | | sidebar keeps the last list, marked out of date |

The buttons call control endpoints protected by the registration token: `POST /admin/outage {"down": bool}` on a
registry and `POST /admin/{stop,crash,start}` on a scanner (`GET /admin/state` is read-only and open). The first click
asks for the token; on Azure, `./deploy/azure.sh token` copies it to the clipboard. Adding a brand-new scanner
deployment (`./deploy/azure.sh add s6`) shows up in the view on its own.

## Publish/subscribe

Each registry publishes every inventory change on an event bus: `registered` (a scanner joined), `deregistered`
(it shut down cleanly) and `expired` (its lease lapsed, for example after a crash). Consumers subscribe with
`GET /v1/events`, a server-sent event stream that opens with a `snapshot` of the catalog and sends a heartbeat every 15 s.

The extension subscribes to the primary registry and refreshes the sidebar as soon as an event arrives (measured at
about 5 ms locally), shown as "Live updates from Registry A". If the stream drops it reconnects with the same
failover as searches: backup next, then back to the primary once it answers again. Polling remains as a fallback:
every 3 s with no stream, every 15 s while events flow. A subscriber that stops reading is dropped rather than
slowing the registry; it reconnects and receives a fresh snapshot.

## Settings

`LEASE_TTL` (15), `SWEEP_INTERVAL` (2), `RENEW_INTERVAL` (5), `RETRY_INTERVAL` (3), `SCAN_TIME_LIMIT` (20), `HOST`, `PORT`, `PUBLIC_URL`, `REGISTRY_URLS`, `SCANNER`, `KEEPALIVE_INTERVAL` (off).

## Containers (local)

    ./deploy/local_containers.sh                 # builds both images, runs 2 registries and S1 to S5
    python3 deploy/smoke_test.py http://127.0.0.1:8701 http://127.0.0.1:8702
    ./deploy/local_containers.sh down

`deploy/Dockerfile.registry` runs either registry. `deploy/Dockerfile.scanner` is one image with all five tools; `SCANNER` (`s1` to `s6`) picks the scanner.

## Cloud: Azure Container Apps

Each registry and scanner is its own container app with a public HTTPS URL. Both images are built locally with Docker for linux/amd64 and pushed to Azure Container Registry (Azure for Students blocks ACR cloud builds). IBM Cloud was the course default, but account verification failed; Render's free tier (0.1 CPU) was too slow for Trivy to start within the 20 s scan limit, and Hugging Face now charges for Docker Spaces.

    brew install azure-cli && az login               # Azure for Students needs no credit card
    ./deploy/azure.sh up                             # images, registry-a, registry-b, S1 to S5
    ./deploy/azure.sh status                         # prints the repositoryAuditor.registries setting
    python3 deploy/smoke_test.py <registry-a URL> <registry-b URL>
    ./deploy/azure.sh add s6                         # add a scanner at runtime
    ./deploy/azure.sh remove s3                      # remove one (it deregisters on SIGTERM); add s3 restores it
    ./deploy/azure.sh remove registry-a              # failover demo; add registry-a restores it
    ./deploy/azure.sh down                           # delete everything

Every app runs exactly one replica: registries keep their inventory in memory, and scanners must stay up to renew their leases. The registration token is a Container Apps secret. `KEEPALIVE_INTERVAL` is for hosts that sleep idle services and is not needed here.
