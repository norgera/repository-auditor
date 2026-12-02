# Repository Auditor (CS4471A Group 4)

A VS Code extension that discovers five scanner microservices through a pair of registries.

| Folder | Purpose |
|---|---|
| `contracts/` | JSON schemas for service metadata and scan responses |
| `registry_service/` | Registry: registration, leases, search, health |
| `scanner_kit/` | Shared scanner code: registration agent, input guard, sandbox, redaction |
| `scanners/` | S1 dyff, S2 Gitleaks, S3 Trivy, S4 zizmor, S5 OSV-Scanner, S6 test service |
| `extension/` | TypeScript VS Code extension (the service consumer) |
| `demo/` | Automated demo and VS Code host test |

The backend uses only the Python standard library (3.10 or later).

## Run

Install the scanners you want to use. Without one, its service still registers and returns status `error`.

    brew install dyff gitleaks trivy zizmor osv-scanner

    python3 -m unittest discover -s tests     # backend tests
    python3 demo/run_demo.py                  # scenarios D1 to D6, about 40 s
    (cd extension && npm install && npm test) # extension logic against real registries
    python3 demo/host_test.py                 # extension inside VS Code
    python3 demo/real_scan_test.py            # real tools on synthetic files (S5 contacts osv.dev)

Manual run, each in its own terminal from this folder, with the same `REGISTRY_TOKEN` exported in all of them:

    REGISTRY_NAME=A PORT=8701 python3 -m registry_service.app
    REGISTRY_NAME=B PORT=8702 python3 -m registry_service.app
    python3 -m scanners.run s1                # repeat for s2 to s5, and s6

Then open `extension/` in VS Code and press F5.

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
