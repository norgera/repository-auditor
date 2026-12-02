"""(Re)creates the demo files. Fake secrets are random each run, so nothing real is ever stored.

    python3 make_demo.py            # write all demo files
    python3 make_demo.py --large    # also write a 6 MB file to trigger too_large on S2
"""
import json
import secrets
import string
import sys
from pathlib import Path

R = Path(__file__).parent
rand = lambda n, a=string.ascii_letters + string.digits: "".join(secrets.choice(a) for _ in range(n))


def w(path, text):
    p = R / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")


# S1 dyff: baseline vs target release config
w("release/config.base.yaml", """service:
  name: checkout
  replicas: 3
  image: registry.example.com/checkout:1.4.2
  resources:
    cpu: 500m
    memory: 512Mi
  tls:
    enabled: true
featureFlags:
  newCheckout: false
""")
w("release/config.target.yaml", """service:
  name: checkout
  replicas: 1
  image: registry.example.com/checkout:1.5.0
  resources:
    cpu: 500m
  tls:
    enabled: false
featureFlags:
  newCheckout: true
  betaPricing: true
""")
w("release/config.target-safe.yaml", """service:
  name: checkout
  replicas: 3
  image: registry.example.com/checkout:1.4.3
  resources:
    cpu: 500m
    memory: 512Mi
  tls:
    enabled: true
featureFlags:
  newCheckout: false
""")

# S2 Gitleaks: planted fake credentials (random, not real)
w("config/.env", f"""APP_ENV=production
GITHUB_TOKEN=ghp_{rand(36)}
DATABASE_URL=postgres://app@db.internal:5432/app
""")
w("src/payments.js", f"""// Payment client
const STRIPE_KEY = "sk_live_{rand(24)}";
module.exports = {{ charge: (amount) => fetch("https://api.example.com/charge", {{ headers: {{ Authorization: STRIPE_KEY }} }}) }};
""")
w("config/app.env.example", "APP_ENV=development\nGITHUB_TOKEN=\nDATABASE_URL=postgres://localhost:5432/app\n")
w("src/util.js", "module.exports = { add: (a, b) => a + b };\n")

# S3 Trivy: Dockerfiles
w("Dockerfile", """FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
ADD . /app
WORKDIR /app
EXPOSE 22
CMD ["./start.sh"]
""")
w("docker/Dockerfile.hardened", """FROM python:3.13-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
RUN useradd --create-home app
WORKDIR /app
COPY --chown=app . /app
USER app
HEALTHCHECK CMD python -c "print('ok')"
CMD ["python", "main.py"]
""")

# S4 zizmor: GitHub Actions workflows
w(".github/workflows/ci.yml", """name: ci
on:
  pull_request_target:
  issues:
    types: [opened]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "New issue ${{ github.event.issue.title }}"
      - run: npm ci && npm test
""")
w(".github/workflows/release.yml", """name: release
on:
  push:
    tags: ["v*"]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - run: make release
""")

w(".github/workflows/broken.yml", """name: broken
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Status: ok"
""")  # invalid YAML on purpose (unquoted ': ' inside a plain scalar)

# S5 OSV-Scanner: dependency manifests
w("requirements.txt", "django==1.11.0\nrequests==2.19.0\npyyaml==5.1\n")
w("web/package-lock.json", json.dumps({
    "name": "web", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
    "packages": {
        "": {"name": "web", "version": "1.0.0", "dependencies": {"lodash": "4.17.15", "minimist": "1.2.0"}},
        "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
        "node_modules/minimist": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.0.tgz"},
    }}, indent=2) + "\n")
w("tools/requirements.txt", "six==1.17.0\nclick==8.2.1\n")

# Edge cases
w("notes/README-ops.txt", "Plain text. Trivy does not recognize this, so S3 reports unsupported.\n")
if "--large" in sys.argv:
    w("big/large.log", ("x" * 1023 + "\n") * 6 * 1024)
print("demo files written")
