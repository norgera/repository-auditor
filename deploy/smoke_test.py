"""End-to-end check of a running deployment, local containers or IBM Cloud.

    python3 deploy/smoke_test.py https://registry-a... https://registry-b...

Finds every scanner through the registries (as the extension does), then runs one
real scan per scanner with synthetic files. Nothing secret is sent: the token is random.
"""
import base64
import json
import secrets
import string
import sys
import time
import urllib.request

FAKE = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
WF = b"""name: one
on:
  issues:
    types: [opened]
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.issue.title }}"
"""
CASES = {
    "s1": ([("base.yaml", b"spec:\n  replicas: 2\n"), ("target.yaml", b"spec:\n  replicas: 5\n")],
           {"baseline": "base.yaml", "target": "target.yaml", "requiredKeys": ["spec.replicas"]}),
    "s2": ([("config/.env", f"GITHUB_TOKEN={FAKE}\n".encode())], {}),
    "s3": ([("Dockerfile", b"FROM ubuntu:latest\nRUN apt-get update\nADD . /app\n")], {}),
    "s4": ([(".github/workflows/one.yml", WF)], {}),
    "s5": ([("requirements.txt", b"django==1.11.0\n")], {}),
}


def get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def main():
    registries = [u.rstrip("/") for u in sys.argv[1:]]
    if not registries:
        sys.exit(__doc__)
    for reg in registries:
        print(f"{reg}/health -> {get(reg + '/health')}")
    deadline, services = time.monotonic() + 60, {}
    while time.monotonic() < deadline:
        services = {s["id"]: s for s in get(registries[0] + "/v1/services")["services"]}
        if set(CASES) <= set(services):
            break
        time.sleep(3)
    print(f"registered: {sorted(services)}")
    failed = [sid for sid in CASES if sid not in services]
    for sid, (files, options) in CASES.items():
        if sid not in services:
            print(f"FAIL {sid}: not registered")
            continue
        body = json.dumps({"files": [{"path": p, "content": base64.b64encode(c).decode()} for p, c in files], "options": options}).encode()
        start = time.monotonic()
        req = urllib.request.Request(services[sid]["url"] + "/scan", data=body, method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            out = json.load(r)
        ok = out["status"] == "complete" and out["findings"] and FAKE not in json.dumps(out)
        print(f"{'ok  ' if ok else 'FAIL'} {sid} {services[sid]['url']} status={out['status']} findings={len(out['findings'])} "
              f"tool={out.get('toolVersion')} {time.monotonic() - start:.1f}s {out.get('message', '')}")
        if not ok:
            failed.append(sid)
    print("ALL SCANNERS OK" if not failed else f"FAILED: {failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
