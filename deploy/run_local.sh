#!/bin/sh
# Start the whole system on this machine: registries A and B, scanners S1 to S5 (add s6 as an argument for the test
# scanner). Ctrl+C stops everything; scanners deregister on the way out.
#   ./deploy/run_local.sh            or   ./deploy/run_local.sh s6
set -eu
cd "$(dirname "$0")/.."
export REGISTRY_TOKEN="${REGISTRY_TOKEN:-$(python3 -c 'import secrets; print(secrets.token_hex(16))')}"
export PYTHONDONTWRITEBYTECODE=1
PIDS=""
start() { "$@" & PIDS="$PIDS $!"; }
stop() { trap - INT TERM; echo; echo "stopping..."; kill $PIDS 2>/dev/null || true; wait 2>/dev/null; echo "stopped"; exit 0; }
trap stop INT TERM

for tool in dyff gitleaks trivy zizmor osv-scanner; do
  command -v "$tool" >/dev/null || echo "note: $tool is not installed; its scanner will register but report status error"
done
start env REGISTRY_NAME=A PORT=8701 python3 -m registry_service.app
start env REGISTRY_NAME=B PORT=8702 python3 -m registry_service.app
sleep 1
for s in s1 s2 s3 s4 s5 "$@"; do start python3 -m scanners.run "$s"; done
sleep 2
cat <<INFO

Running. Registries: http://127.0.0.1:8701 (A, primary) and http://127.0.0.1:8702 (B, backup)
Registration token for the System view's demo controls: $REGISTRY_TOKEN
VS Code setting: "repositoryAuditor.registries": ["http://127.0.0.1:8701", "http://127.0.0.1:8702"]
Check:  python3 deploy/smoke_test.py http://127.0.0.1:8701 http://127.0.0.1:8702
Press Ctrl+C to stop.
INFO
wait
