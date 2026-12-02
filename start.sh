#!/usr/bin/env bash
# One-command setup and run for Repository Auditor (CS4471A Group 4).
#
#   ./start.sh            check prerequisites, install the extension, create the sample project,
#                         start both registries and all five scanners here, and open VS Code
#   ./start.sh --azure    use our Azure deployment, looked up with the Azure CLI (deployer's machine, needs `az login`)
#   ./start.sh --cloud <registry A URL> <registry B URL>
#                         use a running deployment by its URLs (anyone; no Azure account needed)
#   ./start.sh --yes      install missing scanning tools without asking (Homebrew, macOS)
#
# Press Ctrl+C to stop the local services.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(pwd)
DEMO="$ROOT/demo-project"
VSIX="$ROOT/dist/repository-auditor-0.1.0.vsix"
MODE=local; ASSUME_YES=0; A=""; B=""
while [ $# -gt 0 ]; do
  case "$1" in
    --azure) MODE=azure ;;
    --cloud) MODE=cloud; A=${2:-}; B=${3:-}; [ -n "$B" ] || { echo "usage: ./start.sh --cloud <registry A URL> <registry B URL>"; exit 1; }; shift 2 ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help) sed -n 2,11p "$0"; exit 0 ;;
    *) echo "unknown option $1"; exit 1 ;;
  esac
  shift
done

bold=$(tput bold 2>/dev/null || true); normal=$(tput sgr0 2>/dev/null || true)
step() { echo; echo "${bold}==> $*${normal}"; }
ok() { echo "    ok: $*"; }
warn() { echo "    note: $*"; }
die() { echo "    error: $*"; exit 1; }

# ---------------------------------------------------------------- 1. prerequisites
step "Checking prerequisites"
case "$(uname -s)" in Darwin|Linux) ok "$(uname -s)" ;; *) die "this script is for macOS and Linux; on Windows run: powershell -ExecutionPolicy Bypass -File .\\start.ps1" ;; esac
command -v python3 >/dev/null || die "python3 is not installed (3.10 or later)"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10 or later is needed (found $(python3 --version))"
ok "$(python3 --version)"
command -v git >/dev/null || die "git is not installed"
CODE=$(command -v code || true)
[ -z "$CODE" ] && [ -x "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" ] && CODE="/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"
# RA_CODE_ARGS (extra 'code' flags, e.g. a throwaway profile) and RA_NO_OPEN=1 are for automated testing
read -r -a CODE_ARGS <<<"${RA_CODE_ARGS:-}"
open_vscode() { [ -n "$CODE" ] && [ -z "${RA_NO_OPEN:-}" ] && "$CODE" "${CODE_ARGS[@]}" "$DEMO"; return 0; }
[ -n "$CODE" ] && ok "VS Code: $("$CODE" --version | head -1)" || warn "VS Code's 'code' command was not found: install VS Code, then run 'Shell Command: Install code command in PATH'"

if [ "$MODE" = local ]; then
  MISSING=""
  for t in dyff gitleaks trivy zizmor osv-scanner; do command -v "$t" >/dev/null || MISSING="$MISSING $t"; done
  if [ -z "$MISSING" ]; then
    ok "scanning tools: dyff, gitleaks, trivy, zizmor, osv-scanner"
  elif command -v brew >/dev/null; then
    REPLY=n
    if [ "$ASSUME_YES" = 1 ]; then REPLY=y
    elif [ -t 0 ]; then read -r -p "    Missing scanning tools:$MISSING. Install them with Homebrew now? [Y/n] " REPLY; REPLY=${REPLY:-y}; fi
    if [[ "$REPLY" =~ ^[Yy] ]]; then brew install $MISSING || warn "Homebrew could not install everything"; else warn "not installed:$MISSING (those scanners will report status error)"; fi
  else
    warn "missing:$MISSING. Install them from each tool's releases page; those scanners report status error until then"
  fi
elif [ "$MODE" = azure ]; then
  command -v az >/dev/null || die "the Azure CLI is not installed (brew install azure-cli)"
  az account show >/dev/null 2>&1 || die "not signed in to Azure: run 'az login' first"
  ok "Azure: $(az account show --query name -o tsv)"
fi

# ---------------------------------------------------------------- 2. extension
step "Installing the VS Code extension"
if [ ! -f "$VSIX" ]; then
  command -v npm >/dev/null || die "dist/repository-auditor-0.1.0.vsix is missing and Node.js is not installed to build it"
  echo "    building it from source (one-time)"
  (cd extension && npm install --silent && npm run --silent compile \
    && npx --yes -p node@20 -p @vscode/vsce@2.32.0 -- vsce package --skip-license --allow-missing-repository -o "$VSIX" >/dev/null) || die "extension build failed"
fi
if [ -n "$CODE" ]; then
  "$CODE" "${CODE_ARGS[@]}" --install-extension "$VSIX" --force >/dev/null 2>&1 && ok "Repository Auditor extension installed" || warn "could not install $VSIX automatically: install it from the Extensions view (... > Install from VSIX)"
fi

# ---------------------------------------------------------------- 3. sample project
step "Preparing the sample project"
if [ ! -d "$DEMO/.git" ]; then
  mkdir -p "$DEMO"
  cp demo/sample_project/make_demo.py demo/sample_project/README.md "$DEMO/"
  cp demo/sample_project/gitignore.txt "$DEMO/.gitignore"
  (cd "$DEMO" && python3 make_demo.py >/dev/null && git init -q && git add -A && git reset -q config/.env \
    && git -c user.name=demo -c user.email=demo@example.invalid commit -qm "Sample project with planted issues") || die "could not create the sample project"
  ok "created demo-project/ (planted problems for every scanner; secrets are random fakes)"
else
  ok "demo-project/ already exists (delete it to start fresh)"
fi

write_settings() {
  mkdir -p "$DEMO/.vscode"
  cat > "$DEMO/.vscode/settings.json" <<JSON
{
  "repositoryAuditor.registries": ["$1", "$2"],
  "repositoryAuditor.customProfile": { "failAt": "high", "requiredKeys": ["service.tls.enabled", "service.replicas"] }
}
JSON
}

# ---------------------------------------------------------------- 4. services
if [ "$MODE" = azure ] || [ "$MODE" = cloud ]; then
  if [ "$MODE" = azure ]; then
    step "Using the Azure deployment"
    read -r A B <<<"$(./deploy/azure.sh urls 2>/dev/null)"
    [ -n "${B:-}" ] || die "no Azure deployment found: run ./deploy/azure.sh up first"
  else
    step "Using the deployment at the given URLs"
    A=${A%/}; B=${B%/}
  fi
  write_settings "$A" "$B"
  ok "Registry A: $A"; ok "Registry B: $B"
  python3 deploy/smoke_test.py "$A" "$B" | tail -1 | sed 's/^/    /'
  if [ "$MODE" = azure ]; then
    ./deploy/azure.sh token >/dev/null 2>&1 && ok "registration token copied to the clipboard (paste it when the System view asks)"
  else
    ok "scanning works without a token; the System view's buttons ask for the registration token from whoever deployed it"
  fi
  open_vscode
  echo; echo "${bold}Ready.${normal} In VS Code: trust the folder if asked, then open the Repository Auditor sidebar (shield icon)."
  exit 0
fi

step "Starting both registries and five scanners"
for p in 8701 8702 8711 8712 8713 8714 8715; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then die "port $p is already in use: stop the earlier run first"; fi
done
export REGISTRY_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(12))') PYTHONDONTWRITEBYTECODE=1
LOG="$ROOT/.services.log"; : > "$LOG"
PIDS=()
cleanup() { trap - INT TERM EXIT; echo; echo "Stopping services..."; kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; echo "Stopped."; exit 0; }
trap cleanup INT TERM EXIT
env REGISTRY_NAME=A PORT=8701 python3 -m registry_service.app >>"$LOG" 2>&1 & PIDS+=($!)
env REGISTRY_NAME=B PORT=8702 python3 -m registry_service.app >>"$LOG" 2>&1 & PIDS+=($!)
sleep 1
for s in s1 s2 s3 s4 s5; do python3 -m scanners.run "$s" >>"$LOG" 2>&1 & PIDS+=($!); done
A=http://127.0.0.1:8701; B=http://127.0.0.1:8702
write_settings "$A" "$B"
echo "    checking every scanner end to end..."
python3 deploy/smoke_test.py "$A" "$B" 2>&1 | grep -E "^(ok|FAIL)|ALL|FAILED" | sed 's/^/    /'
open_vscode

cat <<INFO

${bold}Ready.${normal} VS Code is opening the sample project.
  1. If VS Code asks, click "Yes, I trust the authors" (the extension is disabled in Restricted Mode).
  2. Click the shield icon (Repository Auditor) in the left bar.
  3. Try "Audit repository (all scanners)", then "System view" for the failover and crash scenarios.
     Token for the System view: ${bold}$REGISTRY_TOKEN${normal}
  Expected results for every case: demo-project/README.md   Service logs: .services.log

Press Ctrl+C here to stop the services.
INFO
wait
