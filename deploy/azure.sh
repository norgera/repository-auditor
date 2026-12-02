#!/bin/sh
# Deploy Repository Auditor to Azure Container Apps (Azure for Students works). Run after `az login`.
#
#   ./deploy/azure.sh up              registry, images (built locally, needs Docker), both registries, S1 to S5
#   ./deploy/azure.sh status          list apps, print the VS Code setting and the smoke-test command
#   ./deploy/azure.sh add s6          demo: add a scanner at runtime (s1..s6, or registry-a/registry-b)
#   ./deploy/azure.sh remove s3       demo: remove a scanner (SIGTERM, so it deregisters itself)
#   ./deploy/azure.sh remove registry-a   demo: kill the primary registry; the extension fails over to B
#   ./deploy/azure.sh update          after a code change: rebuild both images and roll every app onto them
#   ./deploy/azure.sh token           copy the registration token (for the System view's demo controls)
#   ./deploy/azure.sh down            delete everything (the whole resource group)
set -eu
cd "$(dirname "$0")/.."
RG=${AZ_GROUP:-repo-auditor}
LOCATION=${AZ_LOCATION:-northcentralus}
ENV=ra-env
TAG=${TAG:-}

app_name() {
  case "$1" in
    s1) echo ra-s1-dyff ;; s2) echo ra-s2-gitleaks ;; s3) echo ra-s3-trivy ;;
    s4) echo ra-s4-zizmor ;; s5) echo ra-s5-osv ;; s6) echo ra-s6-test ;;
    registry-a) echo ra-registry-a ;; registry-b) echo ra-registry-b ;;
    *) echo "unknown service $1" >&2; exit 1 ;;
  esac
}

acr_name() { echo "ra$(az account show --query id -o tsv | shasum | cut -c1-10)"; }
# Newest pushed tag, so `add` after an `update` starts the current code.
latest_tag() { az acr repository show-tags -n "$(acr_name)" --repository ra-scanner --orderby time_desc --top 1 -o tsv 2>/dev/null; }
domain() { az containerapp env show -n "$ENV" -g "$RG" --query properties.defaultDomain -o tsv; }
url_of() { echo "https://$1.$(domain)"; }

# The shared registration token lives as a secret in each app; read it back from whichever registry exists.
token() {
  for r in ra-registry-b ra-registry-a; do
    t=$(az containerapp secret show -n "$r" -g "$RG" --secret-name regtoken --query value -o tsv 2>/dev/null) && [ -n "$t" ] && { echo "$t"; return; }
  done
  python3 -c 'import secrets; print(secrets.token_hex(24))'
}

# Built on this machine (Azure for Students blocks ACR cloud builds), for Azure's linux/amd64, then pushed.
build() {
  acr=$(acr_name)
  az acr login -n "$acr" -o none
  docker buildx build --platform linux/amd64 -f deploy/Dockerfile.registry -t "$acr.azurecr.io/ra-registry:$TAG" --push .
  docker buildx build --platform linux/amd64 -f deploy/Dockerfile.scanner -t "$acr.azurecr.io/ra-scanner:$TAG" --push .
}

create() {
  svc=$1; name=$(app_name "$svc"); acr=$(acr_name); tok=$(token); TAG=${TAG:-$(latest_tag)}; TAG=${TAG:-v1}
  pw=$(az acr credential show -n "$acr" --query 'passwords[0].value' -o tsv)
  case "$svc" in
    registry-*)
      letter=$(echo "${svc#registry-}" | tr a-z A-Z)
      image="$acr.azurecr.io/ra-registry:$TAG"; size="--cpu 0.25 --memory 0.5Gi"
      set -- REGISTRY_NAME="$letter" ;;
    *)
      image="$acr.azurecr.io/ra-scanner:$TAG"; size="--cpu 0.5 --memory 1Gi"
      set -- SCANNER="$svc" PUBLIC_URL="$(url_of "$name")" \
        REGISTRY_URLS="$(url_of ra-registry-a),$(url_of ra-registry-b)" ;;
  esac
  echo "starting $name"
  # shellcheck disable=SC2086
  az containerapp create -n "$name" -g "$RG" --environment "$ENV" --image "$image" \
    --registry-server "$acr.azurecr.io" --registry-username "$acr" --registry-password "$pw" \
    --ingress external --target-port 8080 --min-replicas 1 --max-replicas 1 $size \
    --secrets regtoken="$tok" --env-vars "$@" REGISTRY_TOKEN=secretref:regtoken -o none
  echo "  $(url_of "$name")"
}

status() {
  az containerapp list -g "$RG" --query '[].{name:name, state:properties.runningStatus, url:properties.configuration.ingress.fqdn}' -o table
  echo
  echo "VS Code settings.json:"
  echo "  \"repositoryAuditor.registries\": [\"$(url_of ra-registry-a)\", \"$(url_of ra-registry-b)\"]"
  echo
  echo "Check:  python3 deploy/smoke_test.py $(url_of ra-registry-a) $(url_of ra-registry-b)"
}

case "${1:-}" in
  up)
    az extension add --name containerapp --upgrade -y -o none 2>/dev/null || true
    for p in Microsoft.App Microsoft.ContainerRegistry Microsoft.OperationalInsights; do az provider register -n $p --wait -o none; done
    az group create -n "$RG" -l "$LOCATION" -o none
    acr=$(acr_name)
    az acr show -n "$acr" -o none 2>/dev/null || az acr create -n "$acr" -g "$RG" --sku Basic --admin-enabled true -o none
    echo "building images locally and pushing (a few minutes; needs Docker running)"
    TAG=${TAG:-v1}; build
    az containerapp env show -n "$ENV" -g "$RG" -o none 2>/dev/null || az containerapp env create -n "$ENV" -g "$RG" -l "$LOCATION" --logs-destination none -o none
    for s in registry-a registry-b s1 s2 s3 s4 s5; do
      az containerapp show -n "$(app_name $s)" -g "$RG" -o none 2>/dev/null || create "$s"
    done
    status ;;
  status) status ;;
  urls) echo "$(url_of ra-registry-a) $(url_of ra-registry-b)" ;;
  token)
    if command -v pbcopy >/dev/null; then token | tr -d '\n' | pbcopy; echo "token copied to the clipboard: paste it when the System view asks"
    else token; fi ;;
  build) TAG=${TAG:-v1}; build ;;
  update)
    TAG=$(date +%Y%m%d%H%M); acr=$(acr_name)
    echo "building $TAG"
    build
    for app in $(az containerapp list -g "$RG" --query '[].name' -o tsv); do
      case "$app" in ra-registry-*) img=ra-registry ;; *) img=ra-scanner ;; esac
      echo "rolling $app onto $img:$TAG"
      az containerapp update -n "$app" -g "$RG" --image "$acr.azurecr.io/$img:$TAG" -o none \
        || { echo "  retrying $app"; sleep 5; az containerapp update -n "$app" -g "$RG" --image "$acr.azurecr.io/$img:$TAG" -o none; }
    done
    status ;;
  add) create "${2:?usage: add s1..s6 or registry-a/registry-b}" ;;
  remove) az containerapp delete -n "$(app_name "${2:?usage: remove s1..s6 or registry-a/registry-b}")" -g "$RG" -y -o none; echo "removed $2" ;;
  down) az group delete -n "$RG" -y --no-wait; echo "deleting resource group $RG" ;;
  *) sed -n 2,11p "$0"; exit 1 ;;
esac
