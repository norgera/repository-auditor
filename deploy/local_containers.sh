#!/bin/sh
# Run the whole system in containers on this machine, as the cloud will. ./deploy/local_containers.sh [down]
set -e
cd "$(dirname "$0")/.."
NAMES="ra-registry-a ra-registry-b ra-s1 ra-s2 ra-s3 ra-s4 ra-s5"
docker rm -f $NAMES >/dev/null 2>&1 || true
[ "$1" = down ] && exit 0
docker build -q -f deploy/Dockerfile.registry -t ra-registry . >/dev/null
docker build -q -f deploy/Dockerfile.scanner -t ra-scanner . >/dev/null
TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
REGS=http://host.docker.internal:8701,http://host.docker.internal:8702
docker run -d --name ra-registry-a -p 8701:8080 -e REGISTRY_NAME=A -e REGISTRY_TOKEN=$TOKEN ra-registry >/dev/null
docker run -d --name ra-registry-b -p 8702:8080 -e REGISTRY_NAME=B -e REGISTRY_TOKEN=$TOKEN ra-registry >/dev/null
for n in 1 2 3 4 5; do
  docker run -d --name ra-s$n -p 871$n:8080 -e REGISTRY_TOKEN=$TOKEN -e REGISTRY_URLS=$REGS \
    -e PUBLIC_URL=http://127.0.0.1:871$n -e SCANNER=s$n ra-scanner >/dev/null
done
echo "running. registries: http://127.0.0.1:8701 http://127.0.0.1:8702"
