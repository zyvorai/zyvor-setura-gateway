#!/usr/bin/env bash
# Start a disposable K3s in docker and write ~/.kube/config. Usage: k3s.sh [tag]
set -eu
tag=${1:-v1.35.6-k3s1}
docker run --privileged --name setura-k3s -d -p 127.0.0.1:6443:6443 "rancher/k3s:$tag" server --disable=traefik
mkdir -p ~/.kube
for _ in $(seq 1 90); do
  if docker cp setura-k3s:/etc/rancher/k3s/k3s.yaml ~/.kube/config 2>/dev/null && [ -n "$(kubectl get nodes -o name 2>/dev/null)" ]; then break; fi
  sleep 2
done
kubectl wait --for=condition=Ready node --all --timeout=180s
