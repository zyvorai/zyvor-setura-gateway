#!/usr/bin/env bash
# Repeat backend rolling restarts under load against a gateway built from this checkout,
# on a disposable K3s (container setura-k3s). Usage: backend-rollout.sh REPLICAS ROUNDS
set -euo pipefail
replicas=$1; rounds=$2
repo=ghcr.io/zyvorai/zyvor-setura-gateway
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml >/dev/null
kubectl wait --for=condition=Established crd/gateways.gateway.networking.k8s.io --timeout=60s
docker build -q -t $repo:main-build --build-arg VERSION=main .
docker save $repo:main-build | docker exec -i setura-k3s ctr -n k8s.io images import - >/dev/null
helm install setura packaging/helm/setura --set replicas="$replicas" --set service.type=NodePort --set image.tag=main-build --wait --timeout 3m
kubectl create namespace shop
kubectl -n shop apply -f - <<Y
apiVersion: apps/v1
kind: Deployment
metadata: {name: orders}
spec:
  replicas: 2
  selector: {matchLabels: {app: orders}}
  template:
    metadata: {labels: {app: orders}}
    spec:
      containers:
      - name: echo
        image: $repo:main-build
        args: ["echo", "--name", "orders", "--listen", "0.0.0.0:8080"]
        readinessProbe: {httpGet: {path: /, port: 8080}}
---
apiVersion: v1
kind: Service
metadata: {name: orders}
spec:
  selector: {app: orders}
  ports: [{port: 80, targetPort: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: setura
  listeners:
  - {name: web, protocol: HTTP, port: 80}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders}
spec:
  parentRefs: [{name: gw}]
  rules:
  - backendRefs: [{name: orders, port: 80}]
Y
kubectl -n shop rollout status deploy/orders --timeout=180s
kubectl -n shop wait gateway/gw --for=condition=Programmed --timeout=120s
node=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' setura-k3s)
port=$(kubectl -n setura-system get svc setura-gateway -o jsonpath='{.spec.ports[?(@.port==80)].nodePort}')
sleep 10
bad=0
for i in $(seq 1 "$rounds"); do
  bin/setura load "http://shop.test:$port/" --address "$node" --concurrency 16 --rate 400 --duration 45s --warmup 2s >load.log 2>&1 &
  l=$!
  sleep 8
  kubectl -n shop rollout restart deploy/orders >/dev/null
  kubectl -n shop rollout status deploy/orders --timeout=120s >/dev/null
  rc=0; wait $l || rc=$?
  line="replicas=$replicas backend rollout $i: $(grep -E '^requests|^status' load.log | tr '\n' ' ')"
  echo "$line"; echo "$line" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
  if [ "$rc" != 0 ]; then
    bad=$((bad + 1))
    grep -E 'first error|^latency' load.log || true
    for p in $(kubectl -n setura-system get pods -o name); do echo "== $p"; kubectl -n setura-system logs "$p" --since=60s | grep -E '"status":50[0-9]' | head -4 | cut -c1-900 || true; done
  fi
  sleep 10
done
echo "$bad of $rounds backend rollouts had failed requests"
[ "$bad" = 0 ]
