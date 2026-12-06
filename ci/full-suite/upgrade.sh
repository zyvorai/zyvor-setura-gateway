#!/usr/bin/env bash
# Upgrade a Helm install across releases on a disposable K3s (container setura-k3s)
# while `setura load` drives traffic through a NodePort. Usage: upgrade.sh REPLICAS
set -euo pipefail
replicas=$1
chart=oci://ghcr.io/zyvorai/charts/setura
repo=ghcr.io/zyvorai/zyvor-setura-gateway
out=$PWD/upgrade-out; mkdir -p "$out"
bad=0
sum() { echo "$*" | tee -a "$out/summary.txt"; echo "$*" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"; }

kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml >/dev/null
kubectl wait --for=condition=Established crd/gateways.gateway.networking.k8s.io --timeout=60s
docker build -q -t $repo:main-build --build-arg VERSION=main .
docker save $repo:main-build | docker exec -i setura-k3s ctr -n k8s.io images import - >/dev/null

helm install setura $chart --version 0.9.0 --set replicas="$replicas" --set service.type=NodePort --wait --timeout 3m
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
        image: $repo:0.9.1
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

url() { echo "http://shop.test:$(kubectl -n setura-system get svc setura-gateway -o jsonpath='{.spec.ports[?(@.port==80)].nodePort}')/"; }
check() { # label
  kubectl -n shop wait gateway/gw --for=condition=Programmed --timeout=120s >/dev/null
  for _ in $(seq 1 30); do curl -fs -o /dev/null --resolve "shop.test:$(url | sed -E 's/.*:([0-9]+)\/.*/\1/'):$node" "$(url)" && break; sleep 1; done
  bin/setura explain "$(url)" --address "$node" --backend orders
  kubectl -n shop get httproute orders -o jsonpath='{.status.parents[0].conditions}'; echo
  kubectl -n setura-system get deploy setura-gateway -o jsonpath='image: {.spec.template.spec.containers[0].image}'; echo
  kubectl -n setura-system logs deploy/setura-gateway --tail=200 | grep -i -E 'forbidden|panic' | head -5 || true
}
under_load() { # label command...
  local label=$1; shift
  local before; before=$(url)
  bin/setura load "$before" --address "$node" --concurrency 16 --rate 400 --duration 75s --warmup 2s --json-out "$out/$label.json" >"$out/$label.log" 2>&1 &
  local l=$!
  sleep 10
  "$@"
  kubectl -n setura-system rollout status deploy/setura-gateway --timeout=180s
  local rc=0; wait $l || rc=$?
  cat "$out/$label.log"
  sum "replicas=$replicas $label: load exit $rc; $(grep -i -E 'error|requests' "$out/$label.log" | head -4 | tr '\n' ' ')"
  [ "$(url)" = "$before" ] || sum "  note: NodePort changed during $label ($before -> $(url))"
  check "$label"
  return $rc
}

check initial-0.9.0
under_load upgrade-090-to-091 helm upgrade setura $chart --version 0.9.1 --set replicas="$replicas" --set service.type=NodePort || sum "  (0.9.0 lacks graceful shutdown: errors here are the documented upgrade gap)"
under_load upgrade-091-to-main helm upgrade setura packaging/helm/setura --set replicas="$replicas" --set service.type=NodePort --set image.tag=main-build || sum "  (documented: the replaced 0.9.1 pod can drop requests)"
for i in 1 2 3; do
  # docs/restarts.md: rolling restarts on main are lossless (HTTP clients retry only idempotent races).
  under_load "restart-main-$i" kubectl -n setura-system rollout restart deploy/setura-gateway || bad=1
done
under_load backend-rollout kubectl -n shop rollout restart deploy/orders || { sum "  backend rollout had errors"; bad=1; }
sum "--- rollback to 0.9.1"
helm rollback setura 2 --wait --timeout 3m
check rollback
exit $bad
