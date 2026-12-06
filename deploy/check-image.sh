#!/bin/sh
# The image exec-bit face's regression check (issue #157's smoke face,
# the review round): build the image from a mode-0644 copy of the
# release binary twice — the plain COPY face and the COPY
# --chmod=0755 face — and assert the pod's OCI start face answers
# permission denied on the first and rides on the second. The check
# needs docker and a kubectl context; it runs on any single-node
# cluster.
#
# Usage: deploy/check-image.sh <the release binary path> [the image tag]
#
# Cluster faces the check needs: the node shares the docker daemon's
# image store (OrbStack's k8s does; kind needs `kind load docker-image`).
# The platform rides the INPUT BINARY: arm64 release assets build
# linux/arm64, amd64 assets build linux/amd64 — the walk's face pinned
# arm64 because the attested 2026.01 asset is arm64.
set -eu
# the wait face: a bounded poll (30 s) samples the pod's faces every
# two seconds — a busy node's slow start never fails a working image
WAIT=30
wait_for() {
  # wait_for <pod> <pattern> <the success direction: 0 = the pattern
  # MUST appear, 1 = the pattern MUST stay absent; absent patterns ride
  # their faces: permission denied = the exec face; Started = the
  # start face>
  pod=$1; pat=$2; dir=$3; n=$((WAIT / 2))
  while [ "$n" -gt 0 ]; do
    hits=$(kubectl describe "$pod" 2>/dev/null | grep -c "$pat" || true)
    if [ "$dir" = 0 ] && [ "$hits" -gt 0 ]; then return 0; fi
    if [ "$dir" = 1 ] && [ "$hits" -eq 0 ]; then return 0; fi
    n=$((n - 1))
    sleep 2
  done
  return 1
}
PLATFORM=${PLATFORM:-linux/arm64}
BIN=${1:?the release binary path}
TAG=${2:-agentpcap:execbit-check}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cp "$BIN" "$D/agentpcap"
HERE=$(dirname "$0")
chmod 0644 "$D/agentpcap"
echo "== face 1: the plain COPY face (the pre-fix face) =="
# the red face builds its OWN containerfile with the plain COPY — the
# shipped Containerfile always rides the chmod face, so the red face
# needs a separate file to reproduce the pre-fix behavior
cat > "$D/Containerfile-plain" <<'CF'
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --chown=65534:65534 agentpcap /usr/local/bin/agentpcap
USER 65534
ENTRYPOINT ["/usr/local/bin/agentpcap"]
CF
docker build --platform "$PLATFORM" -f "$D/Containerfile-plain" -t "$TAG-red" "$D" >/dev/null
pod=$(
  kubectl run execbit-check --image="$TAG-red" --restart=Never \
    --overrides='{"spec":{"containers":[{"name":"check","image":"'"$TAG-red"'","command":["/usr/local/bin/agentpcap"],"securityContext":{"runAsUser":65534,"runAsNonRoot":true}}]}}' \
    --port=1 -o name 2>/dev/null || true
)
if kubectl describe "$pod" 2>/dev/null | grep -q "permission denied"; then
  echo "red face: 0644 refuses exec - the pre-fix behavior reproduced"
else
  if wait_for "$pod" "Running" 0 && kubectl describe "$pod" 2>/dev/null | grep -q "permission denied"; then
    echo "red face: 0644 refuses exec - the pre-fix behavior reproduced (late face)"
  else
    kubectl delete "$pod" --force --grace-period=0 >/dev/null 2>&1 || true
    echo "the 0644 face answered no permission-denied face - this node cannot gate the check"
    exit 1
  fi
fi
kubectl delete "$pod" --force --grace-period=0 >/dev/null 2>&1 || true
echo "== face 2: the COPY --chmod=0755 face (the shipped fix) =="
docker build --platform "$PLATFORM" -f "$HERE/k8s/Containerfile" -t "$TAG" "$D" >/dev/null
pod2=$(kubectl run execbit-check2 --image="$TAG" --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"check","image":"'"$TAG"'","command":["/usr/local/bin/agentpcap"],"securityContext":{"runAsUser":65534,"runAsNonRoot":true}}]}}' \
  --port=1 -o name 2>/dev/null || true)
# the green face's proof: the 0755 pod must START (the Started face
# polled for), the log REQUEST must succeed, and the permission face
# must STAY absent through the wait window
if ! wait_for "$pod2" "Started" 0; then
  echo "red face: the 0755 face still denies exec (no Started event inside $WAIT s)"; kubectl delete "$pod2" --force --grace-period=0 >/dev/null 2>&1 || true; exit 1
fi
if ! kubectl logs "$pod2" -c check >/dev/null 2>&1; then
  echo "red face: the 0755 face still denies exec (the log request failed - the container never started)"; kubectl delete "$pod2" --force --grace-period=0 >/dev/null 2>&1 || true; exit 1
fi
if ! wait_for "$pod2" "permission denied" 1; then
  echo "red face: the 0755 face still denies exec"; kubectl delete "$pod2" --force --grace-period=0 >/dev/null 2>&1 || true; exit 1
fi
kubectl delete "$pod2" --force --grace-period=0 >/dev/null 2>&1 || true
echo "green face: the 0755 face rides past exec (the next face is the workload's own)"
# the red/green receipt: the 0644 face refused, the 0755 face started —
# the check's own receipt face rides the run
