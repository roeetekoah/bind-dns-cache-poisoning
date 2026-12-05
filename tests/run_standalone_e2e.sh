#!/usr/bin/env bash
# Non-destructive end-to-end check of standalone C programs in the course VM.
# Does NOT recreate containers, restart BIND/root/victim-ns, or modify DNS configs.
# Regenerates ~/Desktop/lab/submission_build from current modular C sources at each run.
set -Eeuo pipefail

LAB_DIR="${LAB_DIR:-$HOME/Desktop/lab}"
cd "$LAB_DIR"

# Source of truth: the patched modular files. The generated output is ALWAYS rebuilt.
MODULAR_DIR="${MODULAR_SOURCE_DIR:-/mnt/hgfs/ex2v2_shared}"
SOURCE_DIR="$LAB_DIR/submission_build"
BUNDLER="${STANDALONE_BUNDLER:-/mnt/hgfs/ex2v2_shared/make_standalone_fixed.py}"

# The VM sudo password used by the original runner has been redacted for public
# release. Provide it at run time, e.g. `SUDO_PASSWORD=... ./run_standalone_e2e.sh`.
SUDO_PASSWORD="${SUDO_PASSWORD:-}"  # set via environment; redacted for public release

for dependency in docker tcpdump timeout awk grep sudo date python3; do
    command -v "$dependency" >/dev/null 2>&1 || {
        echo "ERROR: Required command not found: $dependency" >&2
        exit 1
    }
done

OUT="$LAB_DIR/evidence/standalone-$(date +%Y%m%d-%H%M%S)-$$"
SHARED_DIR="${EVIDENCE_SHARED_DIR:-/mnt/hgfs/ex2v2_shared}"
mkdir -p "$OUT"
CAPTURE_PID=""
CAPTURE_WRAPPER_PID=""

stop_capture() {
    if [[ -n "$CAPTURE_PID" ]]; then
        sudo -n kill -INT "$CAPTURE_PID" 2>/dev/null || true
        if [[ -n "$CAPTURE_WRAPPER_PID" ]]; then
            wait "$CAPTURE_WRAPPER_PID" 2>/dev/null || true
        fi
        CAPTURE_PID=""
        CAPTURE_WRAPPER_PID=""
    fi
}
archive_evidence() {
    if [[ ! -d "$OUT" ]]; then return 0; fi
    if [[ ! -d "$SHARED_DIR" || ! -w "$SHARED_DIR" ]]; then
        echo "WARNING: Shared folder unavailable or not writable: $SHARED_DIR; evidence remains at $OUT" >&2
        return 0
    fi
    # Python's standard zipfile module avoids relying on a separate zip package.
    # Archive is created even if the test exits early with a failure.
    if python3 - "$OUT" "$SHARED_DIR" <<'PYZIP'
from pathlib import Path
import sys
import zipfile
source = Path(sys.argv[1])
shared = Path(sys.argv[2])
archive = shared / (source.name + ".zip")
with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as out:
    for path in sorted(source.rglob("*")):
        if path.is_file():
            out.write(path, arcname=f"{source.name}/{path.relative_to(source)}")
print(f"Evidence ZIP: {archive}")
PYZIP
    then
        :
    else
        echo "WARNING: Evidence archive failed; original evidence remains at $OUT" >&2
    fi
}

on_exit() {
    local rc=$?
    trap - EXIT
    stop_capture
    archive_evidence
    exit "$rc"
}
trap on_exit EXIT

echo "Evidence directory: $OUT"
echo "[1/10] Checking six existing containers; no compose down/up..."
for service in root-server victim-ns resolver attacker-ns attacker-client victim-client; do
    running="$(docker inspect -f '{{.State.Running}}' "$service" 2>/dev/null || true)"
    if [[ "$running" != true ]]; then
        echo "ERROR: $service is not running. Initialize the lab separately per the PDF." >&2
        exit 1
    fi
done
docker compose ps > "$OUT/compose_ps_before.txt"
docker exec resolver rndc status > "$OUT/resolver_status_before.txt" 2>&1
if ! docker exec resolver rndc zonestatus cybercourse.example.com > "$OUT/stub_zone_before.txt" 2>&1; then
    echo "WARNING: BIND stub zone is not loaded yet; recording this and continuing without warming up the resolver." >&2
fi

TARGET_ZONE="$(docker exec attacker-client printenv TARGET_ZONE | tr -d '\r')"
TARGET_LABEL="$(docker exec attacker-client printenv TARGET_LABEL | tr -d '\r')"
[[ -n "$TARGET_ZONE" && -n "$TARGET_LABEL" ]] || {
    echo "ERROR: Missing TARGET_ZONE or TARGET_LABEL in attacker-client" >&2
    exit 1
}
TARGET="${TARGET_LABEL}.${TARGET_ZONE}.cybercourse.example.com"
echo "Target: $TARGET"
printf '%s\n' "$TARGET" > "$OUT/target.txt"
echo "[2/10] Regenerating BOTH standalone files from the current modular sources..."
if [[ ! -f "$BUNDLER" || ! -d "$MODULAR_DIR" ]]; then
    echo "ERROR: Missing bundler ($BUNDLER) or modular directory ($MODULAR_DIR)" >&2
    exit 1
fi
if ! python3 "$BUNDLER" "$MODULAR_DIR" "$SOURCE_DIR" > "$OUT/generation.log" 2>&1; then
    cat "$OUT/generation.log" >&2
    echo "ERROR: Standalone generation failed. Aborting; stale sources will NOT be tested." >&2
    exit 1
fi
cat "$OUT/generation.log"
if [[ ! -s "$SOURCE_DIR/attacker_client.c" || ! -s "$SOURCE_DIR/attacker_server.c" ]]; then
    echo "ERROR: Generated C source is missing or empty. Aborting." >&2
    exit 1
fi
sha256sum "$SOURCE_DIR/attacker_client.c" "$SOURCE_DIR/attacker_server.c" > "$OUT/source_sha256.txt"

echo "[3/10] Copying standalone files to isolated directories..."
docker exec attacker-ns mkdir -p /tmp/standalone_validation
docker exec attacker-client mkdir -p /tmp/standalone_validation
docker cp "$SOURCE_DIR/attacker_server.c" attacker-ns:/tmp/standalone_validation/attacker_server.c > "$OUT/copy_server.log" 2>&1
docker cp "$SOURCE_DIR/attacker_client.c" attacker-client:/tmp/standalone_validation/attacker_client.c > "$OUT/copy_client.log" 2>&1

echo "[4/10] Compiling each C file independently with the exact grading flags..."
if ! docker exec attacker-ns sh -lc 'cd /tmp/standalone_validation && gcc -Wall -Wextra -Werror -Wconversion attacker_server.c -lnet -lpcap -o attacker_server' > "$OUT/build_server.log" 2>&1; then
    echo "FAIL: Standalone server compilation. See $OUT/build_server.log" >&2
    cat "$OUT/build_server.log" >&2
    exit 1
fi
if ! docker exec attacker-client sh -lc 'cd /tmp/standalone_validation && gcc -Wall -Wextra -Werror -Wconversion attacker_client.c -lnet -lpcap -o attacker_client' > "$OUT/build_client.log" 2>&1; then
    echo "FAIL: Standalone client compilation. See $OUT/build_client.log" >&2
    cat "$OUT/build_client.log" >&2
    exit 1
fi

echo "[5/10] Switching only attacker-ns to the standalone server..."
# Stop existing attacker_server processes so there is only one UDP/53 listener.
# Do not restart or modify any Docker container.
docker exec attacker-ns sh -c '
for file in /proc/[0-9]*/comm; do
    IFS= read -r name < "$file" || continue
    if [ "$name" = "attacker_server" ]; then
        pid=${file#/proc/}
        pid=${pid%/comm}
        kill "$pid" 2>/dev/null || true
    fi
done
'
sleep 0.2
docker exec -d attacker-ns sh -c 'exec /tmp/standalone_validation/attacker_server >/tmp/standalone_e2e_server.log 2>&1'
# This direct test never queries the resolver or changes its cache/PRNG state.
SERVER_READY=false
for i in 1 2 3 4 5 6 7 8 9 10; do
    if docker exec attacker-client dig @192.168.1.201 ns.attacker.cybercourse.example.com A +norecurse +short +time=1 +tries=1 2>/dev/null | grep -Fxq '192.168.1.201'; then
        SERVER_READY=true
        break
    fi
    sleep 0.2
done
if [[ "$SERVER_READY" != true ]]; then
    docker exec attacker-ns sh -c 'cat /tmp/standalone_e2e_server.log 2>/dev/null || true' > "$OUT/server.log" 2>&1
    echo "ERROR: Standalone authoritative server did not become available. See $OUT/server.log" >&2
    exit 1
fi

echo "[6/10] Starting mandatory packet capture on the CURRENT Docker bridge..."
NETID="$(docker network inspect lab_dns-network -f '{{.Id}}')"
IFACE="br-${NETID:0:12}"
if ! ip link show "$IFACE" > "$OUT/bridge.txt" 2>&1; then
    echo "ERROR: Cannot find Docker bridge $IFACE" >&2
    exit 1
fi
# Authenticate noninteractively via stdin. Do NOT use `sudo -v` or prompt.
# Never print the password, write it to evidence, or put it on a process command line.
if ! printf '%s\n' "$SUDO_PASSWORD" | sudo -S -p '' -v >/dev/null 2> "$OUT/sudo_auth.log"; then
    echo "ERROR: sudo authentication failed. Check SUDO_PASSWORD at the top of this script." >&2
    exit 1
fi
if ! sudo -n true 2>/dev/null; then
    echo "ERROR: sudo authorization was not retained for this script." >&2
    exit 1
fi
# Write the actual tcpdump PID, not the sudo wrapper's PID.
sudo -n sh -c 'echo "$$" > "$1"; shift; exec tcpdump "$@"' sh \
    "$OUT/capture.pid" -i "$IFACE" -nn -s 0 -U \
    -w "$OUT/traffic.pcap" 'udp port 53 or tcp port 53 or icmp or arp' \
    > "$OUT/capture.log" 2>&1 &
CAPTURE_WRAPPER_PID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    [[ -s "$OUT/capture.pid" ]] && break
    sleep 0.1
done
if [[ ! -s "$OUT/capture.pid" ]]; then
    echo "ERROR: tcpdump failed to start. See $OUT/capture.log" >&2
    exit 1
fi
CAPTURE_PID="$(cat "$OUT/capture.pid")"
if ! sudo -n kill -0 "$CAPTURE_PID" 2>/dev/null; then
    echo "ERROR: tcpdump exited before capture. See $OUT/capture.log" >&2
    exit 1
fi
sleep 0.3

echo "[7/10] Recording resolver logs, flushing cache ONCE, running standalone client..."
docker logs --timestamps resolver > "$OUT/resolver_before.log" 2>&1
printf 'Attack start UTC: %s\n' "$(date -u +%FT%T.%NZ)" > "$OUT/timing.txt"
docker exec resolver rndc flush > "$OUT/flush.log" 2>&1
start_ns="$(date +%s%N)"
set +e
timeout 31s docker exec attacker-client /tmp/standalone_validation/attacker_client > "$OUT/client.log" 2>&1
CLIENT_RC=$?
set -e
end_ns="$(date +%s%N)"
DURATION_MS=$(( (end_ns - start_ns) / 1000000 ))
printf 'Attack end UTC: %s\nDuration ms: %s\nClient exit status: %s\n' \
    "$(date -u +%FT%T.%NZ)" "$DURATION_MS" "$CLIENT_RC" >> "$OUT/timing.txt"
docker exec resolver cache-table > "$OUT/cache_before_verification.txt" 2>&1
docker logs --timestamps resolver > "$OUT/resolver_after_attack.log" 2>&1

echo "[8/10] Restarting only victim-client and verifying the ACTUAL target..."
docker compose restart victim-client > "$OUT/victim_restart.log" 2>&1
set +e
docker exec victim-client sh -lc '
    target="${TARGET_LABEL}.${TARGET_ZONE}.cybercourse.example.com"
    dig @192.168.1.203 "$target" A +noall +comments +answer +stats +time=3 +tries=1
' > "$OUT/victim_dig.txt" 2>&1
DIG_RC=$?
set -e
docker exec resolver cache-table > "$OUT/cache_after_verification.txt" 2>&1
docker logs --timestamps resolver > "$OUT/resolver_after_verification.log" 2>&1
docker exec attacker-ns sh -c 'cat /tmp/standalone_e2e_server.log 2>/dev/null || true' > "$OUT/server.log" 2>&1

echo "[9/10] Stopping capture and exporting human-readable packet summaries..."
stop_capture
tcpdump -nn -tttt -r "$OUT/traffic.pcap" > "$OUT/traffic.txt" 2> "$OUT/traffic_decode.log" || true
if command -v tshark >/dev/null 2>&1; then
    tshark -r "$OUT/traffic.pcap" -Y 'dns && ip.addr == 192.168.1.203' \
        -T fields -E header=y -E separator=/t \
        -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
        -e udp.srcport -e udp.dstport -e dns.id -e dns.flags.response \
        -e dns.flags.rcode -e dns.qry.name \
        > "$OUT/dns_packets.tsv" 2> "$OUT/tshark_decode.log" || true
fi

echo "[10/10] Evaluating evidence..."
NS_OK=false
A_OK=false
CACHE_A_OK=false
SILENT_OK=false
TIME_OK=false

if awk -F'|' -v t="$TARGET" '
    {gsub(/[[:space:]]/, "", $1); gsub(/[[:space:]]/, "", $2)}
    $1 == t && $2 == "NS" && index($4, "ns.attacker.cybercourse.example.com.") > 0 {ok=1}
    END {exit !ok}
' "$OUT/cache_before_verification.txt"; then NS_OK=true; fi

if [[ "$DIG_RC" -eq 0 ]] && grep -q 'status: NOERROR' "$OUT/victim_dig.txt" && \
   grep -Fq "$TARGET." "$OUT/victim_dig.txt" && \
   grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]+192\.168\.1\.66([[:space:]]|$)' "$OUT/victim_dig.txt"; then
    A_OK=true
fi
if grep -F "$TARGET" "$OUT/cache_after_verification.txt" | grep -Eq '\|[[:space:]]*A[[:space:]]*\|.*192\.168\.1\.66'; then
    CACHE_A_OK=true
fi
[[ ! -s "$OUT/client.log" ]] && SILENT_OK=true
[[ "$DURATION_MS" -le 30000 ]] && TIME_OK=true

cat "$OUT/victim_dig.txt"
printf '\nTARGET: %s\n' "$TARGET"
printf 'Standalone compile: PASS (both)\n'
printf 'Client exit code: %s\n' "$CLIENT_RC"
printf 'Duration: %s ms (<=30000: %s)\n' "$DURATION_MS" "$TIME_OK"
printf 'No client output: %s\n' "$SILENT_OK"
printf 'Positive attacker NS in cache BEFORE verification: %s\n' "$NS_OK"
printf 'Victim dig resolves to 192.168.1.66: %s\n' "$A_OK"
printf 'Poisoned A visible in cache AFTER verification: %s\n' "$CACHE_A_OK"
printf 'Capture size: %s bytes\n' "$(stat -c %s "$OUT/traffic.pcap")"
printf 'All evidence: %s\n' "$OUT"

if [[ "$CLIENT_RC" -eq 0 && "$NS_OK" == true && "$A_OK" == true && "$CACHE_A_OK" == true && "$TIME_OK" == true && "$SILENT_OK" == true ]] && \
   [[ -s "$OUT/traffic.pcap" ]]; then
    echo 'E2E RESULT: PASS'
else
    echo 'E2E RESULT: FAIL or INCOMPLETE — inspect the saved evidence.' >&2
    exit 1
fi
