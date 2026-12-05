#!/usr/bin/env bash
set -euo pipefail

SOURCE_DIR="/mnt/hgfs/ex2v2_shared"
WORKSPACE="/attacker_workspace"

if [[ ! -d "$SOURCE_DIR" ]]; then
    echo "Source directory not found: $SOURCE_DIR" >&2
    exit 1
fi

for file in attacker_server.c attacker_client.c dns_protocol.c dns_communications.c prng_analysis.c; do
    if [[ ! -f "$SOURCE_DIR/$file" ]]; then
        echo "Missing source file: $SOURCE_DIR/$file" >&2
        exit 1
    fi
done

echo "[1/4] Copying server sources..."
docker cp "$SOURCE_DIR/." "attacker-ns:$WORKSPACE/"

echo "[2/4] Copying client sources..."
docker cp "$SOURCE_DIR/." "attacker-client:$WORKSPACE/"

echo "[3/4] Compiling DNS server..."
docker exec attacker-ns bash -lc '
    cd /attacker_workspace
    gcc -std=c11 -Wall -Wextra -Werror -Wconversion -I. \
        attacker_server.c dns_protocol.c \
        -lnet -lpcap -o attacker_server
'

echo "[4/4] Compiling modular DNS client..."
docker exec attacker-client bash -lc '
    cd /attacker_workspace
    gcc -std=c11 -Wall -Wextra -Werror -Wconversion -I. \
        attacker_client.c dns_protocol.c dns_communications.c prng_analysis.c \
        -lnet -lpcap -o attacker_client
'

echo "Build successful: attacker_server and attacker_client"
