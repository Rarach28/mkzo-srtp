#!/bin/sh
# Spustí celou laboratoř: hovor, odposlech, dešifrování.
set -e
cd "$(dirname "$0")"
mkdir -p out
rm -f out/hovor.pcap out/*.wav

echo "== 1/4 Sestavuji kontejnery (poprvé to trvá pár minut) =="
docker compose --profile hovor build -q

echo "== 2/4 Startuji Boba a odposlech =="
docker compose up -d bob sniffer
sleep 3

echo "== 3/4 Alice volá Bobovi (14 s) =="
docker compose run --rm alice 2>&1 | grep -E "CONFIRMED|DISCONN|SRTP|crypto" || true
sleep 1
docker compose stop -t 3 sniffer bob >/dev/null 2>&1

echo "== 4/4 Dešifruji zachycený hovor =="
docker compose run --rm decrypt
docker compose --profile hovor down >/dev/null 2>&1

echo
echo "Hotovo. Záznam: lab/out/hovor.pcap, zvuk: lab/out/decrypted_1.wav a decrypted_2.wav"
