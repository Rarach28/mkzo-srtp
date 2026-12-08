#!/usr/bin/env python3
"""
Pokusy k bezpečnostní analýze SRTP (MKZO, zadání č. 5).

Na prvním toku ze zachyceného hovoru ukazuje, co se stane, když:
  1. útočník nemá správný klíč,
  2. někdo po cestě změní paket,
  3. někdo pošle už přijatý paket znovu,
  4. vysílač použije stejný klíč a index dvakrát (keystream reuse).

Použití:
    python3 pokusy.py lab/out/hovor.pcap
    python3 pokusy.py marseillaise-srtp.pcap --key aSBrbm93IGFsbCB5b3VyIGxpdHRsZSBzZWNyZXRz
"""

import argparse
import base64
import math
from collections import Counter

from srtp_demo import (SUITES, SrtpReceiver, assign_keys, compute_tag, packet_keystream,
                       parse_rtp, read_udp, rtp_flows, xor)


def entropy(data: bytes) -> float:
    """Shannonova entropie v bitech na bajt (8,0 = vypadá náhodně)."""
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def run(packets, key, suite, check_auth=True):
    """Projde tok přijímačem; vrací (počty stavů, spojený otevřený payload, seznam stavů)."""
    rx = SrtpReceiver(key, suite)
    counts, plain, states = Counter(), bytearray(), []
    for p in packets:
        status, _rtp, data = rx.unprotect(p, check_auth)
        counts[status] += 1
        states.append(status)
        plain += data
    return counts, bytes(plain), states


def main():
    ap = argparse.ArgumentParser(description="Pokusy k bezpečnostní analýze SRTP")
    ap.add_argument("pcap")
    ap.add_argument("--key")
    ap.add_argument("--suite", default="AES_CM_128_HMAC_SHA1_80", choices=SUITES)
    args = ap.parse_args()

    udp = read_udp(args.pcap)
    flows = rtp_flows(udp)
    flow, key, suite, _ = assign_keys(udp, flows, args.key, args.suite, verbose=False)[0]
    packets = flows[flow]
    total = len(packets)
    print(f"Tok {flow[0][0]}:{flow[0][1]} -> {flow[1][0]}:{flow[1][1]}, {total} paketů, {suite}\n")

    # ---- 0. správný klíč (kontrola)
    counts, good, _ = run(packets, key, suite)
    print("0) Správný klíč")
    print(f"   ověřeno {counts['OK']}/{total} paketů, entropie payloadu {entropy(good):.2f} b/B\n")

    # ---- 1. klíč lišící se v jediném bitu
    raw = bytearray(base64.b64decode(key))
    raw[0] ^= 0x01
    wrong = base64.b64encode(bytes(raw)).decode()
    counts, _, _ = run(packets, wrong, suite)
    _, noise, _ = run(packets, wrong, suite, check_auth=False)
    print("1) Klíč se liší v jednom bitu")
    print(f"   ověřeno {counts['OK']}/{total} paketů")
    print(f"   dešifrování bez kontroly značky: entropie {entropy(noise):.2f} b/B (šum)\n")

    # ---- 2. změna jednoho bitu v šifrovaném payloadu paketu č. 100
    n = min(100, total - 1)
    rtp = parse_rtp(packets[n])
    pos = len(rtp["header"]) + 5
    tampered = bytearray(packets[n])
    tampered[pos] ^= 0x80
    modified = packets[:n] + [bytes(tampered)] + packets[n + 1:]
    counts, _, states = run(modified, key, suite)
    print(f"2) V paketu č. {n} je změněn jeden bit payloadu")
    print(f"   ověřeno {counts['OK']}/{total}, zamítnuto {counts['AUTH']} (paket č. {states.index('AUTH')})")
    # stejná změna bez autentizace: bit se překlopí i v otevřeném textu
    rx = SrtpReceiver(key, suite)
    for p in packets[:n]:
        rx.unprotect(p)
    _, _, orig_plain = SrtpReceiver.unprotect(_copy(rx), packets[n], check_auth=False)
    _, _, tamp_plain = SrtpReceiver.unprotect(_copy(rx), bytes(tampered), check_auth=False)
    diff = [i for i, (a, b) in enumerate(zip(orig_plain, tamp_plain)) if a != b]
    print(f"   bez HMAC by prošel: otevřený text se liší jen v bajtu {diff} "
          f"(0x{orig_plain[5]:02x} -> 0x{tamp_plain[5]:02x}), čítačový režim je tvárný\n")

    # ---- 3. přehrání paketů
    replayed = packets[:n + 1] + [packets[n]] + packets[n + 1:n + 201] + [packets[n]] + packets[n + 201:]
    counts, _, states = run(replayed, key, suite)
    print(f"3) Paket č. {n} je poslán ještě dvakrát (hned a po 200 paketech)")
    print(f"   ověřeno {counts['OK']}/{len(replayed)}, zamítnuto jako opakované {counts['REPLAY']}")
    print(f"   první kopie je v okně 64 paketů, druhá už je starší než okno; zamítnuty jsou obě\n")

    # ---- 4. dvakrát použitý keystream
    rx = SrtpReceiver(key, suite)
    plains = [rx.unprotect(p)[2] for p in packets]
    # P1 = nejtišší paket (známý otevřený text: ticho), P2 = nejhlasitější paket
    p1 = min(plains, key=entropy)
    p2 = max(plains, key=entropy)
    # chybný vysílač zašifruje oba se stejným SSRC a indexem
    ks = packet_keystream(rx.enc_key, rx.enc_salt, 0x12345678, 1, len(p1))
    c1, c2 = xor(p1, ks), xor(p2, ks)
    same = xor(c1, c2) == xor(p1, p2)
    recovered = xor(xor(c1, c2), p1)        # útočník zná P1, klíč nezná
    hits = sum(a == b for a, b in zip(recovered, p2))
    print("4) Dva různé pakety zašifrované stejným klíčem, SSRC a indexem")
    print(f"   C1 xor C2 == P1 xor P2: {'ano' if same else 'ne'}")
    print(f"   ze známého P1 (ticho) útočník bez klíče obnoví {hits}/{len(p2)} bajtů P2")


def _copy(rx: SrtpReceiver) -> SrtpReceiver:
    """Kopie stavu přijímače, aby šel stejný paket zpracovat dvakrát."""
    new = SrtpReceiver.__new__(SrtpReceiver)
    new.__dict__.update(rx.__dict__)
    return new


if __name__ == "__main__":
    main()
