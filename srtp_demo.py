#!/usr/bin/env python3
"""
Dešifrování SRTP podle RFC 3711 (MKZO, zadání č. 5).

Skript načte PCAP, najde v něm RTP toky a dešifruje je. Master klíč buď
dostane parametrem --key, nebo si ho sám najde v zachycené signalizaci SIP
(atribut a=crypto v SDP, tj. výměna klíčů SDES). Dešifrovaný zvuk G.711
uloží do WAV.

Závislosti:
    pip install cryptography scapy

Použití:
    python3 srtp_demo.py hovor.pcap                    # klíče ze SDP
    python3 srtp_demo.py marseillaise-srtp.pcap --key aSBrbm93IGFsbCB5b3VyIGxpdHRsZSBzZWNyZXRz
"""

import argparse
import base64
import hashlib
import hmac
import os
import re
import struct
import sys
import wave

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# kryptografická sada -> (délka klíče AES, délka autentizační značky) v bajtech
SUITES = {
    "AES_CM_128_HMAC_SHA1_80": (16, 10),
    "AES_CM_128_HMAC_SHA1_32": (16, 4),
    "AES_256_CM_HMAC_SHA1_80": (32, 10),   # RFC 6188
    "AES_256_CM_HMAC_SHA1_32": (32, 4),
}
SALT_LEN = 14          # 112 bitů
AUTH_KEY_LEN = 20      # 160 bitů
REPLAY_WINDOW = 64     # RFC 3711, kap. 3.3.2

MASK128 = (1 << 128) - 1


# ---------------------------------------------------------------- kryptografie

def aes_ctr_keystream(key: bytes, iv: int, length: int) -> bytes:
    """Keystream AES v čítačovém režimu; iv je 128bitové číslo."""
    enc = Cipher(algorithms.AES(key), modes.CTR((iv & MASK128).to_bytes(16, "big"))).encryptor()
    return enc.update(b"\x00" * length)


def derive_session_keys(master_key: bytes, master_salt: bytes):
    """KDF z RFC 3711, kap. 4.3.1 (key_derivation_rate = 0).

    Návěští 0 = šifrovací klíč, 1 = autentizační klíč, 2 = sůl.
    """
    salt = int.from_bytes(master_salt, "big")

    def prf(label: int, length: int) -> bytes:
        x = salt ^ (label << 48)
        return aes_ctr_keystream(master_key, x << 16, length)

    return prf(0, len(master_key)), prf(1, AUTH_KEY_LEN), prf(2, SALT_LEN)


def packet_keystream(enc_key: bytes, enc_salt: bytes, ssrc: int, index: int, length: int) -> bytes:
    """Keystream pro jeden paket (RFC 3711, kap. 4.1.1).

    IV = (sůl * 2^16) XOR (SSRC * 2^64) XOR (index * 2^16)
    """
    salt = int.from_bytes(enc_salt, "big")
    iv = (salt << 16) ^ (ssrc << 64) ^ (index << 16)
    return aes_ctr_keystream(enc_key, iv, length)


def compute_tag(auth_key: bytes, header_and_payload: bytes, roc: int, tag_len: int) -> bytes:
    """HMAC-SHA1 přes paket a ROC, zkrácený na tag_len bajtů (kap. 4.2)."""
    msg = header_and_payload + struct.pack(">I", roc)
    return hmac.new(auth_key, msg, hashlib.sha1).digest()[:tag_len]


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------------------------- RTP

def parse_rtp(data: bytes):
    """Vrátí slovník s poli hlavičky RTP, nebo None, když to RTP není."""
    if len(data) < 12 or data[0] >> 6 != 2:
        return None
    payload_type = data[1] & 0x7F
    if 72 <= payload_type <= 76:        # RTCP na stejném portu (RFC 5761)
        return None
    seq, timestamp, ssrc = struct.unpack_from(">HII", data, 2)
    header_len = 12 + 4 * (data[0] & 0x0F)
    if data[0] & 0x10:                  # rozšíření hlavičky
        if len(data) < header_len + 4:
            return None
        header_len += 4 + 4 * struct.unpack_from(">H", data, header_len + 2)[0]
    if len(data) < header_len:
        return None
    return {"seq": seq, "timestamp": timestamp, "ssrc": ssrc, "pt": payload_type,
            "header": data[:header_len], "body": data[header_len:]}


class SrtpReceiver:
    """Přijímací strana SRTP pro jeden tok: index paketu, replay okno,
    ověření značky a dešifrování (RFC 3711, kap. 3.3)."""

    def __init__(self, master_b64: str, suite: str = "AES_CM_128_HMAC_SHA1_80"):
        key_len, self.tag_len = SUITES[suite]
        raw = base64.b64decode(master_b64)
        if len(raw) != key_len + SALT_LEN:
            raise ValueError(f"klíč má {len(raw)} B, sada {suite} čeká {key_len + SALT_LEN} B")
        self.suite = suite
        self.master_key, self.master_salt = raw[:key_len], raw[key_len:]
        self.enc_key, self.auth_key, self.enc_salt = derive_session_keys(self.master_key, self.master_salt)
        self.roc = 0          # rollover counter (horních 32 bitů indexu)
        self.s_l = None       # nejvyšší přijaté pořadové číslo
        self.top = -1         # nejvyšší ověřený index
        self.seen = 0         # bitová mapa replay okna

    def _guess_roc(self, seq: int) -> int:
        """Odhad ROC pro přijatý paket (RFC 3711, kap. 3.3.1)."""
        if self.s_l is None:
            return self.roc
        if self.s_l < 0x8000:
            v = self.roc - 1 if seq - self.s_l > 0x8000 else self.roc
        else:
            v = self.roc + 1 if self.s_l - 0x8000 > seq else self.roc
        return max(v, 0)

    def unprotect(self, packet: bytes, check_auth: bool = True):
        """Zpracuje jeden SRTP paket. Vrací (stav, rtp, otevřený_payload).

        stav: "OK", "AUTH" (nesedí značka), "REPLAY" (už přijatý nebo příliš
        starý paket), "SHORT" (paket je kratší než značka).
        """
        rtp = parse_rtp(packet)
        if rtp is None or len(rtp["body"]) < self.tag_len:
            return "SHORT", rtp, b""
        ciphertext, tag = rtp["body"][:-self.tag_len], rtp["body"][-self.tag_len:]
        roc = self._guess_roc(rtp["seq"])
        index = (roc << 16) | rtp["seq"]

        if check_auth:
            delta = self.top - index
            if delta >= REPLAY_WINDOW or (delta >= 0 and self.seen >> delta & 1):
                return "REPLAY", rtp, b""
            expected = compute_tag(self.auth_key, rtp["header"] + ciphertext, roc, self.tag_len)
            if not hmac.compare_digest(expected, tag):
                return "AUTH", rtp, b""
            # paket je pravý: posunout okno
            if index > self.top:
                self.seen = ((self.seen << (index - self.top)) | 1) & ((1 << REPLAY_WINDOW) - 1)
                self.top = index
            else:
                self.seen |= 1 << delta
        if self.s_l is None or roc > self.roc or (roc == self.roc and rtp["seq"] > self.s_l):
            self.roc, self.s_l = roc, rtp["seq"]

        keystream = packet_keystream(self.enc_key, self.enc_salt, rtp["ssrc"], index, len(ciphertext))
        return "OK", rtp, xor(ciphertext, keystream)


# ------------------------------------------------------------------ SIP a SDP

CRYPTO_RE = re.compile(r"^a=crypto:(\d+) (\S+) inline:([A-Za-z0-9+/=]+)", re.M)


def find_sdes_keys(udp_packets):
    """Najde v SIP zprávách nabídku a odpověď SDP s atributem a=crypto.

    Vrací seznam slovníků {ip, port, key, suite, role}. Klíč z SDP jedné
    strany šifruje to, co tato strana VYSÍLÁ; ip a port říkají, kde PŘIJÍMÁ.
    """
    offer = answer = None
    for _src, _dst, data in udp_packets:
        if b"a=crypto:" not in data or b"\r\n\r\n" not in data:
            continue
        head, body = data.decode("utf-8", "replace").split("\r\n\r\n", 1)
        ip = re.search(r"^c=IN IP4 (\S+)", body, re.M)
        port = re.search(r"^m=audio (\d+)", body, re.M)
        cryptos = {int(tag): (suite, key) for tag, suite, key in CRYPTO_RE.findall(body)}
        if not (ip and port and cryptos):
            continue
        sdp = {"ip": ip.group(1), "port": int(port.group(1)), "cryptos": cryptos}
        if head.startswith("INVITE ") and offer is None:
            offer = sdp
        elif head.startswith("SIP/2.0 200") and answer is None:
            answer = sdp
    if not (offer and answer):
        return []
    # odpověď obsahuje jedinou sadu; její tag říká, kterou z nabídky volaný vybral
    tag, (suite, answer_key) = next(iter(answer["cryptos"].items()))
    offer_key = offer["cryptos"][tag][1]
    return [
        {"role": "volající (INVITE)", "ip": offer["ip"], "port": offer["port"], "key": offer_key, "suite": suite},
        {"role": "volaný (200 OK)", "ip": answer["ip"], "port": answer["port"], "key": answer_key, "suite": suite},
    ]


# ----------------------------------------------------------------------- zvuk

def _alaw(sample: int) -> int:
    sample ^= 0x55
    value = (sample & 0x0F) << 4
    segment = (sample & 0x70) >> 4
    if segment == 0:
        value += 8
    elif segment == 1:
        value += 0x108
    else:
        value = (value + 0x108) << (segment - 1)
    return value if sample & 0x80 else -value


def _ulaw(sample: int) -> int:
    sample = ~sample & 0xFF
    value = (((sample & 0x0F) << 3) + 0x84) << ((sample & 0x70) >> 4)
    return (0x84 - value) if sample & 0x80 else (value - 0x84)


G711 = {8: ("G.711 A-law", [_alaw(i) for i in range(256)]),
        0: ("G.711 µ-law", [_ulaw(i) for i in range(256)])}


def save_wav(path: str, g711_data: bytes, payload_type: int):
    table = G711[payload_type][1]
    pcm = struct.pack(f"<{len(g711_data)}h", *(table[b] for b in g711_data))
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(pcm)


def hexdump(data: bytes, rows: int = 4) -> str:
    lines = []
    for off in range(0, min(rows * 16, len(data)), 16):
        chunk = data[off:off + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {off:04x}  {' '.join(f'{b:02x}' for b in chunk):<47}  |{text}|")
    return "\n".join(lines)


# ---------------------------------------------------------------------- hlavní

def read_udp(pcap_file):
    """Načte PCAP a vrátí seznam ((ip, port) zdroje, (ip, port) cíle, data)."""
    from scapy.all import rdpcap, IP, UDP
    result = []
    for pkt in rdpcap(pcap_file):
        if IP in pkt and UDP in pkt:
            result.append(((pkt[IP].src, pkt[UDP].sport), (pkt[IP].dst, pkt[UDP].dport), bytes(pkt[UDP].payload)))
    return result


def rtp_flows(udp_packets):
    """Rozdělí RTP pakety do toků podle zdrojové a cílové adresy a portu."""
    flows = {}
    for src, dst, data in udp_packets:
        if parse_rtp(data):
            flows.setdefault((src, dst), []).append(data)
    return flows


def assign_keys(udp_packets, flows, key=None, suite="AES_CM_128_HMAC_SHA1_80", verbose=True):
    """Ke každému toku přiřadí klíč. Vrací seznam (tok, klíč, sada, původ klíče)."""
    if key:
        return [(flow, key, suite, "zadán ručně") for flow in flows]
    sdp = find_sdes_keys(udp_packets)
    if not sdp:
        sys.exit("V záznamu není SIP s a=crypto. Zadej klíč parametrem --key.")
    if verbose:
        print("\nKlíče nalezené v SDP (SDES):")
        for s in sdp:
            print(f"  {s['role']:<18} přijímá na {s['ip']}:{s['port']}")
            print(f"  {'':<18} a=crypto {s['suite']} inline:{s['key']}")
    jobs = []
    for flow in flows:
        # tok mířící na adresu jedné strany je šifrovaný klíčem té druhé
        for me, other in ((sdp[0], sdp[1]), (sdp[1], sdp[0])):
            if flow[1] == (me["ip"], me["port"]):
                jobs.append((flow, other["key"], other["suite"], other["role"]))
    return jobs


def decrypt_stream(packets, master_b64, suite, verbose=True):
    """Dešifruje jeden tok. Vrací (přijímač, počty podle stavu, zvuk, payload type, první payload)."""
    rx = SrtpReceiver(master_b64, suite)
    counts = {"OK": 0, "AUTH": 0, "REPLAY": 0, "SHORT": 0}
    audio, pt, first = bytearray(), None, None
    if verbose:
        print(f"  master klíč: {rx.master_key.hex()}")
        print(f"  master sůl:  {rx.master_salt.hex()}")
        print(f"  k_e (šifrování):   {rx.enc_key.hex()}")
        print(f"  k_a (autentizace): {rx.auth_key.hex()}")
        print(f"  k_s (sůl):         {rx.enc_salt.hex()}")
        print()
        print(f"  {'Pkt':>5}  {'SEQ':>5}  {'TS':>10}  {'SSRC':>10}  {'PT':>3}  {'Payload':>7}  Auth")
        print("  " + "-" * 56)
    for i, data in enumerate(packets):
        status, rtp, plain = rx.unprotect(data)
        counts[status] += 1
        if status == "OK":
            audio += plain
            pt = rtp["pt"] if pt is None else pt
            first = plain if first is None else first
        if verbose and rtp and (i < 5 or (status != "OK" and counts[status] <= 5)):
            print(f"  {i:>5}  {rtp['seq']:>5}  {rtp['timestamp']:>10}  0x{rtp['ssrc']:08x}  "
                  f"{rtp['pt']:>3}  {len(plain):>6}B  {status}")
    if verbose:
        print(f"    ... ({len(packets)} paketů celkem)")
    return rx, counts, bytes(audio), pt, first


def main():
    ap = argparse.ArgumentParser(description="Dešifrování SRTP ze zachyceného provozu (RFC 3711)")
    ap.add_argument("pcap", help="zachycený provoz (PCAP)")
    ap.add_argument("--key", help="master klíč a sůl v Base64 (jinak se hledá v SDP)")
    ap.add_argument("--suite", default="AES_CM_128_HMAC_SHA1_80", choices=SUITES, help="sada pro --key")
    ap.add_argument("--out", default=".", help="složka pro WAV soubory")
    args = ap.parse_args()

    print(f"Načítám {args.pcap} ...")
    udp = read_udp(args.pcap)
    flows = rtp_flows(udp)
    jobs = assign_keys(udp, flows, args.key, args.suite)
    if not jobs:
        sys.exit("V záznamu jsem nenašel žádný RTP tok.")

    os.makedirs(args.out, exist_ok=True)
    for n, (flow, key, suite, origin) in enumerate(jobs, 1):
        (src, dst), packets = flow, flows[flow]
        print(f"\nTok {n}: {src[0]}:{src[1]} -> {dst[0]}:{dst[1]}   ({suite}, klíč: {origin})")
        rx, counts, audio, pt, first = decrypt_stream(packets, key, suite)

        print()
        print(f"  Paketů:      {len(packets)}")
        print(f"  Auth OK:     {counts['OK']}")
        print(f"  Auth FAIL:   {counts['AUTH']}")
        if counts["REPLAY"]:
            print(f"  Opakované:   {counts['REPLAY']}")
        if pt in G711 and audio:
            name = "decrypted.wav" if len(jobs) == 1 else f"decrypted_{n}.wav"
            path = os.path.join(args.out, name)
            save_wav(path, audio, pt)
            print(f"  Zvuk:        {len(audio) / 8000:.1f} s, {G711[pt][0]}, uloženo do {path}")
        elif audio:
            print(f"  Zvuk:        payload type {pt} neumím převést do WAV")
        if first:
            print("\n  První dešifrovaný payload:")
            print(hexdump(first))


if __name__ == "__main__":
    main()
