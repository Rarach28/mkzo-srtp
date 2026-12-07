#!/usr/bin/env python3
"""
SRTP decryption demo — RFC 3711
Decrypts marseillaise-srtp.pcap using AES-CM-128-HMAC-SHA1-80.

Requirements:
    pip install cryptography scapy

Usage:
    python3 srtp_demo.py marseillaise-srtp.pcap [vystup.wav]

The decrypted audio is saved as a WAV file (default: decrypted.wav).
"""

import sys
import base64
import struct
import hmac
import hashlib
import wave

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from scapy.all import rdpcap, UDP

# Key material (SDES inline: from SDP)
MASTER_KEY_B64 = "aSBrbm93IGFsbCB5b3VyIGxpdHRsZSBzZWNyZXRz"

_raw = base64.b64decode(MASTER_KEY_B64)
MASTER_KEY  = _raw[:16]   # 128 bits
MASTER_SALT = _raw[16:]   # 112 bits (14 bytes)

# RFC 3711 constants
KEY_LEN  = 16   # 128-bit AES key
SALT_LEN = 14   # 112-bit salt
TAG_LEN  = 10   # 80-bit HMAC-SHA1 auth tag

MASK128 = (1 << 128) - 1
MASK112 = (1 << 112) - 1

RTP_HEADER_MIN = 12  # bytes


# AES Counter Mode keystream
def _aes_ctr_keystream(key: bytes, iv_128: int, length: int) -> bytes:
    iv_bytes = (iv_128 & MASK128).to_bytes(16, "big")
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv_bytes), backend=default_backend())
    enc = cipher.encryptor()
    n = (length + 15) // 16
    return (enc.update(b"\x00" * (n * 16)) + enc.finalize())[:length]


# Key Derivation Function (RFC 3711 §4.3.1)
def derive_srtp_keys(master_key: bytes, master_salt: bytes):
    salt112 = int.from_bytes(master_salt, "big") & MASK112
    enc_key  = _aes_ctr_keystream(master_key, (salt112 ^ (0x00 << 48)) << 16, KEY_LEN)
    auth_key = _aes_ctr_keystream(master_key, (salt112 ^ (0x01 << 48)) << 16, 20)
    enc_salt = _aes_ctr_keystream(master_key, (salt112 ^ (0x02 << 48)) << 16, SALT_LEN)
    return enc_key, auth_key, enc_salt


# SRTP payload decryption (RFC 3711 §4.1)
def srtp_decrypt_payload(enc_key: bytes, enc_salt: bytes,
                         ssrc: int, packet_index: int, ciphertext: bytes) -> bytes:
    salt112 = int.from_bytes(enc_salt, "big") & MASK112
    iv = ((salt112 << 16) ^ (ssrc << 64) ^ (packet_index << 16)) & MASK128
    return _aes_ctr_keystream(enc_key, iv, len(ciphertext))


# HMAC-SHA1-80 authentication (RFC 3711 §4.2)
def verify_auth(auth_key: bytes, rtp_data: bytes, auth_tag: bytes, roc: int = 0) -> bool:
    msg = rtp_data + struct.pack(">I", roc)
    expected = hmac.new(auth_key, msg, hashlib.sha1).digest()[:TAG_LEN]
    return hmac.compare_digest(expected, auth_tag)


# RTP header parsing
def parse_rtp(data: bytes):
    if len(data) < RTP_HEADER_MIN:
        return None
    b0, b1 = data[0], data[1]
    version = (b0 >> 6) & 0x3
    if version != 2:
        return None
    has_padding    = (b0 >> 5) & 1
    has_extension  = (b0 >> 4) & 1
    csrc_count     = b0 & 0xF
    marker         = (b1 >> 7) & 1
    payload_type   = b1 & 0x7F
    seq_num, timestamp, ssrc = struct.unpack_from(">HII", data, 2)

    hdr_len = RTP_HEADER_MIN + 4 * csrc_count
    if has_extension and len(data) >= hdr_len + 4:
        ext_len = struct.unpack_from(">H", data, hdr_len + 2)[0]
        hdr_len += 4 + 4 * ext_len

    return {
        "seq":          seq_num,
        "timestamp":    timestamp,
        "ssrc":         ssrc,
        "payload_type": payload_type,
        "header":       data[:hdr_len],
        "payload":      data[hdr_len:],
    }


# G.711 A-law -> 16-bit linear PCM (ITU-T G.711)
def alaw_to_pcm16(sample: int) -> int:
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


ALAW_TABLE = [alaw_to_pcm16(i) for i in range(256)]


def save_wav(path: str, alaw_data: bytes, rate: int = 8000):
    pcm = struct.pack(f"<{len(alaw_data)}h", *(ALAW_TABLE[b] for b in alaw_data))
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(pcm)


# Main
def main():
    pcap_file = sys.argv[1] if len(sys.argv) > 1 else "marseillaise-srtp.pcap"
    wav_file = sys.argv[2] if len(sys.argv) > 2 else "decrypted.wav"

    print(f"Loading {pcap_file} ...")
    packets = rdpcap(pcap_file)

    print("Deriving SRTP session keys from master key ...")
    enc_key, auth_key, enc_salt = derive_srtp_keys(MASTER_KEY, MASTER_SALT)

    print(f"  k_e (enc):  {enc_key.hex()}")
    print(f"  k_a (auth): {auth_key.hex()}")
    print(f"  k_s (salt): {enc_salt.hex()}")
    print()

    rtp_packets = []
    for pkt in packets:
        if UDP in pkt:
            payload = bytes(pkt[UDP].payload)
            rtp = parse_rtp(payload)
            if rtp:
                rtp_packets.append(rtp)

    print(f"Found {len(rtp_packets)} RTP packets")
    print()
    print(f" {'Pkt':>5}  {'SEQ':>5}  {'TS':>8}  {'SSRC':>12}  {'PT':>3}  {'Payload':>8}  Auth")
    print("-" * 60)

    ok = 0
    fail = 0
    roc = 0
    prev_seq = None
    audio = bytearray()

    for i, rtp in enumerate(rtp_packets):
        # ROC (Rollover Counter) handling
        if prev_seq is not None and rtp["seq"] < prev_seq - 0x8000:
            roc += 1
        prev_seq = rtp["seq"]

        packet_index = roc * 0x10000 + rtp["seq"]

        # Strip auth tag
        if len(rtp["payload"]) < TAG_LEN:
            continue
        auth_tag = rtp["payload"][-TAG_LEN:]
        encrypted = rtp["payload"][:-TAG_LEN]

        # Verify auth
        auth_ok = verify_auth(auth_key, rtp["header"] + encrypted, auth_tag, roc)

        # Decrypt
        plaintext = bytes(a ^ b for a, b in zip(
            encrypted,
            srtp_decrypt_payload(enc_key, enc_salt, rtp["ssrc"], packet_index, encrypted)
        ))

        status = "OK" if auth_ok else "FAIL"
        if auth_ok:
            ok += 1
            if rtp["payload_type"] == 8:
                audio += plaintext
        else:
            fail += 1

        if i < 5 or (i < 20 and not auth_ok):
            print(f" {i:>5}  {rtp['seq']:>5}  {rtp['timestamp']:>8}  "
                  f"0x{rtp['ssrc']:08x}  {rtp['payload_type']:>3}  "
                  f"{len(plaintext):>5}B  {status}")

        if i == 5:
            print(f"   ... ({len(rtp_packets)} paketů celkem)")

    print()
    print(f"Výsledky:")
    print(f"  Celkem paketů:   {len(rtp_packets)}")
    print(f"  Auth OK:         {ok}")
    print(f"  Auth FAIL:       {fail}")
    duration_s = len(rtp_packets) * 160 / 8000
    print(f"  Délka audia:     {duration_s:.1f} s  (G.711 a-law, 8 kHz, 20 ms/pkt)")

    if audio:
        save_wav(wav_file, bytes(audio))
        print(f"  Zvuk uložen do:  {wav_file}")
    else:
        print("  Zvuk neuložen (žádný ověřený paket s G.711 A-law).")

    # Print hex dump of first decrypted payload
    rtp0 = rtp_packets[0]
    encrypted0 = rtp0["payload"][:-TAG_LEN]
    plain0 = bytes(a ^ b for a, b in zip(
        encrypted0,
        srtp_decrypt_payload(enc_key, enc_salt, rtp0["ssrc"], rtp0["seq"], encrypted0)
    ))
    print()
    print("Hex dump prvního dekryptovaného payloadu:")
    for row in range(0, min(64, len(plain0)), 16):
        chunk = plain0[row:row+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  {row:04x}  {hex_part:<47}  |{asc_part}|")
    if len(plain0) > 64:
        print(f"  ... (celkem {len(plain0)} B = 20 ms G.711 a-law)")


if __name__ == "__main__":
    main()
