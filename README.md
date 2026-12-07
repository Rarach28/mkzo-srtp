# MKZO — Zadání č. 5: Dešifrování SRTP

## Obsah

| Soubor | Popis |
|--------|-------|
| `index.html` | Prezentační web (otevřít v prohlížeči) |
| `srtp_demo.py` | Python implementace RFC 3711 dešifrování, výstup do WAV |

## Spuštění Python dema

```bash
pip install cryptography scapy
curl -LO https://github.com/gteissier/srtp-decrypt/raw/master/marseillaise-srtp.pcap
python3 srtp_demo.py marseillaise-srtp.pcap
```

Skript vypíše odvozené klíče a výsledek ověření paketů a dešifrovaný zvuk uloží do `decrypted.wav`.

Testovací PCAP: https://github.com/gteissier/srtp-decrypt
