# MKZO — Zadání č. 5: Dešifrování SRTP

Odposlech a dešifrování hlasového hovoru chráněného SRTP (RFC 3711).
Vlastní implementace v Pythonu + virtuální laboratoř s hovorem mezi dvěma
softphony.

Prezentační web: `index.html` (otevřít v prohlížeči).

## Obsah

| Soubor / složka | Popis |
|-----------------|-------|
| `index.html` | Prezentační web |
| `srtp_demo.py` | Dešifrování SRTP: klíče ze SDP, KDF, AES-CM, HMAC, replay okno, výstup do WAV |
| `pokusy.py` | Pokusy k bezpečnostní analýze (špatný klíč, změna paketu, přehrání, opakovaný keystream) |
| `lab/` | Virtuální laboratoř (Docker Compose): dva softphony, odposlech, dešifrování |
| `ukazka/` | Záznam jednoho běhu laboratoře a dešifrovaný zvuk |

## Virtuální laboratoř

Potřebuje jen Docker. Spustí hovor mezi dvěma softphony se SRTP (výměna klíčů
SDES), odposlechne ho a dešifruje:

```bash
./lab/run.sh
```

Výstup (`lab/out/`): `hovor.pcap` a dešifrovaný zvuk `decrypted_1.wav`,
`decrypted_2.wav`.

Pokusy nad zachyceným hovorem:

```bash
cd lab && docker compose run --rm decrypt python pokusy.py /out/hovor.pcap
```

## Bez Dockeru

Na přiloženém záznamu z laboratoře:

```bash
pip install cryptography scapy
python3 srtp_demo.py ukazka/hovor.pcap
python3 pokusy.py ukazka/hovor.pcap
```

Na testovacím záznamu k nástroji srtp-decrypt (klíč je v jeho dokumentaci):

```bash
curl -LO https://github.com/gteissier/srtp-decrypt/raw/master/marseillaise-srtp.pcap
python3 srtp_demo.py marseillaise-srtp.pcap --key aSBrbm93IGFsbCB5b3VyIGxpdHRsZSBzZWNyZXRz
```
