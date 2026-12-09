# Keystore Dashboard

A single-page, browser-only dashboard for Java keystores and certificate files.
Open `index.html` (keep `ks.js` next to it) and drop files onto the loader.
Nothing is uploaded: files are parsed in the page with WebCrypto and a small
built-in parser, with no third-party libraries.

## Supported files

| Format | Extensions | Password |
|---|---|---|
| JKS | `.jks`, `.keystore`, `.truststore` | Optional – used to verify store integrity |
| JCEKS | `.jceks` | Optional – as above (secret-key entries stop parsing) |
| BKS (Bouncy Castle / Android) | `.bks` | Not needed |
| PKCS#12 | `.p12`, `.pfx` | Needed when certificates are encrypted (AES/PBES2, 3DES, RC2-40, RC4) |
| PEM / DER certificates | `.pem`, `.crt`, `.cer`, `.der` | Not needed |

Private keys are never decrypted; only certificates are read.

## What the dashboard shows

- Headline finding and counts: entries, certificates, expired, expiring within 30 and 90 days, weak keys/signatures, private keys
- Validity timeline with a "today" line, soonest expiry first (hover for details, click to open the entry)
- Breakdown by key type, signature algorithm and issuer
- Loaded files with format, encryption, integrity status and per-file unlock
- Sortable, searchable entry table with subject/issuer DNs, SANs, key usage, chain and SHA-1/SHA-256 fingerprints
- Copy as CSV
- Expiry reminders: an .ics calendar file (Google Calendar, Outlook, Apple Calendar) with an all-day event N days
  before each expiry (default 14) and an alert at 9:00 the day before (a
  before-start alarm, which Outlook, Google and Apple Calendar all honour), optionally a second event on the expiry day, plus a per-certificate
  "Google Calendar" link. Events use a stable UID per certificate, so re-importing updates rather than duplicates.

"Weak" means an RSA/DSA key under 2048 bits or an MD5/SHA-1 signature.
A sample keystore (password `changeit`, throwaway demo keys) loads on start.
