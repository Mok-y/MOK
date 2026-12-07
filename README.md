# MOK

Jude's private daily briefing, as a home-screen web app.

- The app files here are public; the briefing itself is not.
- `data/current.json` is encrypted (RSA-OAEP-256 + AES-256-GCM) with `pubkey.b64`.
- Only the private key in `vault.json`, locked by Jude's passcode (PBKDF2-SHA256, 600,000 rounds), can open it.
- `tools/seal.py` is what the scheduled MOK run uses to encrypt each briefing.
