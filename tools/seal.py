#!/usr/bin/env python3
"""Seal a MOK briefing record for the public web app.
Usage: python3 seal.py <pubkey.b64> <record.json> <out.json>
Hybrid encryption: random AES-256-GCM key for the data, wrapped with RSA-OAEP (SHA-256).
Only the private key (kept encrypted by Jude's passcode) can open it."""
import base64, json, os, sys, hashlib, gzip
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
pub = serialization.load_der_public_key(base64.b64decode(open(sys.argv[1]).read().strip()))
raw = open(sys.argv[2], "rb").read()
rec = json.loads(raw)  # must be valid JSON
assert rec.get("schema") == "mok.briefing.v1", "not a mok.briefing.v1 record"
key = AESGCM.generate_key(bit_length=256); iv = os.urandom(12)
ct = AESGCM(key).encrypt(iv, gzip.compress(json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode(), 9, mtime=0), None)
ek = pub.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
b = lambda x: base64.b64encode(x).decode()
env = {"v": 1, "alg": "RSA-OAEP-256+A256GCM", "zip": "gzip", "run_id": rec.get("run_id"), "run_key": rec.get("run_key"),
       "ek": b(ek), "iv": b(iv), "ct": b(ct)}
out = json.dumps(env, separators=(",", ":"))
open(sys.argv[3], "w").write(out)
print("sealed", len(out), "bytes sha256", hashlib.sha256(out.encode()).hexdigest()[:16])
