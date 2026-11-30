# -*- coding: utf-8 -*-
"""Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import base64
import hashlib
import hmac
import json
import secrets
import time
import zlib

# ----------------------------------------------------------------------------
# Sessione: mappatura salvabile (opzionalmente cifrata con password)
# ----------------------------------------------------------------------------
SESSION_FORMAT = "prompt-anonymizer-session"


KDF_ITER = 400_000


class SessionError(Exception):
    pass


def _keystream_xor(key, nonce, data):
    """Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore)."""
    out = bytearray()
    n = (len(data) + 31) // 32
    for i in range(n):
        out += hmac.new(key, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
    ks = bytes(out[:len(data)])
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks, "big")).to_bytes(len(data), "big") if data else b""


def _derive(password, salt, iters):
    k = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=64)
    return k[:32], k[32:]


def session_dumps(state, password=None, meta=None):
    """Stato del Faker -> testo JSON (cifrato se password non vuota). meta: tipo (pcap/cartella/testo), origine…
    L'origine (nome del file) resta dentro la parte cifrata; in chiaro solo tipo, data e numero di voci."""
    meta = dict(meta or {})
    meta["created"] = time.strftime("%Y-%m-%d %H:%M:%S")
    meta["entries"] = len(state.get("rows", []))
    payload = {"format": SESSION_FORMAT, "version": 1, "created": meta["created"], "meta": meta, "state": state}
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if not password:
        return json.dumps(payload, ensure_ascii=False, indent=1)
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    ke, km = _derive(password, salt, KDF_ITER)
    ct = _keystream_xor(ke, nonce, zlib.compress(raw, 6))
    head = {"format": SESSION_FORMAT, "version": 1, "encrypted": True,
            "kdf": "pbkdf2-sha256", "iterations": KDF_ITER, "cipher": "hmac-sha256-ctr+zlib",
            "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
            "kind": str(meta.get("kind", ""))[:20], "entries": meta["entries"], "created_at": meta["created"]}
    mac = hmac.new(km, json.dumps(head, sort_keys=True).encode() + ct, hashlib.sha256).digest()
    head["ciphertext"] = base64.b64encode(ct).decode()
    head["mac"] = base64.b64encode(mac).decode()
    return json.dumps(head, indent=1)


def session_info(text):
    """Dati leggibili senza password: {encrypted, kind, entries, created, source}. None se non e' una sessione."""
    try:
        d = json.loads(text)
    except ValueError:
        return None
    if isinstance(d, list):
        return {"encrypted": False, "kind": "mappatura", "entries": len(d), "created": "", "source": ""}
    if not isinstance(d, dict) or d.get("format") != SESSION_FORMAT:
        return None
    if d.get("encrypted"):
        return {"encrypted": True, "kind": str(d.get("kind", "")), "entries": int(d.get("entries", 0) or 0),
                "created": str(d.get("created_at", "")), "source": ""}
    m = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    st = d.get("state") if isinstance(d.get("state"), dict) else {}
    return {"encrypted": False, "kind": str(m.get("kind", "")), "created": str(m.get("created", d.get("created", ""))),
            "entries": int(m.get("entries", len(st.get("rows", [])))), "source": str(m.get("source", ""))}


def session_is_encrypted(text):
    try:
        d = json.loads(text)
    except ValueError:
        return False
    return isinstance(d, dict) and bool(d.get("encrypted"))


def session_loads(text, password=None):
    """Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}]."""
    try:
        d = json.loads(text)
    except ValueError as e:
        raise SessionError("Il file non e' un JSON valido.") from e
    if isinstance(d, list):          # esportazione semplice della mappatura
        try:
            return {"rows": [[x["tipo"], x["originale"], x["falso"]] for x in d]}
        except (KeyError, TypeError) as e:
            raise SessionError("Formato di mappatura non riconosciuto.") from e
    if not isinstance(d, dict) or d.get("format") != SESSION_FORMAT:
        raise SessionError("Non e' un file di sessione di Prompt Anonymizer.")
    if d.get("encrypted"):
        if not password:
            raise SessionError("Il file e' protetto da password.")
        try:
            salt, nonce = base64.b64decode(d["salt"]), base64.b64decode(d["nonce"])
            ct, mac = base64.b64decode(d["ciphertext"]), base64.b64decode(d["mac"])
            iters = int(d["iterations"])
            if not 1000 <= iters <= 5_000_000:
                raise ValueError
        except (KeyError, ValueError, TypeError) as e:
            raise SessionError("File di sessione danneggiato.") from e
        ke, km = _derive(password, salt, iters)
        head = {k: v for k, v in d.items() if k not in ("ciphertext", "mac")}
        want = hmac.new(km, json.dumps(head, sort_keys=True).encode() + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(want, mac):
            raise SessionError("Password errata o file modificato.")
        try:
            d = json.loads(zlib.decompress(_keystream_xor(ke, nonce, ct)).decode("utf-8"))
        except (ValueError, zlib.error) as e:
            raise SessionError("File di sessione danneggiato.") from e
    st = d.get("state")
    if not isinstance(st, dict):
        raise SessionError("File di sessione senza dati.")
    return st
