# -*- coding: utf-8 -*-
"""Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import base64
import math
import os
import re
from collections import Counter

# ----------------------------------------------------------------------------
# Utilita'
# ----------------------------------------------------------------------------

def _cpus():
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        return max(1, os.cpu_count() or 1)


def trie_regex(words):
    """Alternativa di molte stringhe come albero di prefissi: la ricerca resta lineare nel testo
    (una alternation piatta con migliaia di voci e' quadratica)."""
    trie = {}
    for w in words:
        node = trie
        for ch in w.lower():
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node):
        end = "" in node
        alts = [re.escape(ch) + build(sub) for ch, sub in sorted(node.items()) if ch != ""]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return "(?:" + body + ")?" if end else body

    return build(trie)


class _EitherSet:
    """Evento 'annulla' che scatta se lo e' uno dei due."""
    def __init__(self, a, b):
        self.a, self.b = a, b

    def is_set(self):
        return bool(self.a is not None and self.a.is_set()) or self.b.is_set()


def shannon(s):
    c, n = Counter(s), len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def b64_plausible(v):
    """True se v (gia' trovato da RE_B64) sembra davvero un blob base64/base64url e non un identificatore o un percorso."""
    core = v.rstrip("=")
    n = len(core)
    up, lo, dg = any(c.isupper() for c in core), any(c.islower() for c in core), any(c.isdigit() for c in core)
    sym = "+" in v or v.endswith("=")
    if not ((dg and (up or lo)) or (up and lo and sym)):
        return False                                    # camelCase / parole / numeri puri
    if "/" in core and not ("+" in core or v.endswith("=")):
        if any(p.isalpha() and p.islower() and len(p) >= 3 for p in core.split("/")):
            return False                                # percorso
    parts = [p for p in re.split(r"[_\-]", core) if p]
    if len(parts) >= 3 and sum(1 for p in parts if re.fullmatch(r"[A-Za-z]{3,}|[A-Z]{2,}\d{1,4}|[a-z]{2,}\d{1,3}", p)) * 2 >= len(parts):
        return False                                    # snake_case / kebab-case / cipher suite (TLS_AES_128_GCM_SHA256)
    if re.fullmatch(r"\d{4}[-_]?\d{2}[-_]?\d{2}.*", core) and not (up and lo):
        return False
    return shannon(core) >= (3.7 if n < 32 else 4.0)


def b64_decode_text(v):
    """Se v e' base64 (anche url-safe, anche senza '=') di un testo leggibile restituisce (testo, urlsafe, padding), altrimenti None."""
    core = v.rstrip("=")
    urlsafe = ("-" in core or "_" in core)
    if urlsafe and ("+" in core or "/" in core):
        return None
    pad = len(v) - len(core)
    try:
        raw = base64.b64decode(core + "=" * (-len(core) % 4), altchars=b"-_" if urlsafe else None, validate=True)
        txt = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if len(txt) < 4 or sum(1 for c in txt if c.isprintable() or c in "\r\n\t") < 0.95 * len(txt):
        return None
    return txt, urlsafe, pad


def luhn_ok(digits):
    tot = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0


def luhn_check_digit(payload):
    tot = 0
    for i, ch in enumerate(reversed(payload)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return (10 - tot % 10) % 10


def _iban_num(s):
    return int("".join(str(int(c, 36)) for c in s))


def iban_ok(s):
    s = s.replace(" ", "").upper()
    if not (15 <= len(s) <= 34 and s.isascii() and s.isalnum()):      # caratteri non ASCII: non e' un IBAN
        return False
    return _iban_num(s[4:] + s[:4]) % 97 == 1


_CF_ODD = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22,
           25, 24, 23]


def cf_check(s15):
    tot = 0
    for i, ch in enumerate(s15.upper()):
        v = ord(ch) - 48 if ch.isdigit() else ord(ch) - 65
        tot += _CF_ODD[v] if i % 2 == 0 else v
    return chr(65 + tot % 26)
