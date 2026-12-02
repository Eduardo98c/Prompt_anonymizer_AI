#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Prompt Anonymizer
=================
Prende un prompt (testo, SQL, JSON, YAML, log, codice...) e restituisce lo stesso
testo con i dati sensibili sostituiti da dati FALSI ma plausibili, mantenendo la
coerenza (lo stesso valore originale -> sempre lo stesso valore falso).

Rileva: nomi/cognomi, email, telefoni, IPv4/IPv6, MAC, codice fiscale, partita IVA,
IBAN, carte di credito, chiavi API/token/JWT/chiavi private, password in
chiave=valore / JSON / YAML / SQL (INSERT, WHERE, SET), URL con credenziali,
hostname, indirizzi stradali, UUID/hash, stringhe ad alta entropia, codici
alfanumerici, username nei percorsi, termini personalizzati, date (numeriche,
ISO, testuali in it/en/fr/de/es, compatte, timestamp Unix) e, a richiesta,
tutti i numeri (con opzioni su decimali, metodo e soglia di cifre).
Si puo' anche marcare solo una parte del testo: "Censura selezione" (forza la
sostituzione), "Proteggi selezione" (non toccare), "Solo selezione".

Nella scheda "Ripristina" si puo' incollare la risposta dell'AI e riottenere
i dati originali al posto di quelli falsi.

Uso:
    python prompt_anonymizer.py            # interfaccia grafica (Tkinter)
    python prompt_anonymizer.py --cli [file]   # da riga di comando (stdin se omesso)

Dipendenze: solo libreria standard. Opzionale: spaCy per un riconoscimento
nomi piu' robusto (pip install spacy && python -m spacy download it_core_news_sm).
"""
import atexit
import base64
import bisect
from array import array
import codecs
import datetime
import functools
import hashlib
import heapq
import hmac
import importlib
import ipaddress
import json
import math
import mmap
import os
import queue
import random
import re
import secrets
import shlex
import shutil
import socket
import string
import struct
import subprocess
import tempfile
import sys
import threading
import time
import uuid
import zipfile
import zlib
from collections import Counter, namedtuple
# @module: compat | Import opzionali (Tkinter) con fallback: senza Tk il motore resta usabile da riga di comando

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
    from tkinter.scrolledtext import ScrolledText
except Exception:  # ambiente senza Tk: il motore resta utilizzabile (--cli)
    tk = None
# @module: data_names | Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

# ----------------------------------------------------------------------------
# Dizionari
# ----------------------------------------------------------------------------
_FIRST = """Marco Mario Luca Giuseppe Giovanni Antonio Francesco Andrea Alessandro Luigi Paolo
Stefano Roberto Davide Matteo Simone Federico Lorenzo Riccardo Fabio Massimo Claudio Daniele
Michele Salvatore Vincenzo Angelo Carlo Enrico Gabriele Giorgio Pietro Alberto Fabrizio
Emanuele Nicola Franco Sergio Mauro Marcello Gianluca Domenico Tommaso Edoardo Giacomo
Filippo Leonardo Manuel Diego Valerio Cristian Christian Maurizio Raffaele Gianni Renato
Bruno Ugo Dario Samuele Alessio Mattia Nicolò Pasquale Rocco Silvio Walter Giulio Cesare
Marta Maria Anna Giulia Francesca Chiara Sara Laura Valentina Elena Martina Alessia
Federica Silvia Paola Roberta Elisa Simona Barbara Monica Daniela Cristina Claudia Stefania
Michela Serena Alessandra Giorgia Elisabetta Veronica Ilaria Eleonora Angela Lucia
Giovanna Teresa Patrizia Antonella Raffaella Manuela Cinzia Irene Beatrice Sofia
Alice Ginevra Greta Emma Giada Noemi Caterina Carla Katia Debora Tiziana Sabrina
Loredana Nadia Rita Gabriella Luisa Margherita Gianna Lorena Ornella
John James Robert Michael William David Richard Joseph Thomas Charles Daniel Matthew
Anthony Mark Paul Steven Andrew Kevin Brian George Edward Peter Jack Mary Patricia
Jennifer Linda Elizabeth Susan Jessica Sarah Karen Emily Hannah Olivia Sophie Pierre
Jean Hans Carlos Juan Jose Miguel Pedro Ana Anne Marie Jacques Michel Klaus Stefan""".split()

_LAST = """Rossi Russo Ferrari Esposito Bianchi Romano Colombo Ricci Marino Greco Bruno Gallo
Conti Mancini Giordano Rizzo Lombardi Moretti Barbieri Fontana Santoro Mariani Rinaldi
Caruso Ferrara Galli Martini Leone Longo Gentile Martinelli Vitale Lombardo Serra Coppola
D'Angelo Marchetti Parisi Ferraro Ferri Fabbri Bianco Marini Grasso Valentini Messina
Sala Gatti Pellegrini Palumbo Sanna Farina Rizzi Monti Cattaneo Morelli Amato Silvestri
Mazza Testa Grassi Pellegrino Carbone Giuliani Benedetti Barone Rossetti Caputo Montanari
Guerra Palmieri Bernardi Martino Maggi Rota Basile Piras Deluca Desantis Deangelis
Smith Johnson Williams Brown Jones Garcia Miller Davis Müller Schmidt Schneider Dubois
Martin Bernard Lopez Gonzalez Fernandez Taylor Anderson Wilson Moore Clark Walker""".split()

FIRST_NAMES = {n.title() for n in _FIRST}
LAST_NAMES = {n.title() for n in _LAST}

PARTICLES = {"de", "di", "del", "della", "dei", "degli", "dell", "da", "dal", "van", "von",
             "la", "lo", "le", "d"}

_STOP = """gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre
dicembre lunedì martedì mercoledì giovedì venerdì sabato domenica january february march
april may june july august september october november december monday tuesday wednesday
thursday friday saturday sunday via viale piazza piazzale corso largo vicolo strada hotel
srl spa sas snc ltd inc gmbh llc select insert update delete from where table create alter
drop order group values into join left right inner outer having limit offset true false none
null string int integer class def import return public private static void name user admin
test data the and for not per con che come dove quando il gli un una nel nella sul sulla
ciao grazie buongiorno salve cordiali saluti please hello dear hi si no ok sql python java
json xml html http https mysql postgres oracle windows linux ubuntu docker error warning
info debug cliente utente nome cognome email password telefono indirizzo codice fiscale
database server host port token key secret id""".split()
STOP = {w.title() for w in _STOP}

FAKE_FIRST = """Elio Nora Ruben Alma Ivo Dora Livio Mirella Teodoro Lidia Orazio Bianca Gaspare
Fiamma Osvaldo Delia Ettore Vera Corrado Ornella Tullio Selene Amedeo Gilda Ignazio Perla
Aldo Ines Romeo Clelia Ottavio Berta Fausto Rina Lando Egle Nestore Marzia Ilario Sabina
Amos Elsa Nilo Tea Vito Lara Oreste Dalia Ciro Fedora""".split()
FAKE_LAST = """Verdelli Tarantola Ghiberti Sorrentini Bellandi Corvetto Pagliaro Mazzantini
Fornaciari Lucarelli Scarpellini Ventresca Occhipinti Tamburini Quadrelli Vercesi Folegatti
Gualandi Pettinari Rovelli Sbarbati Tonelli Ubaldini Vannucci Zampieri Baldelli Cesarini
Dallari Fabrizi Galimberti Landini Marchesini Nardelli Orlandini Pasquini Ridolfi Salvadori
Tedeschi Bonvicini Cavalieri Dragoni Filippini Gambacorta Iacobelli Lazzarini Maffei""".split()
FAKE_STREETS = ["dei Tigli", "dei Mandorli", "Aldo Pescatori", "dei Glicini", "Monte Verde",
                "delle Orchidee", "Carlo Emery", "San Benigno", "dei Cedri", "della Fornace",
                "Ugo Tiranti", "dei Mille Fiori", "Giuseppe Lanza", "delle Magnolie"]
FAKE_CITIES = ["Valmora", "Castelnero", "Rivalta Sesia", "Montebruno", "Pontedoro",
               "San Liberio", "Cervaro Alto", "Fontanile", "Borgoverde", "Alzano Piano"]

SAFE_USERS = {"root", "admin", "administrator", "postgres", "sa", "user", "guest", "default",
              "public", "test", "runner", "ubuntu", "all users", "shared", "mysql", "ec2-user"}
SAFE_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "google.com", "python.org",
              "pypi.org", "npmjs.com", "stackoverflow.com", "microsoft.com", "w3.org",
              "wikipedia.org", "docker.com", "mozilla.org", "apache.org", "oracle.com",
              "mysql.com", "postgresql.org", "openai.com", "anthropic.com", "example.com",
              "example.org", "example.net", "localhost")
CODE_ALLOW = {"SHA1", "SHA256", "SHA512", "SHA384", "UTF8", "UTF16", "UTF32", "IPV4", "IPV6",
              "HTTP2", "TLS12", "TLS13", "BASE64", "OAUTH2", "OPENID", "MD5SUM", "ISO8601",
              "VARCHAR2", "NVARCHAR2", "INT64", "INT32", "UINT64", "UINT32", "FLOAT64",
              "FLOAT32", "SHA224", "SHA3"}
TOKEN_PREFIXES = ("sk-ant-", "sk-proj-", "sk_live_", "sk_test_", "pk_live_", "pk_test_",
                  "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-",
                  "xoxa-", "xoxr-", "xoxs-", "AKIA", "ASIA", "AIza", "sk-", "eyJ")
# @module: checks | Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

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
# @module: constants | Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS


# ----------------------------------------------------------------------------
# Categorie, etichette, colori
# ----------------------------------------------------------------------------
GROUP = {
    "first": "name", "last": "name", "fullname": "name", "org": "name", "user": "name",
    "custom": "custom", "id": "id", "email": "contact", "phone": "contact", "address": "contact",
    "city": "contact", "zip": "contact", "ip": "net", "ipmask": "net", "ipv6": "net",
    "mac": "net",
    "host": "net", "secret": "secret", "cf": "id", "piva": "id", "date": "date",
    "time": "date", "num": "num",
    "iban": "fin", "card": "fin", "uuid": "code", "hash": "code", "code": "code",
    "sqlstr": "sql", "b64": "secret", "hexblob": "secret",
}
GROUP_LABEL = {
    "name": "Nomi", "contact": "Contatti/indirizzi", "net": "Rete", "secret": "Segreti",
    "id": "Identificativi", "fin": "Finanziari", "code": "Codici", "custom": "Personalizzati",
    "sql": "Letterali SQL", "date": "Date e orari", "num": "Numeri",
}
GROUP_COLOR = {
    "name": "#ffe0b8", "contact": "#c4e2ff", "net": "#c6f0dc", "secret": "#ffc4cf",
    "id": "#dccfff", "fin": "#fff0b3", "code": "#dfe4f2", "custom": "#ffcfe8",
    "sql": "#bdeef0", "date": "#e2f0b8", "num": "#d3dcff",
}

# Tema grafico: chiaro, bluastro, accenti indaco/turchese (niente grigio/nero spento)
THEME = {
    "bg": "#eef2fc", "card": "#fbfcff", "soft": "#e1e8fa", "soft_hi": "#d0dafb",
    "tab": "#dfe6f9", "border": "#cfd8f1", "fg": "#1e2a4f", "muted": "#66739a",
    "accent": "#5468ff", "accent_hi": "#4356ee", "accent2": "#14b8c8", "sel": "#c9d3ff",
    "warn": "#c2410c", "danger": "#c2255c",
}

OPTIONS = [
    ("placeholders", "Segnaposto [NOME_1], [IP_2]… invece di dati falsi", False),
    ("names", "Nomi e cognomi (dizionario + euristiche)", True),
    ("spacy", "Riconoscimento nomi con spaCy (se installato)", False),
    ("email", "Email", True),
    ("phone", "Numeri di telefono", True),
    ("ip", "Indirizzi IPv4 / IPv6", True),
    ("ip_mask", "IP parziali (10.10.10.x, 10.10.x.x, 10.x.x.x)", True),
    ("mac", "MAC address", True),
    ("fiscal", "Codice fiscale / Partita IVA", True),
    ("iban", "IBAN e carte di credito", True),
    ("secrets", "Chiavi API, token, JWT, chiavi private", True),
    ("kv", "Chiavi sensibili (password=, \"nome\": ...)", True),
    ("sql", "SQL: INSERT VALUES / WHERE / SET per colonna", True),
    ("sqlall", "SQL: TUTTI i letterali stringa (aggressivo)", False),
    ("urlcred", "URL con credenziali / connection string", True),
    ("hosts", "Hostname e domini", True),
    ("keep_known_hosts", "  ↳ ma non toccare domini pubblici noti (google.com, github.com…)", False),
    ("address", "Indirizzi stradali", True),
    ("ids", "UUID e hash", True),
    ("dates", "Date (tutti i formati)", True),
    ("dates_compact", "Date compatte (20240315) e Unix timestamp", True),
    ("dates_time", "Orari isolati (10:30, 10:30:15, 10:30 PM)", False),
    ("dates_years", "Anni isolati (1950-2049)", False),
    ("numbers", "Numeri (opzioni qui sotto)", False),
    ("entropy", "Stringhe ad alta entropia (token ignoti)", True),
    ("blobs", "Dati codificati/cifrati: base64, base64url, blocchi esadecimali, fingerprint (TLS, cookie, ticket…)", True),
    ("blob_decode", "  ↳ decodifica il base64 testuale e anonimizza anche il contenuto (Basic auth, JSON, XML…)", True),
    ("codes", "Codici alfanumerici MAIUSCOLI (es. AB12CD34)", True),
    ("paths", "Username nei percorsi (C:\\Users\\x, /home/x)", True),
]

# Priorita' (numero basso = vince in caso di sovrapposizione)
P = dict(custom=0, pem=1, token=2, conn=3, kv=4, email=5, iban=6, cf=7, piva=8, card=9,
         ip=10, mac=10, phone=11, address=12, host=13, ids=14, blob=14, entropy=15, code=16,
         names=17, spacy=18, sqlstr=19, date=11, num=20)

# Opzioni mostrate nella scheda "Date e numeri" invece che in "Rilevamento"
DATE_NUM_KEYS = {"dates", "dates_compact", "dates_time", "dates_years", "numbers"}

Match = namedtuple("Match", "start end cat prio extra")
Item = namedtuple("Item", "start end out_start out_end cat orig fake")
Result = namedtuple("Result", "text items")
Finding = namedtuple("Finding", "kind cat value count line ctx")
# @module: patterns | Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

# ----------------------------------------------------------------------------
# Espressioni regolari
# ----------------------------------------------------------------------------
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)")
RE_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{3,39}(?![\w:])")
# IP mascherati: ottetti numerici seguiti da jolly (x, xx, xxx, X, *) solo in coda:
# 10.10.10.x  10.10.x.x  10.x.x.x  192.168.1.*
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_WILD = r"(?:[xX]{1,3}|\*)"
RE_IPMASK = re.compile(
    r"(?<![\w.])(?:" + r"\.".join([_OCT, _OCT, _OCT, _WILD]) + "|"
    + r"\.".join([_OCT, _OCT, _WILD, _WILD]) + "|"
    + r"\.".join([_OCT, _WILD, _WILD, _WILD]) + r")(?![\w*])(?!\.\d)")
RE_MAC = re.compile(
    r"(?<![\w:\-])(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}(?![\w:\-])"
    r"|(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])")
RE_CF = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{6}[0-9LMNPQRSTUVlmnpqrstuv]{2}[ABCDEHLMPRSTabcdehlmprst]"
    r"[0-9LMNPQRSTUVlmnpqrstuv]{2}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{3}[A-Za-z](?![A-Za-z0-9])")
RE_PIVA = re.compile(
    r"(?i)(?:p\.?\s*iva|partita\s+iva|vat(?:\s+number)?|\biva)\s*[:.nr°]*\s*(?:IT)?\s*(\d{11})(?!\d)"
    r"|(?<![A-Za-z0-9])IT(\d{11})(?!\d)")
RE_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])")
RE_CARD = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")
RE_PHONE = re.compile(
    r"(?<![\w.])(?:(?:\+|00)39[ .\-]?)?3\d{2}[ .\-]?\d{3}[ .\-]?\d{3,4}(?![\w])"
    r"|(?<![\w.])(?:(?:\+|00)39[ .\-]?)?0\d{1,3}[ ./\-]\d{5,8}(?!\d)"
    r"|(?<![\w.])\+\d{1,3}[ .\-]?\(?\d{1,4}\)?(?:[ .\-]?\d{2,4}){2,4}(?!\d)")
RE_HOST = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|it|org|net|io|eu|dev|cloud|local|lan|internal|corp|intra|int|biz|info|edu|gov|co|uk|de|fr|es|ch|app|ai|xyz|online|site|tech|srl)\b")
RE_ADDRESS = re.compile(
    r"\b(?:Via|Viale|Piazza|Piazzale|Corso|Largo|Vicolo|Strada|Contrada|Località|Lungomare)\s+"
    r"(?:(?:dei|degli|delle|del|della|di|d'|dell')\s*)?[A-ZÀ-Ý][\w'’À-ÿ.]*"
    r"(?:\s+[A-ZÀ-Ý][\w'’À-ÿ.]*){0,3}(?:,?\s*(?:n\.?\s*)?\d{1,4}[A-Za-z]?)?"
    r"|\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b")
RE_UUID = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")
RE_HASH = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])")
RE_ENTROPY = re.compile(r"(?<![\w+=.\-])[A-Za-z0-9_\-+=]{20,}(?![\w+=\-])")
RE_B64 = re.compile(r"(?<![A-Za-z0-9+/_=\-])[A-Za-z0-9+/_\-]{24,}={0,2}(?![A-Za-z0-9+/_=\-])")
RE_BASIC = re.compile(r"\b(?:Basic|Negotiate|NTLM)\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])", re.I)
RE_HEXBLOB = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){16,}(?![0-9A-Za-z])")
RE_HEXCOLON = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{2}[:\-]){15,}[0-9A-Fa-f]{2}(?![0-9A-Za-z:])")
RE_CODE1 = re.compile(r"\b(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{7,24}\b")
RE_CODE2 = re.compile(r"\b[A-Z]{2,6}[-_/]\d{3,12}\b")
RE_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
RE_TOKENS = [
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9\-_]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*"),
]
RE_BEARER = re.compile(r"(?i)\b(?:Bearer|Basic)[ \t]+(?P<val>[A-Za-z0-9\-._~+/]{12,}=*)")
RE_CONN = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?P<user>[^\s:/@'\"]+):(?P<pw>[^\s@/'\"]+)@(?P<host>[^\s/:?#'\"]+)")
RE_QKV = re.compile(
    r"""(?P<key>["'`]?[A-Za-z_][\w.\-]{0,60}["'`]?)[ \t]*(?:=>|:=|[:=])[ \t]*(?P<q>["'`])(?P<val>(?:\\.|(?!(?P=q))[^\n\\])*)(?P=q)""")
RE_LKV = re.compile(
    r"""(?m)^(?P<pre>[ \t\-]*(?:export[ \t]+|set[ \t]+)?)(?P<key>[A-Za-z_][\w.\-]{0,60})[ \t]*(?P<sep>[:=])[ \t]*(?P<val>[^\s"'`#{\[<$%:@(][^\r\n#]*?)[ \t]*[,;]?[ \t]*$""")
# chiave=valore "in linea", anche a meta' frase o riga (es. «..., password=abc, ...»): conta solo se la chiave e' sensibile
RE_IKV = re.compile(
    r"""(?<![\w.\-])(?=(?P<key>[A-Za-z_][\w.\-]{0,60}))(?P=key)[ \t]*[:=][ \t]*(?![/\\])(?P<val>[^\s"'`,;&<>()\[\]{}#=]{2,})""")
RE_CLI = re.compile(
    r"""(?i)(?<![\w])--?(?:password|passwd|pwd|pass|token|secret|api[-_]?key|access[-_]?key)(?:=|[ \t]+)(?P<q>["']?)(?P<val>[^\s"']+)(?P=q)""")
RE_SQLPW = re.compile(r"""(?i)(?:IDENTIFIED[ \t]+BY|PASSWORD)[ \t]+(?P<q>['"])(?P<val>[^'"\n]+)(?P=q)""")
RE_INSERT = re.compile(r"(?i)INSERT\s+(?:IGNORE\s+)?INTO\s+[^\s(]+\s*\(([^)]*)\)\s*VALUES\s*")
RE_SQLSTR = re.compile(r"'((?:[^'\\\n]|''|\\.)*)'")
RE_PATH = re.compile(r"(?i)(?:[A-Z]:\\Users\\|/home/|/Users/)(?P<u>[^\\/\s\"'<>|:*?]+)")
RE_TITLE = re.compile(
    r"(?i)\b(?:Sig|Sigg|Signor|Signora|Signorina|Dott|Dottor|Dottoressa|Ing|Avv|Prof|Professor|"
    r"Geom|Rag|Arch|Mr|Mrs|Ms|Miss|Dr|Don|Cav|Egr|Spett)\.?(?:ssa|ra|na)?\.?[ \t]*$")
_CAP = r"[A-ZÀ-Ý](?:['’]?[A-Za-zÀ-ÿ])+"
RE_JOINED_NAME = re.compile(r"(?<![A-Za-z])([A-Za-z]{3,})([_.\-])(?=([A-Za-z]{3,})(?![A-Za-z]))")
RE_CAPSEQ = re.compile(r"(?<![\w@./\-])" + _CAP + r"(?:[ \t]+" + _CAP + r"){0,3}(?![\w@])")
RE_WORD = re.compile(r"[^\W\d_]+(?:['’][^\W\d_]+)?")

# ---- date e numeri ---------------------------------------------------------
DEFAULT_NUM = {"decimals": "all", "mode": "random", "scale_pct": 30, "min_digits": 2,
               "skip_years": True}
NUM_DECIMALS = [("all", "Censura anche i decimali"),
                ("int", "Censura solo la parte intera"),
                ("skip", "Ignora i numeri decimali")]
NUM_MODES = [("random", "Cifre casuali (stessa lunghezza)"),
             ("keep_first", "Mantieni la prima cifra"),
             ("scale", "Variazione ± % (stesso ordine di grandezza)")]

MONTHS = {
    "it": [("gennaio", "gen"), ("febbraio", "feb"), ("marzo", "mar"), ("aprile", "apr"),
           ("maggio", "mag"), ("giugno", "giu"), ("luglio", "lug"), ("agosto", "ago"),
           ("settembre", "set"), ("ottobre", "ott"), ("novembre", "nov"), ("dicembre", "dic")],
    "en": [("january", "jan"), ("february", "feb"), ("march", "mar"), ("april", "apr"),
           ("may", "may"), ("june", "jun"), ("july", "jul"), ("august", "aug"),
           ("september", "sep"), ("october", "oct"), ("november", "nov"), ("december", "dec")],
    "fr": [("janvier", "janv"), ("février", "févr"), ("mars", "mar"), ("avril", "avr"),
           ("mai", "mai"), ("juin", "juin"), ("juillet", "juil"), ("août", "août"),
           ("septembre", "sept"), ("octobre", "oct"), ("novembre", "nov"), ("décembre", "déc")],
    "de": [("januar", "jan"), ("februar", "feb"), ("märz", "mär"), ("april", "apr"),
           ("mai", "mai"), ("juni", "jun"), ("juli", "jul"), ("august", "aug"),
           ("september", "sep"), ("oktober", "okt"), ("november", "nov"), ("dezember", "dez")],
    "es": [("enero", "ene"), ("febrero", "feb"), ("marzo", "mar"), ("abril", "abr"),
           ("mayo", "may"), ("junio", "jun"), ("julio", "jul"), ("agosto", "ago"),
           ("septiembre", "sep"), ("octubre", "oct"), ("noviembre", "nov"), ("diciembre", "dic")],
}
MONTH_LOOKUP = {}
for _lang, _rows in MONTHS.items():
    for _i, (_full, _abbr) in enumerate(_rows):
        MONTH_LOOKUP.setdefault(_full, (_lang, _i, "full"))
        MONTH_LOOKUP.setdefault(_abbr, (_lang, _i, "abbr"))
# "may" e' anche un verbo inglese: lo accetto solo se c'e' un anno ("5 may 2024")
for _w, _v in (("sett", ("it", 8, "abbr")), ("setiembre", ("es", 8, "full")),
               ("may", ("en", 4, "abbr"))):
    MONTH_LOOKUP[_w] = _v
_MF = "|".join(re.escape(w) for w in sorted(
    (w for w, v in MONTH_LOOKUP.items() if v[2] == "full"), key=len, reverse=True))
_MA = "|".join(re.escape(w) for w in sorted(
    (w for w, v in MONTH_LOOKUP.items() if v[2] == "abbr"), key=len, reverse=True))

_PRE = r"(?<![\w.:/\-+])"
_D = r"(?:0?[1-9]|[12]\d|3[01])"
_DS = _D + r"(?:\s?(?:º|°|ª|st|nd|rd|th|er)|\.)?"
_SEP = r"(?:\s+(?:of|di|de|del)\s+|\s*[\-/]\s*|\s+)"
_YS = r"(?:,?\s+|\s*[\-/]\s*|\s+(?:di|de|del|of)\s+)"
_Y = r"(?:19|20)\d{2}"
_TIME_OPT = (r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?"
             r"(?:\s?(?:Z|[+-]\d{2}(?::?\d{2})?))?)?")

# 2024-03-15, 2024/03/15, 2024.03.15 (+ orario/fuso opzionale)
RE_D_ISO = re.compile(
    _PRE + r"(?:19|20)\d{2}([/.\-])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])"
    r"(?!\d|[/.\-]\d)" + _TIME_OPT)
# 15/03/2024, 15-3-24, 03/15/2024, 15.03.2024 (validato nel codice)
RE_D_DMY = re.compile(
    _PRE + r"(\d{1,2})([/.\-])(\d{1,2})\2((?:19|20)\d{2}|\d{2})(?!\d|[/.\-]\d)" + _TIME_OPT)
# 15 marzo 2024, 1° gennaio, March 15th, 2024, 15-mar-2024, marzo 2024, 5 Sept. 2023 ...
RE_D_TEXT = [
    re.compile(_PRE + _DS + _SEP + r"(?:" + _MF + r")\b(?:" + _YS + _Y + r"(?!\d))?", re.I),
    re.compile(_PRE + _DS + _SEP + r"(?:" + _MA + r")\b\.?" + _YS + _Y + r"(?!\d)", re.I),
    re.compile(_PRE + r"(?:" + _MF + r")\b\.?\s+" + _DS + r"(?!\d)(?:" + _YS + _Y + r"(?!\d))?",
               re.I),
    re.compile(_PRE + r"(?:" + _MA + r")\b\.?\s+" + _DS + r"(?!\d)" + _YS + _Y + r"(?!\d)", re.I),
    re.compile(_PRE + r"(?:" + _MF + r"|" + _MA + r")\b\.?(?:,?\s+|\s*[\-/]\s*)" + _Y + r"(?!\d)",
               re.I),
]
# 20240315, 20240315T103000Z, 20240315_103000
RE_D_COMPACT = re.compile(
    r"(?<![\w.])(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"(?:T\d{6}Z?|_\d{6})?(?!\w)")
# Unix timestamp in secondi (10 cifre) o millisecondi (13), anni ~2011-2033
RE_D_EPOCH = re.compile(r"(?<![\w.])1[3-9]\d{8}(?:\d{3})?(?!\w)")
RE_TIME = re.compile(
    r"(?<![\w:.])(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:[.,]\d{1,6})?)?"
    r"(?:\s?[AaPp]\.?[Mm]\.?)?(?![\w:])")
RE_YEAR = re.compile(r"(?<![\w.,/:\-])(?:19[5-9]\d|20[0-4]\d)(?!\w)(?![.,]\d)")
# numeri: 42, 1.234,56, 1,234,567.89, 3.14 (non versioni 1.2.3, non pezzi di date/orari)
RE_NUM = re.compile(
    r"(?<![\w.,/:])(?<!\d-)(\d{1,3}(?:[.,']\d{3})+|\d+)(?:[.,](\d+))?"
    r"(?!\d)(?![.,]\d|[:/]\d|-\d)")
# @module: faker | Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

PLACEHOLDER = re.compile(r"^(?:[\*xX•#\-_.]+|null|none|true|false|nan|undefined|nil|\?)$", re.I)

KEY_CATS = [
    ("secret", {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey",
                "credential", "credentials", "bearer", "salt", "psw", "pswd", "privatekey",
                "accesskey", "secretkey", "authtoken"}),
    ("email", {"email", "mail", "pec", "emailaddress"}),
    ("phone", {"phone", "telefono", "tel", "cell", "cellulare", "mobile", "fax", "telephone",
               "whatsapp"}),
    ("iban", {"iban"}),
    ("cf", {"cf", "codicefiscale", "fiscalcode", "taxcode", "codfiscale", "ssn"}),
    ("piva", {"piva", "vat", "partitaiva", "vatnumber"}),
    ("card", {"cardnumber", "creditcard", "ccnumber", "pan", "cvv", "cvc"}),
    ("last", {"cognome", "surname", "lastname", "lname", "familyname"}),
    ("first", {"nome", "firstname", "fname", "givenname", "forename"}),
    ("fullname", {"name", "fullname", "nominativo", "owner", "customer", "cliente", "author",
                  "autore", "referente", "intestatario", "destinatario", "mittente", "contact",
                  "contatto", "employee", "dipendente", "paziente", "patient"}),
    ("address", {"address", "indirizzo", "street", "addr", "via", "residenza", "domicilio"}),
    ("city", {"city", "citta", "comune", "town", "localita"}),
    ("zip", {"zip", "cap", "postcode", "postalcode"}),
    ("user", {"user", "username", "login", "utente"}),
    ("date", {"birth", "nascita", "dob", "birthdate", "datanascita"}),
    ("host", {"host", "hostname", "server", "domain", "dominio"}),
]
NON_PERSON = {"table", "file", "column", "class", "schema", "database", "db", "module", "package",
              "function", "field", "key", "type", "path", "dir", "image", "project", "app",
              "service", "env", "tag", "label", "node", "container", "bucket", "repo", "host",
              "variable", "var", "param", "parameter", "property", "attribute", "index", "view",
              "constraint", "role", "group", "team", "city", "plugin", "job", "task", "branch"}


@functools.lru_cache(maxsize=4096)
def key_category(key):
    k = key.strip("\"'`").split(".")[-1]
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", k) if w]
    joined = "".join(words)
    for cat, vocab in KEY_CATS:
        hit = joined in vocab or any(w in vocab for w in words) or \
            (cat == "secret" and any(s in joined for s in ("apikey", "secretkey", "accesskey",
                                                           "privatekey", "clientsecret", "authtoken")))
        if not hit:
            continue
        if cat in ("fullname", "first", "last") and any(w in NON_PERSON for w in words):
            continue
        if cat in ("user", "fullname", "first", "last") and "agent" in words:      # User-Agent non e' una persona
            continue
        return cat
    return None


def is_stop_word(t):
    return t in STOP


def person_shape(v):
    return bool(re.fullmatch(r"[^\W\d_][^\W\d_ .'’\-]*(?:[ .'’\-]+[^\W\d_][^\W\d_ .'’\-]*){0,3}", v.strip())) \
        and len(v) <= 60


# ----------------------------------------------------------------------------
# Generatore di dati falsi (coerente)
# ----------------------------------------------------------------------------
LOWER_KEY = {"email", "host", "user", "id"}

# etichette dei segnaposto ([NOME_1], [IP_2]...) per categoria
PH_LABEL = {
    "first": "NOME", "last": "COGNOME", "fullname": "NOME", "email": "EMAIL", "phone": "TEL",
    "ip": "IP", "ipmask": "IP", "ipv6": "IP", "mac": "MAC", "cf": "CF", "piva": "PIVA",
    "iban": "IBAN", "card": "CARTA", "uuid": "UUID", "hash": "HASH", "address": "INDIRIZZO",
    "city": "CITTA", "zip": "CAP", "host": "HOST", "user": "UTENTE", "org": "AZIENDA",
    "custom": "ENTITA", "id": "MATRICOLA", "sqlstr": "VALORE", "date": "DATA", "time": "ORA", "num": "NUM",
    "secret": "SEGRETO", "code": "CODICE", "b64": "BLOB", "hexblob": "BLOB",
}


class Faker:
    def __init__(self):
        self.rng = random.Random()
        self.map = {}       # (cat, orig) -> fake
        self.reverse = {}   # fake.lower() -> (orig, cat)
        self.rows = []      # (cat, orig, fake)
        self.counter = Counter()
        self.text_l = ""
        self.num_opts = dict(DEFAULT_NUM)
        self.ipmap = {}     # prefisso IPv4 originale -> ottetto falso
        self.ipused = {}    # prefisso IPv4 falso -> ottetti gia' usati
        self.avoid = frozenset()    # IP originali da non usare come falsi (es. tutti quelli di una cattura)
        self.text_nums = set()
        self.glued = set()   # falsi numerici seguiti dai decimali originali (modo "solo intera")
        self.loaded = False            # True se la mappatura arriva da una sessione caricata
        self.placeholders = False      # True: [NOME_1], [IP_2]... invece di dati plausibili
        self.ph_counter = Counter()

    def set_text(self, text, light=False):
        if light or len(text) > LIGHT_TEXT:
            # testi grandi: niente controllo "il falso compare gia' nel testo" (costerebbe
            # una scansione completa del testo per ogni valore sostituito)
            self.text_l, self.text_nums = "", set()
            return
        self.text_l = text.lower()
        # numeri (e loro parti) presenti nel testo: un falso uguale a uno di questi
        # renderebbe ambiguo il ripristino
        toks = re.findall(r"\d+(?:[.,']\d+)*", text)
        self.text_nums = set(toks) | {x for t in toks for x in re.split(r"[.,']", t)}

    # -- utilita' ----------------------------------------------------------
    def _unique(self, gen):
        for _ in range(80):
            f = gen()
            low = f.lower()
            if low not in self.reverse and low not in self.text_l:
                return f
        return gen() + str(self.rng.randint(10, 99))

    def _rand_like(self, s, hexmode=False):
        r, out = self.rng, []
        for ch in s:
            if ch.isdigit():
                out.append(r.choice(string.digits))
            elif ch.isalpha():
                if hexmode:
                    c = r.choice("abcdef")
                    out.append(c.upper() if ch.isupper() else c)
                else:
                    out.append(r.choice(string.ascii_uppercase if ch.isupper() else string.ascii_lowercase))
            else:
                out.append(ch)
        return "".join(out)

    def fake_like(self, s):
        for p in TOKEN_PREFIXES:
            if s.startswith(p) and len(s) > len(p):
                return p + self.fake_like(s[len(p):])
        return self._rand_like(s)

    def _ph(self, label):
        """Segnaposto numerato per etichetta: [NOME_1], [NOME_2]..."""
        while True:
            self.ph_counter[label] += 1
            f = f"[{label}_{self.ph_counter[label]}]"
            if f.lower() not in self.reverse:
                return f

    # -- nomi ----------------------------------------------------------------
    def _name_token(self, tok, kind):
        key = ("name", tok.lower())
        if key not in self.map:
            pool = FAKE_FIRST if kind == "first" else FAKE_LAST
            if self.placeholders:
                f = self._ph("NOME" if kind == "first" else "COGNOME")
            else:
                f = self._unique(lambda: self.rng.choice(pool))
            self.map[key] = f
            orig = tok.title() if tok.isupper() else tok
            self.reverse[f.lower()] = (orig, "name")
            self.rows.append(("name", tok, f))
        f = self.map[key]
        if f.startswith("["):
            return f
        if tok.isupper() and len(tok) > 1:
            return f.upper()
        if tok.islower():
            return f.lower()
        return f

    def _tokens(self, orig, kind):
        idx = [0]

        def rep(m):
            t = m.group()
            if t.lower() in PARTICLES or len(t) < 2:
                return t
            k = kind or ("first" if idx[0] == 0 else "last")
            idx[0] += 1
            return self._name_token(t, k)
        return RE_WORD.sub(rep, orig)

    # -- API -------------------------------------------------------------------
    def fake(self, cat, orig):
        if cat in ("first", "last"):
            return self._tokens(orig, cat)
        if cat == "fullname":
            return self._tokens(orig, None)
        key = (cat, orig.lower() if cat in LOWER_KEY else orig)
        if key in self.map:
            return self.map[key]
        if cat in ("user", "id"):                        # lo stesso valore e' un solo falso, sia come utente sia come matricola
            alt = self.map.get(("id" if cat == "user" else "user", orig.lower()))
            if alt is not None:
                self.map[key] = alt
                return alt
        if self.placeholders:
            label = "IP" if (cat == "host" and RE_IPV4.fullmatch(orig)) else PH_LABEL.get(cat, cat.upper())
            f = self._ph(label)
        else:
            f = self._gen(cat, orig)
            for _ in range(40):
                if f.lower() not in self.reverse or cat in ("ipmask", "num"):
                    break
                f = self._gen(cat, orig)
        self.map[key] = f
        self.reverse[f.lower()] = (orig, cat)
        self.rows.append((cat, orig, f))
        return f

    # -- sessione (salvataggio/ripresa della mappatura) -------------------------
    def export_state(self):
        return {
            "rows": [list(r) for r in self.rows],
            "glued": sorted(self.glued),
            "counter": dict(self.counter),
            "ph_counter": dict(self.ph_counter),
            "ipmap": [[list(k), v] for k, v in self.ipmap.items()],
            "ipused": [[list(k), sorted(v)] for k, v in self.ipused.items()],
            "num_opts": dict(self.num_opts),
            "placeholders": self.placeholders,
        }

    def import_state(self, st):
        """Ricostruisce mappe dirette e inverse a partire dalle righe (cat, originale, falso)."""
        self.map, self.reverse, self.rows = {}, {}, []
        for cat, orig, fake in st.get("rows", []):
            if not (isinstance(cat, str) and isinstance(orig, str) and isinstance(fake, str)):
                raise ValueError("riga di mappatura non valida")
            if cat == "name":
                self.map[("name", orig.lower())] = fake
                self.reverse[fake.lower()] = (orig.title() if orig.isupper() else orig, "name")
            else:
                self.map[(cat, orig.lower() if cat in LOWER_KEY else orig)] = fake
                self.reverse[fake.lower()] = (orig, cat)
            self.rows.append((cat, orig, fake))
        self.glued = {str(x) for x in st.get("glued", [])}
        self.counter = Counter({str(k): int(v) for k, v in (st.get("counter") or {}).items()})
        self.ph_counter = Counter({str(k): int(v) for k, v in (st.get("ph_counter") or {}).items()})
        self.ipmap = {tuple(k): int(v) for k, v in st.get("ipmap", [])}
        self.ipused = {tuple(k): {int(x) for x in v} for k, v in st.get("ipused", [])}
        if isinstance(st.get("num_opts"), dict):
            self.num_opts = {**DEFAULT_NUM, **st["num_opts"]}
        self.placeholders = bool(st.get("placeholders"))
        self.loaded = True

    def duplicates(self):
        """Falsi assegnati a piu' originali (ripristino ambiguo): {falso: [originali]}. Vuoto = mappatura sana."""
        seen = {}
        for _cat, orig, fake in self.rows:
            seen.setdefault(fake.lower(), []).append(orig)
        return {f: o for f, o in seen.items() if len(set(o)) > 1}

    def merge_state(self, st):
        """Aggiunge a questa mappatura le voci di un'altra sessione senza toccare quelle gia' presenti.
        Un conflitto (stesso originale con falso diverso, o stesso falso per originali diversi) tiene la voce
        attuale. Restituisce (aggiunte, conflitti)."""
        other = Faker()
        other.import_state(st)
        added = conflicts = 0
        for cat, orig, fake in other.rows:
            key = ("name", orig.lower()) if cat == "name" else (cat, orig.lower() if cat in LOWER_KEY else orig)
            if key in self.map:
                if self.map[key] != fake:
                    conflicts += 1
                continue
            if fake.lower() in self.reverse:
                conflicts += 1
                continue
            self.map[key] = fake
            self.reverse[fake.lower()] = ((orig.title() if orig.isupper() else orig) if cat == "name" else orig, cat)
            self.rows.append((cat, orig, fake))
            added += 1
        self.glued |= other.glued
        for k, v in other.counter.items():
            self.counter[k] = max(self.counter[k], v)
        for k, v in other.ph_counter.items():
            self.ph_counter[k] = max(self.ph_counter[k], v)
        for k, v in other.ipmap.items():
            self.ipmap.setdefault(k, v)
        for k, v in other.ipused.items():
            self.ipused.setdefault(k, set()).update(v)
        return added, conflicts

    def restore_spans(self, text, numbers=True):
        """[(inizio, fine, originale)] non sovrapposti: dove nel testo ci sono falsi e con cosa sostituirli."""
        key = (len(self.reverse), len(self.glued), bool(numbers))
        cache = getattr(self, "_rs_cache", None)
        if cache is None or cache[0] != key:
            fakes = [f for f, (_, c) in self.reverse.items() if numbers or c != "num"]
            if not fakes:
                self._rs_cache = (key, [])
                return []
            plain = [f for f in fakes if f not in self.glued]
            glued = [f for f in fakes if f in self.glued]
            pats = []
            # Un falso numerico NON va ripristinato dentro a un altro numero (es. "3" in "3.14"),
            # tranne quando e' nato attaccato ai decimali originali ("solo parte intera"):
            # per quelli (self.glued) il lookahead sui decimali non si applica.
            # Alberi di prefissi (ricerca lineare nel testo anche con decine di migliaia di falsi);
            # i falsi molto lunghi (blob) restano fuori dall'albero, per non annidare migliaia di livelli.
            for group, tail in ((plain, r"(?![\w])(?![.,]\d)"), (glued, r"(?![\w])")):
                short = [f for f in group if len(f) <= 100]
                longf = sorted((f for f in group if len(f) > 100), key=len, reverse=True)
                alts = ([trie_regex(short)] if short else []) + [re.escape(f) for f in longf]
                if alts:
                    pats.append(re.compile(r"(?<![\w])(?<!\d[.,])(?:" + "|".join(alts) + r")" + tail, re.I))
            self._rs_cache = cache = (key, pats)
        pats = cache[1]
        if not pats:
            return []

        def rep(m):
            orig, cat = self.reverse[m.group().lower()]
            if cat == "name" and not m.group().startswith("["):
                g = m.group()
                if g.isupper() and len(g) > 1:
                    return orig.upper()
                if g.islower():
                    return orig.lower()
            return orig
        hits = []
        for pat in pats:
            hits.extend(pat.finditer(text))
        hits.sort(key=lambda m: (m.start(), -(m.end() - m.start())))
        out, pos = [], 0
        for m in hits:
            if m.start() < pos:
                continue
            out.append((m.start(), m.end(), rep(m)))
            pos = m.end()
        return out

    def restore(self, text, numbers=True, stats=None):
        """stats: lista [n] che, se data, conta i valori originali reinseriti."""
        spans = self.restore_spans(text, numbers)
        if not spans:
            return text
        if stats is not None:
            stats[0] += len(spans)
        out, pos = [], 0
        for a, b, r in spans:
            out.append(text[pos:a])
            out.append(r)
            pos = b
        out.append(text[pos:])
        return "".join(out)

    # -- numeri, date, orari ---------------------------------------------------
    def _fake_num(self, orig):
        o = {**DEFAULT_NUM, **self.num_opts}
        r = self.rng
        pos = [i for i, c in enumerate(orig) if c.isdigit()]
        if not pos:
            return orig
        d = "".join(orig[i] for i in pos)
        n_dig = len(d)
        mode = o["mode"]
        if n_dig == 1 and mode in ("keep_first", "scale"):
            mode = "random"      # con una sola cifra non c'e' margine di variazione
        nd = d
        for _ in range(30):
            if mode == "scale":
                pct = max(1, min(90, int(o["scale_pct"])))
                f = 1 + r.choice([-1, 1]) * r.uniform(pct / 200, pct / 100)
                val = int(d)
                new = int(round(val * f))
                if new == val:
                    new = val + 1 if val < 10 ** n_dig - 1 else val - 1
                new = max(0, min(10 ** n_dig - 1, new))
                nd = str(new).zfill(n_dig)
                if d[0] != "0" and nd[0] == "0":
                    nd = "1" + nd[1:]
            else:
                out = []
                for k, ch in enumerate(d):
                    if k == 0 and mode == "keep_first":
                        out.append(ch)
                    elif k == 0 and ch != "0":
                        out.append(r.choice("123456789"))
                    else:
                        out.append(r.choice(string.digits))
                nd = "".join(out)
            if nd != d:
                break
        it = iter(nd)
        return "".join(next(it) if c.isdigit() else c for c in orig)

    def _shift_year(self, y):
        ny = y + self.rng.choice([-1, 1]) * self.rng.randint(1, 6)
        ny = max(1950, min(2049, ny))
        return ny if ny != y else y - 1

    def _fake_time(self, s):
        """Sostituisce la prima ora hh:mm[:ss] trovata in s con una casuale valida."""
        if not s:
            return s
        r = self.rng
        ampm = re.search(r"[AaPp]\.?[Mm]", s) is not None

        def rep(m):
            hh = r.randint(1, 12) if ampm else r.randint(0, 23)
            out = f"{hh:0{len(m.group(1))}d}:{r.randint(0, 59):02d}"
            if m.group(3) is not None:
                out += f":{r.randint(0, 59):02d}"
            return out
        return re.sub(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", rep, s, count=1)

    def _fake_numdate(self, d):
        r = self.rng
        parts = re.split(r"([/.\-])", d)
        nums, seps = parts[0::2], parts[1::2]
        if len(nums) != 3:
            return self._rand_like(d)
        widths = [len(x) for x in nums]
        vals = [int(x) for x in nums]
        if widths[0] == 4:
            roles = ("y", "m", "d")
        elif vals[0] > 12:
            roles = ("d", "m", "y")
        elif vals[1] > 12:
            roles = ("m", "d", "y")
        else:
            roles = ("d", "m", "y")        # ambiguo: assumo giorno/mese (stile italiano)
        out = []
        for role, w, v in zip(roles, widths, vals):
            if role == "y":
                if w == 4:
                    nv = self._shift_year(v)
                else:
                    nv = self._shift_year(2000 + v if v < 50 else 1900 + v) % 100
            elif role == "m":
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 12)
            else:
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 28)
            out.append(str(nv).zfill(w))
        res = out[0]
        for s, x in zip(seps, out[1:]):
            res += s + x
        return res

    def _fake_textdate(self, s):
        r = self.rng
        s2 = re.sub(r"(?<!\d)(?:19|20)\d{2}(?!\d)",
                    lambda m: str(self._shift_year(int(m.group()))), s)

        def month(m):
            w = m.group()
            info = MONTH_LOOKUP.get(w.lower())
            if not info:
                return w
            lang, idx, kind = info
            ni = r.choice([i for i in range(12) if i != idx])
            full, abbr = MONTHS[lang][ni]
            new = full if kind == "full" else abbr
            if w.isupper() and len(w) > 1:
                return new.upper()
            return new.capitalize() if w[0].isupper() else new
        s2 = re.sub(r"[^\W\d_]+", month, s2)

        def day(m):
            old, suf = m.group(1), m.group(2) or ""
            nd = r.randint(1, 28)
            if suf.lower() in ("st", "nd", "rd", "th"):
                suf = "th" if 10 <= nd % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(nd % 10, "th")
            num = f"{nd:02d}" if len(old) == 2 and old.startswith("0") else str(nd)
            return num + suf
        return re.sub(r"(?<!\d)(0?[1-9]|[12]\d|3[01])(º|°|ª|st|nd|rd|th|er)?(?!\d)", day, s2,
                      count=1)

    def _fake_date(self, orig):
        r = self.rng
        s = orig
        if re.fullmatch(r"1\d{9}(?:\d{3})?", s):                      # Unix timestamp
            ms = len(s) == 13
            v = int(s) // (1000 if ms else 1)
            nv = v + r.choice([-1, 1]) * r.randint(30, 900) * 86400 + r.randint(0, 86399)
            return str(nv * 1000 + r.randint(0, 999)) if ms else str(nv)
        m = re.fullmatch(r"((?:19|20)\d{2})(\d{2})(\d{2})((?:T\d{6}Z?|_\d{6})?)", s)
        if m:                                                          # 20240315[T103000Z]
            rest = m.group(4)
            if rest:
                rest = (rest[0] + f"{r.randint(0, 23):02d}{r.randint(0, 59):02d}"
                        f"{r.randint(0, 59):02d}" + ("Z" if rest.endswith("Z") else ""))
            return f"{self._shift_year(int(m.group(1))):04d}{r.randint(1, 12):02d}" \
                   f"{r.randint(1, 28):02d}{rest}"
        if re.fullmatch(r"(?:19|20)\d{2}", s):                        # anno isolato
            return str(self._shift_year(int(s)))
        m = re.match(r"^(\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4})(.*)$", s, re.S)
        if m:
            return self._fake_numdate(m.group(1)) + self._fake_time(m.group(2))
        if re.search(r"[^\W\d_]", s):
            out = self._fake_textdate(s)
            return out if out != s else self._rand_like(s)
        return self._rand_like(s)

    # -- IPv4 gerarchici: stesso prefisso originale -> stesso prefisso falso ------
    # Cosi' 10.10.10.x, 10.10.10.5 e 10.10.x.x restano coerenti tra loro (stessa
    # sottorete). La rete di origine privata resta privata, ma il primo ottetto
    # cambia sempre, altrimenti "10.x.x.x" resterebbe identico all'originale.
    _IP_POOL = {10: (172, 192), 172: (10, 192), 192: (10, 172)}
    _IP_DOC = {203: (0, 113), 198: (51, 100)}      # reti di documentazione (RFC 5737)

    def _fake_ip_parts(self, parts):
        out = []
        for i, v in enumerate(parts):
            if v is None:                           # jolly: resta com'e'
                out.append(None)
                continue
            key = tuple(parts[:i + 1])
            f = self.ipmap.get(key)
            if f is None:
                f = self._pick_octet(i, v, out)
                self.ipmap[key] = f
            out.append(f)
        return out

    def _ip_taken(self, f):
        """Un IP falso non deve ripetere un falso gia' dato, ne' un originale gia' mappato o da evitare."""
        return f.lower() in self.reverse or ("ip", f) in self.map or f in self.avoid

    def _ip_overflow(self, parts):
        """Falso unico quando la gerarchia per prefissi ha esaurito lo spazio (molti IP): privato resta privato,
        pubblico va in 198.18.0.0/15 poi 100.64.0.0/10 (intervalli riservati, mai usati da host reali)."""
        r = self.rng
        a, b = parts[0], parts[1]
        priv = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
        for k in range(2000):
            if priv:
                c = r.choice(self._IP_POOL.get(a, (10, 172, 192)))
                f = (f"{c}.{r.randint(16, 31)}" if c == 172 else "192.168" if c == 192 else f"10.{r.randint(0, 255)}")
            elif k < 1200:
                f = f"198.{r.choice((18, 19))}"
            else:
                f = f"100.{r.randint(64, 127)}"
            f = f"{f}.{r.randint(0, 255)}.{r.randint(1, 254)}"
            if not self._ip_taken(f):
                return f
        n = 0                                        # spazio quasi pieno: scansione ordinata
        while True:
            n += 1
            f = f"100.{64 + (n >> 16) % 64}.{(n >> 8) & 255}.{n & 255 or 1}"
            if not self._ip_taken(f):
                return f

    def _pick_octet(self, i, v, out):
        r = self.rng
        if i == 0:
            return r.choice(self._IP_POOL.get(v) or tuple(x for x in (203, 198) if x != v))
        cls = out[0]
        if cls in self._IP_DOC and i <= 2:
            return self._IP_DOC[cls][i - 1]
        if cls == 192 and i == 1:
            return 168
        if i == 3 and v in (0, 255):                # indirizzo di rete / broadcast
            return v
        lo, hi = (16, 31) if (cls == 172 and i == 1) else ((1, 254) if i == 3 else (0, 255))
        used = self.ipused.setdefault(tuple(out), set())
        if len(used) >= hi - lo + 1:                # fratelli esauriti: ricomincio il ciclo
            used.clear()
        f = r.randint(lo, hi)
        for _ in range(300):
            f = r.randint(lo, hi)
            if f in used:
                continue
            if i == 3 and (".".join(map(str, out + [f])) in self.text_l or
                           ".".join(map(str, out + [f])) in self.avoid):
                continue
            break
        used.add(f)
        return f

    # -- generatori per categoria ------------------------------------------
    def _gen(self, cat, orig):
        r = self.rng
        n = self.counter
        n[cat] += 1
        if cat == "host" and RE_IPV4.fullmatch(orig):
            cat = "ip"
        if cat == "num":
            fallback = None
            for _ in range(60):
                f = self._fake_num(orig)
                if f == orig or f.lower() in self.reverse:
                    continue
                if f in self.text_nums:      # coinciderebbe con un numero del testo
                    fallback = fallback or f
                    continue
                return f
            return fallback or f
        if cat == "date":
            return self._unique(lambda: self._fake_date(orig))
        if cat == "time":
            return self._unique(lambda: self._fake_time(orig))
        if cat == "email":
            def g():
                f, l = r.choice(FAKE_FIRST).lower(), r.choice(FAKE_LAST).lower()
                return f"{f}.{l}{r.randint(1, 99)}@example.com"
            return self._unique(g)
        if cat == "ip":
            toks = orig.split(".")
            if len(toks) != 4 or not all(t.isdigit() and int(t) < 256 for t in toks):
                return self._gen("code", orig)         # «IP» malformato (es. campo corrotto di un pcap)
            parts = [int(t) for t in toks]
            f = ".".join(str(x) for x in self._fake_ip_parts(parts))
            return self._ip_overflow(parts) if self._ip_taken(f) else f
        if cat == "ipmask":
            toks = orig.split(".")
            fp = self._fake_ip_parts([int(t) if t.isdigit() else None for t in toks])
            return ".".join(t if f is None else str(f) for t, f in zip(toks, fp))
        if cat == "ipv6":
            h = lambda: f"{r.randint(1, 65535):x}"
            if "::" in orig:
                return self._unique(lambda: f"2001:db8::{h()}:{h()}")
            return self._unique(lambda: "2001:db8:" + ":".join(h() for _ in range(6)))
        if cat == "mac":
            def g():
                s = self._rand_like(orig, hexmode=True)
                if ":" in orig or "-" in orig:
                    s = ("02" if not orig[:2].isupper() else "02") + s[2:]
                return s
            return self._unique(g)
        if cat == "cf":
            def g():
                cons = "BCDFGHJKLMNPQRSTVWXYZ"
                s = "".join(r.choice(cons) for _ in range(6))
                s += f"{r.randint(50, 99):02d}" + r.choice("ABCDEHLMPRST") + f"{r.randint(1, 28):02d}"
                s += r.choice("ABCDEFGHILMZ") + f"{r.randint(1, 999):03d}"
                s += cf_check(s)
                return s.lower() if orig.islower() else s
            return self._unique(g)
        if cat == "piva":
            if not re.fullmatch(r"\d{11}", orig):
                return self.fake_like(orig)

            def g():
                d = [r.randint(0, 9) for _ in range(7)] + [0, 0, r.randint(1, 9)]
                s = 0
                for i, x in enumerate(d):
                    if i % 2 == 0:
                        s += x
                    else:
                        s += x * 2 - 9 if x * 2 > 9 else x * 2
                return "".join(map(str, d)) + str((10 - s % 10) % 10)
            return self._unique(g)
        if cat == "iban":
            compact = orig.replace(" ", "")
            if not (compact.isascii() and compact.isalnum() and len(compact) >= 6):
                return self._gen("code", orig)                      # non e' un vero IBAN (byte spuri in un pcap/file corrotto)
            cc = compact[:2]

            def g():
                bban = self._rand_like(compact[4:])
                chk = 98 - _iban_num(bban + cc + "00") % 97
                new = f"{cc}{chk:02d}{bban}"
                out, j = [], 0
                for ch in orig:
                    if ch == " ":
                        out.append(" ")
                    else:
                        out.append(new[j])
                        j += 1
                return "".join(out)
            return self._unique(g)
        if cat == "card":
            digs = re.sub(r"\D", "", orig)
            if not 13 <= len(digs) <= 19:
                return self.fake_like(orig)

            def g():
                payload = digs[0] + "".join(r.choice(string.digits) for _ in range(len(digs) - 2))
                new = payload + str(luhn_check_digit(payload))
                out, j = [], 0
                for ch in orig:
                    if ch.isdigit():
                        out.append(new[j])
                        j += 1
                    else:
                        out.append(ch)
                return "".join(out)
            return self._unique(g)
        if cat == "phone":
            m = re.match(r"^(\+39|0039|\+\d{1,2}|0|3)", orig)
            keep = len(m.group()) if m else 1
            if m and m.group() in ("+39", "0039"):
                m2 = re.match(r"^(?:\+39|0039)[ .\-]?(3|0)?", orig)
                keep = m2.end() if m2 else keep
            head, tail = orig[:keep], orig[keep:]
            return self._unique(lambda: head + self._rand_like(tail))
        if cat == "uuid":
            return self._unique(lambda: (lambda u: u.upper() if orig.isupper() else u)(
                str(uuid.UUID(int=r.getrandbits(128), version=4))))
        if cat == "hash":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat == "address":
            def g():
                prefix = orig.split()[0]
                tail = re.search(r"(,?\s*(?:n\.?\s*)?)(\d{1,4}[A-Za-z]?)$", orig)
                if re.match(r"\d", orig):  # indirizzo anglosassone
                    return f"{r.randint(1, 999)} Maple Grove Street"
                s = f"{prefix} {r.choice(FAKE_STREETS)}"
                if tail:
                    s += f"{tail.group(1)}{r.randint(1, 99)}"
                return s
            return self._unique(g)
        if cat == "city":
            return self._unique(lambda: r.choice(FAKE_CITIES))
        if cat == "zip":
            return self._unique(lambda: self._rand_like(orig))
        if cat == "host":
            if "." in orig:
                return self._unique(lambda: f"host{r.randint(1, 999):03d}.example.com")
            return self._unique(lambda: f"host{r.randint(1, 999):03d}")
        if cat == "user":
            return self._unique(lambda: f"user{r.randint(100, 9999)}")
        if cat == "org":
            return f"Azienda_{n[cat]:02d}"
        if cat == "custom":
            return f"ENTITA_{n[cat]:02d}"
        if cat == "id":                                  # matricola/username: stessa forma, caratteri diversi
            return self._unique(lambda: self._rand_like(orig))
        if cat == "sqlstr":
            return f"valore_{n[cat]:03d}"
        if cat == "hexblob":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat in ("secret", "code", "b64"):
            return self._unique(lambda: self.fake_like(orig))
        return self._unique(lambda: self.fake_like(orig))
# @module: textio | Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione


# ----------------------------------------------------------------------------
# Motore
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# Elaborazione a blocchi (file grandi)
# ----------------------------------------------------------------------------
CHUNK_CHARS = 1_000_000        # dimensione indicativa di ogni blocco elaborato
MAX_CHUNK_CHARS = 32_000_000   # oltre questa si taglia comunque (es. una riga enorme)
LIGHT_TEXT = 2_000_000         # sopra: niente controllo anti-collisione sul testo intero
LARGE_TEXT = 1_500_000         # la GUI passa a thread + blocchi oltre questa lunghezza
PREVIEW_CHARS = 300_000        # risultati enormi: nella finestra solo l'anteprima
MAP_VIEW_MAX = 3000            # righe di mappatura mostrate nella tabella


class Cancelled(Exception):
    pass
# @module: session | Salvataggio/caricamento (con password opzionale) della mappatura originale->falso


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
# @module: textio


def text_blocks(text, size=CHUNK_CHARS):
    n = len(text) or 1
    for i in range(0, len(text), size):
        yield text[i:i + size], min(1.0, (i + size) / n)


def open_text_source(path, size=CHUNK_CHARS):
    """Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
    I byte non decodificabili sono conservati (surrogateescape): dove non si sostituisce
    nulla il file in uscita e' identico all'originale, line-ending compresi."""
    with open(path, "rb") as f:
        head = f.read(4)
    enc, bom, errors = "utf-8", b"", "surrogateescape"
    if head.startswith(codecs.BOM_UTF8):
        bom = codecs.BOM_UTF8
    elif head.startswith(codecs.BOM_UTF16_LE):
        enc, bom, errors = "utf-16-le", codecs.BOM_UTF16_LE, "replace"
    elif head.startswith(codecs.BOM_UTF16_BE):
        enc, bom, errors = "utf-16-be", codecs.BOM_UTF16_BE, "replace"
    total = max(1, os.path.getsize(path))

    def gen():
        dec = codecs.getincrementaldecoder(enc)(errors=errors)
        done = len(bom)
        with open(path, "rb") as f:
            f.read(len(bom))
            while True:
                b = f.read(size)
                if not b:
                    break
                done += len(b)
                s = dec.decode(b)
                if s:
                    yield s, min(1.0, done / total)
            tail = dec.decode(b"", final=True)
            if tail:
                yield tail, 1.0
    return gen(), enc, bom, errors


def chunk_stream(blocks, size=CHUNK_CHARS):
    """Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
    o su una riga vuota), cosi' INSERT multi-riga e chiavi PEM non vengono spezzati."""
    def cut_point(b):
        start = int(len(b) * 0.6)
        for sep in ("\n\n", ";\n", "\n"):
            i = b.rfind(sep, start)
            if i != -1:
                return i + len(sep)
        i = b.rfind("\n")
        return i + 1 if i > 0 else 0

    buf = ""
    for block, frac in blocks:
        buf += block
        while len(buf) >= size:
            cut = cut_point(buf)
            if cut and buf.count("-----BEGIN", 0, cut) != buf.count("-----END", 0, cut):
                cut = 0                      # dentro a una chiave PEM: continuo a leggere
            if not cut:
                if len(buf) < MAX_CHUNK_CHARS:
                    break
                cut = len(buf)
            yield buf[:cut], frac
            buf = buf[cut:]
    if buf:
        yield buf, 1.0

GROUP_KEYS = list(GROUP_COLOR)


def line_starts(s):
    """Offset di inizio di ogni riga (righe separate da \\n)."""
    out = [0]
    i = s.find("\n")
    while i != -1:
        out.append(i + 1)
        i = s.find("\n", i + 1)
    return out


class ChangeIndex:
    """Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
    posizione (riga/colonna) prima e dopo, lunghezza e gruppo. Serve alla revisione
    prima/dopo di file grandi senza tenere in memoria i testi."""
    def __init__(self):
        self.in_line = array("I"); self.in_col = array("I"); self.in_len = array("I")
        self.out_line = array("I"); self.out_col = array("I"); self.out_len = array("I")
        self.in_end = array("I"); self.out_end = array("I"); self.grp = array("B")
        self.delta = array("i")
        self.base_in = 0
        self.base_out = 0
        self.total_in = 0
        self.total_out = 0

    def __len__(self):
        return len(self.in_line)

    def add_chunk(self, chunk, res):
        si, so = line_starts(chunk), line_starts(res.text)
        bis = bisect.bisect_right
        for it in res.items:
            li = bis(si, it.start) - 1
            lo = bis(so, it.out_start) - 1
            ei = bis(si, max(it.start, it.end - 1)) - 1
            eo = bis(so, max(it.out_start, it.out_end - 1)) - 1
            self.in_line.append(self.base_in + li)
            self.in_col.append(it.start - si[li])
            self.in_len.append(it.end - it.start)
            self.out_line.append(self.base_out + lo)
            self.out_col.append(it.out_start - so[lo])
            self.out_len.append(it.out_end - it.out_start)
            self.in_end.append(self.base_in + ei)
            self.out_end.append(self.base_out + eo)
            self.delta.append(eo + self.base_out - ei - self.base_in)
            self.grp.append(GROUP_KEYS.index(GROUP.get(it.cat, "code")) if
                            GROUP.get(it.cat, "code") in GROUP_KEYS else 0)
        self.base_in += chunk.count("\n")
        self.base_out += res.text.count("\n")

    # riga originale <-> riga anonimizzata (esatta dove non ci sono sostituzioni)
    def out_line_for(self, line):
        i = bisect.bisect_right(self.in_end, line) - 1
        return line + (self.delta[i] if i >= 0 else 0)

    def in_line_for(self, line):
        i = bisect.bisect_right(self.out_end, line) - 1
        return line - (self.delta[i] if i >= 0 else 0)

    def range_in(self, a, b):
        """Indici delle sostituzioni che iniziano nelle righe originali [a, b)."""
        return bisect.bisect_left(self.in_line, a), bisect.bisect_left(self.in_line, b)

    def range_out(self, a, b):
        return bisect.bisect_left(self.out_line, a), bisect.bisect_left(self.out_line, b)

    @staticmethod
    def _find(lines, cols, lens, ends, line, col):
        lo, hi = bisect.bisect_left(lines, line), bisect.bisect_right(lines, line)
        # ultima voce della riga che inizia a col <= col (ricerca binaria sulle colonne)
        a, b = lo, hi
        while a < b:
            m = (a + b) // 2
            if cols[m] <= col:
                a = m + 1
            else:
                b = m
        j = a - 1
        if j >= lo and col < cols[j] + max(1, lens[j]):
            return j
        if j < lo and lo > 0 and ends[lo - 1] >= line > lines[lo - 1]:
            return lo - 1            # voce multi-riga iniziata prima
        if j >= lo and ends[j] > line:
            return None
        return None

    def find_in(self, line, col):
        """Sostituzione che copre la posizione originale (riga, col) o None."""
        return self._find(self.in_line, self.in_col, self.in_len, self.in_end, line, col)

    def find_out(self, line, col):
        return self._find(self.out_line, self.out_col, self.out_len, self.out_end, line, col)


class TextLines:
    """Righe di un testo in memoria (stessa interfaccia di FileLines)."""
    def __init__(self, text):
        ls = text.split("\n")
        if ls and ls[-1] == "":
            ls.pop()
        self._l = ls
        self.n = len(ls)

    def lines(self, a, b):
        return self._l[max(0, a):min(b, self.n)]


class FileLines:
    """Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe)."""
    STEP = 512

    def __init__(self, path, enc="utf-8", errors="surrogateescape", bom=b"", tick=None):
        self.path, self.enc, self.errors = path, enc, errors
        self.offs = [len(bom)]
        n = 0
        pos = len(bom)
        last = b"\n"
        with open(path, "rb") as f:
            f.seek(pos)
            while True:
                blk = f.read(1 << 22)
                if not blk:
                    break
                i = blk.find(b"\n")
                while i != -1:
                    n += 1
                    if n % self.STEP == 0:
                        self.offs.append(pos + i + 1)
                    i = blk.find(b"\n", i + 1)
                pos += len(blk)
                last = blk[-1:]
                if tick:
                    tick()
        self.n = n + (0 if last == b"\n" else 1)

    def lines(self, a, b):
        b = min(b, self.n)
        a = max(0, a)
        if a >= b:
            return []
        k = a // self.STEP
        skip = a - k * self.STEP
        need = skip + (b - a)
        data = bytearray()
        cnt = 0
        with open(self.path, "rb") as f:
            f.seek(self.offs[k])
            while cnt < need:
                blk = f.read(1 << 20)
                if not blk:
                    break
                data += blk
                cnt += blk.count(b"\n")
        parts = data.decode(self.enc, "surrogateescape" if self.enc == "utf-8" else "replace").split("\n")
        return parts[skip:skip + (b - a)]


def find_line(src, needle, start, stop=None, step=2000, tick=None):
    """Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None"""
    stop = src.n if stop is None else min(stop, src.n)
    needle = needle.lower()
    a = start
    while a < stop:
        b = min(stop, a + step)
        for k, ln in enumerate(src.lines(a, b)):
            c = ln.lower().find(needle)
            if c != -1:
                return a + k, c
        a = b
        if tick:
            tick(a)
    return None


_TERM_CACHE = {}
# @module: terms | Termini personalizzati (word:/name:/regex:/id:), import da CSV/TXT, unione di liste

_ID_CLASSES = {"#": r"[0-9]", "@": r"[A-Za-z]", "*": r"[A-Za-z0-9]", "?": r"\w"}
_ID_TPL_CACHE = {}


def compile_id_template(tpl):
    """Modello di matricola/username -> (regex compilata, None) oppure (None, messaggio d'errore).
    Nel modello:  #  una cifra · @  una lettera · *  lettera o cifra · ?  un carattere qualsiasi di parola;
    dopo un jolly: + = uno o piu', {n} o {n,m} = quantita'. Tutto il resto e' testo letterale (maiuscole indifferenti);
    \\ davanti a un carattere speciale lo rende letterale.  Esempi:  STCPSS##   xs#+   @@@-#####   AB*{4}"""
    tpl = (tpl or "").strip()
    hit = _ID_TPL_CACHE.get(tpl)
    if hit is not None:
        return hit
    out, i, lit, minlen = [], 0, 0, 0
    err = None
    while i < len(tpl) and err is None:
        ch = tpl[i]
        if ch == "\\" and i + 1 < len(tpl):
            out.append(re.escape(tpl[i + 1]))
            lit += 1
            minlen += 1
            i += 2
            continue
        if ch in _ID_CLASSES:
            q, i = "", i + 1
            if i < len(tpl) and tpl[i] == "+":
                q, i, add = "+", i + 1, 1
            elif i < len(tpl) and tpl[i] == "{":
                m = re.match(r"\{(\d{1,3})(?:,(\d{1,3}))?\}", tpl[i:])
                if not m or (m.group(2) and int(m.group(2)) < int(m.group(1))) or int(m.group(1)) < 1:
                    err = "quantita' non valida: usa {3} oppure {2,5}"
                    break
                q, i, add = m.group(), i + m.end(), int(m.group(1))
            else:
                add = 1
            out.append(_ID_CLASSES[ch] + q)
            minlen += add
            continue
        if ch in "+{}":
            err = f"«{ch}» va messo dopo un jolly (#, @, *, ?)"
            break
        out.append(re.escape(ch))
        lit += 1
        minlen += 1
        i += 1
    if err is None and not out:
        err = "modello vuoto"
    if err is None and lit == 0 and minlen < 4:
        err = "troppo generico: aggiungi almeno un carattere fisso o chiedi almeno 4 caratteri"
    if err is None and lit == 0 and "?" in tpl:
        err = "troppo generico: con «?» serve almeno un carattere fisso"
    if err is not None:
        res = (None, err)
    else:
        try:
            res = (re.compile(r"(?<![A-Za-z0-9])(?:" + "".join(out) + r")(?![A-Za-z0-9])", re.I), None)
        except re.error as e:
            res = (None, str(e))
    if len(_ID_TPL_CACHE) > 500:
        _ID_TPL_CACHE.clear()
    _ID_TPL_CACHE[tpl] = res
    return res



def term_patterns(terms, whole=False, batch=500):
    """Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
    di maiuscole. Molti termini (liste importate) restano veloci: poche alternative per regex."""
    uniq = {}
    for t in terms:
        if t:
            uniq.setdefault(t.lower(), t)
    if not uniq:
        return []
    key = (whole, tuple(sorted(uniq)))
    hit = _TERM_CACHE.get(key)
    if hit is not None:
        return hit
    ordered = sorted(uniq.values(), key=lambda t: (-len(t), t.lower()))
    pats = []
    for i in range(0, len(ordered), batch):
        body = "|".join(re.escape(t) for t in ordered[i:i + batch])
        pats.append(re.compile((r"(?<!\w)(?:" + body + r")(?!\w)") if whole else body, re.I))
    if len(_TERM_CACHE) >= 6:
        _TERM_CACHE.pop(next(iter(_TERM_CACHE)))
    _TERM_CACHE[key] = pats
    return pats


# ----------------------------------------------------------------------------
# Import di elenchi (CSV / TXT) nei termini da sostituire
# ----------------------------------------------------------------------------
def read_text_guess(path, limit=64_000_000):
    """Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252)."""
    with open(path, "rb") as f:
        raw = f.read(limit)
    if raw.startswith(codecs.BOM_UTF8):
        return raw[3:].decode("utf-8", "replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def parse_table(text):
    """Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
    un elenco semplice (un nome per riga) diventa una sola colonna."""
    import csv
    import io
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return []
    sample = "\n".join(lines[:50])
    delim = None
    try:
        d = csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
        # accetto il separatore solo se compare con lo stesso numero di campi nella maggior parte delle righe
        counts = [len(next(csv.reader([l], delimiter=d))) for l in lines[:50]]
        if max(counts) > 1 and counts.count(Counter(counts).most_common(1)[0][0]) >= 0.8 * len(counts):
            delim = d
    except csv.Error:
        pass
    if delim is None:
        return [[l.strip()] for l in lines]
    return [[c.strip() for c in row] for row in csv.reader(io.StringIO("\n".join(lines)), delimiter=delim)]


NAME_COLUMN_HINTS = ("nome", "cognome", "name", "cliente", "customer", "azienda", "company", "ragione",
                     "dipendente", "employee", "progetto", "project", "nominativo", "società", "societa")


def guess_header(rows):
    """True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra)."""
    if len(rows) < 2 or len(rows[0]) < 2:
        return False
    return all(c and not any(ch.isdigit() for ch in c) for c in rows[0])


def guess_column(rows, header):
    if header and rows:
        for i, c in enumerate(rows[0]):
            if any(h in c.lower() for h in NAME_COLUMN_HINTS):
                return i
    return 0


def extract_terms(rows, column=None, header=False, split_words=False, min_len=3):
    """column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione)."""
    seen, out = set(), []
    for r in rows[1:] if header else rows:
        cells = r if column is None else ([r[column]] if column < len(r) else [])
        for c in cells:
            c = " ".join(c.split())
            parts = [c]
            if split_words:
                parts += [w for w in RE_WORD.findall(c) if w.lower() not in PARTICLES]
            for t in parts:
                if len(t) >= min_len and t.lower() not in seen:
                    seen.add(t.lower())
                    out.append(t)
    return out


def format_terms(terms, mode="word"):
    """mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice)."""
    pre = {"word": "word:", "name": "name:"}.get(mode, "")
    return [pre + t for t in terms]


def merge_lines(existing, new_lines):
    """Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.
    Restituisce (nuovo_testo, aggiunte, gia_presenti)."""
    have = {l.strip().lower() for l in existing.splitlines() if l.strip()}
    add, dup = [], 0
    for l in new_lines:
        k = l.strip().lower()
        if not k or k in have:
            dup += 1
            continue
        have.add(k)
        add.append(l.strip())
    base = existing.rstrip("\n")
    txt = (base + "\n" if base else "") + "\n".join(add) + ("\n" if add else "")
    return (txt if add else existing), len(add), dup
# @module: engine | Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica


_POOL = {"pool": None, "n": 0}


def pool_size():
    """Processi per il rilevamento in parallelo: un core resta libero per la sostituzione (e per la GUI)."""
    return max(0, min(6, _cpus() - 1))


def detect_pool():
    """Pool di processi (avvio 'spawn': sicuro con la GUI e con l'exe di PyInstaller) oppure None."""
    n = pool_size()
    if n < 2 or os.environ.get("PA_NO_POOL"):
        return None
    if _POOL["pool"] is not None:
        return _POOL["pool"]
    try:
        import concurrent.futures as cf
        import multiprocessing as mp
        _POOL["pool"] = cf.ProcessPoolExecutor(max_workers=n, mp_context=mp.get_context("spawn"))
        atexit.register(lambda: _POOL["pool"] and _POOL["pool"].shutdown(wait=False, cancel_futures=True))
        return _POOL["pool"]
    except Exception:
        return None


_WORKER_ANON = []


def _detect_worker(args):
    """Eseguita in un processo figlio: solo rilevamento (nessuno stato condiviso)."""
    text, opts, custom_lines = args
    if not _WORKER_ANON:
        _WORKER_ANON.append(Anonymizer())
    return _WORKER_ANON[0]._detect(text, opts, custom_lines)


class Anonymizer:
    def __init__(self):
        self.faker = Faker()
        self._nlp = None
        self.spacy_error = None
        self._spacy_tried = False

    def reset(self):
        self.faker = Faker()
        self.mode_reset = False

    def load_state(self, st):
        f = Faker()
        f.import_state(st)
        self.faker = f

    # -- spaCy opzionale -----------------------------------------------------
    def _load_spacy(self):
        if self._spacy_tried:
            return self._nlp
        self._spacy_tried = True
        try:
            # import dinamico: evita che PyInstaller includa spaCy (enorme) nell'exe
            spacy = importlib.import_module("spacy")
        except Exception:
            self.spacy_error = ("spaCy non installato.\n pip install spacy\n "
                                "python -m spacy download it_core_news_sm")
            return None
        for name in ("it_core_news_sm", "it_core_news_md", "xx_ent_wiki_sm", "en_core_web_sm"):
            try:
                self._nlp = spacy.load(name)
                return self._nlp
            except Exception:
                continue
        self.spacy_error = "Nessun modello spaCy trovato.\n python -m spacy download it_core_news_sm"
        return None

    # -- rilevatori ------------------------------------------------------------
    def _detect(self, text, o, custom_lines):
        ms = []

        def add(s, e, cat, prio, extra=None):
            if e > s:
                ms.append(Match(s, e, cat, prio, extra))

        # termini personalizzati: «testo» (ovunque), «word:testo» (solo parola intera),
        # «name:testo» (parola intera, sostituita con un nome di persona finto), «regex:...»
        plain, words, names = [], [], []
        for line in custom_lines:
            line = line.strip()
            if not line:
                continue
            low = line.lower()
            if low.startswith("regex:"):
                try:
                    pat = re.compile(line[6:])
                except re.error:
                    continue
                for m in pat.finditer(text):
                    add(m.start(), m.end(), "custom", P["custom"])
            elif low.startswith("id:"):
                rx, _err = compile_id_template(line[3:])
                if rx is not None:
                    for m in rx.finditer(text):
                        add(m.start(), m.end(), "id", P["custom"])
            elif low.startswith("word:"):
                words.append(line[5:].strip())
            elif low.startswith("name:"):
                names.append(line[5:].strip())
            else:
                plain.append(line)
        for terms, whole, cat in ((plain, False, "custom"), (words, True, "custom"),
                                  (names, True, "fullname")):
            for pat in term_patterns(terms, whole):
                for m in pat.finditer(text):
                    add(m.start(), m.end(), cat, P["custom"])
        if o.get("secrets"):
            for m in RE_PEM.finditer(text):
                add(m.start(), m.end(), "secret", P["pem"])
            for rx in RE_TOKENS:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "secret", P["token"])
            for m in RE_BEARER.finditer(text):
                v = m.group("val")
                if re.search(r"\d", v):
                    add(m.start("val"), m.end("val"), "secret", P["token"])
            for m in RE_CLI.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
            for m in RE_SQLPW.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
        if o.get("urlcred"):
            for m in RE_CONN.finditer(text):
                if m.group("user").lower() not in SAFE_USERS:
                    add(m.start("user"), m.end("user"), "user", P["conn"])
                add(m.start("pw"), m.end("pw"), "secret", P["conn"])
                h = m.group("host")
                if h.lower() != "localhost" and not h.startswith("127."):
                    add(m.start("host"), m.end("host"), "host", P["conn"])
        if o.get("kv"):
            self._detect_kv(text, add)
        if o.get("sql"):
            self._detect_inserts(text, add)
        if o.get("email"):
            for m in RE_EMAIL.finditer(text):
                if not m.group().lower().endswith(("@example.com", "@example.org", "@example.net")):
                    add(m.start(), m.end(), "email", P["email"])
        if o.get("iban"):
            for m in RE_IBAN.finditer(text):
                if iban_ok(m.group()):
                    add(m.start(), m.end(), "iban", P["iban"])
            for m in RE_CARD.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 13 <= len(digs) <= 19 and digs[0] in "23456" and luhn_ok(digs):
                    add(m.start(), m.end(), "card", P["card"])
        if o.get("fiscal"):
            for m in RE_CF.finditer(text):
                add(m.start(), m.end(), "cf", P["cf"])
            for m in RE_PIVA.finditer(text):
                g = 1 if m.group(1) else 2
                add(m.start(g), m.end(g), "piva", P["piva"])
        if o.get("ip"):
            for m in RE_IPV4.finditer(text):
                v = m.group()
                if v in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or v.startswith("255."):
                    continue
                add(m.start(), m.end(), "ip", P["ip"])
            for m in RE_IPV6.finditer(text):
                v = m.group()
                if v.count(":") < 2 or not re.search(r"\d", v):
                    continue
                try:
                    ip = ipaddress.IPv6Address(v)
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_unspecified or v.lower().startswith("2001:db8"):
                    continue
                add(m.start(), m.end(), "ipv6", P["ip"])
        if o.get("ip_mask"):
            for m in RE_IPMASK.finditer(text):
                add(m.start(), m.end(), "ipmask", P["ip"])
        if o.get("mac"):
            for m in RE_MAC.finditer(text):
                add(m.start(), m.end(), "mac", P["mac"])
        if o.get("phone"):
            for m in RE_PHONE.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 8 <= len(digs) <= 15:
                    add(m.start(), m.end(), "phone", P["phone"])
        if o.get("address"):
            for m in RE_ADDRESS.finditer(text):
                add(m.start(), m.end(), "address", P["address"])
        if o.get("hosts"):
            for m in RE_HOST.finditer(text):
                v = m.group().lower()
                if v == "localhost":
                    continue
                if o.get("keep_known_hosts") and any(v == s or v.endswith("." + s) for s in SAFE_HOSTS):
                    continue
                add(m.start(), m.end(), "host", P["host"])
        if o.get("ids"):
            for m in RE_UUID.finditer(text):
                add(m.start(), m.end(), "uuid", P["ids"])
            for m in RE_HASH.finditer(text):
                add(m.start(), m.end(), "hash", P["ids"])
        if o.get("entropy"):
            for m in RE_ENTROPY.finditer(text):
                v = m.group()
                if not (re.search(r"\d", v) and re.search(r"[A-Za-z]", v)):
                    continue
                if "_" in v and v == v.lower():
                    continue
                if shannon(v) >= 3.4:
                    add(m.start(), m.end(), "secret", P["entropy"])
        if o.get("blobs"):
            for m in RE_BASIC.finditer(text):
                add(m.start(1), m.end(1), "b64", P["token"], "basic")
            for m in RE_B64.finditer(text):
                if b64_plausible(m.group()):
                    add(m.start(), m.end(), "b64", P["blob"])
            for rx in (RE_HEXBLOB, RE_HEXCOLON):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "hexblob", P["blob"])
        if o.get("codes"):
            for rx in (RE_CODE1, RE_CODE2):
                for m in rx.finditer(text):
                    if m.group() not in CODE_ALLOW:
                        add(m.start(), m.end(), "code", P["code"])
        if o.get("paths"):
            for m in RE_PATH.finditer(text):
                if m.group("u").lower() not in SAFE_USERS:
                    add(m.start("u"), m.end("u"), "user", P["conn"])
        if any(o.get(k) for k in ("dates", "dates_compact", "dates_time", "dates_years")):
            self._detect_dates(text, o, add)
        if o.get("names"):
            self._detect_names(text, add)
        if o.get("spacy"):
            nlp = self._load_spacy()
            if nlp is not None:
                for ent in nlp(text).ents:
                    if ent.label_ in ("PER", "PERSON"):
                        add(ent.start_char, ent.end_char, "fullname", P["spacy"])
                    elif ent.label_ == "ORG":
                        add(ent.start_char, ent.end_char, "org", P["spacy"])
        if o.get("sqlall"):
            for m in RE_SQLSTR.finditer(text):
                v = m.group(1)
                if len(v) >= 2 and not re.fullmatch(r"[\d\-:./ TZ+,]+", v):
                    add(m.start(1), m.end(1), "sqlstr", P["sqlstr"])
        if o.get("numbers"):
            self._detect_numbers(text, o, add)
        return ms

    def _detect_dates(self, text, o, add):
        pd = P["date"]
        if o.get("dates"):
            for m in RE_D_ISO.finditer(text):
                add(m.start(), m.end(), "date", pd)
            for m in RE_D_DMY.finditer(text):
                a, sep, b, y = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
                if not (1 <= a <= 31 and 1 <= b <= 31 and (a <= 12 or b <= 12)):
                    continue
                if len(y) == 2 and sep == ".":   # 3.10.12 e' quasi sempre una versione
                    continue
                add(m.start(), m.end(), "date", pd)
            for rx in RE_D_TEXT:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_compact"):
            for rx in (RE_D_COMPACT, RE_D_EPOCH):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_time"):
            for m in RE_TIME.finditer(text):
                add(m.start(), m.end(), "time", pd)
        if o.get("dates_years"):
            for m in RE_YEAR.finditer(text):
                add(m.start(), m.end(), "date", pd)

    def _detect_numbers(self, text, o, add):
        n = {**DEFAULT_NUM, **(o.get("num") or {})}
        min_d = int(n["min_digits"])
        for m in RE_NUM.finditer(text):
            intp, dec = m.group(1), m.group(2)
            if len(re.sub(r"\D", "", m.group(0))) < min_d:
                continue
            if dec is not None and n["decimals"] == "skip":
                continue
            if n["skip_years"] and dec is None and re.fullmatch(r"(?:19|20)\d{2}", intp):
                continue
            end = m.end(1) if (dec is not None and n["decimals"] == "int") else m.end()
            add(m.start(), end, "num", P["num"])

    def _detect_kv(self, text, add):
        def handle(key, s, e, quoted):
            v = text[s:e]
            if not v.strip() or PLACEHOLDER.match(v.strip()) or len(v.strip()) < 2:
                return
            if v.lstrip().startswith(("$", "{{", "${", "<", "%", ":", "@", "?")):
                return
            cat = key_category(key)
            if not cat:
                return
            if cat in ("first", "last", "fullname"):
                if not person_shape(v):
                    return
            if cat == "user" and (v.lower() in SAFE_USERS or v.isdigit()):
                return
            if cat == "host" and (v.lower() in ("localhost",) or v.startswith("127.")):
                return
            if cat in ("secret",) and not quoted and ("(" in v or " " in v.strip()):
                return
            add(s, e, cat, P["kv"])

        for m in RE_QKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), True)
        for m in RE_LKV.finditer(text):
            v = m.group("val").rstrip(",; \t")
            if "(" in v:
                continue
            cat = key_category(m.group("key"))
            # il valore non quotato finisce alla prima virgola/punto e virgola;
            # per email, utente e host anche al primo spazio
            v = re.split(r"[,;]", v)[0].rstrip()
            if cat in ("email", "user", "host"):
                v = v.split()[0] if v.split() else ""
            handle(m.group("key"), m.start("val"), m.start("val") + len(v), False)
        for m in RE_IKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), False)

    def _detect_inserts(self, text, add):
        n = len(text)
        for m in RE_INSERT.finditer(text):
            cols = [c.strip().strip('`"[]').lower() for c in m.group(1).split(",")]
            i = m.end()
            while i < n:
                while i < n and text[i] in " \t\r\n,":
                    i += 1
                if i >= n or text[i] != "(":
                    break
                i += 1
                idx = 0
                while i < n:
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == "'":
                        start = i + 1
                        i += 1
                        while i < n:
                            if text[i] == "'":
                                if i + 1 < n and text[i + 1] == "'":
                                    i += 2
                                    continue
                                break
                            if text[i] == "\\":
                                i += 1
                            i += 1
                        end = i
                        i += 1
                        if idx < len(cols):
                            val = text[start:end]
                            cat = key_category(cols[idx])
                            if cat and val.strip() and not PLACEHOLDER.match(val.strip()):
                                ok = True
                                if cat in ("first", "last", "fullname") and not person_shape(val):
                                    ok = False
                                if cat == "user" and val.lower() in SAFE_USERS:
                                    ok = False
                                if ok:
                                    add(start, end, cat, P["kv"])
                    else:
                        depth = 0
                        while i < n and not (depth == 0 and text[i] in ",)"):
                            if text[i] == "(":
                                depth += 1
                            elif text[i] == ")":
                                depth -= 1
                            i += 1
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == ",":
                        i += 1
                        idx += 1
                        continue
                    if i < n and text[i] == ")":
                        i += 1
                    break

    def _detect_names(self, text, add):
        # nome_cognome / nome.cognome / nome-cognome (nomi di file, percorsi, account): entrambe le parti note
        for m in RE_JOINED_NAME.finditer(text):
            a, sep, b = m.group(1), m.group(2), m.group(3)
            ta, tb = a.title(), b.title()
            if is_stop_word(ta) or is_stop_word(tb):
                continue
            ka, kb = ta in FIRST_NAMES, tb in FIRST_NAMES
            la, lb = ta in LAST_NAMES, tb in LAST_NAMES
            if (ka and (kb or lb)) or (la and kb):
                add(m.start(1), m.end(1), "first" if ka else "last", P["names"])
                add(m.start(3), m.end(3), "last" if (lb or not kb) else "first", P["names"])
        for m in RE_CAPSEQ.finditer(text):
            toks = [(t.group(), m.start() + t.start(), m.start() + t.end())
                    for t in RE_WORD.finditer(m.group())]
            if not toks:
                continue
            titled = bool(RE_TITLE.search(text[max(0, m.start() - 20):m.start()]))

            def is_part(t):
                return t.lower() in PARTICLES

            def is_stop(t):
                return t.title() in STOP

            known = [(t.title() in FIRST_NAMES or t.title() in LAST_NAMES) and not is_stop(t)
                     for t, _, _ in toks]
            if not titled and not any(known):
                continue
            n = len(toks)
            mark = [False] * n
            for i, (t, _, _) in enumerate(toks):
                if is_part(t) or is_stop(t) or len(t) < 2:
                    continue
                if known[i] or titled:
                    mark[i] = True
            if not titled:
                base = mark[:]
                for i, (t, _, _) in enumerate(toks):
                    if mark[i] or is_part(t) or is_stop(t) or len(t) < 3:
                        continue
                    if t.isupper() or not (t[1:].islower() or "'" in t or "’" in t):
                        continue
                    j = i - 1
                    while j >= 0 and is_part(toks[j][0]):
                        j -= 1
                    k = i + 1
                    while k < n and is_part(toks[k][0]):
                        k += 1
                    if (j >= 0 and base[j]) or (k < n and base[k]):
                        mark[i] = True
            prev_kind = None
            for i, (t, s, e) in enumerate(toks):
                if not mark[i]:
                    continue
                tt = t.title()
                kf, kl = tt in FIRST_NAMES, tt in LAST_NAMES
                if i == 0 or prev_kind is None:
                    kind = "last" if (kl and not kf) else "first"
                else:
                    kind = "first" if (kf and not kl and prev_kind == "last") else "last"
                prev_kind = kind
                add(s, e, kind, P["names"])

    # -- API pubblica ----------------------------------------------------------
    def run(self, text, opts, custom="", ignore="", reset=False, scope=None, force=None,
            protect=None, light=False, pre=None):
        """scope:   [(start, end)] -> il rilevamento automatico vale solo li' (resto intatto)
        force:   [(start, end)] -> queste parti vengono sempre sostituite
        protect: [(start, end)] -> queste parti non vengono mai toccate"""
        if reset:
            self.reset()
        want_ph = bool(opts.get("placeholders"))
        if want_ph != self.faker.placeholders and self.faker.rows and not self.faker.loaded:
            # cambio di stile (falsi <-> segnaposto): la mappatura vecchia riprodurrebbe lo stile
            # precedente per i valori gia' visti, quindi riparto da zero
            self.faker = Faker()
            self.mode_reset = True
        self.faker.set_text(text, light)
        self.faker.num_opts = {**DEFAULT_NUM, **(opts.get("num") or {})}
        self.faker.placeholders = bool(opts.get("placeholders"))
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        ms = pre if pre is not None else self._detect(text, opts, custom.splitlines())
        ms = [m for m in ms if text[m.start:m.end].lower() not in ign]

        def merged(ranges):
            """Intervalli ordinati e uniti: il controllo di sovrapposizione diventa logaritmico (pcap con migliaia di span)."""
            out = []
            for a, b in sorted((r[0], r[1]) for r in ranges):
                if out and a <= out[-1][1]:
                    out[-1][1] = max(out[-1][1], b)
                else:
                    out.append([a, b])
            return [x[0] for x in out], [x[1] for x in out]

        def overlaps(m, rng):
            starts, ends = rng
            i = bisect.bisect_left(starts, m.end) - 1          # ultimo intervallo che inizia prima della fine di m
            return i >= 0 and ends[i] > m.start
        if scope:
            scope_m = merged(scope)
            ms = [m for m in ms if overlaps(m, scope_m)]
        for fr in force or []:
            s, e = max(0, fr[0]), min(len(text), fr[1])
            fcat = fr[2] if len(fr) > 2 else "custom"
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1].isspace():
                e -= 1
            if e > s:
                ms.append(Match(s, e, fcat, -1, None))
        if protect:
            prot_m = merged(protect)
            ms = [m for m in ms if not overlaps(m, prot_m)]
        ms.sort(key=lambda m: (m.prio, -(m.end - m.start), m.start))
        taken = bytearray(len(text))
        acc = []
        for m in ms:
            if any(taken[m.start:m.end]):
                continue
            taken[m.start:m.end] = b"\x01" * (m.end - m.start)
            acc.append(m)
        acc.sort(key=lambda m: m.start)
        pieces, items, pos, outlen = [], [], 0, 0
        for m in acc:
            orig = text[m.start:m.end]
            if m.cat == "b64" and opts.get("blob_decode") and not self.faker.placeholders:
                fake = self._fake_b64(orig, m.extra, opts, custom, ignore)
            else:
                fake = self.faker.fake(m.cat, orig)
            if m.cat == "num" and re.match(r"[.,]\d", text[m.end:m.end + 2]):
                self.faker.glued.add(fake.lower())
            pieces.append(text[pos:m.start])
            outlen += m.start - pos
            items.append(Item(m.start, m.end, outlen, outlen + len(fake), m.cat, orig, fake))
            pieces.append(fake)
            outlen += len(fake)
            pos = m.end
        pieces.append(text[pos:])
        return Result("".join(pieces), items)

    def restore(self, text, numbers=True, stats=None):
        return self.faker.restore(text, numbers, stats)

    _b64_depth = 0

    def _fake_b64(self, orig, extra, opts, custom, ignore):
        """Falso per un blob base64: se contiene testo leggibile lo si anonimizza dentro e si ricodifica
        (stessa variante e padding); il blob intero e' registrato nella mappatura, quindi il ripristino lo riporta all'originale."""
        f = self.faker
        key = ("b64", orig)
        if key in f.map:
            return f.map[key]
        dec = b64_decode_text(orig) if self._b64_depth < 3 else None
        if dec is None:
            return f.fake("b64", orig)
        txt, urlsafe, pad = dec
        if extra == "basic" and ":" in txt:
            u, pw = txt.split(":", 1)
            new = f.fake("user", u) + ":" + f.fake("secret", pw)
        else:
            save = (f.text_l, f.text_nums)
            self._b64_depth += 1
            try:
                new = self.run(txt, opts, custom, ignore, light=True).text
            finally:
                self._b64_depth -= 1
                f.text_l, f.text_nums = save
        if new == txt:
            return orig                                  # contenuto innocuo: il blob resta com'e'
        enc = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(new.encode("utf-8")).decode()
        enc = enc if pad else enc.rstrip("=")
        f.map[key] = enc
        f.reverse[enc.lower()] = (orig, "b64")
        f.rows.append(("b64", orig, enc))
        return enc

    def merge_state(self, st):
        return self.faker.merge_state(st)

    def process(self, blocks, sink, opts, custom="", ignore="", reset=False, progress=None,
                cancel=None, index=None):
        """Elabora un flusso di testo a blocchi: sink(str) riceve ogni blocco gia' anonimizzato.
        La mappatura e' condivisa tra i blocchi (stesso originale -> stesso falso ovunque).
        Restituisce un Counter {categoria: sostituzioni}; solleva Cancelled se cancel e' attivo."""
        if reset:
            self.reset()
        counts = Counter()
        pool, pending, n_chunk = None, [], 0
        det_opts = {k: v for k, v in opts.items()}
        custom_lines = custom.splitlines()

        def finish(chunk, frac, res):
            sink(res.text)
            if index is not None:
                index.add_chunk(chunk, res)
            counts.update(it.cat for it in res.items)
            if progress:
                progress(frac)

        def drain(upto):
            """Elabora, nell'ordine, i blocchi il cui rilevamento e' pronto (la sostituzione resta sequenziale)."""
            nonlocal pool
            while len(pending) > upto:
                chunk, frac, fut = pending.pop(0)
                pre = None
                try:
                    pre = fut.result()
                except Cancelled:
                    raise
                except Exception:                      # pool rotto: si prosegue in un solo processo
                    pool = None
                    self._pool_off = True
                finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True, pre=pre))
        try:
            for chunk, frac in chunk_stream(blocks):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                n_chunk += 1
                if pool is None and n_chunk > 2 and not self._pool_off and not opts.get("spacy"):
                    pool = detect_pool()
                    self._pool_off = pool is None
                if pool is not None:
                    try:
                        pending.append((chunk, frac, pool.submit(_detect_worker, (chunk, det_opts, custom_lines))))
                    except Exception:
                        pool = None
                        self._pool_off = True
                        drain(0)
                        finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
                        continue
                    drain(max(1, pool_size() + 1))
                else:
                    drain(0)
                    finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
            drain(0)
        except BaseException:
            for _c, _f, fut in pending:
                fut.cancel()
            raise
        if progress:
            progress(1.0)
        return counts

    _pool_off = False


    # -- verifica finale ---------------------------------------------------------
    def _is_known_fake(self, value):
        """True se value e' un falso (o fatto di soli falsi) generato in questa sessione."""
        known = self.faker.reverse
        low = value.lower()
        if low in known or low in ("example.com", "example.org", "example.net"):
            return True          # dominio fisso usato dai falsi (email / host)
        toks = [t.lower() for t in RE_WORD.findall(value) if len(t) >= 2]
        toks = [t for t in toks if t not in PARTICLES]
        return bool(toks) and all(t in known for t in toks)

    def verify(self, blocks, opts, custom="", ignore="", progress=None, cancel=None,
               max_findings=500):
        """Seconda scansione dell'OUTPUT. Segnala:
          - «sospetto»: i rilevatori (stesse opzioni del profilo) trovano ancora un dato che non
            e' uno dei falsi generati;
          - «residuo»: un valore originale gia' sostituito altrove compare ancora tal quale.
        Restituisce (lista di Finding, troncato, note)."""
        o = dict(opts)
        o["placeholders"] = False
        fresh = Anonymizer()
        fresh._nlp, fresh._spacy_tried = self._nlp, True
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        rows = {}
        for cat, orig, _ in self.faker.rows:
            ov = orig.strip()
            if cat != "num" and len(ov) >= 4 and ov.lower() not in ign and \
                    not self._is_known_fake(ov):
                rows.setdefault(ov.lower(), ov)
        notes = []
        leak = list(rows.items())
        leak_limit = 3000
        found, trunc, base, seen_chars = {}, False, 0, 0
        for chunk, frac in chunk_stream(blocks):
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            starts = line_starts(chunk)
            seen_chars += len(chunk)

            def add(kind, cat, value, pos):
                nonlocal trunc
                key = (kind, value)
                if key in found:
                    found[key][0] += 1
                    return
                if len(found) >= max_findings:
                    trunc = True
                    return
                ln = bisect.bisect_right(starts, pos) - 1
                end = chunk.find("\n", starts[ln])
                ctx = chunk[starts[ln]:end if end != -1 else len(chunk)].strip()
                if len(ctx) > 160:
                    ctx = ctx[:160] + "…"
                found[key] = [1, base + ln + 1, ctx, cat]
            res = fresh.run(chunk, o, custom, ignore, light=True)
            for it in res.items:
                if it.cat == "num" or self._is_known_fake(it.orig):
                    continue
                add("sospetto", it.cat, it.orig, it.start)
            if leak and len(leak) <= leak_limit and seen_chars <= 6_000_000:
                tl = chunk.lower()
                for low, orig in leak:
                    i, n = tl.find(low), 0
                    while i != -1 and n < 5:
                        a, b = i, i + len(low)
                        if (a == 0 or not (tl[a - 1].isalnum() or tl[a - 1] == "_")) and \
                                (b >= len(tl) or not (tl[b].isalnum() or tl[b] == "_")):
                            add("residuo", "orig", chunk[a:b], a)
                            n += 1
                        i = tl.find(low, i + 1)
            base += chunk.count("\n")
            if progress:
                progress(frac)
        if leak and (len(leak) > leak_limit or seen_chars > 6_000_000):
            notes.append("Controllo dei valori originali rimasti saltato (mappatura o testo troppo grandi).")
        out = [Finding(k[0], v[3], k[1], v[0], v[1], v[2]) for k, v in found.items()]
        # niente doppioni: lo stesso valore come «residuo» e «sospetto», o una parte di un
        # valore gia' segnalato sulla stessa riga (es. «Rossi» dentro a un'email)
        by_line = {}
        for f in out:
            by_line.setdefault(f.line, []).append(f)
        keep = []
        for f in out:
            low = f.value.lower()
            dup = any(g is not f and (
                (len(g.value) > len(f.value) and low in g.value.lower()) or
                (g.value.lower() == low and f.kind == "sospetto" and g.kind == "residuo"))
                for g in by_line[f.line])
            if not dup:
                keep.append(f)
        keep.sort(key=lambda f: (f.line, f.kind))
        return keep, trunc, notes
# @module: constants


DEFAULT_OPTS = {k: d for k, _, d in OPTIONS}
# @module: config | Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)


# ----------------------------------------------------------------------------
# Configurazione persistente
# ----------------------------------------------------------------------------
def config_path():
    """File di configurazione nella stessa cartella del programma."""
    name = "prompt_anonymizer_config.json"
    if getattr(sys, "frozen", False):  # eseguibile creato con PyInstaller
        base = os.path.dirname(os.path.abspath(sys.executable))
        # app macOS: esco da NomeApp.app/Contents/MacOS
        if sys.platform == "darwin" and base.endswith(os.path.join(".app", "Contents", "MacOS")):
            base = os.path.dirname(os.path.dirname(os.path.dirname(base)))
    else:
        main_file = getattr(sys.modules.get("__main__"), "__file__", None) or __file__
        base = os.path.dirname(os.path.abspath(main_file))
    if not os.access(base, os.W_OK):   # cartella protetta (es. Program Files): uso la home
        base = os.path.expanduser("~")
    return os.path.join(base, name)


def save_config(data, path=None):
    path = path or config_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


# ---- profili di regole -----------------------------------------------------
# Un profilo = spunte + opzioni dei numeri + termini da sostituire + valori da non toccare.
DEFAULT_PROFILE_NAME = "Predefinito"
MAX_PROFILE_NAME = 40
# @module: session_store | Libreria di sessioni di mappatura su disco (salvataggio automatico, elenco, unione) e ripristino di cartelle
# ---- libreria di sessioni -----------------------------------------------------------------------------------------
SESSION_DIRNAME = "sessioni"
SESSION_KINDS = {"pcap": "PCAP", "cartella": "Cartella", "testo": "Testo", "mappatura": "Mappatura", "": "-"}
AUTO_SESSION_FILE = "_sessione_mappatura.json"          # copia accanto all'output di una cartella


def sessions_dir(create=True):
    d = os.path.join(os.path.dirname(os.path.abspath(config_path())), SESSION_DIRNAME)
    if create:
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass
    return d


def _slug(s, n=40):
    s = re.sub(r"[^\w.-]+", "_", os.path.splitext(os.path.basename(str(s)))[0] if s else "", flags=re.U).strip("._")
    return s[:n]


def session_write(path, state, password=None, meta=None):
    """Scrive la sessione in modo atomico."""
    data = session_dumps(state, password or None, meta)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.replace(tmp, path)
    return path


def session_unique_path(directory, label):
    base = re.sub(r"[^\w .()+-]+", "_", label, flags=re.U).strip(" .") or "sessione"
    path = os.path.join(directory, base + ".json")
    k = 2
    while os.path.exists(path):
        path = os.path.join(directory, f"{base} ({k}).json")
        k += 1
    return path


def session_default_label(kind, source, encrypted):
    """Con la cifratura il nome del file originale non finisce nel nome della sessione (sarebbe in chiaro)."""
    ts = time.strftime("%Y-%m-%d_%H%M")
    parts = [kind or "sessione"]
    if source and not encrypted and _slug(source):
        parts.append(_slug(source))
    return "_".join(parts + [ts])


def session_autosave(state, kind, source="", password=None, extra_dir=None, directory=None):
    """Salva la mappatura nella libreria (e, se extra_dir, anche accanto all'output). Restituisce i percorsi scritti.
    Se la mappatura e' vuota non scrive nulla."""
    if not state.get("rows"):
        return []
    meta = {"kind": kind, "source": source}
    out = []
    d = directory or sessions_dir()
    out.append(session_write(session_unique_path(d, session_default_label(kind, source, bool(password))), state,
                             password, meta))
    if extra_dir and password:                     # accanto all'output solo se cifrata: la cartella potrebbe essere condivisa
        out.append(session_write(os.path.join(extra_dir, AUTO_SESSION_FILE), state, password, meta))
    return out


def session_list(directory=None):
    """Sessioni della libreria, le piu' recenti prima: dict(path, name, kind, created, entries, encrypted, size, source)."""
    d = directory or sessions_dir(False)
    res = []
    try:
        names = os.listdir(d)
    except OSError:
        return res
    for fn in names:
        if not fn.lower().endswith(".json"):
            continue
        path = os.path.join(d, fn)
        try:
            st = os.stat(path)
            if st.st_size > 200_000_000:
                continue
            with open(path, "r", encoding="utf-8") as fh:
                info = session_info(fh.read())
        except (OSError, UnicodeDecodeError):
            continue
        if info is None:
            continue
        info.update(path=path, name=fn[:-5], size=st.st_size, mtime=st.st_mtime)
        if not info["created"]:
            info["created"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
        res.append(info)
    res.sort(key=lambda x: x["mtime"], reverse=True)
    return res


def session_state_from_file(path, password=None):
    """Legge una sessione da file. Solleva SessionError (password mancante/errata, file non valido)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        raise SessionError(str(e)) from e
    return session_loads(text, password)


# ---- ripristino di file e cartelle --------------------------------------------------------------------------------


def _is_session_file(path):
    if not path.lower().endswith(".json"):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return SESSION_FORMAT in fh.read(600)
    except OSError:
        return False


def restore_file(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina i dati originali in un file (risposta dell'AI): testo, Word/Excel/PowerPoint/OpenDocument (formato
    mantenuto) o PDF. Restituisce il numero di valori reinseriti."""
    ext = os.path.splitext(src)[1].lower()
    del RESTORE_NOTES[:]
    if ext in OFFICE_EXTS:
        return restore_office(faker, src, dst, numbers, cancel, progress)
    if ext == ".pdf":
        return restore_pdf(faker, src, dst, numbers, cancel, progress)
    blocks, enc, bom, errors = open_text_source(src)
    stats = [0]
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    tmp = dst + ".part"
    try:
        with open(tmp, "wb") as out:
            out.write(bom)
            for chunk, frac in chunk_stream(blocks):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                out.write(faker.restore(chunk, numbers, stats).encode(enc, errors))
                if progress:
                    progress(frac)
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return stats[0]


def restore_folder(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina tutti i file di testo di una cartella (struttura mantenuta). Restituisce
    [(percorso relativo, 'ok' | 'saltato' | 'errore', n_valori | messaggio)]."""
    skip_names = {BATCH_SUMMARY.lower(), AUTO_SESSION_FILE.lower()}
    files = []
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) != os.path.abspath(dst)]
        for fn in sorted(names):
            files.append(os.path.join(root, fn))
    res, total = [], max(1, sum(os.path.getsize(f) for f in files if os.path.isfile(f)))
    done = 0
    for f in files:
        rel = os.path.relpath(f, src)
        size = max(1, os.path.getsize(f)) if os.path.isfile(f) else 1
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        low = os.path.basename(f).lower()
        is_doc = os.path.splitext(low)[1] in DOC_EXTS
        if low in skip_names or os.path.splitext(low)[1] in PCAP_EXTS or (not is_doc and _looks_binary(f)) or \
                _is_session_file(f):
            res.append((rel, "saltato", "non e' un file di testo" if low not in skip_names else "file del programma"))
            done += size
            continue
        base = done
        try:
            n = restore_file(faker, f, os.path.join(dst, rel), numbers, cancel,
                             (lambda fr, b=base, s=size: progress and progress((b + s * fr) / total)))
            res.append((rel, "ok", n))
            for note in RESTORE_NOTES:
                res.append((rel, "avviso", note))
        except Cancelled:
            raise
        except (OSError, ValueError) as e:
            res.append((rel, "errore", str(e)))
        done += size
        if progress:
            progress(min(1.0, done / total))
    return res


# @module: restore_docs | Ripristino dei dati originali dentro file Word/Excel/PowerPoint/OpenDocument (formato mantenuto)
# ---- ripristino in documenti Office / OpenDocument ----------------------------------------------------------------
# Sono archivi zip di XML: si cambia solo il testo dentro i nodi di testo, quindi stili, tabelle, immagini e impaginazione
# restano identici. Il testo di un paragrafo e' spesso spezzato in piu' «run» (formattazioni diverse): si ripristina sul
# testo unito del paragrafo e il risultato viene rimesso nel primo run toccato, senza spostare i confini di formato.
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm", ".pptm", ".dotx"}
DOC_EXTS = OFFICE_EXTS | {".pdf"}
_XML_UNESC = (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&"))


def _xml_unescape(t):
    return re.sub(r"&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-fA-F]+);",
                  lambda m: {"lt": "<", "gt": ">", "quot": '"', "apos": "'", "amp": "&"}.get(m.group(1)) or
                  chr(int(m.group(1)[2:], 16) if m.group(1)[1] in "xX" else int(m.group(1)[1:])), t)


def _xml_escape(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _restore_runs(faker, texts, numbers, stats):
    """Ripristina sul testo unito di piu' run e restituisce i nuovi testi dei run (stesso numero di run)."""
    joined = "".join(texts)
    spans = faker.restore_spans(joined, numbers)
    if not spans:
        return texts
    stats[0] += len(spans)
    res, a = [], 0
    for t in texts:
        b = a + len(t)
        cur, out = a, []
        for s, e, rep in spans:
            if e <= a or s >= b:
                continue
            if s >= a:                           # il falso comincia in questo run: l'originale va qui
                out.append(joined[cur:s])
                out.append(rep)
            cur = max(cur, min(e, b))
        out.append(joined[cur:b])
        res.append("".join(out))
        a = b
    return res


def _restore_xml(xml, faker, numbers, stats, para_re, node_re):
    """Applica _restore_runs a ogni paragrafo di un file XML, lasciando intatto tutto il resto."""
    def fix(m):
        para = m.group(0)
        nodes = list(node_re.finditer(para))
        if not nodes:
            return para
        texts = [_xml_unescape(n.group("t")) for n in nodes]
        new = _restore_runs(faker, texts, numbers, stats)
        if new == texts:
            return para
        out, pos = [], 0
        for n, old, t in zip(nodes, texts, new):
            if t == old:
                continue
            o = n.group("o") if "o" in n.groupdict() and n.group("o") else None
            if o is not None and "xml:space" not in o and (t[:1].isspace() or t[-1:].isspace()):
                out.append(para[pos:n.start("o")])
                out.append(o[:-1] + ' xml:space="preserve">')
                out.append(para[n.end("o"):n.start("t")])
            else:
                out.append(para[pos:n.start("t")])
            out.append(_xml_escape(t))
            pos = n.end("t")
        out.append(para[pos:])
        return "".join(out)
    return para_re.sub(fix, xml)


_OOXML_PARTS = (
    (re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$"),
     re.compile(r"<w:p[ >].*?</w:p>", re.S), re.compile(r"(?P<o><w:t(?:\s[^>/]*)?>)(?P<t>[^<]*)</w:t>")),
    (re.compile(r"^ppt/(slides/slide\d+|notesSlides/notesSlide\d+|comments/[^/]+)\.xml$"),
     re.compile(r"<a:p[ >].*?</a:p>", re.S), re.compile(r"(?P<o><a:t(?:\s[^>/]*)?>)(?P<t>[^<]*)</a:t>")),
    (re.compile(r"^xl/(sharedStrings|comments\d*)\.xml$"),
     re.compile(r"<si>.*?</si>|<comment\b.*?</comment>", re.S), re.compile(r"(?P<o><t(?:\s[^>/]*)?>)(?P<t>[^<]*)</t>")),
    (re.compile(r"^xl/worksheets/sheet\d+\.xml$"),
     re.compile(r"<is>.*?</is>", re.S), re.compile(r"(?P<o><t(?:\s[^>/]*)?>)(?P<t>[^<]*)</t>")),
    (re.compile(r"^(content|styles)\.xml$"),
     re.compile(r"<text:(p|h)\b[^>]*>.*?</text:\1>", re.S), re.compile(r"(?<=>)(?P<t>[^<>]+)(?=<)")),
    (re.compile(r"^(xl|ppt|word)/charts/chart\d+\.xml$"),
     re.compile(r"<(?:a:p|c:pt)\b.*?</(?:a:p|c:pt)>", re.S), re.compile(r"(?P<o><(?:a:t|c:v)(?:\s[^>/]*)?>)(?P<t>[^<]*)</(?:a:t|c:v)>")),
)
_XLSX_NUM_CELL = re.compile(r"(<c\b(?![^>]*\bt=\"(?!n\"))[^>]*>(?:<f>.*?</f>)?<v>)([^<]*)(</v>)", re.S)


def restore_office(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina i valori originali in un .docx/.xlsx/.pptx/.odt/.ods/.odp mantenendone il formato.
    Restituisce il numero di valori reinseriti."""
    stats = [0]
    tmp = dst + ".part"
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    try:
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w") as zout:
            infos = zin.infolist()
            for k, info in enumerate(infos):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                data = zin.read(info.filename)
                rule = next((r for r in _OOXML_PARTS if r[0].match(info.filename)), None)
                if rule is not None and len(data) < 200_000_000:
                    xml = data.decode("utf-8", "replace")
                    xml = _restore_xml(xml, faker, numbers, stats, rule[1], rule[2])
                    if numbers and info.filename.startswith("xl/worksheets/"):
                        def cell(m):
                            v = _xml_unescape(m.group(2)).strip()
                            ent = faker.reverse.get(v.lower())
                            if ent and ent[1] == "num":                 # cella numerica che vale esattamente un falso
                                stats[0] += 1
                                return m.group(1) + _xml_escape(ent[0]) + m.group(3)
                            return m.group(0)
                        xml = _XLSX_NUM_CELL.sub(cell, xml)
                    data = xml.encode("utf-8")
                zout.writestr(info, data, compress_type=info.compress_type)
                if progress:
                    progress((k + 1) / len(infos))
        os.replace(tmp, dst)
    except zipfile.BadZipFile as e:
        raise ValueError(f"non e' un documento valido ({e})") from e
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return stats[0]


# ---- ripristino nei PDF (al meglio, solo libreria standard) -------------------------------------------------------
# Un PDF non ha «paragrafi»: ogni stringa di testo e' posizionata a mano e i font sono spesso sottoinsiemi con solo i
# glifi usati. Si puo' sostituire sul posto solo se TUTTI i caratteri del valore originale esistono nel font (codifica
# inversa della ToUnicode o font standard): in quel caso il layout resta quello del PDF. Altrimenti il valore resta falso
# e viene segnalato. Il file originale non viene riscritto: si aggiunge un «aggiornamento incrementale» (nuove versioni
# degli stream modificati + nuova tabella xref), cosi' il resto del PDF rimane byte per byte identico.
RESTORE_NOTES = []                              # avvisi dell'ultimo ripristino (letti dalla GUI / CLI)
_PDF_WS = b" \t\r\n\f\x00"
_PDF_DELIM = b"()<>[]{}/%"


class _PdfName(str):
    pass


class _PdfRef(tuple):
    pass


def _pdf_tokens(d, pos=0, end=None):
    """Generatore di token (tipo, inizio, fine, valore): num name str hex op e i simboli [ ] << >>."""
    n = len(d) if end is None else end
    num = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
    while pos < n:
        c = d[pos:pos + 1]
        if c in _PDF_WS:
            pos += 1
        elif c == b"%":
            e = d.find(b"\n", pos)
            pos = n if e < 0 else e + 1
        elif c == b"(":
            st, depth, out = pos, 1, bytearray()
            pos += 1
            while pos < n and depth:
                ch = d[pos]
                if ch == 0x5C and pos + 1 < n:                       # backslash
                    nx = d[pos + 1]
                    pos += 2
                    esc = {110: 10, 114: 13, 116: 9, 98: 8, 102: 12, 40: 40, 41: 41, 92: 92}
                    if nx in esc:
                        out.append(esc[nx])
                    elif 48 <= nx <= 55:
                        oc = chr(nx)
                        while pos < n and len(oc) < 3 and 48 <= d[pos] <= 55:
                            oc += chr(d[pos])
                            pos += 1
                        out.append(int(oc, 8) & 255)
                    elif nx in (10, 13):                              # a capo escapato
                        if nx == 13 and pos < n and d[pos] == 10:
                            pos += 1
                    else:
                        out.append(nx)
                    continue
                if ch == 0x28:
                    depth += 1
                elif ch == 0x29:
                    depth -= 1
                    if not depth:
                        pos += 1
                        break
                out.append(ch)
                pos += 1
            yield ("str", st, pos, bytes(out))
        elif c == b"<":
            if d[pos + 1:pos + 2] == b"<":
                yield ("<<", pos, pos + 2, None)
                pos += 2
            else:
                e = d.find(b">", pos)
                e = n if e < 0 else e
                hx = re.sub(rb"[^0-9A-Fa-f]", b"", d[pos + 1:e])
                if len(hx) % 2:
                    hx += b"0"
                yield ("hex", pos, e + 1, bytes.fromhex(hx.decode()))
                pos = e + 1
        elif c == b">":
            if d[pos + 1:pos + 2] == b">":
                yield (">>", pos, pos + 2, None)
                pos += 2
            else:
                pos += 1
        elif c in (b"[", b"]"):
            yield (c.decode(), pos, pos + 1, None)
            pos += 1
        elif c in (b"{", b"}", b")"):
            pos += 1
        elif c == b"/":
            st = pos
            pos += 1
            while pos < n and d[pos:pos + 1] not in _PDF_WS and d[pos:pos + 1] not in _PDF_DELIM:
                pos += 1
            nm = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), d[st + 1:pos])
            yield ("name", st, pos, _PdfName(nm.decode("latin-1")))
        else:
            st = pos
            while pos < n and d[pos:pos + 1] not in _PDF_WS and d[pos:pos + 1] not in _PDF_DELIM:
                pos += 1
            if pos == st:
                pos += 1
                continue
            w = d[st:pos]
            m = num.fullmatch(w)
            if m:
                yield ("num", st, pos, float(w) if b"." in w else int(w))
            else:
                yield ("op", st, pos, w.decode("latin-1"))


def _pdf_parse(toks, first=None):
    """Valore PDF da un iteratore di token (dizionario, array, nome, numero, riferimento…)."""
    buf = [first] if first else []

    def nxt():
        return buf.pop() if buf else next(toks, None)

    def value(t):
        if t is None:
            return None
        k = t[0]
        if k == "<<":
            dct = {}
            while True:
                t1 = nxt()
                if t1 is None or t1[0] == ">>":
                    return dct
                key = t1[3]
                v = value(nxt())
                dct[key] = v
        if k == "[":
            arr = []
            while True:
                t1 = nxt()
                if t1 is None or t1[0] == "]":
                    return arr
                arr.append(value(t1))
        if k == "num" and isinstance(t[3], int):
            t2 = nxt()
            if t2 is not None and t2[0] == "num" and isinstance(t2[3], int):
                t3 = nxt()
                if t3 is not None and t3[0] == "op" and t3[3] == "R":
                    return _PdfRef((t[3], t2[3]))
                if t3 is not None:
                    buf.append(t3)
            if t2 is not None:
                buf.append(t2)
            return t[3]
        return t[3]
    return value(nxt())


def _pdf_flate(raw, dct):
    """Decodifica il flusso: ammessi Flate, ASCII85 e ASCIIHex (anche in catena); altro -> None."""
    f = dct.get("Filter")
    fl = [f] if isinstance(f, str) else (f or [])
    if not fl:
        return raw
    if dct.get("DecodeParms") or dct.get("DP"):
        return None
    data = raw
    for name in fl:
        try:
            if name in ("FlateDecode", "Fl"):
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    data = zlib.decompressobj().decompress(data)
            elif name in ("ASCII85Decode", "A85"):
                t = data.strip()
                if t.startswith(b"<~"):
                    t = t[2:]
                data = base64.a85decode(t, adobe=False) if not t.endswith(b"~>") else base64.a85decode(t[:-2], adobe=False)
            elif name in ("ASCIIHexDecode", "AHx"):
                t = re.sub(rb"\s", b"", data).rstrip(b">")
                data = bytes.fromhex((t + (b"0" if len(t) % 2 else b"")).decode())
            else:
                return None
        except (zlib.error, ValueError, TypeError):
            return None
    return data


class _PdfDoc:
    """Oggetti di un PDF letti per scansione (senza usare la xref: funziona anche con file incrementali o rovinati)."""
    OBJ = re.compile(rb"(?<![\d])(\d+)[ \t\r\n]+(\d+)[ \t\r\n]+obj\b")

    def __init__(self, data):
        self.d = data
        self.obj = {}                 # n -> dict(val=..., gen=, dict_span=(a,b), stream=(a,b) | None, start=, end=)
        pos = 0
        while True:
            m = self.OBJ.search(data, pos)
            if not m:
                break
            n, g = int(m.group(1)), int(m.group(2))
            toks = _pdf_tokens(data, m.end())
            try:
                first = next(toks, None)
                if first is None:
                    break
                val = _pdf_parse(toks, first)
            except (ValueError, RecursionError):
                pos = m.end()
                continue
            d_end = m.end()
            info = {"val": val, "gen": g, "start": m.start(), "stream": None}
            if isinstance(val, dict):
                # fine del dizionario: primo "stream" o "endobj" dopo i token consumati
                sm = re.compile(rb"stream(?:\r\n|\n|\r)").search(data, m.end())
                em = data.find(b"endobj", m.end())
                if sm and (em < 0 or sm.start() < em) and re.fullmatch(rb"[\s>]*", data[m.end():sm.start()].split(b">>")[-1] or b""):
                    ss = sm.end()
                    ee = data.find(b"endstream", ss)
                    if ee < 0:
                        ee = len(data)
                    e2 = ee
                    if data[e2 - 2:e2] == b"\r\n":
                        e2 -= 2
                    elif data[e2 - 1:e2] in (b"\n", b"\r"):
                        e2 -= 1
                    info["stream"] = (ss, e2)
                    info["dict_end"] = sm.start()
                    d_end = ee + 9
                else:
                    d_end = em + 6 if em >= 0 else m.end()
            self.obj[n] = info
            pos = max(d_end, m.end())
        # flussi di oggetti compressi (PDF 1.5+): contengono gli altri dizionari (font, pagine…)
        for n, info in list(self.obj.items()):
            v = info["val"]
            if isinstance(v, dict) and v.get("Type") == "ObjStm" and info["stream"]:
                raw = self.stream_data(n)
                if raw is None:
                    continue
                cnt, first = v.get("N", 0), v.get("First", 0)
                head = [t[3] for t in _pdf_tokens(raw, 0, first) if t[0] == "num"]
                for k in range(min(cnt, len(head) // 2)):
                    on, off = head[2 * k], head[2 * k + 1]
                    try:
                        val = _pdf_parse(_pdf_tokens(raw, first + off))
                    except (ValueError, RecursionError):
                        continue
                    self.obj.setdefault(on, {"val": val, "gen": 0, "start": -1, "stream": None, "inobjstm": True})

    def get(self, v):
        """Segue un riferimento fino al valore."""
        for _ in range(20):
            if isinstance(v, _PdfRef):
                o = self.obj.get(v[0])
                v = o["val"] if o else None
            else:
                break
        return v

    def stream_data(self, n):
        o = self.obj.get(n)
        if not o or not o["stream"]:
            return None
        a, b = o["stream"]
        return _pdf_flate(self.d[a:b], o["val"])


def _cmap_parse(raw):
    """ToUnicode CMap -> (larghezza del codice in byte, {codice: testo})."""
    width, dec = 1, {}
    m = re.search(rb"begincodespacerange(.*?)endcodespacerange", raw, re.S)
    if m:
        hx = re.findall(rb"<([0-9A-Fa-f]+)>", m.group(1))
        if hx:
            width = max(1, len(hx[0]) // 2)

    def u(h):
        try:
            return bytes.fromhex(h.decode() if len(h) % 2 == 0 else h.decode() + "0").decode("utf-16-be", "replace")
        except ValueError:
            return ""
    for blk in re.findall(rb"beginbfchar(.*?)endbfchar", raw, re.S):
        for a, b in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", blk):
            dec[int(a, 16)] = u(b)
    for blk in re.findall(rb"beginbfrange(.*?)endbfrange", raw, re.S):
        for lo, hi, rest in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(\[.*?\]|<[0-9A-Fa-f]+>)", blk, re.S):
            lo_i, hi_i = int(lo, 16), int(hi, 16)
            if rest.startswith(b"["):
                for k, h in enumerate(re.findall(rb"<([0-9A-Fa-f]+)>", rest)):
                    dec[lo_i + k] = u(h)
            else:
                base = u(rest[1:-1])
                if base:
                    for k in range(min(hi_i - lo_i + 1, 65536)):
                        dec[lo_i + k] = base[:-1] + chr(ord(base[-1]) + k)
    return width, dec


class _PdfFont:
    def __init__(self, doc, fdict):
        self.width, self.dec, self.enc, self.ok = 1, None, None, False
        fd = doc.get(fdict) or {}
        tu = fd.get("ToUnicode")
        if isinstance(tu, _PdfRef):
            raw = doc.stream_data(tu[0])
            if raw:
                self.width, dec = _cmap_parse(raw)
                self.dec = {k: v for k, v in dec.items() if v}
                self.enc = {}
                for code, ch in self.dec.items():
                    if len(ch) == 1 and ch not in self.enc:
                        self.enc[ch] = code
                self.ok = bool(self.dec)
                return
        base = str(fd.get("BaseFont", ""))
        enc = doc.get(fd.get("Encoding"))
        subset = bool(re.match(r"^[A-Z]{6}\+", base))
        if not subset and fd.get("Subtype") in ("Type1", "TrueType") and (
                enc is None or (isinstance(enc, str) and enc in ("WinAnsiEncoding", "MacRomanEncoding", "StandardEncoding"))
                or (isinstance(enc, dict) and "Differences" not in enc)):
            self.dec = {i: bytes([i]).decode("cp1252", "replace") for i in range(32, 256)}
            self.enc = {ch: i for i, ch in self.dec.items() if ch != "�"}
            self.ok = True

    def decode(self, b):
        w = self.width
        if w == 1:
            return "".join(self.dec.get(c, "�") for c in b)
        return "".join(self.dec.get(int.from_bytes(b[i:i + w], "big"), "�") for i in range(0, len(b) - w + 1, w))

    def encode(self, text):
        out = bytearray()
        for ch in text:
            c = self.enc.get(ch)
            if c is None:
                return None
            out += c.to_bytes(self.width, "big")
        return bytes(out)


def _pdf_literal(b):
    out = bytearray(b"(")
    for c in b:
        if c in (40, 41, 92):
            out += b"\\" + bytes([c])
        elif c < 32 or c > 126:
            out += b"\\%03o" % c
        else:
            out.append(c)
    return bytes(out + b")")


def _pdf_content_edit(doc, data, fonts, faker, numbers, stats, fails, fb=None):
    """Sostituisce nel contenuto di una pagina i falsi con gli originali. Restituisce i nuovi byte o None.
    Il testo si unisce per blocco BT..ET (i generatori di PDF spezzano spesso un valore su piu' operatori) e il risultato
    viene ridistribuito sugli stessi operatori."""
    cur, cur_name, cur_size = None, None, 11
    patches = []                                     # (inizio, fine, nuovi byte)
    stack = []
    ops = []                                         # operatori di testo del blocco corrente

    def enc_bytes(font, b):
        return b"<" + b.hex().encode() + b">" if font.width > 1 else _pdf_literal(b)

    def flush():
        if not ops:
            return
        pieces = [font.decode(t[3]) for o in ops for font in [o["font"]] for t in o["toks"]]
        new = _restore_runs(faker, pieces, numbers, [0])
        if new != pieces:
            k = 0
            for o in ops:
                n = len(o["toks"])
                old_o, new_o = pieces[k:k + n], new[k:k + n]
                k += n
                if old_o == new_o:
                    continue
                encs = []
                for t, a, b in zip(o["toks"], old_o, new_o):
                    encs.append(None if a == b else o["font"].encode(b))
                if all(e is not None or a == b for e, a, b in zip(encs, old_o, new_o)):
                    for t, e in zip(o["toks"], encs):
                        if e is not None:
                            patches.append((t[1], t[2], enc_bytes(o["font"], e)))
                    continue
                text = "".join(new_o)                  # il font non ha i caratteri: serve il font sostitutivo
                if fb is None or o["name"] is None or o["kind"] == "q":
                    fails.append(text)
                    continue
                fb.append(text)
                pre = b"/PAFH %g Tf " % o["size"] + _pdf_literal(text.encode("cp1252", "replace")) + \
                    b" Tj /" + str(o["name"]).encode("latin-1") + b" %g Tf " % o["size"]
                patches.append((o["a"], o["b"], pre + (b"[]" if o["kind"] == "TJ" else b"()")))
        del ops[:]

    for t in _pdf_tokens(data):
        k = t[0]
        if k in ("str", "hex", "num", "name", "[", "<<"):
            stack.append(t)
            continue
        if k == "]":
            i = len(stack) - 1
            while i >= 0 and stack[i][0] != "[":
                i -= 1
            if i >= 0:
                items = stack[i + 1:]
                a0 = stack[i][1]
                del stack[i:]
                stack.append(("arr", a0, t[2], items))
            continue
        if k == ">>":
            stack.clear()
            continue
        if k != "op":
            continue
        op = t[3]
        if op == "Tf" and len(stack) >= 2 and stack[-2][0] == "name":
            cur = fonts.get(stack[-2][3])
            cur_name = stack[-2][3]
            cur_size = stack[-1][3] if stack[-1][0] == "num" else cur_size
        elif op in ("ET", "BT"):
            flush()
        elif op in ("Tj", "'", '"') and stack and stack[-1][0] in ("str", "hex") and cur is not None and cur.ok:
            tok = stack[-1]
            ops.append({"font": cur, "name": cur_name, "size": cur_size, "kind": "Tj" if op == "Tj" else "q",
                        "toks": [tok], "a": tok[1], "b": tok[2]})
        elif op == "TJ" and stack and stack[-1][0] == "arr" and cur is not None and cur.ok:
            items = [x for x in stack[-1][3] if x[0] in ("str", "hex")]
            if items:
                ops.append({"font": cur, "name": cur_name, "size": cur_size, "kind": "TJ", "toks": items,
                            "a": stack[-1][1], "b": stack[-1][2]})
        stack.clear()
    flush()
    if not patches:
        return None
    out, pos = [], 0
    for a, b, r in sorted(patches):
        out.append(data[pos:a])
        out.append(r)
        pos = b
    out.append(data[pos:])
    stats[0] += len(patches)
    return b"".join(out)


def _pdf_ser(v):
    """Serializza un valore PDF letto da _pdf_parse."""
    if isinstance(v, _PdfRef):
        return b"%d %d R" % (v[0], v[1])
    if isinstance(v, _PdfName):
        return b"/" + re.sub(rb"[^A-Za-z0-9_.+-]", lambda m: b"#%02X" % m.group(0)[0], str(v).encode("latin-1"))
    if isinstance(v, dict):
        return b"<< " + b" ".join(_pdf_ser(k) + b" " + _pdf_ser(x) for k, x in v.items()) + b" >>"
    if isinstance(v, (list, tuple)):
        return b"[" + b" ".join(_pdf_ser(x) for x in v) + b"]"
    if isinstance(v, bool):
        return b"true" if v else b"false"
    if v is None:
        return b"null"
    if isinstance(v, bytes):
        return b"<" + v.hex().encode() + b">"
    if isinstance(v, float):
        return (b"%.6f" % v).rstrip(b"0").rstrip(b".") or b"0"
    if isinstance(v, int):
        return b"%d" % v
    return str(v).encode("latin-1", "replace")                # parole chiave (true/false/null…)


def restore_pdf(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina i dati originali in un PDF sostituendo il testo sul posto (aggiornamento incrementale).
    Restituisce il numero di valori reinseriti; gli avvisi sono in RESTORE_NOTES."""
    del RESTORE_NOTES[:]
    with open(src, "rb") as fh:
        data = fh.read()
    if b"/Encrypt" in data[-4096:] or re.search(rb"/Encrypt\s+\d+\s+\d+\s+R", data[-8192:]):
        raise ValueError("PDF protetto da password: non posso modificarlo")
    doc = _PdfDoc(data)
    # font per nome di risorsa (per pagina / modulo) e pagine
    page_fonts = {}                                   # n flusso contenuto -> {nome: _PdfFont}
    owners = {}                                       # n flusso contenuto -> oggetti (pagina / modulo) che lo usano
    font_cache = {}

    def fonts_of(res):
        res = doc.get(res) or {}
        fd = doc.get(res.get("Font")) or {}
        out = {}
        for name, ref in fd.items():
            key = ref[0] if isinstance(ref, _PdfRef) else id(ref)
            if key not in font_cache:
                font_cache[key] = _PdfFont(doc, ref)
            out[name] = font_cache[key]
        return out

    def inherited_resources(o):
        for _ in range(12):
            v = o.get("Resources")
            if v is not None:
                return v
            o = doc.get(o.get("Parent")) or {}
            if not isinstance(o, dict):
                return None
        return None
    for n, info in doc.obj.items():
        v = info["val"]
        if isinstance(v, dict) and v.get("Type") == "Page":
            res = inherited_resources(v)
            c = v.get("Contents")
            for r in ([c] if isinstance(c, _PdfRef) else (c or [])):
                if isinstance(r, _PdfRef):
                    page_fonts.setdefault(r[0], fonts_of(res))
                    owners.setdefault(r[0], []).append((n, res))
        elif isinstance(v, dict) and v.get("Subtype") == "Form" and info["stream"]:
            page_fonts.setdefault(n, fonts_of(v.get("Resources")))
            owners.setdefault(n, []).append((n, v.get("Resources")))
    allfonts = {}
    for fm in page_fonts.values():
        for k, f in fm.items():
            allfonts.setdefault(k, f)
    stats, fails, newobjs, fbtxt, need_fb = [0], [], [], [], {}
    todo = [(n, i) for n, i in doc.obj.items() if i["stream"] and isinstance(i["val"], dict)]
    for k, (n, info) in enumerate(todo):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        v = info["val"]
        if v.get("Type") in ("ObjStm", "XRef", "Metadata") or v.get("Subtype") in ("Image", "Type1C", "CIDFontType0C", "OpenType"):
            continue
        a, b = info["stream"]
        if b - a > 40_000_000:
            continue
        dec = doc.stream_data(n)
        if not dec or (b"Tj" not in dec and b"TJ" not in dec):
            continue
        nfb = len(fbtxt)
        new = _pdf_content_edit(doc, dec, page_fonts.get(n, allfonts), faker, numbers, stats, fails, fbtxt)
        if len(fbtxt) > nfb:
            for ow, res in owners.get(n, [(n, None)]):
                need_fb[ow] = res
        if new is not None:
            newobjs.append((n, info, new))
        if progress:
            progress((k + 1) / max(1, len(todo)))
    if fbtxt:
        RESTORE_NOTES.append(f"{len(fbtxt):,} testi reinseriti con il font Helvetica perche' il font incorporato nel PDF non ha "
                             f"tutti i caratteri: l'aspetto di quelle righe puo' cambiare. Per un risultato identico chiedi "
                             f"all'AI un file .docx/.xlsx.")
    if fails:
        RESTORE_NOTES.append(f"{len(fails):,} valori non sostituibili (es. «{fails[0][:30]}»). "
                             f"Per un risultato completo chiedi all'AI un file .docx/.xlsx.")
    if not newobjs:
        if not fails:
            RESTORE_NOTES.append("Nessun valore da ripristinare trovato nel testo del PDF (se il testo e' in immagini "
                                 "o in font non standard non e' leggibile da qui).")
        shutil.copyfile(src, dst + ".part")
        os.replace(dst + ".part", dst)
        return 0
    # aggiornamento incrementale
    sx = re.findall(rb"startxref\s+(\d+)", data)
    roots = re.findall(rb"/Root\s+(\d+)\s+(\d+)\s+R", data)
    sizes = [int(x) for x in re.findall(rb"/Size\s+(\d+)", data)]
    if not sx or not roots:
        raise ValueError("struttura del PDF non riconosciuta")
    nextn = max(max(doc.obj) + 1, max(sizes + [0]))
    new_streams = {n: nw for n, _i, nw in newobjs}
    new_dicts = {}
    fobj = None
    if need_fb:
        fobj = nextn
        nextn += 1
        ref = _PdfRef((fobj, 0))
        for ow, res in need_fb.items():
            ov = doc.obj[ow]["val"]
            r = dict(doc.get(res) or {}) if res is not None else {}
            fd = dict(doc.get(r.get("Font")) or {})
            fd[_PdfName("PAFH")] = ref
            r[_PdfName("Font")] = fd
            nd = dict(ov)
            nd[_PdfName("Resources")] = r
            new_dicts[ow] = nd
    out = bytearray(data)
    if not out.endswith(b"\n"):
        out += b"\n"
    offsets = []
    if fobj is not None:
        offsets.append((fobj, 0, len(out)))
        out += (b"%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n" % fobj)
    for n in sorted(set(new_streams) | set(new_dicts)):
        info = doc.obj[n]
        val = dict(new_dicts.get(n, info["val"]))
        gen = info["gen"]
        offsets.append((n, gen, len(out)))
        if info["stream"]:
            if n in new_streams:
                body = zlib.compress(new_streams[n], 6)
                val.pop("DecodeParms", None)
                val.pop("DP", None)
                val[_PdfName("Filter")] = _PdfName("FlateDecode")
            else:
                a, b = info["stream"]
                body = data[a:b]
            val[_PdfName("Length")] = len(body)
            out += b"%d %d obj\n" % (n, gen) + _pdf_ser(val) + b"\nstream\n" + body + b"\nendstream\nendobj\n"
        else:
            out += b"%d %d obj\n" % (n, gen) + _pdf_ser(val) + b"\nendobj\n"
    xpos = len(out)
    out += b"xref\n"
    for n, g, off in sorted(offsets):
        out += b"%d 1\n%010d %05d n \n" % (n, off, g)
    out += b"trailer\n<< /Size %d /Root %d %d R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
        nextn, int(roots[-1][0]), int(roots[-1][1]), int(sx[-1]), xpos)
    with open(dst + ".part", "wb") as fh:
        fh.write(out)
    os.replace(dst + ".part", dst)
    return stats[0]


# @module: pcap_defs | PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione


# ============================================================================
# PCAP -> testo anonimizzato per l'AI
# ============================================================================
class PcapError(Exception):
    pass


PCAP_DEFAULTS = {
    "mac": True, "ip": True, "hosts": True, "users": True, "auth": True, "urls": True,
    "keep_known": False, "show_ua": True, "hex": False,
    "engine": "auto", "detail": "normal", "time": "relative", "unknown": "ascii", "zeek": "off",
    "rules": {},          # altre regole del testo (nomi, email, SQL…): {chiave: bool}; mancante = come il profilo
}
# regole gia' coperte dai campi PCAP (non si ripetono nella scheda «Regole»)
PCAP_COVERED = {"ip", "ip_mask", "mac", "hosts", "keep_known_hosts", "secrets", "kv", "urlcred",
                "placeholders"}
# spente per default nei report (romperebbero la struttura: tempi, contatori, porte…), ma attivabili
PCAP_RISKY = {"numbers", "dates_time", "dates_years", "codes", "sqlall"}
PCAP_CHOICES = {
    "engine": (("auto", "Automatico (tshark se c'e')"), ("internal", "Solo lettore interno"),
               ("tshark", "tshark (Wireshark)")),
    "detail": (("compact", "Compatto"), ("normal", "Normale"), ("full", "Dettagliato"),
               ("max", "Molto dettagliato (tutto, report lungo)")),
    "zeek": (("off", "Non usare Zeek"), ("auto", "Automatico (locale, WSL o Docker)"), ("native", "Solo installazione locale"),
             ("wsl", "Solo WSL"), ("docker", "Solo container Docker")),
    "time": (("relative", "Solo tempi relativi"), ("absolute", "Aggiungi data/ora di inizio")),
    "unknown": (("ascii", "Anteprima testo leggibile"), ("hide", "Solo dimensione, nessun contenuto")),
}
PCAP_FIELD_LABELS = (
    ("mac", "MAC address (Ethernet, ARP, DHCP…)"),
    ("ip", "Indirizzi IP (anche dentro ICMP, ARP, DHCP, DNS)"),
    ("hosts", "Hostname e domini (DNS, SNI TLS, Host HTTP, certificati)"),
    ("keep_known", "   ↳ ma non toccare domini pubblici noti (google.com…)"),
    ("users", "Nomi utente e nomi macchina (FTP, DHCP, NetBIOS…)"),
    ("auth", "Cookie, token, Authorization, community SNMP, password"),
    ("urls", "Parametri e identificativi negli URL"),
    ("show_ua", "Mostra gli User-Agent"),
    ("hex", "Mostra i primi byte in esadecimale (contenuti sconosciuti)"),
)
TXT_PER_FLOW = {"compact": 10, "normal": 40, "full": 100, "max": 400}
PCAP_AUTO_PKTS = 300000      # fino a questo numero di pacchetti ricalcolo da solo al cambio delle spunte
PCAP_DETAIL = {
    "compact": dict(flows=60, dns=40, http=40, tls=40, other=30, packets=30, previews=10, talkers=8, tshark=60),
    "normal": dict(flows=250, dns=150, http=150, tls=150, other=100, packets=150, previews=40, talkers=15, tshark=300),
    "full": dict(flows=1500, dns=800, http=800, tls=800, other=600, packets=800, previews=200, talkers=30, tshark=1500),
    "max": dict(flows=20000, dns=6000, http=6000, tls=6000, other=4000, packets=6000, previews=4000, talkers=200,
                tshark=8000),
}


def sanitize_pcap(d):
    out = dict(PCAP_DEFAULTS)
    if isinstance(d, dict):
        for k, dv in PCAP_DEFAULTS.items():
            v = d.get(k)
            if isinstance(dv, bool):
                if isinstance(v, bool):
                    out[k] = v
            elif k in PCAP_CHOICES and v in dict(PCAP_CHOICES[k]):
                out[k] = v
        r = d.get("rules")
        out["rules"] = {k: v for k, v in r.items() if k in DEFAULT_OPTS and isinstance(v, bool)} \
            if isinstance(r, dict) else {}
    else:
        out["rules"] = {}
    return out


def pcap_rules(cfg, profile_opts):
    """Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente)."""
    r = cfg.get("rules") or {}
    return {k: bool(r[k]) if k in r else (False if k in PCAP_RISKY else bool(profile_opts.get(k, dv)))
            for k, _lab, dv in OPTIONS if k not in PCAP_COVERED}
# @module: pcap_reader | PCAP: lettore in streaming di pcap e pcapng


# ---- lettura file -----------------------------------------------------------------
def iter_pcap(path):
    """Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file)."""
    with open(path, "rb") as f:
        head = f.read(4)
        if len(head) < 4:
            raise PcapError("File vuoto o troncato.")
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            le = head in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
            nano = head in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
            end = "<" if le else ">"
            hdr = f.read(20)
            if len(hdr) < 20:
                raise PcapError("Intestazione pcap troncata.")
            link = struct.unpack(end + "HHiIII", hdr)[5] & 0x0FFFFFFF
            hs = struct.Struct(end + "IIII")
            div = 1e9 if nano else 1e6
            read = f.read
            while True:
                h = read(16)
                if len(h) < 16:
                    return
                sec, frac, incl, orig = hs.unpack(h)
                if incl > 0x4000000:
                    raise PcapError("Pacchetto con lunghezza assurda: file danneggiato?")
                data = read(incl)
                if len(data) < incl:
                    return
                yield sec + frac / div, link, data, orig, f.tell()
        elif head == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _iter_pcapng(f)
        elif head[:2] == b"\x1f\x8b":
            raise PcapError("File compresso (.gz): decomprimilo prima.")
        else:
            raise PcapError("Non sembra un file pcap/pcapng (magic number non riconosciuto).")


def _iter_pcapng(f):
    end = "<"
    ifaces = []            # (linktype, secondi per tick)
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        if h[:4] == b"\x0a\x0d\x0d\x0a":                     # Section Header Block: byte order
            rest = f.read(4)
            if len(rest) < 4:
                return
            end = "<" if rest == b"\x4d\x3c\x2b\x1a" else ">"
            btype, blen = 0x0A0D0D0A, struct.unpack(end + "I", h[4:8])[0]
            body = rest + f.read(max(0, blen - 12 - 4))
            f.read(4)
            ifaces = []
            continue
        btype, blen = struct.unpack(end + "II", h)
        if blen < 12 or blen > 0x10000000:
            raise PcapError("Blocco pcapng non valido: file danneggiato?")
        body = f.read(blen - 12)
        f.read(4)
        if btype == 1 and len(body) >= 8:                      # Interface Description Block
            link = struct.unpack(end + "H", body[:2])[0]
            res = 1e-6
            i = 8
            while i + 4 <= len(body):
                code, ln = struct.unpack(end + "HH", body[i:i + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[i + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                i += 4 + ((ln + 3) & ~3)
            ifaces.append((link, res))
        elif btype == 6 and len(body) >= 20:                   # Enhanced Packet Block
            iid, th, tl, cap, orig = struct.unpack(end + "IIIII", body[:20])
            link, res = ifaces[iid] if iid < len(ifaces) else (1, 1e-6)
            yield ((th << 32) | tl) * res, link, body[20:20 + cap], orig, f.tell()
        elif btype == 3 and len(body) >= 4:                    # Simple Packet Block
            orig = struct.unpack(end + "I", body[:4])[0]
            link = ifaces[0][0] if ifaces else 1
            yield 0.0, link, body[4:4 + orig], orig, f.tell()
# @module: pcap_dissect | PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili


# ---- decodifica livelli bassi -------------------------------------------------------
IP_PROTOS = {1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP", 47: "GRE", 50: "ESP",
             51: "AH", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
TCP_FLAG_NAMES = ((1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR"))
PORT_NAMES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
              69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP",
              135: "MS-RPC", 137: "NBNS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
              162: "SNMP-trap", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 514: "Syslog",
              515: "LPD", 587: "SMTP-sub", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
              1723: "PPTP", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 4500: "IPsec-NAT",
              5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
              8080: "HTTP-alt", 8443: "HTTPS-alt", 8883: "MQTTS", 9200: "Elasticsearch", 27017: "MongoDB"}
TEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 587: "SMTP", 110: "POP3", 143: "IMAP", 119: "NNTP",
              514: "Syslog", 6667: "IRC", 5060: "SIP", 1900: "SSDP", 5061: "SIP"}


def _ip4(b):
    return socket.inet_ntoa(bytes(b[:4]).ljust(4, b"\0"))      # tollera pacchetti troncati


def _ip6(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def tcp_flags_text(fl):
    return ",".join(n for bit, n in TCP_FLAG_NAMES if fl & bit) or "-"


def dissect(link, data):
    """Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
    payload, smac, dmac, vlan, ttl, ipproto, icmp...). Non solleva eccezioni."""
    pk = {"len": len(data), "proto": "?"}
    try:
        n = len(data)
        off, etype = 0, None
        if link == 1:
            if n < 14:
                pk["proto"] = "Ethernet-trunc"
                return pk
            pk["dmac"], pk["smac"] = data[0:6].hex(":"), data[6:12].hex(":")
            etype, off = (data[12] << 8) | data[13], 14
            while etype in (0x8100, 0x88A8, 0x9100) and n >= off + 4:
                pk["vlan"] = ((data[off] << 8) | data[off + 1]) & 0xFFF
                etype, off = (data[off + 2] << 8) | data[off + 3], off + 4
        elif link == 113:
            if n < 16:
                return pk
            al = (data[4] << 8) | data[5]
            if 0 < al <= 8:
                pk["smac"] = data[6:6 + al].hex(":")
            etype, off = (data[14] << 8) | data[15], 16
        elif link == 276:
            if n < 20:
                return pk
            etype, off = (data[0] << 8) | data[1], 20
        elif link in (101, 228, 229, 12, 14):
            if n < 1:
                return pk
            etype = 0x86DD if (link == 229 or (data[0] >> 4) == 6) else 0x0800
        elif link in (0, 108):
            if n < 4:
                return pk
            fam = struct.unpack("<I", data[:4])[0]
            if fam > 255:
                fam = struct.unpack(">I", data[:4])[0]
            etype, off = (0x0800 if fam == 2 else 0x86DD), 4
        else:
            pk["proto"] = f"link{link}"
            pk["unsupported"] = True
            return pk
        if etype == 0x0800:
            _dissect_ipv4(pk, data, off, n)
        elif etype == 0x86DD:
            _dissect_ipv6(pk, data, off, n)
        elif etype == 0x0806:
            pk["proto"] = "ARP"
            if n - off >= 28:
                op = (data[off + 6] << 8) | data[off + 7]
                hl, pl = data[off + 4], data[off + 5]
                if hl == 6 and pl == 4:
                    pk["arp"] = (op, data[off + 8:off + 14].hex(":"), _ip4(data[off + 14:off + 18]),
                                 data[off + 18:off + 24].hex(":"), _ip4(data[off + 24:off + 28]))
        elif etype is not None and etype <= 1500:
            pk["proto"] = "LLC"
        elif etype == 0x88CC:
            pk["proto"] = "LLDP"
        elif etype in (0x8863, 0x8864):
            pk["proto"] = "PPPoE"
        elif etype in (0x8100,):
            pk["proto"] = "VLAN"
        else:
            pk["proto"] = f"ETH-0x{etype:04x}"
    except (IndexError, struct.error, OSError, ValueError):
        pk["malformed"] = True
    return pk


def _dissect_ipv4(pk, data, off, n):
    if n - off < 20:
        pk["proto"] = "IPv4-trunc"
        return
    ihl = (data[off] & 15) * 4
    tot = (data[off + 2] << 8) | data[off + 3]
    fl = (data[off + 6] << 8) | data[off + 7]
    pk.update(ver=4, ttl=data[off + 8], ipproto=data[off + 9],
              src=_ip4(data[off + 12:off + 16]), dst=_ip4(data[off + 16:off + 20]))
    end = off + tot if 20 <= tot <= n - off else n
    if (fl & 0x1FFF) > 0:
        pk["proto"] = "IPv4-frag"
        pk["frag"] = True
        return
    _dissect_l4(pk, pk["ipproto"], data[off + ihl:end])


def _dissect_ipv6(pk, data, off, n):
    if n - off < 40:
        pk["proto"] = "IPv6-trunc"
        return
    nxt = data[off + 6]
    plen = (data[off + 4] << 8) | data[off + 5]
    pk.update(ver=6, ttl=data[off + 7], src=_ip6(data[off + 8:off + 24]), dst=_ip6(data[off + 24:off + 40]))
    start = off + 40
    for _ in range(8):
        if nxt in (0, 43, 60):
            ln = (data[start + 1] + 1) * 8
            nxt, start = data[start], start + ln
        elif nxt == 51:
            ln = (data[start + 1] + 2) * 4
            nxt, start = data[start], start + ln
        elif nxt == 44:
            if (((data[start + 2] << 8) | data[start + 3]) >> 3) > 0:
                pk["proto"], pk["frag"] = "IPv6-frag", True
                return
            nxt, start = data[start], start + 8
        else:
            break
    pk["ipproto"] = nxt
    end = off + 40 + plen if plen else n
    _dissect_l4(pk, nxt, data[start:min(end, n)])


def _dissect_l4(pk, proto, l4):
    if proto == 6 and len(l4) >= 20:
        sport, dport, seq, ack = struct.unpack_from("!HHII", l4, 0)
        doff = (l4[12] >> 4) * 4
        pk.update(proto="TCP", sport=sport, dport=dport, seq=seq, ack=ack, flags=l4[13],
                  win=(l4[14] << 8) | l4[15], payload=l4[doff:] if doff >= 20 else b"")
    elif proto == 17 and len(l4) >= 8:
        sport, dport, ln = struct.unpack_from("!HHH", l4, 0)
        pk.update(proto="UDP", sport=sport, dport=dport, payload=l4[8:ln] if 8 <= ln <= len(l4) else l4[8:])
    elif proto in (1, 58) and len(l4) >= 4:
        pk.update(proto="ICMP" if proto == 1 else "ICMPv6", icmp=(l4[0], l4[1]), payload=l4[8:])
    else:
        name = IP_PROTOS.get(proto, f"IP-{proto}")
        if proto in (1, 6, 17, 58):               # intestazione L4 troncata (snaplen) o incompleta: niente campi
            name += "-trunc"
        pk["proto"] = name
        pk["payload"] = l4


# ---- utilita' sui contenuti ---------------------------------------------------------------
def printable_ratio(b):
    if not b:
        return 0.0
    ok = sum(1 for c in b[:512] if 32 <= c < 127 or c in (9, 10, 13))
    return ok / min(len(b), 512)


def entropy(b):
    b = b[:512]
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


_RE_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_RE_U16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def ascii_runs(b, limit=160):
    """Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario."""
    out = []
    tot = 0
    for rx, u16 in ((_RE_ASCII_RUN, False), (_RE_U16_RUN, True)):
        for m in rx.finditer(b[:2048]):
            s = m.group().decode("utf-16-le" if u16 else "ascii", "replace")
            out.append(s)
            tot += len(s)
            if tot >= limit:
                return out
    return out
# @module: pcap_protocols | PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)


# ---- DNS -------------------------------------------------------------------------------------
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 65: "HTTPS", 255: "ANY", 252: "AXFR"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _dns_name(d, pos):
    labels, jumped, end, guard = [], False, pos, 0
    while True:
        guard += 1
        if guard > 64 or pos >= len(d):
            raise ValueError("nome DNS non valido")
        ln = d[pos]
        if ln == 0:
            if not jumped:
                end = pos + 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | d[pos + 1]
            if not jumped:
                end = pos + 2
            pos, jumped = ptr, True
            continue
        labels.append(d[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
        pos += 1 + ln
    return ".".join(labels), end


def parse_dns(d):
    """-> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None."""
    if len(d) < 12:
        return None
    tid, fl, qd, an, ns, ar = struct.unpack("!HHHHHH", d[:12])
    if qd > 20 or an > 200:
        return None
    pos, qs, ans = 12, [], []
    try:
        for _ in range(qd):
            name, pos = _dns_name(d, pos)
            qt = struct.unpack("!H", d[pos:pos + 2])[0]
            qs.append((name, qt))
            pos += 4
        for _ in range(an):
            name, pos = _dns_name(d, pos)
            rt, _cl, _ttl, rl = struct.unpack("!HHIH", d[pos:pos + 10])
            pos += 10
            rd = d[pos:pos + rl]
            kind, val = "raw", f"{rl}B"
            if rt == 1 and rl == 4:
                kind, val = "ip", _ip4(rd)
            elif rt == 28 and rl == 16:
                kind, val = "ip", _ip6(rd)
            elif rt in (2, 5, 12):
                kind, val = "host", _dns_name(d, pos)[0]
            elif rt == 15:
                kind, val = "host", _dns_name(d, pos + 2)[0]
            elif rt == 33:
                kind, val = "host", _dns_name(d, pos + 6)[0]
            elif rt == 16:
                kind, val = "text", b"".join(rd[i + 1:i + 1 + rd[i]] for i in _txt_idx(rd)).decode("utf-8", "replace")
            elif rt == 6:
                kind, val = "host", _dns_name(d, pos)[0]
            ans.append((name, rt, kind, val))
            pos += rl
    except (ValueError, IndexError, struct.error):
        pass
    return {"id": tid, "qr": bool(fl & 0x8000), "rcode": fl & 15, "qd": qs, "an": ans}


def _txt_idx(rd):
    i, out = 0, []
    while i < len(rd):
        out.append(i)
        i += 1 + rd[i]
    return out


def arpa_to_ip(name):
    """4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso."""
    low = name.lower().rstrip(".")
    try:
        if low.endswith(".in-addr.arpa"):
            p = low[:-13].split(".")
            if 1 <= len(p) <= 4 and all(x.isdigit() for x in p):
                return ".".join(reversed(p)) if len(p) == 4 else None
        if low.endswith(".ip6.arpa"):
            p = low[:-9].split(".")
            if len(p) == 32:
                h = "".join(reversed(p))
                return str(ipaddress.IPv6Address(int(h, 16)))
    except ValueError:
        return None
    return None


# ---- HTTP -----------------------------------------------------------------------------------------
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def parse_http(p):
    """-> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None."""
    if not (p.startswith(HTTP_METHODS) or p.startswith(b"HTTP/1.")):
        return None
    head, sep, body = p.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = p.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    if not lines:
        return None
    first = lines[0].split(" ", 2)
    if len(first) < 2:
        return None
    hdrs = []
    for ln in lines[1:60]:
        k, _, v = ln.partition(":")
        if _ and k.strip():
            hdrs.append((k.strip(), v.strip()))
    kind = "rsp" if lines[0].startswith("HTTP/") else "req"
    return {"kind": kind, "line": (first + ["", ""])[:3], "hdrs": hdrs, "body": body}


# ---- TLS --------------------------------------------------------------------------------------------
TLS_VERSIONS = {0x0300: "SSL3", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
TLS_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA", 0x009C: "RSA-AES128-GCM-SHA256",
    0x009D: "RSA-AES256-GCM-SHA384", 0x002F: "RSA-AES128-SHA", 0x0035: "RSA-AES256-SHA",
    0x000A: "RSA-3DES-EDE-CBC-SHA", 0x0005: "RSA-RC4-128-SHA", 0x0004: "RSA-RC4-128-MD5",
}
TLS_ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
              42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
              45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter",
              48: "unknown_ca", 49: "access_denied", 50: "decode_error", 70: "protocol_version",
              71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
              90: "user_canceled", 112: "unrecognized_name"}


def looks_like_tls(p):
    if len(p) < 6 or p[0] not in (20, 21, 22, 23) or p[1] != 3 or p[2] > 4:
        return False
    return (p[3] << 8 | p[4]) <= 16640


def _is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _der_strings(der, oid):
    """Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine."""
    out, i = [], 0
    while True:
        i = der.find(oid, i)
        if i < 0:
            return out
        i += len(oid)
        if i + 2 <= len(der) and der[i] in (0x0C, 0x13, 0x16, 0x14, 0x1E):
            ln = der[i + 1]
            if ln < 0x80:
                out.append(der[i + 2:i + 2 + ln].decode("utf-8", "replace"))


def _der_san(der):
    i = der.find(b"\x55\x1d\x11")
    out = []
    if i < 0:
        return out
    seg = der[i + 3:i + 3 + 600]
    j = 0
    while j < len(seg) - 2 and len(out) < 8:
        if seg[j] == 0x82 and 0 < seg[j + 1] < 0x80 and j + 2 + seg[j + 1] <= len(seg):
            s = seg[j + 2:j + 2 + seg[j + 1]]
            if all(32 < c < 127 for c in s):
                out.append(s.decode("ascii"))
                j += 2 + seg[j + 1]
                continue
        j += 1
    return out


def parse_tls(p, tls):
    """Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS."""
    found = False
    while len(p) >= 5 and p[0] in (20, 21, 22, 23) and p[1] == 3:
        ct, ln = p[0], (p[3] << 8) | p[4]
        rec, p = p[5:5 + ln], p[5 + ln:]
        found = True
        try:
            if ct == 22:
                _tls_handshake(rec, tls)
            elif ct == 21 and len(rec) >= 2:
                tls.setdefault("alerts", []).append(TLS_ALERTS.get(rec[1], f"alert{rec[1]}") +
                                                    ("(fatal)" if rec[0] == 2 else ""))
            elif ct == 23:
                tls["appdata"] = tls.get("appdata", 0) + 1
        except (IndexError, struct.error):
            pass
    return found


def _tls_handshake(rec, tls):
    while len(rec) >= 4:
        ht, hl = rec[0], int.from_bytes(rec[1:4], "big")
        body, rec = rec[4:4 + hl], rec[4 + hl:]
        if ht == 1 and len(body) > 38:                                   # ClientHello
            ver = (body[0] << 8) | body[1]
            i = 34
            i += 1 + body[i]
            cl = (body[i] << 8) | body[i + 1]
            tls["ciphers"] = cl // 2
            cs_all = [(body[k] << 8) | body[k + 1] for k in range(i + 2, min(len(body) - 1, i + 2 + cl), 2)]
            tls["cipher_list"] = [c for c in cs_all if not _is_grease(c)]
            tls["_ver"] = ver
            i += 2 + cl
            i += 1 + body[i]
            tls["chver"] = TLS_VERSIONS.get(ver, f"0x{ver:04x}")
            if i + 2 <= len(body):
                el = (body[i] << 8) | body[i + 1]
                j, end = i + 2, min(len(body), i + 2 + el)
                ext_ids, groups, pfmts = [], [], []
                while j + 4 <= end:
                    et, elen = (body[j] << 8) | body[j + 1], (body[j + 2] << 8) | body[j + 3]
                    ed = body[j + 4:j + 4 + elen]
                    if not _is_grease(et):
                        ext_ids.append(et)
                    if et == 10 and len(ed) > 2:
                        groups = [g for g in ((ed[k] << 8) | ed[k + 1] for k in range(2, len(ed) - 1, 2)) if not _is_grease(g)]
                    elif et == 11 and len(ed) > 1:
                        pfmts = list(ed[1:])
                    if et == 0 and len(ed) > 5:
                        tls["sni"] = ed[5:5 + ((ed[3] << 8) | ed[4])].decode("ascii", "replace")
                    elif et == 16 and len(ed) > 2:
                        k, al = 2, []
                        while k < len(ed):
                            al.append(ed[k + 1:k + 1 + ed[k]].decode("ascii", "replace"))
                            k += 1 + ed[k]
                        tls["alpn"] = al
                    elif et == 43 and len(ed) > 1:
                        vs = [(ed[k] << 8) | ed[k + 1] for k in range(1, len(ed) - 1, 2)]
                        vs = [v for v in vs if not _is_grease(v)]
                        if vs:
                            tls["chver"] = TLS_VERSIONS.get(max(vs), f"0x{max(vs):04x}")
                    j += 4 + elen
                tls["ext_ids"] = ext_ids
                tls["ja3"] = hashlib.md5(",".join((str(tls["_ver"]), "-".join(map(str, tls["cipher_list"])),
                                                   "-".join(map(str, ext_ids)), "-".join(map(str, groups)),
                                                   "-".join(map(str, pfmts)))).encode()).hexdigest()
        elif ht == 2 and len(body) > 38:                                 # ServerHello
            ver = (body[0] << 8) | body[1]
            i = 34
            i += 1 + body[i]
            cs = (body[i] << 8) | body[i + 1]
            tls["cipher"] = TLS_CIPHERS.get(cs, f"0x{cs:04x}")
            tls["ver"] = TLS_VERSIONS.get(ver, f"0x{ver:04x}")
            i += 3
            if i + 2 <= len(body):
                el = (body[i] << 8) | body[i + 1]
                j, end = i + 2, min(len(body), i + 2 + el)
                while j + 4 <= end:
                    et, elen = (body[j] << 8) | body[j + 1], (body[j + 2] << 8) | body[j + 3]
                    if et == 43 and elen == 2:
                        v = (body[j + 4] << 8) | body[j + 5]
                        tls["ver"] = TLS_VERSIONS.get(v, f"0x{v:04x}")
                    j += 4 + elen
        elif ht == 11 and len(body) > 6 and "cn" not in tls:             # Certificate (TLS <= 1.2)
            cl = int.from_bytes(body[3:6], "big")
            der = body[6:6 + cl]
            cns = _der_strings(der, b"\x55\x04\x03")
            if cns:
                tls["cn"] = cns[:2]
            san = _der_san(der)
            if san:
                tls["san"] = san


# ---- altri protocolli ------------------------------------------------------------------------------------
DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}


def parse_dhcp(p):
    if len(p) < 240 or p[236:240] != b"\x63\x82\x53\x63":
        return None
    hl = min(p[2], 16)
    ev = {"op": "request" if p[0] == 1 else "reply", "mac": p[28:28 + hl].hex(":"),
          "ciaddr": _ip4(p[12:16]), "yiaddr": _ip4(p[16:20]), "giaddr": _ip4(p[24:28])}
    i = 240
    while i + 2 <= len(p):
        code = p[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        ln = p[i + 1]
        v = p[i + 2:i + 2 + ln]
        if code == 53 and ln == 1:
            ev["type"] = DHCP_TYPES.get(v[0], str(v[0])) if v else "?"
        elif code == 12:
            ev["hostname"] = v.decode("latin-1").strip("\x00")
        elif code == 50 and ln == 4:
            ev["req_ip"] = _ip4(v)
        elif code == 54 and ln == 4:
            ev["server"] = _ip4(v)
        elif code == 60:
            ev["vendor"] = v.decode("latin-1")
        elif code == 15:
            ev["domain"] = v.decode("latin-1").strip("\x00")
        elif code == 3 and ln >= 4:
            ev["router"] = _ip4(v[:4])
        elif code == 6 and ln >= 4:
            ev["dns"] = [_ip4(v[k:k + 4]) for k in range(0, min(ln, 16) - 3, 4)]
        elif code == 51 and ln == 4:
            ev["lease"] = int.from_bytes(v, "big")
        i += 2 + ln
    return ev


SNMP_PDUS = {0xA0: "GetRequest", 0xA1: "GetNextRequest", 0xA2: "Response", 0xA3: "SetRequest", 0xA4: "Trap-v1",
             0xA5: "GetBulkRequest", 0xA6: "InformRequest", 0xA7: "Trap-v2"}


def parse_snmp(p):
    try:
        if p[0] != 0x30:
            return None
        i = 2 if p[1] < 0x80 else 2 + (p[1] & 0x7F)
        if p[i] != 0x02:
            return None
        ver = p[i + 2]
        i += 2 + p[i + 1]
        if p[i] != 0x04:
            return None
        cl = p[i + 1]
        comm = p[i + 2:i + 2 + cl].decode("latin-1")
        pdu = SNMP_PDUS.get(p[i + 2 + cl], "pdu")
        return {"ver": {0: "v1", 1: "v2c", 3: "v3"}.get(ver, "?"), "community": comm, "pdu": pdu}
    except IndexError:
        return None


def parse_nbns(p):
    """Nome NetBIOS del primo quesito (codifica 'first level')."""
    try:
        if len(p) < 46 or p[12] != 0x20:
            return None
        enc = p[13:45]
        raw = bytes(((enc[k] - 65) << 4) | (enc[k + 1] - 65) for k in range(0, 32, 2))
        return raw[:15].decode("latin-1").rstrip(" \x00"), raw[15]
    except (IndexError, ValueError):
        return None


ICMP_NAMES = {(0, 0): "echo-reply", (8, 0): "echo-request", (11, 0): "ttl-exceeded", (11, 1): "reassembly-timeout",
              (3, 0): "net-unreachable", (3, 1): "host-unreachable", (3, 2): "protocol-unreachable",
              (3, 3): "port-unreachable", (3, 4): "frag-needed", (3, 13): "admin-prohibited", (5, 0): "redirect-net",
              (5, 1): "redirect-host", (4, 0): "source-quench", (12, 0): "param-problem"}
ICMP6_NAMES = {128: "echo-request", 129: "echo-reply", 1: "unreachable", 2: "packet-too-big", 3: "time-exceeded",
               133: "router-solicitation", 134: "router-advertisement", 135: "neighbor-solicitation",
               136: "neighbor-advertisement", 143: "mld-report"}


def icmp_name(proto, t, c):
    if proto == "ICMPv6":
        return ICMP6_NAMES.get(t, f"type{t}/{c}")
    return ICMP_NAMES.get((t, c)) or ICMP_NAMES.get((t, 0), f"type{t}") + (f"/code{c}" if c else "")
# @module: pcap_analyzer | PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)


class PcapFlow:
    __slots__ = ("id", "proto", "a", "pa", "b", "pb", "t0", "t1", "pk", "by", "fl", "syn", "synack", "fin", "rst",
                 "retr", "mx", "app", "host", "tls", "prev", "txt", "n_dns", "pay", "lack", "dup", "zw")

    def __init__(self, fid, proto, a, pa, b, pb, t):
        self.id, self.proto, self.a, self.pa, self.b, self.pb, self.t0, self.t1 = fid, proto, a, pa, b, pb, t, t
        self.pk, self.by, self.fl, self.mx = [0, 0], [0, 0], [0, 0], [None, None]
        self.syn = self.synack = self.fin = self.rst = self.retr = self.prev = self.txt = self.n_dns = 0
        self.app = self.host = self.tls = None
        self.pay = 0
        self.lack, self.dup, self.zw = [None, None], 0, 0


SPECIAL_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1"}


def is_special_ip(v):
    if v in SPECIAL_IPS or v.startswith("127."):
        return True
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return ip.is_multicast or ip.is_unspecified or ip.is_loopback


def is_special_mac(v):
    v = v.lower()
    return v in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or v.startswith(("01:00:5e", "33:33:", "01:80:c2", "01:00:0c"))


def is_safe_host(v):
    low = v.lower().rstrip(".")
    return low == "localhost" or any(low == s or low.endswith("." + s) for s in SAFE_HOSTS)


class PcapAnalyzer:
    """Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
    (la memoria resta limitata anche con milioni di pacchetti)."""
    MAX_FLOWS = 300_000

    def __init__(self, cfg):
        self.cfg = cfg
        self.cap = PCAP_DETAIL[cfg.get("detail", "normal")]
        self.txt_cap = TXT_PER_FLOW[cfg.get("detail", "normal")]       # messaggi di testo (FTP/SMTP/...) per flusso
        self.t0 = self.t1 = None
        self.pkts = self.bytes = 0
        self.proto, self.links, self.unsup = Counter(), Counter(), Counter()
        self.flows, self.flow_list, self.flows_dropped = {}, [], 0
        self.talk = {}
        self.dns, self.http, self.dhcp, self.arp, self.icmp, self.other, self.preview = {}, [], [], {}, {}, [], []
        self.n_http = self.n_other = self.n_preview = 0
        self.samples = []
        self.arp_macs = {}
        self.macs = {}              # ip -> Counter dei MAC sorgente visti con quell'IP
        self.anom = Counter()
        self.anom_ex = {}
        self.malformed = 0

    # -- utilita' ---------------------------------------------------------------------------------
    def _anom(self, key, example=None):
        self.anom[key] += 1
        if example is not None and key not in self.anom_ex:
            self.anom_ex[key] = example

    def _flow(self, pk, t, ip_src, ip_dst):
        proto = pk["proto"]
        sp, dp = pk.get("sport", 0), pk.get("dport", 0)
        k1, k2 = (ip_src, sp), (ip_dst, dp)
        key = (proto, k1, k2) if k1 <= k2 else (proto, k2, k1)
        fl = self.flows.get(key)
        if fl is None:
            if len(self.flow_list) >= self.MAX_FLOWS:
                self.flows_dropped += 1
                return None, 0
            fl = PcapFlow(len(self.flow_list) + 1, proto, ip_src, sp, ip_dst, dp, t)
            self.flows[key] = fl
            self.flow_list.append(fl)
        return fl, 0 if (ip_src == fl.a and sp == fl.pa) else 1

    # -- un pacchetto -------------------------------------------------------------------------------
    def feed(self, ts, link, data, olen):
        if self.t0 is None:
            self.t0 = ts
        self.t1 = ts
        self.pkts += 1
        self.bytes += olen or len(data)
        self.links[link] += 1
        pk = dissect(link, data)
        if pk.get("unsupported"):
            self.unsup[pk["proto"]] += 1
        if pk.get("malformed") or pk["proto"].endswith("-trunc"):
            self.malformed += 1
        src, dst, proto = pk.get("src"), pk.get("dst"), pk["proto"]
        rel = ts - self.t0
        app_label = None
        if src is not None:
            for ip in (src, dst):
                t = self.talk.get(ip)
                if t is None:
                    if len(self.talk) < 200_000:
                        self.talk[ip] = t = [0, 0]
                    else:
                        continue
                t[0] += 1
                t[1] += pk["len"]
            sm = pk.get("smac")
            if sm and len(self.macs) < 50_000:
                self.macs.setdefault(src, Counter())[sm] += 1
        if proto == "ARP" and "arp" in pk:
            self._arp(pk, rel)
        elif src is not None and proto not in ("IPv4-frag", "IPv6-frag"):
            fl, d = self._flow(pk, ts, src, dst)
            if fl is not None:
                fl.t1 = ts
                fl.pk[d] += 1
                fl.by[d] += pk["len"]
                pl = pk.get("payload") or b""
                if proto == "TCP" and "flags" in pk:
                    self._tcp(pk, fl, d, rel, pl)
                elif proto == "UDP" and "sport" in pk:
                    app_label = self._udp(pk, fl, d, rel, pl)
                elif proto in ("ICMP", "ICMPv6") and "icmp" in pk:
                    self._icmp(pk, rel)
                app_label = app_label or fl.app
        label = app_label or proto
        self.proto[label] += 1
        if len(self.samples) < self.cap["packets"]:
            self.samples.append((self.pkts, rel, proto, app_label, pk))

    # -- ARP / ICMP -----------------------------------------------------------------------------------------
    def _arp(self, pk, rel):
        op, smac, sip, tmac, tip = pk["arp"]
        key = (op, smac, sip, tip if op == 1 else tmac)
        e = self.arp.get(key)
        if e is None:
            if len(self.arp) < 5000:
                self.arp[key] = [1, rel, tip, tmac]
        else:
            e[0] += 1
        if op == 2 and sip != "0.0.0.0":
            s = self.arp_macs.setdefault(sip, set())
            if len(s) < 5:
                s.add(smac)

    def _icmp(self, pk, rel):
        t, c = pk["icmp"]
        key = (pk["proto"], t, c, pk["src"], pk["dst"])
        e = self.icmp.get(key)
        if e is None:
            if len(self.icmp) < 5000:
                inner = None
                pl = pk.get("payload") or b""
                if pk["proto"] == "ICMP" and t in (3, 4, 5, 11, 12) and len(pl) >= 20 and pl[0] >> 4 == 4:
                    ihl = (pl[0] & 15) * 4
                    inner = [_ip4(pl[12:16]), _ip4(pl[16:20]), pl[9], None, None]
                    if inner[2] in (6, 17) and len(pl) >= ihl + 4:
                        inner[3], inner[4] = struct.unpack("!HH", pl[ihl:ihl + 4])
                self.icmp[key] = [1, rel, inner]
        else:
            e[0] += 1
        if pk["proto"] == "ICMP" and t == 3:
            self._anom("ICMP destination unreachable", f"{pk['src']} -> {pk['dst']}")

    # -- TCP ----------------------------------------------------------------------------------------------------
    def _tcp(self, pk, fl, d, rel, pl):
        flags = pk["flags"]
        fl.fl[d] |= flags
        if flags & 2:
            if flags & 16:
                fl.synack += 1
            else:
                fl.syn += 1
        if flags & 1:
            fl.fin += 1
        if flags & 4:
            fl.rst += 1
        win = pk.get("win")
        if win == 0 and not flags & 6:
            fl.zw += 1                                       # finestra a zero: il ricevente non riesce a smaltire
        if not pl and (flags & 0x17) == 0x10:                # ACK puro
            key = (pk.get("ack"), win)
            if fl.lack[d] == key:
                fl.dup += 1                                   # stesso ack/finestra, nessun dato: possibile perdita
            fl.lack[d] = key
        elif pl or flags & 0x17:
            fl.lack[d] = None
        if pl:
            fl.pay += 1
            end = pk["seq"] + len(pl)
            mx = fl.mx[d]
            if mx is not None and ((mx - end) & 0xFFFFFFFF) < 0x80000000 and not (flags & 2):
                fl.retr += 1                      # segmento gia' visto (ritrasmissione): non lo rileggo
                return
            fl.mx[d] = end
            self._tcp_payload(pk, fl, d, rel, pl)

    def _tcp_payload(self, pk, fl, d, rel, pl):
        sport, dport = pk["sport"], pk["dport"]
        if fl.tls is not None or looks_like_tls(pl):
            tls = fl.tls if fl.tls is not None else {}
            if parse_tls(pl, tls):
                if fl.tls is None:
                    fl.tls = tls
                fl.app = "TLS"
                if tls.get("sni") and not fl.host:
                    fl.host = tls["sni"]
                for a in tls.get("alerts", [])[-1:]:
                    self._anom(f"TLS alert {a.split('(')[0]}", f"F{fl.id}")
                return
        h = parse_http(pl)
        if h is not None:
            fl.app = "HTTP"
            hd = {k.lower(): v for k, v in h["hdrs"]}
            if h["kind"] == "req" and hd.get("host") and not fl.host:
                fl.host = hd["host"]
            self.n_http += 1
            if len(self.http) < 4 * self.cap["http"]:
                self.http.append((rel, fl.id, d, h))
            if h["kind"] == "rsp" and h["line"][1][:1] in ("4", "5"):
                self._anom(f"HTTP {h['line'][1][0]}xx responses", f"F{fl.id} {h['line'][1]}")
            return
        if pl.startswith(b"SSH-") and not fl.app:
            fl.app = "SSH"
            self._other(rel, fl, d, "SSH", pl[:80].split(b"\r")[0].decode("latin-1"))
            return
        svc = TEXT_PORTS.get(sport) or TEXT_PORTS.get(dport)
        if printable_ratio(pl) >= 0.85 and len(pl) >= 3 and (svc or fl.txt < 4):
            if fl.txt < (self.txt_cap if svc else 8):
                fl.txt += 1
                fl.app = fl.app or svc
                self._other(rel, fl, d, svc or "text", pl[:300].decode("latin-1"))
            return
        self._unknown(rel, fl, d, pl)

    def _other(self, rel, fl, d, kind, text):
        self.n_other += 1
        if len(self.other) < 3 * self.cap["other"]:
            self.other.append((rel, fl.id, d, kind, text))

    def _unknown(self, rel, fl, d, pl):
        if fl.prev >= 2 or not pl:
            return
        fl.prev += 1
        self.n_preview += 1
        if len(self.preview) < 3 * self.cap["previews"]:
            self.preview.append((rel, fl.id, d, len(pl), entropy(pl), ascii_runs(pl), pl[:24].hex(" ")))

    # -- UDP -------------------------------------------------------------------------------------------------------
    def _udp(self, pk, fl, d, rel, pl):
        sp, dp = pk["sport"], pk["dport"]
        ports = {sp, dp}
        if ports & {53, 5353, 5355} and pl:
            r = parse_dns(pl)
            if r is not None:
                lab = "mDNS" if 5353 in ports else "LLMNR" if 5355 in ports else "DNS"
                fl.app = lab
                fl.n_dns += 1
                self._dns(r, rel, fl.id)
                return lab
        if ports & {67, 68} and pl:
            ev = parse_dhcp(pl)
            if ev is not None:
                fl.app = "DHCP"
                if len(self.dhcp) < 3 * self.cap["other"]:
                    self.dhcp.append((rel, ev))
                return "DHCP"
        if ports & {161, 162} and pl:
            ev = parse_snmp(pl)
            if ev is not None:
                fl.app = "SNMP"
                self._other(rel, fl, d, "SNMP", ev)
                return "SNMP"
        if 137 in ports and pl:
            nb = parse_nbns(pl)
            if nb is not None:
                fl.app = "NBNS"
                self._other(rel, fl, d, "NBNS", nb)
                return "NBNS"
        if 123 in ports and len(pl) >= 48:
            fl.app = "NTP"
            return "NTP"
        if 443 in ports and len(pl) > 5 and pl[0] & 0x80 and int.from_bytes(pl[1:5], "big") != 0:
            fl.app = "QUIC"
            return "QUIC"
        if pl:
            svc = TEXT_PORTS.get(sp) or TEXT_PORTS.get(dp)
            if svc and printable_ratio(pl) >= 0.85:
                fl.app = fl.app or svc
                if fl.txt < self.txt_cap:
                    fl.txt += 1
                    self._other(rel, fl, d, svc, pl[:300].decode("latin-1"))
                return svc
            self._unknown(rel, fl, d, pl)
        return None

    def _dns(self, r, rel, fid):
        qn = r["qd"][0] if r["qd"] else None
        if qn is None:
            return
        key = (qn[0].lower(), qn[1])
        e = self.dns.get(key)
        if e is None:
            if len(self.dns) >= 30000:
                return
            e = self.dns[key] = {"n": 0, "t": rel, "rc": Counter(), "ans": [], "fid": fid, "name": qn[0], "qt": qn[1]}
        if r["qr"]:
            e["rc"][r["rcode"]] += 1
            for a in r["an"]:
                if len(e["ans"]) < 6 and a[1:] not in [x[1:] for x in e["ans"]]:
                    e["ans"].append(a)
            if r["rcode"] in (2, 3, 5):
                self._anom(f"DNS {DNS_RCODES.get(r['rcode'])} responses", qn[0])
        else:
            e["n"] += 1

    # -- fine lettura: anomalie derivate dai flussi -----------------------------------------------------------------------
    def finish(self):
        syn_only, rst, retr, dup, zw, scan, sweep = 0, 0, 0, 0, 0, {}, {}
        for fl in self.flow_list:
            if fl.proto == "TCP":
                if fl.syn and not fl.synack and fl.pk[1] == 0:
                    syn_only += 1
                if fl.syn and fl.pay == 0 and sum(fl.pk) <= 4:        # tentativo di connessione senza dati: aperta o chiusa
                    s = scan.setdefault((fl.a, fl.b), set())
                    if len(s) < 100000:
                        s.add(fl.pb)
                    sw = sweep.setdefault((fl.a, fl.pb), set())
                    if len(sw) < 100000:
                        sw.add(fl.b)
                if fl.rst:
                    rst += 1
                retr += fl.retr
                dup += fl.dup
                zw += fl.zw
        if syn_only:
            self.anom["TCP flows with SYN and no reply"] = syn_only
        if rst:
            self.anom["TCP flows with RST"] = rst
        if retr:
            self.anom["TCP retransmitted segments"] = retr
        if dup:
            self.anom["TCP duplicate ACKs (possible packet loss)"] = dup
        if zw:
            self.anom["TCP zero-window segments (receiver overloaded)"] = zw
        for (a, b), ports in scan.items():
            if len(ports) >= 20:
                self.anom_ex.setdefault("possible port scan", []).append((a, b, len(ports)))
                self.anom["possible port scan"] += 1
        for (a, port), hosts in sweep.items():
            if len(hosts) >= 20:
                self.anom_ex.setdefault("possible host sweep", []).append((a, port, len(hosts)))
                self.anom["possible host sweep"] += 1
        for ip, macs in self.arp_macs.items():
            if len(macs) > 1:
                self.anom["ARP: same IP answered by several MACs"] += 1
                self.anom_ex.setdefault("ARP: same IP answered by several MACs", ip)
        if self.malformed:
            self.anom["malformed/truncated packets"] = self.malformed
        for p, n in self.unsup.items():
            self.anom[f"link type not decoded ({p}): use tshark"] = n
# @module: pcap_report | PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)


# ---- report testuale con valori sensibili tipizzati ---------------------------------------------------------------
_CAT_FLAG = {"ip": "ip", "ipv6": "ip", "mac": "mac", "host": "hosts", "user": "users", "secret": "auth",
             "code": "urls"}
SPECIAL_IGNORE = "\n".join((
    "255.255.255.255", "0.0.0.0", "127.0.0.1", "::", "::1", "224.0.0.1", "224.0.0.2", "224.0.0.22",
    "224.0.0.251", "224.0.0.252", "239.255.255.250", "ff02::1", "ff02::2", "ff02::fb", "ff02::1:2",
    "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:fb", "01:00:5e:00:00:01", "33:33:00:00:00:fb",
    "33:33:00:00:00:01", "33:33:00:00:00:02", "01:80:c2:00:00:00", "01:80:c2:00:00:0e"))


class Rep:
    """Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
    il motore li sostituisce in modo certo, senza doverli ri-riconoscere con le regex."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.parts, self.n = [], 0
        self.spans, self.prot = [], []

    def t(self, *ss):
        for s in ss:
            self.parts.append(s)
            self.n += len(s)
        return self

    def nl(self):
        return self.t("\n")

    def v(self, cat, value, flag=None):
        value = str(value)
        if not value:
            return self
        lo = self.n
        self.t(value)
        hi = self.n
        if cat == "ip" and ":" in value:
            cat = "ipv6"
        if cat in ("ip", "ipv6") and is_special_ip(value) or cat == "mac" and is_special_mac(value):
            self.prot.append((lo, hi))
        elif self.cfg.get(flag or _CAT_FLAG.get(cat, "")) and \
                not (cat == "host" and self.cfg.get("keep_known") and is_safe_host(value)):
            self.spans.append((lo, hi, cat))
        return self

    def keep(self, text):
        """Testo strutturale che il motore non deve toccare (cifrari, tipi MIME...)."""
        lo = self.n
        self.t(text)
        self.prot.append((lo, self.n))
        return self

    def ep(self, ip, port=None):
        if ":" in ip:
            self.t("[").v("ip", ip).t("]")
        else:
            self.v("ip", ip)
        if port:
            self.t(f":{port}")
        return self

    def marks(self, text, values, cat="host"):
        """Scrive text e marca ogni occorrenza dei valori indicati (es. nomi trovati da tshark).
        values: lista (categoria cat) oppure dict {categoria: [valori]}."""
        lo = self.n
        self.t(text)
        low = text.lower()
        groups = values if isinstance(values, dict) else {cat: values}
        for c, vals in groups.items():
            for val in sorted({x for x in vals if x and len(x) >= 3 and self.cfg.get(_CAT_FLAG.get(c, ""))}, key=len,
                              reverse=True):
                i = low.find(val.lower())
                while i != -1:
                    self.spans.append((lo + i, lo + i + len(val), c))
                    i = low.find(val.lower(), i + len(val))
        if self.cfg.get("auth"):
            for m in _INFO_SECRET.finditer(text):
                self.spans.append((lo + m.start(1), lo + m.end(1), "secret"))
        for rx, cat2, flag in ((_KV_SECRET, "secret", "auth"), (_KV_USER, "user", "users")):
            if self.cfg.get(flag):
                for m in rx.finditer(text):
                    self.spans.append((lo + m.start(2), lo + m.end(2), cat2))
        return self

    def text(self):
        return "".join(self.parts)


_RX_MAC = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


def _addr(rep, a):
    """Indirizzo come lo mostra tshark (IP, MAC o nome): marcato con la categoria giusta."""
    a = a.strip()
    if not a:
        return rep
    if _RX_MAC.match(a):
        return rep.v("mac", a)
    try:
        ipaddress.ip_address(a)
        return rep.v("ip", a)
    except ValueError:
        pass
    if re.fullmatch(r"[\w.-]+", a) and not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})*", a):
        return rep.v("host", a) if "." in a or "-" in a else rep.t(a)
    return rep.t(a)


def _hb(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024.0


def _ts(t):
    return f"@{t:.3f}s"


def emit_url(rep, url):
    m = re.match(r"^(\w+://)?([^/\s:?#]+)(:\d+)?(/[^\s]*)?$", url)
    if not m:
        return rep.t(url)
    rep.t(m.group(1) or "")
    if re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", m.group(2)) and "." in m.group(2) + ":":
        rep.v("ip", m.group(2))
    else:
        rep.v("host", m.group(2))
    rep.t(m.group(3) or "")
    return emit_uri(rep, m.group(4) or "")


# parole "di protocollo" che si possono lasciare leggibili nelle anteprime di contenuti non riconosciuti
KEEP_WORDS = frozenset("""user database application_name client_encoding datestyle timezone extra_float_digits psql
mysql_native_password caching_sha2_password sha256_password mysql_clear_password ntlmssp smb mqtt http https ssh ftp
select insert update delete from where join order group values into set create drop alter table limit and or not null
like count begin commit rollback ok error get post put head options auth ping pong subscribe publish connect
login password username realm krbtgt utf8 utf8mb4 latin1 text json xml html""".split())
_RX_CLASSES = (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^\w\s]"))


def looks_secret(tok):
    """Sembra una password/token? (lunghezza e varieta' di caratteri)"""
    if len(tok) < 6:
        return False
    k = sum(1 for rx in _RX_CLASSES if rx.search(tok))
    return k >= 3 or (k == 2 and len(tok) >= 12 and re.search(r"\d", tok) is not None)


_RX_SQLISH = re.compile(r"(?i)\b(?:select|insert|update|delete)\b.*\b(?:from|into|set|where)\b")
_RX_VERSION = re.compile(r"^v?\d+(?:\.\d+)+[-\w.+~]*$")


def _unknown_token(rep, tok):
    core = tok.strip(",;:()[]\"'")
    i = tok.find(core) if core else 0
    rep.t(tok[:i])
    low = core.lower()
    if not core:
        pass
    elif low in KEEP_WORDS or len(core) <= 2 or core.isdigit() or _RX_VERSION.match(core):
        rep.t(core)
    elif len(core) > 1 and core[0].isalpha() and core[1:].lower() in KEEP_WORDS:
        rep.t(core)                                         # byte di tipo + parola chiave (es. 'QSELECT')
    elif looks_secret(core):
        rep.v("secret", core)
    else:
        rep.v("code", core)
    rep.t(tok[i + len(core):])


def emit_unknown_text(rep, text):
    """Testo ricavato da un contenuto non riconosciuto (spesso binario con stringhe): i pezzi non noti vengono nascosti,
    quelli 'di protocollo' restano leggibili. I separatori non stampabili dividono i token."""
    text = re.sub(r"[\x00-\x1f\x7f-\xff]+", " | ", text)
    if _RX_SQLISH.search(text):                               # query SQL: struttura leggibile, valori nascosti dal motore
        m = _RX_SQLISH.search(text)
        st = max(0, m.start() - 1) if text[max(0, m.start() - 1):m.start()].isalpha() else m.start()
        rep.t(text[:st])
        return emit_text(rep, text[st:])
    pos = 0
    for m in re.finditer(r"[^\s|,;]+", text):
        rep.t(text[pos:m.start()])
        tok = m.group()
        if "=" in tok and re.match(r"^[A-Za-z]{1,12}=", tok.lstrip("+#")):
            k, _, v = tok.partition("=")
            rep.t(k + "=")
            _unknown_token(rep, v)
        else:
            _unknown_token(rep, tok)
        pos = m.end()
    rep.t(text[pos:])
    return rep


_RX_HELO = re.compile(r"^((?:EHLO|HELO)\s+)(\S+)", re.I)
_RX_IMAP_LOGIN = re.compile(r'^((?:(?=[A-Za-z]*\d)[A-Za-z][A-Za-z0-9]*|\.)\s+LOGIN\s+)"?([^"\s]+)"?(\s+)"?((?:[^"\\]|\\.)*?)"?\s*$', re.I)
_RX_SYSLOG_HOST = re.compile(r"^(<\d+>)?((?:[A-Z][a-z]{2}\s+\d+\s+[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.+Z-]+)\s+)(\S+)")
_RX_AUTHLOG = re.compile(r"(?i)(?:\b(?:for|invalid user|user|by)\s+(?:invalid user\s+)?)(?!from\b|root\b|unknown\b)([\w][\w.@\\-]{2,})(?=\s+(?:from|port|\(|ssh)|\s*$|\s*[;,])")
_RX_PROMPT_USER = re.compile(r"(?i)(?:login|username|user name|utente)\s*:\s*$")
_RX_PROMPT_PASS = re.compile(r"(?i)password\s*:\s*$")
_RX_SIP_URI = re.compile(r"(sips?:)([^@;>\s]+)@")


def emit_proto_line(rep, kind, ln, state, fid):
    """Una riga di un protocollo testuale (SMTP, POP3, IMAP, FTP, Telnet, Syslog, SIP...): marca nomi, utenti e segreti."""
    pr = state.get(fid)
    state[fid] = None
    if kind == "Telnet" and pr and ln.strip():
        return rep.v("user" if pr == "user" else "secret", ln.strip())
    if kind == "Telnet" or _RX_PROMPT_USER.search(ln) or _RX_PROMPT_PASS.search(ln):
        if _RX_PROMPT_PASS.search(ln):
            state[fid] = "secret"
        elif _RX_PROMPT_USER.search(ln):
            state[fid] = "user"
    m = _RX_HELO.match(ln)
    if m:
        return rep.t(m.group(1)).v("host", m.group(2)).t(ln[m.end(2):])
    m = _RX_IMAP_LOGIN.match(ln)
    if m:
        return rep.t(m.group(1)).v("user", m.group(2)).t(m.group(3)).v("secret", m.group(4))
    if kind == "Syslog":
        m = _RX_SYSLOG_HOST.match(ln)
        if m:
            rep.t(ln[:m.start(3)]).v("host", m.group(3))
            ln = ln[m.end(3):]
        pos = 0
        for m in _RX_AUTHLOG.finditer(ln):
            rep.t(ln[pos:m.start(1)]).v("user", m.group(1))
            pos = m.end(1)
        return emit_text(rep, ln[pos:])
    if kind in ("SIP", "SSDP"):
        pos = 0
        for m in _RX_SIP_URI.finditer(ln):
            rep.t(ln[pos:m.start(2)]).v("user", m.group(2))
            pos = m.end(2)
        ln = ln[pos:]
        h = re.match(r"(?i)^(server|user-agent|nt|st|usn)\s*:", ln)
        if h:
            return rep.t(ln[:h.end()]).keep(ln[h.end():])
        pos = 0
        for m in re.finditer(r"SIP/\d\.\d(?:/\w+)?", ln):
            emit_text(rep, ln[pos:m.start()])
            rep.keep(m.group())
            pos = m.end()
        return emit_text(rep, ln[pos:])
    for rx, g in _TEXT_SECRETS:
        m = rx.match(ln)
        if m:
            return rep.t(ln[:m.start(2)]).v(g[1], m.group(2)).t(ln[m.end(2):])
    return emit_text(rep, ln)


_TEXT_SECRETS = (
    (re.compile(r"^(USER|user)\s+(\S.*)$"), (None, "user")),
    (re.compile(r"^(PASS|pass)\s+(\S.*)$"), (None, "secret")),
    (re.compile(r"^(AUTH\s+(?:PLAIN|LOGIN|XOAUTH2)\s+)(\S.*)$", re.I), (None, "secret")),
    (re.compile(r"^((?:(?=[A-Za-z]*\d)[A-Za-z][A-Za-z0-9]*|\.)\s+LOGIN\s+)(\S+)(\s+\S.*)?$", re.I), (None, "user")),
)


# ---- analisi: flussi ed eventi ----------------------------------------------------------------------------
_BENIGN_QKEYS = {"lang", "locale", "page", "p", "limit", "offset", "sort", "order", "format", "type", "view", "tab",
                 "next", "redirect", "return", "returnurl", "callback", "debug", "v", "version", "size", "q_type",
                 "theme", "remember", "mode", "action", "step", "per_page", "pagesize", "fields", "include"}


def _query_value_sensitive(k, val):
    """Il valore di un parametro URL va nascosto? Si' se la chiave lo suggerisce o se sembra un identificativo/token;
    parametri tecnici (lang=it, page=2, next=/home) restano leggibili: servono a capire la richiesta."""
    kl = k.lower()
    if kl in _BENIGN_QKEYS and len(val) < 40 and not re.search(r"@|\d{6,}", val):
        return False
    if key_category(k) or _SECRET_HDR.search(k):
        return True
    if re.fullmatch(r"\d{1,4}|true|false|yes|no|on|off|asc|desc|json|xml|html|csv|[a-z]{2}(?:[-_][A-Za-z]{2})?", val):
        return False
    if re.fullmatch(r"/[A-Za-z0-9_/-]{0,30}", val):                 # percorso interno semplice (/home, /dashboard)
        return False
    return True                                                       # nel dubbio si nasconde (nomi, id, token...)


def emit_uri(rep, uri):
    path, q, query = uri.partition("?")
    for i, seg in enumerate(path.split("/")):
        if i:
            rep.t("/")
        if re.fullmatch(r"\d{5,}|[0-9a-fA-F]{12,}|[0-9a-fA-F-]{32,40}", seg):
            rep.v("code", seg)
        else:
            rep.t(seg)
    if q:
        rep.t("?")
        for j, kv in enumerate(query.split("&")):
            if j:
                rep.t("&")
            k, eq, val = kv.partition("=")
            rep.t(k + eq)
            if val:
                if _query_value_sensitive(k, val):
                    rep.v("code", val)
                else:
                    rep.keep(val)
    return rep


_KV_SECRET = re.compile(r"(?i)((?:[\w.-]*(?:pass|pwd|secret|token|apikey|api_key|auth|session|cred|bearer)[\w.-]*)"
                        r"\s*[=:]\s*)([^&\s;|,\"']+)")
_KV_USER = re.compile(r"(?i)((?:user(?:name)?|login|uid|account|utente|e?mail)\s*[=:]\s*)([^&\s;|,\"']+)")
_PROTECT_HDR = {"server", "content-type", "content-length", "transfer-encoding", "x-powered-by", "content-disposition"}


def emit_text(rep, text, form=False):
    """Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
    certezza; in un form (a=b&c=d) anche tutti gli altri valori."""
    spans = []
    for rx, cat in ((_KV_SECRET, "secret"), (_KV_USER, "user")):
        for m in rx.finditer(text):
            spans.append((m.start(2), m.end(2), cat))
    if form:
        for m in re.finditer(r"([^&=\s]+)=([^&\s]*)", text):
            if m.group(2) and _query_value_sensitive(m.group(1), m.group(2)):
                spans.append((m.start(2), m.end(2), "code"))
    spans.sort()
    pos = 0
    for a, b, cat in spans:
        if a < pos:
            continue
        rep.t(text[pos:a]).v(cat, text[a:b])
        pos = b
    return rep.t(text[pos:])


_SECRET_HDR = re.compile(r"cookie|token|key|secret|auth|session|password|passwd|credential|signature", re.I)


def _short(s, n):
    s = s.replace("\r", "").replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n] + "…"


def _link_names(links):
    names = {1: "Ethernet", 113: "Linux-cooked", 276: "Linux-cooked-v2", 101: "raw-IP", 228: "raw-IPv4",
             229: "raw-IPv6", 0: "loopback", 108: "loopback", 105: "802.11", 127: "802.11-radiotap"}
    return ", ".join(names.get(k, f"link{k}") for k in links)


COV_LABELS = {"packets": "Pacchetti elencati uno a uno", "flows": "Flussi", "flowgroups": "Flussi riassunti per servizio", "dns": "Richieste DNS",
              "http": "Messaggi HTTP", "tls": "Flussi TLS", "other": "Altri dati applicativi",
              "preview": "Payload non riconosciuti", "hosts": "Host nell'inventario"}


def _cov(cfg, key, shown, total):
    """Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total)."""
    lst = cfg.get("_cov")
    if lst is not None and total:
        lst.append((key, min(shown, total), total))


COV_LABELS_EN = {"packets": "packets listed one by one", "flows": "flows", "flowgroups": "flows summarized by service", "dns": "DNS queries",
                 "http": "HTTP messages", "tls": "TLS flows", "other": "other application data",
                 "preview": "unrecognized payloads", "hosts": "hosts in the inventory"}


def coverage_lines(cov, en=False):
    """[(etichetta, mostrati, totali, percentuale)] nell'ordine di COV_LABELS."""
    order, lab = list(COV_LABELS), (COV_LABELS_EN if en else COV_LABELS)
    rows = sorted(cov, key=lambda c: order.index(c[0]) if c[0] in order else 99)
    return [(lab.get(k, k), a, b, 100.0 * a / b) for k, a, b in rows]


def coverage_state(cov):
    """('completa'|'parziale', [sezioni incomplete]): l'elenco pacchetti e' sempre un campione e non conta."""
    part = [(COV_LABELS.get(k, k), 100.0 * a / b) for k, a, b in cov if k != "packets" and a < b]
    return ("parziale" if part else "completa"), part


def coverage_short(cov):
    st, part = coverage_state(cov)
    if not part:
        return "completa"
    return "parziale: " + ", ".join(f"{n.split()[0]} {pc:.0f}%" for n, pc in part[:3])


def _cap_note(rep, shown, total, what, key=None):
    _cov(rep.cfg, key or what, shown, total)
    if total > shown:
        rep.t(f"… {total - shown} more {what} not shown (increase the detail level to see more)\n")


# ---- Zeek nel report ----------------------------------------------------------------------------------------------
# campi mostrati per i log piu' utili: (campo, tipo). Tipi: ip/host/user/secret/mac/code = da anonimizzare;
# k = testo strutturale da non toccare; addr = IP/MAC/nome riconosciuto da solo; "" = testo libero (lo analizza il motore)
ZEEK_SPECS = {
    "conn": (("id.orig_h", "ip"), ("id.orig_p", "k"), ("id.resp_h", "ip"), ("id.resp_p", "k"), ("proto", "k"),
             ("service", "k"), ("duration", "k"), ("orig_bytes", "k"), ("resp_bytes", "k"), ("conn_state", "k"),
             ("history", "k")),
    "dns": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("proto", "k"), ("query", "host"), ("qtype_name", "k"),
            ("rcode_name", "k"), ("answers", "addr")),
    "http": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("method", "k"), ("host", "host"), ("uri", ""),
             ("status_code", "k"), ("resp_mime_types", "k"), ("username", "user"), ("password", "secret"),
             ("referrer", ""), ("user_agent", "ua")),
    "ssl": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("version", "k"), ("cipher", "k"), ("server_name", "host"),
            ("next_protocol", "k"), ("established", "k"), ("ja3", "k"), ("ja3s", "k"), ("subject", ""), ("issuer", "")),
    "x509": (("certificate.subject", ""), ("certificate.issuer", ""), ("san.dns", "host"), ("san.ip", "ip"),
             ("certificate.not_valid_before", "k"), ("certificate.not_valid_after", "k"), ("certificate.key_type", "k"),
             ("certificate.key_length", "k")),
    "ssh": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("auth_success", "k"), ("auth_attempts", "k"),
            ("client", "k"), ("server", "k"), ("direction", "k")),
    "ftp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("user", "user"), ("password", "secret"), ("command", "k"),
            ("arg", "code"), ("reply_code", "k"), ("reply_msg", "")),
    "smtp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("helo", "host"), ("mailfrom", "user"), ("rcptto", "user"),
             ("subject", ""), ("user_agent", "ua"), ("path", "addr")),
    "ntlm": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("username", "user"), ("hostname", "host"),
             ("domainname", "host"), ("success", "k")),
    "kerberos": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("request_type", "k"), ("client", "user"),
                 ("service", "host"), ("success", "k"), ("error_msg", "")),
    "dhcp": (("mac", "mac"), ("assigned_addr", "ip"), ("client_addr", "ip"), ("server_addr", "ip"),
             ("host_name", "host"), ("domain", "host"), ("msg_types", "k"), ("lease_time", "k")),
    "smb_files": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("action", "k"), ("path", "host"), ("name", "code"),
                  ("size", "k")),
    "smb_mapping": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("path", "host"), ("service", "k")),
    "files": (("source", "k"), ("mime_type", "k"), ("filename", "code"), ("total_bytes", "k"), ("md5", "k"),
              ("sha1", "k"), ("tx_hosts", "ip"), ("rx_hosts", "ip")),
    "notice": (("note", "k"), ("msg", ""), ("sub", ""), ("src", "ip"), ("dst", "ip"), ("p", "k"), ("actions", "k")),
    "weird": (("name", "k"), ("addl", ""), ("notice", "k"), ("id.orig_h", "ip"), ("id.resp_h", "ip")),
    "software": (("host", "ip"), ("software_type", "k"), ("name", "k"), ("version.major", "k"), ("version.minor", "k")),
    "rdp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("cookie", "user"), ("result", "k"), ("security_protocol", "k")),
    "reporter": (("level", "k"), ("message", ""), ("location", "")),
}
ZEEK_ORDER = ("notice", "weird", "conn", "dns", "http", "ssl", "x509", "ssh", "ftp", "smtp", "ntlm", "kerberos", "dhcp",
              "smb_mapping", "smb_files", "rdp", "files", "software", "reporter")
ZEEK_STATES = ("conn_state: SF=normal, S0=no reply, REJ=rejected, RSTO/RSTR=reset, S1-S3=half-open/closing, "
               "OTH=midstream; history letters: S=SYN, H=SYN-ACK, A=ACK, D=data, F=FIN, R=RST (capital=originator)")


def _zeek_kind(key, val):
    k = key.lower()
    if k.endswith("_h") or k in ("src", "dst") or k.endswith(".ip") or k.endswith("_addr"):
        return "ip"
    if "pass" in k:
        return "secret"
    if "user" in k and "agent" not in k:
        return "user"
    if k in ("host", "hostname", "host_name", "domain", "query", "server_name", "domainname") or k.endswith(".dns"):
        return "host"
    if "mac" in k:
        return "mac"
    if "filename" in k or k in ("arg", "path"):
        return "code"
    if isinstance(val, (bool, int, float)):
        return "k"
    return ""


def _zput(r, kind, val):
    if isinstance(val, (list, tuple)):
        for i, x in enumerate(val[:20]):
            if i:
                r.t(",")
            _zput(r, kind, x)
        return
    if isinstance(val, bool):
        r.keep("true" if val else "false")
        return
    if isinstance(val, float):
        val = f"{val:.3f}".rstrip("0").rstrip(".")
    s = str(val)
    if kind == "k":
        r.keep(s)
    elif kind == "addr":
        _addr(r, s)
    elif kind in ("ip", "host", "user", "secret", "mac", "code"):
        r.v(kind, s)
    else:
        r.t(_short(s, 200))


def _zrow(r, name, d, t0, cfg):
    ts = d.get("ts")
    r.t(f"@{ts - t0:.3f}s " if isinstance(ts, (int, float)) and t0 is not None else "")
    spec = ZEEK_SPECS.get(name)
    if spec is None:
        spec = tuple((k, _zeek_kind(k, v)) for k, v in d.items() if k not in ("ts", "uid", "fuid", "uids"))[:16]
    first = True
    for key, kind in spec:
        val = d.get(key)
        if val in (None, "", [], "-", "(empty)"):
            continue
        if kind == "ua":
            if not cfg.get("show_ua"):
                continue
            kind = ""
        if not first:
            r.t(" ")
        first = False
        r.t({"id.orig_h": "src", "id.resp_h": "dst", "id.orig_p": "sport", "id.resp_p": "dport"}.get(key, key) + "=")
        _zput(r, kind, val)
    r.nl()


def zeek_sections(zk, cfg):
    """Sezioni del report con quanto trovato da Zeek (log JSON)."""
    if not zk or not zk.get("logs"):
        return []
    logs, t0 = zk["logs"], zk.get("t0")
    out = []
    r = Rep(cfg)
    counts = " · ".join(f"{k} {v['n']:,}" for k, v in sorted(logs.items(), key=lambda kv: -kv[1]["n"])[:14])
    r.t(f"\n== ZEEK ({zk.get('kind', 'Zeek')}; log: {counts}) ==\n")
    r.t("Zeek reads the capture with its own protocol analyzers: connection summaries, DNS, HTTP, TLS, files, "
        "plus its own notices and 'weird' events. Times = seconds since the first Zeek record.\n")
    out.append(r)
    names = [n for n in ZEEK_ORDER if n in logs] + sorted(n for n in logs if n not in ZEEK_ORDER)
    for name in names:
        ent = logs[name]
        r = Rep(cfg)
        shown, n = len(ent["rows"]), ent["n"]
        if name == "conn":
            r.t(f"\n-- {name}.log ({n:,} connections; {ent.get('first', shown)} first + heaviest + not-normally-closed, "
                f"{shown} shown) --\n")
            r.t("services: " + ", ".join(f"{k} {v:,}" for k, v in ent["services"].most_common(15)) + "\n")
            r.t("states: " + ", ".join(f"{k} {v:,}" for k, v in ent["states"].most_common(15)) + "\n")
            r.keep(ZEEK_STATES).nl()
        else:
            r.t(f"\n-- {name}.log ({n:,} records, {shown} shown) --\n")
        if name == "dns" and ent.get("rcodes"):
            r.t("rcodes: " + ", ".join(f"{k} {v:,}" for k, v in ent["rcodes"].most_common(8)) + "\n")
            if ent.get("top_queries"):
                r.t("most queried: ")
                for i, (q, c) in enumerate(ent["top_queries"]):
                    r.t(", " if i else "")
                    r.v("host", q).t(f" x{c:,}")
                r.nl()
        for d in ent["rows"]:
            _zrow(r, name, d, t0, cfg)
        out.append(r)
    if zk.get("err"):
        r = Rep(cfg)
        r.t("\n-- zeek messages --\n" + _short(zk["err"], 300) + "\n")
        out.append(r)
    return out



def render_report(an, cfg, path, ts=None, zk=None):
    """Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale)."""
    cap = an.cap
    secs = []
    cfg = dict(cfg)
    cfg["_cov"] = []                 # copertura: quanto di ogni sezione e' nel report
    # ---- summary
    r = Rep(cfg)
    r.t("# PCAP REPORT (anonymized, for analysis)\n")
    r.t("# Legend: F<n> = flow id (see FLOWS) · times = seconds since first packet · '>' = initiator to responder, "
        "'<' = reverse · sizes in bytes\n")
    ext = os.path.splitext(path)[1] or "(no extension)"
    try:
        size = _hb(os.path.getsize(path))
    except OSError:
        size = "?"
    dur = (an.t1 - an.t0) if an.t0 is not None else 0.0
    r.t(f"capture: {ext}, {size}, link: {_link_names(an.links) or '-'}\n")
    r.t(f"packets: {an.pkts:,} ({_hb(an.bytes)} on wire) | duration: {dur:.3f}s")
    if cfg.get("time") == "absolute" and an.t0:
        st = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(an.t0))
        r.t(f" | start: {st} UTC")
    r.nl()
    ntcp = sum(1 for f in an.flow_list if f.proto == "TCP")
    nudp = sum(1 for f in an.flow_list if f.proto == "UDP")
    r.t(f"flows: {len(an.flow_list):,} (TCP {ntcp:,}, UDP {nudp:,}, other {len(an.flow_list) - ntcp - nudp:,})")
    if an.flows_dropped:
        r.t(f" — {an.flows_dropped:,} further packets belong to untracked flows (limit reached)")
    r.nl()
    if an.proto:
        tot = max(1, sum(an.proto.values()))
        r.t("protocols: " + ", ".join(f"{k} {v:,} ({100 * v / tot:.1f}%)" for k, v in an.proto.most_common(14)) + "\n")
    if an.talk:
        top = sorted(an.talk.items(), key=lambda kv: -kv[1][1])[:cap["talkers"]]
        r.t("top talkers (packets/bytes): ")
        for i, (ip, (p, b)) in enumerate(top):
            r.t(", " if i else "").v("ip", ip).t(f" {p:,}/{_hb(b)}")
        r.nl()
    secs.append(r)

    # ---- flows
    if an.flow_list:
        fl = an.flow_list
        r = Rep(cfg)
        shown = fl if len(fl) <= cap["flows"] else sorted(sorted(fl, key=lambda f: -(f.by[0] + f.by[1]))[:cap["flows"]],
                                                          key=lambda f: f.id)
        _cov(cfg, "flows", len(shown), len(fl))
        r.t(f"\n== FLOWS ({len(shown)} of {len(fl)}" + ("" if len(shown) == len(fl) else ", largest by bytes") + ") ==\n")
        r.t("id proto initiator > responder | pkts(fwd/rev) bytes(fwd/rev) | start duration | state | app/info\n")
        for f in shown:
            r.t(f"F{f.id} {f.proto} ").ep(f.a, f.pa or None).t(" > ").ep(f.b, f.pb or None)
            r.t(f" | {f.pk[0]}/{f.pk[1]} {_hb(f.by[0])}/{_hb(f.by[1])} | {_ts(f.t0 - an.t0)} {f.t1 - f.t0:.3f}s | ")
            if f.proto == "TCP":
                st = ("reset" if f.rst else "closed" if f.syn and f.synack and f.fin else
                      "established" if f.syn and f.synack else "syn-no-reply" if f.syn else "midstream")
                r.t(st)
            else:
                r.t("-")
            r.t(" | ")
            guess = PORT_NAMES.get(f.pb) or PORT_NAMES.get(f.pa)
            r.t(f.app or (f"{guess}?" if guess else "-"))
            if f.tls:
                t = f.tls
                r.t(f" tls={t.get('ver') or t.get('chver') or '?'}")
            if f.host:
                r.t(" host=").v("host", f.host)
            if f.retr:
                r.t(f" retransmissions={f.retr}")
            r.nl()
        secs.append(r)

    # ---- tutti i flussi, riassunti per servizio e per iniziatore (quando l'elenco uno a uno e' parziale)
    if an.flow_list and len(an.flow_list) > cap["flows"]:
        def _state(f):
            return ("reset" if f.rst else "closed" if f.syn and f.synack and f.fin else
                    "established" if f.syn and f.synack else "syn-no-reply" if f.syn else "midstream")
        groups, inits = {}, {}
        for f in an.flow_list:
            g = groups.get((f.proto, f.b, f.pb))
            if g is None:
                g = groups[(f.proto, f.b, f.pb)] = [0, 0, 0, set(), Counter()]
            g[0] += 1
            g[1] += f.pk[0] + f.pk[1]
            g[2] += f.by[0] + f.by[1]
            g[3].add(f.a)
            g[4][_state(f) if f.proto == "TCP" else "-"] += 1
            i = inits.get(f.a)
            if i is None:
                i = inits[f.a] = [0, set(), set()]
            i[0] += 1
            i[1].add(f.b)
            i[2].add((f.proto, f.pb))
        lim = max(50, cap["flows"] // 4)
        big = sorted(((k, g) for k, g in groups.items() if g[0] >= 3), key=lambda kv: (-kv[1][0], -kv[1][2]))
        top = big[:lim]
        rest = [g for k, g in groups.items() if g[0] < 3]
        rest_n = sum(g[0] for g in rest) + sum(g[0] for _k, g in big[lim:])
        _cov(cfg, "flowgroups", len(an.flow_list), len(an.flow_list))
        r = Rep(cfg)
        r.t(f"\n== FLOW SUMMARY BY SERVICE (covers ALL {len(an.flow_list):,} flows; {len(groups):,} responder/port "
            f"groups) ==\n")
        r.t("proto responder:port(name) | flows from N distinct initiators | pkts bytes | TCP states "
            "(groups with 3+ flows)\n")
        for (proto, ip, port), g in top:
            r.t(f"{proto} ").ep(ip, port or None)
            nm = PORT_NAMES.get(port)
            r.t((f"({nm})" if nm else "") + f" | {g[0]:,} flows from {len(g[3]):,} | {g[1]:,} pkts {_hb(g[2])} | ")
            r.t(", ".join(f"{k} {v:,}" for k, v in g[4].most_common(5)))
            r.nl()
        if rest_n:
            r.t(f"(all other groups: {rest_n:,} flows, each responder/port seen in fewer than 3 flows"
                f"{' or beyond the listed top' if len(big) > lim else ''})\n")
        ports = {}
        for (proto, ip, port), g in groups.items():
            e = ports.setdefault((proto, port), [0, 0, set(), Counter()])
            e[0] += g[0]
            e[1] += 1
            if len(e[2]) < 100000:
                e[2].add(ip)
            e[3].update(g[4])
        r.t("\n-- by service port (flows, distinct responders; many responders on one port = sweep) --\n")
        for (proto, port), e in sorted(ports.items(), key=lambda kv: -kv[1][0])[:40]:
            nm = PORT_NAMES.get(port)
            r.t(f"{proto}/{port}{'(' + nm + ')' if nm else ''} | {e[0]:,} flows | {len(e[2]):,} responders | " +
                ", ".join(f"{k} {v:,}" for k, v in e[3].most_common(4)) + "\n")
        top_i = sorted(inits.items(), key=lambda kv: -kv[1][0])[:max(20, cap["talkers"])]
        r.t(f"\n-- busiest initiators (flows, distinct responders, distinct services; scanners show many of both) --\n")
        for ip, (n, bs, ps) in top_i:
            r.v("ip", ip).t(f" | {n:,} flows | {len(bs):,} responders | {len(ps):,} services\n")
        secs.append(r)

    # ---- inventario degli host (solo livelli dettagliati)
    if cfg["detail"] in ("full", "max") and an.flow_list:
        inv = {}
        for f in an.flow_list:
            for ip, port, role in ((f.a, f.pa, "client"), (f.b, f.pb, "server")):
                e = inv.setdefault(ip, {"cli": Counter(), "srv": Counter(), "peers": set()})
                if role == "server" and port:
                    e["srv"][(f.proto, port)] += 1
                else:
                    e["cli"][f.proto] += 1
            inv[f.a]["peers"].add(f.b)
            inv[f.b]["peers"].add(f.a)
        r = Rep(cfg)
        lim = cap["talkers"] * 3
        order = sorted(inv, key=lambda ip: -an.talk.get(ip, (0, 0))[1])[:lim]
        _cov(cfg, "hosts", len(order), len(inv))
        r.t(f"\n== HOSTS ({len(order)} of {len(inv)}) ==\n")
        r.t("ip | mac(s) seen as source | served ports (proto/port:flows) | client flows | peers | pkts/bytes\n")
        for ip in order:
            e = inv[ip]
            r.v("ip", ip).t(" | ")
            macs = an.macs.get(ip)
            for i, (m, _n) in enumerate((macs or Counter()).most_common(3)):
                r.t("," if i else "").v("mac", m)
            if not macs:
                r.t("-")
            r.t(" | ")
            sv = e["srv"].most_common(8)
            r.t(", ".join(f"{pr}/{po}{'(' + PORT_NAMES[po] + ')' if po in PORT_NAMES else ''}:{n}"
                          for (pr, po), n in sv) or "-")
            r.t(f" | {sum(e['cli'].values())} | {len(e['peers'])} | ")
            p_, b_ = an.talk.get(ip, (0, 0))
            r.t(f"{p_:,}/{_hb(b_)}").nl()
        secs.append(r)

    # ---- DNS
    if an.dns:
        r = Rep(cfg)
        items = sorted(an.dns.values(), key=lambda e: e["t"])
        r.t(f"\n== DNS ({min(len(items), cap['dns'])} of {len(items)} distinct queries) ==\n")
        for e in items[:cap["dns"]]:
            r.t(f"D {_ts(e['t'])} F{e['fid']} x{max(e['n'], 1)} {DNS_TYPES.get(e['qt'], e['qt'])} ")
            ip = arpa_to_ip(e["name"])
            (r.v("ip", ip) if ip else r.v("host", e["name"]))
            r.t(" -> ")
            if e["ans"]:
                for i, (_n, rt, kind, val) in enumerate(e["ans"]):
                    r.t(" | " if i else "")
                    if rt not in (1, 28):
                        r.t(f"{DNS_TYPES.get(rt, rt)} ")
                    if kind in ("ip", "host"):
                        r.v(kind, val)
                    else:
                        r.t(_short(val, 80))
            else:
                r.t("(no answer)")
            if e["rc"]:
                bad = [DNS_RCODES.get(k, str(k)) for k in e["rc"] if k != 0]
                if bad:
                    r.t(" [" + ",".join(bad) + "]")
            else:
                r.t(" [no response seen]")
            r.nl()
        _cap_note(r, cap["dns"], len(items), "DNS queries", "dns")
        secs.append(r)

    # ---- HTTP
    if an.http:
        r = Rep(cfg)
        ev = an.http[:cap["http"]]
        r.t(f"\n== HTTP ({len(ev)} of {an.n_http} messages) ==\n")
        for rel, fid, d, h in ev:
            hd = {k.lower(): v for k, v in h["hdrs"]}
            a, b, c = h["line"]
            if h["kind"] == "req":
                r.t(f"H {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {a} ")
                if hd.get("host"):
                    r.v("host", hd["host"])
                if b.startswith("http"):
                    emit_url(r, b)
                else:
                    emit_uri(r, b)
                r.t(f" {c}\n")
            else:
                r.t(f"H {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {a} {b} {c}".rstrip() + "\n")
            shown = 0
            for k, v in h["hdrs"]:
                kl = k.lower()
                if cfg["detail"] != "max" and kl in ("host", "accept", "accept-encoding", "accept-language", "connection", "cache-control",
                          "date", "etag", "last-modified", "vary", "keep-alive", "content-encoding", "age"):
                    continue
                if kl == "user-agent" and not cfg.get("show_ua"):
                    continue
                shown += 1
                if shown > (60 if cfg["detail"] == "max" else 14):
                    break
                r.t(f"    {k}: ")
                if kl in ("referer", "origin", "location", "content-location"):
                    emit_url(r, v)
                elif kl in ("x-forwarded-for", "x-real-ip", "forwarded", "via"):
                    for j, part in enumerate(re.split(r"(\s*,\s*)", v)):
                        if part.strip() and re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", part.strip()):
                            r.v("ip", part.strip())
                        else:
                            r.t(part)
                elif kl in ("authorization", "proxy-authorization"):
                    sch, _, cred = v.partition(" ")
                    r.t(sch + " ").v("secret", cred)
                elif kl in ("cookie", "set-cookie"):
                    for j, part in enumerate(v.split(";")):
                        nm, eq, val = part.partition("=")
                        r.t((";" if j else "") + nm + eq)
                        if val and (j == 0 or nm.strip().lower() not in ("path", "domain", "expires", "max-age",
                                                                          "samesite", "secure", "httponly")):
                            r.v("secret", val)
                        else:
                            r.t(val)
                elif kl == "user-agent":
                    r.keep(_short(v, 200))
                elif kl in ("www-authenticate", "proxy-authenticate"):
                    sch, _, rest = v.partition(" ")
                    r.keep(sch + " ")
                    for j, part in enumerate(re.split(r'(\brealm\s*=\s*"[^"]*")', rest)):
                        m = re.match(r'(\brealm\s*=\s*")([^"]*)(")', part)
                        if m:
                            r.keep(m.group(1)).v("host", m.group(2)).keep(m.group(3))
                        else:
                            r.keep(part)
                elif _SECRET_HDR.search(k):
                    r.v("secret", v)
                elif kl in _PROTECT_HDR:
                    r.keep(_short(v, 200))
                else:
                    r.t(_short(v, 200))
                r.nl()
            body = h["body"]
            if body and printable_ratio(body) >= 0.85:
                r.t("    body: \"")
                blen = 1500 if cfg["detail"] == "max" else 240
                emit_text(r, _short(body[:blen].decode("latin-1"), blen - 40),
                          form="x-www-form-urlencoded" in hd.get("content-type", ""))
                r.t("\"\n")
            elif body:
                r.t(f"    body: {len(body)} bytes (binary)\n")
        _cap_note(r, len(ev), an.n_http, "HTTP messages", "http")
        secs.append(r)

    # ---- TLS
    tl = [f for f in an.flow_list if f.tls]
    if tl:
        r = Rep(cfg)
        r.t(f"\n== TLS ({min(len(tl), cap['tls'])} of {len(tl)} flows) ==\n")
        for f in tl[:cap["tls"]]:
            t = f.tls
            r.t(f"T F{f.id} {_ts(f.t0 - an.t0)}")
            if t.get("chver"):
                r.t(f" client_hello={t['chver']}")
            if t.get("ver"):
                r.t(f" negotiated={t['ver']}")
            if t.get("sni"):
                r.t(" sni=").v("host", t["sni"])
            if t.get("alpn"):
                r.t(" alpn=" + ",".join(t["alpn"]))
            if t.get("ciphers"):
                r.t(f" ciphers_offered={t['ciphers']}")
                if t.get("cipher_list") and cfg["detail"] != "compact":
                    nm = [TLS_CIPHERS.get(c, f"0x{c:04x}") for c in t["cipher_list"]]
                    lim = 64 if cfg["detail"] == "max" else 8 if cfg["detail"] == "normal" else 24
                    r.t(" [").keep(", ".join(nm[:lim]) + (f", +{len(nm) - lim} more" if len(nm) > lim else "")).t("]")
            if t.get("ja3") and cfg["detail"] in ("full", "max"):
                r.t(" ja3=").keep(t["ja3"])
            if t.get("cipher"):
                r.t(" cipher=").keep(t["cipher"])
            if t.get("cn"):
                r.t(" cert_cn=")
                for i, cn in enumerate(t["cn"]):
                    r.t("," if i else "").v("host", cn)
            if t.get("san"):
                r.t(" san=")
                for i, s in enumerate(t["san"][:6]):
                    r.t("," if i else "").v("host", s)
            if t.get("alerts"):
                r.t(" alerts=" + ",".join(t["alerts"][:4]))
            if t.get("appdata"):
                r.t(f" appdata_records={t['appdata']}")
            elif not t.get("cipher") and not t.get("sni"):
                r.t(" (partial/encrypted)")
            r.nl()
        _cap_note(r, cap["tls"], len(tl), "TLS flows", "tls")
        secs.append(r)

    # ---- altri protocolli (DHCP, ARP, ICMP, SNMP, testo...)
    r = Rep(cfg)
    n0 = len(r.parts)
    if an.dhcp:
        r.t(f"\n== DHCP ({min(len(an.dhcp), cap['other'])} of {len(an.dhcp)}) ==\n")
        for rel, e in an.dhcp[:cap["other"]]:
            r.t(f"DHCP {_ts(rel)} {e.get('type', e['op'])} client=").v("mac", e["mac"])
            for key, label, cat in (("ciaddr", "ciaddr", "ip"), ("yiaddr", "offered", "ip"), ("req_ip", "requested", "ip"),
                                    ("server", "server", "ip"), ("router", "router", "ip"),
                                    ("hostname", "hostname", "user"), ("domain", "domain", "host")):
                val = e.get(key)
                if val and val != "0.0.0.0":
                    r.t(f" {label}=").v(cat, val)
            if e.get("dns"):
                r.t(" dns=")
                for i, ip in enumerate(e["dns"]):
                    r.t("," if i else "").v("ip", ip)
            if e.get("vendor"):
                r.t(" vendor=" + _short(e["vendor"], 60))
            if e.get("lease"):
                r.t(f" lease={e['lease']}s")
            r.nl()
    if an.arp:
        items = sorted(an.arp.items(), key=lambda kv: kv[1][1])[:cap["other"]]
        r.t(f"\n== ARP ({len(items)} of {len(an.arp)} distinct) ==\n")
        for (op, smac, sip, _x), (n, rel, tip, tmac) in items:
            r.t(f"ARP {_ts(rel)} x{n} ")
            if op == 1:
                r.t("who-has ").v("ip", tip).t(" tell ").v("ip", sip).t(" (").v("mac", smac).t(")")
            else:
                r.v("ip", sip).t(" is-at ").v("mac", smac)
            r.nl()
    if an.icmp:
        items = sorted(an.icmp.items(), key=lambda kv: kv[1][1])[:cap["other"]]
        r.t(f"\n== ICMP ({len(items)} of {len(an.icmp)} distinct) ==\n")
        for (proto, t, c, s, d), (n, rel, inner) in items:
            r.t(f"{proto} {_ts(rel)} x{n} ").v("ip", s).t(" > ").v("ip", d).t(f" {icmp_name(proto, t, c)}")
            if inner:
                r.t(" original=").ep(inner[0], inner[3]).t(" > ").ep(inner[1], inner[4]).t(
                    f" proto={IP_PROTOS.get(inner[2], inner[2])}")
            r.nl()
    if an.other:
        ev = an.other[:cap["other"]]
        r.t(f"\n== OTHER APPLICATION DATA ({len(ev)} of {an.n_other}) ==\n")
        prompt_state = {}
        for rel, fid, d, kind, data in ev:
            r.t(f"X {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {kind}: ")
            if kind == "SNMP":
                r.t(f"{data['ver']} {data['pdu']} community=").v("secret", data["community"])
            elif kind == "NBNS":
                r.t("name=").v("user", data[0]).t(f" <{data[1]:02x}>")
            else:
                lines = [ln for ln in data.replace("\r", "").split("\n") if ln.strip()][:12 if kind in ("SIP", "SSDP") else 4]
                for i, ln in enumerate(lines):
                    ln = ln[:200]
                    r.t(" ⏎ " if i else "")
                    if kind == "text" and re.search(r"[\x00-\x08\x0e-\x1f\x7f-\xff]", ln):
                        emit_unknown_text(r, ln)                  # testo misto a byte binari: tratta ogni pezzo
                    else:
                        emit_proto_line(r, kind, ln, prompt_state, fid)
            r.nl()
        _cap_note(r, len(ev), an.n_other, "events", "other")
    if len(r.parts) > n0:
        secs.append(r)

    # ---- contenuti sconosciuti
    if an.preview:
        r = Rep(cfg)
        ev = an.preview[:cap["previews"]]
        r.t(f"\n== UNRECOGNIZED PAYLOADS ({len(ev)} of {an.n_preview}) ==\n")
        for rel, fid, d, n, ent, runs, hx in ev:
            r.t(f"U {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {n}B entropy={ent:.1f}")
            if ent > 7.2:
                r.t(" (likely encrypted/compressed)")
            if cfg.get("unknown") == "ascii" and runs:
                r.t(" text=\"")
                emit_unknown_text(r, _short(" | ".join(runs), 160))
                r.t("\"")
            if cfg.get("hex"):
                r.t(" hex=" + hx)
            r.nl()
        _cap_note(r, len(ev), an.n_preview, "payloads", "preview")
        secs.append(r)

    # ---- anomalie
    if an.anom:
        r = Rep(cfg)
        r.t("\n== NOTABLE EVENTS / ANOMALIES ==\n")
        for k, n in an.anom.most_common():
            r.t(f"! {k}: {n}")
            ex = an.anom_ex.get(k)
            if k == "possible port scan" and ex:
                for a, b, np in ex[:5]:
                    r.t(" ").v("ip", a).t(" -> ").v("ip", b).t(f" ({np} ports)")
            elif k == "possible host sweep" and ex:
                for a, port, nh in ex[:5]:
                    r.t(" ").v("ip", a).t(f" -> {nh} hosts on port {port}")
            elif ex and k.startswith("DNS"):
                r.t(" e.g. ").v("host", ex)
            elif ex and k.startswith("ARP"):
                r.t(" e.g. ").v("ip", ex)
            elif ex and k.startswith("ICMP"):
                r.t(" e.g. " + ex)
            elif ex:
                r.t(f" e.g. {ex}")
            r.nl()
        secs.append(r)

    # ---- pacchetti
    if ts and ts.get("lines"):
        r = Rep(cfg)
        lines = ts["lines"]
        _cov(cfg, "packets", len(lines), ts.get("seen", len(lines)))
        r.t(f"\n== PACKETS (tshark: first packets, first 3 of each protocol, anomalies; {len(lines)} of "
            f"{ts.get('seen', len(lines))}) ==\n")
        for no, t, proto, s, d, ln, info, names in lines:
            r.t(f"P{no} @{t}s {proto} ")
            _addr(r, s)
            r.t(" > ")
            _addr(r, d)
            r.t(f" len={ln} | ")
            mm = re.match(r"^((?:Server|Client): (?:Protocol|Encrypted packet|Key Exchange Init|New Keys|Diffie-Hellman[\w ]*?|"
                          r"Elliptic Curve[\w ]*?))(?= \(|$)", info)
            if mm:
                r.keep(mm.group(1))
                info = info[mm.end():]
            r.marks(_short(info, 300), names)
            r.nl()
        secs.append(r)
    elif an.samples:
        r = Rep(cfg)
        _cov(cfg, "packets", len(an.samples), an.pkts)
        r.t(f"\n== FIRST PACKETS ({len(an.samples)}) ==\n")
        for no, rel, proto, app, pk in an.samples:
            r.t(f"P{no} {_ts(rel)} {proto}{'/' + app if app and app != proto else ''} ")
            if pk.get("src"):
                r.ep(pk["src"], pk.get("sport")).t(" > ").ep(pk["dst"], pk.get("dport"))
            elif pk.get("smac") or pk.get("dmac"):
                r.v("mac", pk.get("smac", "?")).t(" > ").v("mac", pk.get("dmac", "?"))
            if pk.get("flags") is not None:
                r.t(f" [{tcp_flags_text(pk['flags'])}] ").keep(f"seq={pk.get('seq')}")
                if cfg["detail"] in ("full", "max"):
                    r.t(" ").keep(f"ack={pk.get('ack')} win={pk.get('win')}")
            if cfg["detail"] in ("full", "max") and pk.get("ttl") is not None:
                r.t(f" ttl={pk['ttl']}")
            if cfg["detail"] == "max" and pk.get("payload"):
                r.t(f" payload={len(pk['payload'])}B")
            r.t(f" len={pk['len']}")
            if pk.get("vlan") is not None:
                r.t(f" vlan={pk['vlan']}")
            r.nl()
        secs.append(r)
    if ts:
        for key, title in (("phs", "PROTOCOL HIERARCHY (tshark)"), ("expert", "EXPERT INFO (tshark)")):
            txt = (ts.get(key) or "").strip()
            if txt:
                r = Rep(cfg)
                r.t(f"\n== {title} ==\n" + "\n".join(txt.splitlines()[:cap["tshark"]]) + "\n")
                secs.append(r)
    secs.extend(zeek_sections(zk, cfg))
    # ---- copertura (inserita dopo il riepilogo): dice all'AI (e a te) quanto della cattura e' nel report
    cov = list(cfg["_cov"])
    r = Rep(cfg)
    r.t("\n== COVERAGE (this report vs. the original capture) ==\n")
    for lab, a, b, pc in coverage_lines(cov, en=True):
        r.t(f"{lab}: {a:,} of {b:,} ({pc:.0f}%)\n")
    state, part = coverage_state(cov)
    r.t("reading: " + ("complete - every decoded flow/event is listed; the packet list is only a sample, but all "
                       "packets are counted in the summary and flows\n" if state == "completa" else
                       "partial - " + ", ".join(f"{COV_LABELS_EN.get(k, k)} {pc:.0f}%" for k, pc in
                                                [(k, 100.0 * a / b) for k, a, b in cov if k != "packets" and a < b]) +
                       " (raise the detail level to include more)\n"))
    r.t("not included: encrypted (TLS) content, raw bytes beyond the short previews, per-packet details of packets "
        "outside the sample list (their counts/bytes are in the flows)\n")
    if an.flows_dropped:
        r.t(f"untracked: {an.flows_dropped:,} packets belong to flows beyond the tracking limit\n")
    if an.anom.get("Packets that could not be decoded"):
        r.t(f"undecodable packets skipped: {an.anom['Packets that could not be decoded']:,}\n")
    r.t(f"size: report ~{_hb(sum(x.n for x in secs))} from a capture of {_hb(an.bytes)} on wire / {an.pkts:,} packets\n")
    secs.insert(1, r)
    secs[0].cov = cov
    return secs
# @module: pcap_tshark | PCAP: integrazione opzionale con tshark (Wireshark)


# ---- tshark (opzionale) ------------------------------------------------------------------------------------------
def find_tshark(custom=""):
    cands = [custom] if custom else []
    w = shutil.which("tshark")
    if w:
        cands.append(w)
    cands += [r"C:\Program Files\Wireshark\tshark.exe", r"C:\Program Files (x86)\Wireshark\tshark.exe",
              "/Applications/Wireshark.app/Contents/MacOS/tshark", "/usr/bin/tshark", "/usr/local/bin/tshark"]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def _tshark_cmd(exe, path, *args):
    return [exe, "-r", path, "-n"] + list(args)


def _popen(cmd, errfile=None):
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errfile or subprocess.PIPE, **kw)


def _tshark_text(exe, path, args, cancel, timeout=600):
    """Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento."""
    p = _popen(_tshark_cmd(exe, path, *args))
    t0 = time.time()
    while True:
        try:
            out, err = p.communicate(timeout=0.5)
            return out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            if (cancel is not None and cancel.is_set()) or time.time() - t0 > timeout:
                p.kill()
                p.communicate()
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                return "", "timeout"


# campi tshark il cui valore va nascosto OVUNQUE compaia nella riga Info: (campo, categoria)
TSHARK_SENS = (("dns.qry.name", "host"), ("http.host", "host"), ("tls.handshake.extensions_server_name", "host"),
               ("nbns.name", "host"), ("dhcp.option.hostname", "host"), ("kerberos.realm", "host"),
               ("ntlmssp.auth.domain", "host"), ("ntlmssp.auth.hostname", "host"), ("mqtt.clientid", "host"),
               ("smb2.tree", "host"), ("kerberos.CNameString", "user"), ("ntlmssp.auth.username", "user"),
               ("mysql.user", "user"), ("mqtt.username", "user"), ("sip.from.user", "user"), ("sip.to.user", "user"),
               ("ldap.name", "user"), ("pgsql.parameter_value", "user"), ("smb2.filename", "code"),
               ("mqtt.topic", "code"), ("mqtt.passwd", "secret"), ("mysql.passwd", "secret"), ("ldap.simple", "secret"),
               ("http.authorization", "secret"), ("http.cookie", "secret"), ("snmp.community", "secret"),
               ("ftp.request.arg", "code"), ("pop.request.parameter", "secret"), ("smtp.req.parameter", "code"))
_INFO_SECRET = re.compile(r"(?i)(?:^|\b(?:Request|Command|C):\s*)(?:AUTH|PASS)\s+"
                          r"(?!(?:LOGIN|PLAIN|CRAM-MD5|NTLM|GSSAPI|XOAUTH2|EXTERNAL|DIGEST-MD5|TLS|SSL|ok|required)\b)(\S+)")


_TSHARK_FIELDS_CACHE = {}


def tshark_valid_fields(exe):
    """Insieme dei campi noti alla tshark installata (versioni diverse hanno campi diversi); None se non ricavabile."""
    if exe not in _TSHARK_FIELDS_CACHE:
        known = None
        try:
            p = _popen([exe, "-G", "fields"])
            names = {ln.split("\t")[2] for ln in p.stdout.read().decode("utf-8", "replace").splitlines()
                     if ln.startswith("F\t") and ln.count("\t") >= 4}
            p.wait(timeout=30)
            known = names if len(names) > 500 else None
        except (OSError, subprocess.TimeoutExpired, IndexError):
            known = None
        _TSHARK_FIELDS_CACHE[exe] = known
    return _TSHARK_FIELDS_CACHE[exe]


# pacchetti sui quali girano le passate accessorie di tshark (gerarchia protocolli, expert): con piu' core si va piu' a fondo
SIDE_PASS_PACKETS = 300000 if _cpus() < 4 else 600000
PARALLEL_MIN_BYTES = 24 * 1024 * 1024           # sotto questa dimensione tshark gira in un solo processo
SIDE_PASS_TIMEOUT = 240                         # secondi massimi per ciascuna


def _run_tshark_single(exe, path, total, cfg, cancel=None, progress=None, notes=None):
    """Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),
    gerarchia dei protocolli e informazioni 'expert'. Restituisce un dict per render_report."""
    cap = PCAP_DETAIL[cfg.get("detail", "normal")]
    res = {"lines": [], "seen": 0, "phs": "", "expert": ""}
    known = tshark_valid_fields(exe)
    sens = [(f, c) for f, c in TSHARK_SENS if known is None or f in known]          # solo campi che questa tshark conosce
    fields = ["frame.number", "frame.time_relative", "_ws.col.Protocol", "_ws.col.Source",
              "_ws.col.Destination", "frame.len", "_ws.col.Info"] + [f for f, _c in sens]
    cmd = _tshark_cmd(exe, path, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=\x1f")
    for f in fields:
        cmd += ["-e", f]
    side = {}
    side_n = SIDE_PASS_PACKETS

    def _side(key, args):                       # passate accessorie in parallelo: tshark e' un altro processo
        try:
            side[key] = _tshark_text(exe, path, ["-c", str(side_n)] + args, cancel, timeout=SIDE_PASS_TIMEOUT)[0]
        except (OSError, Cancelled):
            side[key] = ""
    workers = [threading.Thread(target=_side, args=(k, a), daemon=True)
               for k, a in (("phs", ["-q", "-z", "io,phs"]), ("expert", ["-q", "-z", "expert"]))]
    for w in workers:
        w.start()
    errf = tempfile.TemporaryFile()             # stderr su file: una pipe non letta blocca tshark dopo ~64 KB di avvisi
    p = _popen(cmd, errf)
    first, per_proto, anom_n, sel = cap["tshark"], Counter(), 0, []
    seen = 0
    try:
        for raw in p.stdout:
            if cancel is not None and cancel.is_set():
                p.kill()
                raise Cancelled()
            parts = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
            if len(parts) < 7:
                continue
            parts += [""] * (7 + len(sens) - len(parts))
            seen += 1
            no, t, proto, s, d, ln, info = parts[:7]
            names = {}
            for (_f, cat), val in zip(sens, parts[7:]):
                for v in val.split("\x1f"):
                    v = v.strip()
                    if len(v) >= 3:
                        names.setdefault(cat, []).append(v)
            per_proto[proto] += 1
            low = info.lower()
            is_anom = any(k in low for k in ("retransmission", "[rst", "malformed", "unreachable", "error",
                                             "refused", "nxdomain", "fail", "reset", "alert"))
            take = seen <= first // 2 or per_proto[proto] <= 3
            if not take and is_anom and anom_n < first // 3:
                take, anom_n = True, anom_n + 1
            if take and len(sel) < first * 2:
                sel.append((no, t, proto, s, d, ln, info, names))
            if progress and (seen & 0x3FF) == 0 and total:
                progress(min(0.9, seen / total))
        p.wait(timeout=30)
        errf.seek(0)
        err = errf.read(4000).decode("utf-8", "replace").strip()
    except Cancelled:
        raise
    except (OSError, subprocess.TimeoutExpired) as e:
        err = str(e)
    res["lines"], res["seen"] = sel, seen
    if not sel and notes is not None:
        notes.append("tshark non ha restituito pacchetti" + (f": {err.splitlines()[0][:160]}" if err else "."))
    t_wait = time.time()
    while any(w.is_alive() for w in workers):    # attesa visibile: la barra avanza lentamente invece di sembrare ferma
        for w in workers:
            w.join(0.4)
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        if progress:
            progress(0.9 + 0.1 * (1 - 1 / (1 + (time.time() - t_wait) / 60.0)))
    if total and total > side_n and notes is not None:
        notes.append(f"Gerarchia dei protocolli e segnalazioni expert calcolate sui primi {side_n:,} pacchetti "
                     f"(file di {total:,}), per contenere i tempi.")
    res["phs"], res["expert"] = side.get("phs", ""), side.get("expert", "")
    return res
_RE_ANOM = re.compile(r"retransmission|\[rst|malformed|unreachable|error|refused|nxdomain|fail|reset|alert", re.I)


def pcap_split_plan(path, nparts, cancel=None):
    """Divide un pcap/pcapng in blocchi di pacchetti interi di dimensione simile, senza copiarlo.
    Restituisce (prefisso, [(inizio_byte, fine_byte, pacchetti_prima, n_pacchetti)]) o None se non e' possibile
    (formato insolito, piu' sezioni pcapng, file danneggiato): in quel caso si usa un solo processo."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size < 64:
            return None
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            magic = bytes(mm[:4])
            cuts = []                                    # (offset, indice del pacchetto) di inizio di ogni blocco
            target = size / nparts
            if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                le = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
                u = struct.Struct("<I" if le else ">I").unpack_from
                prefix, off, i = bytes(mm[:24]), 24, 0
                cuts.append((24, 0))
                nxt = 1
                while off + 16 <= size:
                    incl = u(mm, off + 8)[0]
                    if incl > 0x4000000 or off + 16 + incl > size:
                        break
                    if nxt < nparts and off >= nxt * target:
                        cuts.append((off, i))
                        nxt += 1
                    off += 16 + incl
                    i += 1
                    if (i & 0xFFFF) == 0 and cancel is not None and cancel.is_set():
                        raise Cancelled()
                end = off
            elif magic == b"\x0a\x0d\x0d\x0a":
                le = bytes(mm[8:12]) == b"\x4d\x3c\x2b\x1a"
                u2 = struct.Struct("<II" if le else ">II").unpack_from
                off, i, pre_end, nxt = 0, 0, None, 1
                while off + 12 <= size:
                    bt, bl = u2(mm, off)
                    if bl < 12 or bl % 4 or off + bl > size:
                        break
                    if bt == 0x0A0D0D0A and off > 0:
                        return None                      # piu' sezioni: non divido
                    if bt in (6, 3, 2):
                        if pre_end is None:
                            pre_end = off
                            cuts.append((off, 0))
                        elif nxt < nparts and off >= nxt * target:
                            cuts.append((off, i))
                            nxt += 1
                        i += 1
                        if (i & 0xFFFF) == 0 and cancel is not None and cancel.is_set():
                            raise Cancelled()
                    elif bt == 1 and pre_end is not None:
                        return None                      # interfaccia dichiarata dopo i pacchetti
                    off += bl
                if pre_end is None:
                    return None
                prefix, end = bytes(mm[:pre_end]), off
            else:
                return None
    if len(cuts) < 2:
        return None
    total = i
    plan = []
    for k, (a, first_i) in enumerate(cuts):
        b = cuts[k + 1][0] if k + 1 < len(cuts) else end
        n = (cuts[k + 1][1] if k + 1 < len(cuts) else total) - first_i
        plan.append((a, b, first_i, n))
    return prefix, plan


def _ts_write_part(path, prefix, a, b, dst):
    with open(path, "rb") as src, open(dst, "wb") as out:
        out.write(prefix)
        src.seek(a)
        left = b - a
        while left > 0:
            chunk = src.read(min(left, 8 << 20))
            if not chunk:
                break
            out.write(chunk)
            left -= len(chunk)


def run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None):
    """Come _run_tshark_single, ma divide la cattura in blocchi elaborati da piu' processi tshark insieme."""
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    # con Zeek attivo (un altro processo pesante) meno blocchi, per non far litigare i core
    nparts = min(4 if cfg.get("zeek", "off") != "off" else 6, max(1, _cpus() - 1)) if size >= PARALLEL_MIN_BYTES else 1
    if nparts < 2 or cfg.get("tshark_parallel") is False:
        return _run_tshark_single(exe, path, total, cfg, cancel, progress, notes)
    tmp = None
    try:
        plan = pcap_split_plan(path, nparts, cancel)
        if plan is None:
            return _run_tshark_single(exe, path, total, cfg, cancel, progress, notes)
        prefix, parts = plan
        try:
            if shutil.disk_usage(tempfile.gettempdir()).free < size * 1.3 + (64 << 20):
                return _run_tshark_single(exe, path, total, cfg, cancel, progress, notes)
        except OSError:
            pass
        tmp = tempfile.mkdtemp(prefix="pa_ts_")
        return _run_tshark_parts(exe, path, prefix, parts, tmp, cfg, cancel, progress, notes)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def _run_tshark_parts(exe, path, prefix, parts, tmp, cfg, cancel, progress, notes):
    cap = PCAP_DETAIL[cfg.get("detail", "normal")]
    first = cap["tshark"]
    res = {"lines": [], "seen": 0, "phs": "", "expert": ""}
    known = tshark_valid_fields(exe)
    sens = [(f, c) for f, c in TSHARK_SENS if known is None or f in known]
    fields = ["frame.number", "frame.time_epoch", "_ws.col.Protocol", "_ws.col.Source", "_ws.col.Destination",
              "frame.len", "_ws.col.Info"] + [f for f, _c in sens]
    base = ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=\x1f"]
    for f in fields:
        base += ["-e", f]
    total = sum(x[3] for x in parts)
    side, done = {}, [0] * len(parts)
    stop = threading.Event()
    stopper = _EitherSet(cancel, stop)
    side_n = SIDE_PASS_PACKETS

    def _side(key, args):                       # passate accessorie: processi tshark a parte
        try:
            side[key] = _tshark_text(exe, path, ["-c", str(side_n)] + args, stopper, timeout=SIDE_PASS_TIMEOUT)[0]
        except (OSError, Cancelled):
            side[key] = ""
    workers = [threading.Thread(target=_side, args=(k, a), daemon=True)
               for k, a in (("phs", ["-q", "-z", "io,phs"]), ("expert", ["-q", "-z", "expert"]))]
    for w in workers:
        w.start()
    outs, errs = [None] * len(parts), [""] * len(parts)

    def work(k):
        a, b, first_i, n = parts[k]
        pp = os.path.join(tmp, f"part{k}.pcap")
        try:
            _ts_write_part(path, prefix, a, b, pp)
            errf = tempfile.TemporaryFile()
            p = _popen(_tshark_cmd(exe, pp, *base), errf)
            keep, per, anom, local, head = [], {}, 0, 0, first // 2
            try:
                for raw in p.stdout:
                    parts_ = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
                    if len(parts_) < 7:
                        continue
                    local += 1
                    no = first_i + local
                    proto, info = parts_[2], parts_[6]
                    c = per.get(proto, 0) + 1
                    per[proto] = c
                    take = no <= head or c <= 3
                    if not take and anom < first // 3 and _RE_ANOM.search(info):
                        take, anom = True, anom + 1
                    if take:
                        parts_ += [""] * (7 + len(sens) - len(parts_))
                        names = {}
                        for (_f, cat), val in zip(sens, parts_[7:]):
                            for v in val.split("\x1f"):
                                v = v.strip()
                                if len(v) >= 3:
                                    names.setdefault(cat, []).append(v)
                        keep.append((no, parts_[1], proto, parts_[3], parts_[4], parts_[5], info, names))
                    if (local & 0x3FF) == 0:
                        done[k] = local
                        if stopper.is_set():
                            p.kill()
                            return
                done[k] = local
                p.wait(timeout=60)
                errf.seek(0)
                errs[k] = errf.read(2000).decode("utf-8", "replace").strip()
            finally:
                if p.poll() is None:
                    p.kill()
            outs[k] = (keep, local)
        except Cancelled:
            pass
        except (OSError, subprocess.SubprocessError) as e:
            errs[k] = str(e)
        finally:
            try:
                os.remove(pp)
            except OSError:
                pass

    ths = [threading.Thread(target=work, args=(k,), daemon=True) for k in range(len(parts))]
    for t in ths:
        t.start()
    try:
        t_wait = time.time()
        while any(t.is_alive() for t in ths) or any(w.is_alive() for w in workers):
            for t in ths:
                t.join(0.25)
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            if progress:
                main = min(1.0, sum(done) / max(1, total))
                tail = 0.0 if any(t.is_alive() for t in ths) else \
                    (1 - 1 / (1 + (time.time() - t_wait) / 60.0))
                progress(min(1.0, 0.9 * main + 0.1 * tail))
    except BaseException:
        stop.set()
        raise
    cands, seen = [], 0
    for k, o in enumerate(outs):
        if o is None:
            if notes is not None:
                notes.append(f"tshark: blocco {k + 1}/{len(parts)} non elaborato" + (f" ({errs[k][:120]})" if errs[k] else "") + ".")
            continue
        cands.extend(o[0])
        seen += o[1]
    # stessa selezione della lettura a processo singolo, applicata ai candidati in ordine di pacchetto
    t0 = None
    for c in cands:
        if c[0] == 1 or t0 is None:
            try:
                t0 = float(c[1])
            except ValueError:
                t0 = 0.0
            break
    sel, per_proto, anom_n = [], Counter(), 0
    for no, ep, proto, s_, d, ln, info, names in cands:
        per_proto[proto] += 1
        take = no <= first // 2 or per_proto[proto] <= 3
        if not take and anom_n < first // 3 and _RE_ANOM.search(info):
            take, anom_n = True, anom_n + 1
        if take and len(sel) < first * 2:
            try:
                tt = "%.9f" % (float(ep) - t0)
            except ValueError:
                tt = ep
            sel.append((str(no), tt, proto, s_, d, ln, info, names))
    res["lines"], res["seen"] = sel, seen
    if not sel and notes is not None:
        e = next((x for x in errs if x), "")
        notes.append("tshark non ha restituito pacchetti" + (f": {e.splitlines()[0][:160]}" if e else "."))
    if notes is not None:
        notes.append(f"tshark ha elaborato la cattura in {len(parts)} blocchi in parallelo.")
        if seen > side_n:
            notes.append(f"Gerarchia dei protocolli e segnalazioni expert calcolate sui primi {side_n:,} pacchetti "
                         f"(file di {seen:,}), per contenere i tempi.")
    res["phs"], res["expert"] = side.get("phs", ""), side.get("expert", "")
    return res

# @module: pcap_zeek | PCAP: integrazione opzionale con Zeek (installazione nativa, WSL o container Docker)
# ---- Zeek (opzionale) ---------------------------------------------------------------------------------------------
ZEEK_IMAGE = "zeek/zeek:latest"
ZEEK_TIMEOUT = 3 * 3600                       # secondi massimi per una cattura
ZeekRunner = namedtuple("ZeekRunner", "kind exe label")        # kind: native | wsl | docker
ZEEK_KINDS = (("native", "Installazione locale"), ("wsl", "WSL (Windows Subsystem for Linux)"),
              ("docker", "Container Docker"))
_ZEEK_NATIVE_PATHS = ("/opt/zeek/bin/zeek", "/usr/local/zeek/bin/zeek", "/usr/bin/zeek", "/usr/local/bin/zeek",
                      "/opt/homebrew/bin/zeek", "/opt/bro/bin/bro")
_ZEEK_PROBE = {"t": 0.0, "res": None}


def _quick(cmd, timeout=20):
    """Esegue un comando breve: (codice, output testo) oppure (None, '') se non parte o scade."""
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **kw)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    raw = p.stdout or b""
    txt = raw.decode("utf-16-le", "replace") if b"\x00" in raw[:200] else raw.decode("utf-8", "replace")
    return p.returncode, txt.replace("\x00", "").strip()


def zeek_probe(refresh=False):
    """Controlla i tre modi di avere Zeek. Restituisce {kind: dict(ok, msg, runner, can_pull)} (cache di 60 s)."""
    if not refresh and _ZEEK_PROBE["res"] is not None and time.time() - _ZEEK_PROBE["t"] < 60:
        return _ZEEK_PROBE["res"]
    res = {}
    # 1) locale (Linux/macOS, o Windows se installato)
    exe = shutil.which("zeek") or shutil.which("bro") or next((p for p in _ZEEK_NATIVE_PATHS if os.path.isfile(p)), None)
    if exe:
        rc, out = _quick([exe, "--version"], 15)
        ok = rc == 0
        res["native"] = dict(ok=ok, runner=ZeekRunner("native", exe, "Zeek locale") if ok else None, can_pull=False,
                             msg=(f"Trovato: {exe} ({out.splitlines()[0][:60]})" if ok and out else
                                  f"Trovato {exe} ma non parte." if not ok else f"Trovato: {exe}"))
    else:
        res["native"] = dict(ok=False, runner=None, can_pull=False, msg="Non installato in locale.")
    # 2) WSL (solo Windows)
    if sys.platform.startswith("win"):
        wsl = shutil.which("wsl")
        if not wsl:
            res["wsl"] = dict(ok=False, runner=None, can_pull=False, msg="WSL non presente.")
        else:
            rc, out = _quick([wsl, "-e", "sh", "-c", "command -v zeek || ls /opt/zeek/bin/zeek /usr/local/zeek/bin/zeek "
                                                     "2>/dev/null | head -1"], 40)
            path = out.splitlines()[0].strip() if out else ""
            if rc == 0 and path.startswith("/"):
                res["wsl"] = dict(ok=True, can_pull=False, runner=ZeekRunner("wsl", path, "Zeek in WSL"),
                                  msg=f"Trovato in WSL: {path}")
            elif rc is None or (rc != 0 and not path):
                res["wsl"] = dict(ok=False, runner=None, can_pull=False,
                                  msg="WSL presente ma nessuna distribuzione avviabile." if rc is None or "distribut" in
                                  out.lower() else "WSL presente, ma Zeek non e' installato nella distribuzione predefinita.")
            else:
                res["wsl"] = dict(ok=False, runner=None, can_pull=False,
                                  msg="WSL presente, ma Zeek non e' installato nella distribuzione predefinita.")
    else:
        res["wsl"] = dict(ok=False, runner=None, can_pull=False, msg="Solo su Windows.")
    # 3) Docker
    dk = shutil.which("docker")
    if not dk:
        res["docker"] = dict(ok=False, runner=None, can_pull=False, msg="Docker non installato.")
    else:
        rc, out = _quick([dk, "info", "--format", "{{.ServerVersion}}"], 25)
        if rc != 0:
            res["docker"] = dict(ok=False, runner=None, can_pull=False,
                                 msg="Docker installato ma non in esecuzione: avvialo e riprova.")
        else:
            rc2, _o = _quick([dk, "image", "inspect", ZEEK_IMAGE], 25)
            if rc2 == 0:
                res["docker"] = dict(ok=True, can_pull=False, runner=ZeekRunner("docker", dk, "Zeek in Docker"),
                                     msg=f"Immagine {ZEEK_IMAGE} pronta.")
            else:
                res["docker"] = dict(ok=False, can_pull=True, runner=ZeekRunner("docker", dk, "Zeek in Docker"),
                                     msg=f"Docker attivo, immagine {ZEEK_IMAGE} da scaricare (circa 1 GB, una volta sola).")
    _ZEEK_PROBE["t"], _ZEEK_PROBE["res"] = time.time(), res
    return res


def find_zeek(mode="auto", refresh=False):
    """(ZeekRunner | None, messaggio). mode: auto (locale, poi WSL, poi Docker) | native | wsl | docker | off."""
    if mode in ("off", "", None):
        return None, "disattivato"
    probe = zeek_probe(refresh)
    order = ("native", "wsl", "docker") if mode == "auto" else (mode,)
    why = []
    for k in order:
        st = probe.get(k)
        if st and st["ok"]:
            return st["runner"], st["msg"]
        if st:
            why.append(f"{dict(ZEEK_KINDS)[k]}: {st['msg']}")
    return None, " | ".join(why) if why else "nessun metodo disponibile"


def zeek_status_text(mode="auto", refresh=False):
    """Righe di stato per la GUI."""
    probe = zeek_probe(refresh)
    lines = []
    for k, lab in ZEEK_KINDS:
        st = probe.get(k, {})
        lines.append(f"{'●' if st.get('ok') else '○'} {lab}: {st.get('msg', '-')}")
    runner, _why = find_zeek("auto" if mode in ("off", "auto") else mode)
    lines.append("→ Verra' usato: " + (f"{runner.label}" if runner else "nessuno (Zeek non disponibile)"))
    return "\n".join(lines)


def _kill_proc(p):
    try:
        p.kill()
    except OSError:
        pass


def zeek_pull_image(cancel=None, progress=None):
    """Scarica l'immagine Docker di Zeek. Restituisce (ok, messaggio)."""
    dk = shutil.which("docker")
    if not dk:
        return False, "Docker non installato."
    errf = tempfile.TemporaryFile()
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    p = subprocess.Popen([dk, "pull", ZEEK_IMAGE], stdout=errf, stderr=subprocess.STDOUT, **kw)
    t0 = time.time()
    while p.poll() is None:
        if cancel is not None and cancel.is_set():
            _kill_proc(p)
            raise Cancelled()
        if time.time() - t0 > 3600:
            _kill_proc(p)
            return False, "Tempo scaduto durante il download."
        if progress:
            progress(min(0.95, 1 - 1 / (1 + (time.time() - t0) / 90.0)))
        time.sleep(0.4)
    errf.seek(0)
    tail = errf.read().decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
    zeek_probe(True)
    return p.returncode == 0, ("Immagine scaricata." if p.returncode == 0 else f"Download non riuscito: {tail[0][:200]}")


def _win_to_wsl(path):
    """C:\\dir\\file -> /mnt/c/dir/file (None se non e' un percorso con lettera di unita')."""
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path) or re.match(r"^([A-Za-z]):[\\/](.*)$", os.path.abspath(path))
    if not m:
        return None
    return "/mnt/" + m.group(1).lower() + "/" + m.group(2).replace("\\", "/")


ZEEK_SKIP_LOGS = {"packet_filter", "loaded_scripts", "stats", "telemetry", "broker", "cluster", "prof", "communication",
                  "conn-summary", "analyzer", "capture_loss"}
ZEEK_ROWS = {"compact": 20, "normal": 60, "full": 300, "max": 2000}
ZEEK_MAX_KEYS = 300000                       # limite di chiavi distinte nelle statistiche (memoria su catture enormi)


def _zeek_command(runner, path, tmp, name):
    q = shlex.quote
    if runner.kind == "native":
        return [runner.exe, "-C", "-r", os.path.abspath(path), "LogAscii::use_json=T"], tmp, None
    if runner.kind == "wsl":
        pw, tw = _win_to_wsl(path), _win_to_wsl(tmp)
        if not pw or not tw:
            return None, tmp, "percorso non raggiungibile da WSL (usa un file su un'unita' locale, es. C:\\)"
        # la lettura da /mnt/c (9p) e' molto lenta: il pcap viene copiato nel disco di WSL, Zeek lavora li' e i log tornano
        shcmd = (f"w=$(mktemp -d /tmp/pa_zeek_XXXXXX) && cp {q(pw)} \"$w/in.pcap\" && cd \"$w\" && "
                 f"{q(runner.exe)} -C -r in.pcap LogAscii::use_json=T; cp \"$w\"/*.log {q(tw)}/ 2>/dev/null; "
                 f"cd /tmp; rm -rf \"$w\"")
        return [shutil.which("wsl") or "wsl", "-e", "sh", "-c", shcmd], tmp, None
    if _zeek_docker_stdin():
        # Windows/macOS: il bind mount di una cartella dell'host e' lento (9p/virtiofs); il pcap entra dallo stdin
        cmd = [runner.exe, "run", "--rm", "-i", "--name", name, "-v", f"{tmp}:/out", "-w", "/out", ZEEK_IMAGE,
               "sh", "-c", "cat > /tmp/in.pcap && zeek -C -r /tmp/in.pcap LogAscii::use_json=T"]
        return cmd, tmp, None
    cmd = [runner.exe, "run", "--rm", "--name", name, "-v", f"{os.path.dirname(os.path.abspath(path))}:/data:ro",
           "-v", f"{tmp}:/out", "-w", "/out"]
    if hasattr(os, "getuid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    cmd += [ZEEK_IMAGE, "zeek", "-C", "-r", "/data/" + os.path.basename(path), "LogAscii::use_json=T"]
    return cmd, tmp, None


def _zeek_docker_stdin():
    return os.environ.get("PA_ZEEK_DOCKER_STDIN", "1" if not sys.platform.startswith("linux") else "0") == "1"


def run_zeek(runner, path, cfg, cancel=None, progress=None, notes=None):
    """Esegue Zeek sul pcap e legge i log JSON. Restituisce dict per render_report (o None se fallisce)."""
    cap = ZEEK_ROWS[cfg.get("detail", "normal")]
    tmp = tempfile.mkdtemp(prefix="pa_zeek_")
    name = f"pa_zeek_{os.getpid()}_{int(time.time())}"
    try:
        cmd, cwd, bad = _zeek_command(runner, path, tmp, name)
        if bad:
            if notes is not None:
                notes.append(f"Zeek non eseguito: {bad}.")
            return None
        errf = tempfile.TemporaryFile()
        kw = {}
        if sys.platform.startswith("win"):
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        fin = None
        try:
            if runner.kind == "docker" and _zeek_docker_stdin():
                fin = open(path, "rb")
                kw["stdin"] = fin
            p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=errf, **kw)
        except OSError as e:
            if fin:
                fin.close()
            if notes is not None:
                notes.append(f"Zeek non eseguito: {e}")
            return None
        t0 = time.time()
        while p.poll() is None:
            stop = cancel is not None and cancel.is_set()
            if stop or time.time() - t0 > ZEEK_TIMEOUT:
                _kill_proc(p)
                if runner.kind == "docker":
                    _quick([runner.exe, "kill", name], 15)
                if stop:
                    raise Cancelled()
                if notes is not None:
                    notes.append("Zeek: tempo massimo superato, risultati parziali.")
                break
            if progress:
                progress(min(0.9, 1 - 1 / (1 + (time.time() - t0) / 120.0)))
            time.sleep(0.3)
        if fin:
            fin.close()
        errf.seek(0)
        err = errf.read(3000).decode("utf-8", "replace").strip()
        logs = sorted(f for f in os.listdir(tmp) if f.endswith(".log"))
        if not logs:
            if notes is not None:
                notes.append("Zeek non ha prodotto log" + (f": {err.splitlines()[-1][:160]}" if err else "."))
            return None
        zk = _zeek_read_logs(tmp, logs, cap, cancel)
        zk["kind"], zk["err"] = runner.label, err[:300]
        if progress:
            progress(1.0)
        return zk
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _zeek_num(x):
    return x if isinstance(x, (int, float)) else 0


def _zeek_read_logs(tmp, logs, cap, cancel):
    """Per ogni log: numero di righe, prime righe e, per conn.log, aggregati (servizi, stati, maggiori per byte)."""
    out = {"logs": {}, "t0": None}
    for fn in logs:
        name = fn[:-4]
        if name in ZEEK_SKIP_LOGS:
            continue
        n, rows, extra = 0, [], []
        top = []                                     # heap (byte, n, riga): le piu' pesanti
        svc, state, rc = Counter(), Counter(), Counter()
        qn = Counter()
        try:
            fh = open(os.path.join(tmp, fn), "r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for ln in fh:
                if (n & 0x3FFF) == 0 and cancel is not None and cancel.is_set():
                    raise Cancelled()
                try:
                    d = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(d, dict):
                    continue
                n += 1
                ts = d.get("ts")
                if isinstance(ts, (int, float)) and (out["t0"] is None or ts < out["t0"]):
                    out["t0"] = ts
                if name == "conn":
                    svc[d.get("service") or "-"] += 1
                    cs = d.get("conn_state") or "-"
                    state[cs] += 1
                    b = _zeek_num(d.get("orig_bytes")) + _zeek_num(d.get("resp_bytes"))
                    if len(rows) < cap // 2:
                        rows.append(d)
                    elif len(top) < cap // 2:
                        heapq.heappush(top, (b, n, d))
                    elif b > top[0][0]:
                        heapq.heapreplace(top, (b, n, d))
                    if cs not in ("SF", "S1", "S2", "S3", "OTH") and len(extra) < cap // 2:
                        extra.append(d)
                else:
                    if len(rows) < cap:
                        rows.append(d)
                    if name == "dns":
                        rc[d.get("rcode_name") or "-"] += 1
                        if len(qn) < ZEEK_MAX_KEYS or d.get("query") in qn:
                            qn[d.get("query") or "-"] += 1
        entry = {"n": n, "rows": rows}
        if name == "conn":
            seen = {id(x) for x in rows}
            more = [x for _b, _n, x in sorted(top, key=lambda t: -t[0]) if id(x) not in seen]
            seen.update(id(x) for x in more)
            more += [x for x in extra if id(x) not in seen]
            entry.update(rows=rows + more, first=len(rows), services=svc, states=state)
        if name == "dns":
            entry.update(rcodes=rc, top_queries=qn.most_common(10))
        out["logs"][name] = entry
    return out


# @module: pcap_run | PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)


# ---- orchestrazione ---------------------------------------------------------------------------------------------------
PcapResult = namedtuple("PcapResult", "text counts notes opts analyzer original items coverage")


def pcap_analyze(path, cfg, cancel=None, progress=None):
    an = PcapAnalyzer(cfg)
    try:
        size = max(1, os.path.getsize(path))
    except OSError as e:
        raise PcapError(str(e))
    bad, first_err = 0, None
    for i, (ts, link, data, olen, pos) in enumerate(iter_pcap(path)):
        try:
            an.feed(ts, link, data, olen)
        except Exception as e:                    # un pacchetto anomalo non deve far fallire tutto il file
            bad += 1
            first_err = first_err or f"{type(e).__name__}: {e}"
        if (i & 0x7FF) == 0:
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            if progress:
                progress(min(1.0, pos / size))
    if bad:
        an._anom("Packets that could not be decoded", f"{bad} skipped (first error: {first_err})")
        an.anom["Packets that could not be decoded"] = bad
    an.finish()
    if progress:
        progress(1.0)
    return an


def pcap_engine_opts(cfg, profile_opts):
    """Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
    i campi tecnici (IP, MAC, host, credenziali) li decidono le spunte PCAP."""
    o = dict(DEFAULT_OPTS)
    o.update({k: v for k, v in profile_opts.items() if k in DEFAULT_OPTS and isinstance(v, bool)})
    o["placeholders"] = bool(profile_opts.get("placeholders"))
    o["num"] = profile_opts.get("num")
    o.update(pcap_rules(cfg, profile_opts))
    o.update(mac=cfg["mac"], ip=cfg["ip"], ip_mask=cfg["ip"], hosts=cfg["hosts"], keep_known_hosts=cfg["keep_known"],
             secrets=cfg["auth"], kv=cfg["auth"], urlcred=cfg["auth"])
    return o


PcapLoaded = namedtuple("PcapLoaded", "an ts notes key zk", defaults=(None,))


def pcap_key(path, cfg, tshark):
    """Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
    per tutte le altre spunte basta rigenerare il report dai dati gia' letti."""
    try:
        st = os.stat(path)
        sig = (st.st_size, st.st_mtime_ns)
    except OSError:
        sig = None
    use_ts = tshark if cfg["engine"] in ("auto", "tshark") else None
    return (os.path.abspath(path), sig, cfg["detail"], use_ts, cfg.get("zeek", "off"))


def _mmss(sec):
    sec = int(round(sec))
    return f"{sec // 60}:{sec % 60:02d}"


def pcap_load(path, cfg, cancel=None, progress=None, tshark=None, phase=None):
    """Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola."""
    cfg = sanitize_pcap(cfg)
    notes = []
    prog = progress or (lambda f: None)
    ph = phase or (lambda t: None)
    use_ts = tshark if cfg["engine"] in ("auto", "tshark") else None
    if cfg["engine"] == "tshark" and not tshark:
        notes.append("tshark non trovato: uso il lettore interno.")
    zr = None
    if cfg.get("zeek", "off") != "off":
        zr, why = find_zeek(cfg["zeek"])
        if zr is None:
            notes.append(f"Zeek non disponibile ({why}): report senza la parte Zeek.")
    # Zeek e' un processo a parte: parte subito e lavora mentre il lettore interno e tshark fanno il loro
    zbox, zstop = {}, threading.Event()
    zth = None
    zt0 = time.time()
    if zr is not None:
        def _run_zeek():
            try:
                zn = []
                zbox["zk"] = run_zeek(zr, path, cfg, _EitherSet(cancel, zstop), None, zn)
                zbox["notes"] = zn
                zbox["dt"] = time.time() - zt0
            except BaseException as e:               # Cancelled o errore: lo rilancia il thread principale
                zbox["err"] = e
        zth = threading.Thread(target=_run_zeek, daemon=True)
        zth.start()
    t_start = time.time()
    tot = 0.9 if (use_ts or zr) else 0.85
    # il lettore interno e tshark lavorano insieme: tshark e' un altro processo (e, per le catture grandi, ne lancia piu' d'uno)
    a_w = 0.3 if use_ts else (0.7 if zr else 1.0)
    pa_, pb_ = [0.0], [0.0]
    pbox = {}

    def _mix():
        prog(tot * (a_w * pa_[0] + (1 - a_w) * pb_[0] if use_ts else a_w * pa_[0]))
    tsbox, tsth = {}, None
    if use_ts:
        def _run_ts():
            try:
                tn = []
                tsbox["ts"] = run_tshark(use_ts, path, None, cfg, _EitherSet(cancel, zstop),
                                         lambda f: (pb_.__setitem__(0, f), _mix()), tn)
                tsbox["notes"] = tn
                tsbox["dt"] = time.time() - t_start
            except BaseException as e:
                tsbox["err"] = e
        tsth = threading.Thread(target=_run_ts, daemon=True)
        tsth.start()
    try:
        ph("Lettura dei pacchetti (lettore interno)" + (" · tshark in parallelo" if use_ts else "") +
           (" · Zeek in parallelo" if zr is not None else ""))
        an = pcap_analyze(path, cfg, cancel, lambda f: (pa_.__setitem__(0, f), _mix()))
        dt_int = time.time() - t_start
        ts = None
        if tsth is not None:
            ph("tshark: estrazione dei campi dei protocolli" + (" · Zeek in parallelo" if zr is not None else ""))
            while tsth.is_alive():
                tsth.join(0.3)
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
            if "err" in tsbox:
                raise tsbox["err"]
            ts = tsbox.get("ts")
            notes.extend(tsbox.get("notes", []))
    except BaseException:
        zstop.set()                                  # un errore (o l'annullamento) ferma anche Zeek e tshark
        raise
    zk = None
    if zth is not None:
        t_wait = time.time()
        ph("Zeek: analisi in corso")
        while zth.is_alive():                        # attesa visibile: la barra avanza lentamente
            zth.join(0.4)
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            prog(tot * (0.8 + 0.2 * (1 - 1 / (1 + (time.time() - t_wait) / 60.0))))
        if "err" in zbox:
            raise zbox["err"]
        zk = zbox.get("zk")
        notes.extend(zbox.get("notes", []))
    parts_t = [f"lettore interno {_mmss(dt_int)}"]
    if "dt" in tsbox:
        parts_t.append(f"tshark {_mmss(tsbox['dt'])}")
    if "dt" in zbox:
        parts_t.append(f"Zeek {_mmss(zbox['dt'])}")
    if len(parts_t) > 1 or time.time() - t_start > 60:
        notes.append("Tempi (in parallelo): " + " · ".join(parts_t) + f" · totale {_mmss(time.time() - t_start)}.")
    return PcapLoaded(an, ts, notes, pcap_key(path, cfg, tshark), zk)


_COMMON_TOKENS = frozenset("from for with user host port server client request response login logout password "
                           "invalid failed accepted error none null true false data text mail name type size time "
                           "with the and not any all root admin guest".split())


def _alias_labels(val, cat):
    """Forme brevi di un valore appreso che compaiono da sole nel testo (es. srv-fatture da srv-fatture.acme.it)."""
    out = set()
    if cat == "host" and val.count(".") >= 1 and not re.fullmatch(r"[\d.]+", val):
        lab = val.split(".")[0]
        if len(lab) >= 5 and re.search(r"[-_\d]", lab):
            out.add(lab)
    if cat == "user" and "@" in val:
        loc = val.split("@")[0]
        if len(loc) >= 5 and re.search(r"[-_.\d]", loc):
            out.add(loc)
    return out


def learned_pass(secs, cfg):
    """Ogni host/utente/segreto riconosciuto in una sezione va sostituito ANCHE dove compare senza contesto
    (banner, sintesi, righe tshark, altre sezioni): coerenza + nessuna perdita di riservatezza."""
    learned = {}
    for rep in secs:
        if not rep.spans:
            continue
        txt = rep.text()
        for lo, hi, cat in rep.spans:
            if cat in ("host", "user", "secret", "ip", "ipv6", "mac"):
                v = txt[lo:hi].strip()
                if cat in ("ip", "ipv6", "mac"):
                    if len(v) >= 7 and not is_special_ip(v) and not is_special_mac(v):
                        learned.setdefault(v, cat)
                elif (len(v) >= 4 and not v.isdigit() and not is_safe_host(v) and v.lower() not in KEEP_WORDS
                      and v.lower() not in _COMMON_TOKENS):
                    learned.setdefault(v, cat)
                    for a in _alias_labels(v, cat):
                        learned.setdefault(a, cat)
    if not learned:
        return
    vals = sorted((v for v in learned if len(v) <= 150), key=len, reverse=True)[:50000]
    rx = re.compile(r"(?<![\w.@-])(?:" + trie_regex(vals) + r")(?![\w@-])", re.I)
    lowmap = {v.lower(): c for v, c in learned.items()}
    for rep in secs:
        txt = rep.text()
        if not txt:
            continue
        busy = sorted([(a, b) for a, b, _c in rep.spans] + list(rep.prot))
        starts = [a for a, _b in busy]
        for m in rx.finditer(txt):
            a, b = m.span()
            k = bisect.bisect_right(starts, b - 1)
            if any(x < b and a < y for x, y in busy[max(0, k - 3):k]):
                continue
            if learned.get(m.group(0)) is None and lowmap.get(m.group(0).lower()) == "secret":
                continue                                          # i segreti si confrontano con maiuscole/minuscole
            rep.spans.append((a, b, lowmap.get(m.group(0).lower(), "host")))


def pcap_render(engine, loaded, path, cfg, profile_opts, custom="", ignore="", cancel=None, progress=None):
    """Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
    riferite ai due testi interi, per l'evidenziazione."""
    cfg = sanitize_pcap(cfg)
    an, ts, notes = loaded.an, loaded.ts, list(loaded.notes)
    prog = progress or (lambda f: None)
    secs = render_report(an, cfg, path, ts, loaded.zk)
    learned_pass(secs, cfg)
    opts = pcap_engine_opts(cfg, profile_opts)
    ign = (ignore + "\n" if ignore else "") + SPECIAL_IGNORE
    ign_set = {w.strip().lower() for w in ign.splitlines() if w.strip()}
    avoid = frozenset(m for rep in secs for m in RE_IPV4.findall(rep.text()))
    out, counts, orig, items = [], Counter(), [], []
    o_in = o_out = 0
    for i, rep in enumerate(secs):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        txt = rep.text()
        orig.append(txt)
        engine.faker.avoid = avoid
        if ign_set:                                                # «non toccare mai» vale anche per i valori marcati
            rep.spans = [sp for sp in rep.spans if txt[sp[0]:sp[1]].strip().lower() not in ign_set]
        res = engine.run(txt, opts, custom, ign, force=rep.spans, protect=rep.prot, light=len(txt) > LIGHT_TEXT)
        out.append(res.text)
        counts.update(it.cat for it in res.items)
        items.extend(it._replace(start=it.start + o_in, end=it.end + o_in,
                                 out_start=it.out_start + o_out, out_end=it.out_end + o_out)
                     for it in res.items)
        o_in += len(txt)
        o_out += len(res.text)
        prog(0.9 + 0.1 * (i + 1) / len(secs))
    text, original = "".join(out), "".join(orig)
    if not text.endswith("\n"):
        text += "\n"
    if not original.endswith("\n"):
        original += "\n"
    items.sort(key=lambda it: it.start)
    return PcapResult(text, counts, notes, opts, an, original, items, list(getattr(secs[0], "cov", [])))


def pcap_to_text(engine, path, cfg, profile_opts, custom="", ignore="", cancel=None, progress=None, tshark=None):
    """Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma)."""
    cfg = sanitize_pcap(cfg)
    prog = progress or (lambda f: None)
    loaded = pcap_load(path, cfg, cancel, lambda f: prog(f * 0.9), tshark)
    return pcap_render(engine, loaded, path, cfg, profile_opts, custom, ignore, cancel, prog)
# @module: batch | Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi
PCAP_EXTS = {".pcap", ".pcapng", ".cap"}
BatchItem = namedtuple("BatchItem", "path rel size kind")          # kind: text | pcap | binary
BATCH_SUMMARY = "_riepilogo_anonimizzazione.txt"


def fmt_dur(sec):
    """Secondi -> 'm:ss' oppure 'h:mm:ss'."""
    sec = max(0, int(round(sec)))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0


def _looks_binary(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8192)
    except OSError:
        return True
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return False
    return b"\x00" in head


def batch_scan(src, dst, recursive=True, exts="", include_pcap=True, cancel=None):
    """Elenca i file da elaborare. exts: estensioni separate da spazi/virgole (vuoto = tutti i file di testo).
    La cartella di output e i file di riepilogo non vengono mai riletti."""
    want = {("." + e.strip().lstrip(".*")).lower() for e in re.split(r"[\s,;]+", exts) if e.strip(".* ")}
    src, dst = os.path.abspath(src), os.path.abspath(dst)
    items = []
    for root, dirs, files in os.walk(src):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        dirs[:] = sorted(d for d in dirs if recursive and os.path.abspath(os.path.join(root, d)) != dst
                         and not d.startswith("."))
        for fn in sorted(files):
            if fn == BATCH_SUMMARY or fn.endswith(".part"):
                continue
            p = os.path.join(root, fn)
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            ext = os.path.splitext(fn)[1].lower()
            try:
                size = os.path.getsize(p)
            except OSError:
                continue
            rel = os.path.relpath(p, src)
            if ext in PCAP_EXTS:
                if include_pcap:
                    items.append(BatchItem(p, rel, size, "pcap"))
                continue
            if want and ext not in want:
                continue
            items.append(BatchItem(p, rel, size, "binary" if _looks_binary(p) else "text"))
    return items


def batch_dest(item, dst):
    rel = item.rel + (".txt" if item.kind == "pcap" else "")
    return os.path.join(dst, rel)


class EtaMeter:
    """Velocita' media sugli ultimi secondi -> tempo residuo stimato."""
    def __init__(self, total, window=20.0):
        self.total, self.window, self.t0, self.pts = max(1, total), window, time.time(), []

    def update(self, done):
        now = time.time()
        self.pts.append((now, done))
        while len(self.pts) > 2 and now - self.pts[1][0] > self.window:
            self.pts.pop(0)
        return self.snapshot(done)

    def snapshot(self, done):
        now = time.time()
        elapsed = now - self.t0
        (t1, d1), (t2, d2) = self.pts[0], self.pts[-1]
        rate = (d2 - d1) / (t2 - t1) if t2 - t1 >= 1.0 else (done / elapsed if elapsed >= 1.0 else 0.0)
        eta = (self.total - done) / rate if rate > 0 else None
        return elapsed, eta, rate


def batch_run(engine, items, dst, opts, custom="", ignore="", reset=False, pcap_cfg=None, tshark=None,
              overwrite=False, verify=False, cancel=None, on_event=None):
    """Anonimizza i file in dst mantenendo la struttura delle cartelle (mappatura condivisa tra tutti i file).
    on_event(kind, ...) per la GUI:
        ("file", i, item)          inizio file
        ("bytes", fatti, totale)   avanzamento globale in byte
        ("end", i, stato, info)    fine file: stato ok | saltato | errore | annullato
    Restituisce la lista dei risultati [(item, stato, info)]."""
    ev = on_event or (lambda *a: None)
    todo = [it for it in items if it.kind in ("text", "pcap")]
    total = sum(max(1, it.size) for it in todo)
    done_b, results = 0, []
    if reset:
        engine.reset()
    pcap_cfg = sanitize_pcap(pcap_cfg)
    for i, it in enumerate(todo):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        ev("file", i, it)
        out_path = batch_dest(it, dst)
        w = max(1, it.size)
        base = done_b
        info = {"counts": Counter(), "suspects": 0, "out": out_path}
        if os.path.exists(out_path) and not overwrite:
            results.append((it, "saltato", dict(info, note="esiste gia' nell'output")))
            done_b += w
            ev("bytes", done_b, total)
            ev("end", i, "saltato", results[-1][2])
            continue
        tmp = out_path + ".part"
        try:
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            prog = lambda f, base=base, w=w: ev("bytes", base + w * min(1.0, f), total)
            if it.kind == "text":
                blocks, enc, bom, errors = open_text_source(it.path)
                with open(tmp, "wb") as out:
                    out.write(bom)
                    info["counts"] = engine.process(blocks, lambda s: out.write(s.encode(enc, errors)), opts,
                                                    custom, ignore, progress=prog, cancel=cancel)
                if verify:
                    fnd, _t, _n = engine.verify(open_text_source(tmp)[0], opts, custom, ignore, cancel=cancel)
                    info["suspects"] = len(fnd)
            else:
                res = pcap_to_text(engine, it.path, pcap_cfg, opts, custom, ignore, cancel, prog, tshark=tshark)
                with open(tmp, "w", encoding="utf-8", newline="\n") as out:
                    out.write(res.text)
                info["counts"] = res.counts
                info["cov"] = coverage_short(res.coverage)
                info["cov_lines"] = [f"{lab}: {a:,} di {b:,} ({pc:.0f}%)" for lab, a, b, pc in
                                     coverage_lines(res.coverage)]
                info["cov_size"] = (res.analyzer.pkts, res.analyzer.bytes, len(res.text.encode("utf-8")))
                if res.notes:
                    info["note"] = "; ".join(res.notes)
                if verify:
                    fnd, _t, _n = engine.verify(text_blocks(res.text), res.opts, custom, ignore, cancel=cancel)
                    info["suspects"] = len(fnd)
            os.replace(tmp, out_path)
            status = "ok"
        except Cancelled:
            _rm(tmp)
            ev("end", i, "annullato", info)
            raise
        except Exception as e:                       # Cancelled e' gestito sopra: qui un file rotto non ferma il resto
            _rm(tmp)
            status, info["note"] = "errore", f"{type(e).__name__}: {e}"
        results.append((it, status, info))
        done_b += w
        ev("bytes", done_b, total)
        ev("end", i, status, info)
    return results


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass


def batch_summary_text(results, skipped_binary, elapsed, src, dst):
    """Riepilogo SENZA dati originali: solo nomi di file e conteggi per categoria."""
    L = [f"Anonimizzazione cartella  {datetime.datetime.now():%Y-%m-%d %H:%M}",
         f"Origine: {src}", f"Output:  {dst}", f"Durata:  {fmt_dur(elapsed)}", ""]
    tot = Counter()
    for it, st, info in results:
        n = sum(info["counts"].values())
        tot.update(info["counts"])
        extra = f"  sospetti: {info['suspects']}" if info.get("suspects") else ""
        note = f"  [{info['note']}]" if info.get("note") else ""
        cov = f"  copertura: {info['cov']}" if info.get("cov") else ""
        L.append(f"{st:9} {it.rel}  ({fmt_size(it.size)}, {n} sostituzioni){extra}{cov}{note}")
    if skipped_binary:
        L += ["", "File binari non elaborati (copiali a mano solo se non contengono dati sensibili):"]
        L += [f"  {it.rel}" for it in skipped_binary]
    groups = Counter()
    for cat, n in tot.items():
        groups[GROUP.get(cat, "code")] += n
    L += ["", f"Totale sostituzioni: {sum(groups.values())}  " +
          ", ".join(f"{GROUP_LABEL[g]}: {c}" for g, c in groups.most_common())]
    return "\n".join(L) + "\n"


# @module: local_ai | IA locale opzionale (Ollama, LM Studio, llama.cpp…): cerca altri dati sensibili e verifica l'output
import urllib.error
import urllib.parse
import urllib.request

LLM_DEFAULTS = {"provider": "ollama", "url": "http://127.0.0.1:11434", "model": "", "chunk": 3000,
                "timeout": 180, "max_chunks": 60, "allow_lan": False}
LLM_PROVIDERS = (("ollama", "Ollama"), ("openai", "Compatibile OpenAI (LM Studio, llama.cpp, vLLM…)"))
LLM_PROBES = (("ollama", "http://127.0.0.1:11434"), ("openai", "http://127.0.0.1:1234"),
              ("openai", "http://127.0.0.1:8080"), ("openai", "http://127.0.0.1:8000"))


class LocalAIError(Exception):
    pass


def sanitize_llm(d):
    out = dict(LLM_DEFAULTS)
    if isinstance(d, dict):
        if d.get("provider") in dict(LLM_PROVIDERS):
            out["provider"] = d["provider"]
        for k in ("url", "model"):
            if isinstance(d.get(k), str):
                out[k] = d[k].strip()[:300]
        for k, lo, hi in (("chunk", 500, 12000), ("timeout", 10, 1800), ("max_chunks", 1, 500)):
            if isinstance(d.get(k), int) and not isinstance(d.get(k), bool):
                out[k] = max(lo, min(hi, d[k]))
        if isinstance(d.get("allow_lan"), bool):
            out["allow_lan"] = d["allow_lan"]
    return out


def llm_check_url(url, allow_lan=False):
    """Solo IA sul proprio computer (o, se consentito, in rete locale): il testo da anonimizzare non deve mai uscire."""
    u = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise LocalAIError("indirizzo non valido")
    host = u.hostname
    if host.lower() == "localhost":
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise LocalAIError("per sicurezza sono ammessi solo localhost o indirizzi IP locali (non nomi di dominio)")
    if ip.is_loopback:
        return
    if ip.is_private and allow_lan:
        return
    raise LocalAIError("indirizzo non locale: " + ("abilita «consenti rete locale» per un server nella tua LAN"
                                                   if ip.is_private else "il testo non viene mai inviato a server esterni"))


def _llm_http(url, cfg, payload=None, timeout=None):
    llm_check_url(url, cfg.get("allow_lan", False))
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # mai attraverso un proxy
    try:
        with opener.open(req, timeout=timeout or cfg.get("timeout", 180)) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:200]
        except OSError:
            pass
        raise LocalAIError(f"HTTP {e.code} {body}".strip())
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise LocalAIError(str(getattr(e, "reason", e)))


def llm_models(cfg, timeout=4):
    """Elenco dei modelli del server configurato (solleva LocalAIError se non risponde)."""
    base = cfg["url"].rstrip("/")
    if cfg["provider"] == "ollama":
        d = _llm_http(base + "/api/tags", cfg, timeout=timeout)
        return [m.get("name", "") for m in d.get("models", []) if m.get("name")]
    d = _llm_http(base + "/v1/models", cfg, timeout=timeout)
    return [m.get("id", "") for m in d.get("data", []) if m.get("id")]


def llm_probe(timeout=1.2):
    """Cerca server locali noti: [(provider, url, [modelli])]."""
    found = []
    for prov, url in LLM_PROBES:
        c = sanitize_llm({"provider": prov, "url": url})
        try:
            found.append((prov, url, llm_models(c, timeout)))
        except LocalAIError:
            continue
    return found


def llm_chat(cfg, system, user):
    """Una richiesta (temperatura 0, risposta JSON) al modello locale; restituisce il testo della risposta."""
    base = cfg["url"].rstrip("/")
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    if cfg["provider"] == "ollama":
        d = _llm_http(base + "/api/chat", cfg, {"model": cfg["model"], "messages": msgs, "stream": False,
                                                "format": "json", "options": {"temperature": 0, "num_ctx": 8192}})
        return (d.get("message") or {}).get("content", "")
    body = {"model": cfg["model"], "messages": msgs, "temperature": 0, "response_format": {"type": "json_object"}}
    try:
        d = _llm_http(base + "/v1/chat/completions", cfg, body)
    except LocalAIError as e:
        if "HTTP 400" not in str(e):
            raise
        body.pop("response_format")                  # alcuni server non lo conoscono
        d = _llm_http(base + "/v1/chat/completions", cfg, body)
    ch = (d.get("choices") or [{}])[0]
    return (ch.get("message") or {}).get("content", "")


LLM_SYS_FIND = (
    "Sei un revisore della riservatezza. Ti viene dato un testo tecnico (log, configurazioni, mail, report di rete) "
    "che sta per essere inviato a un servizio esterno. Elenca i dati che identificano persone, clienti o "
    "l'organizzazione e che andrebbero nascosti: nomi di persone, nomi di aziende o clienti, nomi di progetti o "
    "sistemi interni, sedi e indirizzi, identificativi (matricole, codici cliente, ticket), credenziali, chiavi, "
    "token. NON elencare cose generiche (nomi di protocolli, comandi, software noto, domini pubblici famosi). "
    "Copia ogni valore ESATTAMENTE come compare nel testo, senza modificarlo. "
    'Rispondi SOLO con JSON: {"items":[{"text":"...","type":"persona|azienda|luogo|id|segreto|sistema|altro",'
    '"why":"motivo in 6 parole"}]}. Se non c\'e\' nulla: {"items":[]}.')
LLM_SYS_REVIEW = (
    "Sei un revisore della riservatezza. Il testo che ricevi e' GIA' STATO anonimizzato: i nomi, gli IP e gli altri dati "
    "sostituiti sono volutamente finti ma verosimili e NON vanno segnalati. Segnala solo cio' che sembra un dato reale "
    "rimasto per errore: nomi di persone o aziende reali, clienti, progetti, sedi, identificativi interni, "
    "credenziali, chiavi, token, percorsi o host che rivelano l'organizzazione. NON segnalare cose generiche (protocolli, "
    "comandi, software noto, domini pubblici famosi). Copia ogni valore ESATTAMENTE come compare. "
    'Rispondi SOLO con JSON: {"items":[{"text":"...","type":"persona|azienda|luogo|id|segreto|sistema|altro",'
    '"why":"motivo in 6 parole"}]}. Se non c\'e\' nulla: {"items":[]}.')


def _llm_parse(raw):
    """Estrae l'elenco `items` dalla risposta (anche se il modello ha aggiunto testo attorno al JSON)."""
    if not raw:
        return []
    m = re.search(r"\{.*\}", raw, re.S)
    try:
        d = json.loads(m.group() if m else raw)
    except ValueError:
        return []
    items = d.get("items") if isinstance(d, dict) else d
    out = []
    for it in items if isinstance(items, list) else []:
        if isinstance(it, str):
            it = {"text": it}
        if isinstance(it, dict) and isinstance(it.get("text"), str):
            out.append((it["text"].strip(), str(it.get("type") or "altro")[:20], str(it.get("why") or "")[:80]))
    return out


def _llm_chunks(text, size, limit):
    """Blocchi di righe intere di circa `size` caratteri; se sono troppi ne tiene `limit` distribuiti su tutto il testo."""
    chunks, cur, n = [], [], 0
    for ln in text.splitlines(True):
        while len(ln) > size:                         # riga lunghissima: la si spezza
            if cur:
                chunks.append("".join(cur))
                cur, n = [], 0
            chunks.append(ln[:size])
            ln = ln[size:]
        if n + len(ln) > size and cur:
            chunks.append("".join(cur))
            cur, n = [], 0
        cur.append(ln)
        n += len(ln)
    if cur:
        chunks.append("".join(cur))
    total = len(chunks)
    if total > limit:
        step = total / limit
        chunks = [chunks[int(i * step)] for i in range(limit)]
    return chunks, total


def _interruptible(fn, cancel):
    """Esegue fn() in un thread e lascia annullare subito (la richiesta in corso viene abbandonata)."""
    if cancel is None:
        return fn()
    box = {}

    def go():
        try:
            box["r"] = fn()
        except BaseException as e:
            box["e"] = e
    th = threading.Thread(target=go, daemon=True)
    th.start()
    while th.is_alive():
        th.join(0.15)
        if cancel.is_set():
            raise Cancelled()
    if "e" in box:
        raise box["e"]
    return box.get("r")


def llm_preflight(cfg, status=None, cancel=None):
    """Controlla che il server risponda e che il modello esista, con messaggi chiari."""
    if status:
        status("connect", url=cfg["url"], model=cfg["model"])
    try:
        models = _interruptible(lambda: llm_models(cfg, 10), cancel)
    except LocalAIError as e:
        raise LocalAIError(f"server non raggiungibile ({cfg['url']}): {e}. Avvia Ollama/LM Studio o controlla "
                           "l'indirizzo nelle impostazioni ⚙.")
    if models and not any(m == cfg["model"] or m.startswith(cfg["model"] + ":") or cfg["model"].startswith(m + ":")
                          for m in models):
        raise LocalAIError(f"il modello «{cfg['model']}» non risulta sul server. Disponibili: "
                           + ", ".join(models[:8]) + ". Sceglilo nelle impostazioni ⚙.")
    return models


def llm_scan(text, cfg, mode, engine=None, opts=None, progress=None, cancel=None, status=None):
    """Chiede al modello locale i dati sensibili in `text`.
    mode='find': testo ORIGINALE, si scartano i valori che i rilevatori gia' trovano;
    mode='review': testo ANONIMIZZATO, si scartano i falsi generati in questa sessione.
    Restituisce (lista di Finding(kind='ia'), note). Ogni valore proposto deve comparire davvero nel testo."""
    cfg = sanitize_llm(cfg)
    if not cfg["model"]:
        raise LocalAIError("scegli un modello nelle impostazioni dell'IA locale")
    llm_preflight(cfg, status, cancel)
    chunks, total = _llm_chunks(text, cfg["chunk"], cfg["max_chunks"])
    system = LLM_SYS_FIND if mode == "find" else LLM_SYS_REVIEW
    covered = set()
    if mode == "find" and engine is not None and opts is not None:
        o = dict(opts)
        o["placeholders"] = False
        fresh = Anonymizer()
        fresh._nlp, fresh._spacy_tried = engine._nlp, True
    else:
        fresh = None
    found, notes, base = {}, [], 0
    for k, chunk in enumerate(chunks):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        if fresh is not None:
            covered = {it.orig.lower() for it in fresh.run(chunk, o, light=True).items}
        if status:
            status("chunk", k=k + 1, n=len(chunks), chars=len(chunk), found=len(found), model=cfg["model"])
        raw = _interruptible(lambda c=chunk: llm_chat(cfg, system, c), cancel)
        for val, typ, why in _llm_parse(raw):
            if not (3 <= len(val) <= 120) or "\n" in val or val not in chunk:
                continue                                 # inventato o riscritto dal modello
            low = val.lower()
            if low in covered or (engine is not None and mode == "review" and engine._is_known_fake(val)):
                continue
            key = low
            if key in found:
                found[key][0] += chunk.count(val)
                continue
            pos = chunk.find(val)
            ls = chunk.rfind("\n", 0, pos) + 1
            le = chunk.find("\n", pos)
            ctx = chunk[ls:le if le != -1 else len(chunk)].strip()
            found[key] = [chunk.count(val), base + chunk.count("\n", 0, pos) + 1, (ctx[:157] + "…") if len(ctx) > 160 else ctx,
                          typ, val, why]
        base += chunk.count("\n")
        if status:
            status("done", k=k + 1, n=len(chunks), found=len(found), model=cfg["model"])
        if progress:
            progress((k + 1) / len(chunks))
    if total > len(chunks):
        notes.append(f"Il testo e' lungo: l'IA ha letto {len(chunks)} blocchi su {total} (distribuiti su tutto il testo).")
    out = [Finding("ia", f[3], f[4], f[0], f[1], (f[5] + " · " if f[5] else "") + f[2]) for f in found.values()]
    out.sort(key=lambda f: (f.line, f.value))
    return out, notes


# @module: config


def make_profile(enabled=None, num=None, custom="", ignore=""):
    """enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate."""
    options = dict(DEFAULT_OPTS) if enabled is None else {k: (k in enabled) for k in DEFAULT_OPTS}
    return {"options": options, "number_options": {**DEFAULT_NUM, **(num or {})},
            "custom_terms": custom, "ignore_values": ignore, "pcap": dict(PCAP_DEFAULTS)}


# Profili di esempio creati solo al primo avvio (si possono modificare o eliminare)
PRESET_PROFILES = {
    "Credenziali e segreti": make_profile(
        {"secrets", "kv", "urlcred", "entropy", "sql", "ids", "paths", "email"}),
    "Rete e log": make_profile(
        {"ip", "ip_mask", "mac", "hosts", "email", "secrets", "urlcred", "kv", "ids", "paths",
         "dates", "dates_compact", "dates_time", "entropy"}),
    "Database / SQL": make_profile(
        {"names", "email", "phone", "fiscal", "iban", "secrets", "kv", "sql", "urlcred",
         "address", "dates", "ids"}),
    "Massima protezione (con numeri)": make_profile(set(DEFAULT_OPTS) - {"spacy"}),
}


def clean_name(name):
    return re.sub(r"\s+", " ", str(name or "")).strip()[:MAX_PROFILE_NAME]


def unique_name(base, existing):
    base = clean_name(base) or "Profilo"
    name, i = base, 2
    while name in existing:
        suffix = f" ({i})"
        name = base[:MAX_PROFILE_NAME - len(suffix)] + suffix
        i += 1
    return name


def sanitize_profile(d):
    """Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default)."""
    prof = make_profile()
    if not isinstance(d, dict):
        return prof
    for k, v in (d.get("options") or {}).items():
        if k in prof["options"] and isinstance(v, bool):
            prof["options"][k] = v
    n = d.get("number_options")
    if isinstance(n, dict):
        for k, dv in DEFAULT_NUM.items():
            v = n.get(k)
            if isinstance(dv, bool):
                ok = isinstance(v, bool)
            elif isinstance(dv, int):
                ok = isinstance(v, int) and not isinstance(v, bool)
            else:
                ok = isinstance(v, str)
            if ok:
                prof["number_options"][k] = v
    no = prof["number_options"]
    if no["decimals"] not in dict(NUM_DECIMALS):
        no["decimals"] = DEFAULT_NUM["decimals"]
    if no["mode"] not in dict(NUM_MODES):
        no["mode"] = DEFAULT_NUM["mode"]
    no["scale_pct"] = max(1, min(90, no["scale_pct"]))
    no["min_digits"] = max(1, min(12, no["min_digits"]))
    for k in ("custom_terms", "ignore_values"):
        if isinstance(d.get(k), str):
            prof[k] = d[k]
    prof["pcap"] = sanitize_pcap(d.get("pcap"))
    return prof


def normalize_config(d):
    """Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
    file con profili, singolo profilo esportato. Restituisce {} se non c'e' nulla di valido."""
    if not isinstance(d, dict) or not d:
        return {}
    if isinstance(d.get("profiles"), dict):
        raw = d["profiles"]
    elif isinstance(d.get("profile"), dict):            # profilo esportato da solo
        raw = {d.get("profile_name") or "Profilo importato": d["profile"]}
    else:                                               # versioni precedenti: un solo set di regole
        raw = {DEFAULT_PROFILE_NAME: d}
    profiles = {}
    for name, prof in raw.items():
        n = clean_name(name)
        if n and n not in profiles and isinstance(prof, dict):
            profiles[n] = sanitize_profile(prof)
    if not profiles:
        profiles = {DEFAULT_PROFILE_NAME: make_profile()}
    active = clean_name(d.get("active_profile"))
    if active not in profiles:
        active = next(iter(profiles))
    cfg = {"version": 2, "active_profile": active, "profiles": profiles}
    for k in ("persist_mapping", "restore_numbers", "autosave", "verify_before_copy", "session_auto", "session_encrypt", "line_focus"):
        if isinstance(d.get(k), bool):
            cfg[k] = d[k]
    if isinstance(d.get("geometry"), str):
        cfg["geometry"] = d["geometry"]
    if isinstance(d.get("tshark_path"), str):
        cfg["tshark_path"] = d["tshark_path"][:500]
    if isinstance(d.get("local_ai"), dict):
        cfg["local_ai"] = sanitize_llm(d["local_ai"])
    return cfg


def default_config():
    profiles = {DEFAULT_PROFILE_NAME: make_profile()}
    profiles.update({k: sanitize_profile(v) for k, v in PRESET_PROFILES.items()})
    return {"version": 2, "active_profile": DEFAULT_PROFILE_NAME, "profiles": profiles}


def get_profile(cfg, name=None):
    """Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste."""
    cfg = cfg or default_config()
    profiles = cfg["profiles"]
    if name is None:
        return profiles.get(cfg["active_profile"]) or next(iter(profiles.values()))
    if name in profiles:
        return profiles[name]
    low = name.strip().lower()
    for k, v in profiles.items():
        if k.lower() == low:
            return v
    return None


def load_config(path=None):
    """Configurazione in formato v2, oppure {} se il file manca o non e' valido."""
    try:
        with open(path or config_path(), "r", encoding="utf-8") as f:
            return normalize_config(json.load(f))
    except (OSError, ValueError):
        return {}


# ----------------------------------------------------------------------------
# Interfaccia grafica
# ----------------------------------------------------------------------------
if tk is not None:
    # @module: gui_theme | GUI: tema, stile ttk, barra a gradiente
    import tkinter.font as tkfont

    def apply_theme(root):
        """Stile unico per tutta l'applicazione (ttk 'clam' ritoccato)."""
        T = THEME
        try:
            ttk.Style().theme_use("clam")
        except tk.TclError:
            pass
        fam = ("Segoe UI" if sys.platform.startswith("win") else
               "Helvetica Neue" if sys.platform == "darwin" else "Noto Sans")
        for nm in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                f = tkfont.nametofont(nm)
                avail = {x.lower() for x in tkfont.families(root)}
                f.configure(family=fam if fam.lower() in avail else f.cget("family"), size=10)
            except tk.TclError:
                pass
        root.configure(bg=T["bg"])
        root.option_add("*Text.background", T["card"])
        root.option_add("*Text.foreground", T["fg"])
        root.option_add("*Text.selectBackground", T["sel"])
        root.option_add("*Text.selectForeground", T["fg"])
        root.option_add("*Text.insertBackground", T["accent"])
        root.option_add("*Text.relief", "flat")
        root.option_add("*Text.highlightThickness", 1)
        root.option_add("*Text.highlightBackground", T["border"])
        root.option_add("*Text.highlightColor", T["accent"])
        root.option_add("*Text.padX", 8)
        root.option_add("*Text.padY", 6)
        root.option_add("*TCombobox*Listbox.background", T["card"])
        root.option_add("*TCombobox*Listbox.foreground", T["fg"])
        root.option_add("*TCombobox*Listbox.selectBackground", T["accent"])
        root.option_add("*TCombobox*Listbox.selectForeground", "white")
        st = ttk.Style()
        st.configure(".", background=T["bg"], foreground=T["fg"], bordercolor=T["border"],
                     troughcolor=T["soft"], focuscolor=T["bg"], lightcolor=T["bg"], darkcolor=T["bg"])
        st.configure("TFrame", background=T["bg"])
        st.configure("TLabel", background=T["bg"], foreground=T["fg"])
        st.configure("TLabelframe", background=T["bg"], bordercolor=T["border"], relief="solid", borderwidth=1)
        st.configure("TLabelframe.Label", background=T["bg"], foreground=T["accent"],
                     font=("TkDefaultFont", 9, "bold"))
        st.configure("TButton", background=T["soft"], foreground=T["fg"], bordercolor=T["border"],
                     lightcolor=T["soft"], darkcolor=T["soft"], padding=(9, 4), relief="flat", focusthickness=0, width=0)
        st.map("TButton", background=[("pressed", T["soft_hi"]), ("active", T["soft_hi"])],
               foreground=[("disabled", T["muted"])])
        st.configure("Accent.TButton", background=T["accent"], foreground="white", bordercolor=T["accent"],
                     lightcolor=T["accent"], darkcolor=T["accent"], padding=(14, 4), width=0,
                     font=("TkDefaultFont", 10, "bold"))
        st.map("Accent.TButton", background=[("pressed", T["accent_hi"]), ("active", T["accent_hi"])],
               foreground=[("disabled", "#dfe3ff")])
        st.configure("TCheckbutton", background=T["bg"], foreground=T["fg"], focusthickness=0)
        st.map("TCheckbutton", background=[("active", T["bg"])], indicatorcolor=[("selected", T["accent"]), ("!selected", T["card"])],
               indicatorbackground=[("selected", T["accent"]), ("!selected", T["card"])])
        st.configure("TRadiobutton", background=T["bg"], foreground=T["fg"], focusthickness=0)
        st.map("TRadiobutton", background=[("active", T["bg"])], indicatorcolor=[("selected", T["accent"]), ("!selected", T["card"])],
               indicatorbackground=[("selected", T["accent"]), ("!selected", T["card"])])
        st.configure("TEntry", fieldbackground=T["card"], foreground=T["fg"], bordercolor=T["border"],
                     lightcolor=T["card"], darkcolor=T["card"], padding=4, insertcolor=T["accent"])
        st.map("TEntry", bordercolor=[("focus", T["accent"])], lightcolor=[("focus", T["accent"])])
        st.configure("TCombobox", fieldbackground=T["card"], background=T["soft"], foreground=T["fg"],
                     bordercolor=T["border"], lightcolor=T["card"], darkcolor=T["card"],
                     arrowcolor=T["accent"], padding=4)
        st.map("TCombobox", fieldbackground=[("readonly", T["card"])], bordercolor=[("focus", T["accent"])],
               selectbackground=[("readonly", T["card"])], selectforeground=[("readonly", T["fg"])])
        st.configure("TSpinbox", fieldbackground=T["card"], arrowcolor=T["accent"], bordercolor=T["border"])
        st.configure("TNotebook", background=T["bg"], bordercolor=T["border"], tabmargins=(2, 4, 2, 0))
        st.configure("TNotebook.Tab", background=T["tab"], foreground=T["muted"], padding=(16, 7),
                     bordercolor=T["border"], lightcolor=T["tab"], darkcolor=T["tab"])
        st.map("TNotebook.Tab", background=[("selected", T["card"]), ("active", T["soft_hi"])],
               foreground=[("selected", T["accent"])], lightcolor=[("selected", T["card"])])
        st.configure("Treeview", background=T["card"], fieldbackground=T["card"], foreground=T["fg"],
                     rowheight=24, bordercolor=T["border"], lightcolor=T["card"], darkcolor=T["card"])
        st.map("Treeview", background=[("selected", T["sel"])], foreground=[("selected", T["fg"])])
        st.configure("Treeview.Heading", background=T["soft"], foreground=T["accent"], relief="flat",
                     padding=(8, 5), font=("TkDefaultFont", 9, "bold"), bordercolor=T["border"])
        st.map("Treeview.Heading", background=[("active", T["soft_hi"])])
        for o in ("Vertical", "Horizontal"):
            st.configure(f"{o}.TScrollbar", background=T["soft_hi"], troughcolor=T["bg"], bordercolor=T["bg"],
                         arrowcolor=T["accent"], lightcolor=T["soft_hi"], darkcolor=T["soft_hi"], gripcount=0)
            st.map(f"{o}.TScrollbar", background=[("active", T["accent"])])
        st.configure("Horizontal.TProgressbar", background=T["accent2"], troughcolor=T["soft"],
                     bordercolor=T["soft"], lightcolor=T["accent2"], darkcolor=T["accent2"])
        st.configure("TPanedwindow", background=T["bg"])
        st.configure("Sash", sashthickness=8, gripcount=0, background=T["bg"])
        st.configure("Status.TLabel", background=T["soft"], foreground=T["fg"], padding=(12, 5))
        st.configure("Muted.TLabel", foreground=T["muted"])
        st.configure("Warn.TLabel", foreground=T["warn"])
        st.configure("Danger.TLabel", foreground=T["danger"])
        st.configure("Title.TLabel", font=("TkDefaultFont", 13, "bold"), foreground=T["fg"])

    class Tooltip:
        """Suggerimento che compare passando il mouse su un controllo."""
        def __init__(self, widget, text):
            self.w, self.text, self.tw, self.job = widget, text, None, None
            widget.bind("<Enter>", self._enter, add="+")
            widget.bind("<Leave>", self._hide, add="+")
            widget.bind("<ButtonPress>", self._hide, add="+")

        def _enter(self, _e=None):
            self._hide()
            self.job = self.w.after(450, self._show)

        def _show(self):
            try:
                x, y = self.w.winfo_rootx() + 10, self.w.winfo_rooty() + self.w.winfo_height() + 4
                self.tw = tk.Toplevel(self.w)
                self.tw.wm_overrideredirect(True)
                self.tw.wm_geometry(f"+{x}+{y}")
                tk.Label(self.tw, text=self.text, justify="left", wraplength=320, bg="#fffbe6", fg="#222",
                         relief="solid", borderwidth=1, padx=6, pady=3).pack()
            except tk.TclError:
                self.tw = None

        def _hide(self, _e=None):
            if self.job:
                try:
                    self.w.after_cancel(self.job)
                except tk.TclError:
                    pass
                self.job = None
            if self.tw is not None:
                try:
                    self.tw.destroy()
                except tk.TclError:
                    pass
                self.tw = None

    def tip(widget, text):
        Tooltip(widget, text)
        return widget

    def gradient_strip(parent, height=4, c1=None, c2=None):
        """Sottile barra sfumata indaco -> turchese."""
        c1, c2 = c1 or THEME["accent"], c2 or THEME["accent2"]
        cv = tk.Canvas(parent, height=height, highlightthickness=0, bd=0, bg=THEME["bg"])

        def hx(c):
            return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))

        def draw(e=None):
            cv.delete("all")
            w = max(2, cv.winfo_width())
            a, b = hx(c1), hx(c2)
            step = 4
            for x in range(0, w, step):
                t = x / w
                col = "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))
                cv.create_rectangle(x, 0, x + step, height, fill=col, outline=col)
        cv.bind("<Configure>", draw)
        return cv
    # @module: gui_review | GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)


    class ReviewWindow(tk.Toplevel):
        """Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
        sostituzioni evidenziate. Legge da disco solo le righe visibili (funziona su file enormi)."""
        PAGE = 200
        PFX = 10
        MAXLINE = 4000

        def __init__(self, master, ctx, mono):
            super().__init__(master)
            self.ctx, self.src_in, self.src_out, self.ix = ctx, ctx["in"], ctx["out"], ctx["ix"]
            self.title(ctx.get("title", "Revisione prima/dopo"))
            self.geometry("1360x720")
            self.mono = mono
            self.a = 0
            self.o0 = 0
            self.l_in, self.l_out = [], []
            self.cur = None
            self.cand = {}
            self.nrep = len(self.ix)
            self._build()
            self.load(0)

        # -- interfaccia -----------------------------------------------------------
        def _build(self):
            gradient_strip(self, 3).pack(fill="x")
            top = ttk.Frame(self, padding=(8, 6))
            top.pack(fill="x")
            ttk.Button(top, text="⏮", width=3, command=lambda: self.load(0)).pack(side="left")
            ttk.Button(top, text="◀ Pagina", command=lambda: self.load(self.a - self.PAGE)).pack(side="left", padx=2)
            ttk.Button(top, text="Pagina ▶", command=lambda: self.load(self.a + self.PAGE)).pack(side="left")
            ttk.Button(top, text="⏭", width=3, command=lambda: self.load(self.src_in.n - self.PAGE)).pack(side="left", padx=2)
            ttk.Label(top, text="  Vai a riga:").pack(side="left")
            self.goto_var = tk.StringVar()
            e = ttk.Entry(top, textvariable=self.goto_var, width=9)
            e.pack(side="left")
            e.bind("<Return>", lambda ev: self.goto())
            ttk.Label(top, text=" Sostituzioni:").pack(side="left")
            cnt = Counter(self.ix.grp)
            self.cat_names = ["Tutte (%s)" % f"{self.nrep:,}"] + [
                f"{GROUP_LABEL[g]} ({cnt[k]:,})" for k, g in enumerate(GROUP_KEYS) if cnt.get(k)]
            self.cat_keys = [None] + [k for k in range(len(GROUP_KEYS)) if cnt.get(k)]
            self.cat = ttk.Combobox(top, values=self.cat_names, state="readonly", width=22)
            self.cat.current(0)
            self.cat.pack(side="left", padx=4)
            ttk.Button(top, text="◀ Prec.", command=lambda: self.step(-1)).pack(side="left")
            ttk.Button(top, text="Succ. ▶", command=lambda: self.step(1)).pack(side="left", padx=2)
            self.pos = ttk.Label(top, text="")
            self.pos.pack(side="right")

            sr = ttk.Frame(self, padding=(6, 0, 6, 4))
            sr.pack(fill="x")
            ttk.Label(sr, text="Cerca:").pack(side="left")
            self.q = tk.StringVar()
            qe = ttk.Entry(sr, textvariable=self.q, width=30)
            qe.pack(side="left", padx=4)
            qe.bind("<Return>", lambda ev: self.find())
            self.qside = tk.StringVar(value="in")
            ttk.Radiobutton(sr, text="nell'originale", variable=self.qside, value="in").pack(side="left")
            ttk.Radiobutton(sr, text="nell'anonimizzato", variable=self.qside, value="out").pack(side="left", padx=4)
            ttk.Button(sr, text="Trova successivo", command=self.find).pack(side="left")
            self.info = ttk.Label(sr, text="Clic su un dato evidenziato: compare il corrispondente dall'altra parte.",
                                  style="Muted.TLabel")
            self.info.pack(side="left", padx=12)

            body = ttk.Frame(self)
            body.pack(fill="both", expand=True, padx=6)
            body.columnconfigure(0, weight=1, uniform="p")
            body.columnconfigure(1, weight=1, uniform="p")
            body.rowconfigure(1, weight=1)
            ttk.Label(body, text="ORIGINALE", font=("TkDefaultFont", 9, "bold")).grid(row=0, column=0, sticky="w")
            ttk.Label(body, text="ANONIMIZZATO", font=("TkDefaultFont", 9, "bold")).grid(row=0, column=1, sticky="w", padx=(6, 0))
            self.tl = self._pane(body, 0)
            self.tr = self._pane(body, 1)
            self.vs = ttk.Scrollbar(body, orient="vertical", command=self._yview)
            self.vs.grid(row=1, column=2, sticky="ns")
            self.hs = ttk.Scrollbar(self, orient="horizontal", command=self._xview)
            self.hs.pack(fill="x", padx=6)
            for t in (self.tl, self.tr):
                t.configure(yscrollcommand=self.vs.set, xscrollcommand=self.hs.set)
            self.tl.bind("<ButtonRelease-1>", lambda ev: self._click("in", ev), add="+")
            self.tr.bind("<ButtonRelease-1>", lambda ev: self._click("out", ev), add="+")
            self.menu = tk.Menu(self, tearoff=0)
            self.menu.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._add("ignore"))
            self.menu.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._add("custom"))
            self._menu_val = None
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.tl.bind(ev, lambda e: self._popup("in", e))
                self.tr.bind(ev, lambda e: self._popup("out", e))
            self.bind("<F3>", lambda ev: self.step(1))
            self.bind("<Shift-F3>", lambda ev: self.step(-1))
            self.bind("<Prior>", lambda ev: self.load(self.a - self.PAGE))
            self.bind("<Next>", lambda ev: self.load(self.a + self.PAGE))
            self.status = ttk.Label(self, anchor="w", style="Status.TLabel")
            self.status.pack(fill="x", side="bottom")

        def _pane(self, parent, col):
            t = tk.Text(parent, wrap="none", font=self.mono, undo=False,
                        height=10, width=10, cursor="arrow", exportselection=False)
            t.grid(row=1, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0))
            for g, c in GROUP_COLOR.items():
                t.tag_configure(g, background=c, foreground="black")
            t.tag_configure("ln", foreground=THEME["muted"], background=THEME["bg"])
            t.tag_configure("found", background="#9fd3ff", foreground="black")
            t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                            relief="solid", borderwidth=2)
            t.bind("<MouseWheel>", self._wheel)
            t.bind("<Button-4>", self._wheel)
            t.bind("<Button-5>", self._wheel)
            return t

        def _yview(self, *a):
            self.tl.yview(*a)
            self.tr.yview(*a)

        def _xview(self, *a):
            self.tl.xview(*a)
            self.tr.xview(*a)

        def _wheel(self, e):
            d = -1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 1
            n = 3 * d
            self.tl.yview_scroll(n, "units")
            self.tr.yview_scroll(n, "units")
            return "break"

        # -- caricamento pagina ------------------------------------------------------
        def load(self, a):
            a = max(0, min(a, max(0, self.src_in.n - self.PAGE)))
            self.a = a
            b = min(self.src_in.n, a + self.PAGE)
            self.o0 = self.ix.out_line_for(a)
            o1 = min(self.src_out.n, self.ix.out_line_for(b) + 1) if b < self.src_in.n else self.src_out.n
            self.l_in = self.src_in.lines(a, b)
            self.l_out = self.src_out.lines(self.o0, max(o1, self.o0))
            self.cur = None
            self._fill(self.tl, self.l_in, a, self.ix.range_in(a, b), "in")
            self._fill(self.tr, self.l_out, self.o0, self.ix.range_out(self.o0, max(o1, self.o0)), "out")
            self.pos.config(text=f"righe originali {a + 1:,}–{b:,} di {self.src_in.n:,}")
            self.status.config(text=f"{self.nrep:,} sostituzioni in totale.  Righe più lunghe di "
                                    f"{self.MAXLINE} caratteri troncate solo nella visualizzazione.")
            self.tl.yview_moveto(0)
            self.tr.yview_moveto(0)

        def _fill(self, w, lines, first, rng, side):
            w.config(state="normal")
            w.delete("1.0", "end")
            P, M = self.PFX, self.MAXLINE
            w.insert("1.0", "\n".join(f"{first + k + 1:>7} │ " + (ln if len(ln) <= M else ln[:M] + "…")
                                      for k, ln in enumerate(lines)))
            for k in range(len(lines)):
                w.tag_add("ln", f"{k + 1}.0", f"{k + 1}.{P}")
            ix = self.ix
            line, col, ln_ = ((ix.in_line, ix.in_col, ix.in_len) if side == "in"
                              else (ix.out_line, ix.out_col, ix.out_len))
            per = {}
            for j in range(*rng):
                k = line[j] - first
                if not 0 <= k < len(lines):
                    continue
                c0 = col[j]
                if c0 >= M:
                    continue
                c1 = min(c0 + max(1, ln_[j]), len(lines[k]), M)
                if c1 <= c0:
                    c1 = c0 + 1
                per.setdefault(ix.grp[j], []).extend((f"{k + 1}.{P + c0}", f"{k + 1}.{P + c1}"))
            for g, idx in per.items():
                w.tag_add(GROUP_KEYS[g], *idx)
            w.config(state="disabled")

        # -- clic / selezione --------------------------------------------------------
        def _click(self, side, e):
            w = self.tl if side == "in" else self.tr
            sel = w.tag_ranges("sel")
            if sel and str(sel[0]) != str(sel[1]):
                return
            ln, col = (int(v) for v in w.index(f"@{e.x},{e.y}").split("."))
            col -= self.PFX
            first = self.a if side == "in" else self.o0
            if col < 0 or ln > len(self.l_in if side == "in" else self.l_out):
                return
            f = self.ix.find_in if side == "in" else self.ix.find_out
            j = f(first + ln - 1, col)
            if j is not None:
                self.select(j)

        def _popup(self, side, e):
            w = self.tl if side == "in" else self.tr
            ln, col = (int(v) for v in w.index(f"@{e.x},{e.y}").split("."))
            col -= self.PFX
            first = self.a if side == "in" else self.o0
            lines = self.l_in if side == "in" else self.l_out
            j = None
            if col >= 0 and ln <= len(lines):
                j = (self.ix.find_in if side == "in" else self.ix.find_out)(first + ln - 1, col)
            val = None
            if j is not None and self.ix.in_end[j] == self.ix.in_line[j]:
                k = self.ix.in_line[j] - self.a
                if 0 <= k < len(self.l_in):
                    val = self.l_in[k][self.ix.in_col[j]:self.ix.in_col[j] + self.ix.in_len[j]]
            self._menu_val = val or None
            short = (val if val and len(val) <= 40 else (val[:37] + "…" if val else None))
            for k, t in enumerate(("🛡 Non sostituire mai", "➕ Sostituisci sempre")):
                self.menu.entryconfig(k, label=f"{t} «{short}»" if short else t + " questo",
                                      state="normal" if val else "disabled")
            if j is not None:
                self.select(j)
            try:
                self.menu.tk_popup(e.x_root, e.y_root)
            finally:
                self.menu.grab_release()
            return "break"

        def _add(self, kind):
            if self._menu_val and self.master.add_to_list(kind, [self._menu_val]):
                self.status.config(text="Aggiunto alle liste del profilo: per applicarlo rilancia "
                                        "l'anonimizzazione del file.")

        def _visible(self, j):
            return (self.a <= self.ix.in_line[j] < self.a + len(self.l_in) and
                    self.o0 <= self.ix.out_line[j] < self.o0 + len(self.l_out))

        def select(self, j):
            if not self._visible(j):
                self.load(max(0, self.ix.in_line[j] - self.PAGE // 2))
            if not self._visible(j):
                self.status.config(text="Corrispondente fuori dalla pagina: usa Vai a riga.")
                return
            self.cur = j
            ix, P = self.ix, self.PFX
            for w in (self.tl, self.tr):
                w.tag_remove("focus", "1.0", "end")
            ki, ko = ix.in_line[j] - self.a + 1, ix.out_line[j] - self.o0 + 1
            li, lo = self.l_in[ki - 1], self.l_out[ko - 1]
            ci, co = ix.in_col[j], ix.out_col[j]
            if ci < self.MAXLINE:
                self.tl.tag_add("focus", f"{ki}.{P + ci}", f"{ki}.{P + min(ci + max(1, ix.in_len[j]), len(li), self.MAXLINE)}")
            if co < self.MAXLINE:
                self.tr.tag_add("focus", f"{ko}.{P + co}", f"{ko}.{P + min(co + max(1, ix.out_len[j]), len(lo), self.MAXLINE)}")
            for w, k in ((self.tl, ki), (self.tr, ko)):
                w.see(f"{k}.0")
            # porto la riga scelta circa a meta' pannello
            for w, k in ((self.tl, ki), (self.tr, ko)):
                try:
                    vis = max(4, int(w.winfo_height() / max(1, w.dlineinfo("1.0")[3])) if w.dlineinfo("1.0") else 20)
                except tk.TclError:
                    vis = 20
                w.yview_moveto(max(0, (k - 1 - vis // 2)) / max(1, int(w.index("end-1c").split(".")[0])))
            orig = li[ci:ci + ix.in_len[j]] if ix.in_end[j] == ix.in_line[j] else li[ci:] + " …"
            fake = lo[co:co + ix.out_len[j]] if ix.out_end[j] == ix.out_line[j] else lo[co:] + " …"
            cut = lambda s: s if len(s) <= 70 else s[:67] + "…"
            self.info.config(text=f"{GROUP_LABEL[GROUP_KEYS[ix.grp[j]]]}:  «{cut(orig)}» → «{cut(fake)}»")
            self.pos.config(text=f"sostituzione {j + 1:,}/{self.nrep:,} · riga {ix.in_line[j] + 1:,}")

        def _candidates(self):
            key = self.cat_keys[self.cat.current()]
            if key is None:
                return None
            if key not in self.cand:
                self.cand[key] = [j for j, g in enumerate(self.ix.grp) if g == key]
            return self.cand[key]

        def step(self, d):
            if not self.nrep:
                return
            cand = self._candidates()
            if self.cur is None:
                j0 = bisect.bisect_left(self.ix.in_line, self.a)
                ref = j0 - 1 if d > 0 else j0
            else:
                ref = self.cur
            if cand is None:
                j = (ref + d) % self.nrep
            else:
                p = bisect.bisect_right(cand, ref) if d > 0 else bisect.bisect_left(cand, ref) - 1
                if not cand:
                    return
                j = cand[p % len(cand)]
            self.select(j)

        def goto(self):
            try:
                n = int(self.goto_var.get().replace(".", "").replace(",", "").strip())
            except ValueError:
                return
            self.load(n - 1 - 3)

        def find(self):
            needle = self.q.get()
            if not needle:
                return
            side = self.qside.get()
            src = self.src_in if side == "in" else self.src_out
            cur_line = (self.a if side == "in" else self.o0) + 3
            if self.cur is not None:
                cur_line = (self.ix.in_line[self.cur] if side == "in" else self.ix.out_line[self.cur]) + 1
            self.status.config(text="Ricerca in corso…")

            def tick(line):
                self.status.config(text=f"Ricerca in corso… riga {line:,}/{src.n:,}")
                self.update()
            r = find_line(src, needle, cur_line, tick=tick)
            wrapped = False
            if r is None and cur_line > 0:
                r = find_line(src, needle, 0, stop=cur_line, tick=tick)
                wrapped = r is not None
            if r is None:
                self.status.config(text=f"«{needle}» non trovato.")
                return
            line, col = r
            oline = line if side == "in" else self.ix.in_line_for(line)
            if not (self.a <= oline < self.a + len(self.l_in)):
                self.load(max(0, oline - 5))
            for w in (self.tl, self.tr):
                w.tag_remove("focus", "1.0", "end")
            w, first = (self.tl, self.a) if side == "in" else (self.tr, self.o0)
            k = line - first + 1
            if 1 <= k <= len(self.l_in if side == "in" else self.l_out):
                w.tag_add("focus", f"{k}.{self.PFX + col}", f"{k}.{self.PFX + col + len(needle)}")
                w.see(f"{k}.0")
                w.yview_moveto(max(0, k - 1 - 8) / max(1, int(w.index("end-1c").split(".")[0])))
            self.status.config(text=f"Trovato alla riga {line + 1:,} "
                                    f"({'originale' if side == 'in' else 'anonimizzato'})" +
                                    ("  — ricominciato dall'inizio" if wrapped else ""))
    # @module: gui_dialogs | GUI: dialoghi di verifica finale e di import elenchi


    class VerifyDialog(tk.Toplevel):
        """Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun."""
        def __init__(self, master, findings, trunc, notes, can_proceed, proceed_label, head=None, intro=None):
            super().__init__(master)
            self.app, self.findings, self.result, self.added = master, list(findings), "cancel", False
            self.title("Verifica finale del risultato")
            self.transient(master)
            self.geometry("940x520")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            n = len(findings)
            head = head or (f"⚠ {n}{'+' if trunc else ''} elementi sospetti nel risultato: controllali prima di "
                            "incollarlo in un'AI esterna.")
            ttk.Label(self, text=head, style="Title.TLabel", wraplength=900).pack(anchor="w", padx=12, pady=(10, 2))
            ttk.Label(self, style="Muted.TLabel", wraplength=900, justify="left", text=(
                (intro or "«Sospetto» = un rilevatore trova ancora un dato che non e' un falso generato · "
                 "«Originale rimasto» = un valore gia' sostituito altrove compare ancora uguale. "
                 "Seleziona le righe e scegli cosa fare: le liste del profilo attivo vengono aggiornate.")
                + ("".join("\n" + x for x in notes)))).pack(anchor="w", padx=12)
            fr = ttk.Frame(self, padding=(12, 8))
            fr.pack(fill="both", expand=True)
            cols = ("kind", "cat", "value", "n", "line")
            self.tree = ttk.Treeview(fr, columns=cols, show="headings", selectmode="extended")
            for c, w, lab in (("kind", 120, "Esito"), ("cat", 130, "Tipo"), ("value", 380, "Valore"),
                              ("n", 50, "Volte"), ("line", 70, "Riga")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor="w")
            sb = ttk.Scrollbar(fr, command=self.tree.yview)
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.pack(side="left", fill="both", expand=True)
            sb.pack(side="left", fill="y")
            self.ctx_var = tk.StringVar()
            ttk.Label(self, textvariable=self.ctx_var, style="Muted.TLabel", wraplength=900,
                      justify="left").pack(fill="x", padx=12)
            self.msg = tk.StringVar()
            ttk.Label(self, textvariable=self.msg, style="Warn.TLabel", wraplength=900).pack(fill="x", padx=12, pady=(2, 0))
            bf = ttk.Frame(self, padding=(12, 8))
            bf.pack(fill="x")
            ttk.Button(bf, text="➕ Sostituisci sempre i selezionati",
                       command=lambda: self._add("custom")).pack(side="left")
            ttk.Button(bf, text="🛡 Non sostituire mai i selezionati",
                       command=lambda: self._add("ignore")).pack(side="left", padx=6)
            self.rerun_btn = ttk.Button(bf, text="↻ Rianonimizza con le nuove liste", command=self._rerun)
            ttk.Button(bf, text="Annulla", command=self.destroy).pack(side="right")
            if can_proceed:
                ttk.Button(bf, text=proceed_label, style="Accent.TButton",
                           command=self._proceed).pack(side="right", padx=6)
            self._rows = {}
            for f in self.findings:
                lab = ("Originale rimasto" if f.kind == "residuo" else
                       "IA locale" if f.kind == "ia" else "Sospetto")
                cat = ("—" if f.kind == "residuo" else f.cat if f.kind == "ia" else
                       GROUP_LABEL.get(GROUP.get(f.cat, "code"), f.cat))
                iid = self.tree.insert("", "end", values=(lab, cat, f.value, f.count, f.line))
                self._rows[iid] = f
            self.tree.bind("<<TreeviewSelect>>", self._sel)
            if self.findings:
                first = self.tree.get_children()[0]
                self.tree.selection_set(first)
            self.protocol("WM_DELETE_WINDOW", self.destroy)
            self.bind("<Escape>", lambda e: self.destroy())
            try:
                self.grab_set()
            except tk.TclError:
                pass

        def _sel(self, e=None):
            sel = self.tree.selection()
            if len(sel) == 1:
                self.ctx_var.set("Riga: " + self._rows[sel[0]].ctx)
            else:
                self.ctx_var.set("")

        def _add(self, kind):
            sel = self.tree.selection()
            if not sel:
                self.msg.set("Seleziona prima una o più righe.")
                return
            vals = [self._rows[i].value for i in sel]
            ok = self.app.add_to_list(kind, vals, quiet=True)
            for i in sel:
                self.tree.delete(i)
            self.added = True
            self.msg.set(f"{ok} valori aggiunti alle liste del profilo «{self.app.active}». "
                         "Per applicarli premi «Rianonimizza».")
            if not self.rerun_btn.winfo_ismapped():
                self.rerun_btn.pack(side="left", padx=6)

        def _rerun(self):
            self.result = "rerun"
            self.destroy()

        def _proceed(self):
            self.result = "proceed"
            self.destroy()


    class AIProgress(tk.Toplevel):
        """Finestrella «IA locale al lavoro»: fase, blocco, tempo trascorso, dati trovati, Annulla."""
        SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

        def __init__(self, master, title, cancel_cb, status_var=None):
            super().__init__(master)
            self.status_var = status_var
            self.title(title)
            self.transient(master)
            self.geometry("560x230")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            self.state, self.t0, self.i, self.cancel_cb = {"phase": "connect"}, time.time(), 0, cancel_cb
            self.head = tk.StringVar()
            self.sub = tk.StringVar()
            ttk.Label(self, textvariable=self.head, style="Title.TLabel", wraplength=520, justify="left").pack(
                anchor="w", padx=14, pady=(12, 2))
            ttk.Label(self, textvariable=self.sub, wraplength=520, justify="left").pack(anchor="w", padx=14)
            self.bar = ttk.Progressbar(self, mode="determinate", maximum=100)
            self.bar.pack(fill="x", padx=14, pady=10)
            ttk.Label(self, style="Muted.TLabel", wraplength=520, justify="left", text=(
                "Con un modello locale ogni blocco puo' richiedere da pochi secondi a qualche minuto (il primo e' il piu' "
                "lento: il modello viene caricato in memoria). Non e' bloccato: il contatore del tempo continua.")).pack(
                anchor="w", padx=14)
            ttk.Button(self, text="Annulla", command=self._cancel).pack(side="bottom", anchor="e", padx=14, pady=10)
            self.protocol("WM_DELETE_WINDOW", self._cancel)
            self._tick()

        def set(self, phase, **kw):                      # chiamata dal thread di lavoro: solo dati, niente widget
            self.state = dict(kw, phase=phase)

        def _cancel(self):
            self.head.set("Annullo…")
            self.cancel_cb()

        def _tick(self):
            if not self.winfo_exists():
                return
            st = self.state
            el = int(time.time() - self.t0)
            spin = self.SPIN[self.i % len(self.SPIN)]
            self.i += 1
            if st["phase"] == "connect":
                self.head.set(f"{spin} Collegamento al server locale…")
                self.sub.set(f"{st.get('url', '')}  ·  controllo che il modello «{st.get('model', '')}» sia disponibile")
                self.bar["value"] = 0
            else:
                k, n = st.get("k", 1), st.get("n", 1)
                if st["phase"] == "chunk":
                    self.head.set(f"{spin} Il modello legge il blocco {k} di {n}…")
                    self.bar["value"] = 100 * (k - 1) / n
                else:
                    self.head.set(f"{spin} Blocco {k} di {n} completato")
                    self.bar["value"] = 100 * k / n
                extra = f" · {st['chars']:,} caratteri inviati" if st["phase"] == "chunk" else ""
                self.sub.set(f"Modello {st.get('model', '')}{extra}  ·  dati trovati finora: {st.get('found', 0)}")
            self.sub.set(self.sub.get() + f"  ·  trascorso {el // 60}:{el % 60:02d}")
            if self.status_var is not None:
                self.status_var.set("🤖 " + self.head.get() + "  " + self.sub.get())
            self.after(250, self._tick)


    class LocalAIDialog(tk.Toplevel):
        """Impostazioni dell'IA locale (opzionale): server, modello, prova di connessione."""
        def __init__(self, master):
            super().__init__(master)
            self.app = master
            c = master.llm_cfg
            self.title("IA locale (opzionale)")
            self.transient(master)
            self.geometry("640x470")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            ttk.Label(self, text="IA locale", style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", wraplength=600, justify="left", text=(
                "Usa un modello che gira sul tuo computer (Ollama, LM Studio, llama.cpp…) per due controlli in piu': "
                "«cerca altri dati» (prima di anonimizzare) e «verifica con IA» (sul risultato). "
                "Il testo va SOLO al server che indichi qui: per sicurezza sono ammessi solo localhost e indirizzi "
                "locali, mai server su Internet, e le richieste non passano da proxy. Nulla parte se non premi i pulsanti. "
                "I modelli piccoli sbagliano: ogni proposta va controllata, e un valore viene considerato solo se compare "
                "davvero nel testo.")).pack(anchor="w", padx=12, pady=(0, 6))
            fr = ttk.Frame(self, padding=(12, 4))
            fr.pack(fill="x")
            self.prov = tk.StringVar(value=dict(LLM_PROVIDERS)[c["provider"]])
            self.url = tk.StringVar(value=c["url"])
            self.model = tk.StringVar(value=c["model"])
            self.lan = tk.BooleanVar(value=c["allow_lan"])
            self.chunk = tk.IntVar(value=c["chunk"])
            self.maxc = tk.IntVar(value=c["max_chunks"])
            rows = (("Tipo di server", ttk.Combobox(fr, state="readonly", textvariable=self.prov,
                                                    values=[x[1] for x in LLM_PROVIDERS])),
                    ("Indirizzo", ttk.Entry(fr, textvariable=self.url)))
            for i, (lab, w) in enumerate(rows):
                ttk.Label(fr, text=lab).grid(row=i, column=0, sticky="w", pady=3)
                w.grid(row=i, column=1, sticky="ew", padx=6, pady=3)
            self.model_box = ttk.Combobox(fr, textvariable=self.model)
            ttk.Label(fr, text="Modello").grid(row=2, column=0, sticky="w", pady=3)
            self.model_box.grid(row=2, column=1, sticky="ew", padx=6, pady=3)
            fr.columnconfigure(1, weight=1)
            bf = ttk.Frame(self, padding=(12, 2))
            bf.pack(fill="x")
            ttk.Button(bf, text="🔎 Rileva server locali", command=self._detect).pack(side="left")
            ttk.Button(bf, text="↻ Elenca modelli / prova", command=self._test).pack(side="left", padx=6)
            ttk.Checkbutton(self, text="Consenti un server nella mia rete locale (indirizzo IP privato)",
                            variable=self.lan).pack(anchor="w", padx=12, pady=(6, 0))
            sf = ttk.Frame(self, padding=(12, 4))
            sf.pack(fill="x")
            ttk.Label(sf, text="Caratteri per richiesta").pack(side="left")
            ttk.Spinbox(sf, from_=500, to=12000, increment=500, width=7, textvariable=self.chunk).pack(side="left", padx=6)
            ttk.Label(sf, text="Richieste al massimo").pack(side="left", padx=(12, 0))
            ttk.Spinbox(sf, from_=1, to=500, width=5, textvariable=self.maxc).pack(side="left", padx=6)
            self.msg = tk.StringVar()
            ttk.Label(self, textvariable=self.msg, style="Muted.TLabel", wraplength=600, justify="left").pack(
                anchor="w", padx=12, pady=6)
            ef = ttk.Frame(self, padding=(12, 6))
            ef.pack(fill="x", side="bottom")
            ttk.Button(ef, text="Annulla", command=self.destroy).pack(side="right")
            ttk.Button(ef, text="Salva", style="Accent.TButton", command=self._save).pack(side="right", padx=6)
            self.bind("<Escape>", lambda e: self.destroy())

        def _cfg(self):
            prov = next((k for k, v in LLM_PROVIDERS if v == self.prov.get()), "ollama")
            return sanitize_llm({"provider": prov, "url": self.url.get(), "model": self.model.get(),
                                 "allow_lan": self.lan.get(), "chunk": self._int(self.chunk, 3000),
                                 "max_chunks": self._int(self.maxc, 60)})

        @staticmethod
        def _int(var, dv):
            try:
                return int(var.get())
            except (tk.TclError, ValueError):
                return dv

        def _detect(self):
            self.msg.set("Cerco server locali…")
            self.update_idletasks()
            found = llm_probe()
            if not found:
                self.msg.set("Nessun server locale trovato (provati Ollama 11434, LM Studio 1234, llama.cpp 8080). "
                             "Avvia il server e riprova, oppure inserisci l'indirizzo a mano.")
                return
            prov, url, models = found[0]
            self.prov.set(dict(LLM_PROVIDERS)[prov])
            self.url.set(url)
            self.model_box["values"] = models
            if models and not self.model.get():
                self.model.set(models[0])
            self.msg.set(f"Trovato: {url} ({len(models)} modelli).")

        def _test(self):
            c = self._cfg()
            try:
                models = llm_models(c, 6)
            except LocalAIError as e:
                self.msg.set(f"Il server non risponde: {e}")
                return
            self.model_box["values"] = models
            if models and not self.model.get():
                self.model.set(models[0])
            self.msg.set(f"Connessione riuscita: {len(models)} modelli disponibili." if models else
                         "Connesso, ma non risultano modelli installati.")

        def _save(self):
            c = self._cfg()
            try:
                llm_check_url(c["url"], c["allow_lan"])
            except LocalAIError as e:
                self.msg.set(f"Indirizzo non ammesso: {e}")
                return
            self.app.llm_cfg = c
            self.app._write_config()
            self.app.status.set("Impostazioni dell'IA locale salvate.")
            self.destroy()


    class IdPatternDialog(tk.Toplevel):
        """Crea un modello di matricola/username (id:...) con prova dal vivo; add_cb(riga) lo aggiunge al profilo."""
        EXAMPLES = ("STCPSS##", "xs#+", "@@@-#####", "U#{6}", "mc.@@@@@+")

        def __init__(self, master, add_cb, sample=""):
            super().__init__(master)
            self.add_cb = add_cb
            mono = (getattr(master, "_mono", None) or master.app._mono)()
            self.title("Modello di matricola / username")
            self.transient(master)
            self.geometry("680x560")
            self.configure(bg=THEME["bg"])
            ttk.Label(self, text="Modello di matricola / username", style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", wraplength=640, justify="left", text=(
                "Descrivi la FORMA dei tuoi identificativi: «#» = una cifra · «@» = una lettera · «*» = lettera o cifra · "
                "«?» = un carattere qualsiasi; dopo un simbolo «+» = uno o piu', «{4}» o «{2,5}» = quantita'. "
                "Il resto e' testo fisso (maiuscole indifferenti). Ogni valore trovato viene sostituito da uno "
                "della stessa forma con caratteri diversi (STCPSS01 → KQWMRT58), sempre lo stesso per lo stesso "
                "valore, e si ripristina. Vale per testo, cartelle e PCAP.")).pack(anchor="w", padx=12, pady=(0, 6))
            fr = ttk.Frame(self, padding=(12, 2))
            fr.pack(fill="x")
            ttk.Label(fr, text="Modello").pack(side="left")
            self.tpl = tk.StringVar()
            en = ttk.Entry(fr, textvariable=self.tpl, font=mono)
            en.pack(side="left", fill="x", expand=True, padx=6)
            ttk.Button(fr, text="➕ Aggiungi al profilo", command=self._add).pack(side="left")
            ex = ttk.Frame(self, padding=(12, 2))
            ex.pack(fill="x")
            ttk.Label(ex, text="Esempi:", style="Muted.TLabel").pack(side="left")
            for t in self.EXAMPLES:
                ttk.Button(ex, text=t, command=lambda t=t: self.tpl.set(t)).pack(side="left", padx=3)
            self.err = tk.StringVar()
            ttk.Label(self, textvariable=self.err, foreground="#b00020", wraplength=640).pack(anchor="w", padx=12)
            ttk.Label(self, text="Prova (incolla un testo con alcune matricole reali):").pack(anchor="w", padx=12, pady=(6, 0))
            self.txt = ScrolledText(self, height=10, font=mono, wrap="word")
            self.txt.pack(fill="both", expand=True, padx=12, pady=4)
            self.txt.tag_configure("hit", background="#ffcfe8")
            self.txt.insert("1.0", sample or "utente STCPSS01 ha aperto il ticket\nlogin=xs4521 da 10.0.0.5, poi STCPSS47\n"
                                              "badge ABC-12345 (non e' una matricola: STCPSS1)\n")
            self.res = tk.StringVar()
            ttk.Label(self, textvariable=self.res, style="Muted.TLabel", wraplength=640, justify="left").pack(anchor="w", padx=12)
            ttk.Button(self, text="Chiudi", command=self.destroy).pack(side="bottom", anchor="e", padx=12, pady=8)
            self.tpl.trace_add("write", lambda *_: self._preview())
            self.txt.bind("<KeyRelease>", lambda e: self._preview())
            self.bind("<Escape>", lambda e: self.destroy())
            self.tpl.set("STCPSS##")
            en.focus_set()

        def _preview(self):
            self.txt.tag_remove("hit", "1.0", "end")
            rx, err = compile_id_template(self.tpl.get())
            self.err.set(("⚠ " + err) if err and self.tpl.get().strip() else "")
            if rx is None:
                self.res.set("")
                return
            text = self.txt.get("1.0", "end-1c")
            fk, shown, n = Faker(), [], 0
            for m in rx.finditer(text):
                n += 1
                self.txt.tag_add("hit", f"1.0+{m.start()}c", f"1.0+{m.end()}c")
                if len(shown) < 4 and m.group() not in [a for a, _b in shown]:
                    shown.append((m.group(), fk.fake("id", m.group())))
            self.res.set(f"{n} valori trovati nel testo di prova" +
                         (" — es.: " + ", ".join(f"{a} → {b}" for a, b in shown) if shown else "."))

        def _add(self):
            tpl = self.tpl.get().strip()
            rx, err = compile_id_template(tpl)
            if rx is None:
                self.err.set("⚠ " + (err or "modello non valido"))
                return
            self.add_cb("id:" + tpl)
            self.res.set(f"Aggiunto «id:{tpl}» al profilo. Puoi aggiungerne altri.")


    class ImportListDialog(tk.Toplevel):
        """Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo."""
        def __init__(self, master, path, rows):
            super().__init__(master)
            self.result = None
            self.rows = rows
            self.title("Importa elenco")
            self.transient(master)
            self.geometry("780x560")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            ncol = max(len(r) for r in rows)
            ttk.Label(self, text=os.path.basename(path), style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", text=f"{len(rows):,} righe · {ncol} colonne").pack(anchor="w", padx=12)
            fr = ttk.Frame(self, padding=(12, 6))
            fr.pack(fill="x")
            cols = [f"c{i}" for i in range(ncol)]
            tv = ttk.Treeview(fr, columns=cols, show="headings", height=6)
            for i, c in enumerate(cols):
                tv.heading(c, text=f"Colonna {i + 1}")
                tv.column(c, width=120, anchor="w")
            for r in rows[:8]:
                tv.insert("", "end", values=r + [""] * (ncol - len(r)))
            tv.pack(fill="x")
            op = ttk.LabelFrame(self, text="Opzioni", padding=8)
            op.pack(fill="x", padx=12, pady=4)
            self.header = tk.BooleanVar(value=guess_header(rows))
            ttk.Checkbutton(op, text="La prima riga è l'intestazione (non importarla)",
                            variable=self.header, command=self._update).grid(row=0, column=0, columnspan=3, sticky="w")
            ttk.Label(op, text="Colonna da importare:").grid(row=1, column=0, sticky="w", pady=4)
            self.col = tk.StringVar()
            self.colbox = ttk.Combobox(op, textvariable=self.col, state="readonly", width=34)
            self.colbox.grid(row=1, column=1, sticky="w", padx=6)
            self.colbox.bind("<<ComboboxSelected>>", lambda e: self._update())
            self.split = tk.BooleanVar(value=False)
            ttk.Checkbutton(op, text="Aggiungi anche le singole parole (nome e cognome separati)",
                            variable=self.split, command=self._update).grid(row=2, column=0, columnspan=3, sticky="w")
            ttk.Label(op, text="Lunghezza minima:").grid(row=3, column=0, sticky="w", pady=4)
            self.minlen = tk.IntVar(value=3)
            sp = ttk.Spinbox(op, from_=1, to=20, width=5, textvariable=self.minlen, command=self._update)
            sp.grid(row=3, column=1, sticky="w", padx=6)
            sp.bind("<KeyRelease>", lambda e: self._update())
            self.mode = tk.StringVar(value="word")
            ttk.Label(op, text="Come sostituirli:").grid(row=4, column=0, sticky="nw", pady=(6, 0))
            mf = ttk.Frame(op)
            mf.grid(row=4, column=1, columnspan=2, sticky="w", padx=6, pady=(6, 0))
            for v, t in (("word", "Etichetta generica ENTITA_01, parola intera (consigliato)"),
                         ("name", "Nome di persona finto, parola intera"),
                         ("plain", "Etichetta generica, anche dentro ad altre parole"),
                         ("ignore", "NON sostituire mai questi valori (lista «da non toccare»)")):
                ttk.Radiobutton(mf, text=t, variable=self.mode, value=v).pack(anchor="w")
            self.info = tk.StringVar()
            ttk.Label(self, textvariable=self.info, style="Muted.TLabel", wraplength=740, justify="left").pack(
                fill="x", padx=12, pady=4)
            bf = ttk.Frame(self, padding=(12, 6))
            bf.pack(fill="x", side="bottom")
            ttk.Button(bf, text="Annulla", command=self.destroy).pack(side="right")
            ttk.Button(bf, text="Importa", style="Accent.TButton", command=self._ok).pack(side="right", padx=6)
            self._refill()
            self.protocol("WM_DELETE_WINDOW", self.destroy)
            try:
                self.grab_set()
            except tk.TclError:
                pass

        def _refill(self):
            hdr = self.header.get()
            names = []
            for i in range(max(len(r) for r in self.rows)):
                h = self.rows[0][i] if hdr and i < len(self.rows[0]) else ""
                names.append(f"Colonna {i + 1}" + (f" — {h}" if h else ""))
            self._names = names
            vals = names + (["Tutte le colonne"] if len(names) > 1 else [])
            self.colbox.configure(values=vals)
            self.col.set(names[guess_column(self.rows, hdr)])
            self._update()

        def _column(self):
            v = self.col.get()
            return self._names.index(v) if v in self._names else None

        def _terms(self):
            try:
                ml = max(1, int(self.minlen.get()))
            except (tk.TclError, ValueError):
                ml = 3
            return extract_terms(self.rows, self._column(), self.header.get(), self.split.get(), ml)

        def _update(self):
            names = self._names
            hdr = self.header.get()
            # se cambia la spunta dell'intestazione aggiorno i nomi delle colonne
            if hdr != getattr(self, "_hdr_prev", hdr):
                self._hdr_prev = hdr
                self._refill()
                return
            self._hdr_prev = hdr
            t = self._terms()
            sample = ", ".join(t[:6]) + ("…" if len(t) > 6 else "")
            self.info.set(f"{len(t):,} termini da importare.  Esempi: {sample}" if t else "Nessun termine valido.")

        def _ok(self):
            t = self._terms()
            if not t:
                return
            self.result = {"terms": t, "mode": self.mode.get()}
            self.destroy()
    # @module: gui_pcap | GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)


    def open_folder(path):
        try:
            if sys.platform.startswith("win"):
                os.startfile(path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError:
            pass

    def session_state_interactive(app, parent, path):
        """Legge una sessione chiedendo la password se serve (3 tentativi). None se annullato o non valida."""
        try:
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            messagebox.showerror("Sessione", str(e), parent=parent)
            return None
        pw = None
        for attempt in range(3):
            if session_is_encrypted(text):
                if app.session_pw and attempt == 0:
                    pw = app.session_pw
                else:
                    pw = simpledialog.askstring("Password", f"«{os.path.basename(path)}» e' protetta. Password:",
                                                show="*", parent=parent)
                    if pw is None:
                        return None
            try:
                return session_loads(text, pw)
            except SessionError as e:
                if session_is_encrypted(text) and attempt < 2 and "Password" in str(e):
                    messagebox.showerror("Sessione", str(e) + " Riprova.", parent=parent)
                    pw = None
                    app.session_pw = app.session_pw if attempt else None
                    continue
                messagebox.showerror("Sessione", str(e), parent=parent)
                return None
        return None

    class SessionsWindow(tk.Toplevel):
        """Libreria delle sessioni di mappatura: carica, unisci, rinomina, elimina, importa, ripristina."""
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("Sessioni di mappatura")
            self.configure(bg=THEME["bg"])
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(900, sw - 60)}x{min(560, sh - 110)}+60+60")
            self.minsize(700, 420)
            self.items = []
            gradient_strip(self, 4).pack(fill="x")
            self.status = tk.StringVar(value="")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(
                fill="x", side="bottom", padx=10, pady=4)
            top = ttk.Frame(self, padding=(10, 8, 10, 0))
            top.pack(fill="x")
            self.active_lbl = ttk.Label(top, text="")
            self.active_lbl.pack(side="left")
            ttk.Button(top, text="Azzera la mappatura attuale", command=self.reset_current).pack(side="right")
            of = ttk.LabelFrame(self, text="Salvataggio automatico", padding=8)
            of.pack(fill="x", padx=10, pady=6)
            ttk.Checkbutton(of, text="Al termine di ogni PCAP e di ogni cartella salva la sessione "
                                     "(nella libreria; se cifrata, per le cartelle anche accanto all'output)",
                            variable=app.sess_auto).pack(anchor="w")
            ttk.Checkbutton(of, text="Cifra con password (chiesta una volta, tenuta in memoria finche' il programma "
                                     "resta aperto)", variable=app.sess_encrypt,
                            command=self._enc_toggled).pack(anchor="w")
            ttk.Label(of, style="Muted.TLabel", wraplength=820, justify="left", text=(
                "Una sessione contiene i dati ORIGINALI: senza password sono leggibili da chiunque abbia il file. "
                "Con la cifratura il nome del file elaborato resta dentro la parte protetta.")).pack(anchor="w")
            fr = ttk.Frame(self, padding=(10, 0))
            fr.pack(fill="both", expand=True)
            cols = ("name", "kind", "created", "entries", "enc")
            self.tree = ttk.Treeview(fr, columns=cols, show="headings", selectmode="browse")
            for c, w, lab, an in (("name", 330, "Sessione", "w"), ("kind", 80, "Tipo", "w"),
                                  ("created", 140, "Creata", "w"), ("entries", 70, "Voci", "e"),
                                  ("enc", 80, "Cifrata", "center")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor=an, stretch=(c == "name"))
            ys = ttk.Scrollbar(fr, command=self.tree.yview)
            self.tree.configure(yscrollcommand=ys.set)
            ys.pack(side="right", fill="y")
            self.tree.pack(fill="both", expand=True)
            self.tree.bind("<Double-1>", lambda e: self.load())
            b1 = ttk.Frame(self, padding=(10, 6, 10, 0))
            b1.pack(fill="x")
            ttk.Button(b1, text="Carica (sostituisce)", style="Accent.TButton", command=self.load).pack(side="left")
            ttk.Button(b1, text="Unisci alla mappatura attuale", command=self.merge).pack(side="left", padx=6)
            ttk.Button(b1, text="⟲ Ripristina una risposta AI con questa…", command=self.restore_with).pack(side="left")
            b2 = ttk.Frame(self, padding=(10, 4, 10, 4))
            b2.pack(fill="x")
            ttk.Button(b2, text="Rinomina…", command=self.rename).pack(side="left")
            ttk.Button(b2, text="Elimina…", command=self.delete).pack(side="left", padx=6)
            ttk.Button(b2, text="Importa da file…", command=self.import_file).pack(side="left")
            ttk.Button(b2, text="Salva la mappatura attuale…", command=self.save_current).pack(side="left", padx=6)
            ttk.Button(b2, text="📂 Apri cartella", command=lambda: open_folder(sessions_dir())).pack(side="left")
            self.refresh()

        # -- elenco
        def _enc_toggled(self):
            if self.app.sess_encrypt.get():
                if not self.app.ensure_session_password(self):
                    self.app.sess_encrypt.set(False)
            else:
                self.app.session_pw = None

        def refresh(self):
            app = self.app
            n = len(app.engine.faker.rows)
            self.active_lbl.configure(text=f"Mappatura attuale: {n:,} voci" + (f"  ·  ultima sessione salvata: "
                                      f"{os.path.basename(app.last_session)}" if app.last_session else ""))
            keep = None
            sel = self.tree.selection()
            if sel and int(sel[0]) < len(self.items):
                keep = self.items[int(sel[0])]["path"]
            self.items = session_list()
            self.tree.delete(*self.tree.get_children())
            for k, it in enumerate(self.items):
                self.tree.insert("", "end", iid=str(k), values=(
                    it["name"], SESSION_KINDS.get(it["kind"], it["kind"] or "-"), it["created"][:16],
                    f"{it['entries']:,}", "sì" if it["encrypted"] else "no"))
                if it["path"] == keep:
                    self.tree.selection_set(str(k))
            self.status.set(f"{len(self.items)} sessioni in {sessions_dir(False)}" if self.items else
                            f"Nessuna sessione salvata in {sessions_dir(False)}")

        def _sel(self):
            s = self.tree.selection()
            if not s:
                messagebox.showinfo("Sessioni", "Seleziona una sessione dall'elenco.", parent=self)
                return None
            return self.items[int(s[0])]

        # -- azioni
        def load(self):
            it = self._sel()
            if not it:
                return
            if self.app.engine.faker.rows and not messagebox.askyesno(
                    "Carica sessione", "La mappatura attuale verra' sostituita da quella della sessione.\n"
                                       "(Per tenere entrambe usa «Unisci».)\nContinuo?", parent=self):
                return
            st = session_state_interactive(self.app, self, it["path"])
            if st is None:
                return
            try:
                self.app.engine.load_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                return
            self.app.persist.set(True)
            self.app._refresh_map()
            self.refresh()
            self.status.set(f"Caricata «{it['name']}»: {len(self.app.engine.faker.rows):,} voci.")

        def merge(self):
            it = self._sel()
            if not it:
                return
            st = session_state_interactive(self.app, self, it["path"])
            if st is None:
                return
            try:
                added, conflicts = self.app.engine.merge_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                return
            self.app.persist.set(True)
            self.app._refresh_map()
            self.refresh()
            msg = f"Unite {added:,} voci nuove da «{it['name']}»."
            if conflicts:
                msg += (f" {conflicts:,} voci in conflitto (stesso originale con falso diverso, o stesso falso per "
                        "originali diversi) sono rimaste come nella mappatura attuale: per ripristinare quelle "
                        "risposte usa «Ripristina una risposta AI con questa».")
            self.status.set(msg)
            if conflicts:
                messagebox.showwarning("Unione", msg, parent=self)

        def restore_with(self):
            it = self._sel()
            if it:
                self.app.open_restore(it["path"])

        def rename(self):
            it = self._sel()
            if not it:
                return
            new = simpledialog.askstring("Rinomina", "Nuovo nome della sessione:", initialvalue=it["name"], parent=self)
            if not new or new.strip() == it["name"]:
                return
            try:
                os.replace(it["path"], session_unique_path(os.path.dirname(it["path"]), new.strip()))
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def delete(self):
            it = self._sel()
            if not it or not messagebox.askyesno(
                    "Elimina", f"Eliminare «{it['name']}»?\nSenza di essa non potrai piu' ripristinare le risposte "
                               "dell'AI relative a quell'elaborazione.", icon="warning", parent=self):
                return
            try:
                os.remove(it["path"])
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def import_file(self):
            p = filedialog.askopenfilename(parent=self, title="Importa sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    info = session_info(fh.read())
                if info is None:
                    messagebox.showerror("Sessione", "Non e' un file di sessione di Prompt Anonymizer.", parent=self)
                    return
                shutil.copy2(p, session_unique_path(sessions_dir(), os.path.splitext(os.path.basename(p))[0]))
            except (OSError, UnicodeDecodeError) as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def save_current(self):
            app = self.app
            st = app.engine.faker.export_state()
            if not st["rows"]:
                messagebox.showinfo("Sessione", "La mappatura attuale e' vuota.", parent=self)
                return
            name = simpledialog.askstring("Salva sessione", "Nome della sessione:",
                                          initialvalue=session_default_label("mappatura", "", False), parent=self)
            if not name:
                return
            pw = app.session_pw if app.sess_encrypt.get() else None
            if not pw:
                pw = simpledialog.askstring("Password (facoltativa)", "Password per cifrare la sessione "
                                            "(vuoto = in chiaro):", show="*", parent=self)
                if pw is None:
                    return
            try:
                session_write(session_unique_path(sessions_dir(), name.strip()), st, pw or None,
                              {"kind": "mappatura"})
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def reset_current(self):
            if self.app.engine.faker.rows and not messagebox.askyesno(
                    "Azzera", "Azzerare la mappatura attuale?\nSe non e' salvata in una sessione, non potrai "
                              "ripristinare le risposte dell'AI.", icon="warning", parent=self):
                return
            self.app.reset_map()
            self.refresh()

    class RestoreWindow(tk.Toplevel):
        """Dal testo (o dai file/cartelle) con i dati finti ai dati originali, con la mappatura attuale
        oppure con una sessione salvata."""
        CURRENT = "Mappatura attuale"
        FILETYPES = [("Testo, Word, Excel, PowerPoint, OpenDocument, PDF",
                      "*.txt *.md *.csv *.json *.log *.docx *.xlsx *.pptx *.odt *.ods *.odp *.pdf"),
                     ("Tutti i file", "*.*")]

        def __init__(self, app, session_path=None):
            super().__init__(app)
            self.app = app
            self.title("Ripristina i dati originali (risposta dell'AI)")
            self.configure(bg=THEME["bg"])
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1000, sw - 60)}x{min(680, sh - 110)}+50+50")
            self.minsize(760, 460)
            self.sessions = []
            self._cache = {}            # percorso sessione -> Faker (una sola decifratura)
            self._warned = set()
            gradient_strip(self, 4).pack(fill="x")
            self.status = tk.StringVar(value="")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w", wraplength=960).pack(
                fill="x", side="bottom", padx=10, pady=4)
            top = ttk.Frame(self, padding=(10, 8))
            top.pack(fill="x")
            ttk.Label(top, text="Mappatura da usare:").pack(side="left")
            self.map_var = tk.StringVar()
            self.map_box = ttk.Combobox(top, state="readonly", textvariable=self.map_var, width=52)
            self.map_box.pack(side="left", padx=6)
            ttk.Button(top, text="Altro file…", command=self.pick_file).pack(side="left")
            ttk.Button(top, text="Sessioni…", command=app.open_sessions).pack(side="left", padx=6)
            self.nums = tk.BooleanVar(value=app.restore_numbers.get())
            ttk.Checkbutton(top, text="Ripristina anche i numeri", variable=self.nums).pack(side="left", padx=10)
            nb = ttk.Notebook(self)
            nb.pack(fill="both", expand=True, padx=10, pady=(0, 4))
            t1, t2 = ttk.Frame(nb, padding=6), ttk.Frame(nb, padding=6)
            nb.add(t1, text="Testo o file")
            nb.add(t2, text="Cartella")
            # -- testo
            ttk.Label(t1, style="Muted.TLabel", wraplength=940, justify="left", text=(
                "Incolla qui il testo della risposta dell'AI, oppure apri un file: i documenti Word, Excel, PowerPoint, "
                "OpenDocument (.docx .xlsx .pptx .odt .ods .odp) e i PDF vengono ripristinati restando nello stesso "
                "formato e vengono salvati come nuovo file. Nei PDF il testo viene sostituito sul posto: se il font "
                "non ha tutti i caratteri la riga usa Helvetica; meglio chiedere all'AI un .docx/.xlsx.")).pack(anchor="w", pady=(0, 4))
            ttk.Label(t1, text="Incolla qui la risposta dell'AI (con i dati finti):").pack(anchor="w")
            self.src = ScrolledText(t1, wrap="word", height=8, font=app._mono(), undo=True)
            self.src.pack(fill="both", expand=True)
            rb = ttk.Frame(t1)
            rb.pack(fill="x", pady=4)
            ttk.Button(rb, text="⟲ Ripristina", style="Accent.TButton", command=self.run_text).pack(side="left")
            ttk.Button(rb, text="Apri file (testo, Word, Excel, PDF…)…", command=self.open_text).pack(side="left", padx=6)
            ttk.Button(rb, text="Copia", command=self.copy).pack(side="left")
            ttk.Button(rb, text="Salva…", command=self.save).pack(side="left", padx=6)
            ttk.Button(rb, text="Ripristina un file e salva…", command=self.run_file).pack(side="left", padx=6)
            ttk.Label(t1, text="Risposta con i dati originali:").pack(anchor="w")
            self.dst = ScrolledText(t1, wrap="word", height=8, font=app._mono())
            self.dst.pack(fill="both", expand=True)
            # -- cartella
            ttk.Label(t2, style="Muted.TLabel", wraplength=900, justify="left", text=(
                "Ripristina tutti i file di una cartella (risposte dell'AI salvate come .txt/.md/.csv/…, documenti "
                "Word/Excel/PowerPoint/OpenDocument e PDF restano nello stesso formato), mantenendo la struttura. I file originali non vengono modificati: i ripristinati vanno in un'altra "
                "cartella.")).pack(anchor="w", pady=(0, 6))
            self.in_var, self.out_var = tk.StringVar(), tk.StringVar()
            for lab, var, cmd in (("Cartella con le risposte dell'AI", self.in_var, self.pick_in),
                                  ("Cartella di output", self.out_var, self.pick_out)):
                fr = ttk.Frame(t2)
                fr.pack(fill="x", pady=2)
                ttk.Label(fr, text=lab, width=32).pack(side="left")
                ttk.Entry(fr, textvariable=var).pack(side="left", fill="x", expand=True)
                ttk.Button(fr, text="Sfoglia…", command=cmd).pack(side="left", padx=4)
            fb = ttk.Frame(t2)
            fb.pack(fill="x", pady=6)
            self.go = ttk.Button(fb, text="⟲ Ripristina la cartella", style="Accent.TButton", command=self.run_folder)
            self.go.pack(side="left")
            self.log = ScrolledText(t2, wrap="none", height=12, font=app._mono(), state="disabled")
            self.log.pack(fill="both", expand=True)
            self._fill_maps(session_path)

        # -- mappatura da usare
        def _fill_maps(self, select=None):
            self.sessions = session_list()
            names = [f"{self.CURRENT} ({len(self.app.engine.faker.rows):,} voci)"]
            names += [f"{it['name']}  ·  {SESSION_KINDS.get(it['kind'], '-')}  ·  {it['entries']:,} voci"
                      + ("  ·  cifrata" if it["encrypted"] else "") for it in self.sessions]
            self.map_box.configure(values=names)
            self.paths = [None] + [it["path"] for it in self.sessions]
            idx = 0
            if select:
                if select not in self.paths:
                    self.paths.append(select)
                    names.append(os.path.basename(select))
                    self.map_box.configure(values=names)
                idx = self.paths.index(select)
            self.map_box.current(idx)

        def pick_file(self):
            p = filedialog.askopenfilename(parent=self, title="File di sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if p:
                self._fill_maps(p)

        def _warn_dups(self, f):
            """Sessioni create con versioni precedenti possono avere lo stesso falso per piu' originali."""
            if id(f) in self._warned:
                return
            self._warned.add(id(f))
            d = f.duplicates()
            if d:
                ex = "; ".join(f"{k} ← {' / '.join(v[:3])}" for k, v in list(d.items())[:3])
                messagebox.showwarning(
                    "Mappatura ambigua",
                    f"{len(d):,} valori finti corrispondono a piu' originali (la sessione e' stata creata con una "
                    f"versione precedente del programma). Il ripristino di quei valori puo' dare l'originale "
                    f"sbagliato.\n\nEsempi: {ex}\n\nLe nuove elaborazioni non hanno questo problema: rigenera i "
                    "file se puoi.", parent=self)

        def _faker(self):
            """Faker da usare per il ripristino (None se annullato)."""
            i = self.map_box.current()
            path = self.paths[i] if 0 <= i < len(self.paths) else None
            if path is None:
                if not self.app.engine.faker.rows:
                    messagebox.showinfo("Ripristino", "La mappatura attuale e' vuota: scegli una sessione salvata "
                                                      "(o carica un file di sessione).", parent=self)
                    return None
                self._warn_dups(self.app.engine.faker)
                return self.app.engine.faker
            if path not in self._cache:
                st = session_state_interactive(self.app, self, path)
                if st is None:
                    return None
                try:
                    f = Faker()
                    f.import_state(st)
                except (ValueError, TypeError, KeyError) as e:
                    messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                    return None
                self._cache[path] = f
            self._warn_dups(self._cache[path])
            return self._cache[path]

        # -- testo / file
        def run_text(self):
            f = self._faker()
            if f is None:
                return
            stats = [0]
            out = f.restore(self.src.get("1.0", "end-1c"), self.nums.get(), stats)
            self.dst.delete("1.0", "end")
            self.dst.insert("1.0", out)
            self.status.set(f"{stats[0]:,} valori originali reinseriti." if stats[0] else
                            "Nessun valore da ripristinare: la mappatura scelta e' quella giusta per questa risposta?")

        def open_text(self):
            p = filedialog.askopenfilename(parent=self, title="Apri la risposta dell'AI", filetypes=self.FILETYPES)
            if not p:
                return
            if os.path.splitext(p)[1].lower() in DOC_EXTS:
                self._restore_doc(p)
                return
            try:
                blocks, _e, _b, _er = open_text_source(p)
                text = "".join(b for b, _f in blocks)
            except OSError as e:
                messagebox.showerror("Ripristino", str(e), parent=self)
                return
            self.src.delete("1.0", "end")
            self.src.insert("1.0", text)
            self.run_text()

        def copy(self):
            self.clipboard_clear()
            self.clipboard_append(self.dst.get("1.0", "end-1c"))
            self.status.set("Testo ripristinato copiato.")

        def save(self):
            p = filedialog.asksaveasfilename(parent=self, defaultextension=".txt", title="Salva il testo ripristinato")
            if p:
                with open(p, "w", encoding="utf-8", errors="replace", newline="") as fh:
                    fh.write(self.dst.get("1.0", "end-1c"))

        def run_file(self):
            f = self._faker()
            if f is None:
                return
            p = filedialog.askopenfilename(parent=self, title="File con la risposta dell'AI", filetypes=self.FILETYPES)
            if not p:
                return
            self._restore_doc(p, f)

        def _restore_doc(self, p, f=None):
            """Ripristina un file (anche Word/Excel/PDF) e lo salva con lo stesso formato."""
            if f is None:
                f = self._faker()
                if f is None:
                    return
            base, ext = os.path.splitext(p)
            q = filedialog.asksaveasfilename(parent=self, title="Salva il file ripristinato",
                                             initialfile=os.path.basename(base) + "_ripristinato" + ext)
            if not q:
                return
            if os.path.abspath(q) == os.path.abspath(p):
                messagebox.showerror("Ripristino", "Scegli un file di destinazione diverso dall'originale.", parent=self)
                return
            self.status.set("Ripristino in corso…")
            self.update_idletasks()
            try:
                n = restore_file(f, p, q, self.nums.get())
            except (OSError, ValueError, zipfile.BadZipFile) as e:
                messagebox.showerror("Ripristino", f"Non riesco a ripristinare il file: {e}", parent=self)
                return
            notes = list(RESTORE_NOTES)
            self.status.set(f"{n:,} valori originali reinseriti → {q}" +
                            ("" if n else " — nessun valore trovato: mappatura sbagliata?"))
            if notes:
                messagebox.showwarning("Ripristino", "\n\n".join(notes), parent=self)

        # -- cartella
        def pick_in(self):
            d = filedialog.askdirectory(parent=self, title="Cartella con le risposte dell'AI")
            if d:
                self.in_var.set(d)
                if not self.out_var.get():
                    self.out_var.set(d.rstrip("/\\") + "_ripristinato")

        def pick_out(self):
            d = filedialog.askdirectory(parent=self, title="Cartella di output")
            if d:
                self.out_var.set(d)

        def _log(self, line):
            self.log.configure(state="normal")
            self.log.insert("end", line + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        def run_folder(self):
            src, dst = self.in_var.get().strip(), self.out_var.get().strip()
            if not src or not os.path.isdir(src) or not dst:
                messagebox.showerror("Ripristino", "Scegli la cartella delle risposte e quella di output.", parent=self)
                return
            if os.path.abspath(src) == os.path.abspath(dst):
                messagebox.showerror("Ripristino", "L'output deve essere diverso dalla cartella di origine.", parent=self)
                return
            if self.app.busy:
                self.status.set("Un'altra elaborazione e' in corso.")
                return
            f = self._faker()
            if f is None:
                return
            numbers = self.nums.get()
            self.log.configure(state="normal")
            self.log.delete("1.0", "end")
            self.log.configure(state="disabled")

            def func(progress, cancel):
                return restore_folder(f, src, dst, numbers, cancel, progress)

            def done(res, err):
                if err is not None:
                    self.status.set("Annullato." if isinstance(err, Cancelled) else f"Errore: {err}")
                    return
                ok = [r for r in res if r[1] == "ok"]
                for rel, st, info in res:
                    self._log(f"{st:8} {rel}" + (f"  ({info:,} valori)" if st == "ok" else f"  ({info})"))
                tot = sum(r[2] for r in ok)
                self.status.set(f"{len(ok)} file ripristinati ({tot:,} valori) → {dst}")
                if ok and not tot:
                    self.status.set(self.status.get() + " — nessun valore trovato: mappatura sbagliata?")
            self.app._run_task("Ripristino la cartella", func, done, True)


    class PcapWindow(tk.Toplevel):
        """Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato."""
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("PCAP → testo anonimizzato per l'AI")
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1180, sw - 60)}x{min(760, sh - 110)}+30+30")
            self.minsize(860, 480)
            self.configure(bg=THEME["bg"])
            self.path = None
            self.result = None
            self.loaded = None          # pcap gia' letto (cache): cambiare le spunte non lo rilegge
            self.starts = [[0], [0]]
            self._after = None
            self._loading = False
            self.prof_name = app.active
            self.vars, self.rule_vars = {}, {}
            pc = self._pcfg()
            gradient_strip(self, 4).pack(fill="x")
            self.status = tk.StringVar(value="Scegli un file .pcap o .pcapng.")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(
                fill="x", side="bottom", padx=10, pady=4)          # per prima: resta visibile anche con finestra bassa
            bar = ttk.Frame(self, padding=(10, 8, 10, 2))
            bar.pack(fill="x")

            def group(title):
                g = ttk.LabelFrame(bar, text=title, padding=(6, 2))
                g.pack(side="left", padx=(0, 8))
                return g

            def menu_btn(parent, text, items):
                mb = ttk.Menubutton(parent, text=text + " ▾")
                m = tk.Menu(mb, tearoff=0)
                for it in items:
                    if it is None:
                        m.add_separator()
                    elif len(it) == 3:
                        m.add_checkbutton(label=it[0], variable=it[1], command=it[2])
                    else:
                        m.add_command(label=it[0], command=it[1])
                mb["menu"] = m
                return mb

            g1 = group("① Cattura")
            tip(ttk.Button(g1, text="📂 Apri pcap/pcapng…", command=self.open_pcap),
                "Scegli il file di cattura di rete da anonimizzare.").pack(side="left")
            g2 = group("② Anonimizza")
            self.start_btn = tip(ttk.Button(g2, text="▶ Avvia", style="Accent.TButton", command=self.start),
                                 "Analizza la cattura e produce il report anonimizzato.")
            self.start_btn.pack(side="left")
            tip(ttk.Button(g2, text="↻ Rigenera", command=lambda: self.regenerate()),
                "Rifa' il report con le impostazioni e le liste attuali, senza rileggere il file.").pack(
                side="left", padx=(4, 0))
            g3 = group("③ Usa il report")
            tip(ttk.Button(g3, text="📋 Copia", command=self.copy), "Copia il report da incollare nell'IA.").pack(side="left")
            tip(ttk.Button(g3, text="💾 Salva…", command=self.save), "Salva il report in un file .txt.").pack(
                side="left", padx=(4, 0))
            g4 = group("Controlla")
            tip(menu_btn(g4, "🔍 Controlla", [
                ("Revisione manuale (prima/dopo)…", self.open_review),
                ("Verifica con le regole", self.verify),
                None,
                ("🤖 Cerca dati con IA locale", self.ai_find),
                ("🤖 Verifica risultato con IA locale", self.ai_review)]),
                "Cerca dati sensibili rimasti nel report.").pack(side="left")
            tip(menu_btn(bar, "⋯ Altro", [
                ("Verifica il report prima di copiare/salvare", app.verify_on, lambda: None),
                ("Evidenzia la riga al clic fuori da un dato", app.line_focus, lambda: None),
                None,
                ("Ripristina una risposta dell'IA…", app.open_restore),
                ("Sessioni salvate…", app.open_sessions)]),
                "Ripristino dei dati originali e sessioni.").pack(side="right")
            fr_l = ttk.Frame(self, padding=(12, 0, 10, 2))
            fr_l.pack(fill="x")
            self.file_lbl = ttk.Label(fr_l, text="(nessun file)", style="Muted.TLabel")
            self.file_lbl.pack(side="left")
            body = ttk.PanedWindow(self, orient="horizontal")
            body.pack(fill="both", expand=True, padx=8, pady=(0, 4))
            left = ttk.Frame(body, width=360)
            body.add(left, weight=0)
            pf = ttk.LabelFrame(left, text="Profilo di regole", padding=6)
            pf.pack(fill="x", pady=(0, 6))
            self.prof_var = tk.StringVar(value=self.prof_name)
            self.prof_box = ttk.Combobox(pf, state="readonly", textvariable=self.prof_var, values=list(app.profiles))
            self.prof_box.pack(fill="x")
            self.prof_box.bind("<<ComboboxSelected>>", lambda e: self._on_profile())
            ttk.Label(pf, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Regole, parole e impostazioni PCAP di questo profilo. Non cambia il profilo della finestra "
                "principale.")).pack(anchor="w")
            nb = ttk.Notebook(left)
            nb.pack(fill="both", expand=True)
            tab1, tab_r, tab2, tab_c, tab3 = (ttk.Frame(nb, padding=4) for _ in range(5))
            nb.add(tab1, text="Cosa anonimizzare")
            nb.add(tab_r, text="Regole")
            nb.add(tab2, text="Parole / ID")
            nb.add(tab_c, text="Copertura")
            nb.add(tab3, text="Strumenti")
            self.cov_text = tk.Text(tab_c, wrap="word", height=18, width=38, font=app._mono(), bg=THEME["card"],
                                    fg=THEME["fg"], relief="flat", borderwidth=0, state="disabled")
            self.cov_text.pack(fill="both", expand=True)
            self._show_cov(None)
            lf = ttk.LabelFrame(tab1, text="Cosa anonimizzare", padding=8)
            lf.pack(fill="x")
            for k, lab in PCAP_FIELD_LABELS:
                v = tk.BooleanVar(value=pc[k])
                v.trace_add("write", lambda *_: self._push())
                self.vars[k] = v
                ttk.Checkbutton(lf, text=lab, variable=v).pack(anchor="w")
            self._build_rules(tab_r, pc)
            of = ttk.LabelFrame(tab1, text="Report", padding=8)
            of.pack(fill="x", pady=6)
            self.combos = {}
            for k, lab in (("engine", "Motore"), ("zeek", "Zeek (analisi aggiuntiva)"), ("detail", "Livello di dettaglio"),
                           ("time", "Tempi"), ("unknown", "Contenuti non riconosciuti")):
                ttk.Label(of, text=lab).pack(anchor="w")
                v = tk.StringVar(value=dict(PCAP_CHOICES[k])[pc[k]])
                cb = ttk.Combobox(of, state="readonly", textvariable=v, width=34,
                                  values=[x[1] for x in PCAP_CHOICES[k]])
                cb.pack(fill="x", pady=(0, 4))
                cb.bind("<<ComboboxSelected>>", lambda e: self._push())
                self.combos[k] = v
            self._build_lists(tab2)
            tf = ttk.LabelFrame(tab3, text="tshark (Wireshark)", padding=8)
            tf.pack(fill="x")
            self.ts_var = tk.StringVar(value=app.tshark_path)
            ttk.Entry(tf, textvariable=self.ts_var).pack(fill="x")
            r = ttk.Frame(tf)
            r.pack(fill="x", pady=3)
            ttk.Button(r, text="Sfoglia…", command=self.browse_ts).pack(side="left")
            ttk.Button(r, text="Rileva", command=self.detect_ts).pack(side="left", padx=4)
            self.ts_lbl = ttk.Label(tf, text="", style="Muted.TLabel", wraplength=320, justify="left")
            self.ts_lbl.pack(anchor="w")
            self.ts_var.trace_add("write", lambda *_: self._ts_changed())
            self._ts_changed()
            zf = ttk.LabelFrame(tab3, text="Zeek (facoltativo)", padding=8)
            zf.pack(fill="x", pady=(8, 0))
            self.zk_lbl = ttk.Label(zf, text="Rilevo…", style="Muted.TLabel", wraplength=320, justify="left")
            self.zk_lbl.pack(anchor="w")
            zr = ttk.Frame(zf)
            zr.pack(fill="x", pady=3)
            ttk.Button(zr, text="Rileva", command=lambda: self.detect_zeek(True)).pack(side="left")
            self.zk_pull = ttk.Button(zr, text="Scarica immagine Docker…", command=self.pull_zeek)
            self.zk_pull.pack(side="left", padx=4)
            self.after(300, lambda: self.detect_zeek(False))
            ttk.Label(tab3, style="Muted.TLabel", wraplength=340, justify="left", text=(
                "Il pcap non viene modificato né riscritto: si ottiene un report testuale (riepilogo, flussi, DNS, "
                "HTTP, TLS, altri protocolli, anteprime, anomalie, pacchetti) con dati falsi coerenti con il resto "
                "del programma. La mappatura e' condivisa: «Salva sessione» nella finestra principale permette "
                "di ripristinare le risposte dell'AI.")).pack(anchor="w", pady=6)
            right = ttk.Frame(body)
            body.add(right, weight=1)
            ys = ttk.Scrollbar(right, command=self._yview)
            ys.pack(side="right", fill="y")
            panes = ttk.PanedWindow(right, orient="horizontal")
            panes.pack(fill="both", expand=True)
            self.texts = []
            for title in ("ORIGINALE (non inviare all'AI)", "ANONIMIZZATO (da inviare)"):
                fr = ttk.Frame(panes)
                panes.add(fr, weight=1)
                ttk.Label(fr, text=title, style="Muted.TLabel").pack(anchor="w")
                t = tk.Text(fr, wrap="none", undo=False, font=app._mono(), bg=THEME["card"],
                            fg=THEME["fg"], relief="flat", borderwidth=0, width=40)
                xs = ttk.Scrollbar(fr, orient="horizontal", command=t.xview)
                t.configure(xscrollcommand=xs.set, yscrollcommand=lambda a, b, ys=ys: ys.set(a, b))
                xs.pack(side="bottom", fill="x")
                t.pack(fill="both", expand=True)
                for g, c in GROUP_COLOR.items():
                    t.tag_configure(g, background=c, foreground="black")
                t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                                relief="solid", borderwidth=2)
                t.bind("<MouseWheel>", self._wheel)
                t.bind("<Button-4>", self._wheel)
                t.bind("<Button-5>", self._wheel)
                t.bind("<ButtonRelease-1>", lambda e, i=len(self.texts): self._click(i))
                for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                    t.bind(ev, lambda e, i=len(self.texts): self._popup(i, e))
                # il pannello e' in sola lettura (state=disabled): Tk non gli da' il focus da solo -> niente Ctrl+C
                t.tag_configure("focusline", background="#fff3c4")
                t.bind("<Button-1>", lambda e, t=t: t.focus_set(), add="+")
                for key in ("<Control-c>", "<Control-C>", "<Control-Insert>", "<Command-c>"):
                    t.bind(key, lambda e, t=t: (t.event_generate("<<Copy>>"), "break")[1])
                t.bind("<Control-a>", lambda e, t=t: (t.tag_add("sel", "1.0", "end-1c"), "break")[1])
                try:
                    t.tag_raise("sel")
                except tk.TclError:
                    pass
                self.texts.append(t)
            self.orig, self.out = self.texts
            self._cur = None
            for key, d in (("<F3>", 1), ("<Shift-F3>", -1), ("<Alt-Down>", 1), ("<Alt-Up>", -1)):
                self.bind(key, lambda e, d=d: self._step(d))
            self._build_card(right)
            self._pfrac, self._pphase, self._pt0 = 0.0, "", 0.0
            self._card_idle()

        # -- schermata di avvio / avanzamento (sopra i due pannelli) ---------------------------
        def _build_card(self, parent):
            self.card = tk.Frame(parent, bg=THEME["bg"])
            self.card.place(relx=0, rely=0, relwidth=1, relheight=1)
            inner = tk.Frame(self.card, bg=THEME["bg"])
            inner.place(relx=0.5, rely=0.42, anchor="center")
            self.card_title = ttk.Label(inner, text="", style="Title.TLabel", wraplength=560, justify="center")
            self.card_title.pack(pady=(0, 6))
            self.card_info = ttk.Label(inner, text="", style="Muted.TLabel", wraplength=560, justify="center")
            self.card_info.pack(pady=(0, 12))
            self.card_bar = ttk.Progressbar(inner, mode="determinate", length=460, maximum=100)
            self.card_phase = ttk.Label(inner, text="", wraplength=560, justify="center")
            self.card_time = ttk.Label(inner, text="", style="Muted.TLabel")
            self.card_go = ttk.Button(inner, text="▶ Avvia", style="Accent.TButton", command=self.start)
            self.card_open = ttk.Button(inner, text="📂 Apri pcap/pcapng…", command=self.open_pcap)
            self.card_cancel = ttk.Button(inner, text="Annulla", command=self._cancel_load)
            self._card_widgets = (self.card_bar, self.card_phase, self.card_time, self.card_go, self.card_open,
                                  self.card_cancel)

        def _card_clear(self):
            for w in self._card_widgets:
                w.pack_forget()
            self.card.lift()

        def _file_summary(self):
            """Riepilogo di cosa verra' fatto con il file scelto e le impostazioni correnti."""
            cfg = self._cfg()
            try:
                mb = os.path.getsize(self.path) / 1e6
            except OSError:
                mb = 0
            exe = find_tshark(self.app.tshark_path)
            eng = {"internal": "lettore interno", "tshark": "tshark" if exe else "lettore interno (tshark non trovato)",
                   "auto": "tshark + lettore interno" if exe else "lettore interno (tshark non trovato)"}[cfg["engine"]]
            lines = [f"{mb:,.1f} MB  ·  motore: {eng}  ·  dettaglio: {dict(PCAP_CHOICES['detail'])[cfg['detail']].split(' (')[0]}"]
            if cfg.get("zeek", "off") != "off":
                zr, why = find_zeek(cfg["zeek"])
                lines.append("Zeek: " + (zr.label if zr else f"non disponibile ({why[:90]})"))
            if mb > 100:
                lines.append("File grande: puo' richiedere diversi minuti. Puoi cambiare le impostazioni a sinistra "
                             "prima di avviare.")
            else:
                lines.append("Puoi cambiare le impostazioni a sinistra prima di avviare.")
            return "\n".join(lines)

        def _card_idle(self):
            """Nessun elaborazione in corso: invita ad aprire un file o ad avviare."""
            self._card_clear()
            self._loading_card = False
            if not self.path:
                self.card_title.configure(text="Apri una cattura")
                self.card_info.configure(text="Scegli un file .pcap, .pcapng o .cap. L'elaborazione parte solo "
                                              "quando premi «Avvia».")
                self.card_open.pack(pady=4)
                self.start_btn.configure(state="disabled")
            else:
                self.card_title.configure(text=os.path.basename(self.path))
                self.card_info.configure(text=self._file_summary())
                self.card_go.pack(pady=4)
                self.card_open.pack(pady=2)
                self.start_btn.configure(state="normal")

        def _card_running(self, title):
            self._card_clear()
            self._loading_card = True
            self._pfrac, self._pphase, self._pt0 = 0.0, "Avvio…", time.time()
            self.status.set(f"{title}… (puoi annullare dalla schermata di avanzamento)")
            self.card_title.configure(text=title)
            self.card_info.configure(text=os.path.basename(self.path or ""))
            self.card_bar.configure(value=0)
            self.card_bar.pack(pady=(0, 8))
            self.card_phase.pack()
            self.card_time.pack(pady=(2, 8))
            self.card_cancel.pack()
            self.start_btn.configure(state="disabled")
            self._card_tick()

        def _card_tick(self):
            if not self._loading_card:
                return
            try:
                el = time.time() - self._pt0
                f = max(0.0, min(1.0, self._pfrac))
                self.card_bar.configure(value=f * 100)
                self.card_phase.configure(text=self._pphase)
                self.card_time.configure(text=f"{f * 100:.0f}%  ·  trascorso {int(el // 60)}:{int(el % 60):02d}")
                self.after(200, self._card_tick)
            except tk.TclError:
                pass

        def _card_hide(self):
            self._loading_card = False
            self.card.lower()
            self.start_btn.configure(state="normal" if self.path else "disabled")

        def _cancel_load(self):
            ev = getattr(self.app, "cancel_ev", None)
            if ev is not None:
                ev.set()
            self._pphase = "Annullamento…"

        def start(self):
            """Avvia (o riavvia) la lettura del file scelto."""
            if not self.path:
                self.open_pcap()
                return
            self.regenerate(reload=True)


        # -- profilo scelto in questa finestra
        def _prof_data(self):
            """Impostazioni del profilo scelto (per quello attivo: i valori correnti dei widget)."""
            app = self.app
            if self.prof_name == app.active:
                return app.current_settings()
            return sanitize_profile(app.profiles.get(self.prof_name))

        def _pcfg(self):
            return sanitize_pcap(self._prof_data().get("pcap"))

        def _store(self, key, value):
            """Scrive una chiave del profilo scelto e salva la configurazione."""
            app = self.app
            prof = app.profiles.get(self.prof_name)
            if prof is None:
                return
            prof[key] = value
            if self.prof_name == app.active and key == "pcap":
                app.pcap_cfg = dict(value)
            app._write_config()
            app._update_dirty_label()

        def _params(self):
            d = self._prof_data()
            opts = dict(d["options"])
            opts["num"] = dict(d["number_options"])
            return opts, d["custom_terms"], d["ignore_values"], not self.app.persist.get()

        def _on_profile(self):
            name = self.prof_var.get()
            if name in self.app.profiles and name != self.prof_name:
                self.prof_name = name
                self._load_profile()

        def refresh_profiles(self):
            self.prof_box.configure(values=list(self.app.profiles))
            if self.prof_name not in self.app.profiles:
                self.prof_name = self.app.active
                self.prof_var.set(self.prof_name)
                self._load_profile()

        def _load_profile(self):
            """Porta nei widget le impostazioni del profilo scelto (spunte, regole, liste)."""
            pc = self._pcfg()
            self._loading = True
            try:
                for k, v in self.vars.items():
                    v.set(pc[k])
                for k, v in self.combos.items():
                    v.set(dict(PCAP_CHOICES[k])[pc[k]])
                dflt = pcap_rules({}, self._prof_data()["options"])
                eff = pcap_rules(pc, self._prof_data()["options"])
                for k, v in self.rule_vars.items():
                    v.set(eff.get(k, dflt.get(k, False)))
                d = self._prof_data()
                for kind, key in (("custom", "custom_terms"), ("ignore", "ignore_values")):
                    t = self.list_w[kind]
                    t.delete("1.0", "end")
                    t.insert("1.0", d[key])
            finally:
                self._loading = False
            self._schedule()

        def _build_rules(self, parent, pc):
            ttk.Label(parent, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Le altre regole di rilevamento del testo (nomi, email, SQL, IBAN…): possono comparire nei "
                "contenuti dei pacchetti. Quelle in rosso di default sono spente perché rovinerebbero la "
                "struttura (numeri, orari, codici).")).pack(anchor="w")
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True, pady=4)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], width=320)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            eff = pcap_rules(pc, self._prof_data()["options"])
            for k, lab, _dv in OPTIONS:
                if k in PCAP_COVERED:
                    continue
                v = tk.BooleanVar(value=eff[k])
                v.trace_add("write", lambda *_: self._push())
                self.rule_vars[k] = v
                ttk.Checkbutton(inner, text=lab + ("  ⚠" if k in PCAP_RISKY else ""), variable=v).pack(anchor="w")
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))

        # -- liste «sempre / mai» del profilo scelto
        def _build_lists(self, parent):
            app = self.app
            self.list_w = {}
            d = self._prof_data()
            for kind, key, title, hint in (
                    ("custom", "custom_terms", "Parole da sostituire SEMPRE",
                     "una per riga · «word:», «name:», «id:» (matricole), «regex:» come nella finestra principale"),
                    ("ignore", "ignore_values", "Valori da NON toccare MAI",
                     "uno per riga (es. un host o un IP di test)")):
                lf = ttk.LabelFrame(parent, text=title, padding=6)
                lf.pack(fill="both", expand=True, pady=(0, 6))
                ttk.Label(lf, text=hint, style="Muted.TLabel", wraplength=320, justify="left").pack(anchor="w")
                t = tk.Text(lf, height=7, width=34, font=app._mono(), wrap="none")
                t.insert("1.0", d[key])
                t.pack(fill="both", expand=True)
                t.bind("<KeyRelease>", lambda e, k=kind: self._list_edited(k))
                self.list_w[kind] = t
                if kind == "custom":
                    ttk.Button(lf, text="🆔 Modello matricola…",
                               command=lambda: IdPatternDialog(self, lambda line: self._add("custom", line, raw=True))
                               ).pack(anchor="w", pady=(4, 0))
            ttk.Label(parent, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Liste del profilo scelto qui sopra. Tasto destro su un dato evidenziato nei pannelli per "
                "aggiungerlo.")).pack(anchor="w")
            self.bind("<FocusIn>", lambda e: self._focus_sync(e), add="+")

        def _focus_sync(self, e):
            if e.widget is self:
                self.refresh_profiles()

        def _set_list(self, kind, txt):
            app = self.app
            if self.prof_name == app.active:
                w = app.ignore if kind == "ignore" else app.custom
                if w.get("1.0", "end-1c") != txt:
                    w.delete("1.0", "end")
                    w.insert("1.0", txt)
                app._commit_lists()
            else:
                self._store("ignore_values" if kind == "ignore" else "custom_terms", txt)

        def _list_edited(self, kind):
            txt = self.list_w[kind].get("1.0", "end-1c")
            cur = self._prof_data()["ignore_values" if kind == "ignore" else "custom_terms"]
            if txt != cur:
                self._set_list(kind, txt)
                self._schedule()

        def _schedule(self):
            if self.loaded is not None:
                if self._after is not None:
                    self.after_cancel(self._after)
                self._after = self.after(600, self._auto)

        def _show_cov(self, res):
            """Scheda «Copertura»: quanto della cattura e' finito nel report."""
            t = self.cov_text
            t.configure(state="normal")
            t.delete("1.0", "end")
            if res is None:
                t.insert("1.0", "Apri un pcap: qui vedi quante informazioni del file originale sono nel report "
                                "(pacchetti, flussi, DNS, HTTP, TLS…).")
            else:
                an = res.analyzer
                L = [f"Cattura: {an.pkts:,} pacchetti, {fmt_size(an.bytes)} sul filo",
                     f"Report: {fmt_size(len(res.text.encode('utf-8')))} di testo", ""]
                for lab, a, b, pc in coverage_lines(res.coverage):
                    bar = "█" * int(round(pc / 10)) + "░" * (10 - int(round(pc / 10)))
                    L.append(f"{lab}\n  {bar} {a:,} / {b:,} ({pc:.0f}%)")
                state, part = coverage_state(res.coverage)
                L += ["", "Lettura: " + ("COMPLETA. Ogni flusso ed evento decodificato è nel report; l'elenco dei "
                                         "pacchetti è solo un campione (tutti i pacchetti sono però contati nei "
                                         "flussi)." if state == "completa" else
                                         "PARZIALE (" + ", ".join(f"{n} {pc:.0f}%" for n, pc in part) +
                                         "). Alza il livello di dettaglio per includere di più."),
                      "", "Non incluso: contenuto cifrato (TLS), byte grezzi oltre le anteprime, dettagli dei singoli "
                          "pacchetti fuori dal campione."]
                if an.flows_dropped:
                    L.append(f"Flussi non tracciati (limite): {an.flows_dropped:,} pacchetti.")
                bad = an.anom.get("Packets that could not be decoded")
                if bad:
                    L.append(f"Pacchetti illeggibili saltati: {bad:,}.")
                t.insert("1.0", "\n".join(L))
            t.configure(state="disabled")

        # -- due pannelli sincronizzati
        def _yview(self, *a):
            for t in self.texts:
                t.yview(*a)

        def _wheel(self, e):
            d = -1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 1
            self._yview("scroll", 3 * d, "units")
            return "break"

        def _word_at(self, i, e):
            """Valore ORIGINALE sotto il cursore (dal pannello sinistro o da quello anonimizzato)."""
            res = self.result
            t = self.texts[i]
            ln, col = (int(x) for x in t.index(f"@{e.x},{e.y}").split("."))
            off = self.starts[i][min(ln, len(self.starts[i])) - 1] + col
            if res is None or not res.items:
                return None
            if i == 0:
                k = bisect.bisect_right(self.ins, off) - 1
                it = res.items[k] if k >= 0 else None
                ok = it is not None and it.start <= off < max(it.end, it.start + 1)
            else:
                k = bisect.bisect_right(self.outs, off) - 1
                it = res.items[self.by_out[k]] if k >= 0 else None
                ok = it is not None and it.out_start <= off < max(it.out_end, it.out_start + 1)
            return it.orig if ok else None

        def _popup(self, i, e):
            val = self._word_at(i, e)
            m = tk.Menu(self, tearoff=0)
            has_sel = bool(self.texts[i].tag_ranges("sel"))
            m.add_command(label="📋 Copia la selezione", state="normal" if has_sel else "disabled",
                          command=lambda t=self.texts[i]: t.event_generate("<<Copy>>"))
            m.add_separator()
            short = (val if val and len(val) <= 40 else (val[:37] + "…" if val else None))
            for kind, lab in (("ignore", "🛡 Non sostituire mai"), ("custom", "➕ Sostituisci sempre")):
                m.add_command(label=f"{lab} «{short}»" if short else lab + " questo",
                              state="normal" if val else "disabled",
                              command=lambda k=kind, v=val: self._add(k, v))
            try:
                m.tk_popup(e.x_root, e.y_root)
            finally:
                m.grab_release()
            return "break"

        def _add(self, kind, val, raw=False):
            vals = [v.strip() for v in [val] if v and v.strip() and "\n" not in v]
            if not vals:
                return
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._prof_data()[key], lines)
            if added:
                self._set_list(kind, txt)
                t = self.list_w[kind]
                t.delete("1.0", "end")
                t.insert("1.0", txt)
                self._schedule()
            self.status.set((f"Aggiunto a «{'Non toccare mai' if kind == 'ignore' else 'Sostituisci sempre'}» "
                             f"del profilo «{self.prof_name}»") if added else "Gia' presente nella lista")

        def _clear_line(self):
            for t in self.texts:
                t.tag_remove("focus", "1.0", "end")
                t.tag_remove("focusline", "1.0", "end")

        def _focus_k(self, k):
            """Evidenzia nei due pannelli la sostituzione k e ne mostra «originale → falso» nello stato."""
            res, a = self.result, self.app
            it = res.items[k]
            self._cur = k
            self._clear_line()
            p0 = a._tk_index(self.starts[0], it.start), a._tk_index(self.starts[0], it.end)
            p1 = a._tk_index(self.starts[1], it.out_start), a._tk_index(self.starts[1], it.out_end)
            self.orig.tag_add("focus", *p0)
            self.out.tag_add("focus", *p1)
            self.orig.see(p0[0])
            self.out.see(p1[0])
            short = lambda v: v if len(v) <= 60 else v[:57] + "…"
            self.status.set(f"{k + 1}/{len(res.items)}  «{short(it.orig)}» → «{short(it.fake)}»   "
                            "(F3 / Maiusc+F3: successivo / precedente)")

        def _step(self, d):
            res = self.result
            if res is None or not res.items:
                return "break"
            n, cur = len(res.items), getattr(self, "_cur", None)
            if cur is None:
                try:
                    ln, col = (int(x) for x in self.orig.index("insert").split("."))
                    off = self.starts[0][min(ln, len(self.starts[0])) - 1] + col
                except (tk.TclError, IndexError):
                    off = 0
                p = bisect.bisect_left(self.ins, off)
                k = p % n if d > 0 else (p - 1) % n
            else:
                k = (cur + d) % n
            self._focus_k(k)
            return "break"

        def _click(self, i):
            """Clic su una riga: evidenzia la riga corrispondente nell'altro pannello."""
            src, dst = self.texts[i], self.texts[1 - i]
            if src.tag_ranges("sel"):
                return                       # sta selezionando del testo: non intervengo
            try:
                ln, col = (int(x) for x in src.index("insert").split("."))
            except tk.TclError:
                return
            res = self.result
            if res is not None and res.items:
                off = self.starts[i][min(ln, len(self.starts[i])) - 1] + col
                if i == 0:
                    k = bisect.bisect_right(self.ins, off) - 1
                    it = res.items[k] if k >= 0 else None
                    hit = it is not None and it.start <= off < max(it.end, it.start + 1)
                else:
                    k = bisect.bisect_right(self.outs, off) - 1
                    it = res.items[self.by_out[k]] if k >= 0 else None
                    hit = it is not None and it.out_start <= off < max(it.out_end, it.out_start + 1)
                if hit:
                    self._focus_k(k if i == 0 else self.by_out[k])
                    return
            self._clear_line()                   # clic fuori da un dato: toglie l'indicatore
            if self.app.line_focus.get():        # opzione «Evidenzia la riga» (colore tenue, selezionabile)
                for t in self.texts:
                    t.tag_add("focusline", f"{ln}.0", f"{ln}.end")
                dst.see(f"{ln}.0")

        # -- impostazioni
        def _cfg(self):
            c = {k: v.get() for k, v in self.vars.items()}
            for k, v in self.combos.items():
                for val, lab in PCAP_CHOICES[k]:
                    if lab == v.get():
                        c[k] = val
            dflt = pcap_rules({}, self._prof_data()["options"])
            c["rules"] = {k: v.get() for k, v in self.rule_vars.items() if v.get() != dflt.get(k)}
            return sanitize_pcap(c)

        def _push(self):
            if self._loading:
                return
            self._store("pcap", self._cfg())
            if self.path and self.loaded is None and not self._loading_card:
                self._card_idle()                # il riepilogo (motore, Zeek, dettaglio) segue le impostazioni
            if self.loaded is not None:          # ricalcolo dal testo gia' letto, senza toccare il file
                if self._after is not None:
                    self.after_cancel(self._after)
                self._after = self.after(250, self._auto)

        def _auto(self):
            self._after = None
            if self.app.busy:
                self._after = self.after(400, self._auto)
                return
            if self._small():
                self.regenerate()
            else:
                self.status.set("Impostazioni cambiate: premi «Rigenera» (file grande).")

        def _small(self):
            return self.loaded is not None and self.loaded.an.pkts <= PCAP_AUTO_PKTS

        def _ts_changed(self):
            self.app.tshark_path = self.ts_var.get().strip()
            exe = find_tshark(self.app.tshark_path)
            self.ts_lbl.configure(text=(f"Trovato: {exe}" if exe else
                                        "Non trovato: uso il lettore interno (funziona lo stesso, con meno dettagli)."))

        def detect_zeek(self, refresh=False):
            """Controlla in un thread (docker/wsl possono impiegare qualche secondo)."""
            self.zk_lbl.configure(text="Controllo Zeek (locale, WSL, Docker)…")

            def work():
                try:
                    txt = zeek_status_text(self.pc_zeek_mode(), refresh)
                    can = zeek_probe()["docker"].get("can_pull", False)
                except Exception as e:                      # mai bloccare la GUI per un controllo
                    txt, can = f"Controllo non riuscito: {e}", False
                try:
                    self.after(0, lambda: self._zeek_shown(txt, can))
                except (tk.TclError, RuntimeError):
                    pass
            threading.Thread(target=work, daemon=True).start()

        def pc_zeek_mode(self):
            v = self.combos["zeek"].get()
            return next((val for val, lab in PCAP_CHOICES["zeek"] if lab == v), "off")

        def _zeek_shown(self, txt, can_pull):
            try:
                self.zk_lbl.configure(text=txt)
                self.zk_pull.configure(state="normal" if can_pull else "disabled")
            except tk.TclError:
                pass

        def pull_zeek(self):
            if not messagebox.askyesno("Zeek in Docker", f"Scaricare l'immagine {ZEEK_IMAGE}?\n"
                                       "Sono circa 1 GB, una volta sola. Serve connessione a Internet.", parent=self):
                return

            def done(val, err):
                if err is not None:
                    self.status.set("Download annullato." if isinstance(err, Cancelled) else f"Errore: {err}")
                else:
                    self.status.set(val[1])
                self.detect_zeek(True)
            self.app._run_task("Scarico l'immagine di Zeek", lambda prog, cancel: zeek_pull_image(cancel, prog), done,
                               True)

        def browse_ts(self):
            p = filedialog.askopenfilename(title="Percorso di tshark", parent=self)
            if p:
                self.ts_var.set(p)

        def detect_ts(self):
            self.ts_var.set("")
            self._ts_changed()

        # -- azioni
        def open_pcap(self):
            p = filedialog.askopenfilename(
                parent=self, title="Apri cattura",
                filetypes=[("Catture", "*.pcap *.pcapng *.cap"), ("Tutti i file", "*.*")])
            if p:
                self.path = p
                self.loaded = None
                self.result = None
                self.file_lbl.configure(text=os.path.basename(p))
                for t in self.texts:
                    t.delete("1.0", "end")
                self._card_idle()
                self.status.set("Pronto: controlla le impostazioni e premi «Avvia».")

        def regenerate(self, reload=False):
            app = self.app
            if not self.path:
                self.open_pcap()
                return
            if app.busy:
                self.status.set("Un'altra elaborazione e' in corso.")
                return
            cfg, path = self._cfg(), self.path
            opts, custom, ignore, reset = self._params()
            exe = find_tshark(app.tshark_path)
            engine = app.engine
            cached = (not reload and self.loaded is not None and self.loaded.key == pcap_key(path, cfg, exe))
            if not cached and not app.ensure_session_password(self):
                self.status.set("Annullato: serve la password per cifrare la sessione (o disattiva la cifratura).")
                return
            if reset and not cached:
                engine.reset()
            if cached and self._small():          # pcap medio-piccolo: rigenero subito dal testo letto
                try:
                    res = pcap_render(engine, self.loaded, path, cfg, opts, custom, ignore)
                except Exception as e:
                    self._done(None, e)
                    return
                self._done(res, None)
                return

            def func(progress, cancel):
                def prog(f):
                    self._pfrac = f
                    progress(f)

                def phase(t):
                    self._pphase = t
                loaded = self.loaded if cached else pcap_load(path, cfg, cancel, lambda f: prog(f * 0.9), exe, phase)
                phase("Anonimizzazione e costruzione del report")
                return loaded, pcap_render(engine, loaded, path, cfg, opts, custom, ignore, cancel,
                                           lambda f: prog(0.9 + 0.1 * f))
            self._card_running("Analizzo il pcap" if not cached else "Rigenero il report")
            app._run_task("Analizzo il pcap" if not cached else "Rigenero il report", func,
                          self._done_task, determinate=True)

        def _done_task(self, val, err):
            if err is not None:
                self._done(None, err)
                if self.loaded is None:
                    self._card_idle()               # annullato o in errore: si puo' riprovare con «Avvia»
                else:
                    self._card_hide()
                return
            self._card_hide()
            fresh = self.loaded is not val[0]
            self.loaded = val[0]
            self._done(val[1], None)
            if fresh:                      # appena letto dal file: la mappatura va conservata
                msg = self.app.autosave_session("pcap", self.path or "")
                if msg:
                    self.status.set(self.status.get() + "  ·  " + msg)

        def _done(self, res, err):
            if err is not None:
                if isinstance(err, Cancelled):
                    self.status.set("Annullato.")
                elif isinstance(err, PcapError):
                    self.status.set(f"File non valido: {err}")
                    messagebox.showerror("PCAP", str(err), parent=self)
                else:
                    self.status.set("Errore durante l'analisi.")
                    messagebox.showerror("Errore", f"{type(err).__name__}: {err}", parent=self)
                return
            self.result = res
            for t, body in ((self.orig, res.original), (self.out, res.text)):
                t.delete("1.0", "end")
                t.insert("1.0", body)
            self._highlight(res)
            self._show_cov(res)
            self.app._refresh_map()
            n = sum(res.counts.values())
            kb = len(res.text.encode("utf-8")) / 1024
            size = f"{kb / 1024:.1f} MB" if kb >= 1024 else f"{kb:.0f} KB"
            tok = len(res.text) // 4
            warn = ("  ⚠ troppo lungo per molte AI: usa un livello di dettaglio piu' basso"
                    if tok > 150000 else "")
            self.status.set(f"{res.analyzer.pkts:,} pacchetti analizzati, {n:,} dati sostituiti · report {size} "
                            f"(~{tok // 1000}k token){warn}." + "".join("  · " + x for x in res.notes))

        def _highlight(self, res):
            app = self.app
            self._cur = None
            self.starts = [app._line_starts(res.original), app._line_starts(res.text)]
            self.ins = [it.start for it in res.items]
            self.outs = sorted(it.out_start for it in res.items)
            self.by_out = sorted(range(len(res.items)), key=lambda k: res.items[k].out_start)
            for t in self.texts:
                for g in GROUP_COLOR:
                    t.tag_remove(g, "1.0", "end")
                t.tag_remove("focus", "1.0", "end")
            idx = ({}, {})
            for it in res.items:
                g = GROUP.get(it.cat, "code")
                idx[0].setdefault(g, []).extend((app._tk_index(self.starts[0], it.start),
                                                 app._tk_index(self.starts[0], it.end)))
                idx[1].setdefault(g, []).extend((app._tk_index(self.starts[1], it.out_start),
                                                 app._tk_index(self.starts[1], it.out_end)))
            for t, d in zip(self.texts, idx):
                for g, ix in d.items():
                    t.tag_add(g, *ix)

        def _text(self):
            return self.out.get("1.0", "end-1c")

        def _guarded(self, action, label):
            """Come nella finestra principale: verifica finale del report prima di copiare/salvare, se attiva."""
            if self.app.verify_on.get() and self.result is not None and self._text().strip():
                self.verify(action, label)
            else:
                action()

        def copy(self):
            self._guarded(self._copy_now, "Copia comunque")

        def _copy_now(self):
            t = self._text()
            if t.strip():
                self.clipboard_clear()
                self.clipboard_append(t)
                self.status.set("Report copiato negli appunti.")

        def save(self):
            self._guarded(self._save_now, "Salva comunque")

        def _save_now(self):
            t = self._text()
            if not t.strip():
                return
            base = os.path.splitext(os.path.basename(self.path or "pcap"))[0]
            p = filedialog.asksaveasfilename(parent=self, defaultextension=".txt",
                                             initialfile=base + "_anonimizzato.txt",
                                             filetypes=[("Testo", "*.txt"), ("Tutti i file", "*.*")])
            if p:
                try:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(t)
                    self.status.set(f"Salvato: {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e), parent=self)

        # -- liste del profilo (usate da VerifyDialog / ReviewWindow, come nella finestra principale)
        @property
        def active(self):
            return self.prof_name

        def add_to_list(self, kind, values, quiet=False, raw=False):
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                return 0
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._prof_data()[key], lines)
            if added:
                self._set_list(kind, txt)
                t = self.list_w[kind]
                t.delete("1.0", "end")
                t.insert("1.0", txt)
                self._schedule()
            if not quiet:
                self.status.set(f"{added} valore/i aggiunti a «{'Non toccare mai' if kind == 'ignore' else 'Sostituisci sempre'}» "
                                f"del profilo «{self.prof_name}»" if added else "Gia' presente nella lista")
            return added

        # -- revisione prima/dopo (stessa finestra della principale)
        def open_review(self):
            res = self.result
            if res is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            if not res.items:
                messagebox.showinfo("Revisione", "Nessuna sostituzione effettuata.", parent=self)
                return
            ix = ChangeIndex()
            ix.add_chunk(res.original, res)
            ctx = {"in": TextLines(res.original), "out": TextLines(res.text), "ix": ix,
                   "title": "Revisione prima/dopo — report pcap"}
            w = getattr(self, "review_win", None)
            if w is not None:
                try:
                    w.destroy()
                except tk.TclError:
                    pass
            self.review_win = ReviewWindow(self, ctx, self.app._mono())

        # -- verifica finale del report (elenco sospetti, aggiunta alle liste, «Rianonimizza»)
        def verify(self, action=None, label="Procedi"):
            t = self._text()
            if not t.strip() or self.result is None:
                self.status.set("Niente da verificare: avvia prima l'analisi del pcap.")
                return
            opts, custom, ignore, _ = self._params()
            engine = self.app.engine
            if len(t) <= LARGE_TEXT:
                try:
                    r = engine.verify(text_blocks(t), opts, custom, ignore)
                except Exception as e:
                    self._verify_done(None, e, action, label)
                    return
                self._verify_done(r, None, action, label)
                return
            q, ev = queue.Queue(), threading.Event()
            self.status.set("Verifico il report…")

            def work():
                try:
                    q.put(("done", engine.verify(text_blocks(t), opts, custom, ignore,
                                                 progress=lambda f: q.put(("p", f)), cancel=ev)))
                except BaseException as e:
                    q.put(("err", e))
            threading.Thread(target=work, daemon=True).start()

            def poll():
                done = None
                try:
                    while True:
                        k, v = q.get_nowait()
                        if k == "p":
                            self.status.set(f"Verifico il report… {v * 100:.0f}%")
                        else:
                            done = (k, v)
                except queue.Empty:
                    pass
                if done is None:
                    self.after(120, poll)
                else:
                    self._verify_done(done[1] if done[0] == "done" else None,
                                      done[1] if done[0] == "err" else None, action, label)
            self.after(120, poll)

        def _verify_done(self, res, err, action, label):
            if err is not None:
                self.status.set(f"Verifica non riuscita ({type(err).__name__}): {err}")
                if action and messagebox.askyesno("Verifica", "La verifica non e' riuscita.\nProcedo comunque?",
                                                  parent=self):
                    action()
                return
            findings, trunc, notes = res
            if not findings:
                self.status.set("✔ Verifica: nessun dato sospetto nel report." + ("  " + " ".join(notes) if notes else ""))
                if action:
                    action()
                return
            dlg = VerifyDialog(self, findings, trunc, notes, action is not None, label)
            self.wait_window(dlg)
            if dlg.result == "proceed" and action:
                action()
            elif dlg.result == "rerun":
                self.regenerate()
            else:
                self.status.set(f"Verifica: {len(findings)} elementi sospetti nel report.")

        def ai_find(self):
            if self.result is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            self.app.ai_scan("find", self.result.original, lambda: self.regenerate(), self)

        def ai_review(self):
            if self.result is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            self.app.ai_scan("review", self._text(), lambda: self.regenerate(), self)

    # @module: gui_batch | GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)
    class BatchWindow(tk.Toplevel):
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("Anonimizza una cartella")
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1100, sw - 60)}x{min(820, sh - 110)}+30+30")
            self.minsize(800, 520)
            self.configure(bg=THEME["bg"])
            self.items, self.running, self.cancel_ev, self.q = [], False, None, None
            self.prof_name = app.active
            gradient_strip(self, 4).pack(fill="x")
            bot = ttk.Frame(self, padding=(12, 8))
            bot.pack(side="bottom", fill="x")        # impacchettata per prima: i pulsanti restano sempre visibili
            top = ttk.Frame(self, padding=(12, 10))
            top.pack(fill="x")
            top.columnconfigure(1, weight=1)
            self.src_var, self.dst_var = tk.StringVar(), tk.StringVar()
            self.auto_dst = True
            ttk.Label(top, text="Cartella da anonimizzare").grid(row=0, column=0, sticky="w")
            ttk.Entry(top, textvariable=self.src_var).grid(row=0, column=1, sticky="ew", padx=6, pady=2)
            ttk.Button(top, text="Sfoglia…", command=self.pick_src).grid(row=0, column=2)
            ttk.Label(top, text="Cartella di output").grid(row=1, column=0, sticky="w")
            de = ttk.Entry(top, textvariable=self.dst_var)
            de.grid(row=1, column=1, sticky="ew", padx=6, pady=2)
            de.bind("<KeyRelease>", lambda ev: (setattr(self, "auto_dst", False), self._rescan_later()))
            ttk.Button(top, text="Sfoglia…", command=self.pick_dst).grid(row=1, column=2)
            pr = ttk.Frame(self, padding=(12, 6, 12, 0))
            pr.pack(fill="x")
            ttk.Label(pr, text="Profilo di regole:").pack(side="left")
            self.prof_var = tk.StringVar(value=self.prof_name)
            self.prof_box = ttk.Combobox(pr, state="readonly", textvariable=self.prof_var, width=26,
                                         values=list(app.profiles))
            self.prof_box.pack(side="left", padx=6)
            self.prof_box.bind("<<ComboboxSelected>>", lambda ev: self._on_profile())
            ttk.Label(pr, style="Muted.TLabel", text="le modifiche si salvano subito nel profilo").pack(side="left", padx=6)
            self._loading = False
            nb = ttk.Notebook(self)
            nb.pack(fill="x", padx=12, pady=(4, 0))
            op, tab_r, tab_w, tab_p = (ttk.Frame(nb, padding=8) for _ in range(4))
            nb.add(op, text="File e output")
            nb.add(tab_r, text="Regole del profilo")
            nb.add(tab_w, text="Parole")
            nb.add(tab_p, text="PCAP")
            self.rec = tk.BooleanVar(value=True)
            self.pcap = tk.BooleanVar(value=True)
            self.over = tk.BooleanVar(value=False)
            self.ver = tk.BooleanVar(value=False)
            self.summ = tk.BooleanVar(value=True)
            r1 = ttk.Frame(op)
            r1.pack(fill="x")
            r1b = ttk.Frame(op)
            r1b.pack(fill="x", pady=(4, 0))
            for row, var, txt in ((r1, self.rec, "Includi le sottocartelle"),
                                  (r1, self.pcap, "Includi i pcap/pcapng (report testuale .txt)"),
                                  (r1, self.over, "Sovrascrivi i file già presenti"),
                                  (r1b, self.ver, "Verifica ogni file prodotto (più lento)"),
                                  (r1b, self.summ, "Scrivi il riepilogo (senza dati originali)")):
                cb = ttk.Checkbutton(row, text=txt, variable=var, command=self._rescan_later)
                cb.pack(side="left", padx=(0, 12))
            r2 = ttk.Frame(op)
            r2.pack(fill="x", pady=(6, 0))
            ttk.Label(r2, text="Solo queste estensioni (vuoto = tutti i file di testo):").pack(side="left")
            self.ext_var = tk.StringVar()
            e = ttk.Entry(r2, textvariable=self.ext_var, width=26)
            e.pack(side="left", padx=6)
            e.bind("<KeyRelease>", lambda ev: self._rescan_later())
            ttk.Label(r2, text="es.  .txt .log .csv .sql", style="Muted.TLabel").pack(side="left")
            self._build_rules_tab(tab_r)
            self._build_words_tab(tab_w)
            self._build_pcap_tab(tab_p)
            self._load_profile()
            self.scan_lbl = ttk.Label(self, text="Scegli la cartella da anonimizzare.", style="Muted.TLabel")
            self.scan_lbl.pack(anchor="w", padx=14, pady=(8, 2))
            mid = ttk.Frame(self)
            mid.pack(fill="both", expand=True, padx=12)
            cols = ("tipo", "dim", "stato", "sost", "cov")
            self.tree = ttk.Treeview(mid, columns=cols, show="tree headings", selectmode="browse",
                                     height=4)
            self.tree.heading("#0", text="File")
            for c, t, w in (("tipo", "Tipo", 70), ("dim", "Dimensione", 90), ("stato", "Stato", 230),
                            ("sost", "Sostituzioni", 110), ("cov", "Copertura pcap", 190)):
                self.tree.heading(c, text=t)
                self.tree.column(c, width=w, anchor="w" if c in ("tipo", "stato", "cov") else "e",
                                 stretch=(c == "stato"))
            self.tree.column("#0", width=420, stretch=True)
            ys = ttk.Scrollbar(mid, command=self.tree.yview)
            self.tree.configure(yscrollcommand=ys.set)
            ys.pack(side="right", fill="y")
            self.tree.pack(fill="both", expand=True)
            self.row_info = {}
            self.tree.bind("<<TreeviewSelect>>", lambda e: self._show_detail())
            self.tree.tag_configure("ok", foreground="#1b7f4b")
            self.tree.tag_configure("err", foreground="#c0392b")
            self.tree.tag_configure("skip", foreground="#7f8c9a")
            self.tree.tag_configure("run", background="#fff3c4")
            self.prog = ttk.Progressbar(bot, mode="determinate", maximum=100)
            self.prog.pack(fill="x")
            self.info = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.info, anchor="w").pack(fill="x", pady=(4, 0))
            self.eta = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.eta, anchor="w", style="Muted.TLabel").pack(fill="x")
            self.detail = tk.StringVar(value="Seleziona un file per vedere i dettagli (per i pcap: quanto del file "
                                             "originale è nel report).")
            dl = ttk.Label(bot, textvariable=self.detail, anchor="w", justify="left", wraplength=1000)
            dl.pack(fill="x", pady=(4, 0))
            bot.bind("<Configure>", lambda e: dl.configure(wraplength=max(300, e.width - 30)))
            btns = ttk.Frame(bot)
            btns.pack(fill="x", pady=(6, 0))
            self.go_btn = tip(ttk.Button(btns, text="▶ Avvia", style="Accent.TButton", command=self.start),
                              "Anonimizza tutti i file elencati nella cartella di output.")
            self.go_btn.pack(side="left")
            self.cancel_btn = ttk.Button(btns, text="Annulla", command=self.cancel, state="disabled")
            self.cancel_btn.pack(side="left", padx=6)
            ttk.Separator(btns, orient="vertical").pack(side="left", fill="y", padx=6)
            self.chk_btn = ttk.Menubutton(btns, text="🔍 Controlla i risultati ▾", state="disabled")
            cm = tk.Menu(self.chk_btn, tearoff=0)
            cm.add_command(label="Verifica il file selezionato", command=self.verify_selected)
            cm.add_command(label="Verifica TUTTI i file prodotti (anche i pcap)", command=self.verify_all)
            cm.add_separator()
            cm.add_command(label="Apri il file selezionato", command=self.open_selected)
            self.chk_btn["menu"] = cm
            tip(self.chk_btn, "Cerca dati sensibili rimasti nei file prodotti. Doppio clic su un file = verifica.")
            self.chk_btn.pack(side="left")
            self.open_btn = ttk.Button(btns, text="📂 Apri output", command=self.open_out, state="disabled")
            self.open_btn.pack(side="left", padx=6)
            mb = ttk.Menubutton(btns, text="⋯ Altro ▾")
            om = tk.Menu(mb, tearoff=0)
            om.add_command(label="Sessioni salvate…", command=app.open_sessions)
            om.add_command(label="Ripristina una risposta dell'IA…", command=app.open_restore)
            om.add_separator()
            om.add_checkbutton(label="Salva la sessione al termine", variable=app.sess_auto)
            mb["menu"] = om
            mb.pack(side="left")
            self.tree.bind("<Double-1>", lambda e: self.verify_selected())
            self.protocol("WM_DELETE_WINDOW", self._close)
            self._after = None
            self.bind("<FocusIn>", lambda ev: self._focus_sync(ev))

        # -- profilo: regole, parole e impostazioni PCAP modificabili da qui
        def _pdata(self):
            app = self.app
            return app.current_settings() if self.prof_name == app.active else sanitize_profile(
                app.profiles.get(self.prof_name))

        def _store(self, key, value):
            """Scrive una chiave nel profilo scelto (anche nei widget della finestra principale se e' attivo)."""
            app = self.app
            prof = app.profiles.get(self.prof_name)
            if prof is None:
                return
            prof[key] = value
            if self.prof_name == app.active:
                if key == "options":
                    for k, v in value.items():
                        if k in app.vars and app.vars[k].get() != v:
                            app.vars[k].set(v)
                elif key == "pcap":
                    app.pcap_cfg = dict(value)
            app._write_config()
            app._update_dirty_label()

        def _on_profile(self):
            name = self.prof_var.get()
            if name in self.app.profiles and name != self.prof_name:
                self.prof_name = name
                self._load_profile()

        def _build_rules_tab(self, parent):
            ttk.Label(parent, style="Muted.TLabel", text="Regole di rilevamento per i file di testo del profilo "
                      "(per le regole numeriche/date avanzate usa la finestra principale).").pack(anchor="w")
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], height=120)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            self.opt_vars = {}
            for i, (k, lab, _dv) in enumerate(OPTIONS):
                v = tk.BooleanVar(value=False)
                v.trace_add("write", lambda *_a, k=k: self._opt_changed(k))
                self.opt_vars[k] = v
                ttk.Checkbutton(inner, text=lab, variable=v).grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 16))
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))

        def _opt_changed(self, k):
            if self._loading:
                return
            o = dict(self._pdata()["options"])
            o[k] = self.opt_vars[k].get()
            self._store("options", o)

        def _build_words_tab(self, parent):
            self.list_w = {}
            for col, (kind, title) in enumerate((("custom", "Parole da sostituire SEMPRE  (word: / name: / id: / regex:)"),
                                                 ("ignore", "Valori da NON toccare MAI"))):
                lf = ttk.LabelFrame(parent, text=title, padding=4)
                lf.grid(row=0, column=col, sticky="nsew", padx=(0, 8))
                parent.columnconfigure(col, weight=1)
                t = tk.Text(lf, height=4, width=30, font=self.app._mono(), wrap="none")
                t.pack(fill="both", expand=True)
                t.bind("<KeyRelease>", lambda e, k=kind: self._list_edited(k))
                self.list_w[kind] = t

        def _list_key(self, kind):
            return "ignore_values" if kind == "ignore" else "custom_terms"

        def _list_edited(self, kind):
            if self._loading:
                return
            txt = self.list_w[kind].get("1.0", "end-1c")
            if txt == self._pdata()[self._list_key(kind)]:
                return
            app = self.app
            if self.prof_name == app.active:
                w = app.ignore if kind == "ignore" else app.custom
                w.delete("1.0", "end")
                w.insert("1.0", txt)
                app._commit_lists()
            else:
                self._store(self._list_key(kind), txt)

        def _build_pcap_tab(self, parent):
            self.pc_vars, self.pc_combos = {}, {}
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], height=110)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))
            for i, (k, lab) in enumerate((("engine", "Motore"), ("zeek", "Zeek (analisi aggiuntiva)"),
                                          ("detail", "Livello di dettaglio"), ("time", "Tempi"),
                                          ("unknown", "Contenuti non riconosciuti"))):
                fr = ttk.Frame(inner)
                fr.grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 16), pady=(0, 4))
                ttk.Label(fr, text=lab).pack(anchor="w")
                v = tk.StringVar()
                cb = ttk.Combobox(fr, state="readonly", textvariable=v, width=34,
                                  values=[x[1] for x in PCAP_CHOICES[k]])
                cb.pack(anchor="w")
                cb.bind("<<ComboboxSelected>>", lambda e: self._pcap_changed())
                self.pc_combos[k] = v
            for i, (k, lab) in enumerate(PCAP_FIELD_LABELS):
                v = tk.BooleanVar(value=False)
                v.trace_add("write", lambda *_a: self._pcap_changed())
                self.pc_vars[k] = v
                ttk.Checkbutton(inner, text=lab.strip(), variable=v).grid(row=3 + i // 2, column=i % 2, sticky="w",
                                                                         padx=(0, 16))
            ttk.Button(inner, text="Regole e liste avanzate PCAP…", command=self._open_pcap_win).grid(
                row=3 + (len(PCAP_FIELD_LABELS) + 1) // 2, column=0, sticky="w", pady=6)
            ttk.Label(inner, style="Muted.TLabel", wraplength=420, justify="left", text=(
                "«Molto dettagliato» produce report molto lunghi. Dopo l'elaborazione la colonna «Copertura pcap» "
                "dice quanto del file originale è nel report.")).grid(row=3 + (len(PCAP_FIELD_LABELS) + 1) // 2,
                                                                       column=0, columnspan=2, sticky="w")

        def _open_pcap_win(self):
            self.app.open_pcap()
            w = self.app.pcap_win
            if w is not None:
                w.prof_var.set(self.prof_name)
                w._on_profile()

        def _pcap_changed(self):
            if self._loading:
                return
            c = dict(self._pdata()["pcap"])
            c.update({k: v.get() for k, v in self.pc_vars.items()})
            for k, v in self.pc_combos.items():
                for val, lab in PCAP_CHOICES[k]:
                    if lab == v.get():
                        c[k] = val
            self._store("pcap", sanitize_pcap(c))

        def _load_profile(self):
            d = self._pdata()
            pc = sanitize_pcap(d.get("pcap"))
            self._loading = True
            try:
                for k, v in self.opt_vars.items():
                    v.set(bool(d["options"].get(k, DEFAULT_OPTS.get(k, False))))
                for kind, t in self.list_w.items():
                    t.delete("1.0", "end")
                    t.insert("1.0", d[self._list_key(kind)])
                for k, v in self.pc_vars.items():
                    v.set(pc[k])
                for k, v in self.pc_combos.items():
                    v.set(dict(PCAP_CHOICES[k])[pc[k]])
            finally:
                self._loading = False

        # -- scelta cartelle e scansione
        def pick_src(self):
            d = filedialog.askdirectory(parent=self, title="Cartella da anonimizzare")
            if d:
                self.src_var.set(d)
                if self.auto_dst or not self.dst_var.get():
                    self.dst_var.set(os.path.normpath(d) + "_anonimizzato")
                    self.auto_dst = True
                self._scan()

        def pick_dst(self):
            d = filedialog.askdirectory(parent=self, title="Cartella di output")
            if d:
                self.dst_var.set(d)
                self.auto_dst = False
                self._scan()

        def _focus_sync(self, ev):
            if ev.widget is self:
                self.prof_box.configure(values=list(self.app.profiles))
                if self.prof_name not in self.app.profiles:
                    self.prof_name = self.app.active
                    self.prof_var.set(self.prof_name)
                if not self.running:
                    self._load_profile()

        def _rescan_later(self):
            if self.running:
                return
            if self._after is not None:
                self.after_cancel(self._after)
            self._after = self.after(400, self._scan)

        def _scan(self):
            self._after = None
            src, dst = self.src_var.get().strip(), self.dst_var.get().strip()
            self.tree.delete(*self.tree.get_children())
            self.items = []
            if not src or not os.path.isdir(src):
                self.scan_lbl.configure(text="Scegli la cartella da anonimizzare.")
                return
            self.config(cursor="watch")
            self.update_idletasks()
            try:
                self.items = batch_scan(src, dst or src + "_anonimizzato", self.rec.get(), self.ext_var.get(),
                                        self.pcap.get())
            finally:
                self.config(cursor="")
            self.rows = {}
            for i, it in enumerate(self.items):
                kind = {"text": "testo", "pcap": "pcap", "binary": "binario"}[it.kind]
                self.rows[i] = self.tree.insert("", "end", text=it.rel,
                                                values=(kind, fmt_size(it.size),
                                                        "da saltare (binario)" if it.kind == "binary" else "in attesa",
                                                        "", ""), tags=("skip",) if it.kind == "binary" else ())
            todo = [it for it in self.items if it.kind != "binary"]
            nb = len(self.items) - len(todo)
            tot = sum(it.size for it in todo)
            self.scan_lbl.configure(text=f"{len(todo)} file da elaborare ({fmt_size(tot)})"
                                    + (f" · {nb} binari saltati" if nb else "")
                                    + (f" · {sum(1 for it in todo if it.kind == 'pcap')} pcap" if any(
                                        it.kind == "pcap" for it in todo) else ""))

        # -- esecuzione
        def _params(self):
            d = self._pdata()
            opts = dict(d["options"])
            opts["num"] = dict(d["number_options"])
            return opts, d["custom_terms"], d["ignore_values"], d["pcap"]

        def start(self):
            app = self.app
            src, dst = self.src_var.get().strip(), self.dst_var.get().strip()
            if self.running:
                return
            if app.busy:
                self.info.set("Un'altra elaborazione è in corso nella finestra principale.")
                return
            if not src or not os.path.isdir(src):
                messagebox.showerror("Cartella", "Scegli una cartella di origine valida.", parent=self)
                return
            if not dst:
                messagebox.showerror("Cartella", "Scegli la cartella di output.", parent=self)
                return
            a, b = os.path.abspath(src), os.path.abspath(dst)
            if a == b:
                messagebox.showerror("Cartella", "L'output deve essere diverso dalla cartella di origine.",
                                     parent=self)
                return
            self._scan()
            todo = [it for it in self.items if it.kind != "binary"]
            if not todo:
                messagebox.showinfo("Cartella", "Nessun file da elaborare.", parent=self)
                return
            opts, custom, ignore, pcap_cfg = self._params()
            reset = not app.persist.get()
            if not app.ensure_session_password(self):
                self.info.set("Annullato: serve la password per cifrare la sessione (o disattiva la cifratura).")
                return
            exe = find_tshark(app.tshark_path)
            self.cancel_ev, self.q = threading.Event(), queue.Queue()
            self.running, app.busy = True, True
            self.go_btn.configure(state="disabled")
            self.cancel_btn.configure(state="normal")
            self.open_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            self.verify_res = {}
            self.t0 = time.time()
            self.total = sum(max(1, it.size) for it in todo)
            self.meter = EtaMeter(self.total)
            self.todo_idx = {id(it): k for k, it in enumerate(self.items)}
            self.results, self.skipped_bin = [], [it for it in self.items if it.kind == "binary"]
            self.row_info.clear()
            ev, q, engine, items, over, ver = self.cancel_ev, self.q, app.engine, self.items, self.over.get(), self.ver.get()

            def work():
                try:
                    res = batch_run(engine, items, dst, opts, custom, ignore, reset, pcap_cfg, exe, over, ver, ev,
                                    lambda *a: q.put(a))
                    q.put(("finished", res, None))
                except BaseException as e:           # incluso Cancelled
                    q.put(("finished", None, e))
            threading.Thread(target=work, daemon=True).start()
            self._poll()

        def cancel(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
                self.info.set("Annullamento in corso…")

        def _poll(self):
            last_bytes, fin = None, None
            try:
                while True:
                    m = self.q.get_nowait()
                    if m[0] == "bytes":
                        last_bytes = m
                    elif m[0] == "file":
                        _, i, it = m
                        self.cur = it
                        k = self.items.index(it)
                        self.tree.item(self.rows[k], tags=("run",))
                        self.tree.set(self.rows[k], "stato", "in corso…")
                        self.tree.see(self.rows[k])
                        self.info.set(f"File {i + 1} di {self.nfiles()}: {it.rel}")
                    elif m[0] == "end":
                        _, i, status, inf = m
                        k = self.items.index(self.cur)
                        n = sum(inf["counts"].values())
                        txt = {"ok": "completato", "saltato": "saltato", "errore": "ERRORE", "annullato": "annullato"}[status]
                        if inf.get("note"):
                            txt += f" ({inf['note']})"[:120]
                        if inf.get("suspects"):
                            txt += f" · {inf['suspects']} sospetti"
                        self.tree.item(self.rows[k], tags=({"ok": "ok", "errore": "err"}.get(status, "skip"),))
                        self.tree.set(self.rows[k], "stato", txt)
                        self.tree.set(self.rows[k], "sost", f"{n:,}" if status == "ok" else "")
                        if inf.get("cov"):
                            self.tree.set(self.rows[k], "cov", inf["cov"])
                        self.row_info[self.rows[k]] = inf
                        self.results.append((self.cur, status, inf))
                    elif m[0] == "finished":
                        fin = m
            except queue.Empty:
                pass
            if last_bytes is not None:
                _, done, total = last_bytes
                self.prog.configure(value=100.0 * done / max(1, total))
                el, eta, rate = self.meter.update(done)
                self.eta.set(f"Trascorso {fmt_dur(el)}  ·  residuo ~{fmt_dur(eta) if eta is not None else 'calcolo…'}"
                             f"  ·  {fmt_size(rate)}/s  ·  {100.0 * done / max(1, total):.0f}%")
            if fin is None:
                self.after(150, self._poll)
                return
            self._finish(fin[1], fin[2])

        def _show_detail(self):
            sel = self.tree.selection()
            if not sel:
                return
            inf = self.row_info.get(sel[0])
            if not inf:
                self.detail.set("Nessun dettaglio ancora per questo file.")
                return
            if inf.get("cov_lines"):
                pk, by, out = inf["cov_size"]
                self.detail.set(f"Capture: {pk:,} pacchetti, {fmt_size(by)}  →  report {fmt_size(out)}.  Copertura: "
                                + " · ".join(inf["cov_lines"]) + (f"  [{inf['note']}]" if inf.get("note") else ""))
            else:
                self.detail.set(f"{sum(inf['counts'].values()):,} sostituzioni" + (f"  [{inf['note']}]"
                                                                                   if inf.get("note") else ""))

        def nfiles(self):
            return sum(1 for it in self.items if it.kind != "binary")

        # -- verifica / revisione dei file prodotti (testi e report pcap)
        @property
        def active(self):
            return self.prof_name

        def add_to_list(self, kind, values, quiet=False, raw=False):
            """Usata da VerifyDialog: aggiunge alle liste del profilo scelto in questa finestra."""
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                return 0
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._pdata()[key], lines)
            if added:
                self._store(key, txt)
                self._load_profile()
            return added

        def _out_of(self, iid):
            inf = self.row_info.get(iid) or {}
            out = inf.get("out")
            if inf and out and os.path.exists(out) and inf.get("counts") is not None and \
                    any(r[1] == "ok" and r[2] is inf for r in getattr(self, "results", [])):
                return out
            return None

        def verify_selected(self):
            if self.running:
                return
            sel = self.tree.selection()
            if not sel:
                self.info.set("Seleziona nell'elenco un file gia' elaborato.")
                return
            out = self._out_of(sel[0])
            if not out:
                self.info.set("Questo file non e' stato prodotto (saltato, errore o non ancora elaborato).")
                return
            cached = self.verify_res.get(sel[0]) if hasattr(self, "verify_res") else None
            if cached is not None:
                self._show_findings(sel[0], cached)
                return
            self._run_verify([sel[0]], open_after=sel[0])

        def verify_all(self):
            if self.running:
                return
            ids = [i for i in self.tree.get_children() if self._out_of(i)]
            if not ids:
                self.info.set("Nessun file prodotto da verificare: avvia prima l'anonimizzazione.")
                return
            self._run_verify(ids)

        def open_selected(self):
            sel = self.tree.selection()
            out = self._out_of(sel[0]) if sel else None
            if out:
                self._os_open(out)

        def _run_verify(self, ids, open_after=None):
            opts, custom, ignore, _ = self._params()
            if not hasattr(self, "verify_res"):
                self.verify_res = {}
            self.running = True
            self.go_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            q, ev, engine = queue.Queue(), threading.Event(), self.app.engine
            self.cancel_ev = ev
            self.cancel_btn.configure(state="normal")
            work = [(i, self._out_of(i)) for i in ids]

            def run():
                try:
                    for k, (iid, path) in enumerate(work):
                        q.put(("start", k, iid))
                        r = engine.verify(open_text_source(path)[0], opts, custom, ignore, cancel=ev)
                        q.put(("res", iid, r))
                    q.put(("done", None, None))
                except BaseException as e:
                    q.put(("done", e, None))
            threading.Thread(target=run, daemon=True).start()
            total = len(work)

            def poll():
                fin = None
                try:
                    while True:
                        m = q.get_nowait()
                        if m[0] == "start":
                            self.info.set(f"Verifico il file {m[1] + 1} di {total}: {self.tree.item(m[2], 'text')}…")
                            self.prog.configure(value=100.0 * m[1] / max(1, total))
                        elif m[0] == "res":
                            self.verify_res[m[1]] = m[2]
                            n = len(m[2][0])
                            base = self.tree.set(m[1], "stato").split(" · verifica")[0]
                            self.tree.set(m[1], "stato", base + (f" · verifica: {n} sospetti" if n else " · verifica: pulito"))
                            self.tree.item(m[1], tags=("err",) if n else ("ok",))
                        elif m[0] == "done":
                            fin = m
                except queue.Empty:
                    pass
                if fin is None:
                    self.after(150, poll)
                    return
                self.running = False
                self.go_btn.configure(state="normal")
                self.chk_btn.configure(state="normal")
                self.cancel_btn.configure(state="disabled")
                self.prog.configure(value=100)
                if isinstance(fin[1], Cancelled):
                    self.info.set("Verifica annullata.")
                    return
                if fin[1] is not None:
                    self.info.set(f"Verifica non riuscita: {type(fin[1]).__name__}: {fin[1]}")
                    return
                bad = [i for i in ids if i in self.verify_res and self.verify_res[i][0]]
                self.info.set(f"Verifica: {len(bad)} file su {total} con elementi sospetti — doppio clic su un file "
                              "per rivederli." if bad else f"✔ Verifica: nessun dato sospetto in {total} file.")
                if open_after and open_after in self.verify_res and self.verify_res[open_after][0]:
                    self._show_findings(open_after, self.verify_res[open_after])
            self.after(100, poll)

        def _show_findings(self, iid, res):
            findings, trunc, notes = res
            name = self.tree.item(iid, "text")
            if not findings:
                self.info.set(f"✔ {name}: nessun dato sospetto.")
                return
            dlg = VerifyDialog(self, findings, trunc, notes, False, "",
                               head=f"⚠ {len(findings)}{'+' if trunc else ''} elementi sospetti in «{name}»",
                               intro="Seleziona le righe e scegli cosa fare: le liste del profilo scelto in questa finestra "
                                     "vengono aggiornate. Poi «Rianonimizza» rifa' solo questo file.")
            self.wait_window(dlg)
            if dlg.result == "rerun":
                self._rerun_item(iid)

        def _rerun_item(self, iid):
            """Rianonimizza SOLO il file scelto (sovrascrivendo l'output) con le liste aggiornate, poi lo riverifica."""
            k = next((i for i, v in self.rows.items() if v == iid), None)
            if k is None or self.running:
                return
            it = self.items[k]
            opts, custom, ignore, pcap_cfg = self._params()
            exe = find_tshark(self.app.tshark_path)
            q, ev, engine, dst = queue.Queue(), threading.Event(), self.app.engine, self.dst_var.get().strip()
            self.running, self.cancel_ev = True, ev
            self.go_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            self.cancel_btn.configure(state="normal")
            self.info.set(f"Rianonimizzo «{it.rel}»…")
            self.verify_res.pop(iid, None)

            def run():
                try:
                    res = batch_run(engine, [it], dst, opts, custom, ignore, False, pcap_cfg, exe, True, False, ev,
                                    lambda *a: None)
                    q.put((res, None))
                except BaseException as e:
                    q.put((None, e))
            threading.Thread(target=run, daemon=True).start()

            def poll():
                try:
                    res, err = q.get_nowait()
                except queue.Empty:
                    self.after(200, poll)
                    return
                self.running = False
                self.go_btn.configure(state="normal")
                self.chk_btn.configure(state="normal")
                self.cancel_btn.configure(state="disabled")
                if err is not None or not res:
                    self.info.set(f"Rianonimizzazione non riuscita: {err}")
                    return
                _it, status, inf = res[0]
                self.row_info[iid] = inf
                self.results = [r for r in self.results if r[0] is not it] + [(it, status, inf)]
                self.tree.set(iid, "stato", "completato (rianonimizzato)" if status == "ok" else status)
                self.tree.set(iid, "sost", f"{sum(inf['counts'].values()):,}" if status == "ok" else "")
                self.verify_selected_after = iid
                self.tree.selection_set(iid)
                self._run_verify([iid], open_after=iid)
            self.after(200, poll)

        def _finish(self, res, err):
            app = self.app
            app.busy = False
            self.running = False
            self.go_btn.configure(state="normal")
            self.cancel_btn.configure(state="disabled")
            self.open_btn.configure(state="normal")
            self.chk_btn.configure(state="normal")
            self.verify_res = {}
            elapsed = time.time() - self.t0
            results = res if res is not None else self.results
            done_ok = sum(1 for _, st, _ in results if st == "ok")
            errs = sum(1 for _, st, _ in results if st == "errore")
            if isinstance(err, Cancelled):
                self.info.set(f"Annullato: {done_ok} file completati prima dell'interruzione.")
            elif err is not None:
                self.info.set(f"Errore: {type(err).__name__}: {err}")
                messagebox.showerror("Errore", f"{type(err).__name__}: {err}", parent=self)
            else:
                self.prog.configure(value=100)
                self.info.set(f"Completato: {done_ok} file anonimizzati" + (f", {errs} con errore" if errs else "")
                              + f" in {fmt_dur(elapsed)}.")
            self.eta.set(f"Output: {self.dst_var.get()}")
            if self.summ.get() and results:
                try:
                    os.makedirs(self.dst_var.get(), exist_ok=True)
                    with open(os.path.join(self.dst_var.get(), BATCH_SUMMARY), "w", encoding="utf-8") as fh:
                        fh.write(batch_summary_text(results, self.skipped_bin, elapsed, self.src_var.get(),
                                                    self.dst_var.get()))
                except OSError:
                    pass
            app._refresh_map()
            msg = ""
            if done_ok:
                msg = app.autosave_session("cartella", os.path.basename(self.src_var.get().rstrip("/\\")),
                                           self.dst_var.get() if os.path.isdir(self.dst_var.get()) else None)
            app.status.set("Cartella elaborata. " + (msg or "La mappatura e' in memoria: apri «Sessioni» per salvarla."))
            if msg:
                self.eta.set(f"Output: {self.dst_var.get()}  ·  {msg}")

        def open_out(self):
            self._os_open(self.dst_var.get())

        def _os_open(self, d):
            try:
                if sys.platform.startswith("win"):
                    os.startfile(d)
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", d])
                else:
                    subprocess.Popen(["xdg-open", d])
            except OSError:
                pass

        def _close(self):
            if self.running and not messagebox.askyesno("Cartella", "Elaborazione in corso: annullare e chiudere?",
                                                        parent=self):
                return
            if self.running:
                self.cancel()
            self.app.batch_win = None
            self.destroy()

    # @module: gui_app | GUI: finestra principale (classe App)


    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("Prompt Anonymizer — sostituisce i dati sensibili con dati falsi")
            self.geometry("1400x820")
            self.minsize(1000, 600)
            self.engine = Anonymizer()
            self.pcap_cfg = dict(PCAP_DEFAULTS)
            self.tshark_path = ""
            self.pcap_win = None
            self.batch_win = None
            self.vars = {k: tk.BooleanVar(value=d) for k, _, d in OPTIONS}
            self.persist = tk.BooleanVar(value=True)
            self.restore_numbers = tk.BooleanVar(value=True)
            self.verify_on = tk.BooleanVar(value=True)
            self.line_focus = tk.BooleanVar(value=False)    # clic fuori da un dato: evidenzia la riga (tenue)
            self.sess_auto = tk.BooleanVar(value=True)       # salva la sessione al termine di PCAP/cartelle
            self.sess_encrypt = tk.BooleanVar(value=False)
            self.session_pw = None                           # password in memoria (mai su disco)
            self.last_session = ""
            self.sessions_win = None
            self.restore_win = None
            self.num_decimals = tk.StringVar(value=dict(NUM_DECIMALS)[DEFAULT_NUM["decimals"]])
            self.num_mode = tk.StringVar(value=dict(NUM_MODES)[DEFAULT_NUM["mode"]])
            self.num_scale = tk.IntVar(value=DEFAULT_NUM["scale_pct"])
            self.num_min = tk.IntVar(value=DEFAULT_NUM["min_digits"])
            self.num_years = tk.BooleanVar(value=DEFAULT_NUM["skip_years"])
            self.spacy_warned = False
            apply_theme(self)
            self._build()
            self._init_profiles(load_config())
            self.bind("<Control-Return>", lambda e: self.anonymize())
            self.protocol("WM_DELETE_WINDOW", self.on_close)

        # -- costruzione UI --------------------------------------------------
        def _mono(self):
            return ("Consolas" if sys.platform.startswith("win") else
                    "Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono", 10)

        def _text(self, parent, **kw):
            t = ScrolledText(parent, wrap="word", font=self._mono(), undo=True, **kw)
            for g, c in GROUP_COLOR.items():
                t.tag_configure(g, background=c, foreground="black")
            # marcature manuali (create dopo: hanno priorita' sui colori dei gruppi)
            t.tag_configure("m_force", background="#ff9db0", foreground="black", underline=True)
            t.tag_configure("m_protect", background="#a8e8c4", foreground="black",
                            relief="solid", borderwidth=1)
            # indicatore del "corrispondente" (clic su un dato): sopra a tutto
            t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                            relief="solid", borderwidth=2)
            t.tag_configure("focusline", background="#fff3c4")      # riga cliccata (modo opzionale, tenue)
            try:
                t.tag_raise("sel")           # la selezione resta sempre visibile (anche sopra ai colori)
            except tk.TclError:
                pass
            return t

        def _build(self):
            gradient_strip(self, 4).pack(fill="x")
            bar = ttk.Frame(self, padding=(10, 8, 10, 2))
            bar.pack(fill="x")

            def group(title):
                g = ttk.LabelFrame(bar, text=title, padding=(6, 2))
                g.pack(side="left", padx=(0, 8))
                return g

            def menu_btn(parent, text, items, width=None):
                mb = ttk.Menubutton(parent, text=text + " ▾", **({"width": width} if width else {}))
                m = tk.Menu(mb, tearoff=0)
                for it in items:
                    if it is None:
                        m.add_separator()
                    elif len(it) == 3:
                        m.add_checkbutton(label=it[0], variable=it[1], command=it[2])
                    else:
                        m.add_command(label=it[0], command=it[1])
                mb["menu"] = m
                return mb

            g1 = group("① Testo")
            tip(menu_btn(g1, "📂 Carica", [
                ("Incolla dagli appunti e anonimizza", self.paste_and_run),
                ("Apri un file di testo nel riquadro…", self.open_file),
                ("Anonimizza un file (Word, Excel, PDF, log…)…", self.anonymize_file)]),
                "Porta il testo da proteggere: incolla dagli appunti o apri un file.").pack(side="left")
            ttk.Button(g1, text="Pulisci", command=self.clear).pack(side="left", padx=(4, 0))
            g2 = group("② Anonimizza")
            tip(ttk.Button(g2, text="▶ Anonimizza", style="Accent.TButton", command=self.anonymize),
                "Sostituisce i dati sensibili con dati finti coerenti (Ctrl+Invio).").pack(side="left")
            g3 = group("③ Usa il risultato")
            tip(ttk.Button(g3, text="📋 Copia", command=self.copy_out),
                "Copia il testo anonimizzato da incollare nella chat dell'IA.").pack(side="left")
            tip(ttk.Button(g3, text="💾 Salva…", command=self.save_out),
                "Salva il testo anonimizzato in un file.").pack(side="left", padx=(4, 0))
            g4 = group("Controlla")
            tip(menu_btn(g4, "🔍 Controlla", [
                ("Revisione manuale (evidenzia e correggi)", self.open_review),
                ("Verifica con le regole", self.verify_now),
                None,
                ("🤖 Cerca dati con IA locale", lambda: self.ai_scan("find")),
                ("🤖 Verifica risultato con IA locale", lambda: self.ai_scan("review")),
                ("⚙ Impostazioni IA locale…", self.open_llm_settings)]),
                "Controlli aggiuntivi: revisione a mano, verifica con regole, IA locale (opzionale).").pack(side="left")
            g5 = group("Altre sorgenti")
            tip(ttk.Button(g5, text="📡 PCAP…", command=self.open_pcap),
                "Analizza e anonimizza una cattura di rete (.pcap/.pcapng).").pack(side="left")
            tip(ttk.Button(g5, text="🗂 Cartella…", command=self.open_batch),
                "Anonimizza in blocco tutti i file di una cartella.").pack(side="left", padx=(4, 0))
            tip(menu_btn(bar, "⋯ Altro", [
                ("Mantieni la stessa mappatura tra un'esecuzione e l'altra", self.persist, lambda: None),
                ("Evidenzia la riga al clic fuori da un dato", self.line_focus, lambda: None),
                ("Azzera la mappatura (nuovi dati finti)", self.reset_map),
                None,
                ("Ripristina una risposta dell'IA…", self.open_restore),
                ("Sessioni salvate…", self.open_sessions),
                None,
                ("Guida rapida…", self.show_guide)]),
                "Mappatura, azzeramento e guida.").pack(side="right")
            self.guide_lbl = ttk.Label(self, style="Muted.TLabel", padding=(12, 0, 10, 4), text=(
                "Flusso: ① carica il testo → ② Anonimizza → ③ Copia e incolla nell'IA → "
                "④ incolla la risposta nella scheda «Ripristina risposta AI» per riavere i dati originali."))
            self.guide_lbl.pack(fill="x")

            body = self.body = ttk.PanedWindow(self, orient="horizontal")
            body.pack(fill="both", expand=True, padx=8, pady=(0, 4))

            # opzioni
            left = ttk.Frame(body, width=340)
            body.add(left, weight=0)
            lf = ttk.LabelFrame(left, text="Impostazioni", padding=6)
            lf.pack(side="bottom", fill="x", pady=(6, 0))
            pf = ttk.LabelFrame(left, text="Profilo di regole", padding=6)
            pf.pack(side="top", fill="x", pady=(0, 6))
            r0 = ttk.Frame(pf)
            r0.pack(fill="x")
            self.profile_var = tk.StringVar()
            self.profile_box = ttk.Combobox(r0, textvariable=self.profile_var, state="readonly")
            self.profile_box.pack(side="left", fill="x", expand=True)
            self.profile_box.bind("<<ComboboxSelected>>", self.on_profile_selected)
            ttk.Button(r0, text="💾 Salva", width=8, command=self.save_profile).pack(side="left", padx=(4, 0))
            pmb = ttk.Menubutton(r0, text="Gestisci ▾", width=10)
            pmenu = tk.Menu(pmb, tearoff=0)
            pmenu.add_command(label="Salva con nome… (nuovo profilo dalle impostazioni attuali)",
                              command=lambda: self.new_profile(True))
            pmenu.add_command(label="Nuovo profilo dai valori di default…",
                              command=lambda: self.new_profile(False))
            pmenu.add_command(label="Rinomina…", command=self.rename_profile)
            pmenu.add_command(label="Elimina…", command=self.delete_profile)
            pmenu.add_separator()
            pmenu.add_command(label="Scarta le modifiche non salvate", command=self.discard_changes)
            pmenu.add_separator()
            pmenu.add_command(label="Importa profili…", command=self.import_profiles)
            pmenu.add_command(label="Esporta questo profilo…", command=self.export_profile)
            pmenu.add_command(label="Esporta tutti i profili…", command=self.export_all_profiles)
            pmb["menu"] = pmenu
            pmb.pack(side="left", padx=(4, 0))
            self.dirty_lbl = ttk.Label(pf, text="", style="Warn.TLabel")
            self.dirty_lbl.pack(anchor="w")
            lnb = self.left_nb = ttk.Notebook(left)
            lnb.pack(side="top", fill="both", expand=True)
            tab_a = ttk.Frame(lnb, padding=6)
            lnb.add(tab_a, text="Rilevamento")
            tab_b = ttk.Frame(lnb, padding=6)
            lnb.add(tab_b, text="Date e numeri")
            tab_c = ttk.Frame(lnb, padding=6)
            lnb.add(tab_c, text="Liste")
            ttk.Label(tab_b, wraplength=310, style="Muted.TLabel", justify="left",
                      text="Date riconosciute: 15/03/2024 · 3.4.25 · 03/15/2024 · 2024-03-15T10:22Z · "
                           "15 marzo 2024 · 1° gen 2023 · March 15th, 2024 · 15-mar-2024 · "
                           "20240315 · timestamp Unix (it/en/fr/de/es)."
                 ).pack(anchor="w", pady=(0, 6))
            for k, label, _ in OPTIONS:
                parent = tab_b if k in DATE_NUM_KEYS else tab_a
                ttk.Checkbutton(parent, text=label, variable=self.vars[k]).pack(anchor="w")
            self._build_number_options(tab_b)
            row = ttk.Frame(lf)
            row.pack(fill="x", pady=(4, 0))
            ttk.Button(row, text="Tutti", width=7, command=lambda: self._set_all(True)).pack(side="left")
            ttk.Button(row, text="Nessuno", width=8, command=lambda: self._set_all(False)).pack(side="left", padx=4)
            ttk.Button(row, text="Default", width=8, command=self._defaults).pack(side="left")
            self.autosave = tk.BooleanVar(value=True)
            ttk.Checkbutton(lf, text="Salva il profilo attivo alla chiusura",
                            variable=self.autosave).pack(anchor="w", pady=(4, 0))
            ttk.Checkbutton(lf, text="Verifica il risultato prima di copiare/salvare",
                            variable=self.verify_on).pack(anchor="w")
            cf = ttk.LabelFrame(tab_c, text="Termini sempre da sostituire\n(uno per riga · word:… parola intera · "
                                            "name:… nome persona · id:… matricola · regex:…)", padding=4)
            cf.pack(fill="both", expand=True, pady=(6, 0))
            bf = ttk.Frame(cf)
            bf.pack(anchor="w", pady=(0, 4))
            ttk.Button(bf, text="📥 Importa elenco…", command=self.import_list).pack(side="left")
            ttk.Button(bf, text="🆔 Modello matricola…", command=self.open_id_pattern).pack(side="left", padx=4)
            self.custom = tk.Text(cf, height=5, width=32, font=self._mono())
            self.custom.pack(fill="both", expand=True)
            igf = ttk.LabelFrame(tab_c, text="Valori da NON toccare (uno per riga)", padding=4)
            igf.pack(fill="both", expand=True, pady=(6, 0))
            self.ignore = tk.Text(igf, height=4, width=32, font=self._mono())
            self.ignore.pack(fill="both", expand=True)

            # input
            mid = ttk.LabelFrame(body, text="Prompt originale (evidenziati i dati rilevati)", padding=4)
            body.add(mid, weight=3)
            mb = ttk.Frame(mid)
            mb.pack(fill="x", pady=(0, 2))
            ttk.Button(mb, text="🚫 Censura", command=lambda: self.mark("m_force")).pack(side="left")
            ttk.Button(mb, text="🛡 Proteggi", command=lambda: self.mark("m_protect")).pack(side="left", padx=4)
            ttk.Button(mb, text="✖ Rimuovi", command=self.unmark).pack(side="left")
            ttk.Button(mb, text="▶ Solo sel.",
                       command=lambda: self.anonymize(selection_only=True)).pack(side="left", padx=4)
            hint = ttk.Label(mid, wraplength=380, style="Muted.TLabel", justify="left",
                             text="Seleziona del testo: Censura = sostituiscilo sempre (rosso) · "
                                  "Proteggi = non toccarlo (verde) · Solo sel. = anonimizza "
                                  "solo quella parte. Anche con il tasto destro. "
                                  "Clic su un dato evidenziato = lo trovi nell'altro testo (F3: successivo).")
            hint.pack(fill="x", pady=(0, 4))
            mid.bind("<Configure>", lambda e: hint.configure(wraplength=max(200, e.width - 30)))
            self.inp = self._text(mid)
            self.inp.pack(fill="both", expand=True)
            self.ctx = tk.Menu(self, tearoff=0)
            self.ctx.add_command(label="🚫 Censura selezione", command=lambda: self.mark("m_force"))
            self.ctx.add_command(label="🛡 Proteggi selezione", command=lambda: self.mark("m_protect"))
            self.ctx.add_command(label="✖ Rimuovi marcature", command=self.unmark)
            self.ctx.add_separator()
            self.ctx.add_command(label="▶ Anonimizza solo la selezione",
                                 command=lambda: self.anonymize(selection_only=True))
            self.ctx.add_separator()
            self.ctx.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._ctx_add("ignore"))
            self.ctx.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._ctx_add("custom"))
            self._ctx_first = self.ctx.index("end") - 1       # indice di «Non sostituire mai»
            self.ctx_out = tk.Menu(self, tearoff=0)
            self.ctx_out.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._ctx_add("ignore"))
            self.ctx_out.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._ctx_add("custom"))
            self._ctx_val = None
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.inp.bind(ev, self._popup)

            # output a schede
            nb = ttk.Notebook(body)
            body.add(nb, weight=3)
            t1 = ttk.Frame(nb, padding=4)
            nb.add(t1, text="Prompt anonimizzato")
            self.out = self._text(t1)
            self.out.pack(fill="both", expand=True)
            self.right_nb = nb

            def _init_sashes(body=body):
                try:
                    w = body.winfo_width()
                    if w > 700:
                        body.sashpos(0, 430)
                        body.sashpos(1, 430 + int((w - 430) * 0.45))
                except tk.TclError:
                    pass
            self.after(150, _init_sashes)
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.out.bind(ev, self._popup_out)
            self.inp.bind("<ButtonRelease-1>", lambda e: self._nav_click("in", e), add="+")
            self.out.bind("<ButtonRelease-1>", lambda e: self._nav_click("out", e), add="+")
            self.bind("<F3>", lambda e: self._nav_step(1))
            self.bind("<Shift-F3>", lambda e: self._nav_step(-1))
            self.bind("<Alt-Down>", lambda e: self._nav_step(1))
            self.bind("<Alt-Up>", lambda e: self._nav_step(-1))

            t2 = ttk.Frame(nb, padding=4)
            nb.add(t2, text="Mappatura")
            cols = ("cat", "orig", "fake")
            self.tree = ttk.Treeview(t2, columns=cols, show="headings")
            for c, w, lab in (("cat", 90, "Tipo"), ("orig", 220, "Originale"), ("fake", 220, "Falso")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor="w")
            self.tree.pack(fill="both", expand=True)
            b2 = ttk.Frame(t2)
            b2.pack(fill="x", pady=(4, 0))
            ttk.Button(b2, text="Copia come JSON", command=self.copy_map).pack(side="left")
            ttk.Button(b2, text="Esporta JSON…", command=self.export_map).pack(side="left", padx=6)
            ttk.Label(b2, text="⚠ contiene i dati originali: non condividerla", style="Danger.TLabel").pack(side="left")
            b2b = ttk.Frame(t2)
            b2b.pack(fill="x", pady=(4, 0))
            ttk.Button(b2b, text="💾 Salva sessione…", command=self.save_session).pack(side="left")
            ttk.Button(b2b, text="📂 Carica sessione…", command=self.load_session).pack(side="left", padx=6)
            ttk.Button(b2b, text="🗂 Gestisci sessioni…", command=self.open_sessions).pack(side="left")
            ttk.Label(b2b, text="  per ripristinare le risposte anche dopo aver chiuso il programma",
                      style="Muted.TLabel").pack(side="left")

            t3 = ttk.Frame(nb, padding=4)
            nb.add(t3, text="Ripristina risposta AI")
            ttk.Label(t3, text="Incolla qui la risposta dell'AI (con i dati finti):").pack(anchor="w")
            self.resp = self._text(t3, height=10)
            self.resp.pack(fill="both", expand=True)
            rb = ttk.Frame(t3)
            rb.pack(fill="x", pady=4)
            ttk.Button(rb, text="⟲ Ripristina dati originali", command=self.restore).pack(side="left")
            ttk.Button(rb, text="Copia", command=self.copy_restored).pack(side="left", padx=6)
            ttk.Checkbutton(rb, text="Ripristina anche i numeri",
                            variable=self.restore_numbers).pack(side="left", padx=10)
            ttk.Button(rb, text="File / cartella / altra sessione…", command=self.open_restore).pack(side="left")
            ttk.Label(t3, text="Risposta con i dati originali:").pack(anchor="w")
            self.restored = self._text(t3, height=10)
            self.restored.pack(fill="both", expand=True)

            self.status = tk.StringVar(value="Incolla un prompt a sinistra e premi Anonimizza.")
            self.busy = False
            self.cancel_ev = None
            self.out_full = None       # risultato completo quando nella finestra c'e' solo l'anteprima
            self.nav = None            # elenco sostituzioni dell'ultimo risultato (clic -> corrispondente)
            self.review_ctx = None     # dati per la revisione prima/dopo di file/testi grandi
            self.review_win = None
            self.last_file = None      # ultimo file anonimizzato (per «Verifica» su file)
            sb = ttk.Frame(self)
            sb.pack(fill="x", side="bottom")
            ttk.Label(sb, textvariable=self.status, style="Status.TLabel", anchor="w").pack(
                side="left", fill="x", expand=True)
            self.prog = ttk.Progressbar(sb, length=200, maximum=100, mode="determinate")
            self.cancel_btn = ttk.Button(sb, text="Annulla", command=self._cancel_job)
            self._build_task_card()
            self.inp_preview = None    # percorso del file di cui il riquadro mostra solo l'anteprima
            self._ix_sig, self._ix_in, self._ix_cur = None, True, None

        # -- azioni --------------------------------------------------------------
        def _build_number_options(self, parent):
            f = ttk.LabelFrame(parent, text="Opzioni numeri", padding=6)
            f.pack(fill="x", pady=(8, 0))
            ttk.Label(f, text="Parte decimale:").pack(anchor="w")
            ttk.Combobox(f, textvariable=self.num_decimals, state="readonly", width=38,
                         values=[l for _, l in NUM_DECIMALS]).pack(fill="x", pady=(0, 4))
            ttk.Label(f, text="Metodo di sostituzione:").pack(anchor="w")
            ttk.Combobox(f, textvariable=self.num_mode, state="readonly", width=38,
                         values=[l for _, l in NUM_MODES]).pack(fill="x", pady=(0, 4))
            r1 = ttk.Frame(f)
            r1.pack(fill="x", pady=2)
            ttk.Label(r1, text="Variazione ± % (metodo ±%):").pack(side="left")
            ttk.Spinbox(r1, from_=1, to=90, width=4, textvariable=self.num_scale).pack(side="left", padx=6)
            r2 = ttk.Frame(f)
            r2.pack(fill="x", pady=2)
            ttk.Label(r2, text="Ignora numeri con meno di").pack(side="left")
            ttk.Spinbox(r2, from_=1, to=12, width=3, textvariable=self.num_min).pack(side="left", padx=6)
            ttk.Label(r2, text="cifre").pack(side="left")
            ttk.Checkbutton(f, text="Ignora gli anni (1900-2100)", variable=self.num_years).pack(anchor="w")
            ttk.Label(f, wraplength=300, style="Muted.TLabel", justify="left",
                      text="Formato, separatori (1.234,56) e numero di cifre sono mantenuti. "
                           "Versioni (1.2.3), IP, date e orari non sono toccati come numeri."
                      ).pack(anchor="w", pady=(4, 0))

        def _int(self, var, default, lo, hi):
            try:
                v = int(var.get())
            except (tk.TclError, ValueError):
                v = default
            return max(lo, min(hi, v))

        def num_opts(self):
            rd = {l: k for k, l in NUM_DECIMALS}
            rm = {l: k for k, l in NUM_MODES}
            return {"decimals": rd.get(self.num_decimals.get(), "all"),
                    "mode": rm.get(self.num_mode.get(), "random"),
                    "scale_pct": self._int(self.num_scale, 30, 1, 90),
                    "min_digits": self._int(self.num_min, 2, 1, 12),
                    "skip_years": bool(self.num_years.get())}

        def apply_num_config(self, d):
            if not isinstance(d, dict):
                return
            dec, mode = dict(NUM_DECIMALS), dict(NUM_MODES)
            if d.get("decimals") in dec:
                self.num_decimals.set(dec[d["decimals"]])
            if d.get("mode") in mode:
                self.num_mode.set(mode[d["mode"]])
            for var, key in ((self.num_scale, "scale_pct"), (self.num_min, "min_digits")):
                v = d.get(key)
                if isinstance(v, int) and not isinstance(v, bool):
                    var.set(v)
            if isinstance(d.get("skip_years"), bool):
                self.num_years.set(d["skip_years"])

        # -- selezione parziale ----------------------------------------------------
        def _item_at(self, side, e):
            """Indice della sostituzione sotto il puntatore (o None)."""
            n = self.nav
            if not n or not self._nav_valid():
                return None
            w, starts = (self.inp, n["si"]) if side == "in" else (self.out, n["so"])
            off = self._nav_offset(w, starts, e)
            if off is None:
                return None
            keys = n["ins"] if side == "in" else n["outs"]
            i = bisect.bisect_right(keys, off) - 1
            if i < 0:
                return None
            it = n["items"][i]
            return i if off < max(it.end if side == "in" else it.out_end, keys[i] + 1) else None

        def _ctx_value(self, side, e):
            ix = None if self.nav else self._ix_ready()
            if ix is not None:
                w = self.inp if side == "in" else self.out
                k, _pos = self._ix_at(ix, side, w, e)
                if k is not None and getattr(self, "_ix_in", True):
                    a = f"{ix.in_line[k] + 1}.{ix.in_col[k]}"
                    return self.inp.get(a, f"{ix.in_line[k] + 1}.{ix.in_col[k] + ix.in_len[k]}") or None
            i = self._item_at(side, e)
            if i is not None:
                return self.nav["items"][i].orig
            if side == "in":
                r = self.inp.tag_ranges("sel")
                if r and str(r[0]) != str(r[1]):
                    return self.inp.get(r[0], r[1]).strip() or None
            return None

        def _show_ctx(self, menu, e, val):
            self._ctx_val = val
            short = None if val is None else (val if len(val) <= 40 else val[:37] + "…")
            first = self._ctx_first if menu is self.ctx else 0
            for k, (txt, st) in enumerate((("🛡 Non sostituire mai «%s»", None),
                                           ("➕ Sostituisci sempre «%s»", None))):
                menu.entryconfig(first + k, label=(txt % short) if short else txt.replace(" «%s»", " questo"),
                                 state="normal" if val and "\n" not in val else "disabled")
            try:
                menu.tk_popup(e.x_root, e.y_root)
            finally:
                menu.grab_release()
            return "break"

        def _popup(self, e):
            return self._show_ctx(self.ctx, e, self._ctx_value("in", e))

        def _popup_out(self, e):
            return self._show_ctx(self.ctx_out, e, self._ctx_value("out", e))

        def _ctx_add(self, kind):
            v = self._ctx_val
            if not v:
                return
            if self.add_to_list(kind, [v]) and self.nav is not None and not self.busy:
                self.after(50, self.anonymize)      # applico subito la correzione

        # -- liste del profilo: «non sostituire mai» / «sostituisci sempre» / import ----
        def add_to_list(self, kind, values, quiet=False, raw=False):
            """Aggiunge valori alla lista (kind: 'ignore' | 'custom') del profilo attivo e salva.
            Restituisce quanti ne ha aggiunti."""
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                self.status.set("Valore non aggiungibile (vuoto o su piu' righe).")
                return 0
            widget = self.ignore if kind == "ignore" else self.custom
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, dup = merge_lines(widget.get("1.0", "end-1c"), lines)
            if added:
                widget.delete("1.0", "end")
                widget.insert("1.0", txt)
            self._commit_lists()
            if not quiet:
                nm = "«Valori da NON toccare»" if kind == "ignore" else "«Termini sempre da sostituire»"
                self.status.set((f"{added} valore/i aggiunti a {nm} del profilo «{self.active}»" if added
                                 else "Gia' presente nella lista") +
                                ("; riesegui l'anonimizzazione per applicarlo." if added and self.nav is None else "."))
            return added

        def _commit_lists(self):
            """Salva nel profilo attivo (e su disco) solo le due liste di termini."""
            prof = self.profiles.get(self.active)
            if prof is None:
                return
            prof["custom_terms"] = self.custom.get("1.0", "end-1c")
            prof["ignore_values"] = self.ignore.get("1.0", "end-1c")
            self._write_config()
            self._update_dirty_label()

        def open_id_pattern(self):
            IdPatternDialog(self, lambda line: self.add_to_list("custom", [line], raw=True))

        def import_list(self):
            path = filedialog.askopenfilename(
                title="Elenco da importare (CSV, TXT)",
                filetypes=[("Elenchi", "*.csv *.txt *.tsv *.lst"), ("Tutti i file", "*.*")])
            if not path:
                return
            try:
                rows = parse_table(read_text_guess(path))
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            if not rows:
                messagebox.showinfo("Importa elenco", "Il file e' vuoto.")
                return
            dlg = ImportListDialog(self, path, rows)
            self.wait_window(dlg)
            r = dlg.result
            if not r:
                return
            kind = "ignore" if r["mode"] == "ignore" else "custom"
            lines = r["terms"] if kind == "ignore" else format_terms(r["terms"], r["mode"])
            widget = self.ignore if kind == "ignore" else self.custom
            txt, added, dup = merge_lines(widget.get("1.0", "end-1c"), lines)
            widget.delete("1.0", "end")
            widget.insert("1.0", txt)
            self._commit_lists()
            self.left_nb.select(2)
            self.status.set(f"Importati {added:,} termini ({dup:,} gia' presenti o duplicati) "
                            f"nel profilo «{self.active}».")

        def _tag_offsets(self, tag):
            n = len(self.inp.get("1.0", "end-1c"))
            r = [str(x) for x in self.inp.tag_ranges(tag)]
            return [(min(len(self.inp.get("1.0", r[i])), n), min(len(self.inp.get("1.0", r[i + 1])), n))
                    for i in range(0, len(r), 2)]

        def mark(self, tag):
            r = self.inp.tag_ranges("sel")
            if not r:
                self.status.set("Seleziona prima del testo nel prompt originale.")
                return
            other = "m_protect" if tag == "m_force" else "m_force"
            self.inp.tag_remove(other, r[0], r[1])
            self.inp.tag_add(tag, r[0], r[1])
            self.inp.tag_remove("sel", "1.0", "end")
            self.status.set("Selezione marcata come " +
                            ("DA CENSURARE (rosso)" if tag == "m_force" else "DA NON TOCCARE (verde)") +
                            ". Premi Anonimizza.")

        def unmark(self):
            r = self.inp.tag_ranges("sel")
            a, b = (r[0], r[1]) if r else ("1.0", "end")
            for t in ("m_force", "m_protect"):
                self.inp.tag_remove(t, a, b)
            self.status.set("Marcature rimosse" + (" dalla selezione." if r else " da tutto il testo."))

        def _set_all(self, v):
            for k, var in self.vars.items():
                if k not in ("placeholders", "keep_known_hosts"):   # stile/eccezione, non regole di rilevamento
                    var.set(v)

        def _defaults(self):
            for k, _, d in OPTIONS:
                self.vars[k].set(d)
            self.apply_num_config(DEFAULT_NUM)

        # -- profili e configurazione -----------------------------------------------
        def current_settings(self):
            """Impostazioni attuali dei widget, nella forma di un profilo."""
            return {"options": {k: bool(v.get()) for k, v in self.vars.items()},
                    "number_options": self.num_opts(),
                    "custom_terms": self.custom.get("1.0", "end-1c"),
                    "ignore_values": self.ignore.get("1.0", "end-1c"),
                    "pcap": dict(self.pcap_cfg)}

        def load_settings(self, prof):
            """Mette un profilo nei widget (spunte, numeri, liste)."""
            prof = sanitize_profile(prof)
            for k, v in prof["options"].items():
                self.vars[k].set(v)
            self.apply_num_config(prof["number_options"])
            self.pcap_cfg = dict(prof["pcap"])
            for widget, key in ((self.custom, "custom_terms"), (self.ignore, "ignore_values")):
                widget.delete("1.0", "end")
                widget.insert("1.0", prof[key])

        def config_dict(self):
            return {"version": 2, "active_profile": self.active, "profiles": self.profiles,
                    "persist_mapping": self.persist.get(),
                    "restore_numbers": self.restore_numbers.get(),
                    "verify_before_copy": self.verify_on.get(),
                    "session_auto": self.sess_auto.get(), "session_encrypt": self.sess_encrypt.get(),
                    "line_focus": self.line_focus.get(),
                    "autosave": self.autosave.get(), "geometry": self.geometry(),
                    "tshark_path": self.tshark_path, "local_ai": self.llm_cfg}

        def _write_config(self, quiet=True):
            try:
                save_config(self.config_dict())
                return True
            except OSError as e:
                if not quiet:
                    messagebox.showerror("Errore", f"Impossibile salvare le impostazioni:\n{e}")
                return False

        def _init_profiles(self, cfg):
            cfg = cfg or default_config()
            self.profiles, self.active = cfg["profiles"], cfg["active_profile"]
            self.tshark_path = cfg.get("tshark_path", "")
            self.llm_cfg = sanitize_llm(cfg.get("local_ai"))
            for var, key in ((self.persist, "persist_mapping"), (self.autosave, "autosave"),
                             (self.restore_numbers, "restore_numbers"),
                             (self.verify_on, "verify_before_copy"), (self.sess_auto, "session_auto"),
                             (self.sess_encrypt, "session_encrypt"), (self.line_focus, "line_focus")):
                if isinstance(cfg.get(key), bool):
                    var.set(cfg[key])
            geo = cfg.get("geometry")
            if isinstance(geo, str) and re.fullmatch(r"\d+x\d+(\+-?\d+\+-?\d+)?", geo):
                try:
                    self.geometry(geo)
                except tk.TclError:
                    pass
            self.load_settings(self.profiles[self.active])
            self._refresh_profiles()
            self._dirty_job = self.after(500, self._poll_dirty)

        def _refresh_profiles(self):
            pw = getattr(self, "pcap_win", None)
            if pw is not None:
                try:
                    pw.refresh_profiles()
                except tk.TclError:
                    self.pcap_win = None
            self.profile_box.configure(values=list(self.profiles))
            self.profile_var.set(self.active)
            self._update_dirty_label()

        def _is_dirty(self):
            return self.current_settings() != self.profiles.get(self.active)

        def _update_dirty_label(self):
            self.dirty_lbl.configure(text="● modifiche non salvate" if self._is_dirty() else "")

        def _poll_dirty(self):
            try:
                self._update_dirty_label()
                self._dirty_job = self.after(500, self._poll_dirty)
            except tk.TclError:          # finestra chiusa
                pass

        def _confirm_leave(self):
            """True se si puo' lasciare il profilo attivo (modifiche salvate o scartate)."""
            if not self._is_dirty():
                return True
            ans = messagebox.askyesnocancel(
                "Profilo modificato",
                f"Il profilo «{self.active}» ha modifiche non salvate.\n\n"
                "SI = salvale   |   NO = scartale   |   ANNULLA = resta qui")
            if ans is None:
                return False
            if ans:
                self.save_profile()
            return True

        def _activate(self, name):
            self.active = name
            self.load_settings(self.profiles[name])
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Profilo «{name}» attivo.")

        def on_profile_selected(self, _e=None):
            new = self.profile_var.get()
            if new == self.active or new not in self.profiles:
                self.profile_var.set(self.active)
                return
            if not self._confirm_leave():
                self.profile_var.set(self.active)
                return
            self._activate(new)

        def save_profile(self):
            self.profiles[self.active] = sanitize_profile(self.current_settings())
            ok = self._write_config(quiet=False)
            self._update_dirty_label()
            if ok:
                self.status.set(f"Profilo «{self.active}» salvato in {config_path()}")

        def _ask_name(self, title, initial=""):
            name = simpledialog.askstring(title, "Nome del profilo:", initialvalue=initial, parent=self)
            return clean_name(name)

        def new_profile(self, from_current=True):
            """from_current=True: copia delle impostazioni attuali ("salva con nome");
            False: parte dai valori di default."""
            if not from_current and not self._confirm_leave():
                return
            name = self._ask_name("Nuovo profilo" if not from_current else "Salva con nome")
            if not name:
                return
            if name in self.profiles:
                messagebox.showwarning("Nome gia' usato", f"Esiste gia' un profilo chiamato «{name}».")
                return
            self.profiles[name] = sanitize_profile(self.current_settings() if from_current
                                                   else make_profile())
            self._activate(name)

        def rename_profile(self):
            name = self._ask_name("Rinomina profilo", self.active)
            if not name or name == self.active:
                return
            if name in self.profiles:
                messagebox.showwarning("Nome gia' usato", f"Esiste gia' un profilo chiamato «{name}».")
                return
            self.profiles = {(name if k == self.active else k): v for k, v in self.profiles.items()}
            self.active = name
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Profilo rinominato in «{name}».")

        def delete_profile(self):
            if len(self.profiles) <= 1:
                messagebox.showinfo("Non possibile", "Deve esistere almeno un profilo.")
                return
            if not messagebox.askyesno("Elimina profilo", f"Eliminare il profilo «{self.active}»?"):
                return
            names = list(self.profiles)
            i = names.index(self.active)
            del self.profiles[self.active]
            self._activate(list(self.profiles)[min(i, len(self.profiles) - 1)])

        def discard_changes(self):
            self.load_settings(self.profiles[self.active])
            self._update_dirty_label()
            self.status.set(f"Modifiche scartate: profilo «{self.active}» ripristinato.")

        def _safe_filename(self, s):
            return re.sub(r"[^\w\-. ]+", "_", s).strip() or "profilo"

        def export_profile(self):
            p = filedialog.asksaveasfilename(
                defaultextension=".json", title="Esporta profilo",
                initialfile=f"profilo_{self._safe_filename(self.active)}.json")
            if p:
                try:
                    save_config({"version": 2, "profile_name": self.active,
                                 "profile": self.current_settings()}, p)
                    self.status.set(f"Profilo «{self.active}» esportato in {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e))

        def export_all_profiles(self):
            p = filedialog.asksaveasfilename(defaultextension=".json", title="Esporta tutti i profili",
                                             initialfile="profili_prompt_anonymizer.json")
            if p:
                profs = dict(self.profiles)
                profs[self.active] = sanitize_profile(self.current_settings())
                try:
                    save_config({"version": 2, "active_profile": self.active, "profiles": profs}, p)
                    self.status.set(f"{len(profs)} profili esportati in {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e))

        def import_profiles(self):
            p = filedialog.askopenfilename(title="Importa profili",
                                           filetypes=[("JSON", "*.json"), ("Tutti", "*.*")])
            if not p:
                return
            cfg = load_config(p)
            if not cfg:
                messagebox.showwarning("File non valido", "Il file non contiene profili validi.")
                return
            added = []
            for name, prof in cfg["profiles"].items():
                n = unique_name(name, self.profiles)
                self.profiles[n] = prof
                added.append(n)
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Importati {len(added)} profili: " + ", ".join(added) +
                            "  (selezionali dall'elenco)")

        def on_close(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
            if getattr(self, "_dirty_job", None):
                try:
                    self.after_cancel(self._dirty_job)
                except tk.TclError:
                    pass
            if self.autosave.get():
                self.profiles[self.active] = sanitize_profile(self.current_settings())
            self._write_config()
            self.destroy()

        # -- schermata di avanzamento (caricamento / anonimizzazione di testi e file grandi) --------
        def _build_task_card(self):
            c = tk.Frame(self, bg=THEME["bg"])
            inner = tk.Frame(c, bg=THEME["bg"])
            inner.place(relx=0.5, rely=0.42, anchor="center")
            self.tc_title = ttk.Label(inner, text="", style="Title.TLabel", wraplength=560, justify="center")
            self.tc_title.pack(pady=(0, 6))
            self.tc_info = ttk.Label(inner, text="", style="Muted.TLabel", wraplength=560, justify="center")
            self.tc_info.pack(pady=(0, 12))
            self.tc_bar = ttk.Progressbar(inner, mode="determinate", length=460, maximum=100)
            self.tc_bar.pack(pady=(0, 8))
            self.tc_pct = ttk.Label(inner, text="", style="Title.TLabel")
            self.tc_pct.pack()
            self.tc_time = ttk.Label(inner, text="", style="Muted.TLabel")
            self.tc_time.pack(pady=(2, 10))
            ttk.Button(inner, text="Annulla", command=self._cancel_job).pack()
            self._task_card, self._tc_on, self._tc_t0, self._tc_det = c, False, 0.0, True

        def _tc_show(self, title, info, determinate):
            self.tc_title.configure(text=title)
            self.tc_info.configure(text=info or "")
            self._tc_t0, self._tc_det, self._tc_on = time.time(), determinate, True
            self.tc_bar.stop()
            self.tc_bar.configure(mode="determinate" if determinate else "indeterminate", value=0)
            self.tc_pct.configure(text="0%" if determinate else "in corso…")
            self.tc_time.configure(text="")
            self._task_card.place(in_=self.body, relx=0, rely=0, relwidth=1, relheight=1)
            self._task_card.lift()
            if not determinate:
                self.tc_bar.start(12)

        def _tc_update(self, frac=None, phase=None):
            if not self._tc_on:
                return
            el = time.time() - self._tc_t0
            txt = f"trascorso {int(el // 60)}:{int(el % 60):02d}"
            if self._tc_det and frac is not None:
                f = max(0.0, min(1.0, frac))
                self.tc_bar.configure(value=f * 100)
                self.tc_pct.configure(text=f"{f * 100:.0f}%")
                if f > 0.04 and el > 3:
                    rest = el * (1 - f) / f
                    txt += f"  ·  restano circa {int(rest // 60)}:{int(rest % 60):02d}"
            if phase:
                self.tc_info.configure(text=phase)
            self.tc_time.configure(text=txt)

        def _tc_hide(self):
            if self._tc_on:
                self.tc_bar.stop()
                self._task_card.place_forget()
                self._tc_on = False

        # -- elaborazione in background: la finestra resta reattiva -------------------
        def _set_busy(self, busy, determinate=True):
            self.busy = busy
            if not busy:
                self._tc_hide()
            if busy:
                self.prog.configure(mode="determinate" if determinate else "indeterminate", value=0)
                self.prog.pack(side="right", padx=(6, 8), pady=2)
                if determinate:
                    self.cancel_btn.pack(side="right")
                else:
                    self.prog.start(12)
            else:
                self.prog.stop()
                self.prog.pack_forget()
                self.cancel_btn.pack_forget()

        def _cancel_job(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
                self.status.set("Annullamento in corso…")

        def _run_task(self, label, func, finish, determinate, card=None):
            """Esegue func(progress, cancel) in un thread; finish(risultato, errore) gira
            poi nel thread della GUI (gli unici a toccare i widget). card: testo di dettaglio ->
            mostra la schermata di avanzamento con percentuale."""
            self.cancel_ev = threading.Event()
            ev, q = self.cancel_ev, queue.Queue()
            self._set_busy(True, determinate)
            if card is not None:
                self._tc_show(label, card, determinate)
            self.status.set(f"{label}…")

            def work():
                try:
                    q.put(("done", func(lambda f: q.put(("p", f)), ev)))
                except BaseException as e:      # incluso Cancelled
                    q.put(("err", e))
            threading.Thread(target=work, daemon=True).start()
            self._poll_task(q, finish, label, determinate)

        def _poll_task(self, q, finish, label, determinate):
            last, done = None, None
            try:
                while True:
                    kind, val = q.get_nowait()
                    if kind == "p":
                        last = val
                    else:
                        done = (kind, val)
            except queue.Empty:
                pass
            if done is None:
                self._tc_update(last if determinate else None)
                if last is not None and determinate and not self.cancel_ev.is_set():
                    self.prog.configure(value=last * 100)
                    self.status.set(f"{label}… {last * 100:.0f}%")
                self.after(100, self._poll_task, q, finish, label, determinate)
                return
            self._set_busy(False)
            kind, val = done
            finish(val if kind == "done" else None, val if kind == "err" else None)

        def _job_error(self, err):
            if isinstance(err, Cancelled):
                self.status.set("Annullato.")
            else:
                self.status.set("Errore durante l'elaborazione.")
                messagebox.showerror("Errore", f"{type(err).__name__}: {err}")

        def _job_params(self):
            opts = {k: v.get() for k, v in self.vars.items()}
            opts["num"] = self.num_opts()
            return (opts, self.custom.get("1.0", "end-1c"), self.ignore.get("1.0", "end-1c"),
                    not self.persist.get())

        def _counts_text(self, counts):
            """counts: Counter {categoria: n} -> 'N elementi sostituiti — Nomi: 3, ...'"""
            groups = Counter()
            for cat, n in counts.items():
                groups[GROUP.get(cat, "code")] += n
            tot = sum(groups.values())
            note = ""
            if getattr(self.engine, "mode_reset", False):
                self.engine.mode_reset = False
                note = "  [stile cambiato: mappatura ripartita da zero]"
            if not tot:
                return "Nessun dato sensibile rilevato (controlla le opzioni a sinistra)." + note
            det = ", ".join(f"{GROUP_LABEL[g]}: {c}" for g, c in groups.most_common())
            return f"{tot} elementi sostituiti  —  {det}{note}"

        # -- indici Tk: "riga.colonna" (veloce) invece di "1.0+Nc" (lento su testi lunghi) --
        @staticmethod
        def _line_starts(s):
            starts, i = [0], s.find("\n")
            while i != -1:
                starts.append(i + 1)
                i = s.find("\n", i + 1)
            return starts

        @staticmethod
        def _tk_index(starts, off):
            ln = bisect.bisect_right(starts, off) - 1
            return f"{ln + 1}.{off - starts[ln]}"

        def _show_output(self, full, preview=False):
            self.out.config(state="normal")
            self.out.delete("1.0", "end")
            for g in GROUP_COLOR:
                self.out.tag_remove(g, "1.0", "end")
            if preview and len(full) > PREVIEW_CHARS:
                self.out_full = full
                self.out.insert("1.0", full[:PREVIEW_CHARS] +
                                f"\n\n… [ANTEPRIMA: primi {PREVIEW_CHARS:,} caratteri su {len(full):,}. "
                                "Usa «Copia» o «Salva…» per il testo completo, «🔍 Revisione» per controllare prima/dopo] …")
            else:
                self.out_full = None
                self.out.insert("1.0", full)

        def _out_text(self):
            return self.out_full if self.out_full is not None else self.out.get("1.0", "end-1c")

        def _apply_result(self, res, text):
            for g in GROUP_COLOR:
                self.inp.tag_remove(g, "1.0", "end")
            self._ix_sig = None
            self._show_output(res.text)
            si, so = self._line_starts(text), self._line_starts(res.text)
            idx_in, idx_out, counts = {}, {}, Counter()
            for it in res.items:
                g = GROUP.get(it.cat, "code")
                counts[it.cat] += 1
                idx_in.setdefault(g, []).extend((self._tk_index(si, it.start), self._tk_index(si, it.end)))
                idx_out.setdefault(g, []).extend((self._tk_index(so, it.out_start),
                                                  self._tk_index(so, it.out_end)))
            for g, idx in idx_in.items():          # una sola chiamata a Tk per gruppo
                self.inp.tag_add(g, *idx)
            for g, idx in idx_out.items():
                self.out.tag_add(g, *idx)
            self._refresh_map()
            self.status.set(self._counts_text(counts))
            order = sorted(range(len(res.items)), key=lambda k: res.items[k].start)
            items = [res.items[k] for k in order]
            self.last_file = None
            self.nav = {"text": text, "out": res.text, "items": items,
                        "ins": [it.start for it in items], "outs": [it.out_start for it in items],
                        "si": si, "so": so, "cur": None}
            self.review_ctx = None

        # -- clic su un dato -> indicatore sul corrispondente ------------------------
        def _nav_offset(self, w, starts, event):
            idx = w.index(f"@{event.x},{event.y}")
            ln, col = (int(v) for v in idx.split("."))
            if ln - 1 >= len(starts):
                return None
            return starts[ln - 1] + col

        def _nav_valid(self):
            n = self.nav
            return bool(n) and self.out_full is None and \
                self.inp.get("1.0", "end-1c") == n["text"] and self.out.get("1.0", "end-1c") == n["out"]

        # -- testi/file grandi: stesso «clic = corrispondente» tramite l'indice delle sostituzioni ----
        def _ix_ready(self):
            ctx, sig = self.review_ctx, getattr(self, "_ix_sig", None)
            if self.nav or not ctx or "ix" not in ctx or sig is None:
                return None
            if sig != (self.inp.index("end-1c"), self.out.index("end-1c")):
                return None
            return ctx["ix"]

        @staticmethod
        def _ix_keys(ix, side):
            cache = ix.__dict__.setdefault("_kc", {})
            if side not in cache:
                keys = [(l << 24) | min(c, 0xFFFFFF) for l, c in zip(getattr(ix, side + "_line"),
                                                                    getattr(ix, side + "_col"))]
                perm = None
                srt = sorted(keys)
                if srt != keys:
                    perm = sorted(range(len(keys)), key=keys.__getitem__)
                    keys = srt
                cache[side] = (keys, perm)
            return cache[side]

        def _ix_at(self, ix, side, widget, event):
            """(k, pos) della sostituzione sotto il clic, oppure (None, None)."""
            if side == "in" and not getattr(self, "_ix_in", True):
                return None, None
            line, col = (int(v) for v in widget.index(f"@{event.x},{event.y}").split("."))
            keys, perm = self._ix_keys(ix, side)
            i = bisect.bisect_right(keys, ((line - 1) << 24) | min(col, 0xFFFFFF)) - 1
            if i < 0:
                return None, None
            k = perm[i] if perm else i
            c0, ln = getattr(ix, side + "_col")[k], getattr(ix, side + "_len")[k]
            if getattr(ix, side + "_line")[k] != line - 1 or not (c0 <= col < c0 + max(ln, 1)):
                return None, None
            return k, i

        def _ix_focus(self, ix, k, pos):
            self._clear_line()
            self._ix_cur = pos
            nin = int(self.inp.index("end-1c").split(".")[0])
            nout = int(self.out.index("end-1c").split(".")[0])
            a = f"{ix.in_line[k] + 1}.{ix.in_col[k]}"
            b = f"{ix.in_line[k] + 1}.{ix.in_col[k] + ix.in_len[k]}"
            c = f"{ix.out_line[k] + 1}.{ix.out_col[k]}"
            d = f"{ix.out_line[k] + 1}.{ix.out_col[k] + ix.out_len[k]}"
            orig = fake = None
            if getattr(self, "_ix_in", True) and ix.in_line[k] + 1 <= nin:
                self.inp.tag_add("focus", a, b)
                self.inp.see(a)
                orig = self.inp.get(a, b)
            if ix.out_line[k] + 1 <= nout:
                self.out.tag_add("focus", c, d)
                self.out.see(c)
                fake = self.out.get(c, d)
            try:
                self.right_nb.select(0)
            except tk.TclError:
                pass
            short = lambda v: "…" if v is None else (v if len(v) <= 60 else v[:57] + "…")
            tail = "" if fake is not None else "  (il corrispondente e' fuori dall'anteprima: usa «🔍 Revisione»)"
            self.status.set(f"«{short(orig)}» → «{short(fake)}»{tail}   (F3 / Maiusc+F3: successivo / precedente)")

        def _focus_line(self, side, event):
            """Clic fuori da un dato: toglie l'indicatore; con l'opzione «Evidenzia la riga» colora la riga (tenue)."""
            self._clear_line()
            if not self.line_focus.get():
                return
            w0 = self.inp if side == "in" else self.out
            try:
                ln = int(w0.index(f"@{event.x},{event.y}").split(".")[0])
            except tk.TclError:
                return
            for w in (self.inp, self.out):
                w.tag_add("focusline", f"{ln}.0", f"{ln}.end")
            (self.out if side == "in" else self.inp).see(f"{ln}.0")

        def _clear_line(self):
            for w in (self.inp, self.out):
                w.tag_remove("focus", "1.0", "end")
                w.tag_remove("focusline", "1.0", "end")

        def _nav_click(self, side, event):
            w0 = self.inp if side == "in" else self.out
            sel = w0.tag_ranges("sel")
            if sel and str(sel[0]) != str(sel[1]):
                return                       # sta selezionando del testo: non intervengo
            n = self.nav
            if n and not self._nav_valid():
                self.nav = n = None
            ix = None if n else self._ix_ready()
            if not n and ix is None:
                return
            if ix is not None:
                k, pos = self._ix_at(ix, side, w0, event)
                if k is not None:
                    self._ix_focus(ix, k, pos)
                else:
                    self._focus_line(side, event)
                return
            w, starts = (self.inp, n["si"]) if side == "in" else (self.out, n["so"])
            off = self._nav_offset(w, starts, event)
            keys = n["ins"] if side == "in" else n["outs"]
            i = bisect.bisect_right(keys, off) - 1 if off is not None else -1
            if i >= 0:
                it = n["items"][i]
                end = it.end if side == "in" else it.out_end
                if off < max(end, keys[i] + 1):
                    self._focus_item(i)
                    return
            self._focus_line(side, event)

        def _focus_item(self, i):
            n = self.nav
            it = n["items"][i]
            n["cur"] = i
            self._clear_line()
            a, b = self._tk_index(n["si"], it.start), self._tk_index(n["si"], it.end)
            c, d = self._tk_index(n["so"], it.out_start), self._tk_index(n["so"], it.out_end)
            self.inp.tag_add("focus", a, b)
            self.out.tag_add("focus", c, d)
            self.inp.see(a)
            self.out.see(c)
            try:
                self.right_nb.select(0)
            except tk.TclError:
                pass
            o = it.orig if len(it.orig) <= 60 else it.orig[:57] + "…"
            f = it.fake if len(it.fake) <= 60 else it.fake[:57] + "…"
            self.status.set(f"{i + 1}/{len(n['items'])}  «{o}» → «{f}»   (F3 / Maiusc+F3: successivo / precedente)")

        def _nav_step(self, d):
            ix = None if self.nav else self._ix_ready()
            if ix is not None:
                keys, perm = self._ix_keys(ix, "in")
                nin = int(self.inp.index("end-1c").split(".")[0])
                vis = bisect.bisect_left(keys, nin << 24)          # voci con riga visibile nel riquadro
                if vis == 0 or not getattr(self, "_ix_in", True):
                    return "break"
                cur = getattr(self, "_ix_cur", None)
                if cur is None:
                    try:
                        ln, col = (int(v) for v in self.inp.index("insert").split("."))
                    except tk.TclError:
                        ln, col = 1, 0
                    p = bisect.bisect_left(keys, ((ln - 1) << 24) | min(col, 0xFFFFFF))
                    i = p if d > 0 else p - 1
                else:
                    i = cur + d
                i %= vis
                self._ix_focus(ix, perm[i] if perm else i, i)
                return "break"
            if not self.nav or not self._nav_valid() or not self.nav["items"]:
                return "break"
            n = self.nav
            cur, k = n["cur"], len(n["items"])
            if cur is None:
                try:
                    off = self.inp.count("1.0", "insert", "chars")[0]
                except (tk.TclError, TypeError):
                    off = 0
                p = bisect.bisect_left(n["ins"], off)
                i = p % k if d > 0 else (p - 1) % k
            else:
                i = (cur + d) % k
            self._focus_item(i)
            return "break"

        def anonymize(self, selection_only=False, copy=False):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            text = self.inp.get("1.0", "end-1c")
            if not text.strip():
                self.status.set("Nessun testo da anonimizzare.")
                return
            if self.inp_preview:
                src, self.inp_preview = self.inp_preview, None
                if messagebox.askyesno("Anteprima di un file", "Il riquadro contiene solo l'ANTEPRIMA di:\n"
                                       f"{src}\n\nAnonimizzare il file intero?\n(No = anonimizza solo l'anteprima)"):
                    self.anonymize_file(src)
                    return
            scope = None
            if selection_only:
                sel = self._tag_offsets("sel")
                if not sel:
                    self.status.set("Seleziona prima la parte di testo da anonimizzare.")
                    return
                scope = sel
            if len(text) > LARGE_TEXT:
                self._anonymize_large(text, copy)
                return
            opts, custom, ignore, reset = self._job_params()
            force, protect = self._tag_offsets("m_force"), self._tag_offsets("m_protect")

            def func(progress, cancel):
                return self.engine.run(text, opts, custom, ignore, reset=reset, scope=scope,
                                       force=force, protect=protect)

            def finish(res, err):
                if err is not None:
                    self._job_error(err)
                    return
                if opts.get("spacy") and self.engine.spacy_error and not self.spacy_warned:
                    self.spacy_warned = True
                    messagebox.showinfo("spaCy non disponibile", self.engine.spacy_error)
                self._apply_result(res, text)
                if copy:
                    self.copy_out()
            self._run_task("Anonimizzo", func, finish, determinate=False,
                           card=(f"{len(text):,} caratteri" if len(text) > 150_000 else None))

        def _highlight_ix(self, ix, in_widget=True, out_lines=None, cap=20000):
            """Evidenzia, con l'indice delle sostituzioni, solo cio' che e' mostrato (entro `cap` voci per lato)."""
            for g in GROUP_COLOR:
                self.inp.tag_remove(g, "1.0", "end")
                self.out.tag_remove(g, "1.0", "end")
            self._ix_sig = (self.inp.index("end-1c"), self.out.index("end-1c"))
            self._ix_in, self._ix_cur = in_widget, None
            n = len(ix)
            if n == 0:
                return 0
            if out_lines is None:
                out_lines = int(self.out.index("end-1c").split(".")[0])
            for side, w, ok in (("in", self.inp, in_widget), ("out", self.out, True)):
                if not ok:
                    continue
                ln = getattr(ix, side + "_line")
                col = getattr(ix, side + "_col")
                ln_len = getattr(ix, side + "_len")
                limit = int(w.index("end-1c").split(".")[0]) if side == "in" else out_lines
                per = {}
                shown = 0
                order = range(n) if side == "in" else sorted(range(n), key=lambda k: ix.out_line[k])
                for k in order:
                    if ln[k] >= limit or shown >= cap:
                        if side == "in" and ln[k] >= limit:
                            continue
                        break
                    name = GROUP_KEYS[ix.grp[k]]
                    per.setdefault(name, []).extend((f"{ln[k] + 1}.{col[k]}", f"{ln[k] + 1}.{col[k] + ln_len[k]}"))
                    shown += 1
                for name, idx in per.items():
                    w.tag_add(name, *idx)
            return min(n, cap)

        def _anonymize_large(self, text, copy=False):
            """Testi molto grandi: a blocchi, con barra di avanzamento, senza evidenziazione."""
            opts, custom, ignore, reset = self._job_params()
            parts = []

            def func(progress, cancel):
                ix = ChangeIndex()
                counts = self.engine.process(text_blocks(text), parts.append, opts, custom, ignore,
                                             reset=reset, progress=progress, cancel=cancel, index=ix)
                full = "".join(parts)
                ctx = {"in": TextLines(text), "out": TextLines(full), "ix": ix,
                       "title": "Revisione prima/dopo"}
                return counts, full, ctx

            def finish(res, err):
                if err is not None:
                    self._job_error(err)
                    return
                counts, full, ctx = res
                for g in GROUP_COLOR:
                    self.inp.tag_remove(g, "1.0", "end")
                self._show_output(full, preview=True)
                self.nav = None
                self.last_file = None
                self.review_ctx = ctx
                self._refresh_map()
                hl = self._highlight_ix(ctx["ix"], in_widget=bool(self.inp.get("1.0", "1.1").strip()))
                self.status.set(f"(testo grande: evidenziate le prime {hl:,} sostituzioni visibili; tutto in "
                                "«🔍 Revisione»)  " + self._counts_text(counts))
                if copy:
                    self.copy_out()
            self.inp_preview = None
            self._run_task("Anonimizzo a blocchi", func, finish, determinate=True,
                           card=f"{len(text):,} caratteri")

        def anonymize_file(self, path=None):
            """File -> file, senza caricarlo nelle caselle di testo (consigliato oltre ~2 MB)."""
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            path = path or filedialog.askopenfilename(title="File da anonimizzare")
            if not path:
                return
            base, ext = os.path.splitext(path)
            dst = filedialog.asksaveasfilename(
                title="Salva il file anonimizzato come", defaultextension=ext,
                initialdir=os.path.dirname(path),
                initialfile=os.path.basename(base) + ".anonimizzato" + ext)
            if not dst:
                return
            if os.path.abspath(dst) == os.path.abspath(path):
                messagebox.showerror("Errore", "Il file di destinazione deve essere diverso dall'originale.")
                return
            tmp = dst + ".part"
            try:
                blocks, enc, bom, errors = open_text_source(path)
                out = open(tmp, "wb")
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            if bom:
                out.write(bom)
            opts, custom, ignore, reset = self._job_params()

            def func(progress, cancel):
                ix = ChangeIndex()
                counts = self.engine.process(blocks, lambda s: out.write(s.encode(enc, errors)),
                                             opts, custom, ignore, reset=reset, progress=progress,
                                             cancel=cancel, index=ix)
                ctx = None
                if enc == "utf-8":
                    out.flush()
                    ctx = {"in": FileLines(path, enc, errors, bom), "out": FileLines(tmp, enc, errors, bom),
                           "ix": ix, "title": "Revisione prima/dopo — " + os.path.basename(path)}
                return counts, ctx

            def finish(res, err):
                counts, ctx = res if err is None else (None, None)
                try:
                    out.close()
                except OSError:
                    pass
                if err is not None:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    self._job_error(err)
                    return
                try:
                    os.replace(tmp, dst)
                except OSError as e:
                    messagebox.showerror("Errore", str(e))
                    return
                self._refresh_map()
                self.nav = None
                self.last_file = dst
                msg = self._counts_text(counts)
                if ctx:
                    self._preview_file_result(path, dst, ctx, enc)
                self.status.set(f"Fatto → {dst}   |   {msg}")
                if ctx:
                    ctx["out"].path = dst
                    self.review_ctx = ctx
                note = ("La mappatura e' in memoria: se ti serve dopo aver chiuso il programma salvala "
                        "(scheda Mappatura → «Salva sessione»). «✔ Verifica» controlla il file prodotto.")
                if ctx and counts:
                    if messagebox.askyesno("Completato", f"File anonimizzato salvato in:\n{dst}\n\n{msg}\n\n"
                                           f"{note}\n\nAprire ora la revisione prima/dopo?"):
                        self.open_review()
                else:
                    messagebox.showinfo("Completato", f"File anonimizzato salvato in:\n{dst}\n\n{msg}\n\n{note}"
                                        + ("" if ctx else "\n\n(Revisione prima/dopo disponibile solo per file UTF-8.)"))
            try:
                fsz = os.path.getsize(path) / 1e6
            except OSError:
                fsz = 0
            self._run_task("Anonimizzo il file", func, finish, determinate=True,
                           card=f"{os.path.basename(path)} · {fsz:.1f} MB")

        def _preview_file_result(self, src, dst, ctx, enc):
            """Mostra nei riquadri l'anteprima (primi PREVIEW_CHARS) di originale e anonimizzato, evidenziata."""
            try:
                with open(src, "r", encoding=enc, errors="replace", newline=None) as f:
                    a = f.read(PREVIEW_CHARS)
                with open(dst, "r", encoding=enc, errors="replace", newline=None) as f:
                    b = f.read(PREVIEW_CHARS)
            except OSError:
                return
            note = f"\n\n… [ANTEPRIMA: primi {PREVIEW_CHARS:,} caratteri del file; l'originale e il risultato completi sono su disco] …"
            self.inp.delete("1.0", "end")
            self.inp.insert("1.0", a + (note if len(a) >= PREVIEW_CHARS else ""))
            self.out.config(state="normal")
            self.out.delete("1.0", "end")
            self.out.insert("1.0", b + (note if len(b) >= PREVIEW_CHARS else ""))
            self.out_full = None
            self.inp_preview = src if (len(a) >= PREVIEW_CHARS or len(b) >= PREVIEW_CHARS) else None
            self._highlight_ix(ctx["ix"], out_lines=b.count("\n") + 1)

        def open_batch(self):
            w = self.batch_win
            if w is not None:
                try:
                    w.deiconify()
                    w.lift()
                    return
                except tk.TclError:
                    pass
            self.batch_win = BatchWindow(self)

        def open_pcap(self):
            w = self.pcap_win
            if w is not None:
                try:
                    w.deiconify()
                    w.lift()
                    return
                except tk.TclError:
                    pass
            self.pcap_win = PcapWindow(self)

        def open_review(self):
            ctx = self.review_ctx
            if not ctx:
                messagebox.showinfo("Revisione", "Nessun risultato da rivedere: anonimizza prima un file "
                                    "o un testo grande (per i testi piccoli basta cliccare sui dati evidenziati).")
                return
            if not len(ctx["ix"]):
                messagebox.showinfo("Revisione", "Nessuna sostituzione effettuata.")
                return
            if self.review_win is not None:
                try:
                    self.review_win.destroy()
                except tk.TclError:
                    pass
            self.review_win = ReviewWindow(self, ctx, self._mono())

        def _refresh_map(self):
            self.tree.delete(*self.tree.get_children())
            rows = self.engine.faker.rows
            for cat, orig, fake in rows[:MAP_VIEW_MAX]:
                self.tree.insert("", "end", values=(GROUP_LABEL.get(GROUP.get(cat, "code"), cat) if cat != "name" else "Nome", orig, fake))
            if len(rows) > MAP_VIEW_MAX:
                self.tree.insert("", "end", values=(
                    "…", f"altre {len(rows) - MAP_VIEW_MAX:,} voci non mostrate", "(usa Esporta JSON)"))

        def _clip(self, s, msg):
            self.clipboard_clear()
            self.clipboard_append(s)
            self.status.set(msg)

        def copy_out(self):
            self._guarded(lambda: self._clip(self._out_text(), "Prompt anonimizzato copiato negli appunti."),
                          "Copia comunque")

        # -- verifica finale del risultato ----------------------------------------------
        def _guarded(self, action, label):
            """Esegue action(), dopo la verifica finale se attiva e se c'e' un risultato."""
            if self.verify_on.get() and not self.busy and self._out_text().strip():
                self.verify_now(action, label)
            else:
                action()

        def verify_now(self, action=None, label="Procedi"):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            opts, custom, ignore, _ = self._job_params()
            if action is None and self.last_file and os.path.exists(self.last_file):
                path = self.last_file

                def func(progress, cancel):
                    return self.engine.verify(open_text_source(path)[0], opts, custom, ignore,
                                              progress=progress, cancel=cancel)
                self._run_task("Verifico il file", func,
                               lambda r, err: self._verify_done(r, err, None, label), determinate=True)
                return
            text = self._out_text()
            if not text.strip():
                self.status.set("Niente da verificare: anonimizza prima un testo.")
                return
            if len(text) <= LARGE_TEXT:
                try:
                    r = self.engine.verify(text_blocks(text), opts, custom, ignore)
                except Exception as e:             # la verifica non deve mai bloccare la copia
                    self._verify_done(None, e, action, label)
                    return
                self._verify_done(r, None, action, label)
                return

            def func(progress, cancel):
                return self.engine.verify(text_blocks(text), opts, custom, ignore,
                                          progress=progress, cancel=cancel)
            self._run_task("Verifico il risultato", func,
                           lambda r, err: self._verify_done(r, err, action, label), determinate=True)

        def _verify_done(self, res, err, action, label):
            if err is not None:
                if isinstance(err, Cancelled):
                    self.status.set("Verifica annullata.")
                    return
                self.status.set(f"Verifica non riuscita ({type(err).__name__}): {err}")
                if action and messagebox.askyesno("Verifica", "La verifica non e' riuscita.\nProcedo comunque?"):
                    action()
                return
            findings, trunc, notes = res
            if not findings:
                self.status.set("✔ Verifica: nessun dato sospetto nel risultato." +
                                ("  " + " ".join(notes) if notes else ""))
                if action:
                    action()
                return
            decision = self._show_verify(findings, trunc, notes, action is not None, label)
            if decision == "proceed" and action:
                action()
            elif decision == "rerun":
                if self.nav is not None or self.last_file is None:
                    self.after(50, self.anonymize)
                else:
                    self.status.set("Liste aggiornate: riesegui l'anonimizzazione del file.")
            else:
                self.status.set(f"Verifica: {len(findings)} elementi sospetti nel risultato.")

        def show_guide(self):
            messagebox.showinfo("Guida rapida", (
                "1. CARICA il testo (incolla o apri un file) nel riquadro a sinistra.\n"
                "2. ANONIMIZZA: i dati sensibili diventano dati finti coerenti.\n"
                "3. COPIA il risultato e incollalo nella chat dell'IA.\n"
                "4. Quando l'IA risponde, incolla la risposta nella scheda «Ripristina risposta AI» "
                "e premi Ripristina: tornano i dati originali (anche in file Word/PDF).\n\n"
                "Altre sorgenti: PCAP (catture di rete) e Cartella (molti file insieme).\n"
                "Regole: scegli un PROFILO a sinistra; nella scheda «Liste» aggiungi termini, matricole (id:) "
                "e valori da non toccare.\n"
                "Controlla: revisione manuale, verifica con regole, IA locale opzionale."), parent=self)

        def open_llm_settings(self):
            LocalAIDialog(self)

        def ai_scan(self, mode, text=None, rerun=None, parent=None):
            """IA locale (opzionale). mode 'find': cerca altri dati nel testo ORIGINALE; 'review': controlla il RISULTATO.
            Le proposte si vedono in una finestra: l'utente sceglie cosa aggiungere alle liste del profilo."""
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            c = sanitize_llm(self.llm_cfg)
            if not c["model"]:
                if messagebox.askyesno("IA locale", "L'IA locale non e' ancora configurata.\nVuoi impostarla ora?",
                                       parent=parent or self):
                    self.open_llm_settings()
                return
            if text is None:
                text = self.inp.get("1.0", "end-1c") if mode == "find" else self._out_text()
            if not text.strip():
                self.status.set("Niente da controllare: " + ("scrivi o incolla un testo." if mode == "find"
                                                              else "anonimizza prima un testo."))
                return
            opts, _custom, _ign, _ = self._job_params()
            label = "L'IA locale cerca altri dati" if mode == "find" else "L'IA locale verifica il risultato"

            win = AIProgress(parent or self, "IA locale: " + ("ricerca di altri dati" if mode == "find" else "verifica"),
                             lambda: self.cancel_ev.set(), self.status)

            def report(phase, **kw):
                win.set(phase, **kw)                      # solo dati: la finestra li legge dal thread della GUI

            def func(progress, cancel):
                return llm_scan(text, c, mode, self.engine, opts, progress, cancel, report)

            def finish(res, err):
                try:
                    win.destroy()
                except tk.TclError:
                    pass
                if err is not None:
                    if isinstance(err, Cancelled):
                        self.status.set("IA locale: annullato.")
                    else:
                        self.status.set(f"IA locale: {err}")
                        messagebox.showerror("IA locale", f"{err}", parent=parent or self)
                    return
                findings, notes = res
                if not findings:
                    self.status.set("🤖 IA locale: nessun dato da segnalare." + ("  " + " ".join(notes) if notes else ""))
                    return
                if mode == "find":
                    head = f"🤖 L'IA locale propone {len(findings)} dati da censurare."
                    intro = ("Sono valori che i rilevatori automatici non hanno trovato. Controlla: i modelli piccoli "
                             "sbagliano. «Sostituisci sempre» li aggiunge ai termini del profilo; poi rianonimizza.")
                else:
                    head = f"🤖 L'IA locale segnala {len(findings)} possibili dati rimasti nel risultato."
                    intro = ("Possibili dati reali rimasti (i falsi generati sono gia' esclusi). Controlla: puo' sbagliare. "
                             "«Sostituisci sempre» li aggiunge ai termini del profilo; poi rianonimizza.")
                dlg = VerifyDialog(parent or self, findings, False, notes, False, "", head, intro)
                dlg.app = self
                (parent or self).wait_window(dlg)
                if dlg.result == "rerun":
                    if rerun:
                        rerun()
                    else:
                        self.after(50, self.anonymize)
            self._run_task(label, func, finish, determinate=True)

        def _show_verify(self, findings, trunc, notes, can_proceed, label):
            dlg = VerifyDialog(self, findings, trunc, notes, can_proceed, label)
            self.wait_window(dlg)
            return dlg.result

        def paste_and_run(self):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            try:
                txt = self.clipboard_get()
            except tk.TclError:
                return
            if len(txt) > LARGE_TEXT:      # non lo metto nemmeno nella casella: troppo lento
                self.inp.delete("1.0", "end")
                self._anonymize_large(txt, copy=True)
                return
            self.inp.delete("1.0", "end")
            self.inp.insert("1.0", txt)
            self.anonymize(copy=True)

        def open_file(self):
            p = filedialog.askopenfilename(title="Apri file di testo")
            if not p:
                return
            size = os.path.getsize(p)
            if size > 2_000_000:
                ans = messagebox.askyesnocancel(
                    "File grande",
                    f"Il file pesa {size / 1e6:.1f} MB.\n\n"
                    "SI  = anonimizzalo direttamente su file (consigliato: veloce, la finestra resta reattiva)\n"
                    "NO  = caricalo nell'editor (lento, la finestra potrebbe bloccarsi per un po')\n"
                    "ANNULLA = non fare nulla")
                if ans is None:
                    return
                if ans:
                    self.anonymize_file(p)
                    return
            self._load_into_editor(p, size)

        def _load_into_editor(self, p, size):
            """Legge il file a blocchi (thread) e lo inserisce nel riquadro a pezzi, con schermata di avanzamento."""
            if self.busy:
                return
            name = f"{os.path.basename(p)} · {size / 1e6:.1f} MB"

            def func(progress, cancel):
                import codecs
                dec, parts, done = codecs.getincrementaldecoder("utf-8")("replace"), [], 0
                with open(p, "rb") as f:
                    while True:
                        blk = f.read(1 << 22)
                        if not blk:
                            break
                        if cancel.is_set():
                            raise Cancelled()
                        parts.append(dec.decode(blk))
                        done += len(blk)
                        progress(0.5 * done / max(1, size))
                parts.append(dec.decode(b"", final=True))
                return "".join(parts)

            def finish(data, err):
                if err is not None:
                    self._job_error(err)
                    return
                self.inp_preview = None
                self.inp.delete("1.0", "end")
                total, pos, step = len(data), 0, 1_000_000
                self._set_busy(True, True)
                self._tc_show("Carico nel riquadro", name, True)
                self.cancel_ev = threading.Event()

                def tick():
                    nonlocal pos
                    if self.cancel_ev.is_set():
                        self._set_busy(False)
                        self.status.set("Caricamento annullato (testo parziale nel riquadro).")
                        return
                    self.inp.insert("end", data[pos:pos + step])
                    pos += step
                    self._tc_update(0.5 + 0.5 * min(1.0, pos / max(1, total)))
                    self.prog.configure(value=(0.5 + 0.5 * min(1.0, pos / max(1, total))) * 100)
                    if pos < total:
                        self.after(1, tick)
                    else:
                        self._set_busy(False)
                        self.inp.see("1.0")
                        self.status.set(f"Caricato: {os.path.basename(p)} ({total:,} caratteri). "
                                        "Premi «▶ Anonimizza» per procedere.")
                self.after(1, tick)
            self._run_task("Leggo il file", func, finish, determinate=True, card=name)

        def save_out(self):
            self._guarded(self._save_out_now, "Salva comunque")

        def _save_out_now(self):
            p = filedialog.asksaveasfilename(defaultextension=".txt", title="Salva prompt anonimizzato")
            if p:
                with open(p, "w", encoding="utf-8", errors="replace", newline="") as f:
                    f.write(self._out_text())

        def clear(self):
            for w in (self.inp, self.out):
                w.delete("1.0", "end")
            self.out_full = None
            self.nav = None
            self._ix_sig = None
            self.last_file = None
            self.review_ctx = None
            self.status.set("Pulito.")

        def reset_map(self):
            self.engine.reset()
            self._refresh_map()
            self.status.set("Mappatura azzerata: i prossimi falsi saranno diversi.")

        def _map_json(self):
            return json.dumps([{"tipo": c, "originale": o, "falso": f}
                               for c, o, f in self.engine.faker.rows], ensure_ascii=False, indent=2)

        def copy_map(self):
            self._clip(self._map_json(), "Mappatura copiata (JSON).")

        def export_map(self):
            p = filedialog.asksaveasfilename(defaultextension=".json", title="Esporta mappatura")
            if p:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(self._map_json())

        # -- libreria di sessioni: salvataggio automatico, finestre «Sessioni» e «Ripristina» ----------
        def ensure_session_password(self, parent):
            """Se il salvataggio automatico e' cifrato e manca la password, la chiede (due volte). False se annullato."""
            if not (self.sess_auto.get() and self.sess_encrypt.get()) or self.session_pw:
                return True
            while True:
                pw = simpledialog.askstring("Password delle sessioni",
                                            "Password per cifrare le sessioni salvate automaticamente.\n"
                                            "Non viene scritta su disco: senza di essa non potrai riaprirle.",
                                            show="*", parent=parent)
                if not pw:
                    return False
                pw2 = simpledialog.askstring("Password delle sessioni", "Ripeti la password:", show="*", parent=parent)
                if pw2 is None:
                    return False
                if pw == pw2:
                    self.session_pw = pw
                    return True
                messagebox.showerror("Sessione", "Le due password non coincidono.", parent=parent)

        def autosave_session(self, kind, source="", extra_dir=None):
            """Salva la mappatura attuale nella libreria (e accanto all'output). Restituisce una frase di stato."""
            if not self.sess_auto.get():
                return ""
            st = self.engine.faker.export_state()
            if not st["rows"]:
                return ""
            pw = self.session_pw if self.sess_encrypt.get() else None
            if self.sess_encrypt.get() and not pw:
                return "Sessione NON salvata: manca la password."
            try:
                paths = session_autosave(st, kind, source, pw, extra_dir)
            except OSError as e:
                return f"Sessione non salvata: {e}"
            self.last_session = paths[0]
            if self.sessions_win is not None and self.sessions_win.winfo_exists():
                self.sessions_win.refresh()
            return (f"Sessione salvata ({len(st['rows']):,} voci" + (", cifrata" if pw else ", IN CHIARO") +
                    f"): {os.path.basename(paths[0])}")

        def open_sessions(self):
            if self.sessions_win is not None and self.sessions_win.winfo_exists():
                self.sessions_win.refresh()
                self.sessions_win.lift()
                return
            self.sessions_win = SessionsWindow(self)

        def open_restore(self, session_path=None):
            if self.restore_win is not None and self.restore_win.winfo_exists():
                self.restore_win._fill_maps(session_path)
                self.restore_win.lift()
                return
            self.restore_win = RestoreWindow(self, session_path)

        # -- sessione: salva / ricarica la mappatura (opzionalmente con password) ----------
        def save_session(self):
            f = self.engine.faker
            if not f.rows:
                messagebox.showinfo("Sessione", "La mappatura e' vuota: non c'e' nulla da salvare.")
                return
            pw = simpledialog.askstring(
                "Password (facoltativa)",
                "Il file contiene i dati ORIGINALI.\nScrivi una password per cifrarlo, oppure lascia vuoto "
                "per salvarlo in chiaro:", show="*", parent=self)
            if pw is None:
                return
            if pw:
                pw2 = simpledialog.askstring("Password", "Ripeti la password:", show="*", parent=self)
                if pw2 is None:
                    return
                if pw2 != pw:
                    messagebox.showerror("Sessione", "Le due password non coincidono.")
                    return
            p = filedialog.asksaveasfilename(
                defaultextension=".json", title="Salva sessione", initialfile="sessione_anonimizzazione.json",
                filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                data = session_dumps(f.export_state(), pw or None)
                tmp = p + ".part"
                with open(tmp, "w", encoding="utf-8") as fh:
                    fh.write(data)
                os.replace(tmp, p)
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            self.status.set(f"Sessione salvata ({len(f.rows):,} voci, " +
                            ("cifrata con password" if pw else "IN CHIARO") + f") → {p}")

        def load_session(self):
            p = filedialog.askopenfilename(title="Carica sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError) as e:
                messagebox.showerror("Errore", str(e))
                return
            pw = None
            st = None
            for attempt in range(3):
                if session_is_encrypted(text):
                    pw = simpledialog.askstring("Password", "Il file e' protetto. Password:", show="*", parent=self)
                    if pw is None:
                        return
                try:
                    st = session_loads(text, pw)
                    break
                except SessionError as e:
                    if session_is_encrypted(text) and attempt < 2 and "Password" in str(e):
                        messagebox.showerror("Sessione", str(e) + " Riprova.")
                        continue
                    messagebox.showerror("Sessione", str(e))
                    return
            if st is None:
                return
            if self.engine.faker.rows and not messagebox.askyesno(
                    "Carica sessione", "La mappatura attuale verra' sostituita da quella del file.\nContinuo?"):
                return
            try:
                self.engine.load_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}")
                return
            self.persist.set(True)         # altrimenti il prossimo job azzererebbe la mappatura
            self._refresh_map()
            self.status.set(f"Sessione caricata: {len(self.engine.faker.rows):,} voci. "
                            "Ora puoi ripristinare le risposte dell'AI (scheda «Ripristina»).")

        def restore(self):
            txt = self.resp.get("1.0", "end-1c")
            self.restored.delete("1.0", "end")
            self.restored.insert("1.0", self.engine.restore(txt, self.restore_numbers.get()))
            self.status.set("Dati originali ripristinati nella risposta.")

        def copy_restored(self):
            self._clip(self.restored.get("1.0", "end-1c"), "Risposta ripristinata copiata.")
# @module: app_main | Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI


def main():
    if "--list-profiles" in sys.argv:
        cfg = load_config() or default_config()
        for n in cfg["profiles"]:
            print(("* " if n == cfg["active_profile"] else "  ") + n)
        return
    if "--zeek-status" in sys.argv:
        print(zeek_status_text("auto", True))
        return
    if "--zeek-pull" in sys.argv:
        ok, msg = zeek_pull_image()
        print(msg)
        sys.exit(0 if ok else 1)
    if "--sessions" in sys.argv:
        for it in session_list():
            print(f"{it['created'][:16]}  {it['entries']:>7,} voci  {'cifrata' if it['encrypted'] else 'chiaro '}  "
                  f"{SESSION_KINDS.get(it['kind'], it['kind'] or '-'):9} {it['path']}")
        return
    if "--restore" in sys.argv:
        # --restore FILE|CARTELLA --session SESSIONE.json [-o OUTPUT] [--no-numbers]
        args = [a for a in sys.argv[1:] if a != "--restore"]
        no_num = "--no-numbers" in args
        args = [a for a in args if a != "--no-numbers"]

        def take(flag):
            if flag in args:
                k = args.index(flag)
                v = args[k + 1] if k + 1 < len(args) else None
                del args[k:k + 2]
                return v
        sess, out_path = take("--session"), take("-o")
        if not sess or len(args) != 1:
            print("Uso: --restore FILE|CARTELLA --session SESSIONE.json [-o OUTPUT] [--no-numbers]\n"
                  "     (password della sessione: variabile PA_SESSION_PASSWORD, altrimenti la chiede)", file=sys.stderr)
            sys.exit(2)
        src = args[0]
        try:
            with open(sess, "r", encoding="utf-8") as fh:
                text = fh.read()
            pw = None
            if session_is_encrypted(text):
                pw = os.environ.get("PA_SESSION_PASSWORD") or __import__("getpass").getpass("Password della sessione: ")
            fk = Faker()
            fk.import_state(session_loads(text, pw))
        except (OSError, SessionError, ValueError, TypeError, KeyError) as e:
            print(f"Sessione non valida: {e}", file=sys.stderr)
            sys.exit(1)
        try:
            if os.path.isdir(src):
                dst = out_path or src.rstrip("/\\") + "_ripristinato"
                if os.path.abspath(dst) == os.path.abspath(src):
                    print("L'output deve essere diverso dalla cartella di origine.", file=sys.stderr)
                    sys.exit(2)
                tot = 0
                for rel, st, info in restore_folder(fk, src, dst, not no_num):
                    print(f"{st:8} {rel}" + (f"  ({info} valori)" if st == "ok" else f"  ({info})"), file=sys.stderr)
                    tot += info if st == "ok" else 0
                print(f"Ripristinati {tot} valori in {dst}", file=sys.stderr)
            else:
                if out_path:
                    n = restore_file(fk, src, out_path, not no_num)
                    print(f"Ripristinati {n} valori in {out_path}", file=sys.stderr)
                    for note in RESTORE_NOTES:
                        print(f"Avviso: {note}", file=sys.stderr)
                elif os.path.splitext(src)[1].lower() in DOC_EXTS:
                    print("Per Word/Excel/PowerPoint/OpenDocument/PDF indica il file di uscita con -o.", file=sys.stderr)
                    sys.exit(2)
                else:
                    blocks, _e, _b, _er = open_text_source(src)
                    sys.stdout.buffer.write(fk.restore("".join(b for b, _f in blocks), not no_num).encode("utf-8", "replace"))
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            print(f"Errore: {e}", file=sys.stderr)
            sys.exit(1)
        return
    if "--pcap" in sys.argv:
        # --pcap file.pcap [-o out.txt] [--profile NOME] [--engine auto|internal|tshark]
        args = [a for a in sys.argv[1:] if a != "--pcap"]

        def take(flag):
            if flag in args:
                k = args.index(flag)
                v = args[k + 1] if k + 1 < len(args) else None
                del args[k:k + 2]
                return v
        out_path, prof_name, eng, zeek_mode = take("-o"), take("--profile"), take("--engine"), take("--zeek")
        cfg = load_config() or default_config()
        prof = get_profile(cfg, prof_name)
        if prof is None or not args:
            print("Uso: --pcap file.pcap [-o out.txt] [--profile NOME] [--engine auto|internal|tshark] "
                  "[--zeek off|auto|native|wsl|docker]", file=sys.stderr)
            sys.exit(2)
        pc = dict(prof["pcap"])
        if eng:
            pc["engine"] = eng
        if zeek_mode:
            pc["zeek"] = zeek_mode
        opts = dict(prof["options"])
        opts["num"] = dict(prof["number_options"])
        exe = find_tshark(cfg.get("tshark_path", ""))
        try:
            res = pcap_to_text(Anonymizer(), args[0], pc, opts, prof["custom_terms"], prof["ignore_values"],
                               tshark=exe)
        except PcapError as e:
            print(f"File non valido: {e}", file=sys.stderr)
            sys.exit(1)
        for n in res.notes:
            print(n, file=sys.stderr)
        if out_path:
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(res.text)
        else:
            sys.stdout.buffer.write(res.text.encode("utf-8", "replace"))
        return
    if "--cli" in sys.argv:
        args = [a for a in sys.argv[1:] if a != "--cli"]
        out_path = None
        if "-o" in args:                      # --cli file_in -o file_out
            k = args.index("-o")
            out_path = args[k + 1] if k + 1 < len(args) else None
            del args[k:k + 2]
        prof_name = None
        if "--profile" in args:               # --cli --profile "Rete e log" file_in
            k = args.index("--profile")
            prof_name = args[k + 1] if k + 1 < len(args) else None
            del args[k:k + 2]
        cfg = load_config() or default_config()   # stesse impostazioni salvate dalla GUI
        prof = get_profile(cfg, prof_name)
        if prof is None:
            print(f"Profilo «{prof_name}» non trovato. Disponibili: " + ", ".join(cfg["profiles"]),
                  file=sys.stderr)
            sys.exit(2)
        opts = dict(prof["options"])
        opts["num"] = dict(prof["number_options"])
        if args:
            blocks, enc, bom, errors = open_text_source(args[0])
        else:
            blocks, enc, bom, errors = text_blocks(sys.stdin.read()), "utf-8", b"", "surrogateescape"
        out = open(out_path, "wb") if out_path else sys.stdout.buffer
        if bom:
            out.write(bom)
        Anonymizer().process(blocks, lambda s: out.write(s.encode(enc, errors)), opts,
                             prof["custom_terms"], prof["ignore_values"])
        out.flush()
        if out_path:
            out.close()
        return
    if tk is None:
        print("Tkinter non disponibile: installalo (es. sudo apt install python3-tk) "
              "oppure usa --cli.")
        sys.exit(1)
    App().mainloop()


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()                 # exe di PyInstaller: i processi figli ripartono da qui
    main()
