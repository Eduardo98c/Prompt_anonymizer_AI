# -*- coding: utf-8 -*-
"""Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

from collections import namedtuple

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


DEFAULT_OPTS = {k: d for k, _, d in OPTIONS}
