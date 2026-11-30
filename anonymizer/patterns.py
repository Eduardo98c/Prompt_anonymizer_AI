# -*- coding: utf-8 -*-
"""Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import re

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
