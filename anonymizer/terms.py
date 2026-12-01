# -*- coding: utf-8 -*-
"""Termini personalizzati (word:/name:/regex:/id:), import da CSV/TXT, unione di liste

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import codecs
import re
from collections import Counter
from .data_names import PARTICLES
from .patterns import RE_WORD
from .textio import _TERM_CACHE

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
            res = (re.compile(r"(?<![A-Za-z0-9_])(?:" + "".join(out) + r")(?![A-Za-z0-9_])", re.I), None)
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
