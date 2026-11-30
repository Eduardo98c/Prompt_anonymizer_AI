# -*- coding: utf-8 -*-
"""Libreria di sessioni di mappatura su disco (salvataggio automatico, elenco, unione) e ripristino di cartelle

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import re
import time
from .batch import BATCH_SUMMARY, PCAP_EXTS, _looks_binary
from .config import config_path
from .restore_docs import DOC_EXTS, OFFICE_EXTS, RESTORE_NOTES, restore_office, restore_pdf
from .session import SESSION_FORMAT, SessionError, session_dumps, session_info, session_loads
from .textio import Cancelled, chunk_stream, open_text_source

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
