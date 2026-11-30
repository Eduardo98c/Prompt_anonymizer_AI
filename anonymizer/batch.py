# -*- coding: utf-8 -*-
"""Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import codecs
import datetime
import os
import re
import time
from collections import Counter, namedtuple
from .constants import GROUP, GROUP_LABEL
from .pcap_defs import sanitize_pcap
from .pcap_report import coverage_lines, coverage_short
from .pcap_run import pcap_to_text
from .textio import Cancelled, open_text_source, text_blocks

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
