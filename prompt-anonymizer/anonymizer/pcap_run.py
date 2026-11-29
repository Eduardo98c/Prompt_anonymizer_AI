# -*- coding: utf-8 -*-
"""PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
from collections import Counter, namedtuple
from .constants import DEFAULT_OPTS
from .pcap_analyzer import PcapAnalyzer
from .pcap_defs import PcapError, pcap_rules, sanitize_pcap
from .pcap_reader import iter_pcap
from .pcap_report import SPECIAL_IGNORE, render_report
from .pcap_tshark import run_tshark
from .textio import Cancelled, LIGHT_TEXT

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
             secrets=cfg["auth"], kv=cfg["auth"], urlcred=cfg["auth"], entropy=cfg["auth"])
    return o


PcapLoaded = namedtuple("PcapLoaded", "an ts notes key")


def pcap_key(path, cfg, tshark):
    """Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
    per tutte le altre spunte basta rigenerare il report dai dati gia' letti."""
    try:
        st = os.stat(path)
        sig = (st.st_size, st.st_mtime_ns)
    except OSError:
        sig = None
    use_ts = tshark if cfg["engine"] in ("auto", "tshark") else None
    return (os.path.abspath(path), sig, cfg["detail"], use_ts)


def pcap_load(path, cfg, cancel=None, progress=None, tshark=None):
    """Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola."""
    cfg = sanitize_pcap(cfg)
    notes = []
    prog = progress or (lambda f: None)
    use_ts = tshark if cfg["engine"] in ("auto", "tshark") else None
    if cfg["engine"] == "tshark" and not tshark:
        notes.append("tshark non trovato: uso il lettore interno.")
    an = pcap_analyze(path, cfg, cancel, lambda f: prog(f * (0.55 if use_ts else 0.85)))
    ts = None
    if use_ts:
        ts = run_tshark(use_ts, path, an.pkts, cfg, cancel, lambda f: prog(0.55 + f * 0.35), notes)
    return PcapLoaded(an, ts, notes, pcap_key(path, cfg, tshark))


def pcap_render(engine, loaded, path, cfg, profile_opts, custom="", ignore="", cancel=None, progress=None):
    """Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
    riferite ai due testi interi, per l'evidenziazione."""
    cfg = sanitize_pcap(cfg)
    an, ts, notes = loaded.an, loaded.ts, list(loaded.notes)
    prog = progress or (lambda f: None)
    secs = render_report(an, cfg, path, ts)
    opts = pcap_engine_opts(cfg, profile_opts)
    ign = (ignore + "\n" if ignore else "") + SPECIAL_IGNORE
    out, counts, orig, items = [], Counter(), [], []
    o_in = o_out = 0
    for i, rep in enumerate(secs):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        txt = rep.text()
        orig.append(txt)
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
