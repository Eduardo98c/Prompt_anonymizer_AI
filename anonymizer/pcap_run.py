# -*- coding: utf-8 -*-
"""PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import os
import re
import threading
import time
from collections import Counter, namedtuple
from .checks import _EitherSet, trie_regex
from .constants import DEFAULT_OPTS
from .patterns import RE_IPV4
from .pcap_analyzer import PcapAnalyzer, is_safe_host, is_special_ip, is_special_mac
from .pcap_defs import PcapError, pcap_rules, sanitize_pcap
from .pcap_reader import iter_pcap
from .pcap_report import KEEP_WORDS, SPECIAL_IGNORE, render_report
from .pcap_tshark import run_tshark
from .pcap_zeek import find_zeek, run_zeek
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
