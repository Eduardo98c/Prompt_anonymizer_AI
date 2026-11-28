# -*- coding: utf-8 -*-
"""PCAP: integrazione opzionale con tshark (Wireshark)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from .pcap_defs import PCAP_DETAIL
from .textio import Cancelled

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


def _popen(cmd):
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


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


def run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None):
    """Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),
    gerarchia dei protocolli e informazioni 'expert'. Restituisce un dict per render_report."""
    cap = PCAP_DETAIL[cfg.get("detail", "normal")]
    res = {"lines": [], "seen": 0, "phs": "", "expert": ""}
    fields = ["frame.number", "frame.time_relative", "_ws.col.Protocol", "_ws.col.Source",
              "_ws.col.Destination", "frame.len", "_ws.col.Info", "dns.qry.name", "http.host",
              "tls.handshake.extensions_server_name"]
    cmd = _tshark_cmd(exe, path, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f")
    for f in fields:
        cmd += ["-e", f]
    p = _popen(cmd)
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
            parts += [""] * (10 - len(parts))
            seen += 1
            no, t, proto, s, d, ln, info = parts[:7]
            names = [x for x in parts[7:10] if x]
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
        err = p.stderr.read().decode("utf-8", "replace").strip()
    except Cancelled:
        raise
    except (OSError, subprocess.TimeoutExpired) as e:
        err = str(e)
    res["lines"], res["seen"] = sel, seen
    if not sel and notes is not None:
        notes.append("tshark non ha restituito pacchetti" + (f": {err.splitlines()[0][:160]}" if err else "."))
    try:
        res["phs"], _ = _tshark_text(exe, path, ["-q", "-z", "io,phs"], cancel)
        res["expert"], _ = _tshark_text(exe, path, ["-q", "-z", "expert"], cancel)
    except OSError:
        pass
    return res
