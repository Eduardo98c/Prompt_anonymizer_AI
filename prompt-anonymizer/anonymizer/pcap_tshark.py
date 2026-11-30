# -*- coding: utf-8 -*-
"""PCAP: integrazione opzionale con tshark (Wireshark)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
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


SIDE_PASS_PACKETS = 300000                      # pacchetti sui quali girano le passate accessorie di tshark


SIDE_PASS_TIMEOUT = 240                         # secondi massimi per ciascuna


def run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None):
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
