# -*- coding: utf-8 -*-
"""PCAP: integrazione opzionale con tshark (Wireshark)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from .checks import _EitherSet, _cpus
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
