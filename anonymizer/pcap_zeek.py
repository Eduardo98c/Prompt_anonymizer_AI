# -*- coding: utf-8 -*-
"""PCAP: integrazione opzionale con Zeek (installazione nativa, WSL o container Docker)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import heapq
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, namedtuple
from .textio import Cancelled

# ---- Zeek (opzionale) ---------------------------------------------------------------------------------------------
ZEEK_IMAGE = "zeek/zeek:latest"


ZEEK_TIMEOUT = 3 * 3600                       # secondi massimi per una cattura


ZeekRunner = namedtuple("ZeekRunner", "kind exe label")        # kind: native | wsl | docker


ZEEK_KINDS = (("native", "Installazione locale"), ("wsl", "WSL (Windows Subsystem for Linux)"),
              ("docker", "Container Docker"))


_ZEEK_NATIVE_PATHS = ("/opt/zeek/bin/zeek", "/usr/local/zeek/bin/zeek", "/usr/bin/zeek", "/usr/local/bin/zeek",
                      "/opt/homebrew/bin/zeek", "/opt/bro/bin/bro")


_ZEEK_PROBE = {"t": 0.0, "res": None}


def _quick(cmd, timeout=20):
    """Esegue un comando breve: (codice, output testo) oppure (None, '') se non parte o scade."""
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **kw)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    raw = p.stdout or b""
    txt = raw.decode("utf-16-le", "replace") if b"\x00" in raw[:200] else raw.decode("utf-8", "replace")
    return p.returncode, txt.replace("\x00", "").strip()


def zeek_probe(refresh=False):
    """Controlla i tre modi di avere Zeek. Restituisce {kind: dict(ok, msg, runner, can_pull)} (cache di 60 s)."""
    if not refresh and _ZEEK_PROBE["res"] is not None and time.time() - _ZEEK_PROBE["t"] < 60:
        return _ZEEK_PROBE["res"]
    res = {}
    # 1) locale (Linux/macOS, o Windows se installato)
    exe = shutil.which("zeek") or shutil.which("bro") or next((p for p in _ZEEK_NATIVE_PATHS if os.path.isfile(p)), None)
    if exe:
        rc, out = _quick([exe, "--version"], 15)
        ok = rc == 0
        res["native"] = dict(ok=ok, runner=ZeekRunner("native", exe, "Zeek locale") if ok else None, can_pull=False,
                             msg=(f"Trovato: {exe} ({out.splitlines()[0][:60]})" if ok and out else
                                  f"Trovato {exe} ma non parte." if not ok else f"Trovato: {exe}"))
    else:
        res["native"] = dict(ok=False, runner=None, can_pull=False, msg="Non installato in locale.")
    # 2) WSL (solo Windows)
    if sys.platform.startswith("win"):
        wsl = shutil.which("wsl")
        if not wsl:
            res["wsl"] = dict(ok=False, runner=None, can_pull=False, msg="WSL non presente.")
        else:
            rc, out = _quick([wsl, "-e", "sh", "-c", "command -v zeek || ls /opt/zeek/bin/zeek /usr/local/zeek/bin/zeek "
                                                     "2>/dev/null | head -1"], 40)
            path = out.splitlines()[0].strip() if out else ""
            if rc == 0 and path.startswith("/"):
                res["wsl"] = dict(ok=True, can_pull=False, runner=ZeekRunner("wsl", path, "Zeek in WSL"),
                                  msg=f"Trovato in WSL: {path}")
            elif rc is None or (rc != 0 and not path):
                res["wsl"] = dict(ok=False, runner=None, can_pull=False,
                                  msg="WSL presente ma nessuna distribuzione avviabile." if rc is None or "distribut" in
                                  out.lower() else "WSL presente, ma Zeek non e' installato nella distribuzione predefinita.")
            else:
                res["wsl"] = dict(ok=False, runner=None, can_pull=False,
                                  msg="WSL presente, ma Zeek non e' installato nella distribuzione predefinita.")
    else:
        res["wsl"] = dict(ok=False, runner=None, can_pull=False, msg="Solo su Windows.")
    # 3) Docker
    dk = shutil.which("docker")
    if not dk:
        res["docker"] = dict(ok=False, runner=None, can_pull=False, msg="Docker non installato.")
    else:
        rc, out = _quick([dk, "info", "--format", "{{.ServerVersion}}"], 25)
        if rc != 0:
            res["docker"] = dict(ok=False, runner=None, can_pull=False,
                                 msg="Docker installato ma non in esecuzione: avvialo e riprova.")
        else:
            rc2, _o = _quick([dk, "image", "inspect", ZEEK_IMAGE], 25)
            if rc2 == 0:
                res["docker"] = dict(ok=True, can_pull=False, runner=ZeekRunner("docker", dk, "Zeek in Docker"),
                                     msg=f"Immagine {ZEEK_IMAGE} pronta.")
            else:
                res["docker"] = dict(ok=False, can_pull=True, runner=ZeekRunner("docker", dk, "Zeek in Docker"),
                                     msg=f"Docker attivo, immagine {ZEEK_IMAGE} da scaricare (circa 1 GB, una volta sola).")
    _ZEEK_PROBE["t"], _ZEEK_PROBE["res"] = time.time(), res
    return res


def find_zeek(mode="auto", refresh=False):
    """(ZeekRunner | None, messaggio). mode: auto (locale, poi WSL, poi Docker) | native | wsl | docker | off."""
    if mode in ("off", "", None):
        return None, "disattivato"
    probe = zeek_probe(refresh)
    order = ("native", "wsl", "docker") if mode == "auto" else (mode,)
    why = []
    for k in order:
        st = probe.get(k)
        if st and st["ok"]:
            return st["runner"], st["msg"]
        if st:
            why.append(f"{dict(ZEEK_KINDS)[k]}: {st['msg']}")
    return None, " | ".join(why) if why else "nessun metodo disponibile"


def zeek_status_text(mode="auto", refresh=False):
    """Righe di stato per la GUI."""
    probe = zeek_probe(refresh)
    lines = []
    for k, lab in ZEEK_KINDS:
        st = probe.get(k, {})
        lines.append(f"{'●' if st.get('ok') else '○'} {lab}: {st.get('msg', '-')}")
    runner, _why = find_zeek("auto" if mode in ("off", "auto") else mode)
    lines.append("→ Verra' usato: " + (f"{runner.label}" if runner else "nessuno (Zeek non disponibile)"))
    return "\n".join(lines)


def _kill_proc(p):
    try:
        p.kill()
    except OSError:
        pass


def zeek_pull_image(cancel=None, progress=None):
    """Scarica l'immagine Docker di Zeek. Restituisce (ok, messaggio)."""
    dk = shutil.which("docker")
    if not dk:
        return False, "Docker non installato."
    errf = tempfile.TemporaryFile()
    kw = {}
    if sys.platform.startswith("win"):
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    p = subprocess.Popen([dk, "pull", ZEEK_IMAGE], stdout=errf, stderr=subprocess.STDOUT, **kw)
    t0 = time.time()
    while p.poll() is None:
        if cancel is not None and cancel.is_set():
            _kill_proc(p)
            raise Cancelled()
        if time.time() - t0 > 3600:
            _kill_proc(p)
            return False, "Tempo scaduto durante il download."
        if progress:
            progress(min(0.95, 1 - 1 / (1 + (time.time() - t0) / 90.0)))
        time.sleep(0.4)
    errf.seek(0)
    tail = errf.read().decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
    zeek_probe(True)
    return p.returncode == 0, ("Immagine scaricata." if p.returncode == 0 else f"Download non riuscito: {tail[0][:200]}")


def _win_to_wsl(path):
    """C:\\dir\\file -> /mnt/c/dir/file (None se non e' un percorso con lettera di unita')."""
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", path) or re.match(r"^([A-Za-z]):[\\/](.*)$", os.path.abspath(path))
    if not m:
        return None
    return "/mnt/" + m.group(1).lower() + "/" + m.group(2).replace("\\", "/")


ZEEK_SKIP_LOGS = {"packet_filter", "loaded_scripts", "stats", "telemetry", "broker", "cluster", "prof", "communication",
                  "conn-summary", "analyzer", "capture_loss"}


ZEEK_ROWS = {"compact": 20, "normal": 60, "full": 300, "max": 2000}


ZEEK_MAX_KEYS = 300000                       # limite di chiavi distinte nelle statistiche (memoria su catture enormi)


def _zeek_command(runner, path, tmp, name):
    q = shlex.quote
    if runner.kind == "native":
        return [runner.exe, "-C", "-r", os.path.abspath(path), "LogAscii::use_json=T"], tmp, None
    if runner.kind == "wsl":
        pw, tw = _win_to_wsl(path), _win_to_wsl(tmp)
        if not pw or not tw:
            return None, tmp, "percorso non raggiungibile da WSL (usa un file su un'unita' locale, es. C:\\)"
        # la lettura da /mnt/c (9p) e' molto lenta: il pcap viene copiato nel disco di WSL, Zeek lavora li' e i log tornano
        shcmd = (f"w=$(mktemp -d /tmp/pa_zeek_XXXXXX) && cp {q(pw)} \"$w/in.pcap\" && cd \"$w\" && "
                 f"{q(runner.exe)} -C -r in.pcap LogAscii::use_json=T; cp \"$w\"/*.log {q(tw)}/ 2>/dev/null; "
                 f"cd /tmp; rm -rf \"$w\"")
        return [shutil.which("wsl") or "wsl", "-e", "sh", "-c", shcmd], tmp, None
    if _zeek_docker_stdin():
        # Windows/macOS: il bind mount di una cartella dell'host e' lento (9p/virtiofs); il pcap entra dallo stdin
        cmd = [runner.exe, "run", "--rm", "-i", "--name", name, "-v", f"{tmp}:/out", "-w", "/out", ZEEK_IMAGE,
               "sh", "-c", "cat > /tmp/in.pcap && zeek -C -r /tmp/in.pcap LogAscii::use_json=T"]
        return cmd, tmp, None
    cmd = [runner.exe, "run", "--rm", "--name", name, "-v", f"{os.path.dirname(os.path.abspath(path))}:/data:ro",
           "-v", f"{tmp}:/out", "-w", "/out"]
    if hasattr(os, "getuid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    cmd += [ZEEK_IMAGE, "zeek", "-C", "-r", "/data/" + os.path.basename(path), "LogAscii::use_json=T"]
    return cmd, tmp, None


def _zeek_docker_stdin():
    return os.environ.get("PA_ZEEK_DOCKER_STDIN", "1" if not sys.platform.startswith("linux") else "0") == "1"


def run_zeek(runner, path, cfg, cancel=None, progress=None, notes=None):
    """Esegue Zeek sul pcap e legge i log JSON. Restituisce dict per render_report (o None se fallisce)."""
    cap = ZEEK_ROWS[cfg.get("detail", "normal")]
    tmp = tempfile.mkdtemp(prefix="pa_zeek_")
    name = f"pa_zeek_{os.getpid()}_{int(time.time())}"
    try:
        cmd, cwd, bad = _zeek_command(runner, path, tmp, name)
        if bad:
            if notes is not None:
                notes.append(f"Zeek non eseguito: {bad}.")
            return None
        errf = tempfile.TemporaryFile()
        kw = {}
        if sys.platform.startswith("win"):
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        fin = None
        try:
            if runner.kind == "docker" and _zeek_docker_stdin():
                fin = open(path, "rb")
                kw["stdin"] = fin
            p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=errf, **kw)
        except OSError as e:
            if fin:
                fin.close()
            if notes is not None:
                notes.append(f"Zeek non eseguito: {e}")
            return None
        t0 = time.time()
        while p.poll() is None:
            stop = cancel is not None and cancel.is_set()
            if stop or time.time() - t0 > ZEEK_TIMEOUT:
                _kill_proc(p)
                if runner.kind == "docker":
                    _quick([runner.exe, "kill", name], 15)
                if stop:
                    raise Cancelled()
                if notes is not None:
                    notes.append("Zeek: tempo massimo superato, risultati parziali.")
                break
            if progress:
                progress(min(0.9, 1 - 1 / (1 + (time.time() - t0) / 120.0)))
            time.sleep(0.3)
        if fin:
            fin.close()
        errf.seek(0)
        err = errf.read(3000).decode("utf-8", "replace").strip()
        logs = sorted(f for f in os.listdir(tmp) if f.endswith(".log"))
        if not logs:
            if notes is not None:
                notes.append("Zeek non ha prodotto log" + (f": {err.splitlines()[-1][:160]}" if err else "."))
            return None
        zk = _zeek_read_logs(tmp, logs, cap, cancel)
        zk["kind"], zk["err"] = runner.label, err[:300]
        if progress:
            progress(1.0)
        return zk
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _zeek_num(x):
    return x if isinstance(x, (int, float)) else 0


def _zeek_read_logs(tmp, logs, cap, cancel):
    """Per ogni log: numero di righe, prime righe e, per conn.log, aggregati (servizi, stati, maggiori per byte)."""
    out = {"logs": {}, "t0": None}
    for fn in logs:
        name = fn[:-4]
        if name in ZEEK_SKIP_LOGS:
            continue
        n, rows, extra = 0, [], []
        top = []                                     # heap (byte, n, riga): le piu' pesanti
        svc, state, rc = Counter(), Counter(), Counter()
        qn = Counter()
        try:
            fh = open(os.path.join(tmp, fn), "r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for ln in fh:
                if (n & 0x3FFF) == 0 and cancel is not None and cancel.is_set():
                    raise Cancelled()
                try:
                    d = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(d, dict):
                    continue
                n += 1
                ts = d.get("ts")
                if isinstance(ts, (int, float)) and (out["t0"] is None or ts < out["t0"]):
                    out["t0"] = ts
                if name == "conn":
                    svc[d.get("service") or "-"] += 1
                    cs = d.get("conn_state") or "-"
                    state[cs] += 1
                    b = _zeek_num(d.get("orig_bytes")) + _zeek_num(d.get("resp_bytes"))
                    if len(rows) < cap // 2:
                        rows.append(d)
                    elif len(top) < cap // 2:
                        heapq.heappush(top, (b, n, d))
                    elif b > top[0][0]:
                        heapq.heapreplace(top, (b, n, d))
                    if cs not in ("SF", "S1", "S2", "S3", "OTH") and len(extra) < cap // 2:
                        extra.append(d)
                else:
                    if len(rows) < cap:
                        rows.append(d)
                    if name == "dns":
                        rc[d.get("rcode_name") or "-"] += 1
                        if len(qn) < ZEEK_MAX_KEYS or d.get("query") in qn:
                            qn[d.get("query") or "-"] += 1
        entry = {"n": n, "rows": rows}
        if name == "conn":
            seen = {id(x) for x in rows}
            more = [x for _b, _n, x in sorted(top, key=lambda t: -t[0]) if id(x) not in seen]
            seen.update(id(x) for x in more)
            more += [x for x in extra if id(x) not in seen]
            entry.update(rows=rows + more, first=len(rows), services=svc, states=state)
        if name == "dns":
            entry.update(rcodes=rc, top_queries=qn.most_common(10))
        out["logs"][name] = entry
    return out
