# -*- coding: utf-8 -*-
"""IA locale opzionale (Ollama, LM Studio, llama.cpp…): cerca altri dati sensibili e verifica l'output

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import ipaddress
import json
import re
import threading
import urllib.request
from .constants import Finding
from .engine import Anonymizer
from .textio import Cancelled

LLM_DEFAULTS = {"provider": "ollama", "url": "http://127.0.0.1:11434", "model": "", "chunk": 3000,
                "timeout": 180, "max_chunks": 60, "allow_lan": False}


LLM_PROVIDERS = (("ollama", "Ollama"), ("openai", "Compatibile OpenAI (LM Studio, llama.cpp, vLLM…)"))


LLM_PROBES = (("ollama", "http://127.0.0.1:11434"), ("openai", "http://127.0.0.1:1234"),
              ("openai", "http://127.0.0.1:8080"), ("openai", "http://127.0.0.1:8000"))


class LocalAIError(Exception):
    pass


def sanitize_llm(d):
    out = dict(LLM_DEFAULTS)
    if isinstance(d, dict):
        if d.get("provider") in dict(LLM_PROVIDERS):
            out["provider"] = d["provider"]
        for k in ("url", "model"):
            if isinstance(d.get(k), str):
                out[k] = d[k].strip()[:300]
        for k, lo, hi in (("chunk", 500, 12000), ("timeout", 10, 1800), ("max_chunks", 1, 500)):
            if isinstance(d.get(k), int) and not isinstance(d.get(k), bool):
                out[k] = max(lo, min(hi, d[k]))
        if isinstance(d.get("allow_lan"), bool):
            out["allow_lan"] = d["allow_lan"]
    return out


def llm_check_url(url, allow_lan=False):
    """Solo IA sul proprio computer (o, se consentito, in rete locale): il testo da anonimizzare non deve mai uscire."""
    u = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise LocalAIError("indirizzo non valido")
    host = u.hostname
    if host.lower() == "localhost":
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise LocalAIError("per sicurezza sono ammessi solo localhost o indirizzi IP locali (non nomi di dominio)")
    if ip.is_loopback:
        return
    if ip.is_private and allow_lan:
        return
    raise LocalAIError("indirizzo non locale: " + ("abilita «consenti rete locale» per un server nella tua LAN"
                                                   if ip.is_private else "il testo non viene mai inviato a server esterni"))


def _llm_http(url, cfg, payload=None, timeout=None):
    llm_check_url(url, cfg.get("allow_lan", False))
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # mai attraverso un proxy
    try:
        with opener.open(req, timeout=timeout or cfg.get("timeout", 180)) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:200]
        except OSError:
            pass
        raise LocalAIError(f"HTTP {e.code} {body}".strip())
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise LocalAIError(str(getattr(e, "reason", e)))


def llm_models(cfg, timeout=4):
    """Elenco dei modelli del server configurato (solleva LocalAIError se non risponde)."""
    base = cfg["url"].rstrip("/")
    if cfg["provider"] == "ollama":
        d = _llm_http(base + "/api/tags", cfg, timeout=timeout)
        return [m.get("name", "") for m in d.get("models", []) if m.get("name")]
    d = _llm_http(base + "/v1/models", cfg, timeout=timeout)
    return [m.get("id", "") for m in d.get("data", []) if m.get("id")]


def llm_probe(timeout=1.2):
    """Cerca server locali noti: [(provider, url, [modelli])]."""
    found = []
    for prov, url in LLM_PROBES:
        c = sanitize_llm({"provider": prov, "url": url})
        try:
            found.append((prov, url, llm_models(c, timeout)))
        except LocalAIError:
            continue
    return found


def llm_chat(cfg, system, user):
    """Una richiesta (temperatura 0, risposta JSON) al modello locale; restituisce il testo della risposta."""
    base = cfg["url"].rstrip("/")
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    if cfg["provider"] == "ollama":
        d = _llm_http(base + "/api/chat", cfg, {"model": cfg["model"], "messages": msgs, "stream": False,
                                                "format": "json", "options": {"temperature": 0, "num_ctx": 8192}})
        return (d.get("message") or {}).get("content", "")
    body = {"model": cfg["model"], "messages": msgs, "temperature": 0, "response_format": {"type": "json_object"}}
    try:
        d = _llm_http(base + "/v1/chat/completions", cfg, body)
    except LocalAIError as e:
        if "HTTP 400" not in str(e):
            raise
        body.pop("response_format")                  # alcuni server non lo conoscono
        d = _llm_http(base + "/v1/chat/completions", cfg, body)
    ch = (d.get("choices") or [{}])[0]
    return (ch.get("message") or {}).get("content", "")


LLM_SYS_FIND = (
    "Sei un revisore della riservatezza. Ti viene dato un testo tecnico (log, configurazioni, mail, report di rete) "
    "che sta per essere inviato a un servizio esterno. Elenca i dati che identificano persone, clienti o "
    "l'organizzazione e che andrebbero nascosti: nomi di persone, nomi di aziende o clienti, nomi di progetti o "
    "sistemi interni, sedi e indirizzi, identificativi (matricole, codici cliente, ticket), credenziali, chiavi, "
    "token. NON elencare cose generiche (nomi di protocolli, comandi, software noto, domini pubblici famosi). "
    "Copia ogni valore ESATTAMENTE come compare nel testo, senza modificarlo. "
    'Rispondi SOLO con JSON: {"items":[{"text":"...","type":"persona|azienda|luogo|id|segreto|sistema|altro",'
    '"why":"motivo in 6 parole"}]}. Se non c\'e\' nulla: {"items":[]}.')


LLM_SYS_REVIEW = (
    "Sei un revisore della riservatezza. Il testo che ricevi e' GIA' STATO anonimizzato: i nomi, gli IP e gli altri dati "
    "sostituiti sono volutamente finti ma verosimili e NON vanno segnalati. Segnala solo cio' che sembra un dato reale "
    "rimasto per errore: nomi di persone o aziende reali, clienti, progetti, sedi, identificativi interni, "
    "credenziali, chiavi, token, percorsi o host che rivelano l'organizzazione. NON segnalare cose generiche (protocolli, "
    "comandi, software noto, domini pubblici famosi). Copia ogni valore ESATTAMENTE come compare. "
    'Rispondi SOLO con JSON: {"items":[{"text":"...","type":"persona|azienda|luogo|id|segreto|sistema|altro",'
    '"why":"motivo in 6 parole"}]}. Se non c\'e\' nulla: {"items":[]}.')


def _llm_parse(raw):
    """Estrae l'elenco `items` dalla risposta (anche se il modello ha aggiunto testo attorno al JSON)."""
    if not raw:
        return []
    m = re.search(r"\{.*\}", raw, re.S)
    try:
        d = json.loads(m.group() if m else raw)
    except ValueError:
        return []
    items = d.get("items") if isinstance(d, dict) else d
    out = []
    for it in items if isinstance(items, list) else []:
        if isinstance(it, str):
            it = {"text": it}
        if isinstance(it, dict) and isinstance(it.get("text"), str):
            out.append((it["text"].strip(), str(it.get("type") or "altro")[:20], str(it.get("why") or "")[:80]))
    return out


def _llm_chunks(text, size, limit):
    """Blocchi di righe intere di circa `size` caratteri; se sono troppi ne tiene `limit` distribuiti su tutto il testo."""
    chunks, cur, n = [], [], 0
    for ln in text.splitlines(True):
        while len(ln) > size:                         # riga lunghissima: la si spezza
            if cur:
                chunks.append("".join(cur))
                cur, n = [], 0
            chunks.append(ln[:size])
            ln = ln[size:]
        if n + len(ln) > size and cur:
            chunks.append("".join(cur))
            cur, n = [], 0
        cur.append(ln)
        n += len(ln)
    if cur:
        chunks.append("".join(cur))
    total = len(chunks)
    if total > limit:
        step = total / limit
        chunks = [chunks[int(i * step)] for i in range(limit)]
    return chunks, total


def _interruptible(fn, cancel):
    """Esegue fn() in un thread e lascia annullare subito (la richiesta in corso viene abbandonata)."""
    if cancel is None:
        return fn()
    box = {}

    def go():
        try:
            box["r"] = fn()
        except BaseException as e:
            box["e"] = e
    th = threading.Thread(target=go, daemon=True)
    th.start()
    while th.is_alive():
        th.join(0.15)
        if cancel.is_set():
            raise Cancelled()
    if "e" in box:
        raise box["e"]
    return box.get("r")


def llm_preflight(cfg, status=None, cancel=None):
    """Controlla che il server risponda e che il modello esista, con messaggi chiari."""
    if status:
        status("connect", url=cfg["url"], model=cfg["model"])
    try:
        models = _interruptible(lambda: llm_models(cfg, 10), cancel)
    except LocalAIError as e:
        raise LocalAIError(f"server non raggiungibile ({cfg['url']}): {e}. Avvia Ollama/LM Studio o controlla "
                           "l'indirizzo nelle impostazioni ⚙.")
    if models and not any(m == cfg["model"] or m.startswith(cfg["model"] + ":") or cfg["model"].startswith(m + ":")
                          for m in models):
        raise LocalAIError(f"il modello «{cfg['model']}» non risulta sul server. Disponibili: "
                           + ", ".join(models[:8]) + ". Sceglilo nelle impostazioni ⚙.")
    return models


def llm_scan(text, cfg, mode, engine=None, opts=None, progress=None, cancel=None, status=None):
    """Chiede al modello locale i dati sensibili in `text`.
    mode='find': testo ORIGINALE, si scartano i valori che i rilevatori gia' trovano;
    mode='review': testo ANONIMIZZATO, si scartano i falsi generati in questa sessione.
    Restituisce (lista di Finding(kind='ia'), note). Ogni valore proposto deve comparire davvero nel testo."""
    cfg = sanitize_llm(cfg)
    if not cfg["model"]:
        raise LocalAIError("scegli un modello nelle impostazioni dell'IA locale")
    llm_preflight(cfg, status, cancel)
    chunks, total = _llm_chunks(text, cfg["chunk"], cfg["max_chunks"])
    system = LLM_SYS_FIND if mode == "find" else LLM_SYS_REVIEW
    covered = set()
    if mode == "find" and engine is not None and opts is not None:
        o = dict(opts)
        o["placeholders"] = False
        fresh = Anonymizer()
        fresh._nlp, fresh._spacy_tried = engine._nlp, True
    else:
        fresh = None
    found, notes, base = {}, [], 0
    for k, chunk in enumerate(chunks):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        if fresh is not None:
            covered = {it.orig.lower() for it in fresh.run(chunk, o, light=True).items}
        if status:
            status("chunk", k=k + 1, n=len(chunks), chars=len(chunk), found=len(found), model=cfg["model"])
        raw = _interruptible(lambda c=chunk: llm_chat(cfg, system, c), cancel)
        for val, typ, why in _llm_parse(raw):
            if not (3 <= len(val) <= 120) or "\n" in val or val not in chunk:
                continue                                 # inventato o riscritto dal modello
            low = val.lower()
            if low in covered or (engine is not None and mode == "review" and engine._is_known_fake(val)):
                continue
            key = low
            if key in found:
                found[key][0] += chunk.count(val)
                continue
            pos = chunk.find(val)
            ls = chunk.rfind("\n", 0, pos) + 1
            le = chunk.find("\n", pos)
            ctx = chunk[ls:le if le != -1 else len(chunk)].strip()
            found[key] = [chunk.count(val), base + chunk.count("\n", 0, pos) + 1, (ctx[:157] + "…") if len(ctx) > 160 else ctx,
                          typ, val, why]
        base += chunk.count("\n")
        if status:
            status("done", k=k + 1, n=len(chunks), found=len(found), model=cfg["model"])
        if progress:
            progress((k + 1) / len(chunks))
    if total > len(chunks):
        notes.append(f"Il testo e' lungo: l'IA ha letto {len(chunks)} blocchi su {total} (distribuiti su tutto il testo).")
    out = [Finding("ia", f[3], f[4], f[0], f[1], (f[5] + " · " if f[5] else "") + f[2]) for f in found.values()]
    out.sort(key=lambda f: (f.line, f.value))
    return out, notes
