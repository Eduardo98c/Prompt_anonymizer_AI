# -*- coding: utf-8 -*-
"""Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import json
import os
import re
import sys
from .constants import DEFAULT_OPTS
from .local_ai import sanitize_llm
from .patterns import DEFAULT_NUM, NUM_DECIMALS, NUM_MODES
from .pcap_defs import PCAP_DEFAULTS, sanitize_pcap

# ----------------------------------------------------------------------------
# Configurazione persistente
# ----------------------------------------------------------------------------
def config_path():
    """File di configurazione nella stessa cartella del programma."""
    name = "prompt_anonymizer_config.json"
    if getattr(sys, "frozen", False):  # eseguibile creato con PyInstaller
        base = os.path.dirname(os.path.abspath(sys.executable))
        # app macOS: esco da NomeApp.app/Contents/MacOS
        if sys.platform == "darwin" and base.endswith(os.path.join(".app", "Contents", "MacOS")):
            base = os.path.dirname(os.path.dirname(os.path.dirname(base)))
    else:
        main_file = getattr(sys.modules.get("__main__"), "__file__", None) or __file__
        base = os.path.dirname(os.path.abspath(main_file))
    if not os.access(base, os.W_OK):   # cartella protetta (es. Program Files): uso la home
        base = os.path.expanduser("~")
    return os.path.join(base, name)


def save_config(data, path=None):
    path = path or config_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


# ---- profili di regole -----------------------------------------------------
# Un profilo = spunte + opzioni dei numeri + termini da sostituire + valori da non toccare.
DEFAULT_PROFILE_NAME = "Predefinito"


MAX_PROFILE_NAME = 40


def make_profile(enabled=None, num=None, custom="", ignore=""):
    """enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate."""
    options = dict(DEFAULT_OPTS) if enabled is None else {k: (k in enabled) for k in DEFAULT_OPTS}
    return {"options": options, "number_options": {**DEFAULT_NUM, **(num or {})},
            "custom_terms": custom, "ignore_values": ignore, "pcap": dict(PCAP_DEFAULTS)}


# Profili di esempio creati solo al primo avvio (si possono modificare o eliminare)
PRESET_PROFILES = {
    "Credenziali e segreti": make_profile(
        {"secrets", "kv", "urlcred", "entropy", "sql", "ids", "paths", "email"}),
    "Rete e log": make_profile(
        {"ip", "ip_mask", "mac", "hosts", "email", "secrets", "urlcred", "kv", "ids", "paths",
         "dates", "dates_compact", "dates_time", "entropy"}),
    "Database / SQL": make_profile(
        {"names", "email", "phone", "fiscal", "iban", "secrets", "kv", "sql", "urlcred",
         "address", "dates", "ids"}),
    "Massima protezione (con numeri)": make_profile(set(DEFAULT_OPTS) - {"spacy"}),
}


def clean_name(name):
    return re.sub(r"\s+", " ", str(name or "")).strip()[:MAX_PROFILE_NAME]


def unique_name(base, existing):
    base = clean_name(base) or "Profilo"
    name, i = base, 2
    while name in existing:
        suffix = f" ({i})"
        name = base[:MAX_PROFILE_NAME - len(suffix)] + suffix
        i += 1
    return name


def sanitize_profile(d):
    """Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default)."""
    prof = make_profile()
    if not isinstance(d, dict):
        return prof
    for k, v in (d.get("options") or {}).items():
        if k in prof["options"] and isinstance(v, bool):
            prof["options"][k] = v
    n = d.get("number_options")
    if isinstance(n, dict):
        for k, dv in DEFAULT_NUM.items():
            v = n.get(k)
            if isinstance(dv, bool):
                ok = isinstance(v, bool)
            elif isinstance(dv, int):
                ok = isinstance(v, int) and not isinstance(v, bool)
            else:
                ok = isinstance(v, str)
            if ok:
                prof["number_options"][k] = v
    no = prof["number_options"]
    if no["decimals"] not in dict(NUM_DECIMALS):
        no["decimals"] = DEFAULT_NUM["decimals"]
    if no["mode"] not in dict(NUM_MODES):
        no["mode"] = DEFAULT_NUM["mode"]
    no["scale_pct"] = max(1, min(90, no["scale_pct"]))
    no["min_digits"] = max(1, min(12, no["min_digits"]))
    for k in ("custom_terms", "ignore_values"):
        if isinstance(d.get(k), str):
            prof[k] = d[k]
    prof["pcap"] = sanitize_pcap(d.get("pcap"))
    return prof


def normalize_config(d):
    """Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
    file con profili, singolo profilo esportato. Restituisce {} se non c'e' nulla di valido."""
    if not isinstance(d, dict) or not d:
        return {}
    if isinstance(d.get("profiles"), dict):
        raw = d["profiles"]
    elif isinstance(d.get("profile"), dict):            # profilo esportato da solo
        raw = {d.get("profile_name") or "Profilo importato": d["profile"]}
    else:                                               # versioni precedenti: un solo set di regole
        raw = {DEFAULT_PROFILE_NAME: d}
    profiles = {}
    for name, prof in raw.items():
        n = clean_name(name)
        if n and n not in profiles and isinstance(prof, dict):
            profiles[n] = sanitize_profile(prof)
    if not profiles:
        profiles = {DEFAULT_PROFILE_NAME: make_profile()}
    active = clean_name(d.get("active_profile"))
    if active not in profiles:
        active = next(iter(profiles))
    cfg = {"version": 2, "active_profile": active, "profiles": profiles}
    for k in ("persist_mapping", "restore_numbers", "autosave", "verify_before_copy", "session_auto", "session_encrypt", "line_focus"):
        if isinstance(d.get(k), bool):
            cfg[k] = d[k]
    if isinstance(d.get("geometry"), str):
        cfg["geometry"] = d["geometry"]
    if isinstance(d.get("tshark_path"), str):
        cfg["tshark_path"] = d["tshark_path"][:500]
    if isinstance(d.get("local_ai"), dict):
        cfg["local_ai"] = sanitize_llm(d["local_ai"])
    return cfg


def default_config():
    profiles = {DEFAULT_PROFILE_NAME: make_profile()}
    profiles.update({k: sanitize_profile(v) for k, v in PRESET_PROFILES.items()})
    return {"version": 2, "active_profile": DEFAULT_PROFILE_NAME, "profiles": profiles}


def get_profile(cfg, name=None):
    """Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste."""
    cfg = cfg or default_config()
    profiles = cfg["profiles"]
    if name is None:
        return profiles.get(cfg["active_profile"]) or next(iter(profiles.values()))
    if name in profiles:
        return profiles[name]
    low = name.strip().lower()
    for k, v in profiles.items():
        if k.lower() == low:
            return v
    return None


def load_config(path=None):
    """Configurazione in formato v2, oppure {} se il file manca o non e' valido."""
    try:
        with open(path or config_path(), "r", encoding="utf-8") as f:
            return normalize_config(json.load(f))
    except (OSError, ValueError):
        return {}
