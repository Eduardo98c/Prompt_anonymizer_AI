# -*- coding: utf-8 -*-
"""PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

from .constants import DEFAULT_OPTS, OPTIONS

# ============================================================================
# PCAP -> testo anonimizzato per l'AI
# ============================================================================
class PcapError(Exception):
    pass


PCAP_DEFAULTS = {
    "mac": True, "ip": True, "hosts": True, "users": True, "auth": True, "urls": True,
    "keep_known": False, "show_ua": True, "hex": False,
    "engine": "auto", "detail": "normal", "time": "relative", "unknown": "ascii", "zeek": "off",
    "rules": {},          # altre regole del testo (nomi, email, SQL…): {chiave: bool}; mancante = come il profilo
}


# regole gia' coperte dai campi PCAP (non si ripetono nella scheda «Regole»)
PCAP_COVERED = {"ip", "ip_mask", "mac", "hosts", "keep_known_hosts", "secrets", "kv", "urlcred", "entropy",
                "placeholders"}


# spente per default nei report (romperebbero la struttura: tempi, contatori, porte…), ma attivabili
PCAP_RISKY = {"numbers", "dates_time", "dates_years", "codes", "sqlall"}


PCAP_CHOICES = {
    "engine": (("auto", "Automatico (tshark se c'e')"), ("internal", "Solo lettore interno"),
               ("tshark", "tshark (Wireshark)")),
    "detail": (("compact", "Compatto"), ("normal", "Normale"), ("full", "Dettagliato"),
               ("max", "Molto dettagliato (tutto, report lungo)")),
    "zeek": (("off", "Non usare Zeek"), ("auto", "Automatico (locale, WSL o Docker)"), ("native", "Solo installazione locale"),
             ("wsl", "Solo WSL"), ("docker", "Solo container Docker")),
    "time": (("relative", "Solo tempi relativi"), ("absolute", "Aggiungi data/ora di inizio")),
    "unknown": (("ascii", "Anteprima testo leggibile"), ("hide", "Solo dimensione, nessun contenuto")),
}


PCAP_FIELD_LABELS = (
    ("mac", "MAC address (Ethernet, ARP, DHCP…)"),
    ("ip", "Indirizzi IP (anche dentro ICMP, ARP, DHCP, DNS)"),
    ("hosts", "Hostname e domini (DNS, SNI TLS, Host HTTP, certificati)"),
    ("keep_known", "   ↳ ma non toccare domini pubblici noti (google.com…)"),
    ("users", "Nomi utente e nomi macchina (FTP, DHCP, NetBIOS…)"),
    ("auth", "Cookie, token, Authorization, community SNMP, password"),
    ("urls", "Parametri e identificativi negli URL"),
    ("show_ua", "Mostra gli User-Agent"),
    ("hex", "Mostra i primi byte in esadecimale (contenuti sconosciuti)"),
)


TXT_PER_FLOW = {"compact": 10, "normal": 40, "full": 100, "max": 400}


PCAP_AUTO_PKTS = 300000      # fino a questo numero di pacchetti ricalcolo da solo al cambio delle spunte


PCAP_DETAIL = {
    "compact": dict(flows=60, dns=40, http=40, tls=40, other=30, packets=30, previews=10, talkers=8, tshark=60),
    "normal": dict(flows=250, dns=150, http=150, tls=150, other=100, packets=150, previews=40, talkers=15, tshark=300),
    "full": dict(flows=1500, dns=800, http=800, tls=800, other=600, packets=800, previews=200, talkers=30, tshark=1500),
    "max": dict(flows=20000, dns=6000, http=6000, tls=6000, other=4000, packets=6000, previews=4000, talkers=200,
                tshark=8000),
}


def sanitize_pcap(d):
    out = dict(PCAP_DEFAULTS)
    if isinstance(d, dict):
        for k, dv in PCAP_DEFAULTS.items():
            v = d.get(k)
            if isinstance(dv, bool):
                if isinstance(v, bool):
                    out[k] = v
            elif k in PCAP_CHOICES and v in dict(PCAP_CHOICES[k]):
                out[k] = v
        r = d.get("rules")
        out["rules"] = {k: v for k, v in r.items() if k in DEFAULT_OPTS and isinstance(v, bool)} \
            if isinstance(r, dict) else {}
    else:
        out["rules"] = {}
    return out


def pcap_rules(cfg, profile_opts):
    """Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente)."""
    r = cfg.get("rules") or {}
    return {k: bool(r[k]) if k in r else (False if k in PCAP_RISKY else bool(profile_opts.get(k, dv)))
            for k, _lab, dv in OPTIONS if k not in PCAP_COVERED}
