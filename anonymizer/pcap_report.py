# -*- coding: utf-8 -*-
"""PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import ipaddress
import os
import re
import time
from collections import Counter
from .faker import key_category
from .pcap_analyzer import is_safe_host, is_special_ip, is_special_mac
from .pcap_dissect import IP_PROTOS, PORT_NAMES, printable_ratio, tcp_flags_text
from .pcap_protocols import DNS_RCODES, DNS_TYPES, TLS_CIPHERS, arpa_to_ip, icmp_name
from .pcap_tshark import _INFO_SECRET

# ---- report testuale con valori sensibili tipizzati ---------------------------------------------------------------
_CAT_FLAG = {"ip": "ip", "ipv6": "ip", "mac": "mac", "host": "hosts", "user": "users", "secret": "auth",
             "code": "urls"}


SPECIAL_IGNORE = "\n".join((
    "255.255.255.255", "0.0.0.0", "127.0.0.1", "::", "::1", "224.0.0.1", "224.0.0.2", "224.0.0.22",
    "224.0.0.251", "224.0.0.252", "239.255.255.250", "ff02::1", "ff02::2", "ff02::fb", "ff02::1:2",
    "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:fb", "01:00:5e:00:00:01", "33:33:00:00:00:fb",
    "33:33:00:00:00:01", "33:33:00:00:00:02", "01:80:c2:00:00:00", "01:80:c2:00:00:0e"))


class Rep:
    """Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
    il motore li sostituisce in modo certo, senza doverli ri-riconoscere con le regex."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.parts, self.n = [], 0
        self.spans, self.prot = [], []

    def t(self, *ss):
        for s in ss:
            self.parts.append(s)
            self.n += len(s)
        return self

    def nl(self):
        return self.t("\n")

    def v(self, cat, value, flag=None):
        value = str(value)
        if not value:
            return self
        lo = self.n
        self.t(value)
        hi = self.n
        if cat == "ip" and ":" in value:
            cat = "ipv6"
        if cat in ("ip", "ipv6") and is_special_ip(value) or cat == "mac" and is_special_mac(value):
            self.prot.append((lo, hi))
        elif self.cfg.get(flag or _CAT_FLAG.get(cat, "")) and \
                not (cat == "host" and self.cfg.get("keep_known") and is_safe_host(value)):
            self.spans.append((lo, hi, cat))
        return self

    def keep(self, text):
        """Testo strutturale che il motore non deve toccare (cifrari, tipi MIME...)."""
        lo = self.n
        self.t(text)
        self.prot.append((lo, self.n))
        return self

    def ep(self, ip, port=None):
        if ":" in ip:
            self.t("[").v("ip", ip).t("]")
        else:
            self.v("ip", ip)
        if port:
            self.t(f":{port}")
        return self

    def marks(self, text, values, cat="host"):
        """Scrive text e marca ogni occorrenza dei valori indicati (es. nomi trovati da tshark).
        values: lista (categoria cat) oppure dict {categoria: [valori]}."""
        lo = self.n
        self.t(text)
        low = text.lower()
        groups = values if isinstance(values, dict) else {cat: values}
        for c, vals in groups.items():
            for val in sorted({x for x in vals if x and len(x) >= 3 and self.cfg.get(_CAT_FLAG.get(c, ""))}, key=len,
                              reverse=True):
                i = low.find(val.lower())
                while i != -1:
                    self.spans.append((lo + i, lo + i + len(val), c))
                    i = low.find(val.lower(), i + len(val))
        if self.cfg.get("auth"):
            for m in _INFO_SECRET.finditer(text):
                self.spans.append((lo + m.start(1), lo + m.end(1), "secret"))
        for rx, cat2, flag in ((_KV_SECRET, "secret", "auth"), (_KV_USER, "user", "users")):
            if self.cfg.get(flag):
                for m in rx.finditer(text):
                    self.spans.append((lo + m.start(2), lo + m.end(2), cat2))
        return self

    def text(self):
        return "".join(self.parts)


_RX_MAC = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


def _addr(rep, a):
    """Indirizzo come lo mostra tshark (IP, MAC o nome): marcato con la categoria giusta."""
    a = a.strip()
    if not a:
        return rep
    if _RX_MAC.match(a):
        return rep.v("mac", a)
    try:
        ipaddress.ip_address(a)
        return rep.v("ip", a)
    except ValueError:
        pass
    if re.fullmatch(r"[\w.-]+", a) and not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2})*", a):
        return rep.v("host", a) if "." in a or "-" in a else rep.t(a)
    return rep.t(a)


def _hb(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
        n /= 1024.0


def _ts(t):
    return f"@{t:.3f}s"


def emit_url(rep, url):
    m = re.match(r"^(\w+://)?([^/\s:?#]+)(:\d+)?(/[^\s]*)?$", url)
    if not m:
        return rep.t(url)
    rep.t(m.group(1) or "")
    if re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", m.group(2)) and "." in m.group(2) + ":":
        rep.v("ip", m.group(2))
    else:
        rep.v("host", m.group(2))
    rep.t(m.group(3) or "")
    return emit_uri(rep, m.group(4) or "")


# parole "di protocollo" che si possono lasciare leggibili nelle anteprime di contenuti non riconosciuti
KEEP_WORDS = frozenset("""user database application_name client_encoding datestyle timezone extra_float_digits psql
mysql_native_password caching_sha2_password sha256_password mysql_clear_password ntlmssp smb mqtt http https ssh ftp
select insert update delete from where join order group values into set create drop alter table limit and or not null
like count begin commit rollback ok error get post put head options auth ping pong subscribe publish connect
login password username realm krbtgt utf8 utf8mb4 latin1 text json xml html""".split())


_RX_CLASSES = (re.compile(r"[a-z]"), re.compile(r"[A-Z]"), re.compile(r"\d"), re.compile(r"[^\w\s]"))


def looks_secret(tok):
    """Sembra una password/token? (lunghezza e varieta' di caratteri)"""
    if len(tok) < 6:
        return False
    k = sum(1 for rx in _RX_CLASSES if rx.search(tok))
    return k >= 3 or (k == 2 and len(tok) >= 12 and re.search(r"\d", tok) is not None)


_RX_SQLISH = re.compile(r"(?i)\b(?:select|insert|update|delete)\b.*\b(?:from|into|set|where)\b")


_RX_VERSION = re.compile(r"^v?\d+(?:\.\d+)+[-\w.+~]*$")


def _unknown_token(rep, tok):
    core = tok.strip(",;:()[]\"'")
    i = tok.find(core) if core else 0
    rep.t(tok[:i])
    low = core.lower()
    if not core:
        pass
    elif low in KEEP_WORDS or len(core) <= 2 or core.isdigit() or _RX_VERSION.match(core):
        rep.t(core)
    elif len(core) > 1 and core[0].isalpha() and core[1:].lower() in KEEP_WORDS:
        rep.t(core)                                         # byte di tipo + parola chiave (es. 'QSELECT')
    elif looks_secret(core):
        rep.v("secret", core)
    else:
        rep.v("code", core)
    rep.t(tok[i + len(core):])


def emit_unknown_text(rep, text):
    """Testo ricavato da un contenuto non riconosciuto (spesso binario con stringhe): i pezzi non noti vengono nascosti,
    quelli 'di protocollo' restano leggibili. I separatori non stampabili dividono i token."""
    text = re.sub(r"[\x00-\x1f\x7f-\xff]+", " | ", text)
    if _RX_SQLISH.search(text):                               # query SQL: struttura leggibile, valori nascosti dal motore
        m = _RX_SQLISH.search(text)
        st = max(0, m.start() - 1) if text[max(0, m.start() - 1):m.start()].isalpha() else m.start()
        rep.t(text[:st])
        return emit_text(rep, text[st:])
    pos = 0
    for m in re.finditer(r"[^\s|,;]+", text):
        rep.t(text[pos:m.start()])
        tok = m.group()
        if "=" in tok and re.match(r"^[A-Za-z]{1,12}=", tok.lstrip("+#")):
            k, _, v = tok.partition("=")
            rep.t(k + "=")
            _unknown_token(rep, v)
        else:
            _unknown_token(rep, tok)
        pos = m.end()
    rep.t(text[pos:])
    return rep


_RX_HELO = re.compile(r"^((?:EHLO|HELO)\s+)(\S+)", re.I)


_RX_IMAP_LOGIN = re.compile(r'^((?:(?=[A-Za-z]*\d)[A-Za-z][A-Za-z0-9]*|\.)\s+LOGIN\s+)"?([^"\s]+)"?(\s+)"?((?:[^"\\]|\\.)*?)"?\s*$', re.I)


_RX_SYSLOG_HOST = re.compile(r"^(<\d+>)?((?:[A-Z][a-z]{2}\s+\d+\s+[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.+Z-]+)\s+)(\S+)")


_RX_AUTHLOG = re.compile(r"(?i)(?:\b(?:for|invalid user|user|by)\s+(?:invalid user\s+)?)(?!from\b|root\b|unknown\b)([\w][\w.@\\-]{2,})(?=\s+(?:from|port|\(|ssh)|\s*$|\s*[;,])")


_RX_PROMPT_USER = re.compile(r"(?i)(?:login|username|user name|utente)\s*:\s*$")


_RX_PROMPT_PASS = re.compile(r"(?i)password\s*:\s*$")


_RX_SIP_URI = re.compile(r"(sips?:)([^@;>\s]+)@")


def emit_proto_line(rep, kind, ln, state, fid):
    """Una riga di un protocollo testuale (SMTP, POP3, IMAP, FTP, Telnet, Syslog, SIP...): marca nomi, utenti e segreti."""
    pr = state.get(fid)
    state[fid] = None
    if kind == "Telnet" and pr and ln.strip():
        return rep.v("user" if pr == "user" else "secret", ln.strip())
    if kind == "Telnet" or _RX_PROMPT_USER.search(ln) or _RX_PROMPT_PASS.search(ln):
        if _RX_PROMPT_PASS.search(ln):
            state[fid] = "secret"
        elif _RX_PROMPT_USER.search(ln):
            state[fid] = "user"
    m = _RX_HELO.match(ln)
    if m:
        return rep.t(m.group(1)).v("host", m.group(2)).t(ln[m.end(2):])
    m = _RX_IMAP_LOGIN.match(ln)
    if m:
        return rep.t(m.group(1)).v("user", m.group(2)).t(m.group(3)).v("secret", m.group(4))
    if kind == "Syslog":
        m = _RX_SYSLOG_HOST.match(ln)
        if m:
            rep.t(ln[:m.start(3)]).v("host", m.group(3))
            ln = ln[m.end(3):]
        pos = 0
        for m in _RX_AUTHLOG.finditer(ln):
            rep.t(ln[pos:m.start(1)]).v("user", m.group(1))
            pos = m.end(1)
        return emit_text(rep, ln[pos:])
    if kind in ("SIP", "SSDP"):
        pos = 0
        for m in _RX_SIP_URI.finditer(ln):
            rep.t(ln[pos:m.start(2)]).v("user", m.group(2))
            pos = m.end(2)
        ln = ln[pos:]
        h = re.match(r"(?i)^(server|user-agent|nt|st|usn)\s*:", ln)
        if h:
            return rep.t(ln[:h.end()]).keep(ln[h.end():])
        pos = 0
        for m in re.finditer(r"SIP/\d\.\d(?:/\w+)?", ln):
            emit_text(rep, ln[pos:m.start()])
            rep.keep(m.group())
            pos = m.end()
        return emit_text(rep, ln[pos:])
    for rx, g in _TEXT_SECRETS:
        m = rx.match(ln)
        if m:
            return rep.t(ln[:m.start(2)]).v(g[1], m.group(2)).t(ln[m.end(2):])
    return emit_text(rep, ln)


_TEXT_SECRETS = (
    (re.compile(r"^(USER|user)\s+(\S.*)$"), (None, "user")),
    (re.compile(r"^(PASS|pass)\s+(\S.*)$"), (None, "secret")),
    (re.compile(r"^(AUTH\s+(?:PLAIN|LOGIN|XOAUTH2)\s+)(\S.*)$", re.I), (None, "secret")),
    (re.compile(r"^((?:(?=[A-Za-z]*\d)[A-Za-z][A-Za-z0-9]*|\.)\s+LOGIN\s+)(\S+)(\s+\S.*)?$", re.I), (None, "user")),
)


# ---- analisi: flussi ed eventi ----------------------------------------------------------------------------
_BENIGN_QKEYS = {"lang", "locale", "page", "p", "limit", "offset", "sort", "order", "format", "type", "view", "tab",
                 "next", "redirect", "return", "returnurl", "callback", "debug", "v", "version", "size", "q_type",
                 "theme", "remember", "mode", "action", "step", "per_page", "pagesize", "fields", "include"}


def _query_value_sensitive(k, val):
    """Il valore di un parametro URL va nascosto? Si' se la chiave lo suggerisce o se sembra un identificativo/token;
    parametri tecnici (lang=it, page=2, next=/home) restano leggibili: servono a capire la richiesta."""
    kl = k.lower()
    if kl in _BENIGN_QKEYS and len(val) < 40 and not re.search(r"@|\d{6,}", val):
        return False
    if key_category(k) or _SECRET_HDR.search(k):
        return True
    if re.fullmatch(r"\d{1,4}|true|false|yes|no|on|off|asc|desc|json|xml|html|csv|[a-z]{2}(?:[-_][A-Za-z]{2})?", val):
        return False
    if re.fullmatch(r"/[A-Za-z0-9_/-]{0,30}", val):                 # percorso interno semplice (/home, /dashboard)
        return False
    return True                                                       # nel dubbio si nasconde (nomi, id, token...)


def emit_uri(rep, uri):
    path, q, query = uri.partition("?")
    for i, seg in enumerate(path.split("/")):
        if i:
            rep.t("/")
        if re.fullmatch(r"\d{5,}|[0-9a-fA-F]{12,}|[0-9a-fA-F-]{32,40}", seg):
            rep.v("code", seg)
        else:
            rep.t(seg)
    if q:
        rep.t("?")
        for j, kv in enumerate(query.split("&")):
            if j:
                rep.t("&")
            k, eq, val = kv.partition("=")
            rep.t(k + eq)
            if val:
                if _query_value_sensitive(k, val):
                    rep.v("code", val)
                else:
                    rep.keep(val)
    return rep


_KV_SECRET = re.compile(r"(?i)((?:[\w.-]*(?:pass|pwd|secret|token|apikey|api_key|auth|session|cred|bearer)[\w.-]*)"
                        r"\s*[=:]\s*)([^&\s;|,\"']+)")


_KV_USER = re.compile(r"(?i)((?:user(?:name)?|login|uid|account|utente|e?mail)\s*[=:]\s*)([^&\s;|,\"']+)")


_PROTECT_HDR = {"server", "content-type", "content-length", "transfer-encoding", "x-powered-by", "content-disposition"}


def emit_text(rep, text, form=False):
    """Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
    certezza; in un form (a=b&c=d) anche tutti gli altri valori."""
    spans = []
    for rx, cat in ((_KV_SECRET, "secret"), (_KV_USER, "user")):
        for m in rx.finditer(text):
            spans.append((m.start(2), m.end(2), cat))
    if form:
        for m in re.finditer(r"([^&=\s]+)=([^&\s]*)", text):
            if m.group(2) and _query_value_sensitive(m.group(1), m.group(2)):
                spans.append((m.start(2), m.end(2), "code"))
    spans.sort()
    pos = 0
    for a, b, cat in spans:
        if a < pos:
            continue
        rep.t(text[pos:a]).v(cat, text[a:b])
        pos = b
    return rep.t(text[pos:])


_SECRET_HDR = re.compile(r"cookie|token|key|secret|auth|session|password|passwd|credential|signature", re.I)


def _short(s, n):
    s = s.replace("\r", "").replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n] + "…"


def _link_names(links):
    names = {1: "Ethernet", 113: "Linux-cooked", 276: "Linux-cooked-v2", 101: "raw-IP", 228: "raw-IPv4",
             229: "raw-IPv6", 0: "loopback", 108: "loopback", 105: "802.11", 127: "802.11-radiotap"}
    return ", ".join(names.get(k, f"link{k}") for k in links)


COV_LABELS = {"packets": "Pacchetti elencati uno a uno", "flows": "Flussi", "flowgroups": "Flussi riassunti per servizio", "dns": "Richieste DNS",
              "http": "Messaggi HTTP", "tls": "Flussi TLS", "other": "Altri dati applicativi",
              "preview": "Payload non riconosciuti", "hosts": "Host nell'inventario"}


def _cov(cfg, key, shown, total):
    """Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total)."""
    lst = cfg.get("_cov")
    if lst is not None and total:
        lst.append((key, min(shown, total), total))


COV_LABELS_EN = {"packets": "packets listed one by one", "flows": "flows", "flowgroups": "flows summarized by service", "dns": "DNS queries",
                 "http": "HTTP messages", "tls": "TLS flows", "other": "other application data",
                 "preview": "unrecognized payloads", "hosts": "hosts in the inventory"}


def coverage_lines(cov, en=False):
    """[(etichetta, mostrati, totali, percentuale)] nell'ordine di COV_LABELS."""
    order, lab = list(COV_LABELS), (COV_LABELS_EN if en else COV_LABELS)
    rows = sorted(cov, key=lambda c: order.index(c[0]) if c[0] in order else 99)
    return [(lab.get(k, k), a, b, 100.0 * a / b) for k, a, b in rows]


def coverage_state(cov):
    """('completa'|'parziale', [sezioni incomplete]): l'elenco pacchetti e' sempre un campione e non conta."""
    part = [(COV_LABELS.get(k, k), 100.0 * a / b) for k, a, b in cov if k != "packets" and a < b]
    return ("parziale" if part else "completa"), part


def coverage_short(cov):
    st, part = coverage_state(cov)
    if not part:
        return "completa"
    return "parziale: " + ", ".join(f"{n.split()[0]} {pc:.0f}%" for n, pc in part[:3])


def _cap_note(rep, shown, total, what, key=None):
    _cov(rep.cfg, key or what, shown, total)
    if total > shown:
        rep.t(f"… {total - shown} more {what} not shown (increase the detail level to see more)\n")


# ---- Zeek nel report ----------------------------------------------------------------------------------------------
# campi mostrati per i log piu' utili: (campo, tipo). Tipi: ip/host/user/secret/mac/code = da anonimizzare;
# k = testo strutturale da non toccare; addr = IP/MAC/nome riconosciuto da solo; "" = testo libero (lo analizza il motore)
ZEEK_SPECS = {
    "conn": (("id.orig_h", "ip"), ("id.orig_p", "k"), ("id.resp_h", "ip"), ("id.resp_p", "k"), ("proto", "k"),
             ("service", "k"), ("duration", "k"), ("orig_bytes", "k"), ("resp_bytes", "k"), ("conn_state", "k"),
             ("history", "k")),
    "dns": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("proto", "k"), ("query", "host"), ("qtype_name", "k"),
            ("rcode_name", "k"), ("answers", "addr")),
    "http": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("method", "k"), ("host", "host"), ("uri", ""),
             ("status_code", "k"), ("resp_mime_types", "k"), ("username", "user"), ("password", "secret"),
             ("referrer", ""), ("user_agent", "ua")),
    "ssl": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("version", "k"), ("cipher", "k"), ("server_name", "host"),
            ("next_protocol", "k"), ("established", "k"), ("ja3", "k"), ("ja3s", "k"), ("subject", ""), ("issuer", "")),
    "x509": (("certificate.subject", ""), ("certificate.issuer", ""), ("san.dns", "host"), ("san.ip", "ip"),
             ("certificate.not_valid_before", "k"), ("certificate.not_valid_after", "k"), ("certificate.key_type", "k"),
             ("certificate.key_length", "k")),
    "ssh": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("auth_success", "k"), ("auth_attempts", "k"),
            ("client", "k"), ("server", "k"), ("direction", "k")),
    "ftp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("user", "user"), ("password", "secret"), ("command", "k"),
            ("arg", "code"), ("reply_code", "k"), ("reply_msg", "")),
    "smtp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("helo", "host"), ("mailfrom", "user"), ("rcptto", "user"),
             ("subject", ""), ("user_agent", "ua"), ("path", "addr")),
    "ntlm": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("username", "user"), ("hostname", "host"),
             ("domainname", "host"), ("success", "k")),
    "kerberos": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("request_type", "k"), ("client", "user"),
                 ("service", "host"), ("success", "k"), ("error_msg", "")),
    "dhcp": (("mac", "mac"), ("assigned_addr", "ip"), ("client_addr", "ip"), ("server_addr", "ip"),
             ("host_name", "host"), ("domain", "host"), ("msg_types", "k"), ("lease_time", "k")),
    "smb_files": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("action", "k"), ("path", "host"), ("name", "code"),
                  ("size", "k")),
    "smb_mapping": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("path", "host"), ("service", "k")),
    "files": (("source", "k"), ("mime_type", "k"), ("filename", "code"), ("total_bytes", "k"), ("md5", "k"),
              ("sha1", "k"), ("tx_hosts", "ip"), ("rx_hosts", "ip")),
    "notice": (("note", "k"), ("msg", ""), ("sub", ""), ("src", "ip"), ("dst", "ip"), ("p", "k"), ("actions", "k")),
    "weird": (("name", "k"), ("addl", ""), ("notice", "k"), ("id.orig_h", "ip"), ("id.resp_h", "ip")),
    "software": (("host", "ip"), ("software_type", "k"), ("name", "k"), ("version.major", "k"), ("version.minor", "k")),
    "rdp": (("id.orig_h", "ip"), ("id.resp_h", "ip"), ("cookie", "user"), ("result", "k"), ("security_protocol", "k")),
    "reporter": (("level", "k"), ("message", ""), ("location", "")),
}


ZEEK_ORDER = ("notice", "weird", "conn", "dns", "http", "ssl", "x509", "ssh", "ftp", "smtp", "ntlm", "kerberos", "dhcp",
              "smb_mapping", "smb_files", "rdp", "files", "software", "reporter")


ZEEK_STATES = ("conn_state: SF=normal, S0=no reply, REJ=rejected, RSTO/RSTR=reset, S1-S3=half-open/closing, "
               "OTH=midstream; history letters: S=SYN, H=SYN-ACK, A=ACK, D=data, F=FIN, R=RST (capital=originator)")


def _zeek_kind(key, val):
    k = key.lower()
    if k.endswith("_h") or k in ("src", "dst") or k.endswith(".ip") or k.endswith("_addr"):
        return "ip"
    if "pass" in k:
        return "secret"
    if "user" in k and "agent" not in k:
        return "user"
    if k in ("host", "hostname", "host_name", "domain", "query", "server_name", "domainname") or k.endswith(".dns"):
        return "host"
    if "mac" in k:
        return "mac"
    if "filename" in k or k in ("arg", "path"):
        return "code"
    if isinstance(val, (bool, int, float)):
        return "k"
    return ""


def _zput(r, kind, val):
    if isinstance(val, (list, tuple)):
        for i, x in enumerate(val[:20]):
            if i:
                r.t(",")
            _zput(r, kind, x)
        return
    if isinstance(val, bool):
        r.keep("true" if val else "false")
        return
    if isinstance(val, float):
        val = f"{val:.3f}".rstrip("0").rstrip(".")
    s = str(val)
    if kind == "k":
        r.keep(s)
    elif kind == "addr":
        _addr(r, s)
    elif kind in ("ip", "host", "user", "secret", "mac", "code"):
        r.v(kind, s)
    else:
        r.t(_short(s, 200))


def _zrow(r, name, d, t0, cfg):
    ts = d.get("ts")
    r.t(f"@{ts - t0:.3f}s " if isinstance(ts, (int, float)) and t0 is not None else "")
    spec = ZEEK_SPECS.get(name)
    if spec is None:
        spec = tuple((k, _zeek_kind(k, v)) for k, v in d.items() if k not in ("ts", "uid", "fuid", "uids"))[:16]
    first = True
    for key, kind in spec:
        val = d.get(key)
        if val in (None, "", [], "-", "(empty)"):
            continue
        if kind == "ua":
            if not cfg.get("show_ua"):
                continue
            kind = ""
        if not first:
            r.t(" ")
        first = False
        r.t({"id.orig_h": "src", "id.resp_h": "dst", "id.orig_p": "sport", "id.resp_p": "dport"}.get(key, key) + "=")
        _zput(r, kind, val)
    r.nl()


def zeek_sections(zk, cfg):
    """Sezioni del report con quanto trovato da Zeek (log JSON)."""
    if not zk or not zk.get("logs"):
        return []
    logs, t0 = zk["logs"], zk.get("t0")
    out = []
    r = Rep(cfg)
    counts = " · ".join(f"{k} {v['n']:,}" for k, v in sorted(logs.items(), key=lambda kv: -kv[1]["n"])[:14])
    r.t(f"\n== ZEEK ({zk.get('kind', 'Zeek')}; log: {counts}) ==\n")
    r.t("Zeek reads the capture with its own protocol analyzers: connection summaries, DNS, HTTP, TLS, files, "
        "plus its own notices and 'weird' events. Times = seconds since the first Zeek record.\n")
    out.append(r)
    names = [n for n in ZEEK_ORDER if n in logs] + sorted(n for n in logs if n not in ZEEK_ORDER)
    for name in names:
        ent = logs[name]
        r = Rep(cfg)
        shown, n = len(ent["rows"]), ent["n"]
        if name == "conn":
            r.t(f"\n-- {name}.log ({n:,} connections; {ent.get('first', shown)} first + heaviest + not-normally-closed, "
                f"{shown} shown) --\n")
            r.t("services: " + ", ".join(f"{k} {v:,}" for k, v in ent["services"].most_common(15)) + "\n")
            r.t("states: " + ", ".join(f"{k} {v:,}" for k, v in ent["states"].most_common(15)) + "\n")
            r.keep(ZEEK_STATES).nl()
        else:
            r.t(f"\n-- {name}.log ({n:,} records, {shown} shown) --\n")
        if name == "dns" and ent.get("rcodes"):
            r.t("rcodes: " + ", ".join(f"{k} {v:,}" for k, v in ent["rcodes"].most_common(8)) + "\n")
            if ent.get("top_queries"):
                r.t("most queried: ")
                for i, (q, c) in enumerate(ent["top_queries"]):
                    r.t(", " if i else "")
                    r.v("host", q).t(f" x{c:,}")
                r.nl()
        for d in ent["rows"]:
            _zrow(r, name, d, t0, cfg)
        out.append(r)
    if zk.get("err"):
        r = Rep(cfg)
        r.t("\n-- zeek messages --\n" + _short(zk["err"], 300) + "\n")
        out.append(r)
    return out


def render_report(an, cfg, path, ts=None, zk=None):
    """Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale)."""
    cap = an.cap
    secs = []
    cfg = dict(cfg)
    cfg["_cov"] = []                 # copertura: quanto di ogni sezione e' nel report
    # ---- summary
    r = Rep(cfg)
    r.t("# PCAP REPORT (anonymized, for analysis)\n")
    r.t("# Legend: F<n> = flow id (see FLOWS) · times = seconds since first packet · '>' = initiator to responder, "
        "'<' = reverse · sizes in bytes\n")
    ext = os.path.splitext(path)[1] or "(no extension)"
    try:
        size = _hb(os.path.getsize(path))
    except OSError:
        size = "?"
    dur = (an.t1 - an.t0) if an.t0 is not None else 0.0
    r.t(f"capture: {ext}, {size}, link: {_link_names(an.links) or '-'}\n")
    r.t(f"packets: {an.pkts:,} ({_hb(an.bytes)} on wire) | duration: {dur:.3f}s")
    if cfg.get("time") == "absolute" and an.t0:
        st = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(an.t0))
        r.t(f" | start: {st} UTC")
    r.nl()
    ntcp = sum(1 for f in an.flow_list if f.proto == "TCP")
    nudp = sum(1 for f in an.flow_list if f.proto == "UDP")
    r.t(f"flows: {len(an.flow_list):,} (TCP {ntcp:,}, UDP {nudp:,}, other {len(an.flow_list) - ntcp - nudp:,})")
    if an.flows_dropped:
        r.t(f" — {an.flows_dropped:,} further packets belong to untracked flows (limit reached)")
    r.nl()
    if an.proto:
        tot = max(1, sum(an.proto.values()))
        r.t("protocols: " + ", ".join(f"{k} {v:,} ({100 * v / tot:.1f}%)" for k, v in an.proto.most_common(14)) + "\n")
    if an.talk:
        top = sorted(an.talk.items(), key=lambda kv: -kv[1][1])[:cap["talkers"]]
        r.t("top talkers (packets/bytes): ")
        for i, (ip, (p, b)) in enumerate(top):
            r.t(", " if i else "").v("ip", ip).t(f" {p:,}/{_hb(b)}")
        r.nl()
    secs.append(r)

    # ---- flows
    if an.flow_list:
        fl = an.flow_list
        r = Rep(cfg)
        shown = fl if len(fl) <= cap["flows"] else sorted(sorted(fl, key=lambda f: -(f.by[0] + f.by[1]))[:cap["flows"]],
                                                          key=lambda f: f.id)
        _cov(cfg, "flows", len(shown), len(fl))
        r.t(f"\n== FLOWS ({len(shown)} of {len(fl)}" + ("" if len(shown) == len(fl) else ", largest by bytes") + ") ==\n")
        r.t("id proto initiator > responder | pkts(fwd/rev) bytes(fwd/rev) | start duration | state | app/info\n")
        for f in shown:
            r.t(f"F{f.id} {f.proto} ").ep(f.a, f.pa or None).t(" > ").ep(f.b, f.pb or None)
            r.t(f" | {f.pk[0]}/{f.pk[1]} {_hb(f.by[0])}/{_hb(f.by[1])} | {_ts(f.t0 - an.t0)} {f.t1 - f.t0:.3f}s | ")
            if f.proto == "TCP":
                st = ("reset" if f.rst else "closed" if f.syn and f.synack and f.fin else
                      "established" if f.syn and f.synack else "syn-no-reply" if f.syn else "midstream")
                r.t(st)
            else:
                r.t("-")
            r.t(" | ")
            guess = PORT_NAMES.get(f.pb) or PORT_NAMES.get(f.pa)
            r.t(f.app or (f"{guess}?" if guess else "-"))
            if f.tls:
                t = f.tls
                r.t(f" tls={t.get('ver') or t.get('chver') or '?'}")
            if f.host:
                r.t(" host=").v("host", f.host)
            if f.retr:
                r.t(f" retransmissions={f.retr}")
            r.nl()
        secs.append(r)

    # ---- tutti i flussi, riassunti per servizio e per iniziatore (quando l'elenco uno a uno e' parziale)
    if an.flow_list and len(an.flow_list) > cap["flows"]:
        def _state(f):
            return ("reset" if f.rst else "closed" if f.syn and f.synack and f.fin else
                    "established" if f.syn and f.synack else "syn-no-reply" if f.syn else "midstream")
        groups, inits = {}, {}
        for f in an.flow_list:
            g = groups.get((f.proto, f.b, f.pb))
            if g is None:
                g = groups[(f.proto, f.b, f.pb)] = [0, 0, 0, set(), Counter()]
            g[0] += 1
            g[1] += f.pk[0] + f.pk[1]
            g[2] += f.by[0] + f.by[1]
            g[3].add(f.a)
            g[4][_state(f) if f.proto == "TCP" else "-"] += 1
            i = inits.get(f.a)
            if i is None:
                i = inits[f.a] = [0, set(), set()]
            i[0] += 1
            i[1].add(f.b)
            i[2].add((f.proto, f.pb))
        lim = max(50, cap["flows"] // 4)
        big = sorted(((k, g) for k, g in groups.items() if g[0] >= 3), key=lambda kv: (-kv[1][0], -kv[1][2]))
        top = big[:lim]
        rest = [g for k, g in groups.items() if g[0] < 3]
        rest_n = sum(g[0] for g in rest) + sum(g[0] for _k, g in big[lim:])
        _cov(cfg, "flowgroups", len(an.flow_list), len(an.flow_list))
        r = Rep(cfg)
        r.t(f"\n== FLOW SUMMARY BY SERVICE (covers ALL {len(an.flow_list):,} flows; {len(groups):,} responder/port "
            f"groups) ==\n")
        r.t("proto responder:port(name) | flows from N distinct initiators | pkts bytes | TCP states "
            "(groups with 3+ flows)\n")
        for (proto, ip, port), g in top:
            r.t(f"{proto} ").ep(ip, port or None)
            nm = PORT_NAMES.get(port)
            r.t((f"({nm})" if nm else "") + f" | {g[0]:,} flows from {len(g[3]):,} | {g[1]:,} pkts {_hb(g[2])} | ")
            r.t(", ".join(f"{k} {v:,}" for k, v in g[4].most_common(5)))
            r.nl()
        if rest_n:
            r.t(f"(all other groups: {rest_n:,} flows, each responder/port seen in fewer than 3 flows"
                f"{' or beyond the listed top' if len(big) > lim else ''})\n")
        ports = {}
        for (proto, ip, port), g in groups.items():
            e = ports.setdefault((proto, port), [0, 0, set(), Counter()])
            e[0] += g[0]
            e[1] += 1
            if len(e[2]) < 100000:
                e[2].add(ip)
            e[3].update(g[4])
        r.t("\n-- by service port (flows, distinct responders; many responders on one port = sweep) --\n")
        for (proto, port), e in sorted(ports.items(), key=lambda kv: -kv[1][0])[:40]:
            nm = PORT_NAMES.get(port)
            r.t(f"{proto}/{port}{'(' + nm + ')' if nm else ''} | {e[0]:,} flows | {len(e[2]):,} responders | " +
                ", ".join(f"{k} {v:,}" for k, v in e[3].most_common(4)) + "\n")
        top_i = sorted(inits.items(), key=lambda kv: -kv[1][0])[:max(20, cap["talkers"])]
        r.t(f"\n-- busiest initiators (flows, distinct responders, distinct services; scanners show many of both) --\n")
        for ip, (n, bs, ps) in top_i:
            r.v("ip", ip).t(f" | {n:,} flows | {len(bs):,} responders | {len(ps):,} services\n")
        secs.append(r)

    # ---- inventario degli host (solo livelli dettagliati)
    if cfg["detail"] in ("full", "max") and an.flow_list:
        inv = {}
        for f in an.flow_list:
            for ip, port, role in ((f.a, f.pa, "client"), (f.b, f.pb, "server")):
                e = inv.setdefault(ip, {"cli": Counter(), "srv": Counter(), "peers": set()})
                if role == "server" and port:
                    e["srv"][(f.proto, port)] += 1
                else:
                    e["cli"][f.proto] += 1
            inv[f.a]["peers"].add(f.b)
            inv[f.b]["peers"].add(f.a)
        r = Rep(cfg)
        lim = cap["talkers"] * 3
        order = sorted(inv, key=lambda ip: -an.talk.get(ip, (0, 0))[1])[:lim]
        _cov(cfg, "hosts", len(order), len(inv))
        r.t(f"\n== HOSTS ({len(order)} of {len(inv)}) ==\n")
        r.t("ip | mac(s) seen as source | served ports (proto/port:flows) | client flows | peers | pkts/bytes\n")
        for ip in order:
            e = inv[ip]
            r.v("ip", ip).t(" | ")
            macs = an.macs.get(ip)
            for i, (m, _n) in enumerate((macs or Counter()).most_common(3)):
                r.t("," if i else "").v("mac", m)
            if not macs:
                r.t("-")
            r.t(" | ")
            sv = e["srv"].most_common(8)
            r.t(", ".join(f"{pr}/{po}{'(' + PORT_NAMES[po] + ')' if po in PORT_NAMES else ''}:{n}"
                          for (pr, po), n in sv) or "-")
            r.t(f" | {sum(e['cli'].values())} | {len(e['peers'])} | ")
            p_, b_ = an.talk.get(ip, (0, 0))
            r.t(f"{p_:,}/{_hb(b_)}").nl()
        secs.append(r)

    # ---- DNS
    if an.dns:
        r = Rep(cfg)
        items = sorted(an.dns.values(), key=lambda e: e["t"])
        r.t(f"\n== DNS ({min(len(items), cap['dns'])} of {len(items)} distinct queries) ==\n")
        for e in items[:cap["dns"]]:
            r.t(f"D {_ts(e['t'])} F{e['fid']} x{max(e['n'], 1)} {DNS_TYPES.get(e['qt'], e['qt'])} ")
            ip = arpa_to_ip(e["name"])
            (r.v("ip", ip) if ip else r.v("host", e["name"]))
            r.t(" -> ")
            if e["ans"]:
                for i, (_n, rt, kind, val) in enumerate(e["ans"]):
                    r.t(" | " if i else "")
                    if rt not in (1, 28):
                        r.t(f"{DNS_TYPES.get(rt, rt)} ")
                    if kind in ("ip", "host"):
                        r.v(kind, val)
                    else:
                        r.t(_short(val, 80))
            else:
                r.t("(no answer)")
            if e["rc"]:
                bad = [DNS_RCODES.get(k, str(k)) for k in e["rc"] if k != 0]
                if bad:
                    r.t(" [" + ",".join(bad) + "]")
            else:
                r.t(" [no response seen]")
            r.nl()
        _cap_note(r, cap["dns"], len(items), "DNS queries", "dns")
        secs.append(r)

    # ---- HTTP
    if an.http:
        r = Rep(cfg)
        ev = an.http[:cap["http"]]
        r.t(f"\n== HTTP ({len(ev)} of {an.n_http} messages) ==\n")
        for rel, fid, d, h in ev:
            hd = {k.lower(): v for k, v in h["hdrs"]}
            a, b, c = h["line"]
            if h["kind"] == "req":
                r.t(f"H {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {a} ")
                if hd.get("host"):
                    r.v("host", hd["host"])
                if b.startswith("http"):
                    emit_url(r, b)
                else:
                    emit_uri(r, b)
                r.t(f" {c}\n")
            else:
                r.t(f"H {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {a} {b} {c}".rstrip() + "\n")
            shown = 0
            for k, v in h["hdrs"]:
                kl = k.lower()
                if cfg["detail"] != "max" and kl in ("host", "accept", "accept-encoding", "accept-language", "connection", "cache-control",
                          "date", "etag", "last-modified", "vary", "keep-alive", "content-encoding", "age"):
                    continue
                if kl == "user-agent" and not cfg.get("show_ua"):
                    continue
                shown += 1
                if shown > (60 if cfg["detail"] == "max" else 14):
                    break
                r.t(f"    {k}: ")
                if kl in ("referer", "origin", "location", "content-location"):
                    emit_url(r, v)
                elif kl in ("x-forwarded-for", "x-real-ip", "forwarded", "via"):
                    for j, part in enumerate(re.split(r"(\s*,\s*)", v)):
                        if part.strip() and re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", part.strip()):
                            r.v("ip", part.strip())
                        else:
                            r.t(part)
                elif kl in ("authorization", "proxy-authorization"):
                    sch, _, cred = v.partition(" ")
                    r.t(sch + " ").v("secret", cred)
                elif kl in ("cookie", "set-cookie"):
                    for j, part in enumerate(v.split(";")):
                        nm, eq, val = part.partition("=")
                        r.t((";" if j else "") + nm + eq)
                        if val and (j == 0 or nm.strip().lower() not in ("path", "domain", "expires", "max-age",
                                                                          "samesite", "secure", "httponly")):
                            r.v("secret", val)
                        else:
                            r.t(val)
                elif kl == "user-agent":
                    r.keep(_short(v, 200))
                elif kl in ("www-authenticate", "proxy-authenticate"):
                    sch, _, rest = v.partition(" ")
                    r.keep(sch + " ")
                    for j, part in enumerate(re.split(r'(\brealm\s*=\s*"[^"]*")', rest)):
                        m = re.match(r'(\brealm\s*=\s*")([^"]*)(")', part)
                        if m:
                            r.keep(m.group(1)).v("host", m.group(2)).keep(m.group(3))
                        else:
                            r.keep(part)
                elif _SECRET_HDR.search(k):
                    r.v("secret", v)
                elif kl in _PROTECT_HDR:
                    r.keep(_short(v, 200))
                else:
                    r.t(_short(v, 200))
                r.nl()
            body = h["body"]
            if body and printable_ratio(body) >= 0.85:
                r.t("    body: \"")
                blen = 1500 if cfg["detail"] == "max" else 240
                emit_text(r, _short(body[:blen].decode("latin-1"), blen - 40),
                          form="x-www-form-urlencoded" in hd.get("content-type", ""))
                r.t("\"\n")
            elif body:
                r.t(f"    body: {len(body)} bytes (binary)\n")
        _cap_note(r, len(ev), an.n_http, "HTTP messages", "http")
        secs.append(r)

    # ---- TLS
    tl = [f for f in an.flow_list if f.tls]
    if tl:
        r = Rep(cfg)
        r.t(f"\n== TLS ({min(len(tl), cap['tls'])} of {len(tl)} flows) ==\n")
        for f in tl[:cap["tls"]]:
            t = f.tls
            r.t(f"T F{f.id} {_ts(f.t0 - an.t0)}")
            if t.get("chver"):
                r.t(f" client_hello={t['chver']}")
            if t.get("ver"):
                r.t(f" negotiated={t['ver']}")
            if t.get("sni"):
                r.t(" sni=").v("host", t["sni"])
            if t.get("alpn"):
                r.t(" alpn=" + ",".join(t["alpn"]))
            if t.get("ciphers"):
                r.t(f" ciphers_offered={t['ciphers']}")
                if t.get("cipher_list") and cfg["detail"] != "compact":
                    nm = [TLS_CIPHERS.get(c, f"0x{c:04x}") for c in t["cipher_list"]]
                    lim = 64 if cfg["detail"] == "max" else 8 if cfg["detail"] == "normal" else 24
                    r.t(" [").keep(", ".join(nm[:lim]) + (f", +{len(nm) - lim} more" if len(nm) > lim else "")).t("]")
            if t.get("ja3") and cfg["detail"] in ("full", "max"):
                r.t(" ja3=").keep(t["ja3"])
            if t.get("cipher"):
                r.t(" cipher=").keep(t["cipher"])
            if t.get("cn"):
                r.t(" cert_cn=")
                for i, cn in enumerate(t["cn"]):
                    r.t("," if i else "").v("host", cn)
            if t.get("san"):
                r.t(" san=")
                for i, s in enumerate(t["san"][:6]):
                    r.t("," if i else "").v("host", s)
            if t.get("alerts"):
                r.t(" alerts=" + ",".join(t["alerts"][:4]))
            if t.get("appdata"):
                r.t(f" appdata_records={t['appdata']}")
            elif not t.get("cipher") and not t.get("sni"):
                r.t(" (partial/encrypted)")
            r.nl()
        _cap_note(r, cap["tls"], len(tl), "TLS flows", "tls")
        secs.append(r)

    # ---- altri protocolli (DHCP, ARP, ICMP, SNMP, testo...)
    r = Rep(cfg)
    n0 = len(r.parts)
    if an.dhcp:
        r.t(f"\n== DHCP ({min(len(an.dhcp), cap['other'])} of {len(an.dhcp)}) ==\n")
        for rel, e in an.dhcp[:cap["other"]]:
            r.t(f"DHCP {_ts(rel)} {e.get('type', e['op'])} client=").v("mac", e["mac"])
            for key, label, cat in (("ciaddr", "ciaddr", "ip"), ("yiaddr", "offered", "ip"), ("req_ip", "requested", "ip"),
                                    ("server", "server", "ip"), ("router", "router", "ip"),
                                    ("hostname", "hostname", "user"), ("domain", "domain", "host")):
                val = e.get(key)
                if val and val != "0.0.0.0":
                    r.t(f" {label}=").v(cat, val)
            if e.get("dns"):
                r.t(" dns=")
                for i, ip in enumerate(e["dns"]):
                    r.t("," if i else "").v("ip", ip)
            if e.get("vendor"):
                r.t(" vendor=" + _short(e["vendor"], 60))
            if e.get("lease"):
                r.t(f" lease={e['lease']}s")
            r.nl()
    if an.arp:
        items = sorted(an.arp.items(), key=lambda kv: kv[1][1])[:cap["other"]]
        r.t(f"\n== ARP ({len(items)} of {len(an.arp)} distinct) ==\n")
        for (op, smac, sip, _x), (n, rel, tip, tmac) in items:
            r.t(f"ARP {_ts(rel)} x{n} ")
            if op == 1:
                r.t("who-has ").v("ip", tip).t(" tell ").v("ip", sip).t(" (").v("mac", smac).t(")")
            else:
                r.v("ip", sip).t(" is-at ").v("mac", smac)
            r.nl()
    if an.icmp:
        items = sorted(an.icmp.items(), key=lambda kv: kv[1][1])[:cap["other"]]
        r.t(f"\n== ICMP ({len(items)} of {len(an.icmp)} distinct) ==\n")
        for (proto, t, c, s, d), (n, rel, inner) in items:
            r.t(f"{proto} {_ts(rel)} x{n} ").v("ip", s).t(" > ").v("ip", d).t(f" {icmp_name(proto, t, c)}")
            if inner:
                r.t(" original=").ep(inner[0], inner[3]).t(" > ").ep(inner[1], inner[4]).t(
                    f" proto={IP_PROTOS.get(inner[2], inner[2])}")
            r.nl()
    if an.other:
        ev = an.other[:cap["other"]]
        r.t(f"\n== OTHER APPLICATION DATA ({len(ev)} of {an.n_other}) ==\n")
        prompt_state = {}
        for rel, fid, d, kind, data in ev:
            r.t(f"X {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {kind}: ")
            if kind == "SNMP":
                r.t(f"{data['ver']} {data['pdu']} community=").v("secret", data["community"])
            elif kind == "NBNS":
                r.t("name=").v("user", data[0]).t(f" <{data[1]:02x}>")
            else:
                lines = [ln for ln in data.replace("\r", "").split("\n") if ln.strip()][:12 if kind in ("SIP", "SSDP") else 4]
                for i, ln in enumerate(lines):
                    ln = ln[:200]
                    r.t(" ⏎ " if i else "")
                    if kind == "text" and re.search(r"[\x00-\x08\x0e-\x1f\x7f-\xff]", ln):
                        emit_unknown_text(r, ln)                  # testo misto a byte binari: tratta ogni pezzo
                    else:
                        emit_proto_line(r, kind, ln, prompt_state, fid)
            r.nl()
        _cap_note(r, len(ev), an.n_other, "events", "other")
    if len(r.parts) > n0:
        secs.append(r)

    # ---- contenuti sconosciuti
    if an.preview:
        r = Rep(cfg)
        ev = an.preview[:cap["previews"]]
        r.t(f"\n== UNRECOGNIZED PAYLOADS ({len(ev)} of {an.n_preview}) ==\n")
        for rel, fid, d, n, ent, runs, hx in ev:
            r.t(f"U {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {n}B entropy={ent:.1f}")
            if ent > 7.2:
                r.t(" (likely encrypted/compressed)")
            if cfg.get("unknown") == "ascii" and runs:
                r.t(" text=\"")
                emit_unknown_text(r, _short(" | ".join(runs), 160))
                r.t("\"")
            if cfg.get("hex"):
                r.t(" hex=" + hx)
            r.nl()
        _cap_note(r, len(ev), an.n_preview, "payloads", "preview")
        secs.append(r)

    # ---- anomalie
    if an.anom:
        r = Rep(cfg)
        r.t("\n== NOTABLE EVENTS / ANOMALIES ==\n")
        for k, n in an.anom.most_common():
            r.t(f"! {k}: {n}")
            ex = an.anom_ex.get(k)
            if k == "possible port scan" and ex:
                for a, b, np in ex[:5]:
                    r.t(" ").v("ip", a).t(" -> ").v("ip", b).t(f" ({np} ports)")
            elif k == "possible host sweep" and ex:
                for a, port, nh in ex[:5]:
                    r.t(" ").v("ip", a).t(f" -> {nh} hosts on port {port}")
            elif ex and k.startswith("DNS"):
                r.t(" e.g. ").v("host", ex)
            elif ex and k.startswith("ARP"):
                r.t(" e.g. ").v("ip", ex)
            elif ex and k.startswith("ICMP"):
                r.t(" e.g. " + ex)
            elif ex:
                r.t(f" e.g. {ex}")
            r.nl()
        secs.append(r)

    # ---- pacchetti
    if ts and ts.get("lines"):
        r = Rep(cfg)
        lines = ts["lines"]
        _cov(cfg, "packets", len(lines), ts.get("seen", len(lines)))
        r.t(f"\n== PACKETS (tshark: first packets, first 3 of each protocol, anomalies; {len(lines)} of "
            f"{ts.get('seen', len(lines))}) ==\n")
        for no, t, proto, s, d, ln, info, names in lines:
            r.t(f"P{no} @{t}s {proto} ")
            _addr(r, s)
            r.t(" > ")
            _addr(r, d)
            r.t(f" len={ln} | ")
            mm = re.match(r"^((?:Server|Client): (?:Protocol|Encrypted packet|Key Exchange Init|New Keys|Diffie-Hellman[\w ]*?|"
                          r"Elliptic Curve[\w ]*?))(?= \(|$)", info)
            if mm:
                r.keep(mm.group(1))
                info = info[mm.end():]
            r.marks(_short(info, 300), names)
            r.nl()
        secs.append(r)
    elif an.samples:
        r = Rep(cfg)
        _cov(cfg, "packets", len(an.samples), an.pkts)
        r.t(f"\n== FIRST PACKETS ({len(an.samples)}) ==\n")
        for no, rel, proto, app, pk in an.samples:
            r.t(f"P{no} {_ts(rel)} {proto}{'/' + app if app and app != proto else ''} ")
            if pk.get("src"):
                r.ep(pk["src"], pk.get("sport")).t(" > ").ep(pk["dst"], pk.get("dport"))
            elif pk.get("smac") or pk.get("dmac"):
                r.v("mac", pk.get("smac", "?")).t(" > ").v("mac", pk.get("dmac", "?"))
            if pk.get("flags") is not None:
                r.t(f" [{tcp_flags_text(pk['flags'])}] ").keep(f"seq={pk.get('seq')}")
                if cfg["detail"] in ("full", "max"):
                    r.t(" ").keep(f"ack={pk.get('ack')} win={pk.get('win')}")
            if cfg["detail"] in ("full", "max") and pk.get("ttl") is not None:
                r.t(f" ttl={pk['ttl']}")
            if cfg["detail"] == "max" and pk.get("payload"):
                r.t(f" payload={len(pk['payload'])}B")
            r.t(f" len={pk['len']}")
            if pk.get("vlan") is not None:
                r.t(f" vlan={pk['vlan']}")
            r.nl()
        secs.append(r)
    if ts:
        for key, title in (("phs", "PROTOCOL HIERARCHY (tshark)"), ("expert", "EXPERT INFO (tshark)")):
            txt = (ts.get(key) or "").strip()
            if txt:
                r = Rep(cfg)
                r.t(f"\n== {title} ==\n" + "\n".join(txt.splitlines()[:cap["tshark"]]) + "\n")
                secs.append(r)
    secs.extend(zeek_sections(zk, cfg))
    # ---- copertura (inserita dopo il riepilogo): dice all'AI (e a te) quanto della cattura e' nel report
    cov = list(cfg["_cov"])
    r = Rep(cfg)
    r.t("\n== COVERAGE (this report vs. the original capture) ==\n")
    for lab, a, b, pc in coverage_lines(cov, en=True):
        r.t(f"{lab}: {a:,} of {b:,} ({pc:.0f}%)\n")
    state, part = coverage_state(cov)
    r.t("reading: " + ("complete - every decoded flow/event is listed; the packet list is only a sample, but all "
                       "packets are counted in the summary and flows\n" if state == "completa" else
                       "partial - " + ", ".join(f"{COV_LABELS_EN.get(k, k)} {pc:.0f}%" for k, pc in
                                                [(k, 100.0 * a / b) for k, a, b in cov if k != "packets" and a < b]) +
                       " (raise the detail level to include more)\n"))
    r.t("not included: encrypted (TLS) content, raw bytes beyond the short previews, per-packet details of packets "
        "outside the sample list (their counts/bytes are in the flows)\n")
    if an.flows_dropped:
        r.t(f"untracked: {an.flows_dropped:,} packets belong to flows beyond the tracking limit\n")
    if an.anom.get("Packets that could not be decoded"):
        r.t(f"undecodable packets skipped: {an.anom['Packets that could not be decoded']:,}\n")
    r.t(f"size: report ~{_hb(sum(x.n for x in secs))} from a capture of {_hb(an.bytes)} on wire / {an.pkts:,} packets\n")
    secs.insert(1, r)
    secs[0].cov = cov
    return secs
