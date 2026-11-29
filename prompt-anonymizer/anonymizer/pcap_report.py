# -*- coding: utf-8 -*-
"""PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import re
import time
from collections import Counter
from .pcap_analyzer import _TEXT_SECRETS, is_safe_host, is_special_ip, is_special_mac
from .pcap_dissect import IP_PROTOS, PORT_NAMES, printable_ratio, tcp_flags_text
from .pcap_protocols import DNS_RCODES, DNS_TYPES, arpa_to_ip, icmp_name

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
        """Scrive text e marca ogni occorrenza dei valori indicati (es. nomi trovati da tshark)."""
        lo = self.n
        self.t(text)
        low = text.lower()
        for val in {x for x in values if x and len(x) >= 3 and self.cfg.get(_CAT_FLAG.get(cat, ""))}:
            i = low.find(val.lower())
            while i != -1:
                self.spans.append((lo + i, lo + i + len(val), cat))
                i = low.find(val.lower(), i + len(val))
        for rx, cat2, flag in ((_KV_SECRET, "secret", "auth"), (_KV_USER, "user", "users")):
            if self.cfg.get(flag):
                for m in rx.finditer(text):
                    self.spans.append((lo + m.start(2), lo + m.end(2), cat2))
        return self

    def text(self):
        return "".join(self.parts)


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
                rep.v("code", val)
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
            if m.group(2):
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


COV_LABELS = {"packets": "Pacchetti elencati uno a uno", "flows": "Flussi", "dns": "Richieste DNS",
              "http": "Messaggi HTTP", "tls": "Flussi TLS", "other": "Altri dati applicativi",
              "preview": "Payload non riconosciuti", "hosts": "Host nell'inventario"}


def _cov(cfg, key, shown, total):
    """Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total)."""
    lst = cfg.get("_cov")
    if lst is not None and total:
        lst.append((key, min(shown, total), total))


COV_LABELS_EN = {"packets": "packets listed one by one", "flows": "flows", "dns": "DNS queries",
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


def render_report(an, cfg, path, ts=None):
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
        for rel, fid, d, kind, data in ev:
            r.t(f"X {_ts(rel)} F{fid} {'>' if d == 0 else '<'} {kind}: ")
            if kind == "SNMP":
                r.t(f"{data['ver']} {data['pdu']} community=").v("secret", data["community"])
            elif kind == "NBNS":
                r.t("name=").v("user", data[0]).t(f" <{data[1]:02x}>")
            else:
                lines = [ln for ln in data.replace("\r", "").split("\n") if ln.strip()][:4]
                for i, ln in enumerate(lines):
                    ln = ln[:200]
                    r.t(" ⏎ " if i else "")
                    for rx, _g in _TEXT_SECRETS:
                        m = rx.match(ln)
                        if m:
                            cat = _g[1]
                            r.t(ln[:m.start(2)]).v(cat, m.group(2)).t(ln[m.end(2):])
                            break
                    else:
                        emit_text(r, ln)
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
                emit_text(r, _short(" | ".join(runs), 160))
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
            r.t(f"P{no} @{t}s {proto} {s} > {d} len={ln} | ")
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
                r.t(f" [{tcp_flags_text(pk['flags'])}] seq={pk.get('seq')}")
                if cfg["detail"] in ("full", "max"):
                    r.t(f" ack={pk.get('ack')} win={pk.get('win')}")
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
