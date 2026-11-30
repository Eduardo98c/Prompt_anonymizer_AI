#!/usr/bin/env python3
"""Audit dei report PCAP: privacy (leak), utilità (informazioni tecniche conservate) e confronto con tshark.

  python pcap_audit.py file.pcap [altri.pcap ...] [--planted planted.json] [--details normal,max]
                       [--engines internal,tshark] [--module prompt_anonymizer.py] [--json out.json] [--show]

Come funziona
  1. tshark (indipendente dal nostro lettore) estrae i campi dalla cattura ORIGINALE: sono la "verita'".
  2. Si genera il report anonimizzato per ogni combinazione motore/dettaglio.
  3. LEAK    : valori sensibili (indirizzi, nomi, credenziali, + quelli 'piantati' in planted.json) ancora presenti.
     UTILITA': valori tecnici (porte, metodi, codici, query type, versioni TLS, flag...) assenti dal report.
     MAPPA   : coerenza/iniettivita' delle sostituzioni e conservazione delle sottoreti IP.
     PROTOCOLLI: protocolli visti da tshark e non menzionati nel report.
"""
import sys, os, re, json, subprocess, argparse, importlib.util, shutil, ipaddress
from collections import Counter, defaultdict

# campo tshark -> (gruppo, tipo)   tipo: S = sensibile (non deve comparire), T = tecnico (deve restare)
FIELDS = [
    ("ip.src", "addr", "S"), ("ip.dst", "addr", "S"), ("ipv6.src", "addr", "S"), ("ipv6.dst", "addr", "S"),
    ("eth.src", "addr", "S"), ("eth.dst", "addr", "S"), ("arp.src.proto_ipv4", "addr", "S"),
    ("arp.dst.proto_ipv4", "addr", "S"), ("dhcp.ip.your", "addr", "S"), ("dhcp.option.requested_ip_address", "addr", "S"),
    ("dhcp.hw.mac_addr", "addr", "S"),
    ("dns.qry.name", "name", "S"), ("dns.a", "addr", "S"), ("dns.aaaa", "addr", "S"), ("dns.ptr.domain_name", "name", "S"),
    ("http.host", "name", "S"), ("tls.handshake.extensions_server_name", "name", "S"),
    ("dhcp.option.hostname", "name", "S"), ("dhcp.option.domain_name", "name", "S"), ("nbns.name", "name", "S"),
    ("http.cookie", "cred", "S"), ("http.set_cookie", "cred", "S"), ("http.authorization", "cred", "S"),
    ("snmp.community", "cred", "S"), ("ftp.request.arg", "cred", "S"), ("pop.request.parameter", "cred", "S"),
    ("http.file_data", "content", "S"), ("telnet.data", "content", "S"), ("syslog.msg", "content", "S"),
    ("smtp.req.parameter", "content", "S"), ("sip.from.user", "content", "S"), ("sip.to.user", "content", "S"),
    # tecnici
    ("tcp.dstport", "port", "T"), ("udp.dstport", "port", "T"), ("tcp.srcport", "port", "T"), ("udp.srcport", "port", "T"),
    ("ip.ttl", "ttl", "T"), ("tcp.window_size_value", "tcpwin", "T"),
    ("dns.qry.type", "dnstype", "T"), ("dns.flags.rcode", "rcode", "T"),
    ("http.request.method", "http", "T"), ("http.response.code", "http", "T"), ("http.server", "http", "T"),
    ("http.content_type", "http", "T"), ("http.user_agent", "ua", "T"), ("http.www_authenticate", "httpauth", "T"),
    ("http.request.uri.path", "urlpath", "T"), ("http.request.version", "http", "T"),
    ("tls.handshake.type", "tls", "T"), ("tls.handshake.version", "tls", "T"), ("tls.handshake.ciphersuite", "tls", "T"),
    ("tls.handshake.extensions_alpn_str", "tls", "T"), ("tls.record.content_type", "tls", "T"),
    ("ftp.request.command", "cmd", "T"), ("ftp.response.code", "cmd", "T"), ("smtp.req.command", "cmd", "T"),
    ("smtp.response.code", "cmd", "T"), ("pop.request.command", "cmd", "T"), 
    ("ssh.protocol", "ssh", "T"), ("snmp.version", "snmp", "T"), ("ntp.flags.mode", "ntp", "T"), ("ntp.flags.vn", "ntp", "T"),
    ("dhcp.option.dhcp", "dhcp", "T"), ("sip.Method", "sip", "T"), ("icmp.type", "icmp", "T"), ("icmp.code", "icmp", "T"),
    ("icmpv6.type", "icmp", "T"), ("vlan.id", "vlan", "T"), ("arp.opcode", "arp", "T"),
]
DNSTYPE = {"1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA", "33": "SRV", "255": "ANY"}
RCODE = {"0": "NOERROR", "3": "NXDOMAIN", "2": "SERVFAIL", "5": "REFUSED"}
TLSVER = {"0x0301": ["1.0", "TLS 1.0", "TLSv1.0"], "0x0302": ["1.1"], "0x0303": ["1.2", "TLS 1.2", "TLSv1.2"], "0x0304": ["1.3", "TLS 1.3"]}
TLSHS = {"1": ["ClientHello"], "2": ["ServerHello"], "11": ["Certificate"], "14": ["ServerHelloDone"], "16": ["ClientKeyExchange"]}
ICMPT = {"8": ["echo", "Echo", "ping"], "0": ["echo", "Echo", "reply"], "3": ["unreach", "Unreach", "unreachable"], "11": ["time", "Time exceeded"]}
DHCPT = {"1": ["Discover", "DISCOVER"], "2": ["Offer", "OFFER"], "3": ["Request", "REQUEST"], "5": ["ACK", "Ack"], "6": ["NAK"]}
NTPM = {"3": ["client", "Client", "mode 3", "mode=3"], "4": ["server", "Server"]}
ARPO = {"1": ["request", "who-has", "Request"], "2": ["reply", "is-at", "Reply"]}


PA = None


def alternatives(group, v):
    """Forme in cui il valore tecnico v puo' comparire nel report."""
    alt = [v]
    if group == "dnstype": alt = [DNSTYPE.get(v, v)]
    elif group == "rcode": alt = [RCODE.get(v, v)] if v != "0" else [None]      # NOERROR non e' mostrato: ok
    elif group == "tls" and v.startswith("0x03"): alt = TLSVER.get(v, [v])
    elif group == "tls" and v.isdigit() and len(v) < 3: alt = TLSHS.get(v, [None]) + (["client_hello"] if v == "1" else ["negotiated"] if v == "2" else [])
    elif group == "tls" and v.startswith("0x") and PA is not None: alt = [PA.TLS_CIPHERS.get(int(v, 16), v), v]
    elif group == "icmp" and v in ("128", "129", "133", "134", "135", "136"): alt = {"128": ["echo-request"], "129": ["echo-reply"], "133": ["router-solicitation"], "134": ["router-advertisement"], "135": ["neighbor-solicitation"], "136": ["neighbor-advertisement"]}[v]
    elif group == "icmp" and v in ICMPT: alt = ICMPT[v]
    elif group == "dhcp": alt = DHCPT.get(v, [v])
    elif group == "ntp": alt = NTPM.get(v, [v, "v" + v, "version " + v, "version=" + v]) if v in NTPM else [v, "v" + v]
    elif group == "arp": alt = ARPO.get(v, [v])
    elif group == "ua": alt = [v.split("(")[0].strip().split()[0] if v else v]
    elif group == "httpauth": alt = [v.split()[0]]
    elif group in ("ttl", "tcpwin"): alt = [v, f"ttl={v}", f"TTL {v}", f"win={v}", f"Win={v}"]
    return [a for a in alt if a]


def tshark_fields(exe, path):
    fl = [f[0] for f in FIELDS]
    cmd = [exe, "-r", path, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|", "-e", "frame.protocols"]
    for f in fl:
        cmd += ["-e", f]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    rows = [ln.split("\t") for ln in p.stdout.splitlines()]
    return rows


def collect(rows):
    sens, tech, protos = defaultdict(set), defaultdict(set), Counter()
    ginfo = {f[0]: f for f in FIELDS}
    for r in rows:
        r += [""] * (len(FIELDS) + 1 - len(r))
        for p in r[0].split(":")[-3:]:
            protos[p] += 1
        for (name, grp, kind), val in zip(FIELDS, r[1:]):
            if not val:
                continue
            for v in val.split("|"):
                v = v.strip()
                if not v:
                    continue
                (sens if kind == "S" else tech)[name].add(v)
    return sens, tech, protos


def is_special(a):
    """Indirizzi 'di servizio' (broadcast, multicast, 0.0.0.0, link-local): non identificano nessuno, ok se restano."""
    try:
        ip = ipaddress.ip_address(a.split("%")[0].rsplit(":", 1)[0] if a.count(":") == 1 else a)
        return ip.is_multicast or ip.is_unspecified or a == "255.255.255.255" or ip.is_loopback
    except ValueError:
        pass
    return bool(re.fullmatch(r"(ff:ff:ff:ff:ff:ff|01:00:5e:[0-9a-f:]{8}|33:33:[0-9a-f:]{11}|00:00:00:00:00:00)", a.lower())) \
        or a.startswith("Illegal ") or a.lower() in ("www.google.com",)


def split_atoms(name, v):
    """Un valore sensibile -> frammenti da cercare nel testo (valore intero e pezzi significativi)."""
    out = {v}
    if name in ("http.cookie", "http.set_cookie"):
        for part in re.split(r";\s*", v):
            if "=" in part:
                out.add(part.split("=", 1)[1])
    if name == "http.authorization":
        out.add(v.split()[-1])
    if name in ("http.file_data", "telnet.data", "syslog.msg", "smtp.req.parameter"):
        out = {w for w in re.split(r"[\s&=<>\"',;:/()\[\]{}]+", v)
               if len(w) >= 5 and not w.isdigit() and not re.fullmatch(r"[A-Z]+|[A-Z]?[a-z]+", w)
               and re.search(r"\d|[A-Z]|[._@-]", w)}
    return {a for a in out if len(a) >= 4 and not is_special(a)}


EXPERT_KW = [("zero window", ["zero window", "zero-window", "zerowindow", "win=0", "window=0"]),
             ("reset", ["rst", "reset"]), ("retransmission", ["retransmission", "retrans"]),
             ("duplicate ack", ["duplicate ack", "dup-ack", "dupack", "dup ack"]),
             ("out-of-order", ["out-of-order", "out of order"]), ("malformed", ["malformed", "could not be decoded", "undecodable"]),
             ("unreachable", ["unreachable"]), ("previous segment", ["lost", "gap", "previous segment"]),
             ("window full", ["window full"]), ("keep-alive", ["keep-alive", "keepalive"]),
             ("tls alert", ["alert"]), ("fatal", ["alert", "fatal"])]


def expert_info(exe, path):
    """tshark -z expert: (gravita', frequenza, riepilogo) per avvisi, note ed errori."""
    p = subprocess.run([exe, "-r", path, "-q", "-z", "expert"], capture_output=True, text=True, errors="replace")
    out, sev = [], None
    for ln in p.stdout.splitlines():
        m = re.match(r"^(Errors|Warns|Notes|Chats)\s+\(\d+\)", ln)
        if m:
            sev = m.group(1)
            continue
        m = re.match(r"^\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*\S)\s*$", ln)
        if m and sev in ("Errors", "Warns", "Notes"):
            out.append((sev, int(m.group(1)), m.group(4)))
    return out


def expert_coverage(exp, txt):
    low = txt.lower()
    ok, ko = [], []
    for sev, n, summ in exp:
        sl = summ.lower()
        kws = next((v for k, v in EXPERT_KW if k in sl), None)
        if kws is None:
            if any(w in sl for w in ("acknowledgment number field", "initiates the connection", "undergoes the connection")):
                continue                                  # rumore del dissettore, non un problema di rete
            kws = [w for w in re.findall(r"[a-z]{5,}", sl)][:2] or [sl]
        (ok if any(k in low for k in kws) else ko).append(f"{sev[:-1] if sev.endswith('s') else sev} x{n} {summ}")
    return ok, ko


def load_module(path):
    spec = importlib.util.spec_from_file_location("pa_mod", path)
    m = importlib.util.module_from_spec(spec)
    sys.modules["pa_mod"] = m
    spec.loader.exec_module(m)
    return m


def run_report(pa, path, engine, detail, exe, profile=None):
    cfg = dict(pa.PCAP_DEFAULTS)
    cfg.update(engine=engine, detail=detail)
    cfg = pa.sanitize_pcap(cfg)
    conf = pa.default_config()
    prof = pa.get_profile(conf, profile)
    opts = dict(prof["options"]); opts["num"] = dict(prof["number_options"])
    return pa.pcap_to_text(pa.Anonymizer(), path, cfg, opts, prof["custom_terms"], prof["ignore_values"],
                           tshark=exe if engine != "internal" else None)


def contains(txt, low, variants):
    """True se una delle varianti compare nel testo come token intero (198.51.100.251 non contiene 198.51.100.25)."""
    for x in variants:
        rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(x) + r"(?![A-Za-z0-9]|\.\d)", re.I)
        if rx.search(txt):
            return True
    return False


def norm_variants(a):
    v = {a, a.lower()}
    if re.fullmatch(r"[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}", a):
        h = re.sub(r"[:-]", "", a).lower(); v |= {h, ":".join(h[i:i + 2] for i in range(0, 12, 2))}
    return v


def subnet_report(items):
    ips = {}
    for it in items:
        if it.cat == "ip":
            ips[it.orig] = it.fake
    bad_fn = 0
    ip4 = {}
    for o, f in ips.items():
        try:
            ip4[ipaddress.ip_address(o)] = ipaddress.ip_address(f)
        except ValueError:
            pass
    v4 = [(o, f) for o, f in ip4.items() if o.version == 4 and f.version == 4]
    same24 = pres24 = same16 = pres16 = priv_ok = priv_n = 0
    for i in range(len(v4)):
        for j in range(i + 1, len(v4)):
            (a, fa), (b, fb) = v4[i], v4[j]
            if int(a) >> 8 == int(b) >> 8:
                same24 += 1; pres24 += int(fa) >> 8 == int(fb) >> 8
            elif int(a) >> 16 == int(b) >> 16:
                same16 += 1; pres16 += int(fa) >> 16 == int(fb) >> 16
    for o, f in v4:
        priv_n += 1; priv_ok += (o.is_private == f.is_private)
    inj = len(set(ip4.values())) == len(ip4)
    return dict(ips=len(ips), injective=inj, pairs_same24=same24, kept_same24=pres24, pairs_same16=same16,
                kept_same16=pres16, v4=priv_n, kept_private_class=priv_ok)


def audit(pa, path, planted, engines, details, exe, show=False, profile=None):
    rows = tshark_fields(exe, path)
    exp = expert_info(exe, path)
    sens, tech, protos = collect(rows)
    out = {"file": os.path.basename(path), "frames": len(rows), "runs": []}
    # un valore "piantato" conta come leak solo se e' davvero presente nella cattura originale
    blob = open(path, "rb").read().decode("latin-1") + "\n" + "\n".join(v for vals in sens.values() for v in vals)
    blob_l = blob.lower()
    for eng in engines:
        for det in details:
            res = run_report(pa, path, eng, det, exe, profile)
            txt, low = res.text, res.text.lower()
            fakes = {it.fake for it in res.items}
            leaks = defaultdict(set)
            for name, vals in sens.items():
                for v in vals:
                    for a in split_atoms(name, v):
                        if a in fakes:
                            continue
                        if contains(txt, low, norm_variants(a)):
                            leaks[name].add(a)
            for cat, vals in (planted or {}).items():
                for a in vals:
                    if a in fakes or is_special(a) or a.lower() not in blob_l:
                        continue
                    if contains(txt, low, norm_variants(a)):
                        leaks["planted:" + cat].add(a)
            miss, tot = defaultdict(list), Counter()
            for name, vals in tech.items():
                grp = next(f[1] for f in FIELDS if f[0] == name)
                for v in sorted(vals):
                    alts = alternatives(grp, v)
                    if not alts:
                        continue
                    tot[name] += 1
                    if not any(a in txt for a in alts):
                        miss[name].append(v)
            pmiss = [p for p in protos if len(p) > 2 and p not in ("data", "eth", "ethertype", "ip", "frame") and
                     p.upper() not in txt.upper() and p.lower() not in low]
            known = set()
            for name, vals in sens.items():
                for v in vals:
                    known |= {v, v.lower()} | split_atoms(name, v)
                    known |= {w for w in re.split(r"[\s&=<>\"',;:/()\[\]{}@]+", v) if w}
                    known |= {w.lower() for w in re.split(r"[\s&=<>\"',;:/()\[\]{}@._-]+", v) if w}
            for vals in (planted or {}).values():
                known |= set(vals) | {v.lower() for v in vals}
            over = defaultdict(set)
            for it in res.items:
                o = it.orig.strip()
                if o in known or o.lower() in known or is_special(o):
                    continue
                if any(k in o or o in k for k in known if len(k) >= 4 and len(o) >= 4):
                    continue
                over[it.cat].add(o)
            r = dict(engine=eng, detail=det, chars=len(txt), lines=txt.count("\n"), leaks={k: sorted(v) for k, v in leaks.items()},
                     tech_total=dict(tot), tech_missing={k: v[:12] for k, v in miss.items()}, protos_unmentioned=pmiss,
                     map=subnet_report(res.items), cov=res.coverage if hasattr(res, "coverage") else None,
                     over={k: sorted(v)[:15] for k, v in over.items()}, n_over=sum(len(v) for v in over.values()))
            r["expert_ok"], r["expert_miss"] = expert_coverage(exp, txt)
            r["tech_pct"] = round(100 * (1 - sum(len(v) for v in miss.values()) / max(1, sum(tot.values()))), 1)
            r["n_leaks"] = sum(len(v) for v in leaks.values())
            out["runs"].append(r)
            if show:
                open(f"/tmp/audit_{os.path.basename(path)}_{eng}_{det}.txt", "w").write(txt)
    return out


def print_report(res_list):
    for o in res_list:
        print(f"\n===== {o['file']}  ({o['frames']} frame) =====")
        for r in o["runs"]:
            m = r["map"]
            print(f"- {r['engine']:8s} {r['detail']:7s} | report {r['chars']:>8,} car, {r['lines']:>6,} righe | LEAK {r['n_leaks']:>2} | sostituzioni inattese {r['n_over']:>2} | "
                  f"info tecniche conservate {r['tech_pct']:>5}% | sottoreti /24 {m['kept_same24']}/{m['pairs_same24']} "
                  f"/16 {m['kept_same16']}/{m['pairs_same16']} | privato->privato {m['kept_private_class']}/{m['v4']} | inietiva {m['injective']}")
            for k, v in r["leaks"].items():
                print(f"    LEAK  {k}: {v[:6]}")
            for k, v in r["tech_missing"].items():
                print(f"    manca {k}: {v[:8]}  (su {r['tech_total'].get(k)})")
            for k, v in r["over"].items():
                print(f"    sostituiti ma non attesi (possibile perdita di info) {k}: {v}")
            if r["expert_ok"] or r["expert_miss"]:
                print(f"    problemi (expert tshark) riportati {len(r['expert_ok'])}/{len(r['expert_ok']) + len(r['expert_miss'])}")
                for k in r["expert_miss"]:
                    print(f"    NON riportato: {k}")
            if r["protos_unmentioned"]:
                print(f"    protocolli visti da tshark e non nominati nel report: {r['protos_unmentioned']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--planted"); ap.add_argument("--details", default="normal,max")
    ap.add_argument("--engines", default="internal,tshark"); ap.add_argument("--module", default=None)
    ap.add_argument("--json"); ap.add_argument("--show", action="store_true"); ap.add_argument("--profile")
    ap.add_argument("--fail-on-leak", action="store_true", help="exit code 1 se resta qualche dato sensibile (per CI/regressioni)")
    a = ap.parse_args()
    here = os.path.dirname(os.path.abspath(__file__))
    mod = a.module or next((p for p in (os.path.join(here, "prompt_anonymizer.py"), os.path.join(here, "..", "prompt_anonymizer.py"),
                                        os.path.join(here, "..", "..", "prompt_anonymizer.py")) if os.path.exists(p)), None)
    if not mod:
        sys.exit("Indica --module percorso/prompt_anonymizer.py")
    pa = load_module(mod)
    global PA
    PA = pa
    exe = pa.find_tshark("")
    if not exe:
        sys.exit("tshark non trovato: l'audit ne ha bisogno come riferimento indipendente.")
    planted = json.load(open(a.planted)) if a.planted else None
    res = [audit(pa, f, planted, a.engines.split(","), a.details.split(","), exe, a.show, a.profile) for f in a.files]
    print_report(res)
    if a.json:
        json.dump(res, open(a.json, "w"), indent=1, default=list)
    tot = sum(r["n_leaks"] for o in res for r in o["runs"])
    print(f"\nTOTALE leak: {tot}")
    if a.fail_on_leak and tot:
        sys.exit(1)


if __name__ == "__main__":
    main()
