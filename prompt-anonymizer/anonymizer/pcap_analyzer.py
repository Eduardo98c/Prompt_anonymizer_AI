# -*- coding: utf-8 -*-
"""PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import ipaddress
import struct
from collections import Counter
from .data_names import SAFE_HOSTS
from .pcap_defs import PCAP_DETAIL, TXT_PER_FLOW
from .pcap_dissect import TEXT_PORTS, _ip4, ascii_runs, dissect, entropy, printable_ratio
from .pcap_protocols import DNS_RCODES, looks_like_tls, parse_dhcp, parse_dns, parse_http, parse_nbns, parse_snmp, parse_tls

class PcapFlow:
    __slots__ = ("id", "proto", "a", "pa", "b", "pb", "t0", "t1", "pk", "by", "fl", "syn", "synack", "fin", "rst",
                 "retr", "mx", "app", "host", "tls", "prev", "txt", "n_dns", "pay", "lack", "dup", "zw")

    def __init__(self, fid, proto, a, pa, b, pb, t):
        self.id, self.proto, self.a, self.pa, self.b, self.pb, self.t0, self.t1 = fid, proto, a, pa, b, pb, t, t
        self.pk, self.by, self.fl, self.mx = [0, 0], [0, 0], [0, 0], [None, None]
        self.syn = self.synack = self.fin = self.rst = self.retr = self.prev = self.txt = self.n_dns = 0
        self.app = self.host = self.tls = None
        self.pay = 0
        self.lack, self.dup, self.zw = [None, None], 0, 0


SPECIAL_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1"}


def is_special_ip(v):
    if v in SPECIAL_IPS or v.startswith("127."):
        return True
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return False
    return ip.is_multicast or ip.is_unspecified or ip.is_loopback


def is_special_mac(v):
    v = v.lower()
    return v in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or v.startswith(("01:00:5e", "33:33:", "01:80:c2", "01:00:0c"))


def is_safe_host(v):
    low = v.lower().rstrip(".")
    return low == "localhost" or any(low == s or low.endswith("." + s) for s in SAFE_HOSTS)


class PcapAnalyzer:
    """Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
    (la memoria resta limitata anche con milioni di pacchetti)."""
    MAX_FLOWS = 300_000

    def __init__(self, cfg):
        self.cfg = cfg
        self.cap = PCAP_DETAIL[cfg.get("detail", "normal")]
        self.txt_cap = TXT_PER_FLOW[cfg.get("detail", "normal")]       # messaggi di testo (FTP/SMTP/...) per flusso
        self.t0 = self.t1 = None
        self.pkts = self.bytes = 0
        self.proto, self.links, self.unsup = Counter(), Counter(), Counter()
        self.flows, self.flow_list, self.flows_dropped = {}, [], 0
        self.talk = {}
        self.dns, self.http, self.dhcp, self.arp, self.icmp, self.other, self.preview = {}, [], [], {}, {}, [], []
        self.n_http = self.n_other = self.n_preview = 0
        self.samples = []
        self.arp_macs = {}
        self.macs = {}              # ip -> Counter dei MAC sorgente visti con quell'IP
        self.anom = Counter()
        self.anom_ex = {}
        self.malformed = 0

    # -- utilita' ---------------------------------------------------------------------------------
    def _anom(self, key, example=None):
        self.anom[key] += 1
        if example is not None and key not in self.anom_ex:
            self.anom_ex[key] = example

    def _flow(self, pk, t, ip_src, ip_dst):
        proto = pk["proto"]
        sp, dp = pk.get("sport", 0), pk.get("dport", 0)
        k1, k2 = (ip_src, sp), (ip_dst, dp)
        key = (proto, k1, k2) if k1 <= k2 else (proto, k2, k1)
        fl = self.flows.get(key)
        if fl is None:
            if len(self.flow_list) >= self.MAX_FLOWS:
                self.flows_dropped += 1
                return None, 0
            fl = PcapFlow(len(self.flow_list) + 1, proto, ip_src, sp, ip_dst, dp, t)
            self.flows[key] = fl
            self.flow_list.append(fl)
        return fl, 0 if (ip_src == fl.a and sp == fl.pa) else 1

    # -- un pacchetto -------------------------------------------------------------------------------
    def feed(self, ts, link, data, olen):
        if self.t0 is None:
            self.t0 = ts
        self.t1 = ts
        self.pkts += 1
        self.bytes += olen or len(data)
        self.links[link] += 1
        pk = dissect(link, data)
        if pk.get("unsupported"):
            self.unsup[pk["proto"]] += 1
        if pk.get("malformed") or pk["proto"].endswith("-trunc"):
            self.malformed += 1
        src, dst, proto = pk.get("src"), pk.get("dst"), pk["proto"]
        rel = ts - self.t0
        app_label = None
        if src is not None:
            for ip in (src, dst):
                t = self.talk.get(ip)
                if t is None:
                    if len(self.talk) < 200_000:
                        self.talk[ip] = t = [0, 0]
                    else:
                        continue
                t[0] += 1
                t[1] += pk["len"]
            sm = pk.get("smac")
            if sm and len(self.macs) < 50_000:
                self.macs.setdefault(src, Counter())[sm] += 1
        if proto == "ARP" and "arp" in pk:
            self._arp(pk, rel)
        elif src is not None and proto not in ("IPv4-frag", "IPv6-frag"):
            fl, d = self._flow(pk, ts, src, dst)
            if fl is not None:
                fl.t1 = ts
                fl.pk[d] += 1
                fl.by[d] += pk["len"]
                pl = pk.get("payload") or b""
                if proto == "TCP" and "flags" in pk:
                    self._tcp(pk, fl, d, rel, pl)
                elif proto == "UDP" and "sport" in pk:
                    app_label = self._udp(pk, fl, d, rel, pl)
                elif proto in ("ICMP", "ICMPv6") and "icmp" in pk:
                    self._icmp(pk, rel)
                app_label = app_label or fl.app
        label = app_label or proto
        self.proto[label] += 1
        if len(self.samples) < self.cap["packets"]:
            self.samples.append((self.pkts, rel, proto, app_label, pk))

    # -- ARP / ICMP -----------------------------------------------------------------------------------------
    def _arp(self, pk, rel):
        op, smac, sip, tmac, tip = pk["arp"]
        key = (op, smac, sip, tip if op == 1 else tmac)
        e = self.arp.get(key)
        if e is None:
            if len(self.arp) < 5000:
                self.arp[key] = [1, rel, tip, tmac]
        else:
            e[0] += 1
        if op == 2 and sip != "0.0.0.0":
            s = self.arp_macs.setdefault(sip, set())
            if len(s) < 5:
                s.add(smac)

    def _icmp(self, pk, rel):
        t, c = pk["icmp"]
        key = (pk["proto"], t, c, pk["src"], pk["dst"])
        e = self.icmp.get(key)
        if e is None:
            if len(self.icmp) < 5000:
                inner = None
                pl = pk.get("payload") or b""
                if pk["proto"] == "ICMP" and t in (3, 4, 5, 11, 12) and len(pl) >= 20 and pl[0] >> 4 == 4:
                    ihl = (pl[0] & 15) * 4
                    inner = [_ip4(pl[12:16]), _ip4(pl[16:20]), pl[9], None, None]
                    if inner[2] in (6, 17) and len(pl) >= ihl + 4:
                        inner[3], inner[4] = struct.unpack("!HH", pl[ihl:ihl + 4])
                self.icmp[key] = [1, rel, inner]
        else:
            e[0] += 1
        if pk["proto"] == "ICMP" and t == 3:
            self._anom("ICMP destination unreachable", f"{pk['src']} -> {pk['dst']}")

    # -- TCP ----------------------------------------------------------------------------------------------------
    def _tcp(self, pk, fl, d, rel, pl):
        flags = pk["flags"]
        fl.fl[d] |= flags
        if flags & 2:
            if flags & 16:
                fl.synack += 1
            else:
                fl.syn += 1
        if flags & 1:
            fl.fin += 1
        if flags & 4:
            fl.rst += 1
        win = pk.get("win")
        if win == 0 and not flags & 6:
            fl.zw += 1                                       # finestra a zero: il ricevente non riesce a smaltire
        if not pl and (flags & 0x17) == 0x10:                # ACK puro
            key = (pk.get("ack"), win)
            if fl.lack[d] == key:
                fl.dup += 1                                   # stesso ack/finestra, nessun dato: possibile perdita
            fl.lack[d] = key
        elif pl or flags & 0x17:
            fl.lack[d] = None
        if pl:
            fl.pay += 1
            end = pk["seq"] + len(pl)
            mx = fl.mx[d]
            if mx is not None and ((mx - end) & 0xFFFFFFFF) < 0x80000000 and not (flags & 2):
                fl.retr += 1                      # segmento gia' visto (ritrasmissione): non lo rileggo
                return
            fl.mx[d] = end
            self._tcp_payload(pk, fl, d, rel, pl)

    def _tcp_payload(self, pk, fl, d, rel, pl):
        sport, dport = pk["sport"], pk["dport"]
        if fl.tls is not None or looks_like_tls(pl):
            tls = fl.tls if fl.tls is not None else {}
            if parse_tls(pl, tls):
                if fl.tls is None:
                    fl.tls = tls
                fl.app = "TLS"
                if tls.get("sni") and not fl.host:
                    fl.host = tls["sni"]
                for a in tls.get("alerts", [])[-1:]:
                    self._anom(f"TLS alert {a.split('(')[0]}", f"F{fl.id}")
                return
        h = parse_http(pl)
        if h is not None:
            fl.app = "HTTP"
            hd = {k.lower(): v for k, v in h["hdrs"]}
            if h["kind"] == "req" and hd.get("host") and not fl.host:
                fl.host = hd["host"]
            self.n_http += 1
            if len(self.http) < 4 * self.cap["http"]:
                self.http.append((rel, fl.id, d, h))
            if h["kind"] == "rsp" and h["line"][1][:1] in ("4", "5"):
                self._anom(f"HTTP {h['line'][1][0]}xx responses", f"F{fl.id} {h['line'][1]}")
            return
        if pl.startswith(b"SSH-") and not fl.app:
            fl.app = "SSH"
            self._other(rel, fl, d, "SSH", pl[:80].split(b"\r")[0].decode("latin-1"))
            return
        svc = TEXT_PORTS.get(sport) or TEXT_PORTS.get(dport)
        if printable_ratio(pl) >= 0.85 and len(pl) >= 3 and (svc or fl.txt < 4):
            if fl.txt < (self.txt_cap if svc else 8):
                fl.txt += 1
                fl.app = fl.app or svc
                self._other(rel, fl, d, svc or "text", pl[:300].decode("latin-1"))
            return
        self._unknown(rel, fl, d, pl)

    def _other(self, rel, fl, d, kind, text):
        self.n_other += 1
        if len(self.other) < 3 * self.cap["other"]:
            self.other.append((rel, fl.id, d, kind, text))

    def _unknown(self, rel, fl, d, pl):
        if fl.prev >= 2 or not pl:
            return
        fl.prev += 1
        self.n_preview += 1
        if len(self.preview) < 3 * self.cap["previews"]:
            self.preview.append((rel, fl.id, d, len(pl), entropy(pl), ascii_runs(pl), pl[:24].hex(" ")))

    # -- UDP -------------------------------------------------------------------------------------------------------
    def _udp(self, pk, fl, d, rel, pl):
        sp, dp = pk["sport"], pk["dport"]
        ports = {sp, dp}
        if ports & {53, 5353, 5355} and pl:
            r = parse_dns(pl)
            if r is not None:
                lab = "mDNS" if 5353 in ports else "LLMNR" if 5355 in ports else "DNS"
                fl.app = lab
                fl.n_dns += 1
                self._dns(r, rel, fl.id)
                return lab
        if ports & {67, 68} and pl:
            ev = parse_dhcp(pl)
            if ev is not None:
                fl.app = "DHCP"
                if len(self.dhcp) < 3 * self.cap["other"]:
                    self.dhcp.append((rel, ev))
                return "DHCP"
        if ports & {161, 162} and pl:
            ev = parse_snmp(pl)
            if ev is not None:
                fl.app = "SNMP"
                self._other(rel, fl, d, "SNMP", ev)
                return "SNMP"
        if 137 in ports and pl:
            nb = parse_nbns(pl)
            if nb is not None:
                fl.app = "NBNS"
                self._other(rel, fl, d, "NBNS", nb)
                return "NBNS"
        if 123 in ports and len(pl) >= 48:
            fl.app = "NTP"
            return "NTP"
        if 443 in ports and len(pl) > 5 and pl[0] & 0x80 and int.from_bytes(pl[1:5], "big") != 0:
            fl.app = "QUIC"
            return "QUIC"
        if pl:
            svc = TEXT_PORTS.get(sp) or TEXT_PORTS.get(dp)
            if svc and printable_ratio(pl) >= 0.85:
                fl.app = fl.app or svc
                if fl.txt < self.txt_cap:
                    fl.txt += 1
                    self._other(rel, fl, d, svc, pl[:300].decode("latin-1"))
                return svc
            self._unknown(rel, fl, d, pl)
        return None

    def _dns(self, r, rel, fid):
        qn = r["qd"][0] if r["qd"] else None
        if qn is None:
            return
        key = (qn[0].lower(), qn[1])
        e = self.dns.get(key)
        if e is None:
            if len(self.dns) >= 30000:
                return
            e = self.dns[key] = {"n": 0, "t": rel, "rc": Counter(), "ans": [], "fid": fid, "name": qn[0], "qt": qn[1]}
        if r["qr"]:
            e["rc"][r["rcode"]] += 1
            for a in r["an"]:
                if len(e["ans"]) < 6 and a[1:] not in [x[1:] for x in e["ans"]]:
                    e["ans"].append(a)
            if r["rcode"] in (2, 3, 5):
                self._anom(f"DNS {DNS_RCODES.get(r['rcode'])} responses", qn[0])
        else:
            e["n"] += 1

    # -- fine lettura: anomalie derivate dai flussi -----------------------------------------------------------------------
    def finish(self):
        syn_only, rst, retr, dup, zw, scan, sweep = 0, 0, 0, 0, 0, {}, {}
        for fl in self.flow_list:
            if fl.proto == "TCP":
                if fl.syn and not fl.synack and fl.pk[1] == 0:
                    syn_only += 1
                if fl.syn and fl.pay == 0 and sum(fl.pk) <= 4:        # tentativo di connessione senza dati: aperta o chiusa
                    s = scan.setdefault((fl.a, fl.b), set())
                    if len(s) < 100000:
                        s.add(fl.pb)
                    sw = sweep.setdefault((fl.a, fl.pb), set())
                    if len(sw) < 100000:
                        sw.add(fl.b)
                if fl.rst:
                    rst += 1
                retr += fl.retr
                dup += fl.dup
                zw += fl.zw
        if syn_only:
            self.anom["TCP flows with SYN and no reply"] = syn_only
        if rst:
            self.anom["TCP flows with RST"] = rst
        if retr:
            self.anom["TCP retransmitted segments"] = retr
        if dup:
            self.anom["TCP duplicate ACKs (possible packet loss)"] = dup
        if zw:
            self.anom["TCP zero-window segments (receiver overloaded)"] = zw
        for (a, b), ports in scan.items():
            if len(ports) >= 20:
                self.anom_ex.setdefault("possible port scan", []).append((a, b, len(ports)))
                self.anom["possible port scan"] += 1
        for (a, port), hosts in sweep.items():
            if len(hosts) >= 20:
                self.anom_ex.setdefault("possible host sweep", []).append((a, port, len(hosts)))
                self.anom["possible host sweep"] += 1
        for ip, macs in self.arp_macs.items():
            if len(macs) > 1:
                self.anom["ARP: same IP answered by several MACs"] += 1
                self.anom_ex.setdefault("ARP: same IP answered by several MACs", ip)
        if self.malformed:
            self.anom["malformed/truncated packets"] = self.malformed
        for p, n in self.unsup.items():
            self.anom[f"link type not decoded ({p}): use tshark"] = n
