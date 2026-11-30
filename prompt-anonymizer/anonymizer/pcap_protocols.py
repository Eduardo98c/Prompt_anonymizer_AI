# -*- coding: utf-8 -*-
"""PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import hashlib
import ipaddress
import struct
from .pcap_dissect import _ip4, _ip6

# ---- DNS -------------------------------------------------------------------------------------
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 65: "HTTPS", 255: "ANY", 252: "AXFR"}


DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def _dns_name(d, pos):
    labels, jumped, end, guard = [], False, pos, 0
    while True:
        guard += 1
        if guard > 64 or pos >= len(d):
            raise ValueError("nome DNS non valido")
        ln = d[pos]
        if ln == 0:
            if not jumped:
                end = pos + 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | d[pos + 1]
            if not jumped:
                end = pos + 2
            pos, jumped = ptr, True
            continue
        labels.append(d[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
        pos += 1 + ln
    return ".".join(labels), end


def parse_dns(d):
    """-> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None."""
    if len(d) < 12:
        return None
    tid, fl, qd, an, ns, ar = struct.unpack("!HHHHHH", d[:12])
    if qd > 20 or an > 200:
        return None
    pos, qs, ans = 12, [], []
    try:
        for _ in range(qd):
            name, pos = _dns_name(d, pos)
            qt = struct.unpack("!H", d[pos:pos + 2])[0]
            qs.append((name, qt))
            pos += 4
        for _ in range(an):
            name, pos = _dns_name(d, pos)
            rt, _cl, _ttl, rl = struct.unpack("!HHIH", d[pos:pos + 10])
            pos += 10
            rd = d[pos:pos + rl]
            kind, val = "raw", f"{rl}B"
            if rt == 1 and rl == 4:
                kind, val = "ip", _ip4(rd)
            elif rt == 28 and rl == 16:
                kind, val = "ip", _ip6(rd)
            elif rt in (2, 5, 12):
                kind, val = "host", _dns_name(d, pos)[0]
            elif rt == 15:
                kind, val = "host", _dns_name(d, pos + 2)[0]
            elif rt == 33:
                kind, val = "host", _dns_name(d, pos + 6)[0]
            elif rt == 16:
                kind, val = "text", b"".join(rd[i + 1:i + 1 + rd[i]] for i in _txt_idx(rd)).decode("utf-8", "replace")
            elif rt == 6:
                kind, val = "host", _dns_name(d, pos)[0]
            ans.append((name, rt, kind, val))
            pos += rl
    except (ValueError, IndexError, struct.error):
        pass
    return {"id": tid, "qr": bool(fl & 0x8000), "rcode": fl & 15, "qd": qs, "an": ans}


def _txt_idx(rd):
    i, out = 0, []
    while i < len(rd):
        out.append(i)
        i += 1 + rd[i]
    return out


def arpa_to_ip(name):
    """4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso."""
    low = name.lower().rstrip(".")
    try:
        if low.endswith(".in-addr.arpa"):
            p = low[:-13].split(".")
            if 1 <= len(p) <= 4 and all(x.isdigit() for x in p):
                return ".".join(reversed(p)) if len(p) == 4 else None
        if low.endswith(".ip6.arpa"):
            p = low[:-9].split(".")
            if len(p) == 32:
                h = "".join(reversed(p))
                return str(ipaddress.IPv6Address(int(h, 16)))
    except ValueError:
        return None
    return None


# ---- HTTP -----------------------------------------------------------------------------------------
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def parse_http(p):
    """-> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None."""
    if not (p.startswith(HTTP_METHODS) or p.startswith(b"HTTP/1.")):
        return None
    head, sep, body = p.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = p.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    if not lines:
        return None
    first = lines[0].split(" ", 2)
    if len(first) < 2:
        return None
    hdrs = []
    for ln in lines[1:60]:
        k, _, v = ln.partition(":")
        if _ and k.strip():
            hdrs.append((k.strip(), v.strip()))
    kind = "rsp" if lines[0].startswith("HTTP/") else "req"
    return {"kind": kind, "line": (first + ["", ""])[:3], "hdrs": hdrs, "body": body}


# ---- TLS --------------------------------------------------------------------------------------------
TLS_VERSIONS = {0x0300: "SSL3", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


TLS_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA", 0x009C: "RSA-AES128-GCM-SHA256",
    0x009D: "RSA-AES256-GCM-SHA384", 0x002F: "RSA-AES128-SHA", 0x0035: "RSA-AES256-SHA",
    0x000A: "RSA-3DES-EDE-CBC-SHA", 0x0005: "RSA-RC4-128-SHA", 0x0004: "RSA-RC4-128-MD5",
}


TLS_ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
              42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
              45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter",
              48: "unknown_ca", 49: "access_denied", 50: "decode_error", 70: "protocol_version",
              71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
              90: "user_canceled", 112: "unrecognized_name"}


def looks_like_tls(p):
    if len(p) < 6 or p[0] not in (20, 21, 22, 23) or p[1] != 3 or p[2] > 4:
        return False
    return (p[3] << 8 | p[4]) <= 16640


def _is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _der_strings(der, oid):
    """Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine."""
    out, i = [], 0
    while True:
        i = der.find(oid, i)
        if i < 0:
            return out
        i += len(oid)
        if i + 2 <= len(der) and der[i] in (0x0C, 0x13, 0x16, 0x14, 0x1E):
            ln = der[i + 1]
            if ln < 0x80:
                out.append(der[i + 2:i + 2 + ln].decode("utf-8", "replace"))


def _der_san(der):
    i = der.find(b"\x55\x1d\x11")
    out = []
    if i < 0:
        return out
    seg = der[i + 3:i + 3 + 600]
    j = 0
    while j < len(seg) - 2 and len(out) < 8:
        if seg[j] == 0x82 and 0 < seg[j + 1] < 0x80 and j + 2 + seg[j + 1] <= len(seg):
            s = seg[j + 2:j + 2 + seg[j + 1]]
            if all(32 < c < 127 for c in s):
                out.append(s.decode("ascii"))
                j += 2 + seg[j + 1]
                continue
        j += 1
    return out


def parse_tls(p, tls):
    """Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS."""
    found = False
    while len(p) >= 5 and p[0] in (20, 21, 22, 23) and p[1] == 3:
        ct, ln = p[0], (p[3] << 8) | p[4]
        rec, p = p[5:5 + ln], p[5 + ln:]
        found = True
        try:
            if ct == 22:
                _tls_handshake(rec, tls)
            elif ct == 21 and len(rec) >= 2:
                tls.setdefault("alerts", []).append(TLS_ALERTS.get(rec[1], f"alert{rec[1]}") +
                                                    ("(fatal)" if rec[0] == 2 else ""))
            elif ct == 23:
                tls["appdata"] = tls.get("appdata", 0) + 1
        except (IndexError, struct.error):
            pass
    return found


def _tls_handshake(rec, tls):
    while len(rec) >= 4:
        ht, hl = rec[0], int.from_bytes(rec[1:4], "big")
        body, rec = rec[4:4 + hl], rec[4 + hl:]
        if ht == 1 and len(body) > 38:                                   # ClientHello
            ver = (body[0] << 8) | body[1]
            i = 34
            i += 1 + body[i]
            cl = (body[i] << 8) | body[i + 1]
            tls["ciphers"] = cl // 2
            cs_all = [(body[k] << 8) | body[k + 1] for k in range(i + 2, min(len(body) - 1, i + 2 + cl), 2)]
            tls["cipher_list"] = [c for c in cs_all if not _is_grease(c)]
            tls["_ver"] = ver
            i += 2 + cl
            i += 1 + body[i]
            tls["chver"] = TLS_VERSIONS.get(ver, f"0x{ver:04x}")
            if i + 2 <= len(body):
                el = (body[i] << 8) | body[i + 1]
                j, end = i + 2, min(len(body), i + 2 + el)
                ext_ids, groups, pfmts = [], [], []
                while j + 4 <= end:
                    et, elen = (body[j] << 8) | body[j + 1], (body[j + 2] << 8) | body[j + 3]
                    ed = body[j + 4:j + 4 + elen]
                    if not _is_grease(et):
                        ext_ids.append(et)
                    if et == 10 and len(ed) > 2:
                        groups = [g for g in ((ed[k] << 8) | ed[k + 1] for k in range(2, len(ed) - 1, 2)) if not _is_grease(g)]
                    elif et == 11 and len(ed) > 1:
                        pfmts = list(ed[1:])
                    if et == 0 and len(ed) > 5:
                        tls["sni"] = ed[5:5 + ((ed[3] << 8) | ed[4])].decode("ascii", "replace")
                    elif et == 16 and len(ed) > 2:
                        k, al = 2, []
                        while k < len(ed):
                            al.append(ed[k + 1:k + 1 + ed[k]].decode("ascii", "replace"))
                            k += 1 + ed[k]
                        tls["alpn"] = al
                    elif et == 43 and len(ed) > 1:
                        vs = [(ed[k] << 8) | ed[k + 1] for k in range(1, len(ed) - 1, 2)]
                        vs = [v for v in vs if not _is_grease(v)]
                        if vs:
                            tls["chver"] = TLS_VERSIONS.get(max(vs), f"0x{max(vs):04x}")
                    j += 4 + elen
                tls["ext_ids"] = ext_ids
                tls["ja3"] = hashlib.md5(",".join((str(tls["_ver"]), "-".join(map(str, tls["cipher_list"])),
                                                   "-".join(map(str, ext_ids)), "-".join(map(str, groups)),
                                                   "-".join(map(str, pfmts)))).encode()).hexdigest()
        elif ht == 2 and len(body) > 38:                                 # ServerHello
            ver = (body[0] << 8) | body[1]
            i = 34
            i += 1 + body[i]
            cs = (body[i] << 8) | body[i + 1]
            tls["cipher"] = TLS_CIPHERS.get(cs, f"0x{cs:04x}")
            tls["ver"] = TLS_VERSIONS.get(ver, f"0x{ver:04x}")
            i += 3
            if i + 2 <= len(body):
                el = (body[i] << 8) | body[i + 1]
                j, end = i + 2, min(len(body), i + 2 + el)
                while j + 4 <= end:
                    et, elen = (body[j] << 8) | body[j + 1], (body[j + 2] << 8) | body[j + 3]
                    if et == 43 and elen == 2:
                        v = (body[j + 4] << 8) | body[j + 5]
                        tls["ver"] = TLS_VERSIONS.get(v, f"0x{v:04x}")
                    j += 4 + elen
        elif ht == 11 and len(body) > 6 and "cn" not in tls:             # Certificate (TLS <= 1.2)
            cl = int.from_bytes(body[3:6], "big")
            der = body[6:6 + cl]
            cns = _der_strings(der, b"\x55\x04\x03")
            if cns:
                tls["cn"] = cns[:2]
            san = _der_san(der)
            if san:
                tls["san"] = san


# ---- altri protocolli ------------------------------------------------------------------------------------
DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}


def parse_dhcp(p):
    if len(p) < 240 or p[236:240] != b"\x63\x82\x53\x63":
        return None
    hl = min(p[2], 16)
    ev = {"op": "request" if p[0] == 1 else "reply", "mac": p[28:28 + hl].hex(":"),
          "ciaddr": _ip4(p[12:16]), "yiaddr": _ip4(p[16:20]), "giaddr": _ip4(p[24:28])}
    i = 240
    while i + 2 <= len(p):
        code = p[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        ln = p[i + 1]
        v = p[i + 2:i + 2 + ln]
        if code == 53 and ln == 1:
            ev["type"] = DHCP_TYPES.get(v[0], str(v[0])) if v else "?"
        elif code == 12:
            ev["hostname"] = v.decode("latin-1").strip("\x00")
        elif code == 50 and ln == 4:
            ev["req_ip"] = _ip4(v)
        elif code == 54 and ln == 4:
            ev["server"] = _ip4(v)
        elif code == 60:
            ev["vendor"] = v.decode("latin-1")
        elif code == 15:
            ev["domain"] = v.decode("latin-1").strip("\x00")
        elif code == 3 and ln >= 4:
            ev["router"] = _ip4(v[:4])
        elif code == 6 and ln >= 4:
            ev["dns"] = [_ip4(v[k:k + 4]) for k in range(0, min(ln, 16) - 3, 4)]
        elif code == 51 and ln == 4:
            ev["lease"] = int.from_bytes(v, "big")
        i += 2 + ln
    return ev


SNMP_PDUS = {0xA0: "GetRequest", 0xA1: "GetNextRequest", 0xA2: "Response", 0xA3: "SetRequest", 0xA4: "Trap-v1",
             0xA5: "GetBulkRequest", 0xA6: "InformRequest", 0xA7: "Trap-v2"}


def parse_snmp(p):
    try:
        if p[0] != 0x30:
            return None
        i = 2 if p[1] < 0x80 else 2 + (p[1] & 0x7F)
        if p[i] != 0x02:
            return None
        ver = p[i + 2]
        i += 2 + p[i + 1]
        if p[i] != 0x04:
            return None
        cl = p[i + 1]
        comm = p[i + 2:i + 2 + cl].decode("latin-1")
        pdu = SNMP_PDUS.get(p[i + 2 + cl], "pdu")
        return {"ver": {0: "v1", 1: "v2c", 3: "v3"}.get(ver, "?"), "community": comm, "pdu": pdu}
    except IndexError:
        return None


def parse_nbns(p):
    """Nome NetBIOS del primo quesito (codifica 'first level')."""
    try:
        if len(p) < 46 or p[12] != 0x20:
            return None
        enc = p[13:45]
        raw = bytes(((enc[k] - 65) << 4) | (enc[k + 1] - 65) for k in range(0, 32, 2))
        return raw[:15].decode("latin-1").rstrip(" \x00"), raw[15]
    except (IndexError, ValueError):
        return None


ICMP_NAMES = {(0, 0): "echo-reply", (8, 0): "echo-request", (11, 0): "ttl-exceeded", (11, 1): "reassembly-timeout",
              (3, 0): "net-unreachable", (3, 1): "host-unreachable", (3, 2): "protocol-unreachable",
              (3, 3): "port-unreachable", (3, 4): "frag-needed", (3, 13): "admin-prohibited", (5, 0): "redirect-net",
              (5, 1): "redirect-host", (4, 0): "source-quench", (12, 0): "param-problem"}


ICMP6_NAMES = {128: "echo-request", 129: "echo-reply", 1: "unreachable", 2: "packet-too-big", 3: "time-exceeded",
               133: "router-solicitation", 134: "router-advertisement", 135: "neighbor-solicitation",
               136: "neighbor-advertisement", 143: "mld-report"}


def icmp_name(proto, t, c):
    if proto == "ICMPv6":
        return ICMP6_NAMES.get(t, f"type{t}/{c}")
    return ICMP_NAMES.get((t, c)) or ICMP_NAMES.get((t, 0), f"type{t}") + (f"/code{c}" if c else "")
