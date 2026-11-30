# -*- coding: utf-8 -*-
"""PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import math
import re
import socket
import struct
from collections import Counter

# ---- decodifica livelli bassi -------------------------------------------------------
IP_PROTOS = {1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP", 47: "GRE", 50: "ESP",
             51: "AH", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}


TCP_FLAG_NAMES = ((1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR"))


PORT_NAMES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
              69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP",
              135: "MS-RPC", 137: "NBNS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
              162: "SNMP-trap", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 514: "Syslog",
              515: "LPD", 587: "SMTP-sub", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
              1723: "PPTP", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 4500: "IPsec-NAT",
              5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
              8080: "HTTP-alt", 8443: "HTTPS-alt", 8883: "MQTTS", 9200: "Elasticsearch", 27017: "MongoDB"}


TEXT_PORTS = {21: "FTP", 23: "Telnet", 25: "SMTP", 587: "SMTP", 110: "POP3", 143: "IMAP", 119: "NNTP",
              514: "Syslog", 6667: "IRC", 5060: "SIP", 1900: "SSDP", 5061: "SIP"}


def _ip4(b):
    return socket.inet_ntoa(bytes(b[:4]).ljust(4, b"\0"))      # tollera pacchetti troncati


def _ip6(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def tcp_flags_text(fl):
    return ",".join(n for bit, n in TCP_FLAG_NAMES if fl & bit) or "-"


def dissect(link, data):
    """Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
    payload, smac, dmac, vlan, ttl, ipproto, icmp...). Non solleva eccezioni."""
    pk = {"len": len(data), "proto": "?"}
    try:
        n = len(data)
        off, etype = 0, None
        if link == 1:
            if n < 14:
                pk["proto"] = "Ethernet-trunc"
                return pk
            pk["dmac"], pk["smac"] = data[0:6].hex(":"), data[6:12].hex(":")
            etype, off = (data[12] << 8) | data[13], 14
            while etype in (0x8100, 0x88A8, 0x9100) and n >= off + 4:
                pk["vlan"] = ((data[off] << 8) | data[off + 1]) & 0xFFF
                etype, off = (data[off + 2] << 8) | data[off + 3], off + 4
        elif link == 113:
            if n < 16:
                return pk
            al = (data[4] << 8) | data[5]
            if 0 < al <= 8:
                pk["smac"] = data[6:6 + al].hex(":")
            etype, off = (data[14] << 8) | data[15], 16
        elif link == 276:
            if n < 20:
                return pk
            etype, off = (data[0] << 8) | data[1], 20
        elif link in (101, 228, 229, 12, 14):
            if n < 1:
                return pk
            etype = 0x86DD if (link == 229 or (data[0] >> 4) == 6) else 0x0800
        elif link in (0, 108):
            if n < 4:
                return pk
            fam = struct.unpack("<I", data[:4])[0]
            if fam > 255:
                fam = struct.unpack(">I", data[:4])[0]
            etype, off = (0x0800 if fam == 2 else 0x86DD), 4
        else:
            pk["proto"] = f"link{link}"
            pk["unsupported"] = True
            return pk
        if etype == 0x0800:
            _dissect_ipv4(pk, data, off, n)
        elif etype == 0x86DD:
            _dissect_ipv6(pk, data, off, n)
        elif etype == 0x0806:
            pk["proto"] = "ARP"
            if n - off >= 28:
                op = (data[off + 6] << 8) | data[off + 7]
                hl, pl = data[off + 4], data[off + 5]
                if hl == 6 and pl == 4:
                    pk["arp"] = (op, data[off + 8:off + 14].hex(":"), _ip4(data[off + 14:off + 18]),
                                 data[off + 18:off + 24].hex(":"), _ip4(data[off + 24:off + 28]))
        elif etype is not None and etype <= 1500:
            pk["proto"] = "LLC"
        elif etype == 0x88CC:
            pk["proto"] = "LLDP"
        elif etype in (0x8863, 0x8864):
            pk["proto"] = "PPPoE"
        elif etype in (0x8100,):
            pk["proto"] = "VLAN"
        else:
            pk["proto"] = f"ETH-0x{etype:04x}"
    except (IndexError, struct.error, OSError, ValueError):
        pk["malformed"] = True
    return pk


def _dissect_ipv4(pk, data, off, n):
    if n - off < 20:
        pk["proto"] = "IPv4-trunc"
        return
    ihl = (data[off] & 15) * 4
    tot = (data[off + 2] << 8) | data[off + 3]
    fl = (data[off + 6] << 8) | data[off + 7]
    pk.update(ver=4, ttl=data[off + 8], ipproto=data[off + 9],
              src=_ip4(data[off + 12:off + 16]), dst=_ip4(data[off + 16:off + 20]))
    end = off + tot if 20 <= tot <= n - off else n
    if (fl & 0x1FFF) > 0:
        pk["proto"] = "IPv4-frag"
        pk["frag"] = True
        return
    _dissect_l4(pk, pk["ipproto"], data[off + ihl:end])


def _dissect_ipv6(pk, data, off, n):
    if n - off < 40:
        pk["proto"] = "IPv6-trunc"
        return
    nxt = data[off + 6]
    plen = (data[off + 4] << 8) | data[off + 5]
    pk.update(ver=6, ttl=data[off + 7], src=_ip6(data[off + 8:off + 24]), dst=_ip6(data[off + 24:off + 40]))
    start = off + 40
    for _ in range(8):
        if nxt in (0, 43, 60):
            ln = (data[start + 1] + 1) * 8
            nxt, start = data[start], start + ln
        elif nxt == 51:
            ln = (data[start + 1] + 2) * 4
            nxt, start = data[start], start + ln
        elif nxt == 44:
            if (((data[start + 2] << 8) | data[start + 3]) >> 3) > 0:
                pk["proto"], pk["frag"] = "IPv6-frag", True
                return
            nxt, start = data[start], start + 8
        else:
            break
    pk["ipproto"] = nxt
    end = off + 40 + plen if plen else n
    _dissect_l4(pk, nxt, data[start:min(end, n)])


def _dissect_l4(pk, proto, l4):
    if proto == 6 and len(l4) >= 20:
        sport, dport, seq, ack = struct.unpack_from("!HHII", l4, 0)
        doff = (l4[12] >> 4) * 4
        pk.update(proto="TCP", sport=sport, dport=dport, seq=seq, ack=ack, flags=l4[13],
                  win=(l4[14] << 8) | l4[15], payload=l4[doff:] if doff >= 20 else b"")
    elif proto == 17 and len(l4) >= 8:
        sport, dport, ln = struct.unpack_from("!HHH", l4, 0)
        pk.update(proto="UDP", sport=sport, dport=dport, payload=l4[8:ln] if 8 <= ln <= len(l4) else l4[8:])
    elif proto in (1, 58) and len(l4) >= 4:
        pk.update(proto="ICMP" if proto == 1 else "ICMPv6", icmp=(l4[0], l4[1]), payload=l4[8:])
    else:
        name = IP_PROTOS.get(proto, f"IP-{proto}")
        if proto in (1, 6, 17, 58):               # intestazione L4 troncata (snaplen) o incompleta: niente campi
            name += "-trunc"
        pk["proto"] = name
        pk["payload"] = l4


# ---- utilita' sui contenuti ---------------------------------------------------------------
def printable_ratio(b):
    if not b:
        return 0.0
    ok = sum(1 for c in b[:512] if 32 <= c < 127 or c in (9, 10, 13))
    return ok / min(len(b), 512)


def entropy(b):
    b = b[:512]
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


_RE_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")


_RE_U16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def ascii_runs(b, limit=160):
    """Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario."""
    out = []
    tot = 0
    for rx, u16 in ((_RE_ASCII_RUN, False), (_RE_U16_RUN, True)):
        for m in rx.finditer(b[:2048]):
            s = m.group().decode("utf-16-le" if u16 else "ascii", "replace")
            out.append(s)
            tot += len(s)
            if tot >= limit:
                return out
    return out
