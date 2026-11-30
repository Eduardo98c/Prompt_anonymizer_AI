"""Generatore di pcap/pcapng sintetici per i test (dati 'sensibili' riconoscibili)."""
import struct, socket, os, random

CLIENT_MAC = bytes.fromhex("aabbcc112233")
SERVER_MAC = bytes.fromhex("001122334455")
GW_MAC = bytes.fromhex("de:ad:be:ef:00:01".replace(":", ""))
CLIENT = "192.168.50.23"
SERVER = "203.0.113.77"
DNS_SRV = "192.168.50.1"
SECRETS = ["aabbcc112233", "aa:bb:cc:11:22:33", "192.168.50.23", "203.0.113.77", "192.168.50.1",
           "intranet.acme-corp.it", "mario.rossi", "S3cretPass!", "Zm9vOmJhcg", "pubcommunity", "srv-fatture",
           "WORKSTATION-MARIO", "tok_9f8e7d6c5b4a", "sessionid=abcdef123456", "BILLING01", "2001:db8:abcd::10",
           "Mario-PC", "acme-corp.it", "12345678"]


def eth(dst, src, et, payload, vlan=None):
    if vlan is not None:
        return dst + src + b"\x81\x00" + struct.pack("!HH", vlan, et) + payload
    return dst + src + struct.pack("!H", et) + payload


def ip4(src, dst, proto, payload, ttl=64):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, ttl, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h + payload


def ip6(src, dst, nh, payload):
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), nh, 64, socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload


def tcp(sp, dp, seq, ack, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sp, dp, payload):
    return struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload


def dns_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def dns_q(tid, name, qt=1):
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qt, 1)


def dns_r(tid, name, answers, rcode=0, qt=1):
    body = struct.pack("!HHHHHH", tid, 0x8180 | rcode, 1, len(answers), 0, 0) + dns_name(name) + struct.pack("!HH", qt, 1)
    for rt, rd in answers:
        body += b"\xc0\x0c" + struct.pack("!HHIH", rt, 1, 60, len(rd)) + rd
    return body


def tls_hello(sni, alpn=("h2", "http/1.1")):
    ext = b""
    sn = sni.encode()
    sl = struct.pack("!BH", 0, len(sn)) + sn
    ext += struct.pack("!HHH", 0, len(sl) + 2, len(sl)) + sl
    al = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
    ext += struct.pack("!HHH", 16, len(al) + 2, len(al)) + al
    ext += struct.pack("!HHB", 43, 5, 4) + b"\x03\x04\x03\x03"
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 6) + b"\x13\x01\xc0\x2f\xc0\x30" + b"\x01\x00" + \
        struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_server(cn_issuer, cn_subject, san):
    sh = b"\x03\x03" + bytes(32) + b"\x00" + b"\xc0\x2f" + b"\x00" + b"\x00\x00"
    hs1 = b"\x02" + len(sh).to_bytes(3, "big") + sh
    def cnv(s): return b"\x55\x04\x03\x0c" + bytes([len(s)]) + s.encode()
    sanb = b"".join(b"\x82" + bytes([len(x)]) + x.encode() for x in san)
    der = b"\x30\x82\x01\x00" + cnv(cn_issuer) + b"\x30\x1e" + cnv(cn_subject) + b"\x55\x1d\x11\x04\x20\x30\x1e" + sanb
    cert = len(der).to_bytes(3, "big") + der
    cb = len(cert).to_bytes(3, "big") + cert
    hs2 = b"\x0b" + len(cb).to_bytes(3, "big") + cb
    pay = hs1 + hs2
    return b"\x16\x03\x03" + struct.pack("!H", len(pay)) + pay


def dhcp(op, mac, xid, mtype, hostname=None, req_ip=None, yiaddr="0.0.0.0", server=None):
    b = struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, xid, 0, 0, b"\0" * 4, socket.inet_aton(yiaddr), b"\0" * 4, b"\0" * 4)
    b += mac + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
    b += bytes([53, 1, mtype])
    if hostname:
        h = hostname.encode(); b += bytes([12, len(h)]) + h
    if req_ip:
        b += bytes([50, 4]) + socket.inet_aton(req_ip)
    if server:
        b += bytes([54, 4]) + socket.inet_aton(server)
    b += bytes([60, 8]) + b"MSFT 5.0" + b"\xff"
    return b


def arp(op, smac, sip, tmac, tip):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + smac + socket.inet_aton(sip) + tmac + socket.inet_aton(tip)


def nbns(name):
    n = name.ljust(15).encode() + b"\x00"
    enc = bytes(c for b in n for c in (65 + (b >> 4), 65 + (b & 15)))
    return struct.pack("!HHHHHH", 0x1234, 0x0110, 1, 0, 0, 0) + b"\x20" + enc + b"\x00" + struct.pack("!HH", 0x20, 1)


def snmp(community):
    c = community.encode()
    inner = b"\x02\x01\x01" + b"\x04" + bytes([len(c)]) + c + b"\xa0\x0b\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00"
    return b"\x30" + bytes([len(inner)]) + inner


def build_packets():
    """Restituisce lista di (ts, ethernet_frame)."""
    pk, t = [], 1700000000.0
    def add(frame, dt=0.01):
        nonlocal t
        t += dt
        pk.append((t, frame))
    # ARP
    add(eth(b"\xff" * 6, CLIENT_MAC, 0x0806, arp(1, CLIENT_MAC, CLIENT, b"\0" * 6, DNS_SRV)))
    add(eth(CLIENT_MAC, GW_MAC, 0x0806, arp(2, GW_MAC, DNS_SRV, CLIENT_MAC, CLIENT)))
    # DHCP
    add(eth(b"\xff" * 6, CLIENT_MAC, 0x0800, ip4("0.0.0.0", "255.255.255.255", 17, udp(68, 67, dhcp(1, CLIENT_MAC, 99, 1, "WORKSTATION-MARIO")))))
    add(eth(CLIENT_MAC, GW_MAC, 0x0800, ip4(DNS_SRV, CLIENT, 17, udp(67, 68, dhcp(2, CLIENT_MAC, 99, 5, None, None, CLIENT, DNS_SRV)))))
    # DNS
    for i, (nm, ans) in enumerate((("intranet.acme-corp.it", SERVER), ("intranet.acme-corp.it", SERVER), ("srv-fatture.acme-corp.it", None))):
        add(eth(GW_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, DNS_SRV, 17, udp(40000 + i, 53, dns_q(i, nm)))))
        if ans:
            add(eth(CLIENT_MAC, GW_MAC, 0x0800, ip4(DNS_SRV, CLIENT, 17, udp(53, 40000 + i, dns_r(i, nm, [(1, socket.inet_aton(ans))])))))
        else:
            add(eth(CLIENT_MAC, GW_MAC, 0x0800, ip4(DNS_SRV, CLIENT, 17, udp(53, 40000 + i, dns_r(i, nm, [], 3)))))
    ptr = ".".join(reversed(SERVER.split("."))) + ".in-addr.arpa"
    add(eth(GW_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, DNS_SRV, 17, udp(40010, 53, dns_q(7, ptr, 12)))))
    # HTTP
    sp = 51000
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 80, 1000, 0, 0x02))))
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(80, sp, 5000, 1001, 0x12))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 80, 1001, 5001, 0x10))))
    req = (b"POST /api/customers/12345678/orders?token=tok_9f8e7d6c5b4a&page=2 HTTP/1.1\r\nHost: intranet.acme-corp.it\r\n"
           b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/92.0\r\nCookie: sessionid=abcdef123456; theme=dark\r\n"
           b"Authorization: Basic Zm9vOmJhcg\r\nX-Forwarded-For: 192.168.50.23\r\nReferer: http://intranet.acme-corp.it/home?u=mario.rossi\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 40\r\n\r\nusername=mario.rossi&password=S3cretPass!")
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 80, 1001, 5001, 0x18, req))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 80, 1001, 5001, 0x18, req))))  # ritrasmissione
    rsp = b"HTTP/1.1 403 Forbidden\r\nServer: nginx\r\nContent-Type: text/html\r\nSet-Cookie: sessionid=zzz999; Path=/; HttpOnly\r\nContent-Length: 9\r\n\r\nForbidden"
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(80, sp, 5001, 1001 + len(req), 0x18, rsp))))
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(80, sp, 5001 + len(rsp), 1001 + len(req), 0x11))))
    # TLS
    sp = 51100
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 443, 10, 0, 0x02))))
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(443, sp, 90, 11, 0x12))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 443, 11, 91, 0x18, tls_hello("intranet.acme-corp.it")))))
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(443, sp, 91, 11, 0x18, tls_server("Acme Internal CA", "intranet.acme-corp.it", ["intranet.acme-corp.it", "billing.acme-corp.it"])))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 443, 300, 400, 0x18, b"\x17\x03\x03\x00\x20" + os.urandom(32)))))
    # FTP
    sp = 51200
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 21, 1, 0, 0x02))))
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(21, sp, 5, 2, 0x18, b"220 FTP server ready\r\n"))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 21, 2, 27, 0x18, b"USER mario.rossi\r\n"))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(sp, 21, 20, 27, 0x18, b"PASS S3cretPass!\r\n"))))
    # SSH banner
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(22, 51300, 1, 1, 0x18, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))))
    # RST + scansione porte (syn senza risposta)
    for port in range(1000, 1030):
        add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 6, tcp(52000 + port, port, 1, 0, 0x02))), 0.001)
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 6, tcp(1005, 53005, 0, 2, 0x14))))
    # SNMP, NBNS, sconosciuto UDP, NTP
    add(eth(GW_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, DNS_SRV, 17, udp(50000, 161, snmp("pubcommunity")))))
    add(eth(b"\xff" * 6, CLIENT_MAC, 0x0800, ip4(CLIENT, "192.168.50.255", 17, udp(137, 137, nbns("BILLING01")))))
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 17, udp(50001, 9999, b"\x01\x02\x00\x10HELLO-ACME-PROTO\x00user=mario.rossi\x00" + os.urandom(20)))))
    # ICMP echo + unreachable con pacchetto originale
    add(eth(SERVER_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, SERVER, 1, struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"abcd")))
    inner = ip4(CLIENT, SERVER, 17, udp(50001, 9999, b"x"))[:28]
    add(eth(CLIENT_MAC, SERVER_MAC, 0x0800, ip4(SERVER, CLIENT, 1, struct.pack("!BBHI", 3, 3, 0, 0) + inner)))
    # IPv6 + VLAN
    add(eth(GW_MAC, CLIENT_MAC, 0x86DD, ip6("2001:db8:abcd::10", "2001:db8:abcd::1", 17, udp(41000, 53, dns_q(9, "Mario-PC.acme-corp.it", 28)))))
    add(eth(GW_MAC, CLIENT_MAC, 0x0800, ip4(CLIENT, DNS_SRV, 17, udp(41001, 53, dns_q(10, "www.google.com"))), vlan=100))
    # LLC / frame sconosciuto
    add(eth(b"\x01\x80\xc2\x00\x00\x00", CLIENT_MAC, 0x0026, b"\x42\x42\x03" + bytes(30)))
    return pk


def write_pcap(path, pk, nano=False, big=False):
    end = ">" if big else "<"
    with open(path, "wb") as f:
        f.write(struct.pack(end + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) if big else
                struct.pack(end + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in pk:
            s = int(t); frac = int((t - s) * (1e9 if nano else 1e6))
            f.write(struct.pack(end + "IIII", s, frac, len(fr), len(fr)) + fr)


def write_pcapng(path, pk):
    def blk(t, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", t, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += blk(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0))
    for t, fr in pk:
        ts = int(t * 1e9)
        out += blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(fr), len(fr)) + fr)
    open(path, "wb").write(out)


if __name__ == "__main__":
    import sys
    d = sys.argv[1]
    pk = build_packets()
    write_pcap(os.path.join(d, "t.pcap"), pk)
    write_pcapng(os.path.join(d, "t.pcapng"), pk)
    write_pcap(os.path.join(d, "t_be_ns.pcap"), pk, nano=True, big=True)
    print(len(pk), "packets")
