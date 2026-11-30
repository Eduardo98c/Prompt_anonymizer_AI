"""Genera un corpus di pcap sintetici (scapy) con dati sensibili 'piantati' e noti.
Uso: python corpus_gen.py <cartella_output>  -> scrive i .pcap e planted.json (categoria -> valori)."""
import sys, os, json, random
from scapy.all import (Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, DNSRR, DHCP, BOOTP, Raw, wrpcap, SNMP,
                       SNMPget, SNMPvarbind, ASN1_OID, NTP, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, ICMPv6EchoRequest,
                       Dot1Q, conf)
conf.verb = 0
random.seed(7)
CM, SM, GM = "aa:bb:cc:11:22:33", "00:11:22:33:44:55", "de:ad:be:ef:00:01"
C, S, DNSS, MAIL, FTP, DB = "192.168.50.23", "203.0.113.77", "192.168.50.1", "198.51.100.25", "198.51.100.40", "10.20.30.40"
P = {"ip": [C, S, DNSS, MAIL, FTP, DB, "2a02:2f0a:abcd::10", "2a02:2f0a:abcd::99"],
     "mac": [CM, SM, GM], "host": ["intranet.acme-corp.it", "srv-fatture.acme-corp.it", "mail.acme-corp.it",
                                   "WORKSTATION-MARIO", "BILLING01", "Mario-PC"],
     "user": ["mario.rossi", "luca.bianchi@acme-corp.it", "svc_backup"],
     "secret": ["S3cretPass!", "tok_9f8e7d6c5b4a", "sessionid=abcdef123456", "Zm9vOmJhcg==", "pubcommunity",
                "Sup3rSegreta#9", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYXJpbyJ9.c2lnbmF0dXJl", "AKIAIOSFODNN7EXAMPLE"],
     "other": ["IT-FATT-2024", "Mario Rossi", "IT60X0542811101000000123456"]}


class Sess:
    def __init__(self, c, s, sp, dp, cm=CM, sm=SM, t0=1700000000.0, v6=False):
        self.c, self.s, self.sp, self.dp, self.cm, self.sm, self.v6 = c, s, sp, dp, cm, sm, v6
        self.cs, self.ss, self.t, self.pk = random.randrange(1 << 30), random.randrange(1 << 30), t0, []

    def _p(self, fwd, flags, data=b""):
        a, b = (self.c, self.s) if fwd else (self.s, self.c)
        em = (self.cm, self.sm) if fwd else (self.sm, self.cm)
        sp, dp = (self.sp, self.dp) if fwd else (self.dp, self.sp)
        seq, ack = (self.cs, self.ss) if fwd else (self.ss, self.cs)
        ip = (IPv6(src=a, dst=b) if self.v6 else IP(src=a, dst=b, ttl=64 if fwd else 58))
        p = Ether(src=em[0], dst=em[1]) / ip / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags, window=65535)
        if data:
            p = p / Raw(data)
        self.t += random.uniform(0.0005, 0.04)
        p.time = self.t
        self.pk.append(p)
        if fwd:
            self.cs += len(data) + (1 if "S" in flags or "F" in flags else 0)
        else:
            self.ss += len(data) + (1 if "S" in flags or "F" in flags else 0)

    def open(self):
        self._p(True, "S"); self._p(False, "SA"); self._p(True, "A")
        return self

    def send(self, data, fwd=True):
        if isinstance(data, str):
            data = data.encode()
        self._p(fwd, "PA", data); self._p(not fwd, "A")
        return self

    def close(self):
        self._p(True, "FA"); self._p(False, "FA"); self._p(True, "A")
        return self.pk


def udp_pkt(src, dst, sp, dp, payload, t, sm=CM, dm=GM):
    p = Ether(src=sm, dst=dm) / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / payload
    p.time = t
    return p


def dns_sess(t, name, qtype="A", ans=None, rcode=0, client=C, server=DNSS):
    sp = random.randrange(20000, 60000)
    q = udp_pkt(client, server, sp, 53, DNS(id=sp & 0xFFFF, rd=1, qd=DNSQR(qname=name, qtype=qtype)), t)
    an = None
    if ans is not None:
        an = DNSRR(rrname=name, type=qtype, rdata=ans, ttl=300)
    r = udp_pkt(server, client, 53, sp, DNS(id=sp & 0xFFFF, qr=1, rd=1, ra=1, rcode=rcode, an=an,
                                              qd=DNSQR(qname=name, qtype=qtype)), t + 0.012, sm=GM, dm=CM)
    return [q, r]


def web():
    pk, t = [], 1700000000.0
    pk += dns_sess(t, "intranet.acme-corp.it", "A", S)
    s = Sess(C, S, 50001, 80, t0=t + 0.1).open()
    s.send("GET /login?next=/home&user=mario.rossi HTTP/1.1\r\nHost: intranet.acme-corp.it\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0\r\nAccept: text/html\r\nCookie: sessionid=abcdef123456; theme=dark\r\n\r\n")
    s.send("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: sessionid=abcdef123456; Path=/; HttpOnly\r\nContent-Length: 46\r\n\r\n<html><body>Benvenuto Mario Rossi</body></html>", False)
    body = "username=mario.rossi&password=S3cretPass%21&remember=1"
    s.send(f"POST /api/login HTTP/1.1\r\nHost: intranet.acme-corp.it\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\nReferer: http://intranet.acme-corp.it/login\r\n\r\n{body}")
    s.send("HTTP/1.1 302 Found\r\nLocation: http://intranet.acme-corp.it/home\r\nSet-Cookie: auth=tok_9f8e7d6c5b4a; Secure\r\nContent-Length: 0\r\n\r\n", False)
    js = '{"email":"luca.bianchi@acme-corp.it","iban":"IT60X0542811101000000123456","token":"tok_9f8e7d6c5b4a","amount":120}'
    s.send(f"POST /api/pay HTTP/1.1\r\nHost: srv-fatture.acme-corp.it\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYXJpbyJ9.c2lnbmF0dXJl\r\nContent-Type: application/json\r\nContent-Length: {len(js)}\r\n\r\n{js}")
    s.send('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{"status":"paid"}', False)
    s.send("GET /admin HTTP/1.1\r\nHost: intranet.acme-corp.it\r\nAuthorization: Basic Zm9vOmJhcg==\r\n\r\n")
    s.send("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"acme intranet\"\r\nContent-Length: 0\r\n\r\n", False)
    s.send("GET /missing.png HTTP/1.1\r\nHost: intranet.acme-corp.it\r\n\r\n")
    s.send("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", False)
    pk += s.close()
    pk += dns_sess(t + 3, "srv-fatture.acme-corp.it", "A", S)
    pk += dns_sess(t + 3.1, "mail.acme-corp.it", "MX", "mail.acme-corp.it")
    pk += dns_sess(t + 3.2, "nonexistent.acme-corp.it", "A", None, rcode=3)
    pk += dns_sess(t + 3.3, "acme-corp.it", "TXT", "v=spf1 ip4:198.51.100.25 -all")
    pk += dns_sess(t + 3.4, "www.google.com", "A", "142.250.180.4")
    pk += dns_sess(t + 3.5, "77.113.0.203.in-addr.arpa", "PTR", "intranet.acme-corp.it")
    return pk


def mail():
    pk, t = [], 1700001000.0
    s = Sess(C, MAIL, 50100, 25, t0=t).open()
    s.send("220 mail.acme-corp.it ESMTP Postfix\r\n", False)
    s.send("EHLO WORKSTATION-MARIO\r\n"); s.send("250-mail.acme-corp.it\r\n250 AUTH LOGIN PLAIN\r\n", False)
    s.send("AUTH PLAIN AG1hcmlvLnJvc3NpAFMzY3JldFBhc3Mh\r\n"); s.send("235 2.7.0 Authentication successful\r\n", False)
    s.send("MAIL FROM:<mario.rossi@acme-corp.it>\r\n"); s.send("250 OK\r\n", False)
    s.send("RCPT TO:<luca.bianchi@acme-corp.it>\r\n"); s.send("250 OK\r\n", False)
    s.send("DATA\r\n"); s.send("354 End data with <CR><LF>.<CR><LF>\r\n", False)
    s.send("From: Mario Rossi <mario.rossi@acme-corp.it>\r\nTo: luca.bianchi@acme-corp.it\r\nSubject: Fattura marzo\r\n\r\nCiao Luca, IBAN IT60X0542811101000000123456\r\n.\r\n")
    s.send("250 OK queued as ABC123\r\n", False)
    s.send("QUIT\r\n"); s.send("221 Bye\r\n", False)
    pk += s.close()
    s = Sess(C, MAIL, 50101, 110, t0=t + 5).open()
    s.send("+OK POP3 ready\r\n", False); s.send("USER mario.rossi\r\n"); s.send("+OK\r\n", False)
    s.send("PASS S3cretPass!\r\n"); s.send("+OK Logged in\r\n", False); s.send("STAT\r\n"); s.send("+OK 3 1024\r\n", False)
    pk += s.close()
    s = Sess(C, MAIL, 50102, 143, t0=t + 8).open()
    s.send("* OK IMAP4rev1 ready\r\n", False); s.send('a1 LOGIN "mario.rossi" "S3cretPass!"\r\n')
    s.send("a1 OK LOGIN completed\r\n", False); s.send("a2 SELECT INBOX\r\n"); s.send("* 5 EXISTS\r\na2 OK\r\n", False)
    pk += s.close()
    return pk


def ftp_telnet_ssh():
    pk, t = [], 1700002000.0
    s = Sess(C, FTP, 50200, 21, t0=t).open()
    s.send("220 FTP server srv-fatture ready\r\n", False); s.send("USER mario.rossi\r\n"); s.send("331 Password required\r\n", False)
    s.send("PASS S3cretPass!\r\n"); s.send("230 Login ok\r\n", False); s.send("CWD /home/mario.rossi/fatture\r\n")
    s.send("250 OK\r\n", False); s.send("RETR fattura_Mario_Rossi.pdf\r\n"); s.send("150 Opening data connection\r\n", False)
    s.send("PASV\r\n"); s.send("227 Entering Passive Mode (198,51,100,40,200,10)\r\n", False)
    pk += s.close()
    s = Sess(C, DB, 50201, 23, t0=t + 4).open()
    s.send("login: ", False); s.send("svc_backup\r\n"); s.send("Password: ", False); s.send("Sup3rSegreta#9\r\n")
    s.send("Last login from 192.168.50.23\r\n$ ", False); s.send("ls\r\n")
    pk += s.close()
    s = Sess(C, DB, 50202, 22, t0=t + 7).open()
    s.send("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n", False); s.send("SSH-2.0-OpenSSH_9.0\r\n")
    s.send(bytes(random.randrange(256) for _ in range(300)), False); s.send(bytes(random.randrange(256) for _ in range(200)))
    pk += s.close()
    return pk


def datagrams():
    pk, t = [], 1700003000.0
    # DHCP
    bp = Ether(src=CM, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex(CM.replace(":", "")), xid=1234) / DHCP(options=[("message-type", "request"), ("hostname", "Mario-PC"), ("requested_addr", C), ("param_req_list", [1, 3, 6, 15]), "end"])
    bp.time = t; pk.append(bp)
    ack = Ether(src=GM, dst=CM) / IP(src=DNSS, dst=C) / UDP(sport=67, dport=68) / BOOTP(yiaddr=C, siaddr=DNSS, chaddr=bytes.fromhex(CM.replace(":", "")), xid=1234) / DHCP(options=[("message-type", "ack"), ("server_id", DNSS), ("lease_time", 86400), ("domain", "acme-corp.it"), ("router", DNSS), ("name_server", DNSS), "end"])
    ack.time = t + 0.05; pk.append(ack)
    # ARP
    a = Ether(src=CM, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CM, psrc=C, hwdst="00:00:00:00:00:00", pdst=DNSS); a.time = t + 1; pk.append(a)
    a = Ether(src=GM, dst=CM) / ARP(op=2, hwsrc=GM, psrc=DNSS, hwdst=CM, pdst=C); a.time = t + 1.01; pk.append(a)
    # ICMP
    for i in range(3):
        p = Ether(src=CM, dst=GM) / IP(src=C, dst=S, ttl=64) / ICMP(type=8, id=1, seq=i) / Raw(b"abcdefgh" * 4); p.time = t + 2 + i; pk.append(p)
        p = Ether(src=GM, dst=CM) / IP(src=S, dst=C, ttl=57) / ICMP(type=0, id=1, seq=i) / Raw(b"abcdefgh" * 4); p.time = t + 2.02 + i; pk.append(p)
    p = Ether(src=GM, dst=CM) / IP(src=DNSS, dst=C) / ICMP(type=3, code=3) / IP(src=C, dst=S) / UDP(sport=5000, dport=9999); p.time = t + 6; pk.append(p)
    # SNMP
    p = Ether(src=CM, dst=GM) / IP(src=C, dst=DB) / UDP(sport=50300, dport=161) / SNMP(community="pubcommunity", PDU=SNMPget(id=1, varbindlist=[SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1.1.5.0"))])); p.time = t + 7; pk.append(p)
    # NTP
    p = Ether(src=CM, dst=GM) / IP(src=C, dst="162.159.200.1") / UDP(sport=50301, dport=123) / NTP(version=4, mode=3); p.time = t + 8; pk.append(p)
    # syslog
    p = udp_pkt(DB, C, 50302, 514, b"<34>Nov 20 10:11:12 srv-fatture sshd[123]: Failed password for mario.rossi from 192.168.50.23 port 51514 ssh2", t + 9); pk.append(p)
    # NetBIOS name query + mDNS + LLMNR + SSDP
    nb = b"\x12\x34\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20" + b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 15)]) for c in b"WORKSTATION-MARIO".ljust(15) + b"\x00") + b"\x00\x00\x20\x00\x01"
    pk.append(udp_pkt(C, "192.168.50.255", 137, 137, nb, t + 10))
    p = Ether(src=CM, dst="01:00:5e:00:00:fb") / IP(src=C, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(rd=0, qd=DNSQR(qname="Mario-PC.local", qtype="A")); p.time = t + 11; pk.append(p)
    p = Ether(src=CM, dst="01:00:5e:00:00:fc") / IP(src=C, dst="224.0.0.252") / UDP(sport=50400, dport=5355) / DNS(rd=0, qd=DNSQR(qname="billing01", qtype="A")); p.time = t + 12; pk.append(p)
    ssdp = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nUSN: uuid:2fac1234-31f8-11b4-a222-08002b34c003::upnp:rootdevice\r\nSERVER: Linux/5.15 UPnP/1.0 MiniUPnPd/2.2\r\nLOCATION: http://192.168.50.23:5000/rootDesc.xml\r\n\r\n"
    pk.append(udp_pkt(C, "239.255.255.250", 1900, 1900, ssdp, t + 13))
    # SIP
    sip = b"INVITE sip:luca.bianchi@acme-corp.it SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.50.23:5060;branch=z9hG4bK776\r\nFrom: \"Mario Rossi\" <sip:mario.rossi@acme-corp.it>;tag=1928\r\nTo: <sip:luca.bianchi@acme-corp.it>\r\nCall-ID: a84b4c76e66710@192.168.50.23\r\nCSeq: 1 INVITE\r\nContact: <sip:mario.rossi@192.168.50.23:5060>\r\nContent-Length: 0\r\n\r\n"
    pk.append(udp_pkt(C, S, 5060, 5060, sip, t + 14))
    # IPv6
    p = Ether(src=CM, dst="33:33:ff:00:00:99") / IPv6(src="2a02:2f0a:abcd::10", dst="ff02::1:ff00:99") / ICMPv6ND_NS(tgt="2a02:2f0a:abcd::99") / ICMPv6NDOptSrcLLAddr(lladdr=CM); p.time = t + 15; pk.append(p)
    p = Ether(src=CM, dst=GM) / IPv6(src="2a02:2f0a:abcd::10", dst="2a02:2f0a:abcd::99") / ICMPv6EchoRequest(); p.time = t + 16; pk.append(p)
    # VLAN
    p = Ether(src=CM, dst=GM) / Dot1Q(vlan=120) / IP(src=C, dst=S) / UDP(sport=50500, dport=9999) / Raw(b"hello vlan"); p.time = t + 17; pk.append(p)
    return pk


def tls_like():
    pk, t = [], 1700004000.0

    def hello(sni):
        n = sni.encode()
        ext_sni = b"\x00\x00" + (len(n) + 5).to_bytes(2, "big") + (len(n) + 3).to_bytes(2, "big") + b"\x00" + len(n).to_bytes(2, "big") + n
        ext_alpn = b"\x00\x10\x00\x0e\x00\x0c\x02h2\x08http/1.1"
        ext_ver = b"\x00\x2b\x00\x03\x02\x03\x04"
        exts = ext_sni + ext_alpn + ext_ver
        body = b"\x03\x03" + bytes(random.randrange(256) for _ in range(32)) + b"\x00" + b"\x00\x06\x13\x01\x13\x02\xc0\x2f" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    for k, sni in enumerate(["intranet.acme-corp.it", "www.google.com", "mail.acme-corp.it"]):
        s = Sess(C, S, 50600 + k, 443, t0=t + k).open()
        s.send(hello(sni))
        s.send(b"\x16\x03\x03\x00\x30" + bytes(random.randrange(256) for _ in range(48)), False)
        for _ in range(3):
            s.send(b"\x17\x03\x03\x01\x00" + bytes(random.randrange(256) for _ in range(256)), random.random() < 0.5)
        pk += s.close()
    return pk


def problems():
    """Flussi con difetti di rete: retransmission, RST, zero window, dup-ACK, out-of-order, port scan, ICMP, HTTP 5xx."""
    pk, t = [], 1700006000.0
    # retransmission + dup ack
    s = Sess(C, S, 51000, 80, t0=t).open()
    s.send("GET /big HTTP/1.1\r\nHost: intranet.acme-corp.it\r\n\r\n")
    seq0 = s.ss
    for i in range(3):
        s._p(False, "PA", b"x" * 1000)
    # ritrasmissione del primo segmento
    s.ss = seq0
    s._p(False, "PA", b"x" * 1000)
    s.ss = seq0 + 3000
    for i in range(3):                      # dup ack dal client
        s.cs += 0
        s._p(True, "A")
    s.send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", False)
    # finestra a zero
    p = Ether(src=CM, dst=SM) / IP(src=C, dst=S) / TCP(sport=51000, dport=80, seq=s.cs, ack=s.ss, flags="A", window=0); p.time = s.t + 0.1; s.pk.append(p)
    # reset
    p = Ether(src=SM, dst=CM) / IP(src=S, dst=C) / TCP(sport=80, dport=51000, seq=s.ss, ack=s.cs, flags="RA"); p.time = s.t + 0.2; s.pk.append(p)
    pk += s.pk
    # connessione rifiutata (SYN -> RST)
    for k, port in enumerate((8081, 8082)):
        a = Ether(src=CM, dst=SM) / IP(src=C, dst=S) / TCP(sport=52000 + k, dport=port, seq=1, flags="S"); a.time = t + 5 + k; pk.append(a)
        b = Ether(src=SM, dst=CM) / IP(src=S, dst=C) / TCP(sport=port, dport=52000 + k, seq=0, ack=2, flags="RA"); b.time = t + 5.01 + k; pk.append(b)
    # port scan
    for k, port in enumerate(range(20, 60)):
        a = Ether(src="66:77:88:99:aa:bb", dst=SM) / IP(src="198.51.100.250", dst=S) / TCP(sport=40000, dport=port, seq=100, flags="S"); a.time = t + 10 + k * 0.01; pk.append(a)
        if port in (22, 25, 53, 80):
            b = Ether(src=SM, dst="66:77:88:99:aa:bb") / IP(src=S, dst="198.51.100.250") / TCP(sport=port, dport=40000, seq=0, ack=101, flags="SA"); b.time = t + 10.005 + k * 0.01; pk.append(b)
        else:
            b = Ether(src=SM, dst="66:77:88:99:aa:bb") / IP(src=S, dst="198.51.100.250") / TCP(sport=port, dport=40000, seq=0, ack=101, flags="RA"); b.time = t + 10.005 + k * 0.01; pk.append(b)
    # ICMP unreachable per UDP
    p = Ether(src=SM, dst=CM) / IP(src=S, dst=C) / ICMP(type=3, code=3) / IP(src=C, dst=S) / UDP(sport=5000, dport=9999); p.time = t + 20; pk.append(p)
    # DNS NXDOMAIN raffica + SERVFAIL
    for k in range(6):
        pk += dns_sess(t + 21 + k * 0.1, f"typo{k}.acme-corp.it", "A", None, rcode=3)
    pk += dns_sess(t + 22, "broken.acme-corp.it", "A", None, rcode=2)
    # TLS alert
    s = Sess(C, S, 51100, 443, t0=t + 30).open()
    s.send(b"\x15\x03\x03\x00\x02\x02\x28", False)
    pk += s.close()
    return pk


def enterprise():
    """Protocolli aziendali che il lettore interno non decodifica (LDAP, Kerberos, NTLM, MQTT, MySQL, PostgreSQL, Redis, SMB)."""
    import base64
    from scapy.layers.kerberos import KRB_AS_REQ, KRB_KDC_REQ_BODY, PrincipalName, KerberosTime
    from scapy.asn1.asn1 import ASN1_GENERAL_STRING as ASN1_GENERALSTRING
    pk, t = [], 1700007000.0
    # LDAP simple bind
    s = Sess(C, DB, 51200, 389, t0=t).open()
    def ber(tag, body):
        n = len(body)
        ln = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])
        return bytes([tag]) + ln + body
    name = b"CN=Mario Rossi,OU=Utenti,DC=acme-corp,DC=it"
    bind = ber(0x60, ber(0x02, b"\x03") + ber(0x04, name) + ber(0x80, b"S3cretPass!"))
    b = ber(0x30, ber(0x02, b"\x01") + bind)
    s.send(b)
    pk += s.close()
    # Kerberos AS-REQ
    try:
        req = KRB_AS_REQ(reqBody=KRB_KDC_REQ_BODY(cname=PrincipalName(nameString=[ASN1_GENERALSTRING(b"mario.rossi")], nameType=1),
                                                  realm=ASN1_GENERALSTRING(b"ACME-CORP.IT"),
                                                  sname=PrincipalName(nameString=[ASN1_GENERALSTRING(b"krbtgt"), ASN1_GENERALSTRING(b"ACME-CORP.IT")], nameType=2),
                                                  till=KerberosTime(), nonce=12345, etype=[18, 17, 23]))
        pk.append(Ether(src=CM, dst=GM) / IP(src=C, dst=DNSS) / UDP(sport=51300, dport=88) / req)
        pk[-1].time = t + 5
    except Exception as e:
        print("kerberos non costruito:", e)
    # MQTT
    s = Sess(C, DB, 51400, 1883, t0=t + 6).open()
    def ls(x):
        return len(x).to_bytes(2, "big") + x
    pl = ls(b"MQTT") + b"\x04\xc2\x00\x3c" + ls(b"sensore-cucina-mario") + ls(b"mario.rossi") + ls(b"S3cretPass!")
    s.send(b"\x10" + bytes([len(pl)]) + pl)
    pub = ls(b"casa/mario-rossi/camera/temperatura") + b"21.5"
    s.send(b"\x30" + bytes([len(pub)]) + pub)
    pk += s.close()
    # Redis
    s = Sess(C, DB, 51500, 6379, t0=t + 9).open()
    s.send("*2\r\n$4\r\nAUTH\r\n$11\r\nSup3rSegreta#9\r\n"); s.send("+OK\r\n", False)
    s.send("*2\r\n$3\r\nGET\r\n$22\r\nsession:mario.rossi:abc\r\n"); s.send("$5\r\nhello\r\n", False)
    pk += s.close()
    # PostgreSQL startup
    s = Sess(C, DB, 51600, 5432, t0=t + 12).open()
    params = b"user\x00mario.rossi\x00database\x00fatture_acme\x00application_name\x00psql\x00\x00"
    s.send((8 + len(params)).to_bytes(4, "big") + b"\x00\x03\x00\x00" + params)
    q = b"SELECT * FROM clienti WHERE email='luca.bianchi@acme-corp.it'\x00"
    s.send(b"Q" + (4 + len(q)).to_bytes(4, "big") + q)
    pk += s.close()
    # MySQL handshake response
    s = Sess(C, DB, 51700, 3306, t0=t + 15).open()
    srv = b"\x0a5.7.42-0ubuntu0.18.04\x00" + b"\x01\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7\x08\x02\x00\xff\x81\x15" + b"\x00" * 10 + b"ijklmnopqrst\x00mysql_native_password\x00"
    s.send(len(srv).to_bytes(3, "little") + b"\x00" + srv, False)
    resp = b"\x85\xa2\x0f\x00\x00\x00\x00\x40\x21" + b"\x00" * 23 + b"mario.rossi\x00\x14" + b"x" * 20 + b"fatture_acme\x00mysql_native_password\x00"
    s.send(len(resp).to_bytes(3, "little") + b"\x01" + resp)
    pk += s.close()
    return pk


def mixed_big(n=1500):
    pk, t = [], 1700005000.0
    for i in range(n):
        s = Sess(C, S, 40000 + i, random.choice([80, 443, 8080, 22]), t0=t + i * 0.02).open()
        s.send("GET /r/%d HTTP/1.1\r\nHost: intranet.acme-corp.it\r\n\r\n" % i); s.send("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", False)
        pk += s.close()
    return pk


def main(out):
    os.makedirs(out, exist_ok=True)
    sets = {"web": web, "mail": mail, "ftp_telnet_ssh": ftp_telnet_ssh, "datagrams": datagrams, "tls": tls_like, "problems": problems, "enterprise": enterprise,
            "mixed_small": lambda: mixed_big(40)}
    allp = []
    for name, fn in sets.items():
        pk = fn(); allp += pk
        wrpcap(os.path.join(out, name + ".pcap"), pk)
    allp.sort(key=lambda p: p.time)
    wrpcap(os.path.join(out, "all.pcap"), allp)
    json.dump(P, open(os.path.join(out, "planted.json"), "w"), indent=1)
    print("corpus:", {n: os.path.getsize(os.path.join(out, n + ".pcap")) for n in list(sets) + ["all"]})


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "corpus")
