# -*- coding: utf-8 -*-
"""PCAP: lettore in streaming di pcap e pcapng

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import struct
from .pcap_defs import PcapError

# ---- lettura file -----------------------------------------------------------------
def iter_pcap(path):
    """Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file)."""
    with open(path, "rb") as f:
        head = f.read(4)
        if len(head) < 4:
            raise PcapError("File vuoto o troncato.")
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            le = head in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
            nano = head in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
            end = "<" if le else ">"
            hdr = f.read(20)
            if len(hdr) < 20:
                raise PcapError("Intestazione pcap troncata.")
            link = struct.unpack(end + "HHiIII", hdr)[5] & 0x0FFFFFFF
            hs = struct.Struct(end + "IIII")
            div = 1e9 if nano else 1e6
            read = f.read
            while True:
                h = read(16)
                if len(h) < 16:
                    return
                sec, frac, incl, orig = hs.unpack(h)
                if incl > 0x4000000:
                    raise PcapError("Pacchetto con lunghezza assurda: file danneggiato?")
                data = read(incl)
                if len(data) < incl:
                    return
                yield sec + frac / div, link, data, orig, f.tell()
        elif head == b"\x0a\x0d\x0d\x0a":
            f.seek(0)
            yield from _iter_pcapng(f)
        elif head[:2] == b"\x1f\x8b":
            raise PcapError("File compresso (.gz): decomprimilo prima.")
        else:
            raise PcapError("Non sembra un file pcap/pcapng (magic number non riconosciuto).")


def _iter_pcapng(f):
    end = "<"
    ifaces = []            # (linktype, secondi per tick)
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        if h[:4] == b"\x0a\x0d\x0d\x0a":                     # Section Header Block: byte order
            rest = f.read(4)
            if len(rest) < 4:
                return
            end = "<" if rest == b"\x4d\x3c\x2b\x1a" else ">"
            btype, blen = 0x0A0D0D0A, struct.unpack(end + "I", h[4:8])[0]
            body = rest + f.read(max(0, blen - 12 - 4))
            f.read(4)
            ifaces = []
            continue
        btype, blen = struct.unpack(end + "II", h)
        if blen < 12 or blen > 0x10000000:
            raise PcapError("Blocco pcapng non valido: file danneggiato?")
        body = f.read(blen - 12)
        f.read(4)
        if btype == 1 and len(body) >= 8:                      # Interface Description Block
            link = struct.unpack(end + "H", body[:2])[0]
            res = 1e-6
            i = 8
            while i + 4 <= len(body):
                code, ln = struct.unpack(end + "HH", body[i:i + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[i + 4]
                    res = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                i += 4 + ((ln + 3) & ~3)
            ifaces.append((link, res))
        elif btype == 6 and len(body) >= 20:                   # Enhanced Packet Block
            iid, th, tl, cap, orig = struct.unpack(end + "IIIII", body[:20])
            link, res = ifaces[iid] if iid < len(ifaces) else (1, 1e-6)
            yield ((th << 32) | tl) * res, link, body[20:20 + cap], orig, f.tell()
        elif btype == 3 and len(body) >= 4:                    # Simple Packet Block
            orig = struct.unpack(end + "I", body[:4])[0]
            link = ifaces[0][0] if ifaces else 1
            yield 0.0, link, body[4:4 + orig], orig, f.tell()
