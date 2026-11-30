# -*- coding: utf-8 -*-
"""Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import codecs
import os
from array import array
from .constants import GROUP, GROUP_COLOR

# ----------------------------------------------------------------------------
# Motore
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# Elaborazione a blocchi (file grandi)
# ----------------------------------------------------------------------------
CHUNK_CHARS = 1_000_000        # dimensione indicativa di ogni blocco elaborato


MAX_CHUNK_CHARS = 32_000_000   # oltre questa si taglia comunque (es. una riga enorme)


LIGHT_TEXT = 2_000_000         # sopra: niente controllo anti-collisione sul testo intero


LARGE_TEXT = 1_500_000         # la GUI passa a thread + blocchi oltre questa lunghezza


PREVIEW_CHARS = 300_000        # risultati enormi: nella finestra solo l'anteprima


MAP_VIEW_MAX = 3000            # righe di mappatura mostrate nella tabella


class Cancelled(Exception):
    pass


def text_blocks(text, size=CHUNK_CHARS):
    n = len(text) or 1
    for i in range(0, len(text), size):
        yield text[i:i + size], min(1.0, (i + size) / n)


def open_text_source(path, size=CHUNK_CHARS):
    """Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
    I byte non decodificabili sono conservati (surrogateescape): dove non si sostituisce
    nulla il file in uscita e' identico all'originale, line-ending compresi."""
    with open(path, "rb") as f:
        head = f.read(4)
    enc, bom, errors = "utf-8", b"", "surrogateescape"
    if head.startswith(codecs.BOM_UTF8):
        bom = codecs.BOM_UTF8
    elif head.startswith(codecs.BOM_UTF16_LE):
        enc, bom, errors = "utf-16-le", codecs.BOM_UTF16_LE, "replace"
    elif head.startswith(codecs.BOM_UTF16_BE):
        enc, bom, errors = "utf-16-be", codecs.BOM_UTF16_BE, "replace"
    total = max(1, os.path.getsize(path))

    def gen():
        dec = codecs.getincrementaldecoder(enc)(errors=errors)
        done = len(bom)
        with open(path, "rb") as f:
            f.read(len(bom))
            while True:
                b = f.read(size)
                if not b:
                    break
                done += len(b)
                s = dec.decode(b)
                if s:
                    yield s, min(1.0, done / total)
            tail = dec.decode(b"", final=True)
            if tail:
                yield tail, 1.0
    return gen(), enc, bom, errors


def chunk_stream(blocks, size=CHUNK_CHARS):
    """Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
    o su una riga vuota), cosi' INSERT multi-riga e chiavi PEM non vengono spezzati."""
    def cut_point(b):
        start = int(len(b) * 0.6)
        for sep in ("\n\n", ";\n", "\n"):
            i = b.rfind(sep, start)
            if i != -1:
                return i + len(sep)
        i = b.rfind("\n")
        return i + 1 if i > 0 else 0

    buf = ""
    for block, frac in blocks:
        buf += block
        while len(buf) >= size:
            cut = cut_point(buf)
            if cut and buf.count("-----BEGIN", 0, cut) != buf.count("-----END", 0, cut):
                cut = 0                      # dentro a una chiave PEM: continuo a leggere
            if not cut:
                if len(buf) < MAX_CHUNK_CHARS:
                    break
                cut = len(buf)
            yield buf[:cut], frac
            buf = buf[cut:]
    if buf:
        yield buf, 1.0


GROUP_KEYS = list(GROUP_COLOR)


def line_starts(s):
    """Offset di inizio di ogni riga (righe separate da \\n)."""
    out = [0]
    i = s.find("\n")
    while i != -1:
        out.append(i + 1)
        i = s.find("\n", i + 1)
    return out


class ChangeIndex:
    """Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
    posizione (riga/colonna) prima e dopo, lunghezza e gruppo. Serve alla revisione
    prima/dopo di file grandi senza tenere in memoria i testi."""
    def __init__(self):
        self.in_line = array("I"); self.in_col = array("I"); self.in_len = array("I")
        self.out_line = array("I"); self.out_col = array("I"); self.out_len = array("I")
        self.in_end = array("I"); self.out_end = array("I"); self.grp = array("B")
        self.delta = array("i")
        self.base_in = 0
        self.base_out = 0
        self.total_in = 0
        self.total_out = 0

    def __len__(self):
        return len(self.in_line)

    def add_chunk(self, chunk, res):
        si, so = line_starts(chunk), line_starts(res.text)
        bis = bisect.bisect_right
        for it in res.items:
            li = bis(si, it.start) - 1
            lo = bis(so, it.out_start) - 1
            ei = bis(si, max(it.start, it.end - 1)) - 1
            eo = bis(so, max(it.out_start, it.out_end - 1)) - 1
            self.in_line.append(self.base_in + li)
            self.in_col.append(it.start - si[li])
            self.in_len.append(it.end - it.start)
            self.out_line.append(self.base_out + lo)
            self.out_col.append(it.out_start - so[lo])
            self.out_len.append(it.out_end - it.out_start)
            self.in_end.append(self.base_in + ei)
            self.out_end.append(self.base_out + eo)
            self.delta.append(eo + self.base_out - ei - self.base_in)
            self.grp.append(GROUP_KEYS.index(GROUP.get(it.cat, "code")) if
                            GROUP.get(it.cat, "code") in GROUP_KEYS else 0)
        self.base_in += chunk.count("\n")
        self.base_out += res.text.count("\n")

    # riga originale <-> riga anonimizzata (esatta dove non ci sono sostituzioni)
    def out_line_for(self, line):
        i = bisect.bisect_right(self.in_end, line) - 1
        return line + (self.delta[i] if i >= 0 else 0)

    def in_line_for(self, line):
        i = bisect.bisect_right(self.out_end, line) - 1
        return line - (self.delta[i] if i >= 0 else 0)

    def range_in(self, a, b):
        """Indici delle sostituzioni che iniziano nelle righe originali [a, b)."""
        return bisect.bisect_left(self.in_line, a), bisect.bisect_left(self.in_line, b)

    def range_out(self, a, b):
        return bisect.bisect_left(self.out_line, a), bisect.bisect_left(self.out_line, b)

    @staticmethod
    def _find(lines, cols, lens, ends, line, col):
        lo, hi = bisect.bisect_left(lines, line), bisect.bisect_right(lines, line)
        # ultima voce della riga che inizia a col <= col (ricerca binaria sulle colonne)
        a, b = lo, hi
        while a < b:
            m = (a + b) // 2
            if cols[m] <= col:
                a = m + 1
            else:
                b = m
        j = a - 1
        if j >= lo and col < cols[j] + max(1, lens[j]):
            return j
        if j < lo and lo > 0 and ends[lo - 1] >= line > lines[lo - 1]:
            return lo - 1            # voce multi-riga iniziata prima
        if j >= lo and ends[j] > line:
            return None
        return None

    def find_in(self, line, col):
        """Sostituzione che copre la posizione originale (riga, col) o None."""
        return self._find(self.in_line, self.in_col, self.in_len, self.in_end, line, col)

    def find_out(self, line, col):
        return self._find(self.out_line, self.out_col, self.out_len, self.out_end, line, col)


class TextLines:
    """Righe di un testo in memoria (stessa interfaccia di FileLines)."""
    def __init__(self, text):
        ls = text.split("\n")
        if ls and ls[-1] == "":
            ls.pop()
        self._l = ls
        self.n = len(ls)

    def lines(self, a, b):
        return self._l[max(0, a):min(b, self.n)]


class FileLines:
    """Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe)."""
    STEP = 512

    def __init__(self, path, enc="utf-8", errors="surrogateescape", bom=b"", tick=None):
        self.path, self.enc, self.errors = path, enc, errors
        self.offs = [len(bom)]
        n = 0
        pos = len(bom)
        last = b"\n"
        with open(path, "rb") as f:
            f.seek(pos)
            while True:
                blk = f.read(1 << 22)
                if not blk:
                    break
                i = blk.find(b"\n")
                while i != -1:
                    n += 1
                    if n % self.STEP == 0:
                        self.offs.append(pos + i + 1)
                    i = blk.find(b"\n", i + 1)
                pos += len(blk)
                last = blk[-1:]
                if tick:
                    tick()
        self.n = n + (0 if last == b"\n" else 1)

    def lines(self, a, b):
        b = min(b, self.n)
        a = max(0, a)
        if a >= b:
            return []
        k = a // self.STEP
        skip = a - k * self.STEP
        need = skip + (b - a)
        data = bytearray()
        cnt = 0
        with open(self.path, "rb") as f:
            f.seek(self.offs[k])
            while cnt < need:
                blk = f.read(1 << 20)
                if not blk:
                    break
                data += blk
                cnt += blk.count(b"\n")
        parts = data.decode(self.enc, "surrogateescape" if self.enc == "utf-8" else "replace").split("\n")
        return parts[skip:skip + (b - a)]


def find_line(src, needle, start, stop=None, step=2000, tick=None):
    """Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None"""
    stop = src.n if stop is None else min(stop, src.n)
    needle = needle.lower()
    a = start
    while a < stop:
        b = min(stop, a + step)
        for k, ln in enumerate(src.lines(a, b)):
            c = ln.lower().find(needle)
            if c != -1:
                return a + k, c
        a = b
        if tick:
            tick(a)
    return None


_TERM_CACHE = {}
