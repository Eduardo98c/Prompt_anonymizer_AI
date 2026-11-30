# -*- coding: utf-8 -*-
"""Ripristino dei dati originali dentro file Word/Excel/PowerPoint/OpenDocument (formato mantenuto)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import base64
import os
import re
import shutil
import zipfile
import zlib
from .textio import Cancelled

# ---- ripristino in documenti Office / OpenDocument ----------------------------------------------------------------
# Sono archivi zip di XML: si cambia solo il testo dentro i nodi di testo, quindi stili, tabelle, immagini e impaginazione
# restano identici. Il testo di un paragrafo e' spesso spezzato in piu' «run» (formattazioni diverse): si ripristina sul
# testo unito del paragrafo e il risultato viene rimesso nel primo run toccato, senza spostare i confini di formato.
OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm", ".pptm", ".dotx"}


DOC_EXTS = OFFICE_EXTS | {".pdf"}


_XML_UNESC = (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&"))


def _xml_unescape(t):
    return re.sub(r"&(lt|gt|quot|apos|amp|#\d+|#x[0-9a-fA-F]+);",
                  lambda m: {"lt": "<", "gt": ">", "quot": '"', "apos": "'", "amp": "&"}.get(m.group(1)) or
                  chr(int(m.group(1)[2:], 16) if m.group(1)[1] in "xX" else int(m.group(1)[1:])), t)


def _xml_escape(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _restore_runs(faker, texts, numbers, stats):
    """Ripristina sul testo unito di piu' run e restituisce i nuovi testi dei run (stesso numero di run)."""
    joined = "".join(texts)
    spans = faker.restore_spans(joined, numbers)
    if not spans:
        return texts
    stats[0] += len(spans)
    res, a = [], 0
    for t in texts:
        b = a + len(t)
        cur, out = a, []
        for s, e, rep in spans:
            if e <= a or s >= b:
                continue
            if s >= a:                           # il falso comincia in questo run: l'originale va qui
                out.append(joined[cur:s])
                out.append(rep)
            cur = max(cur, min(e, b))
        out.append(joined[cur:b])
        res.append("".join(out))
        a = b
    return res


def _restore_xml(xml, faker, numbers, stats, para_re, node_re):
    """Applica _restore_runs a ogni paragrafo di un file XML, lasciando intatto tutto il resto."""
    def fix(m):
        para = m.group(0)
        nodes = list(node_re.finditer(para))
        if not nodes:
            return para
        texts = [_xml_unescape(n.group("t")) for n in nodes]
        new = _restore_runs(faker, texts, numbers, stats)
        if new == texts:
            return para
        out, pos = [], 0
        for n, old, t in zip(nodes, texts, new):
            if t == old:
                continue
            o = n.group("o") if "o" in n.groupdict() and n.group("o") else None
            if o is not None and "xml:space" not in o and (t[:1].isspace() or t[-1:].isspace()):
                out.append(para[pos:n.start("o")])
                out.append(o[:-1] + ' xml:space="preserve">')
                out.append(para[n.end("o"):n.start("t")])
            else:
                out.append(para[pos:n.start("t")])
            out.append(_xml_escape(t))
            pos = n.end("t")
        out.append(para[pos:])
        return "".join(out)
    return para_re.sub(fix, xml)


_OOXML_PARTS = (
    (re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$"),
     re.compile(r"<w:p[ >].*?</w:p>", re.S), re.compile(r"(?P<o><w:t(?:\s[^>/]*)?>)(?P<t>[^<]*)</w:t>")),
    (re.compile(r"^ppt/(slides/slide\d+|notesSlides/notesSlide\d+|comments/[^/]+)\.xml$"),
     re.compile(r"<a:p[ >].*?</a:p>", re.S), re.compile(r"(?P<o><a:t(?:\s[^>/]*)?>)(?P<t>[^<]*)</a:t>")),
    (re.compile(r"^xl/(sharedStrings|comments\d*)\.xml$"),
     re.compile(r"<si>.*?</si>|<comment\b.*?</comment>", re.S), re.compile(r"(?P<o><t(?:\s[^>/]*)?>)(?P<t>[^<]*)</t>")),
    (re.compile(r"^xl/worksheets/sheet\d+\.xml$"),
     re.compile(r"<is>.*?</is>", re.S), re.compile(r"(?P<o><t(?:\s[^>/]*)?>)(?P<t>[^<]*)</t>")),
    (re.compile(r"^(content|styles)\.xml$"),
     re.compile(r"<text:(p|h)\b[^>]*>.*?</text:\1>", re.S), re.compile(r"(?<=>)(?P<t>[^<>]+)(?=<)")),
    (re.compile(r"^(xl|ppt|word)/charts/chart\d+\.xml$"),
     re.compile(r"<(?:a:p|c:pt)\b.*?</(?:a:p|c:pt)>", re.S), re.compile(r"(?P<o><(?:a:t|c:v)(?:\s[^>/]*)?>)(?P<t>[^<]*)</(?:a:t|c:v)>")),
)


_XLSX_NUM_CELL = re.compile(r"(<c\b(?![^>]*\bt=\"(?!n\"))[^>]*>(?:<f>.*?</f>)?<v>)([^<]*)(</v>)", re.S)


def restore_office(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina i valori originali in un .docx/.xlsx/.pptx/.odt/.ods/.odp mantenendone il formato.
    Restituisce il numero di valori reinseriti."""
    stats = [0]
    tmp = dst + ".part"
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    try:
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w") as zout:
            infos = zin.infolist()
            for k, info in enumerate(infos):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                data = zin.read(info.filename)
                rule = next((r for r in _OOXML_PARTS if r[0].match(info.filename)), None)
                if rule is not None and len(data) < 200_000_000:
                    xml = data.decode("utf-8", "replace")
                    xml = _restore_xml(xml, faker, numbers, stats, rule[1], rule[2])
                    if numbers and info.filename.startswith("xl/worksheets/"):
                        def cell(m):
                            v = _xml_unescape(m.group(2)).strip()
                            ent = faker.reverse.get(v.lower())
                            if ent and ent[1] == "num":                 # cella numerica che vale esattamente un falso
                                stats[0] += 1
                                return m.group(1) + _xml_escape(ent[0]) + m.group(3)
                            return m.group(0)
                        xml = _XLSX_NUM_CELL.sub(cell, xml)
                    data = xml.encode("utf-8")
                zout.writestr(info, data, compress_type=info.compress_type)
                if progress:
                    progress((k + 1) / len(infos))
        os.replace(tmp, dst)
    except zipfile.BadZipFile as e:
        raise ValueError(f"non e' un documento valido ({e})") from e
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return stats[0]


# ---- ripristino nei PDF (al meglio, solo libreria standard) -------------------------------------------------------
# Un PDF non ha «paragrafi»: ogni stringa di testo e' posizionata a mano e i font sono spesso sottoinsiemi con solo i
# glifi usati. Si puo' sostituire sul posto solo se TUTTI i caratteri del valore originale esistono nel font (codifica
# inversa della ToUnicode o font standard): in quel caso il layout resta quello del PDF. Altrimenti il valore resta falso
# e viene segnalato. Il file originale non viene riscritto: si aggiunge un «aggiornamento incrementale» (nuove versioni
# degli stream modificati + nuova tabella xref), cosi' il resto del PDF rimane byte per byte identico.
RESTORE_NOTES = []                              # avvisi dell'ultimo ripristino (letti dalla GUI / CLI)


_PDF_WS = b" \t\r\n\f\x00"


_PDF_DELIM = b"()<>[]{}/%"


class _PdfName(str):
    pass


class _PdfRef(tuple):
    pass


def _pdf_tokens(d, pos=0, end=None):
    """Generatore di token (tipo, inizio, fine, valore): num name str hex op e i simboli [ ] << >>."""
    n = len(d) if end is None else end
    num = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
    while pos < n:
        c = d[pos:pos + 1]
        if c in _PDF_WS:
            pos += 1
        elif c == b"%":
            e = d.find(b"\n", pos)
            pos = n if e < 0 else e + 1
        elif c == b"(":
            st, depth, out = pos, 1, bytearray()
            pos += 1
            while pos < n and depth:
                ch = d[pos]
                if ch == 0x5C and pos + 1 < n:                       # backslash
                    nx = d[pos + 1]
                    pos += 2
                    esc = {110: 10, 114: 13, 116: 9, 98: 8, 102: 12, 40: 40, 41: 41, 92: 92}
                    if nx in esc:
                        out.append(esc[nx])
                    elif 48 <= nx <= 55:
                        oc = chr(nx)
                        while pos < n and len(oc) < 3 and 48 <= d[pos] <= 55:
                            oc += chr(d[pos])
                            pos += 1
                        out.append(int(oc, 8) & 255)
                    elif nx in (10, 13):                              # a capo escapato
                        if nx == 13 and pos < n and d[pos] == 10:
                            pos += 1
                    else:
                        out.append(nx)
                    continue
                if ch == 0x28:
                    depth += 1
                elif ch == 0x29:
                    depth -= 1
                    if not depth:
                        pos += 1
                        break
                out.append(ch)
                pos += 1
            yield ("str", st, pos, bytes(out))
        elif c == b"<":
            if d[pos + 1:pos + 2] == b"<":
                yield ("<<", pos, pos + 2, None)
                pos += 2
            else:
                e = d.find(b">", pos)
                e = n if e < 0 else e
                hx = re.sub(rb"[^0-9A-Fa-f]", b"", d[pos + 1:e])
                if len(hx) % 2:
                    hx += b"0"
                yield ("hex", pos, e + 1, bytes.fromhex(hx.decode()))
                pos = e + 1
        elif c == b">":
            if d[pos + 1:pos + 2] == b">":
                yield (">>", pos, pos + 2, None)
                pos += 2
            else:
                pos += 1
        elif c in (b"[", b"]"):
            yield (c.decode(), pos, pos + 1, None)
            pos += 1
        elif c in (b"{", b"}", b")"):
            pos += 1
        elif c == b"/":
            st = pos
            pos += 1
            while pos < n and d[pos:pos + 1] not in _PDF_WS and d[pos:pos + 1] not in _PDF_DELIM:
                pos += 1
            nm = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), d[st + 1:pos])
            yield ("name", st, pos, _PdfName(nm.decode("latin-1")))
        else:
            st = pos
            while pos < n and d[pos:pos + 1] not in _PDF_WS and d[pos:pos + 1] not in _PDF_DELIM:
                pos += 1
            if pos == st:
                pos += 1
                continue
            w = d[st:pos]
            m = num.fullmatch(w)
            if m:
                yield ("num", st, pos, float(w) if b"." in w else int(w))
            else:
                yield ("op", st, pos, w.decode("latin-1"))


def _pdf_parse(toks, first=None):
    """Valore PDF da un iteratore di token (dizionario, array, nome, numero, riferimento…)."""
    buf = [first] if first else []

    def nxt():
        return buf.pop() if buf else next(toks, None)

    def value(t):
        if t is None:
            return None
        k = t[0]
        if k == "<<":
            dct = {}
            while True:
                t1 = nxt()
                if t1 is None or t1[0] == ">>":
                    return dct
                key = t1[3]
                v = value(nxt())
                dct[key] = v
        if k == "[":
            arr = []
            while True:
                t1 = nxt()
                if t1 is None or t1[0] == "]":
                    return arr
                arr.append(value(t1))
        if k == "num" and isinstance(t[3], int):
            t2 = nxt()
            if t2 is not None and t2[0] == "num" and isinstance(t2[3], int):
                t3 = nxt()
                if t3 is not None and t3[0] == "op" and t3[3] == "R":
                    return _PdfRef((t[3], t2[3]))
                if t3 is not None:
                    buf.append(t3)
            if t2 is not None:
                buf.append(t2)
            return t[3]
        return t[3]
    return value(nxt())


def _pdf_flate(raw, dct):
    """Decodifica il flusso: ammessi Flate, ASCII85 e ASCIIHex (anche in catena); altro -> None."""
    f = dct.get("Filter")
    fl = [f] if isinstance(f, str) else (f or [])
    if not fl:
        return raw
    if dct.get("DecodeParms") or dct.get("DP"):
        return None
    data = raw
    for name in fl:
        try:
            if name in ("FlateDecode", "Fl"):
                try:
                    data = zlib.decompress(data)
                except zlib.error:
                    data = zlib.decompressobj().decompress(data)
            elif name in ("ASCII85Decode", "A85"):
                t = data.strip()
                if t.startswith(b"<~"):
                    t = t[2:]
                data = base64.a85decode(t, adobe=False) if not t.endswith(b"~>") else base64.a85decode(t[:-2], adobe=False)
            elif name in ("ASCIIHexDecode", "AHx"):
                t = re.sub(rb"\s", b"", data).rstrip(b">")
                data = bytes.fromhex((t + (b"0" if len(t) % 2 else b"")).decode())
            else:
                return None
        except (zlib.error, ValueError, TypeError):
            return None
    return data


class _PdfDoc:
    """Oggetti di un PDF letti per scansione (senza usare la xref: funziona anche con file incrementali o rovinati)."""
    OBJ = re.compile(rb"(?<![\d])(\d+)[ \t\r\n]+(\d+)[ \t\r\n]+obj\b")

    def __init__(self, data):
        self.d = data
        self.obj = {}                 # n -> dict(val=..., gen=, dict_span=(a,b), stream=(a,b) | None, start=, end=)
        pos = 0
        while True:
            m = self.OBJ.search(data, pos)
            if not m:
                break
            n, g = int(m.group(1)), int(m.group(2))
            toks = _pdf_tokens(data, m.end())
            try:
                first = next(toks, None)
                if first is None:
                    break
                val = _pdf_parse(toks, first)
            except (ValueError, RecursionError):
                pos = m.end()
                continue
            d_end = m.end()
            info = {"val": val, "gen": g, "start": m.start(), "stream": None}
            if isinstance(val, dict):
                # fine del dizionario: primo "stream" o "endobj" dopo i token consumati
                sm = re.compile(rb"stream(?:\r\n|\n|\r)").search(data, m.end())
                em = data.find(b"endobj", m.end())
                if sm and (em < 0 or sm.start() < em) and re.fullmatch(rb"[\s>]*", data[m.end():sm.start()].split(b">>")[-1] or b""):
                    ss = sm.end()
                    ee = data.find(b"endstream", ss)
                    if ee < 0:
                        ee = len(data)
                    e2 = ee
                    if data[e2 - 2:e2] == b"\r\n":
                        e2 -= 2
                    elif data[e2 - 1:e2] in (b"\n", b"\r"):
                        e2 -= 1
                    info["stream"] = (ss, e2)
                    info["dict_end"] = sm.start()
                    d_end = ee + 9
                else:
                    d_end = em + 6 if em >= 0 else m.end()
            self.obj[n] = info
            pos = max(d_end, m.end())
        # flussi di oggetti compressi (PDF 1.5+): contengono gli altri dizionari (font, pagine…)
        for n, info in list(self.obj.items()):
            v = info["val"]
            if isinstance(v, dict) and v.get("Type") == "ObjStm" and info["stream"]:
                raw = self.stream_data(n)
                if raw is None:
                    continue
                cnt, first = v.get("N", 0), v.get("First", 0)
                head = [t[3] for t in _pdf_tokens(raw, 0, first) if t[0] == "num"]
                for k in range(min(cnt, len(head) // 2)):
                    on, off = head[2 * k], head[2 * k + 1]
                    try:
                        val = _pdf_parse(_pdf_tokens(raw, first + off))
                    except (ValueError, RecursionError):
                        continue
                    self.obj.setdefault(on, {"val": val, "gen": 0, "start": -1, "stream": None, "inobjstm": True})

    def get(self, v):
        """Segue un riferimento fino al valore."""
        for _ in range(20):
            if isinstance(v, _PdfRef):
                o = self.obj.get(v[0])
                v = o["val"] if o else None
            else:
                break
        return v

    def stream_data(self, n):
        o = self.obj.get(n)
        if not o or not o["stream"]:
            return None
        a, b = o["stream"]
        return _pdf_flate(self.d[a:b], o["val"])


def _cmap_parse(raw):
    """ToUnicode CMap -> (larghezza del codice in byte, {codice: testo})."""
    width, dec = 1, {}
    m = re.search(rb"begincodespacerange(.*?)endcodespacerange", raw, re.S)
    if m:
        hx = re.findall(rb"<([0-9A-Fa-f]+)>", m.group(1))
        if hx:
            width = max(1, len(hx[0]) // 2)

    def u(h):
        try:
            return bytes.fromhex(h.decode() if len(h) % 2 == 0 else h.decode() + "0").decode("utf-16-be", "replace")
        except ValueError:
            return ""
    for blk in re.findall(rb"beginbfchar(.*?)endbfchar", raw, re.S):
        for a, b in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", blk):
            dec[int(a, 16)] = u(b)
    for blk in re.findall(rb"beginbfrange(.*?)endbfrange", raw, re.S):
        for lo, hi, rest in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(\[.*?\]|<[0-9A-Fa-f]+>)", blk, re.S):
            lo_i, hi_i = int(lo, 16), int(hi, 16)
            if rest.startswith(b"["):
                for k, h in enumerate(re.findall(rb"<([0-9A-Fa-f]+)>", rest)):
                    dec[lo_i + k] = u(h)
            else:
                base = u(rest[1:-1])
                if base:
                    for k in range(min(hi_i - lo_i + 1, 65536)):
                        dec[lo_i + k] = base[:-1] + chr(ord(base[-1]) + k)
    return width, dec


class _PdfFont:
    def __init__(self, doc, fdict):
        self.width, self.dec, self.enc, self.ok = 1, None, None, False
        fd = doc.get(fdict) or {}
        tu = fd.get("ToUnicode")
        if isinstance(tu, _PdfRef):
            raw = doc.stream_data(tu[0])
            if raw:
                self.width, dec = _cmap_parse(raw)
                self.dec = {k: v for k, v in dec.items() if v}
                self.enc = {}
                for code, ch in self.dec.items():
                    if len(ch) == 1 and ch not in self.enc:
                        self.enc[ch] = code
                self.ok = bool(self.dec)
                return
        base = str(fd.get("BaseFont", ""))
        enc = doc.get(fd.get("Encoding"))
        subset = bool(re.match(r"^[A-Z]{6}\+", base))
        if not subset and fd.get("Subtype") in ("Type1", "TrueType") and (
                enc is None or (isinstance(enc, str) and enc in ("WinAnsiEncoding", "MacRomanEncoding", "StandardEncoding"))
                or (isinstance(enc, dict) and "Differences" not in enc)):
            self.dec = {i: bytes([i]).decode("cp1252", "replace") for i in range(32, 256)}
            self.enc = {ch: i for i, ch in self.dec.items() if ch != "�"}
            self.ok = True

    def decode(self, b):
        w = self.width
        if w == 1:
            return "".join(self.dec.get(c, "�") for c in b)
        return "".join(self.dec.get(int.from_bytes(b[i:i + w], "big"), "�") for i in range(0, len(b) - w + 1, w))

    def encode(self, text):
        out = bytearray()
        for ch in text:
            c = self.enc.get(ch)
            if c is None:
                return None
            out += c.to_bytes(self.width, "big")
        return bytes(out)


def _pdf_literal(b):
    out = bytearray(b"(")
    for c in b:
        if c in (40, 41, 92):
            out += b"\\" + bytes([c])
        elif c < 32 or c > 126:
            out += b"\\%03o" % c
        else:
            out.append(c)
    return bytes(out + b")")


def _pdf_content_edit(doc, data, fonts, faker, numbers, stats, fails, fb=None):
    """Sostituisce nel contenuto di una pagina i falsi con gli originali. Restituisce i nuovi byte o None.
    Il testo si unisce per blocco BT..ET (i generatori di PDF spezzano spesso un valore su piu' operatori) e il risultato
    viene ridistribuito sugli stessi operatori."""
    cur, cur_name, cur_size = None, None, 11
    patches = []                                     # (inizio, fine, nuovi byte)
    stack = []
    ops = []                                         # operatori di testo del blocco corrente

    def enc_bytes(font, b):
        return b"<" + b.hex().encode() + b">" if font.width > 1 else _pdf_literal(b)

    def flush():
        if not ops:
            return
        pieces = [font.decode(t[3]) for o in ops for font in [o["font"]] for t in o["toks"]]
        new = _restore_runs(faker, pieces, numbers, [0])
        if new != pieces:
            k = 0
            for o in ops:
                n = len(o["toks"])
                old_o, new_o = pieces[k:k + n], new[k:k + n]
                k += n
                if old_o == new_o:
                    continue
                encs = []
                for t, a, b in zip(o["toks"], old_o, new_o):
                    encs.append(None if a == b else o["font"].encode(b))
                if all(e is not None or a == b for e, a, b in zip(encs, old_o, new_o)):
                    for t, e in zip(o["toks"], encs):
                        if e is not None:
                            patches.append((t[1], t[2], enc_bytes(o["font"], e)))
                    continue
                text = "".join(new_o)                  # il font non ha i caratteri: serve il font sostitutivo
                if fb is None or o["name"] is None or o["kind"] == "q":
                    fails.append(text)
                    continue
                fb.append(text)
                pre = b"/PAFH %g Tf " % o["size"] + _pdf_literal(text.encode("cp1252", "replace")) + \
                    b" Tj /" + str(o["name"]).encode("latin-1") + b" %g Tf " % o["size"]
                patches.append((o["a"], o["b"], pre + (b"[]" if o["kind"] == "TJ" else b"()")))
        del ops[:]

    for t in _pdf_tokens(data):
        k = t[0]
        if k in ("str", "hex", "num", "name", "[", "<<"):
            stack.append(t)
            continue
        if k == "]":
            i = len(stack) - 1
            while i >= 0 and stack[i][0] != "[":
                i -= 1
            if i >= 0:
                items = stack[i + 1:]
                a0 = stack[i][1]
                del stack[i:]
                stack.append(("arr", a0, t[2], items))
            continue
        if k == ">>":
            stack.clear()
            continue
        if k != "op":
            continue
        op = t[3]
        if op == "Tf" and len(stack) >= 2 and stack[-2][0] == "name":
            cur = fonts.get(stack[-2][3])
            cur_name = stack[-2][3]
            cur_size = stack[-1][3] if stack[-1][0] == "num" else cur_size
        elif op in ("ET", "BT"):
            flush()
        elif op in ("Tj", "'", '"') and stack and stack[-1][0] in ("str", "hex") and cur is not None and cur.ok:
            tok = stack[-1]
            ops.append({"font": cur, "name": cur_name, "size": cur_size, "kind": "Tj" if op == "Tj" else "q",
                        "toks": [tok], "a": tok[1], "b": tok[2]})
        elif op == "TJ" and stack and stack[-1][0] == "arr" and cur is not None and cur.ok:
            items = [x for x in stack[-1][3] if x[0] in ("str", "hex")]
            if items:
                ops.append({"font": cur, "name": cur_name, "size": cur_size, "kind": "TJ", "toks": items,
                            "a": stack[-1][1], "b": stack[-1][2]})
        stack.clear()
    flush()
    if not patches:
        return None
    out, pos = [], 0
    for a, b, r in sorted(patches):
        out.append(data[pos:a])
        out.append(r)
        pos = b
    out.append(data[pos:])
    stats[0] += len(patches)
    return b"".join(out)


def _pdf_ser(v):
    """Serializza un valore PDF letto da _pdf_parse."""
    if isinstance(v, _PdfRef):
        return b"%d %d R" % (v[0], v[1])
    if isinstance(v, _PdfName):
        return b"/" + re.sub(rb"[^A-Za-z0-9_.+-]", lambda m: b"#%02X" % m.group(0)[0], str(v).encode("latin-1"))
    if isinstance(v, dict):
        return b"<< " + b" ".join(_pdf_ser(k) + b" " + _pdf_ser(x) for k, x in v.items()) + b" >>"
    if isinstance(v, (list, tuple)):
        return b"[" + b" ".join(_pdf_ser(x) for x in v) + b"]"
    if isinstance(v, bool):
        return b"true" if v else b"false"
    if v is None:
        return b"null"
    if isinstance(v, bytes):
        return b"<" + v.hex().encode() + b">"
    if isinstance(v, float):
        return (b"%.6f" % v).rstrip(b"0").rstrip(b".") or b"0"
    if isinstance(v, int):
        return b"%d" % v
    return str(v).encode("latin-1", "replace")                # parole chiave (true/false/null…)


def restore_pdf(faker, src, dst, numbers=True, cancel=None, progress=None):
    """Ripristina i dati originali in un PDF sostituendo il testo sul posto (aggiornamento incrementale).
    Restituisce il numero di valori reinseriti; gli avvisi sono in RESTORE_NOTES."""
    del RESTORE_NOTES[:]
    with open(src, "rb") as fh:
        data = fh.read()
    if b"/Encrypt" in data[-4096:] or re.search(rb"/Encrypt\s+\d+\s+\d+\s+R", data[-8192:]):
        raise ValueError("PDF protetto da password: non posso modificarlo")
    doc = _PdfDoc(data)
    # font per nome di risorsa (per pagina / modulo) e pagine
    page_fonts = {}                                   # n flusso contenuto -> {nome: _PdfFont}
    owners = {}                                       # n flusso contenuto -> oggetti (pagina / modulo) che lo usano
    font_cache = {}

    def fonts_of(res):
        res = doc.get(res) or {}
        fd = doc.get(res.get("Font")) or {}
        out = {}
        for name, ref in fd.items():
            key = ref[0] if isinstance(ref, _PdfRef) else id(ref)
            if key not in font_cache:
                font_cache[key] = _PdfFont(doc, ref)
            out[name] = font_cache[key]
        return out

    def inherited_resources(o):
        for _ in range(12):
            v = o.get("Resources")
            if v is not None:
                return v
            o = doc.get(o.get("Parent")) or {}
            if not isinstance(o, dict):
                return None
        return None
    for n, info in doc.obj.items():
        v = info["val"]
        if isinstance(v, dict) and v.get("Type") == "Page":
            res = inherited_resources(v)
            c = v.get("Contents")
            for r in ([c] if isinstance(c, _PdfRef) else (c or [])):
                if isinstance(r, _PdfRef):
                    page_fonts.setdefault(r[0], fonts_of(res))
                    owners.setdefault(r[0], []).append((n, res))
        elif isinstance(v, dict) and v.get("Subtype") == "Form" and info["stream"]:
            page_fonts.setdefault(n, fonts_of(v.get("Resources")))
            owners.setdefault(n, []).append((n, v.get("Resources")))
    allfonts = {}
    for fm in page_fonts.values():
        for k, f in fm.items():
            allfonts.setdefault(k, f)
    stats, fails, newobjs, fbtxt, need_fb = [0], [], [], [], {}
    todo = [(n, i) for n, i in doc.obj.items() if i["stream"] and isinstance(i["val"], dict)]
    for k, (n, info) in enumerate(todo):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        v = info["val"]
        if v.get("Type") in ("ObjStm", "XRef", "Metadata") or v.get("Subtype") in ("Image", "Type1C", "CIDFontType0C", "OpenType"):
            continue
        a, b = info["stream"]
        if b - a > 40_000_000:
            continue
        dec = doc.stream_data(n)
        if not dec or (b"Tj" not in dec and b"TJ" not in dec):
            continue
        nfb = len(fbtxt)
        new = _pdf_content_edit(doc, dec, page_fonts.get(n, allfonts), faker, numbers, stats, fails, fbtxt)
        if len(fbtxt) > nfb:
            for ow, res in owners.get(n, [(n, None)]):
                need_fb[ow] = res
        if new is not None:
            newobjs.append((n, info, new))
        if progress:
            progress((k + 1) / max(1, len(todo)))
    if fbtxt:
        RESTORE_NOTES.append(f"{len(fbtxt):,} testi reinseriti con il font Helvetica perche' il font incorporato nel PDF non ha "
                             f"tutti i caratteri: l'aspetto di quelle righe puo' cambiare. Per un risultato identico chiedi "
                             f"all'AI un file .docx/.xlsx.")
    if fails:
        RESTORE_NOTES.append(f"{len(fails):,} valori non sostituibili (es. «{fails[0][:30]}»). "
                             f"Per un risultato completo chiedi all'AI un file .docx/.xlsx.")
    if not newobjs:
        if not fails:
            RESTORE_NOTES.append("Nessun valore da ripristinare trovato nel testo del PDF (se il testo e' in immagini "
                                 "o in font non standard non e' leggibile da qui).")
        shutil.copyfile(src, dst + ".part")
        os.replace(dst + ".part", dst)
        return 0
    # aggiornamento incrementale
    sx = re.findall(rb"startxref\s+(\d+)", data)
    roots = re.findall(rb"/Root\s+(\d+)\s+(\d+)\s+R", data)
    sizes = [int(x) for x in re.findall(rb"/Size\s+(\d+)", data)]
    if not sx or not roots:
        raise ValueError("struttura del PDF non riconosciuta")
    nextn = max(max(doc.obj) + 1, max(sizes + [0]))
    new_streams = {n: nw for n, _i, nw in newobjs}
    new_dicts = {}
    fobj = None
    if need_fb:
        fobj = nextn
        nextn += 1
        ref = _PdfRef((fobj, 0))
        for ow, res in need_fb.items():
            ov = doc.obj[ow]["val"]
            r = dict(doc.get(res) or {}) if res is not None else {}
            fd = dict(doc.get(r.get("Font")) or {})
            fd[_PdfName("PAFH")] = ref
            r[_PdfName("Font")] = fd
            nd = dict(ov)
            nd[_PdfName("Resources")] = r
            new_dicts[ow] = nd
    out = bytearray(data)
    if not out.endswith(b"\n"):
        out += b"\n"
    offsets = []
    if fobj is not None:
        offsets.append((fobj, 0, len(out)))
        out += (b"%d 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n" % fobj)
    for n in sorted(set(new_streams) | set(new_dicts)):
        info = doc.obj[n]
        val = dict(new_dicts.get(n, info["val"]))
        gen = info["gen"]
        offsets.append((n, gen, len(out)))
        if info["stream"]:
            if n in new_streams:
                body = zlib.compress(new_streams[n], 6)
                val.pop("DecodeParms", None)
                val.pop("DP", None)
                val[_PdfName("Filter")] = _PdfName("FlateDecode")
            else:
                a, b = info["stream"]
                body = data[a:b]
            val[_PdfName("Length")] = len(body)
            out += b"%d %d obj\n" % (n, gen) + _pdf_ser(val) + b"\nstream\n" + body + b"\nendstream\nendobj\n"
        else:
            out += b"%d %d obj\n" % (n, gen) + _pdf_ser(val) + b"\nendobj\n"
    xpos = len(out)
    out += b"xref\n"
    for n, g, off in sorted(offsets):
        out += b"%d 1\n%010d %05d n \n" % (n, off, g)
    out += b"trailer\n<< /Size %d /Root %d %d R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
        nextn, int(roots[-1][0]), int(roots[-1][1]), int(sx[-1]), xpos)
    with open(dst + ".part", "wb") as fh:
        fh.write(out)
    os.replace(dst + ".part", dst)
    return stats[0]
