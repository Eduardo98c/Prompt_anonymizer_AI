# -*- coding: utf-8 -*-
"""Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import atexit
import base64
import bisect
import importlib
import ipaddress
import os
import re
from collections import Counter
from .checks import _cpus, b64_decode_text, b64_plausible, iban_ok, luhn_ok, shannon
from .constants import Finding, Item, Match, P, Result
from .data_names import CODE_ALLOW, FIRST_NAMES, LAST_NAMES, PARTICLES, SAFE_HOSTS, SAFE_USERS, STOP
from .faker import Faker, PLACEHOLDER, is_stop_word, key_category, person_shape
from .patterns import DEFAULT_NUM, RE_ADDRESS, RE_B64, RE_BASIC, RE_BEARER, RE_CAPSEQ, RE_CARD, RE_CF, RE_CLI, RE_CODE1, RE_CODE2, RE_CONN, RE_D_COMPACT, RE_D_DMY, RE_D_EPOCH, RE_D_ISO, RE_D_TEXT, RE_EMAIL, RE_ENTROPY, RE_HASH, RE_HEXBLOB, RE_HEXCOLON, RE_HOST, RE_IBAN, RE_IKV, RE_INSERT, RE_IPMASK, RE_IPV4, RE_IPV6, RE_JOINED_NAME, RE_LKV, RE_MAC, RE_NUM, RE_PATH, RE_PEM, RE_PHONE, RE_PIVA, RE_QKV, RE_SQLPW, RE_SQLSTR, RE_TIME, RE_TITLE, RE_TOKENS, RE_UUID, RE_WORD, RE_YEAR
from .terms import compile_id_template, term_patterns
from .textio import Cancelled, chunk_stream, line_starts

_POOL = {"pool": None, "n": 0}


def pool_size():
    """Processi per il rilevamento in parallelo: un core resta libero per la sostituzione (e per la GUI)."""
    return max(0, min(6, _cpus() - 1))


def detect_pool():
    """Pool di processi (avvio 'spawn': sicuro con la GUI e con l'exe di PyInstaller) oppure None."""
    n = pool_size()
    if n < 2 or os.environ.get("PA_NO_POOL"):
        return None
    if _POOL["pool"] is not None:
        return _POOL["pool"]
    try:
        import concurrent.futures as cf
        import multiprocessing as mp
        _POOL["pool"] = cf.ProcessPoolExecutor(max_workers=n, mp_context=mp.get_context("spawn"))
        atexit.register(lambda: _POOL["pool"] and _POOL["pool"].shutdown(wait=False, cancel_futures=True))
        return _POOL["pool"]
    except Exception:
        return None


_WORKER_ANON = []


def _detect_worker(args):
    """Eseguita in un processo figlio: solo rilevamento (nessuno stato condiviso)."""
    text, opts, custom_lines = args
    if not _WORKER_ANON:
        _WORKER_ANON.append(Anonymizer())
    return _WORKER_ANON[0]._detect(text, opts, custom_lines)


class Anonymizer:
    def __init__(self):
        self.faker = Faker()
        self._nlp = None
        self.spacy_error = None
        self._spacy_tried = False

    def reset(self):
        self.faker = Faker()
        self.mode_reset = False

    def load_state(self, st):
        f = Faker()
        f.import_state(st)
        self.faker = f

    # -- spaCy opzionale -----------------------------------------------------
    def _load_spacy(self):
        if self._spacy_tried:
            return self._nlp
        self._spacy_tried = True
        try:
            # import dinamico: evita che PyInstaller includa spaCy (enorme) nell'exe
            spacy = importlib.import_module("spacy")
        except Exception:
            self.spacy_error = ("spaCy non installato.\n pip install spacy\n "
                                "python -m spacy download it_core_news_sm")
            return None
        for name in ("it_core_news_sm", "it_core_news_md", "xx_ent_wiki_sm", "en_core_web_sm"):
            try:
                self._nlp = spacy.load(name)
                return self._nlp
            except Exception:
                continue
        self.spacy_error = "Nessun modello spaCy trovato.\n python -m spacy download it_core_news_sm"
        return None

    # -- rilevatori ------------------------------------------------------------
    def _detect(self, text, o, custom_lines):
        ms = []

        def add(s, e, cat, prio, extra=None):
            if e > s:
                ms.append(Match(s, e, cat, prio, extra))

        # termini personalizzati: «testo» (ovunque), «word:testo» (solo parola intera),
        # «name:testo» (parola intera, sostituita con un nome di persona finto), «regex:...»
        plain, words, names = [], [], []
        for line in custom_lines:
            line = line.strip()
            if not line:
                continue
            low = line.lower()
            if low.startswith("regex:"):
                try:
                    pat = re.compile(line[6:])
                except re.error:
                    continue
                for m in pat.finditer(text):
                    add(m.start(), m.end(), "custom", P["custom"])
            elif low.startswith("id:"):
                rx, _err = compile_id_template(line[3:])
                if rx is not None:
                    for m in rx.finditer(text):
                        add(m.start(), m.end(), "id", P["custom"])
            elif low.startswith("word:"):
                words.append(line[5:].strip())
            elif low.startswith("name:"):
                names.append(line[5:].strip())
            else:
                plain.append(line)
        for terms, whole, cat in ((plain, False, "custom"), (words, True, "custom"),
                                  (names, True, "fullname")):
            for pat in term_patterns(terms, whole):
                for m in pat.finditer(text):
                    add(m.start(), m.end(), cat, P["custom"])
        if o.get("secrets"):
            for m in RE_PEM.finditer(text):
                add(m.start(), m.end(), "secret", P["pem"])
            for rx in RE_TOKENS:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "secret", P["token"])
            for m in RE_BEARER.finditer(text):
                v = m.group("val")
                if re.search(r"\d", v):
                    add(m.start("val"), m.end("val"), "secret", P["token"])
            for m in RE_CLI.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
            for m in RE_SQLPW.finditer(text):
                add(m.start("val"), m.end("val"), "secret", P["kv"])
        if o.get("urlcred"):
            for m in RE_CONN.finditer(text):
                if m.group("user").lower() not in SAFE_USERS:
                    add(m.start("user"), m.end("user"), "user", P["conn"])
                add(m.start("pw"), m.end("pw"), "secret", P["conn"])
                h = m.group("host")
                if h.lower() != "localhost" and not h.startswith("127."):
                    add(m.start("host"), m.end("host"), "host", P["conn"])
        if o.get("kv"):
            self._detect_kv(text, add)
        if o.get("sql"):
            self._detect_inserts(text, add)
        if o.get("email"):
            for m in RE_EMAIL.finditer(text):
                if not m.group().lower().endswith(("@example.com", "@example.org", "@example.net")):
                    add(m.start(), m.end(), "email", P["email"])
        if o.get("iban"):
            for m in RE_IBAN.finditer(text):
                if iban_ok(m.group()):
                    add(m.start(), m.end(), "iban", P["iban"])
            for m in RE_CARD.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 13 <= len(digs) <= 19 and digs[0] in "23456" and luhn_ok(digs):
                    add(m.start(), m.end(), "card", P["card"])
        if o.get("fiscal"):
            for m in RE_CF.finditer(text):
                add(m.start(), m.end(), "cf", P["cf"])
            for m in RE_PIVA.finditer(text):
                g = 1 if m.group(1) else 2
                add(m.start(g), m.end(g), "piva", P["piva"])
        if o.get("ip"):
            for m in RE_IPV4.finditer(text):
                v = m.group()
                if v in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or v.startswith("255."):
                    continue
                add(m.start(), m.end(), "ip", P["ip"])
            for m in RE_IPV6.finditer(text):
                v = m.group()
                if v.count(":") < 2 or not re.search(r"\d", v):
                    continue
                try:
                    ip = ipaddress.IPv6Address(v)
                except ValueError:
                    continue
                if ip.is_loopback or ip.is_unspecified or v.lower().startswith("2001:db8"):
                    continue
                add(m.start(), m.end(), "ipv6", P["ip"])
        if o.get("ip_mask"):
            for m in RE_IPMASK.finditer(text):
                add(m.start(), m.end(), "ipmask", P["ip"])
        if o.get("mac"):
            for m in RE_MAC.finditer(text):
                add(m.start(), m.end(), "mac", P["mac"])
        if o.get("phone"):
            for m in RE_PHONE.finditer(text):
                digs = re.sub(r"\D", "", m.group())
                if 8 <= len(digs) <= 15:
                    add(m.start(), m.end(), "phone", P["phone"])
        if o.get("address"):
            for m in RE_ADDRESS.finditer(text):
                add(m.start(), m.end(), "address", P["address"])
        if o.get("hosts"):
            for m in RE_HOST.finditer(text):
                v = m.group().lower()
                if v == "localhost":
                    continue
                if o.get("keep_known_hosts") and any(v == s or v.endswith("." + s) for s in SAFE_HOSTS):
                    continue
                add(m.start(), m.end(), "host", P["host"])
        if o.get("ids"):
            for m in RE_UUID.finditer(text):
                add(m.start(), m.end(), "uuid", P["ids"])
            for m in RE_HASH.finditer(text):
                add(m.start(), m.end(), "hash", P["ids"])
        if o.get("entropy"):
            for m in RE_ENTROPY.finditer(text):
                v = m.group()
                if not (re.search(r"\d", v) and re.search(r"[A-Za-z]", v)):
                    continue
                if "_" in v and v == v.lower():
                    continue
                if shannon(v) >= 3.4:
                    add(m.start(), m.end(), "secret", P["entropy"])
        if o.get("blobs"):
            for m in RE_BASIC.finditer(text):
                add(m.start(1), m.end(1), "b64", P["token"], "basic")
            for m in RE_B64.finditer(text):
                if b64_plausible(m.group()):
                    add(m.start(), m.end(), "b64", P["blob"])
            for rx in (RE_HEXBLOB, RE_HEXCOLON):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "hexblob", P["blob"])
        if o.get("codes"):
            for rx in (RE_CODE1, RE_CODE2):
                for m in rx.finditer(text):
                    if m.group() not in CODE_ALLOW:
                        add(m.start(), m.end(), "code", P["code"])
        if o.get("paths"):
            for m in RE_PATH.finditer(text):
                if m.group("u").lower() not in SAFE_USERS:
                    add(m.start("u"), m.end("u"), "user", P["conn"])
        if any(o.get(k) for k in ("dates", "dates_compact", "dates_time", "dates_years")):
            self._detect_dates(text, o, add)
        if o.get("names"):
            self._detect_names(text, add)
        if o.get("spacy"):
            nlp = self._load_spacy()
            if nlp is not None:
                for ent in nlp(text).ents:
                    if ent.label_ in ("PER", "PERSON"):
                        add(ent.start_char, ent.end_char, "fullname", P["spacy"])
                    elif ent.label_ == "ORG":
                        add(ent.start_char, ent.end_char, "org", P["spacy"])
        if o.get("sqlall"):
            for m in RE_SQLSTR.finditer(text):
                v = m.group(1)
                if len(v) >= 2 and not re.fullmatch(r"[\d\-:./ TZ+,]+", v):
                    add(m.start(1), m.end(1), "sqlstr", P["sqlstr"])
        if o.get("numbers"):
            self._detect_numbers(text, o, add)
        return ms

    def _detect_dates(self, text, o, add):
        pd = P["date"]
        if o.get("dates"):
            for m in RE_D_ISO.finditer(text):
                add(m.start(), m.end(), "date", pd)
            for m in RE_D_DMY.finditer(text):
                a, sep, b, y = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
                if not (1 <= a <= 31 and 1 <= b <= 31 and (a <= 12 or b <= 12)):
                    continue
                if len(y) == 2 and sep == ".":   # 3.10.12 e' quasi sempre una versione
                    continue
                add(m.start(), m.end(), "date", pd)
            for rx in RE_D_TEXT:
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_compact"):
            for rx in (RE_D_COMPACT, RE_D_EPOCH):
                for m in rx.finditer(text):
                    add(m.start(), m.end(), "date", pd)
        if o.get("dates_time"):
            for m in RE_TIME.finditer(text):
                add(m.start(), m.end(), "time", pd)
        if o.get("dates_years"):
            for m in RE_YEAR.finditer(text):
                add(m.start(), m.end(), "date", pd)

    def _detect_numbers(self, text, o, add):
        n = {**DEFAULT_NUM, **(o.get("num") or {})}
        min_d = int(n["min_digits"])
        for m in RE_NUM.finditer(text):
            intp, dec = m.group(1), m.group(2)
            if len(re.sub(r"\D", "", m.group(0))) < min_d:
                continue
            if dec is not None and n["decimals"] == "skip":
                continue
            if n["skip_years"] and dec is None and re.fullmatch(r"(?:19|20)\d{2}", intp):
                continue
            end = m.end(1) if (dec is not None and n["decimals"] == "int") else m.end()
            add(m.start(), end, "num", P["num"])

    def _detect_kv(self, text, add):
        def handle(key, s, e, quoted):
            v = text[s:e]
            if not v.strip() or PLACEHOLDER.match(v.strip()) or len(v.strip()) < 2:
                return
            if v.lstrip().startswith(("$", "{{", "${", "<", "%", ":", "@", "?")):
                return
            cat = key_category(key)
            if not cat:
                return
            if cat in ("first", "last", "fullname"):
                if not person_shape(v):
                    return
            if cat == "user" and (v.lower() in SAFE_USERS or v.isdigit()):
                return
            if cat == "host" and (v.lower() in ("localhost",) or v.startswith("127.")):
                return
            if cat in ("secret",) and not quoted and ("(" in v or " " in v.strip()):
                return
            add(s, e, cat, P["kv"])

        for m in RE_QKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), True)
        for m in RE_LKV.finditer(text):
            v = m.group("val").rstrip(",; \t")
            if "(" in v:
                continue
            cat = key_category(m.group("key"))
            # il valore non quotato finisce alla prima virgola/punto e virgola;
            # per email, utente e host anche al primo spazio
            v = re.split(r"[,;]", v)[0].rstrip()
            if cat in ("email", "user", "host"):
                v = v.split()[0] if v.split() else ""
            handle(m.group("key"), m.start("val"), m.start("val") + len(v), False)
        for m in RE_IKV.finditer(text):
            handle(m.group("key"), m.start("val"), m.end("val"), False)

    def _detect_inserts(self, text, add):
        n = len(text)
        for m in RE_INSERT.finditer(text):
            cols = [c.strip().strip('`"[]').lower() for c in m.group(1).split(",")]
            i = m.end()
            while i < n:
                while i < n and text[i] in " \t\r\n,":
                    i += 1
                if i >= n or text[i] != "(":
                    break
                i += 1
                idx = 0
                while i < n:
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == "'":
                        start = i + 1
                        i += 1
                        while i < n:
                            if text[i] == "'":
                                if i + 1 < n and text[i + 1] == "'":
                                    i += 2
                                    continue
                                break
                            if text[i] == "\\":
                                i += 1
                            i += 1
                        end = i
                        i += 1
                        if idx < len(cols):
                            val = text[start:end]
                            cat = key_category(cols[idx])
                            if cat and val.strip() and not PLACEHOLDER.match(val.strip()):
                                ok = True
                                if cat in ("first", "last", "fullname") and not person_shape(val):
                                    ok = False
                                if cat == "user" and val.lower() in SAFE_USERS:
                                    ok = False
                                if ok:
                                    add(start, end, cat, P["kv"])
                    else:
                        depth = 0
                        while i < n and not (depth == 0 and text[i] in ",)"):
                            if text[i] == "(":
                                depth += 1
                            elif text[i] == ")":
                                depth -= 1
                            i += 1
                    while i < n and text[i] in " \t\r\n":
                        i += 1
                    if i < n and text[i] == ",":
                        i += 1
                        idx += 1
                        continue
                    if i < n and text[i] == ")":
                        i += 1
                    break

    def _detect_names(self, text, add):
        # nome_cognome / nome.cognome / nome-cognome (nomi di file, percorsi, account): entrambe le parti note
        for m in RE_JOINED_NAME.finditer(text):
            a, sep, b = m.group(1), m.group(2), m.group(3)
            ta, tb = a.title(), b.title()
            if is_stop_word(ta) or is_stop_word(tb):
                continue
            ka, kb = ta in FIRST_NAMES, tb in FIRST_NAMES
            la, lb = ta in LAST_NAMES, tb in LAST_NAMES
            if (ka and (kb or lb)) or (la and kb):
                add(m.start(1), m.end(1), "first" if ka else "last", P["names"])
                add(m.start(3), m.end(3), "last" if (lb or not kb) else "first", P["names"])
        for m in RE_CAPSEQ.finditer(text):
            toks = [(t.group(), m.start() + t.start(), m.start() + t.end())
                    for t in RE_WORD.finditer(m.group())]
            if not toks:
                continue
            titled = bool(RE_TITLE.search(text[max(0, m.start() - 20):m.start()]))

            def is_part(t):
                return t.lower() in PARTICLES

            def is_stop(t):
                return t.title() in STOP

            known = [(t.title() in FIRST_NAMES or t.title() in LAST_NAMES) and not is_stop(t)
                     for t, _, _ in toks]
            if not titled and not any(known):
                continue
            n = len(toks)
            mark = [False] * n
            for i, (t, _, _) in enumerate(toks):
                if is_part(t) or is_stop(t) or len(t) < 2:
                    continue
                if known[i] or titled:
                    mark[i] = True
            if not titled:
                base = mark[:]
                for i, (t, _, _) in enumerate(toks):
                    if mark[i] or is_part(t) or is_stop(t) or len(t) < 3:
                        continue
                    if t.isupper() or not (t[1:].islower() or "'" in t or "’" in t):
                        continue
                    j = i - 1
                    while j >= 0 and is_part(toks[j][0]):
                        j -= 1
                    k = i + 1
                    while k < n and is_part(toks[k][0]):
                        k += 1
                    if (j >= 0 and base[j]) or (k < n and base[k]):
                        mark[i] = True
            prev_kind = None
            for i, (t, s, e) in enumerate(toks):
                if not mark[i]:
                    continue
                tt = t.title()
                kf, kl = tt in FIRST_NAMES, tt in LAST_NAMES
                if i == 0 or prev_kind is None:
                    kind = "last" if (kl and not kf) else "first"
                else:
                    kind = "first" if (kf and not kl and prev_kind == "last") else "last"
                prev_kind = kind
                add(s, e, kind, P["names"])

    # -- API pubblica ----------------------------------------------------------
    def run(self, text, opts, custom="", ignore="", reset=False, scope=None, force=None,
            protect=None, light=False, pre=None):
        """scope:   [(start, end)] -> il rilevamento automatico vale solo li' (resto intatto)
        force:   [(start, end)] -> queste parti vengono sempre sostituite
        protect: [(start, end)] -> queste parti non vengono mai toccate"""
        if reset:
            self.reset()
        want_ph = bool(opts.get("placeholders"))
        if want_ph != self.faker.placeholders and self.faker.rows and not self.faker.loaded:
            # cambio di stile (falsi <-> segnaposto): la mappatura vecchia riprodurrebbe lo stile
            # precedente per i valori gia' visti, quindi riparto da zero
            self.faker = Faker()
            self.mode_reset = True
        self.faker.set_text(text, light)
        self.faker.num_opts = {**DEFAULT_NUM, **(opts.get("num") or {})}
        self.faker.placeholders = bool(opts.get("placeholders"))
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        ms = pre if pre is not None else self._detect(text, opts, custom.splitlines())
        ms = [m for m in ms if text[m.start:m.end].lower() not in ign]

        def merged(ranges):
            """Intervalli ordinati e uniti: il controllo di sovrapposizione diventa logaritmico (pcap con migliaia di span)."""
            out = []
            for a, b in sorted((r[0], r[1]) for r in ranges):
                if out and a <= out[-1][1]:
                    out[-1][1] = max(out[-1][1], b)
                else:
                    out.append([a, b])
            return [x[0] for x in out], [x[1] for x in out]

        def overlaps(m, rng):
            starts, ends = rng
            i = bisect.bisect_left(starts, m.end) - 1          # ultimo intervallo che inizia prima della fine di m
            return i >= 0 and ends[i] > m.start
        if scope:
            scope_m = merged(scope)
            ms = [m for m in ms if overlaps(m, scope_m)]
        for fr in force or []:
            s, e = max(0, fr[0]), min(len(text), fr[1])
            fcat = fr[2] if len(fr) > 2 else "custom"
            while s < e and text[s].isspace():
                s += 1
            while e > s and text[e - 1].isspace():
                e -= 1
            if e > s:
                ms.append(Match(s, e, fcat, -1, None))
        if protect:
            prot_m = merged(protect)
            ms = [m for m in ms if not overlaps(m, prot_m)]
        ms.sort(key=lambda m: (m.prio, -(m.end - m.start), m.start))
        taken = bytearray(len(text))
        acc = []
        for m in ms:
            if any(taken[m.start:m.end]):
                continue
            taken[m.start:m.end] = b"\x01" * (m.end - m.start)
            acc.append(m)
        acc.sort(key=lambda m: m.start)
        pieces, items, pos, outlen = [], [], 0, 0
        for m in acc:
            orig = text[m.start:m.end]
            if m.cat == "b64" and opts.get("blob_decode") and not self.faker.placeholders:
                fake = self._fake_b64(orig, m.extra, opts, custom, ignore)
            else:
                fake = self.faker.fake(m.cat, orig)
            if m.cat == "num" and re.match(r"[.,]\d", text[m.end:m.end + 2]):
                self.faker.glued.add(fake.lower())
            pieces.append(text[pos:m.start])
            outlen += m.start - pos
            items.append(Item(m.start, m.end, outlen, outlen + len(fake), m.cat, orig, fake))
            pieces.append(fake)
            outlen += len(fake)
            pos = m.end
        pieces.append(text[pos:])
        return Result("".join(pieces), items)

    def restore(self, text, numbers=True, stats=None):
        return self.faker.restore(text, numbers, stats)

    _b64_depth = 0

    def _fake_b64(self, orig, extra, opts, custom, ignore):
        """Falso per un blob base64: se contiene testo leggibile lo si anonimizza dentro e si ricodifica
        (stessa variante e padding); il blob intero e' registrato nella mappatura, quindi il ripristino lo riporta all'originale."""
        f = self.faker
        key = ("b64", orig)
        if key in f.map:
            return f.map[key]
        dec = b64_decode_text(orig) if self._b64_depth < 3 else None
        if dec is None:
            return f.fake("b64", orig)
        txt, urlsafe, pad = dec
        if extra == "basic" and ":" in txt:
            u, pw = txt.split(":", 1)
            new = f.fake("user", u) + ":" + f.fake("secret", pw)
        else:
            save = (f.text_l, f.text_nums)
            self._b64_depth += 1
            try:
                new = self.run(txt, opts, custom, ignore, light=True).text
            finally:
                self._b64_depth -= 1
                f.text_l, f.text_nums = save
        if new == txt:
            return orig                                  # contenuto innocuo: il blob resta com'e'
        enc = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(new.encode("utf-8")).decode()
        enc = enc if pad else enc.rstrip("=")
        f.map[key] = enc
        f.reverse[enc.lower()] = (orig, "b64")
        f.rows.append(("b64", orig, enc))
        return enc

    def merge_state(self, st):
        return self.faker.merge_state(st)

    def process(self, blocks, sink, opts, custom="", ignore="", reset=False, progress=None,
                cancel=None, index=None):
        """Elabora un flusso di testo a blocchi: sink(str) riceve ogni blocco gia' anonimizzato.
        La mappatura e' condivisa tra i blocchi (stesso originale -> stesso falso ovunque).
        Restituisce un Counter {categoria: sostituzioni}; solleva Cancelled se cancel e' attivo."""
        if reset:
            self.reset()
        counts = Counter()
        pool, pending, n_chunk = None, [], 0
        det_opts = {k: v for k, v in opts.items()}
        custom_lines = custom.splitlines()

        def finish(chunk, frac, res):
            sink(res.text)
            if index is not None:
                index.add_chunk(chunk, res)
            counts.update(it.cat for it in res.items)
            if progress:
                progress(frac)

        def drain(upto):
            """Elabora, nell'ordine, i blocchi il cui rilevamento e' pronto (la sostituzione resta sequenziale)."""
            nonlocal pool
            while len(pending) > upto:
                chunk, frac, fut = pending.pop(0)
                pre = None
                try:
                    pre = fut.result()
                except Cancelled:
                    raise
                except Exception:                      # pool rotto: si prosegue in un solo processo
                    pool = None
                    self._pool_off = True
                finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True, pre=pre))
        try:
            for chunk, frac in chunk_stream(blocks):
                if cancel is not None and cancel.is_set():
                    raise Cancelled()
                n_chunk += 1
                if pool is None and n_chunk > 2 and not self._pool_off and not opts.get("spacy"):
                    pool = detect_pool()
                    self._pool_off = pool is None
                if pool is not None:
                    try:
                        pending.append((chunk, frac, pool.submit(_detect_worker, (chunk, det_opts, custom_lines))))
                    except Exception:
                        pool = None
                        self._pool_off = True
                        drain(0)
                        finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
                        continue
                    drain(max(1, pool_size() + 1))
                else:
                    drain(0)
                    finish(chunk, frac, self.run(chunk, opts, custom, ignore, light=True))
            drain(0)
        except BaseException:
            for _c, _f, fut in pending:
                fut.cancel()
            raise
        if progress:
            progress(1.0)
        return counts

    _pool_off = False


    # -- verifica finale ---------------------------------------------------------
    def _is_known_fake(self, value):
        """True se value e' un falso (o fatto di soli falsi) generato in questa sessione."""
        known = self.faker.reverse
        low = value.lower()
        if low in known or low in ("example.com", "example.org", "example.net"):
            return True          # dominio fisso usato dai falsi (email / host)
        toks = [t.lower() for t in RE_WORD.findall(value) if len(t) >= 2]
        toks = [t for t in toks if t not in PARTICLES]
        return bool(toks) and all(t in known for t in toks)

    def verify(self, blocks, opts, custom="", ignore="", progress=None, cancel=None,
               max_findings=500):
        """Seconda scansione dell'OUTPUT. Segnala:
          - «sospetto»: i rilevatori (stesse opzioni del profilo) trovano ancora un dato che non
            e' uno dei falsi generati;
          - «residuo»: un valore originale gia' sostituito altrove compare ancora tal quale.
        Restituisce (lista di Finding, troncato, note)."""
        o = dict(opts)
        o["placeholders"] = False
        fresh = Anonymizer()
        fresh._nlp, fresh._spacy_tried = self._nlp, True
        ign = {w.strip().lower() for w in ignore.splitlines() if w.strip()}
        rows = {}
        for cat, orig, _ in self.faker.rows:
            ov = orig.strip()
            if cat != "num" and len(ov) >= 4 and ov.lower() not in ign and \
                    not self._is_known_fake(ov):
                rows.setdefault(ov.lower(), ov)
        notes = []
        leak = list(rows.items())
        leak_limit = 3000
        found, trunc, base, seen_chars = {}, False, 0, 0
        for chunk, frac in chunk_stream(blocks):
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            starts = line_starts(chunk)
            seen_chars += len(chunk)

            def add(kind, cat, value, pos):
                nonlocal trunc
                key = (kind, value)
                if key in found:
                    found[key][0] += 1
                    return
                if len(found) >= max_findings:
                    trunc = True
                    return
                ln = bisect.bisect_right(starts, pos) - 1
                end = chunk.find("\n", starts[ln])
                ctx = chunk[starts[ln]:end if end != -1 else len(chunk)].strip()
                if len(ctx) > 160:
                    ctx = ctx[:160] + "…"
                found[key] = [1, base + ln + 1, ctx, cat]
            res = fresh.run(chunk, o, custom, ignore, light=True)
            for it in res.items:
                if it.cat == "num" or self._is_known_fake(it.orig):
                    continue
                add("sospetto", it.cat, it.orig, it.start)
            if leak and len(leak) <= leak_limit and seen_chars <= 6_000_000:
                tl = chunk.lower()
                for low, orig in leak:
                    i, n = tl.find(low), 0
                    while i != -1 and n < 5:
                        a, b = i, i + len(low)
                        if (a == 0 or not (tl[a - 1].isalnum() or tl[a - 1] == "_")) and \
                                (b >= len(tl) or not (tl[b].isalnum() or tl[b] == "_")):
                            add("residuo", "orig", chunk[a:b], a)
                            n += 1
                        i = tl.find(low, i + 1)
            base += chunk.count("\n")
            if progress:
                progress(frac)
        if leak and (len(leak) > leak_limit or seen_chars > 6_000_000):
            notes.append("Controllo dei valori originali rimasti saltato (mappatura o testo troppo grandi).")
        out = [Finding(k[0], v[3], k[1], v[0], v[1], v[2]) for k, v in found.items()]
        # niente doppioni: lo stesso valore come «residuo» e «sospetto», o una parte di un
        # valore gia' segnalato sulla stessa riga (es. «Rossi» dentro a un'email)
        by_line = {}
        for f in out:
            by_line.setdefault(f.line, []).append(f)
        keep = []
        for f in out:
            low = f.value.lower()
            dup = any(g is not f and (
                (len(g.value) > len(f.value) and low in g.value.lower()) or
                (g.value.lower() == low and f.kind == "sospetto" and g.kind == "residuo"))
                for g in by_line[f.line])
            if not dup:
                keep.append(f)
        keep.sort(key=lambda f: (f.line, f.kind))
        return keep, trunc, notes
