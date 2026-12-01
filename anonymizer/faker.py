# -*- coding: utf-8 -*-
"""Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import functools
import random
import re
import string
import uuid
from collections import Counter
from .checks import _iban_num, cf_check, luhn_check_digit, trie_regex
from .data_names import FAKE_CITIES, FAKE_FIRST, FAKE_LAST, FAKE_STREETS, PARTICLES, STOP, TOKEN_PREFIXES
from .patterns import DEFAULT_NUM, MONTHS, MONTH_LOOKUP, RE_IPV4, RE_WORD
from .textio import LIGHT_TEXT

PLACEHOLDER = re.compile(r"^(?:[\*xX•#\-_.]+|null|none|true|false|nan|undefined|nil|\?)$", re.I)


KEY_CATS = [
    ("secret", {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey",
                "credential", "credentials", "bearer", "salt", "psw", "pswd", "privatekey",
                "accesskey", "secretkey", "authtoken"}),
    ("email", {"email", "mail", "pec", "emailaddress"}),
    ("phone", {"phone", "telefono", "tel", "cell", "cellulare", "mobile", "fax", "telephone",
               "whatsapp"}),
    ("iban", {"iban"}),
    ("cf", {"cf", "codicefiscale", "fiscalcode", "taxcode", "codfiscale", "ssn"}),
    ("piva", {"piva", "vat", "partitaiva", "vatnumber"}),
    ("card", {"cardnumber", "creditcard", "ccnumber", "pan", "cvv", "cvc"}),
    ("last", {"cognome", "surname", "lastname", "lname", "familyname"}),
    ("first", {"nome", "firstname", "fname", "givenname", "forename"}),
    ("fullname", {"name", "fullname", "nominativo", "owner", "customer", "cliente", "author",
                  "autore", "referente", "intestatario", "destinatario", "mittente", "contact",
                  "contatto", "employee", "dipendente", "paziente", "patient"}),
    ("address", {"address", "indirizzo", "street", "addr", "via", "residenza", "domicilio"}),
    ("city", {"city", "citta", "comune", "town", "localita"}),
    ("zip", {"zip", "cap", "postcode", "postalcode"}),
    ("user", {"user", "username", "login", "utente"}),
    ("date", {"birth", "nascita", "dob", "birthdate", "datanascita"}),
    ("host", {"host", "hostname", "server", "domain", "dominio"}),
]


NON_PERSON = {"table", "file", "column", "class", "schema", "database", "db", "module", "package",
              "function", "field", "key", "type", "path", "dir", "image", "project", "app",
              "service", "env", "tag", "label", "node", "container", "bucket", "repo", "host",
              "variable", "var", "param", "parameter", "property", "attribute", "index", "view",
              "constraint", "role", "group", "team", "city", "plugin", "job", "task", "branch"}


@functools.lru_cache(maxsize=4096)
def key_category(key):
    k = key.strip("\"'`").split(".")[-1]
    k = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", k) if w]
    joined = "".join(words)
    for cat, vocab in KEY_CATS:
        hit = joined in vocab or any(w in vocab for w in words) or \
            (cat == "secret" and any(s in joined for s in ("apikey", "secretkey", "accesskey",
                                                           "privatekey", "clientsecret", "authtoken")))
        if not hit:
            continue
        if cat in ("fullname", "first", "last") and any(w in NON_PERSON for w in words):
            continue
        if cat in ("user", "fullname", "first", "last") and "agent" in words:      # User-Agent non e' una persona
            continue
        return cat
    return None


def is_stop_word(t):
    return t in STOP


def person_shape(v):
    return bool(re.fullmatch(r"[^\W\d_][^\W\d_ .'’\-]*(?:[ .'’\-]+[^\W\d_][^\W\d_ .'’\-]*){0,3}", v.strip())) \
        and len(v) <= 60


# ----------------------------------------------------------------------------
# Generatore di dati falsi (coerente)
# ----------------------------------------------------------------------------
LOWER_KEY = {"email", "host", "user", "id"}


# etichette dei segnaposto ([NOME_1], [IP_2]...) per categoria
PH_LABEL = {
    "first": "NOME", "last": "COGNOME", "fullname": "NOME", "email": "EMAIL", "phone": "TEL",
    "ip": "IP", "ipmask": "IP", "ipv6": "IP", "mac": "MAC", "cf": "CF", "piva": "PIVA",
    "iban": "IBAN", "card": "CARTA", "uuid": "UUID", "hash": "HASH", "address": "INDIRIZZO",
    "city": "CITTA", "zip": "CAP", "host": "HOST", "user": "UTENTE", "org": "AZIENDA",
    "custom": "ENTITA", "id": "MATRICOLA", "sqlstr": "VALORE", "date": "DATA", "time": "ORA", "num": "NUM",
    "secret": "SEGRETO", "code": "CODICE", "b64": "BLOB", "hexblob": "BLOB",
}


class Faker:
    def __init__(self):
        self.rng = random.Random()
        self.map = {}       # (cat, orig) -> fake
        self.reverse = {}   # fake.lower() -> (orig, cat)
        self.rows = []      # (cat, orig, fake)
        self.counter = Counter()
        self.text_l = ""
        self.num_opts = dict(DEFAULT_NUM)
        self.ipmap = {}     # prefisso IPv4 originale -> ottetto falso
        self.ipused = {}    # prefisso IPv4 falso -> ottetti gia' usati
        self.avoid = frozenset()    # IP originali da non usare come falsi (es. tutti quelli di una cattura)
        self.text_nums = set()
        self.glued = set()   # falsi numerici seguiti dai decimali originali (modo "solo intera")
        self.loaded = False            # True se la mappatura arriva da una sessione caricata
        self.placeholders = False      # True: [NOME_1], [IP_2]... invece di dati plausibili
        self.ph_counter = Counter()

    def set_text(self, text, light=False):
        if light or len(text) > LIGHT_TEXT:
            # testi grandi: niente controllo "il falso compare gia' nel testo" (costerebbe
            # una scansione completa del testo per ogni valore sostituito)
            self.text_l, self.text_nums = "", set()
            return
        self.text_l = text.lower()
        # numeri (e loro parti) presenti nel testo: un falso uguale a uno di questi
        # renderebbe ambiguo il ripristino
        toks = re.findall(r"\d+(?:[.,']\d+)*", text)
        self.text_nums = set(toks) | {x for t in toks for x in re.split(r"[.,']", t)}

    # -- utilita' ----------------------------------------------------------
    def _unique(self, gen):
        for _ in range(80):
            f = gen()
            low = f.lower()
            if low not in self.reverse and low not in self.text_l:
                return f
        return gen() + str(self.rng.randint(10, 99))

    def _rand_like(self, s, hexmode=False):
        r, out = self.rng, []
        for ch in s:
            if ch.isdigit():
                out.append(r.choice(string.digits))
            elif ch.isalpha():
                if hexmode:
                    c = r.choice("abcdef")
                    out.append(c.upper() if ch.isupper() else c)
                else:
                    out.append(r.choice(string.ascii_uppercase if ch.isupper() else string.ascii_lowercase))
            else:
                out.append(ch)
        return "".join(out)

    def fake_like(self, s):
        for p in TOKEN_PREFIXES:
            if s.startswith(p) and len(s) > len(p):
                return p + self.fake_like(s[len(p):])
        return self._rand_like(s)

    def _ph(self, label):
        """Segnaposto numerato per etichetta: [NOME_1], [NOME_2]..."""
        while True:
            self.ph_counter[label] += 1
            f = f"[{label}_{self.ph_counter[label]}]"
            if f.lower() not in self.reverse:
                return f

    # -- nomi ----------------------------------------------------------------
    def _name_token(self, tok, kind):
        key = ("name", tok.lower())
        if key not in self.map:
            pool = FAKE_FIRST if kind == "first" else FAKE_LAST
            if self.placeholders:
                f = self._ph("NOME" if kind == "first" else "COGNOME")
            else:
                f = self._unique(lambda: self.rng.choice(pool))
            self.map[key] = f
            orig = tok.title() if tok.isupper() else tok
            self.reverse[f.lower()] = (orig, "name")
            self.rows.append(("name", tok, f))
        f = self.map[key]
        if f.startswith("["):
            return f
        if tok.isupper() and len(tok) > 1:
            return f.upper()
        if tok.islower():
            return f.lower()
        return f

    def _tokens(self, orig, kind):
        idx = [0]

        def rep(m):
            t = m.group()
            if t.lower() in PARTICLES or len(t) < 2:
                return t
            k = kind or ("first" if idx[0] == 0 else "last")
            idx[0] += 1
            return self._name_token(t, k)
        return RE_WORD.sub(rep, orig)

    # -- API -------------------------------------------------------------------
    def fake(self, cat, orig):
        if cat in ("first", "last"):
            return self._tokens(orig, cat)
        if cat == "fullname":
            return self._tokens(orig, None)
        key = (cat, orig.lower() if cat in LOWER_KEY else orig)
        if key in self.map:
            return self.map[key]
        if cat in ("user", "id"):                        # lo stesso valore e' un solo falso, sia come utente sia come matricola
            alt = self.map.get(("id" if cat == "user" else "user", orig.lower()))
            if alt is not None:
                self.map[key] = alt
                return alt
        if self.placeholders:
            label = "IP" if (cat == "host" and RE_IPV4.fullmatch(orig)) else PH_LABEL.get(cat, cat.upper())
            f = self._ph(label)
        else:
            f = self._gen(cat, orig)
            for _ in range(40):
                if f.lower() not in self.reverse or cat in ("ipmask", "num"):
                    break
                f = self._gen(cat, orig)
        self.map[key] = f
        self.reverse[f.lower()] = (orig, cat)
        self.rows.append((cat, orig, f))
        return f

    # -- sessione (salvataggio/ripresa della mappatura) -------------------------
    def export_state(self):
        return {
            "rows": [list(r) for r in self.rows],
            "glued": sorted(self.glued),
            "counter": dict(self.counter),
            "ph_counter": dict(self.ph_counter),
            "ipmap": [[list(k), v] for k, v in self.ipmap.items()],
            "ipused": [[list(k), sorted(v)] for k, v in self.ipused.items()],
            "num_opts": dict(self.num_opts),
            "placeholders": self.placeholders,
        }

    def import_state(self, st):
        """Ricostruisce mappe dirette e inverse a partire dalle righe (cat, originale, falso)."""
        self.map, self.reverse, self.rows = {}, {}, []
        for cat, orig, fake in st.get("rows", []):
            if not (isinstance(cat, str) and isinstance(orig, str) and isinstance(fake, str)):
                raise ValueError("riga di mappatura non valida")
            if cat == "name":
                self.map[("name", orig.lower())] = fake
                self.reverse[fake.lower()] = (orig.title() if orig.isupper() else orig, "name")
            else:
                self.map[(cat, orig.lower() if cat in LOWER_KEY else orig)] = fake
                self.reverse[fake.lower()] = (orig, cat)
            self.rows.append((cat, orig, fake))
        self.glued = {str(x) for x in st.get("glued", [])}
        self.counter = Counter({str(k): int(v) for k, v in (st.get("counter") or {}).items()})
        self.ph_counter = Counter({str(k): int(v) for k, v in (st.get("ph_counter") or {}).items()})
        self.ipmap = {tuple(k): int(v) for k, v in st.get("ipmap", [])}
        self.ipused = {tuple(k): {int(x) for x in v} for k, v in st.get("ipused", [])}
        if isinstance(st.get("num_opts"), dict):
            self.num_opts = {**DEFAULT_NUM, **st["num_opts"]}
        self.placeholders = bool(st.get("placeholders"))
        self.loaded = True

    def duplicates(self):
        """Falsi assegnati a piu' originali (ripristino ambiguo): {falso: [originali]}. Vuoto = mappatura sana."""
        seen = {}
        for _cat, orig, fake in self.rows:
            seen.setdefault(fake.lower(), []).append(orig)
        return {f: o for f, o in seen.items() if len(set(o)) > 1}

    def merge_state(self, st):
        """Aggiunge a questa mappatura le voci di un'altra sessione senza toccare quelle gia' presenti.
        Un conflitto (stesso originale con falso diverso, o stesso falso per originali diversi) tiene la voce
        attuale. Restituisce (aggiunte, conflitti)."""
        other = Faker()
        other.import_state(st)
        added = conflicts = 0
        for cat, orig, fake in other.rows:
            key = ("name", orig.lower()) if cat == "name" else (cat, orig.lower() if cat in LOWER_KEY else orig)
            if key in self.map:
                if self.map[key] != fake:
                    conflicts += 1
                continue
            if fake.lower() in self.reverse:
                conflicts += 1
                continue
            self.map[key] = fake
            self.reverse[fake.lower()] = ((orig.title() if orig.isupper() else orig) if cat == "name" else orig, cat)
            self.rows.append((cat, orig, fake))
            added += 1
        self.glued |= other.glued
        for k, v in other.counter.items():
            self.counter[k] = max(self.counter[k], v)
        for k, v in other.ph_counter.items():
            self.ph_counter[k] = max(self.ph_counter[k], v)
        for k, v in other.ipmap.items():
            self.ipmap.setdefault(k, v)
        for k, v in other.ipused.items():
            self.ipused.setdefault(k, set()).update(v)
        return added, conflicts

    def restore_spans(self, text, numbers=True):
        """[(inizio, fine, originale)] non sovrapposti: dove nel testo ci sono falsi e con cosa sostituirli."""
        key = (len(self.reverse), len(self.glued), bool(numbers))
        cache = getattr(self, "_rs_cache", None)
        if cache is None or cache[0] != key:
            fakes = [f for f, (_, c) in self.reverse.items() if numbers or c != "num"]
            if not fakes:
                self._rs_cache = (key, [])
                return []
            plain = [f for f in fakes if f not in self.glued]
            glued = [f for f in fakes if f in self.glued]
            pats = []
            # Un falso numerico NON va ripristinato dentro a un altro numero (es. "3" in "3.14"),
            # tranne quando e' nato attaccato ai decimali originali ("solo parte intera"):
            # per quelli (self.glued) il lookahead sui decimali non si applica.
            # Alberi di prefissi (ricerca lineare nel testo anche con decine di migliaia di falsi);
            # i falsi molto lunghi (blob) restano fuori dall'albero, per non annidare migliaia di livelli.
            for group, tail in ((plain, r"(?![\w])(?![.,]\d)"), (glued, r"(?![\w])")):
                short = [f for f in group if len(f) <= 100]
                longf = sorted((f for f in group if len(f) > 100), key=len, reverse=True)
                alts = ([trie_regex(short)] if short else []) + [re.escape(f) for f in longf]
                if alts:
                    pats.append(re.compile(r"(?<![\w])(?<!\d[.,])(?:" + "|".join(alts) + r")" + tail, re.I))
            self._rs_cache = cache = (key, pats)
        pats = cache[1]
        if not pats:
            return []

        def rep(m):
            orig, cat = self.reverse[m.group().lower()]
            if cat == "name" and not m.group().startswith("["):
                g = m.group()
                if g.isupper() and len(g) > 1:
                    return orig.upper()
                if g.islower():
                    return orig.lower()
            return orig
        hits = []
        for pat in pats:
            hits.extend(pat.finditer(text))
        hits.sort(key=lambda m: (m.start(), -(m.end() - m.start())))
        out, pos = [], 0
        for m in hits:
            if m.start() < pos:
                continue
            out.append((m.start(), m.end(), rep(m)))
            pos = m.end()
        return out

    def restore(self, text, numbers=True, stats=None):
        """stats: lista [n] che, se data, conta i valori originali reinseriti."""
        spans = self.restore_spans(text, numbers)
        if not spans:
            return text
        if stats is not None:
            stats[0] += len(spans)
        out, pos = [], 0
        for a, b, r in spans:
            out.append(text[pos:a])
            out.append(r)
            pos = b
        out.append(text[pos:])
        return "".join(out)

    # -- numeri, date, orari ---------------------------------------------------
    def _fake_num(self, orig):
        o = {**DEFAULT_NUM, **self.num_opts}
        r = self.rng
        pos = [i for i, c in enumerate(orig) if c.isdigit()]
        if not pos:
            return orig
        d = "".join(orig[i] for i in pos)
        n_dig = len(d)
        mode = o["mode"]
        if n_dig == 1 and mode in ("keep_first", "scale"):
            mode = "random"      # con una sola cifra non c'e' margine di variazione
        nd = d
        for _ in range(30):
            if mode == "scale":
                pct = max(1, min(90, int(o["scale_pct"])))
                f = 1 + r.choice([-1, 1]) * r.uniform(pct / 200, pct / 100)
                val = int(d)
                new = int(round(val * f))
                if new == val:
                    new = val + 1 if val < 10 ** n_dig - 1 else val - 1
                new = max(0, min(10 ** n_dig - 1, new))
                nd = str(new).zfill(n_dig)
                if d[0] != "0" and nd[0] == "0":
                    nd = "1" + nd[1:]
            else:
                out = []
                for k, ch in enumerate(d):
                    if k == 0 and mode == "keep_first":
                        out.append(ch)
                    elif k == 0 and ch != "0":
                        out.append(r.choice("123456789"))
                    else:
                        out.append(r.choice(string.digits))
                nd = "".join(out)
            if nd != d:
                break
        it = iter(nd)
        return "".join(next(it) if c.isdigit() else c for c in orig)

    def _shift_year(self, y):
        ny = y + self.rng.choice([-1, 1]) * self.rng.randint(1, 6)
        ny = max(1950, min(2049, ny))
        return ny if ny != y else y - 1

    def _fake_time(self, s):
        """Sostituisce la prima ora hh:mm[:ss] trovata in s con una casuale valida."""
        if not s:
            return s
        r = self.rng
        ampm = re.search(r"[AaPp]\.?[Mm]", s) is not None

        def rep(m):
            hh = r.randint(1, 12) if ampm else r.randint(0, 23)
            out = f"{hh:0{len(m.group(1))}d}:{r.randint(0, 59):02d}"
            if m.group(3) is not None:
                out += f":{r.randint(0, 59):02d}"
            return out
        return re.sub(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", rep, s, count=1)

    def _fake_numdate(self, d):
        r = self.rng
        parts = re.split(r"([/.\-])", d)
        nums, seps = parts[0::2], parts[1::2]
        if len(nums) != 3:
            return self._rand_like(d)
        widths = [len(x) for x in nums]
        vals = [int(x) for x in nums]
        if widths[0] == 4:
            roles = ("y", "m", "d")
        elif vals[0] > 12:
            roles = ("d", "m", "y")
        elif vals[1] > 12:
            roles = ("m", "d", "y")
        else:
            roles = ("d", "m", "y")        # ambiguo: assumo giorno/mese (stile italiano)
        out = []
        for role, w, v in zip(roles, widths, vals):
            if role == "y":
                if w == 4:
                    nv = self._shift_year(v)
                else:
                    nv = self._shift_year(2000 + v if v < 50 else 1900 + v) % 100
            elif role == "m":
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 12)
            else:
                nv = r.randint(1, 9) if w == 1 else r.randint(1, 28)
            out.append(str(nv).zfill(w))
        res = out[0]
        for s, x in zip(seps, out[1:]):
            res += s + x
        return res

    def _fake_textdate(self, s):
        r = self.rng
        s2 = re.sub(r"(?<!\d)(?:19|20)\d{2}(?!\d)",
                    lambda m: str(self._shift_year(int(m.group()))), s)

        def month(m):
            w = m.group()
            info = MONTH_LOOKUP.get(w.lower())
            if not info:
                return w
            lang, idx, kind = info
            ni = r.choice([i for i in range(12) if i != idx])
            full, abbr = MONTHS[lang][ni]
            new = full if kind == "full" else abbr
            if w.isupper() and len(w) > 1:
                return new.upper()
            return new.capitalize() if w[0].isupper() else new
        s2 = re.sub(r"[^\W\d_]+", month, s2)

        def day(m):
            old, suf = m.group(1), m.group(2) or ""
            nd = r.randint(1, 28)
            if suf.lower() in ("st", "nd", "rd", "th"):
                suf = "th" if 10 <= nd % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(nd % 10, "th")
            num = f"{nd:02d}" if len(old) == 2 and old.startswith("0") else str(nd)
            return num + suf
        return re.sub(r"(?<!\d)(0?[1-9]|[12]\d|3[01])(º|°|ª|st|nd|rd|th|er)?(?!\d)", day, s2,
                      count=1)

    def _fake_date(self, orig):
        r = self.rng
        s = orig
        if re.fullmatch(r"1\d{9}(?:\d{3})?", s):                      # Unix timestamp
            ms = len(s) == 13
            v = int(s) // (1000 if ms else 1)
            nv = v + r.choice([-1, 1]) * r.randint(30, 900) * 86400 + r.randint(0, 86399)
            return str(nv * 1000 + r.randint(0, 999)) if ms else str(nv)
        m = re.fullmatch(r"((?:19|20)\d{2})(\d{2})(\d{2})((?:T\d{6}Z?|_\d{6})?)", s)
        if m:                                                          # 20240315[T103000Z]
            rest = m.group(4)
            if rest:
                rest = (rest[0] + f"{r.randint(0, 23):02d}{r.randint(0, 59):02d}"
                        f"{r.randint(0, 59):02d}" + ("Z" if rest.endswith("Z") else ""))
            return f"{self._shift_year(int(m.group(1))):04d}{r.randint(1, 12):02d}" \
                   f"{r.randint(1, 28):02d}{rest}"
        if re.fullmatch(r"(?:19|20)\d{2}", s):                        # anno isolato
            return str(self._shift_year(int(s)))
        m = re.match(r"^(\d{1,4}[/.\-]\d{1,2}[/.\-]\d{1,4})(.*)$", s, re.S)
        if m:
            return self._fake_numdate(m.group(1)) + self._fake_time(m.group(2))
        if re.search(r"[^\W\d_]", s):
            out = self._fake_textdate(s)
            return out if out != s else self._rand_like(s)
        return self._rand_like(s)

    # -- IPv4 gerarchici: stesso prefisso originale -> stesso prefisso falso ------
    # Cosi' 10.10.10.x, 10.10.10.5 e 10.10.x.x restano coerenti tra loro (stessa
    # sottorete). La rete di origine privata resta privata, ma il primo ottetto
    # cambia sempre, altrimenti "10.x.x.x" resterebbe identico all'originale.
    _IP_POOL = {10: (172, 192), 172: (10, 192), 192: (10, 172)}
    _IP_DOC = {203: (0, 113), 198: (51, 100)}      # reti di documentazione (RFC 5737)

    def _fake_ip_parts(self, parts):
        out = []
        for i, v in enumerate(parts):
            if v is None:                           # jolly: resta com'e'
                out.append(None)
                continue
            key = tuple(parts[:i + 1])
            f = self.ipmap.get(key)
            if f is None:
                f = self._pick_octet(i, v, out)
                self.ipmap[key] = f
            out.append(f)
        return out

    def _ip_taken(self, f):
        """Un IP falso non deve ripetere un falso gia' dato, ne' un originale gia' mappato o da evitare."""
        return f.lower() in self.reverse or ("ip", f) in self.map or f in self.avoid

    def _ip_overflow(self, parts):
        """Falso unico quando la gerarchia per prefissi ha esaurito lo spazio (molti IP): privato resta privato,
        pubblico va in 198.18.0.0/15 poi 100.64.0.0/10 (intervalli riservati, mai usati da host reali)."""
        r = self.rng
        a, b = parts[0], parts[1]
        priv = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
        for k in range(2000):
            if priv:
                c = r.choice(self._IP_POOL.get(a, (10, 172, 192)))
                f = (f"{c}.{r.randint(16, 31)}" if c == 172 else "192.168" if c == 192 else f"10.{r.randint(0, 255)}")
            elif k < 1200:
                f = f"198.{r.choice((18, 19))}"
            else:
                f = f"100.{r.randint(64, 127)}"
            f = f"{f}.{r.randint(0, 255)}.{r.randint(1, 254)}"
            if not self._ip_taken(f):
                return f
        n = 0                                        # spazio quasi pieno: scansione ordinata
        while True:
            n += 1
            f = f"100.{64 + (n >> 16) % 64}.{(n >> 8) & 255}.{n & 255 or 1}"
            if not self._ip_taken(f):
                return f

    def _pick_octet(self, i, v, out):
        r = self.rng
        if i == 0:
            return r.choice(self._IP_POOL.get(v) or tuple(x for x in (203, 198) if x != v))
        cls = out[0]
        if cls in self._IP_DOC and i <= 2:
            return self._IP_DOC[cls][i - 1]
        if cls == 192 and i == 1:
            return 168
        if i == 3 and v in (0, 255):                # indirizzo di rete / broadcast
            return v
        lo, hi = (16, 31) if (cls == 172 and i == 1) else ((1, 254) if i == 3 else (0, 255))
        used = self.ipused.setdefault(tuple(out), set())
        if len(used) >= hi - lo + 1:                # fratelli esauriti: ricomincio il ciclo
            used.clear()
        f = r.randint(lo, hi)
        for _ in range(300):
            f = r.randint(lo, hi)
            if f in used:
                continue
            if i == 3 and (".".join(map(str, out + [f])) in self.text_l or
                           ".".join(map(str, out + [f])) in self.avoid):
                continue
            break
        used.add(f)
        return f

    # -- generatori per categoria ------------------------------------------
    def _gen(self, cat, orig):
        r = self.rng
        n = self.counter
        n[cat] += 1
        if cat == "host" and RE_IPV4.fullmatch(orig):
            cat = "ip"
        if cat == "num":
            fallback = None
            for _ in range(60):
                f = self._fake_num(orig)
                if f == orig or f.lower() in self.reverse:
                    continue
                if f in self.text_nums:      # coinciderebbe con un numero del testo
                    fallback = fallback or f
                    continue
                return f
            return fallback or f
        if cat == "date":
            return self._unique(lambda: self._fake_date(orig))
        if cat == "time":
            return self._unique(lambda: self._fake_time(orig))
        if cat == "email":
            def g():
                f, l = r.choice(FAKE_FIRST).lower(), r.choice(FAKE_LAST).lower()
                return f"{f}.{l}{r.randint(1, 99)}@example.com"
            return self._unique(g)
        if cat == "ip":
            toks = orig.split(".")
            if len(toks) != 4 or not all(t.isdigit() and int(t) < 256 for t in toks):
                return self._gen("code", orig)         # «IP» malformato (es. campo corrotto di un pcap)
            parts = [int(t) for t in toks]
            f = ".".join(str(x) for x in self._fake_ip_parts(parts))
            return self._ip_overflow(parts) if self._ip_taken(f) else f
        if cat == "ipmask":
            toks = orig.split(".")
            fp = self._fake_ip_parts([int(t) if t.isdigit() else None for t in toks])
            return ".".join(t if f is None else str(f) for t, f in zip(toks, fp))
        if cat == "ipv6":
            h = lambda: f"{r.randint(1, 65535):x}"
            if "::" in orig:
                return self._unique(lambda: f"2001:db8::{h()}:{h()}")
            return self._unique(lambda: "2001:db8:" + ":".join(h() for _ in range(6)))
        if cat == "mac":
            def g():
                s = self._rand_like(orig, hexmode=True)
                if ":" in orig or "-" in orig:
                    s = ("02" if not orig[:2].isupper() else "02") + s[2:]
                return s
            return self._unique(g)
        if cat == "cf":
            def g():
                cons = "BCDFGHJKLMNPQRSTVWXYZ"
                s = "".join(r.choice(cons) for _ in range(6))
                s += f"{r.randint(50, 99):02d}" + r.choice("ABCDEHLMPRST") + f"{r.randint(1, 28):02d}"
                s += r.choice("ABCDEFGHILMZ") + f"{r.randint(1, 999):03d}"
                s += cf_check(s)
                return s.lower() if orig.islower() else s
            return self._unique(g)
        if cat == "piva":
            if not re.fullmatch(r"\d{11}", orig):
                return self.fake_like(orig)

            def g():
                d = [r.randint(0, 9) for _ in range(7)] + [0, 0, r.randint(1, 9)]
                s = 0
                for i, x in enumerate(d):
                    if i % 2 == 0:
                        s += x
                    else:
                        s += x * 2 - 9 if x * 2 > 9 else x * 2
                return "".join(map(str, d)) + str((10 - s % 10) % 10)
            return self._unique(g)
        if cat == "iban":
            compact = orig.replace(" ", "")
            if not (compact.isascii() and compact.isalnum() and len(compact) >= 6):
                return self._gen("code", orig)                      # non e' un vero IBAN (byte spuri in un pcap/file corrotto)
            cc = compact[:2]

            def g():
                bban = self._rand_like(compact[4:])
                chk = 98 - _iban_num(bban + cc + "00") % 97
                new = f"{cc}{chk:02d}{bban}"
                out, j = [], 0
                for ch in orig:
                    if ch == " ":
                        out.append(" ")
                    else:
                        out.append(new[j])
                        j += 1
                return "".join(out)
            return self._unique(g)
        if cat == "card":
            digs = re.sub(r"\D", "", orig)
            if not 13 <= len(digs) <= 19:
                return self.fake_like(orig)

            def g():
                payload = digs[0] + "".join(r.choice(string.digits) for _ in range(len(digs) - 2))
                new = payload + str(luhn_check_digit(payload))
                out, j = [], 0
                for ch in orig:
                    if ch.isdigit():
                        out.append(new[j])
                        j += 1
                    else:
                        out.append(ch)
                return "".join(out)
            return self._unique(g)
        if cat == "phone":
            m = re.match(r"^(\+39|0039|\+\d{1,2}|0|3)", orig)
            keep = len(m.group()) if m else 1
            if m and m.group() in ("+39", "0039"):
                m2 = re.match(r"^(?:\+39|0039)[ .\-]?(3|0)?", orig)
                keep = m2.end() if m2 else keep
            head, tail = orig[:keep], orig[keep:]
            return self._unique(lambda: head + self._rand_like(tail))
        if cat == "uuid":
            return self._unique(lambda: (lambda u: u.upper() if orig.isupper() else u)(
                str(uuid.UUID(int=r.getrandbits(128), version=4))))
        if cat == "hash":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat == "address":
            def g():
                prefix = orig.split()[0]
                tail = re.search(r"(,?\s*(?:n\.?\s*)?)(\d{1,4}[A-Za-z]?)$", orig)
                if re.match(r"\d", orig):  # indirizzo anglosassone
                    return f"{r.randint(1, 999)} Maple Grove Street"
                s = f"{prefix} {r.choice(FAKE_STREETS)}"
                if tail:
                    s += f"{tail.group(1)}{r.randint(1, 99)}"
                return s
            return self._unique(g)
        if cat == "city":
            return self._unique(lambda: r.choice(FAKE_CITIES))
        if cat == "zip":
            return self._unique(lambda: self._rand_like(orig))
        if cat == "host":
            if "." in orig:
                return self._unique(lambda: f"host{r.randint(1, 999):03d}.example.com")
            return self._unique(lambda: f"host{r.randint(1, 999):03d}")
        if cat == "user":
            return self._unique(lambda: f"user{r.randint(100, 9999)}")
        if cat == "org":
            return f"Azienda_{n[cat]:02d}"
        if cat == "custom":
            return f"ENTITA_{n[cat]:02d}"
        if cat == "id":                                  # matricola/username: stessa forma, caratteri diversi
            return self._unique(lambda: self._rand_like(orig))
        if cat == "sqlstr":
            return f"valore_{n[cat]:03d}"
        if cat == "hexblob":
            return self._unique(lambda: self._rand_like(orig, hexmode=True))
        if cat in ("secret", "code", "b64"):
            return self._unique(lambda: self.fake_like(orig))
        return self._unique(lambda: self.fake_like(orig))
