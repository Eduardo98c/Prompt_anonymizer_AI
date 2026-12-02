#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
split_project.py — genera la versione SPEZZATA del programma a partire dal file unico.

Il file unico (prompt_anonymizer.py) e' la SORGENTE DI VERITA': si modifica solo quello.
Questo script lo divide in piu' moduli Python (uno per funzionalita') dentro il pacchetto
`anonymizer/`, crea il lancio `prompt_anonymizer_app.py` e rigenera il README.md con la
struttura completa (utile per dare contesto a qualunque AI e riprendere il lavoro).

Come si decide in quale modulo va il codice: nel file unico ci sono righe-marcatore
    # @module: nome | descrizione breve
Tutto il codice che segue un marcatore (fino al successivo) finisce in quel modulo.
Per aggiungere una funzionalita' nuova: inserisci un marcatore prima del suo codice.

Uso:
    python split_project.py                     # legge il sorgente unico e scrive nella radice del repository (nessuna sottocartella)
    python split_project.py --check             # in piu' verifica che la versione spezzata funzioni
    python split_project.py -s altro.py -o out  # sorgente / cartella di uscita diversi
Solo libreria standard.
"""
import argparse
import ast
import collections
import datetime
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = "anonymizer"
REPO_NAME = "prompt-anonymizer"       # cartella generata: pronta da caricare su GitHub
LAUNCHER = "prompt_anonymizer_app.py"
MARK = re.compile(r"^\s*# @module:\s*(\w+)\s*(?:\|\s*(.*))?$")
COND = "tk is not None"          # i nodi dentro questo `if` sono la parte grafica (condizionale)


# ----------------------------------------------------------------------------------------------
# analisi dei nomi (definiti / usati)
# ----------------------------------------------------------------------------------------------
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
COMPS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def stores(nodes):
    """Nomi assegnati direttamente in questo ambito (senza entrare in funzioni/classi annidate)."""
    out, stack = set(), list(nodes)
    while stack:
        n = stack.pop()
        if isinstance(n, SCOPES):
            out.add(n.name)
            continue
        if isinstance(n, (ast.Lambda,) + COMPS):
            continue
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            out.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.add((a.asname or a.name).split(".")[0])
        stack.extend(ast.iter_child_nodes(n))
    return out


def arg_names(a):
    names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs]
    if a.vararg:
        names.append(a.vararg.arg)
    if a.kwarg:
        names.append(a.kwarg.arg)
    return names


def collect(node, bound, acc):
    """Aggiunge ad acc i nomi LETTI da node che non sono locali (cioe' globali o builtin)."""
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, ast.Load) and node.id not in bound:
            acc.add(node.id)
        return
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = node.args
        for d in list(a.defaults) + [x for x in a.kw_defaults if x is not None]:
            collect(d, bound, acc)
        for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
            if x is not None and x.annotation is not None:
                collect(x.annotation, bound, acc)
        if not isinstance(node, ast.Lambda):
            for d in node.decorator_list:
                collect(d, bound, acc)
            if node.returns is not None:
                collect(node.returns, bound, acc)
            loc = set(arg_names(a)) | stores(node.body)
            for st in node.body:
                collect(st, bound | loc, acc)
        else:
            collect(node.body, bound | set(arg_names(a)), acc)
        return
    if isinstance(node, ast.ClassDef):
        for b in node.bases + [k.value for k in node.keywords] + node.decorator_list:
            collect(b, bound, acc)
        loc = stores(node.body)
        for st in node.body:
            collect(st, bound | loc, acc)
        return
    if isinstance(node, COMPS):
        loc = set()
        for g in node.generators:
            for nn in ast.walk(g.target):
                if isinstance(nn, ast.Name):
                    loc.add(nn.id)
        for c in ast.iter_child_nodes(node):
            collect(c, bound | loc, acc)
        return
    for c in ast.iter_child_nodes(node):
        collect(c, bound, acc)


# ----------------------------------------------------------------------------------------------
# lettura del file unico
# ----------------------------------------------------------------------------------------------
class Unit:
    """Un'istruzione di primo livello (o interna all'`if tk is not None`) assegnata a un modulo."""
    def __init__(self, node, prev_end, cond, module):
        self.node, self.prev_end, self.cond, self.module = node, prev_end, cond, module
        self.start, self.end = node.lineno, node.end_lineno
        self.defs = stores([node])
        self.uses = set()
        collect(node, set(), self.uses)


def parse_source(src):
    lines = src.split("\n")
    tree = ast.parse(src)
    markers = []                       # (riga 1-based, modulo, descrizione)
    for i, ln in enumerate(lines, 1):
        m = MARK.match(ln)
        if m:
            markers.append((i, m.group(1), (m.group(2) or "").strip()))
    if not markers:
        sys.exit("Nessun marcatore '# @module:' nel file sorgente.")
    descr = {}
    for _, mod, d in markers:
        if d and mod not in descr:
            descr[mod] = d

    def module_at(line):
        cur = None
        for ln, mod, _ in markers:
            if ln < line:
                cur = mod
        return cur

    header, units, doc = [], [], None
    prev = 0
    flat = []
    for idx, n in enumerate(tree.body):
        if idx == 0 and isinstance(n, ast.Expr) and isinstance(getattr(n, "value", None), ast.Constant) \
                and isinstance(n.value.value, str):
            doc = n.value.value
            prev = n.end_lineno
            continue
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            header.append(n)
            prev = n.end_lineno
            continue
        if isinstance(n, ast.If) and ast.unparse(n.test) == COND:
            pe = n.lineno
            for m in n.body:
                flat.append((m, pe, True))
                pe = m.end_lineno
            prev = n.end_lineno
            continue
        flat.append((n, prev, False))
        prev = n.end_lineno
    for n, pe, cond in flat:
        mod = module_at(n.lineno)
        if mod is None:
            sys.exit(f"Riga {n.lineno}: codice prima del primo marcatore '# @module:'.")
        units.append(Unit(n, pe, cond, mod))
    return lines, doc, header, units, descr


def header_names(header):
    """nome -> (istruzione, alias) per gli import in cima al file (stdlib)."""
    out = {}
    for n in header:
        for a in n.names:
            bound = (a.asname or a.name).split(".")[0]
            out[bound] = (n, a)
    return out


# ----------------------------------------------------------------------------------------------
# costruzione dei moduli
# ----------------------------------------------------------------------------------------------
def build(src_path):
    src = open(src_path, encoding="utf-8").read()
    lines, doc, header, units, descr = parse_source(src)
    hnames = header_names(header)
    order = []                         # moduli nell'ordine di prima apparizione
    for u in units:
        if u.module not in order:
            order.append(u.module)
    defined = collections.defaultdict(list)       # nome -> [moduli]
    cond_only = {}
    for u in units:
        for d in u.defs:
            if u.module not in defined[d]:
                defined[d].append(u.module)
            cond_only[d] = cond_only.get(d, True) and u.cond
    warnings = []
    deps = {m: collections.defaultdict(set) for m in order}      # modulo -> {altro modulo: nomi}
    hdr_use = {m: set() for m in order}
    own = {m: set() for m in order}
    for u in units:
        own[u.module] |= u.defs
    for u in units:
        for name in u.uses:
            if name in own[u.module]:
                continue
            if name in defined:
                cands = [x for x in defined[name] if x != u.module]
                if len(cands) > 1:
                    warnings.append(f"nome '{name}' definito in piu' moduli {cands}: uso {cands[0]}")
                if cands:
                    deps[u.module][cands[0]].add(name)
            elif name in hnames:
                hdr_use[u.module].add(name)
    return dict(src=src, lines=lines, doc=doc, header=header, hnames=hnames, units=units, descr=descr,
                order=order, deps=deps, hdr_use=hdr_use, own=own, defined=defined, cond_only=cond_only,
                warnings=warnings)


def layers(order, deps):
    """Livelli di dipendenza (0 = non dipende da nessuno). Esce con errore se ci sono cicli."""
    graph = {m: {d for d in deps[m] if d != m} for m in order}
    lvl, remaining = {}, set(order)
    while remaining:
        ready = [m for m in order if m in remaining and all(d in lvl for d in graph[m])]
        if not ready:
            cyc = {m: sorted(graph[m] & remaining) for m in remaining}
            detail = "\n".join(f"  {m} -> {', '.join(v)}  ({'; '.join(sorted(deps[m][v[0]])[:4])})"
                               for m, v in cyc.items() if v)
            sys.exit("Dipendenze circolari tra moduli: sposta i marcatori '# @module:'.\n" + detail)
        for m in ready:
            lvl[m] = 1 + max([lvl[d] for d in graph[m]] + [-1])
            remaining.discard(m)
    return lvl


def clean_chunk(lines, a, b):
    """Righe a..b (indici 0-based) senza marcatori, senza righe vuote ai bordi."""
    chunk = [ln for ln in lines[a:b] if not MARK.match(ln)]
    while chunk and not chunk[0].strip():
        chunk.pop(0)
    while chunk and not chunk[-1].strip():
        chunk.pop()
    return chunk


def header_import_lines(names, hnames):
    """Righe di import (stdlib) per i soli nomi usati."""
    plain, froms = [], collections.OrderedDict()
    for nm in sorted(names):
        n, a = hnames[nm]
        if isinstance(n, ast.Import):
            plain.append(f"import {a.name}" + (f" as {a.asname}" if a.asname else ""))
        else:
            froms.setdefault(("." * n.level) + (n.module or ""), []).append(
                a.name + (f" as {a.asname}" if a.asname else ""))
    out = sorted(set(plain))
    out += [f"from {m} import {', '.join(sorted(v))}" for m, v in froms.items()]
    return out


def module_text(mod, info):
    units = [u for u in info["units"] if u.module == mod]
    deps, cond_only = info["deps"][mod], info["cond_only"]
    out = ['# -*- coding: utf-8 -*-', '"""' + (info["descr"].get(mod) or mod) + "\n",
           "AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.",
           'Modifica il file unico e rigenera con:  python split_project.py"""']
    out = ["\n".join(out[:2] + out[2:])]
    imp = header_import_lines(info["hdr_use"][mod], info["hnames"])
    body_imp, gui_imp = [], []
    for other in sorted(deps):
        names = sorted(deps[other])
        plain = [n for n in names if not cond_only.get(n)]
        cond = [n for n in names if cond_only.get(n)]
        if plain:
            body_imp.append(f"from .{other} import {', '.join(plain)}")
        if cond:
            gui_imp.append(f"    from .{other} import {', '.join(cond)}")
    parts = []
    if imp:
        parts.append("\n".join(imp))
    if body_imp:
        parts.append("\n".join(body_imp))
    if gui_imp:
        if "tk" not in {n for names in deps.values() for n in names} and mod != "compat":
            parts.append("from .compat import tk")
        parts.append("if tk is not None:\n" + "\n".join(gui_imp))
    code, in_cond = [], False
    for u in units:
        chunk = clean_chunk(info["lines"], u.prev_end, u.end)
        if not chunk:
            continue
        if u.cond and not in_cond:
            code.append("")
            code.append("if tk is not None:")
        if not u.cond and in_cond:
            code.append("")
        in_cond = u.cond
        code.append("")
        code.extend(chunk)
        code.append("")
    needs_tk = any(u.cond for u in units)
    if needs_tk and mod != "compat" and not any("from .compat import" in p and "tk" in p.split("import")[1]
                                                 for p in "\n".join(parts).split("\n")):
        parts.insert(0 if not imp else 1, "from .compat import tk")
    text = out[0] + "\n\n" + "\n".join(["\n".join(parts)] if parts else []) + "\n" + "\n".join(code)
    text = re.sub(r"\n{4,}", "\n\n\n", text).rstrip() + "\n"
    return text


# ----------------------------------------------------------------------------------------------
# README
# ----------------------------------------------------------------------------------------------
def first_doc(node):
    d = ast.get_docstring(node)
    return (d.strip().splitlines()[0][:110]) if d else ""


def describe_module(mod, info):
    rows, consts, span = [], [], [0, 0]

    def flush():
        if consts:
            names = sorted(set(consts))
            rows.append(f"- costanti/variabili (righe {span[0]}-{span[1]}): `{'`, `'.join(names[:30])}`" +
                        (" …" if len(names) > 30 else ""))
            consts.clear()

    for u in info["units"]:
        if u.module != mod:
            continue
        n = u.node
        rng = f"{u.start}-{u.end}"
        if isinstance(n, ast.ClassDef):
            flush()
            meths = [f.name for f in n.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
            ms = ", ".join(meths[:40]) + (" …" if len(meths) > 40 else "")
            rows.append(f"- **class `{n.name}`** (righe {rng}) {first_doc(n)}" + (f"\n  - metodi: {ms}" if ms else ""))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            flush()
            sig = ast.unparse(n.args)
            sig = sig if len(sig) <= 90 else sig[:87] + "…"
            rows.append(f"- `{n.name}({sig})` (righe {rng}) {first_doc(n)}".rstrip())
        elif u.defs:
            if not consts:
                span[0] = u.start
            span[1] = u.end
            consts.extend(u.defs)
    flush()
    return "\n".join(rows)


def readme(info, lvl, src_path, notes_text, out_name):
    order, deps = info["order"], info["deps"]
    used_by = collections.defaultdict(set)
    for m in order:
        for d in deps[m]:
            used_by[d].add(m)
    sha = hashlib.sha256(info["src"].encode("utf-8")).hexdigest()[:12]
    nlines = len(info["lines"])
    L = []
    L.append("# Prompt Anonymizer — architettura e mappa dei moduli\n")
    L.append(f"> File **generato automaticamente** da `split_project.py` — non modificarlo a mano.\n"
             f"> Sorgente: `{os.path.basename(src_path)}` ({nlines:,} righe, sha256 `{sha}`) · "
             f"generato il {datetime.date.today().isoformat()}\n")
    L.append("## Come riprendere il lavoro (anche con un'altra AI)\n")
    L.append("1. Il programma esiste in **due forme equivalenti**: il file unico `prompt_anonymizer.py` "
             "(**sorgente di verita'**, quello che si modifica) e la versione spezzata in `anonymizer/` (generata, "
             "una funzionalita' per file, comoda da leggere/passare a un'AI).\n"
             "2. Dopo ogni modifica al file unico (`tools/prompt_anonymizer.py`): `python tools/split_project.py --check` "
             "rigenera il pacchetto, questo file e verifica che la versione spezzata funzioni.\n"
             "3. Per far lavorare un'AI su una funzionalita': fornisci questo file + il modulo interessato + i moduli "
             "da cui dipende (vedi «Dipende da»). Le modifiche vanno poi riportate nel file unico "
             "(i marcatori `# @module:` decidono in quale modulo finisce ogni blocco).\n"
             "4. Le note di progetto (decisioni, limiti, test, cronologia) sono in fondo.\n")
    L.append("## Struttura del repository\n")
    L.append("```\n"
             f"{out_name}/\n"
             f"├── README.md                    # presentazione per GitHub (scritto a mano)\n"
             f"├── {LAUNCHER}        # avvio del programma\n"
             f"├── {PKG}/                  # il programma, un modulo per funzionalita'\n"
             + "".join(f"│   ├── {m}.py\n" for m in order) +
             f"│   └── __main__.py              # python -m {PKG}\n"
             f"├── build_exe.bat / build_exe.sh # crea l'eseguibile con PyInstaller\n"
             f"├── requirements-optional.txt    # dipendenze opzionali (spaCy)\n"
             f"├── tests_data/                  # catture pcap sintetiche + generatore\n"
             f"├── docs/ARCHITECTURE.md         # questo file (generato)\n"
             f"├── docs/PROJECT_NOTES.md        # note di progetto (a mano)\n"
             f"└── tools/                       # sorgente unico + script che rigenera tutto\n"
             f"    ├── prompt_anonymizer.py\n"
             f"    └── split_project.py\n"
             "```\n")
    L.append("## Avvio\n")
    L.append("Servono Python 3.9+ (con Tkinter per la GUI) e nient'altro.\n\n"
             "```\n"
             f"python {LAUNCHER}                    # interfaccia grafica\n"
             f"python -m {PKG}                      # equivalente\n"
             f"python {LAUNCHER} --cli < in.txt     # riga di comando (testo da stdin)\n"
             f"python {LAUNCHER} --pcap cattura.pcap -o report.txt\n"
             "```\n\n"
             "Eseguibile: `build_exe.bat` (Windows) o `./build_exe.sh` (macOS/Linux) → cartella `dist/`.\n")
    L.append("## Grafo delle dipendenze (livelli)\n")
    L.append("Un modulo importa solo da livelli inferiori: nessun ciclo.\n")
    by = collections.defaultdict(list)
    for m in order:
        by[lvl[m]].append(m)
    for k in sorted(by):
        L.append(f"- **Livello {k}**: " + ", ".join(f"`{m}`" for m in by[k]))
    L.append("")
    L.append("## Moduli\n")
    for m in order:
        us = [u for u in info["units"] if u.module == m]
        size = sum(x.end - x.start + 1 for x in us)
        L.append(f"### `{PKG}/{m}.py` — {info['descr'].get(m, '')}\n")
        L.append(f"~{size:,} righe · dipende da: " + (", ".join(f"`{d}`" for d in sorted(deps[m])) or "—") +
                 " · usato da: " + (", ".join(f"`{d}`" for d in sorted(used_by[m])) or "—") + "\n")
        L.append(describe_module(m, info) + "\n")
    L.append("---\n")
    L.append(notes_text.strip() + "\n")
    return "\n".join(L)


# ----------------------------------------------------------------------------------------------
# scrittura e verifica
# ----------------------------------------------------------------------------------------------
LAUNCHER_TEXT = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Avvio della versione spezzata (generato da split_project.py).
    python prompt_anonymizer_app.py             # interfaccia grafica
    python prompt_anonymizer_app.py --cli ...   # riga di comando
    python prompt_anonymizer_app.py --pcap ...  # report di un pcap
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from anonymizer.app_main import main  # noqa: E402

if __name__ == "__main__":
    main()
'''


def write_all(info, lvl, src_path, out_dir, notes_path):
    pkg = os.path.join(out_dir, PKG)
    if os.path.isdir(pkg):
        shutil.rmtree(pkg)
    os.makedirs(pkg, exist_ok=True)
    open(os.path.join(pkg, "__init__.py"), "w", encoding="utf-8").write(
        '"""Prompt Anonymizer (versione spezzata, generata da split_project.py)."""\n')
    for m in info["order"]:
        open(os.path.join(pkg, m + ".py"), "w", encoding="utf-8").write(module_text(m, info))
    open(os.path.join(pkg, "__main__.py"), "w", encoding="utf-8").write(
        '"""python -m anonymizer"""\nfrom .app_main import main\n\nmain()\n')
    lp = os.path.join(out_dir, LAUNCHER)
    open(lp, "w", encoding="utf-8").write(LAUNCHER_TEXT)
    try:
        os.chmod(lp, 0o755)
    except OSError:
        pass
    repo_extras(src_path, out_dir, notes_path)
    notes = open(notes_path, encoding="utf-8").read() if os.path.exists(notes_path) else \
        "## Note di progetto\n\n(PROJECT_NOTES.md non trovato)\n"
    os.makedirs(os.path.join(out_dir, "docs"), exist_ok=True)
    open(os.path.join(out_dir, "docs", "ARCHITECTURE.md"), "w", encoding="utf-8").write(
        readme(info, lvl, src_path, notes, os.path.basename(out_dir.rstrip("/\\")) or REPO_NAME))


GITIGNORE = """__pycache__/
*.pyc
.build_venv/
build/
dist/
*.spec
# dati dell'utente: la mappatura contiene i valori ORIGINALI, non va mai pubblicata
sessioni/
prompt_anonymizer_config.json
*.session
# ambienti virtuali
venv/
.venv/
env/
.DS_Store
"""


def _same(a, b):
    return os.path.abspath(a) == os.path.abspath(b)


def _copy(src, dst):
    if os.path.exists(src) and not _same(src, dst):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)


def repo_extras(src_path, out_dir, notes_path):
    """File che rendono la cartella un repository completo (GitHub): build, gitignore, dati di test, strumenti."""
    open(os.path.join(out_dir, ".gitignore"), "w", encoding="utf-8").write(GITIGNORE)
    open(os.path.join(out_dir, "requirements-optional.txt"), "w", encoding="utf-8").write(
        "# Il programma usa solo la libreria standard. Opzionale (migliora il riconoscimento dei nomi):\n"
        "# spacy\n# it_core_news_sm  ->  python -m spacy download it_core_news_sm\n")
    for name in ("build_exe.bat", "build_exe.sh"):
        sp = os.path.join(HERE, name)
        if os.path.exists(sp):
            t = open(sp, encoding="utf-8", newline="").read()
            t = t.replace("prompt_anonymizer.py", LAUNCHER).replace("--name PromptAnonymizer",
                                                                      "--paths . --name PromptAnonymizer")
            dp = os.path.join(out_dir, name)
            open(dp, "w", encoding="utf-8", newline="").write(t)
            if name.endswith(".sh"):
                try:
                    os.chmod(dp, 0o755)
                except OSError:
                    pass
    for cand in (os.path.join(HERE, "README_GITHUB.md"),):          # README per gli utenti (scritto a mano)
        if os.path.exists(cand):
            _copy(cand, os.path.join(out_dir, "README.md"))
    lic = os.path.join(HERE, "LICENSE")                            # licenza (Apache 2.0)
    if os.path.exists(lic):
        _copy(lic, os.path.join(out_dir, "LICENSE"))
    for d in (os.path.join(HERE, "docs_assets"),):                 # immagini del README
        if os.path.isdir(d):
            for fn in os.listdir(d):
                _copy(os.path.join(d, fn), os.path.join(out_dir, "docs", fn))
    td = next((d for d in (os.path.join(HERE, "tests_data"), os.path.join(os.path.dirname(HERE), "tests_data"))
               if os.path.isdir(d)), None)
    if td:
        for fn in os.listdir(td):
            _copy(os.path.join(td, fn), os.path.join(out_dir, "tests_data", fn))
    cd = next((d for d in (os.path.join(HERE, "corpus"), os.path.join(os.path.dirname(HERE), "tests_data", "corpus"))
               if os.path.isdir(d)), None)
    if cd:                                                          # corpus per l'audit PCAP (si rigenera con corpus_gen.py)
        for fn in os.listdir(cd):
            _copy(os.path.join(cd, fn), os.path.join(out_dir, "tests_data", "corpus", fn))
    _copy(notes_path, os.path.join(out_dir, "docs", "PROJECT_NOTES.md"))
    if os.path.exists(os.path.join(HERE, "PCAP_AUDIT.md")):
        _copy(os.path.join(HERE, "PCAP_AUDIT.md"), os.path.join(out_dir, "docs", "PCAP_AUDIT.md"))
    _copy(src_path, os.path.join(out_dir, "tools", "prompt_anonymizer.py"))
    ta = next((d for d in (os.path.join(HERE, "tools_audit"), HERE) if os.path.exists(os.path.join(d, "pcap_audit.py"))), None)
    if ta:                                                          # banco di prova PCAP: corpus sintetico + audit
        for fn in ("pcap_audit.py", "corpus_gen.py"):
            if os.path.exists(os.path.join(ta, fn)):
                _copy(os.path.join(ta, fn), os.path.join(out_dir, "tools", fn))
    _copy(os.path.abspath(__file__), os.path.join(out_dir, "tools", "split_project.py"))


SAMPLE = ("Ciao, sono Mario Rossi (mario.rossi@example.com), IP 192.168.10.25, "
          "password=S3cretPass!, CF RSSMRA85T10A562S.\\n")


def check(src_path, out_dir):
    ok = True
    for fn in sorted(os.listdir(os.path.join(out_dir, PKG))) + [LAUNCHER]:
        path = os.path.join(out_dir, PKG, fn) if fn != LAUNCHER else os.path.join(out_dir, fn)
        if fn.endswith(".py"):
            try:
                compile(open(path, encoding="utf-8").read(), path, "exec")
            except SyntaxError as e:
                print("ERRORE di sintassi:", e)
                ok = False
    def run(args, inp=None):
        return subprocess.run([sys.executable, "-I"] + args, input=inp, capture_output=True, text=True, timeout=120)
    r = run(["-c", f"import sys; sys.path.insert(0, {out_dir!r}); import anonymizer.app_main as m; "
                   f"names=[n for n in dir(m) if n in ('main','Anonymizer','pcap_to_text','App')]; print(sorted(names))"])
    print("import del pacchetto:", (r.stdout.strip() or r.stderr.strip()[-300:]))
    ok &= r.returncode == 0
    m = subprocess.run([sys.executable, "-m", PKG, "--cli"], input=SAMPLE.replace("\\n", "\n"), cwd=out_dir,
                       capture_output=True, text=True, timeout=120)
    print("python -m anonymizer --cli:", "OK" if m.returncode == 0 and "S3cretPass!" not in m.stdout
          else f"ERRORE {m.stderr[-200:]}")
    ok &= m.returncode == 0
    a = run([src_path, "--cli"], SAMPLE.replace("\\n", "\n"))
    b = run([os.path.join(out_dir, LAUNCHER), "--cli"], SAMPLE.replace("\\n", "\n"))
    leaks = ("S3cretPass!", "192.168.10.25", "RSSMRA85T10A562S", "Mario Rossi")      # i falsi sono casuali: si
    same_shape = (a.returncode == b.returncode == 0 and a.stdout.count("\n") == b.stdout.count("\n") and
                  not any(x in b.stdout for x in leaks) and "password=" in b.stdout)     # confronta la forma
    print("--cli (file unico vs spezzato):", "OK" if same_shape else f"DIVERSO\n{a.stderr[-200:]}\n{b.stderr[-200:]}")
    ok &= same_shape
    sc = os.path.join(out_dir, "tests_data", "t.pcap")
    if os.path.exists(sc):
        a = run([src_path, "--pcap", sc, "--engine", "internal"])
        b = run([os.path.join(out_dir, LAUNCHER), "--pcap", sc, "--engine", "internal"])
        same = a.returncode == b.returncode == 0 and len(a.stdout.splitlines()) == len(b.stdout.splitlines())
        print("--pcap (file unico vs spezzato):", "OK" if same else "DIVERSO")
        ok &= same
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    inside = os.path.basename(HERE) == "tools"        # lanciato dalla cartella tools/ del repository
    root = os.path.dirname(HERE) if inside else HERE  # radice del repository: i file si scrivono QUI, senza sottocartelle
    src_default = next((c for c in (os.path.join(HERE, "prompt_anonymizer.py"),
                                    os.path.join(root, "tools", "prompt_anonymizer.py")) if os.path.exists(c)),
                       os.path.join(HERE, "prompt_anonymizer.py"))
    ap.add_argument("-s", "--source", default=src_default)
    ap.add_argument("-o", "--out", default=root, help="cartella di uscita (default: la radice del repository)")
    ap.add_argument("-n", "--notes", default=os.path.join(root, "docs", "PROJECT_NOTES.md")
                    if os.path.exists(os.path.join(root, "docs", "PROJECT_NOTES.md")) else os.path.join(HERE, "PROJECT_NOTES.md"))
    ap.add_argument("--check", action="store_true", help="verifica che la versione spezzata funzioni")
    args = ap.parse_args()
    info = build(args.source)
    lvl = layers(info["order"], info["deps"])
    os.makedirs(args.out, exist_ok=True)
    write_all(info, lvl, args.source, args.out, args.notes)
    for w in info["warnings"]:
        print("attenzione:", w)
    print(f"Generati {len(info['order'])} moduli in {os.path.join(args.out, PKG)} "
          f"({len(info['lines']):,} righe sorgente) + docs/ARCHITECTURE.md")
    if args.check:
        sys.exit(0 if check(os.path.abspath(args.source), os.path.abspath(args.out)) else 1)


if __name__ == "__main__":
    main()
