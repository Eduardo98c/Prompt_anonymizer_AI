# -*- coding: utf-8 -*-
"""GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import queue
import subprocess
import sys
import threading
import time
from .batch import BATCH_SUMMARY, EtaMeter, batch_run, batch_scan, batch_summary_text, fmt_dur, fmt_size
from .compat import filedialog, messagebox, tk, ttk
from .config import sanitize_profile
from .constants import DEFAULT_OPTS, OPTIONS, THEME
from .pcap_defs import PCAP_CHOICES, PCAP_FIELD_LABELS, sanitize_pcap
from .pcap_tshark import find_tshark
from .terms import format_terms, merge_lines
from .textio import Cancelled, open_text_source
if tk is not None:
    from .gui_dialogs import VerifyDialog
    from .gui_theme import gradient_strip, tip

if tk is not None:

    class BatchWindow(tk.Toplevel):
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("Anonimizza una cartella")
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1100, sw - 60)}x{min(820, sh - 110)}+30+30")
            self.minsize(800, 520)
            self.configure(bg=THEME["bg"])
            self.items, self.running, self.cancel_ev, self.q = [], False, None, None
            self.prof_name = app.active
            gradient_strip(self, 4).pack(fill="x")
            bot = ttk.Frame(self, padding=(12, 8))
            bot.pack(side="bottom", fill="x")        # impacchettata per prima: i pulsanti restano sempre visibili
            top = ttk.Frame(self, padding=(12, 10))
            top.pack(fill="x")
            top.columnconfigure(1, weight=1)
            self.src_var, self.dst_var = tk.StringVar(), tk.StringVar()
            self.auto_dst = True
            ttk.Label(top, text="Cartella da anonimizzare").grid(row=0, column=0, sticky="w")
            ttk.Entry(top, textvariable=self.src_var).grid(row=0, column=1, sticky="ew", padx=6, pady=2)
            ttk.Button(top, text="Sfoglia…", command=self.pick_src).grid(row=0, column=2)
            ttk.Label(top, text="Cartella di output").grid(row=1, column=0, sticky="w")
            de = ttk.Entry(top, textvariable=self.dst_var)
            de.grid(row=1, column=1, sticky="ew", padx=6, pady=2)
            de.bind("<KeyRelease>", lambda ev: (setattr(self, "auto_dst", False), self._rescan_later()))
            ttk.Button(top, text="Sfoglia…", command=self.pick_dst).grid(row=1, column=2)
            pr = ttk.Frame(self, padding=(12, 6, 12, 0))
            pr.pack(fill="x")
            ttk.Label(pr, text="Profilo di regole:").pack(side="left")
            self.prof_var = tk.StringVar(value=self.prof_name)
            self.prof_box = ttk.Combobox(pr, state="readonly", textvariable=self.prof_var, width=26,
                                         values=list(app.profiles))
            self.prof_box.pack(side="left", padx=6)
            self.prof_box.bind("<<ComboboxSelected>>", lambda ev: self._on_profile())
            ttk.Label(pr, style="Muted.TLabel", text="le modifiche si salvano subito nel profilo").pack(side="left", padx=6)
            self._loading = False
            nb = ttk.Notebook(self)
            nb.pack(fill="x", padx=12, pady=(4, 0))
            op, tab_r, tab_w, tab_p = (ttk.Frame(nb, padding=8) for _ in range(4))
            nb.add(op, text="File e output")
            nb.add(tab_r, text="Regole del profilo")
            nb.add(tab_w, text="Parole")
            nb.add(tab_p, text="PCAP")
            self.rec = tk.BooleanVar(value=True)
            self.pcap = tk.BooleanVar(value=True)
            self.over = tk.BooleanVar(value=False)
            self.ver = tk.BooleanVar(value=False)
            self.summ = tk.BooleanVar(value=True)
            r1 = ttk.Frame(op)
            r1.pack(fill="x")
            r1b = ttk.Frame(op)
            r1b.pack(fill="x", pady=(4, 0))
            for row, var, txt in ((r1, self.rec, "Includi le sottocartelle"),
                                  (r1, self.pcap, "Includi i pcap/pcapng (report testuale .txt)"),
                                  (r1, self.over, "Sovrascrivi i file già presenti"),
                                  (r1b, self.ver, "Verifica ogni file prodotto (più lento)"),
                                  (r1b, self.summ, "Scrivi il riepilogo (senza dati originali)")):
                cb = ttk.Checkbutton(row, text=txt, variable=var, command=self._rescan_later)
                cb.pack(side="left", padx=(0, 12))
            r2 = ttk.Frame(op)
            r2.pack(fill="x", pady=(6, 0))
            ttk.Label(r2, text="Solo queste estensioni (vuoto = tutti i file di testo):").pack(side="left")
            self.ext_var = tk.StringVar()
            e = ttk.Entry(r2, textvariable=self.ext_var, width=26)
            e.pack(side="left", padx=6)
            e.bind("<KeyRelease>", lambda ev: self._rescan_later())
            ttk.Label(r2, text="es.  .txt .log .csv .sql", style="Muted.TLabel").pack(side="left")
            self._build_rules_tab(tab_r)
            self._build_words_tab(tab_w)
            self._build_pcap_tab(tab_p)
            self._load_profile()
            self.scan_lbl = ttk.Label(self, text="Scegli la cartella da anonimizzare.", style="Muted.TLabel")
            self.scan_lbl.pack(anchor="w", padx=14, pady=(8, 2))
            mid = ttk.Frame(self)
            mid.pack(fill="both", expand=True, padx=12)
            cols = ("tipo", "dim", "stato", "sost", "cov")
            self.tree = ttk.Treeview(mid, columns=cols, show="tree headings", selectmode="browse",
                                     height=4)
            self.tree.heading("#0", text="File")
            for c, t, w in (("tipo", "Tipo", 70), ("dim", "Dimensione", 90), ("stato", "Stato", 230),
                            ("sost", "Sostituzioni", 110), ("cov", "Copertura pcap", 190)):
                self.tree.heading(c, text=t)
                self.tree.column(c, width=w, anchor="w" if c in ("tipo", "stato", "cov") else "e",
                                 stretch=(c == "stato"))
            self.tree.column("#0", width=420, stretch=True)
            ys = ttk.Scrollbar(mid, command=self.tree.yview)
            self.tree.configure(yscrollcommand=ys.set)
            ys.pack(side="right", fill="y")
            self.tree.pack(fill="both", expand=True)
            self.row_info = {}
            self.tree.bind("<<TreeviewSelect>>", lambda e: self._show_detail())
            self.tree.tag_configure("ok", foreground="#1b7f4b")
            self.tree.tag_configure("err", foreground="#c0392b")
            self.tree.tag_configure("skip", foreground="#7f8c9a")
            self.tree.tag_configure("run", background="#fff3c4")
            self.prog = ttk.Progressbar(bot, mode="determinate", maximum=100)
            self.prog.pack(fill="x")
            self.info = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.info, anchor="w").pack(fill="x", pady=(4, 0))
            self.eta = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.eta, anchor="w", style="Muted.TLabel").pack(fill="x")
            self.detail = tk.StringVar(value="Seleziona un file per vedere i dettagli (per i pcap: quanto del file "
                                             "originale è nel report).")
            dl = ttk.Label(bot, textvariable=self.detail, anchor="w", justify="left", wraplength=1000)
            dl.pack(fill="x", pady=(4, 0))
            bot.bind("<Configure>", lambda e: dl.configure(wraplength=max(300, e.width - 30)))
            btns = ttk.Frame(bot)
            btns.pack(fill="x", pady=(6, 0))
            self.go_btn = tip(ttk.Button(btns, text="▶ Avvia", style="Accent.TButton", command=self.start),
                              "Anonimizza tutti i file elencati nella cartella di output.")
            self.go_btn.pack(side="left")
            self.cancel_btn = ttk.Button(btns, text="Annulla", command=self.cancel, state="disabled")
            self.cancel_btn.pack(side="left", padx=6)
            ttk.Separator(btns, orient="vertical").pack(side="left", fill="y", padx=6)
            self.chk_btn = ttk.Menubutton(btns, text="🔍 Controlla i risultati ▾", state="disabled")
            cm = tk.Menu(self.chk_btn, tearoff=0)
            cm.add_command(label="Verifica il file selezionato", command=self.verify_selected)
            cm.add_command(label="Verifica TUTTI i file prodotti (anche i pcap)", command=self.verify_all)
            cm.add_separator()
            cm.add_command(label="Apri il file selezionato", command=self.open_selected)
            self.chk_btn["menu"] = cm
            tip(self.chk_btn, "Cerca dati sensibili rimasti nei file prodotti. Doppio clic su un file = verifica.")
            self.chk_btn.pack(side="left")
            self.open_btn = ttk.Button(btns, text="📂 Apri output", command=self.open_out, state="disabled")
            self.open_btn.pack(side="left", padx=6)
            mb = ttk.Menubutton(btns, text="⋯ Altro ▾")
            om = tk.Menu(mb, tearoff=0)
            om.add_command(label="Sessioni salvate…", command=app.open_sessions)
            om.add_command(label="Ripristina una risposta dell'IA…", command=app.open_restore)
            om.add_separator()
            om.add_checkbutton(label="Salva la sessione al termine", variable=app.sess_auto)
            mb["menu"] = om
            mb.pack(side="left")
            self.tree.bind("<Double-1>", lambda e: self.verify_selected())
            self.protocol("WM_DELETE_WINDOW", self._close)
            self._after = None
            self.bind("<FocusIn>", lambda ev: self._focus_sync(ev))

        # -- profilo: regole, parole e impostazioni PCAP modificabili da qui
        def _pdata(self):
            app = self.app
            return app.current_settings() if self.prof_name == app.active else sanitize_profile(
                app.profiles.get(self.prof_name))

        def _store(self, key, value):
            """Scrive una chiave nel profilo scelto (anche nei widget della finestra principale se e' attivo)."""
            app = self.app
            prof = app.profiles.get(self.prof_name)
            if prof is None:
                return
            prof[key] = value
            if self.prof_name == app.active:
                if key == "options":
                    for k, v in value.items():
                        if k in app.vars and app.vars[k].get() != v:
                            app.vars[k].set(v)
                elif key == "pcap":
                    app.pcap_cfg = dict(value)
            app._write_config()
            app._update_dirty_label()

        def _on_profile(self):
            name = self.prof_var.get()
            if name in self.app.profiles and name != self.prof_name:
                self.prof_name = name
                self._load_profile()

        def _build_rules_tab(self, parent):
            ttk.Label(parent, style="Muted.TLabel", text="Regole di rilevamento per i file di testo del profilo "
                      "(per le regole numeriche/date avanzate usa la finestra principale).").pack(anchor="w")
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], height=120)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            self.opt_vars = {}
            for i, (k, lab, _dv) in enumerate(OPTIONS):
                v = tk.BooleanVar(value=False)
                v.trace_add("write", lambda *_a, k=k: self._opt_changed(k))
                self.opt_vars[k] = v
                ttk.Checkbutton(inner, text=lab, variable=v).grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 16))
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))

        def _opt_changed(self, k):
            if self._loading:
                return
            o = dict(self._pdata()["options"])
            o[k] = self.opt_vars[k].get()
            self._store("options", o)

        def _build_words_tab(self, parent):
            self.list_w = {}
            for col, (kind, title) in enumerate((("custom", "Parole da sostituire SEMPRE  (word: / name: / id: / regex:)"),
                                                 ("ignore", "Valori da NON toccare MAI"))):
                lf = ttk.LabelFrame(parent, text=title, padding=4)
                lf.grid(row=0, column=col, sticky="nsew", padx=(0, 8))
                parent.columnconfigure(col, weight=1)
                t = tk.Text(lf, height=4, width=30, font=self.app._mono(), wrap="none")
                t.pack(fill="both", expand=True)
                t.bind("<KeyRelease>", lambda e, k=kind: self._list_edited(k))
                self.list_w[kind] = t

        def _list_key(self, kind):
            return "ignore_values" if kind == "ignore" else "custom_terms"

        def _list_edited(self, kind):
            if self._loading:
                return
            txt = self.list_w[kind].get("1.0", "end-1c")
            if txt == self._pdata()[self._list_key(kind)]:
                return
            app = self.app
            if self.prof_name == app.active:
                w = app.ignore if kind == "ignore" else app.custom
                w.delete("1.0", "end")
                w.insert("1.0", txt)
                app._commit_lists()
            else:
                self._store(self._list_key(kind), txt)

        def _build_pcap_tab(self, parent):
            self.pc_vars, self.pc_combos = {}, {}
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], height=110)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))
            for i, (k, lab) in enumerate((("engine", "Motore"), ("zeek", "Zeek (analisi aggiuntiva)"),
                                          ("detail", "Livello di dettaglio"), ("time", "Tempi"),
                                          ("unknown", "Contenuti non riconosciuti"))):
                fr = ttk.Frame(inner)
                fr.grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 16), pady=(0, 4))
                ttk.Label(fr, text=lab).pack(anchor="w")
                v = tk.StringVar()
                cb = ttk.Combobox(fr, state="readonly", textvariable=v, width=34,
                                  values=[x[1] for x in PCAP_CHOICES[k]])
                cb.pack(anchor="w")
                cb.bind("<<ComboboxSelected>>", lambda e: self._pcap_changed())
                self.pc_combos[k] = v
            for i, (k, lab) in enumerate(PCAP_FIELD_LABELS):
                v = tk.BooleanVar(value=False)
                v.trace_add("write", lambda *_a: self._pcap_changed())
                self.pc_vars[k] = v
                ttk.Checkbutton(inner, text=lab.strip(), variable=v).grid(row=3 + i // 2, column=i % 2, sticky="w",
                                                                         padx=(0, 16))
            ttk.Button(inner, text="Regole e liste avanzate PCAP…", command=self._open_pcap_win).grid(
                row=3 + (len(PCAP_FIELD_LABELS) + 1) // 2, column=0, sticky="w", pady=6)
            ttk.Label(inner, style="Muted.TLabel", wraplength=420, justify="left", text=(
                "«Molto dettagliato» produce report molto lunghi. Dopo l'elaborazione la colonna «Copertura pcap» "
                "dice quanto del file originale è nel report.")).grid(row=3 + (len(PCAP_FIELD_LABELS) + 1) // 2,
                                                                       column=0, columnspan=2, sticky="w")

        def _open_pcap_win(self):
            self.app.open_pcap()
            w = self.app.pcap_win
            if w is not None:
                w.prof_var.set(self.prof_name)
                w._on_profile()

        def _pcap_changed(self):
            if self._loading:
                return
            c = dict(self._pdata()["pcap"])
            c.update({k: v.get() for k, v in self.pc_vars.items()})
            for k, v in self.pc_combos.items():
                for val, lab in PCAP_CHOICES[k]:
                    if lab == v.get():
                        c[k] = val
            self._store("pcap", sanitize_pcap(c))

        def _load_profile(self):
            d = self._pdata()
            pc = sanitize_pcap(d.get("pcap"))
            self._loading = True
            try:
                for k, v in self.opt_vars.items():
                    v.set(bool(d["options"].get(k, DEFAULT_OPTS.get(k, False))))
                for kind, t in self.list_w.items():
                    t.delete("1.0", "end")
                    t.insert("1.0", d[self._list_key(kind)])
                for k, v in self.pc_vars.items():
                    v.set(pc[k])
                for k, v in self.pc_combos.items():
                    v.set(dict(PCAP_CHOICES[k])[pc[k]])
            finally:
                self._loading = False

        # -- scelta cartelle e scansione
        def pick_src(self):
            d = filedialog.askdirectory(parent=self, title="Cartella da anonimizzare")
            if d:
                self.src_var.set(d)
                if self.auto_dst or not self.dst_var.get():
                    self.dst_var.set(os.path.normpath(d) + "_anonimizzato")
                    self.auto_dst = True
                self._scan()

        def pick_dst(self):
            d = filedialog.askdirectory(parent=self, title="Cartella di output")
            if d:
                self.dst_var.set(d)
                self.auto_dst = False
                self._scan()

        def _focus_sync(self, ev):
            if ev.widget is self:
                self.prof_box.configure(values=list(self.app.profiles))
                if self.prof_name not in self.app.profiles:
                    self.prof_name = self.app.active
                    self.prof_var.set(self.prof_name)
                if not self.running:
                    self._load_profile()

        def _rescan_later(self):
            if self.running:
                return
            if self._after is not None:
                self.after_cancel(self._after)
            self._after = self.after(400, self._scan)

        def _scan(self):
            self._after = None
            src, dst = self.src_var.get().strip(), self.dst_var.get().strip()
            self.tree.delete(*self.tree.get_children())
            self.items = []
            if not src or not os.path.isdir(src):
                self.scan_lbl.configure(text="Scegli la cartella da anonimizzare.")
                return
            self.config(cursor="watch")
            self.update_idletasks()
            try:
                self.items = batch_scan(src, dst or src + "_anonimizzato", self.rec.get(), self.ext_var.get(),
                                        self.pcap.get())
            finally:
                self.config(cursor="")
            self.rows = {}
            for i, it in enumerate(self.items):
                kind = {"text": "testo", "pcap": "pcap", "binary": "binario"}[it.kind]
                self.rows[i] = self.tree.insert("", "end", text=it.rel,
                                                values=(kind, fmt_size(it.size),
                                                        "da saltare (binario)" if it.kind == "binary" else "in attesa",
                                                        "", ""), tags=("skip",) if it.kind == "binary" else ())
            todo = [it for it in self.items if it.kind != "binary"]
            nb = len(self.items) - len(todo)
            tot = sum(it.size for it in todo)
            self.scan_lbl.configure(text=f"{len(todo)} file da elaborare ({fmt_size(tot)})"
                                    + (f" · {nb} binari saltati" if nb else "")
                                    + (f" · {sum(1 for it in todo if it.kind == 'pcap')} pcap" if any(
                                        it.kind == "pcap" for it in todo) else ""))

        # -- esecuzione
        def _params(self):
            d = self._pdata()
            opts = dict(d["options"])
            opts["num"] = dict(d["number_options"])
            return opts, d["custom_terms"], d["ignore_values"], d["pcap"]

        def start(self):
            app = self.app
            src, dst = self.src_var.get().strip(), self.dst_var.get().strip()
            if self.running:
                return
            if app.busy:
                self.info.set("Un'altra elaborazione è in corso nella finestra principale.")
                return
            if not src or not os.path.isdir(src):
                messagebox.showerror("Cartella", "Scegli una cartella di origine valida.", parent=self)
                return
            if not dst:
                messagebox.showerror("Cartella", "Scegli la cartella di output.", parent=self)
                return
            a, b = os.path.abspath(src), os.path.abspath(dst)
            if a == b:
                messagebox.showerror("Cartella", "L'output deve essere diverso dalla cartella di origine.",
                                     parent=self)
                return
            self._scan()
            todo = [it for it in self.items if it.kind != "binary"]
            if not todo:
                messagebox.showinfo("Cartella", "Nessun file da elaborare.", parent=self)
                return
            opts, custom, ignore, pcap_cfg = self._params()
            reset = not app.persist.get()
            if not app.ensure_session_password(self):
                self.info.set("Annullato: serve la password per cifrare la sessione (o disattiva la cifratura).")
                return
            exe = find_tshark(app.tshark_path)
            self.cancel_ev, self.q = threading.Event(), queue.Queue()
            self.running, app.busy = True, True
            self.go_btn.configure(state="disabled")
            self.cancel_btn.configure(state="normal")
            self.open_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            self.verify_res = {}
            self.t0 = time.time()
            self.total = sum(max(1, it.size) for it in todo)
            self.meter = EtaMeter(self.total)
            self.todo_idx = {id(it): k for k, it in enumerate(self.items)}
            self.results, self.skipped_bin = [], [it for it in self.items if it.kind == "binary"]
            self.row_info.clear()
            ev, q, engine, items, over, ver = self.cancel_ev, self.q, app.engine, self.items, self.over.get(), self.ver.get()

            def work():
                try:
                    res = batch_run(engine, items, dst, opts, custom, ignore, reset, pcap_cfg, exe, over, ver, ev,
                                    lambda *a: q.put(a))
                    q.put(("finished", res, None))
                except BaseException as e:           # incluso Cancelled
                    q.put(("finished", None, e))
            threading.Thread(target=work, daemon=True).start()
            self._poll()

        def cancel(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
                self.info.set("Annullamento in corso…")

        def _poll(self):
            last_bytes, fin = None, None
            try:
                while True:
                    m = self.q.get_nowait()
                    if m[0] == "bytes":
                        last_bytes = m
                    elif m[0] == "file":
                        _, i, it = m
                        self.cur = it
                        k = self.items.index(it)
                        self.tree.item(self.rows[k], tags=("run",))
                        self.tree.set(self.rows[k], "stato", "in corso…")
                        self.tree.see(self.rows[k])
                        self.info.set(f"File {i + 1} di {self.nfiles()}: {it.rel}")
                    elif m[0] == "end":
                        _, i, status, inf = m
                        k = self.items.index(self.cur)
                        n = sum(inf["counts"].values())
                        txt = {"ok": "completato", "saltato": "saltato", "errore": "ERRORE", "annullato": "annullato"}[status]
                        if inf.get("note"):
                            txt += f" ({inf['note']})"[:120]
                        if inf.get("suspects"):
                            txt += f" · {inf['suspects']} sospetti"
                        self.tree.item(self.rows[k], tags=({"ok": "ok", "errore": "err"}.get(status, "skip"),))
                        self.tree.set(self.rows[k], "stato", txt)
                        self.tree.set(self.rows[k], "sost", f"{n:,}" if status == "ok" else "")
                        if inf.get("cov"):
                            self.tree.set(self.rows[k], "cov", inf["cov"])
                        self.row_info[self.rows[k]] = inf
                        self.results.append((self.cur, status, inf))
                    elif m[0] == "finished":
                        fin = m
            except queue.Empty:
                pass
            if last_bytes is not None:
                _, done, total = last_bytes
                self.prog.configure(value=100.0 * done / max(1, total))
                el, eta, rate = self.meter.update(done)
                self.eta.set(f"Trascorso {fmt_dur(el)}  ·  residuo ~{fmt_dur(eta) if eta is not None else 'calcolo…'}"
                             f"  ·  {fmt_size(rate)}/s  ·  {100.0 * done / max(1, total):.0f}%")
            if fin is None:
                self.after(150, self._poll)
                return
            self._finish(fin[1], fin[2])

        def _show_detail(self):
            sel = self.tree.selection()
            if not sel:
                return
            inf = self.row_info.get(sel[0])
            if not inf:
                self.detail.set("Nessun dettaglio ancora per questo file.")
                return
            if inf.get("cov_lines"):
                pk, by, out = inf["cov_size"]
                self.detail.set(f"Capture: {pk:,} pacchetti, {fmt_size(by)}  →  report {fmt_size(out)}.  Copertura: "
                                + " · ".join(inf["cov_lines"]) + (f"  [{inf['note']}]" if inf.get("note") else ""))
            else:
                self.detail.set(f"{sum(inf['counts'].values()):,} sostituzioni" + (f"  [{inf['note']}]"
                                                                                   if inf.get("note") else ""))

        def nfiles(self):
            return sum(1 for it in self.items if it.kind != "binary")

        # -- verifica / revisione dei file prodotti (testi e report pcap)
        @property
        def active(self):
            return self.prof_name

        def add_to_list(self, kind, values, quiet=False, raw=False):
            """Usata da VerifyDialog: aggiunge alle liste del profilo scelto in questa finestra."""
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                return 0
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._pdata()[key], lines)
            if added:
                self._store(key, txt)
                self._load_profile()
            return added

        def _out_of(self, iid):
            inf = self.row_info.get(iid) or {}
            out = inf.get("out")
            if inf and out and os.path.exists(out) and inf.get("counts") is not None and \
                    any(r[1] == "ok" and r[2] is inf for r in getattr(self, "results", [])):
                return out
            return None

        def verify_selected(self):
            if self.running:
                return
            sel = self.tree.selection()
            if not sel:
                self.info.set("Seleziona nell'elenco un file gia' elaborato.")
                return
            out = self._out_of(sel[0])
            if not out:
                self.info.set("Questo file non e' stato prodotto (saltato, errore o non ancora elaborato).")
                return
            cached = self.verify_res.get(sel[0]) if hasattr(self, "verify_res") else None
            if cached is not None:
                self._show_findings(sel[0], cached)
                return
            self._run_verify([sel[0]], open_after=sel[0])

        def verify_all(self):
            if self.running:
                return
            ids = [i for i in self.tree.get_children() if self._out_of(i)]
            if not ids:
                self.info.set("Nessun file prodotto da verificare: avvia prima l'anonimizzazione.")
                return
            self._run_verify(ids)

        def open_selected(self):
            sel = self.tree.selection()
            out = self._out_of(sel[0]) if sel else None
            if out:
                self._os_open(out)

        def _run_verify(self, ids, open_after=None):
            opts, custom, ignore, _ = self._params()
            if not hasattr(self, "verify_res"):
                self.verify_res = {}
            self.running = True
            self.go_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            q, ev, engine = queue.Queue(), threading.Event(), self.app.engine
            self.cancel_ev = ev
            self.cancel_btn.configure(state="normal")
            work = [(i, self._out_of(i)) for i in ids]

            def run():
                try:
                    for k, (iid, path) in enumerate(work):
                        q.put(("start", k, iid))
                        r = engine.verify(open_text_source(path)[0], opts, custom, ignore, cancel=ev)
                        q.put(("res", iid, r))
                    q.put(("done", None, None))
                except BaseException as e:
                    q.put(("done", e, None))
            threading.Thread(target=run, daemon=True).start()
            total = len(work)

            def poll():
                fin = None
                try:
                    while True:
                        m = q.get_nowait()
                        if m[0] == "start":
                            self.info.set(f"Verifico il file {m[1] + 1} di {total}: {self.tree.item(m[2], 'text')}…")
                            self.prog.configure(value=100.0 * m[1] / max(1, total))
                        elif m[0] == "res":
                            self.verify_res[m[1]] = m[2]
                            n = len(m[2][0])
                            base = self.tree.set(m[1], "stato").split(" · verifica")[0]
                            self.tree.set(m[1], "stato", base + (f" · verifica: {n} sospetti" if n else " · verifica: pulito"))
                            self.tree.item(m[1], tags=("err",) if n else ("ok",))
                        elif m[0] == "done":
                            fin = m
                except queue.Empty:
                    pass
                if fin is None:
                    self.after(150, poll)
                    return
                self.running = False
                self.go_btn.configure(state="normal")
                self.chk_btn.configure(state="normal")
                self.cancel_btn.configure(state="disabled")
                self.prog.configure(value=100)
                if isinstance(fin[1], Cancelled):
                    self.info.set("Verifica annullata.")
                    return
                if fin[1] is not None:
                    self.info.set(f"Verifica non riuscita: {type(fin[1]).__name__}: {fin[1]}")
                    return
                bad = [i for i in ids if i in self.verify_res and self.verify_res[i][0]]
                self.info.set(f"Verifica: {len(bad)} file su {total} con elementi sospetti — doppio clic su un file "
                              "per rivederli." if bad else f"✔ Verifica: nessun dato sospetto in {total} file.")
                if open_after and open_after in self.verify_res and self.verify_res[open_after][0]:
                    self._show_findings(open_after, self.verify_res[open_after])
            self.after(100, poll)

        def _show_findings(self, iid, res):
            findings, trunc, notes = res
            name = self.tree.item(iid, "text")
            if not findings:
                self.info.set(f"✔ {name}: nessun dato sospetto.")
                return
            dlg = VerifyDialog(self, findings, trunc, notes, False, "",
                               head=f"⚠ {len(findings)}{'+' if trunc else ''} elementi sospetti in «{name}»",
                               intro="Seleziona le righe e scegli cosa fare: le liste del profilo scelto in questa finestra "
                                     "vengono aggiornate. Poi «Rianonimizza» rifa' solo questo file.")
            self.wait_window(dlg)
            if dlg.result == "rerun":
                self._rerun_item(iid)

        def _rerun_item(self, iid):
            """Rianonimizza SOLO il file scelto (sovrascrivendo l'output) con le liste aggiornate, poi lo riverifica."""
            k = next((i for i, v in self.rows.items() if v == iid), None)
            if k is None or self.running:
                return
            it = self.items[k]
            opts, custom, ignore, pcap_cfg = self._params()
            exe = find_tshark(self.app.tshark_path)
            q, ev, engine, dst = queue.Queue(), threading.Event(), self.app.engine, self.dst_var.get().strip()
            self.running, self.cancel_ev = True, ev
            self.go_btn.configure(state="disabled")
            self.chk_btn.configure(state="disabled")
            self.cancel_btn.configure(state="normal")
            self.info.set(f"Rianonimizzo «{it.rel}»…")
            self.verify_res.pop(iid, None)

            def run():
                try:
                    res = batch_run(engine, [it], dst, opts, custom, ignore, False, pcap_cfg, exe, True, False, ev,
                                    lambda *a: None)
                    q.put((res, None))
                except BaseException as e:
                    q.put((None, e))
            threading.Thread(target=run, daemon=True).start()

            def poll():
                try:
                    res, err = q.get_nowait()
                except queue.Empty:
                    self.after(200, poll)
                    return
                self.running = False
                self.go_btn.configure(state="normal")
                self.chk_btn.configure(state="normal")
                self.cancel_btn.configure(state="disabled")
                if err is not None or not res:
                    self.info.set(f"Rianonimizzazione non riuscita: {err}")
                    return
                _it, status, inf = res[0]
                self.row_info[iid] = inf
                self.results = [r for r in self.results if r[0] is not it] + [(it, status, inf)]
                self.tree.set(iid, "stato", "completato (rianonimizzato)" if status == "ok" else status)
                self.tree.set(iid, "sost", f"{sum(inf['counts'].values()):,}" if status == "ok" else "")
                self.verify_selected_after = iid
                self.tree.selection_set(iid)
                self._run_verify([iid], open_after=iid)
            self.after(200, poll)

        def _finish(self, res, err):
            app = self.app
            app.busy = False
            self.running = False
            self.go_btn.configure(state="normal")
            self.cancel_btn.configure(state="disabled")
            self.open_btn.configure(state="normal")
            self.chk_btn.configure(state="normal")
            self.verify_res = {}
            elapsed = time.time() - self.t0
            results = res if res is not None else self.results
            done_ok = sum(1 for _, st, _ in results if st == "ok")
            errs = sum(1 for _, st, _ in results if st == "errore")
            if isinstance(err, Cancelled):
                self.info.set(f"Annullato: {done_ok} file completati prima dell'interruzione.")
            elif err is not None:
                self.info.set(f"Errore: {type(err).__name__}: {err}")
                messagebox.showerror("Errore", f"{type(err).__name__}: {err}", parent=self)
            else:
                self.prog.configure(value=100)
                self.info.set(f"Completato: {done_ok} file anonimizzati" + (f", {errs} con errore" if errs else "")
                              + f" in {fmt_dur(elapsed)}.")
            self.eta.set(f"Output: {self.dst_var.get()}")
            if self.summ.get() and results:
                try:
                    os.makedirs(self.dst_var.get(), exist_ok=True)
                    with open(os.path.join(self.dst_var.get(), BATCH_SUMMARY), "w", encoding="utf-8") as fh:
                        fh.write(batch_summary_text(results, self.skipped_bin, elapsed, self.src_var.get(),
                                                    self.dst_var.get()))
                except OSError:
                    pass
            app._refresh_map()
            msg = ""
            if done_ok:
                msg = app.autosave_session("cartella", os.path.basename(self.src_var.get().rstrip("/\\")),
                                           self.dst_var.get() if os.path.isdir(self.dst_var.get()) else None)
            app.status.set("Cartella elaborata. " + (msg or "La mappatura e' in memoria: apri «Sessioni» per salvarla."))
            if msg:
                self.eta.set(f"Output: {self.dst_var.get()}  ·  {msg}")

        def open_out(self):
            self._os_open(self.dst_var.get())

        def _os_open(self, d):
            try:
                if sys.platform.startswith("win"):
                    os.startfile(d)
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", d])
                else:
                    subprocess.Popen(["xdg-open", d])
            except OSError:
                pass

        def _close(self):
            if self.running and not messagebox.askyesno("Cartella", "Elaborazione in corso: annullare e chiudere?",
                                                        parent=self):
                return
            if self.running:
                self.cancel()
            self.app.batch_win = None
            self.destroy()
