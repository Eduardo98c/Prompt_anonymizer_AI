# -*- coding: utf-8 -*-
"""GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import os
import sys
from .batch import fmt_size
from .compat import filedialog, messagebox, tk, ttk
from .config import sanitize_profile
from .constants import GROUP, GROUP_COLOR, OPTIONS, THEME
from .pcap_defs import PCAP_AUTO_PKTS, PCAP_CHOICES, PCAP_COVERED, PCAP_FIELD_LABELS, PCAP_RISKY, PcapError, pcap_rules, sanitize_pcap
from .pcap_report import coverage_lines, coverage_state
from .pcap_run import pcap_key, pcap_load, pcap_render
from .pcap_tshark import find_tshark
from .terms import format_terms, merge_lines
from .textio import Cancelled, text_blocks
if tk is not None:
    from .gui_theme import gradient_strip

if tk is not None:

    class PcapWindow(tk.Toplevel):
        """Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato."""
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("PCAP → testo anonimizzato per l'AI")
            self.geometry("1180x760")
            self.configure(bg=THEME["bg"])
            self.path = None
            self.result = None
            self.loaded = None          # pcap gia' letto (cache): cambiare le spunte non lo rilegge
            self.starts = [[0], [0]]
            self._after = None
            self._loading = False
            self.prof_name = app.active
            self.vars, self.rule_vars = {}, {}
            pc = self._pcfg()
            gradient_strip(self, 4).pack(fill="x")
            bar = ttk.Frame(self, padding=(10, 8))
            bar.pack(fill="x")
            ttk.Button(bar, text="📂 Apri pcap/pcapng…", style="Accent.TButton", command=self.open_pcap).pack(side="left")
            ttk.Button(bar, text="↻ Rigenera", command=lambda: self.regenerate()).pack(side="left", padx=6)
            ttk.Button(bar, text="Copia", command=self.copy).pack(side="left")
            ttk.Button(bar, text="Salva…", command=self.save).pack(side="left", padx=6)
            ttk.Button(bar, text="✔ Verifica", command=self.verify).pack(side="left")
            self.file_lbl = ttk.Label(bar, text="(nessun file)", style="Muted.TLabel")
            self.file_lbl.pack(side="left", padx=10)
            body = ttk.PanedWindow(self, orient="horizontal")
            body.pack(fill="both", expand=True, padx=8, pady=(0, 4))
            left = ttk.Frame(body, width=360)
            body.add(left, weight=0)
            pf = ttk.LabelFrame(left, text="Profilo di regole", padding=6)
            pf.pack(fill="x", pady=(0, 6))
            self.prof_var = tk.StringVar(value=self.prof_name)
            self.prof_box = ttk.Combobox(pf, state="readonly", textvariable=self.prof_var, values=list(app.profiles))
            self.prof_box.pack(fill="x")
            self.prof_box.bind("<<ComboboxSelected>>", lambda e: self._on_profile())
            ttk.Label(pf, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Regole, parole e impostazioni PCAP di questo profilo. Non cambia il profilo della finestra "
                "principale.")).pack(anchor="w")
            nb = ttk.Notebook(left)
            nb.pack(fill="both", expand=True)
            tab1, tab_r, tab2, tab_c, tab3 = (ttk.Frame(nb, padding=4) for _ in range(5))
            nb.add(tab1, text="Campi")
            nb.add(tab_r, text="Regole")
            nb.add(tab2, text="Parole")
            nb.add(tab_c, text="Copertura")
            nb.add(tab3, text="tshark")
            self.cov_text = tk.Text(tab_c, wrap="word", height=18, width=38, font=app._mono(), bg=THEME["card"],
                                    fg=THEME["fg"], relief="flat", borderwidth=0, state="disabled")
            self.cov_text.pack(fill="both", expand=True)
            self._show_cov(None)
            lf = ttk.LabelFrame(tab1, text="Cosa anonimizzare", padding=8)
            lf.pack(fill="x")
            for k, lab in PCAP_FIELD_LABELS:
                v = tk.BooleanVar(value=pc[k])
                v.trace_add("write", lambda *_: self._push())
                self.vars[k] = v
                ttk.Checkbutton(lf, text=lab, variable=v).pack(anchor="w")
            self._build_rules(tab_r, pc)
            of = ttk.LabelFrame(tab1, text="Report", padding=8)
            of.pack(fill="x", pady=6)
            self.combos = {}
            for k, lab in (("engine", "Motore"), ("detail", "Livello di dettaglio"),
                           ("time", "Tempi"), ("unknown", "Contenuti non riconosciuti")):
                ttk.Label(of, text=lab).pack(anchor="w")
                v = tk.StringVar(value=dict(PCAP_CHOICES[k])[pc[k]])
                cb = ttk.Combobox(of, state="readonly", textvariable=v, width=34,
                                  values=[x[1] for x in PCAP_CHOICES[k]])
                cb.pack(fill="x", pady=(0, 4))
                cb.bind("<<ComboboxSelected>>", lambda e: self._push())
                self.combos[k] = v
            self._build_lists(tab2)
            tf = ttk.LabelFrame(tab3, text="tshark (Wireshark)", padding=8)
            tf.pack(fill="x")
            self.ts_var = tk.StringVar(value=app.tshark_path)
            ttk.Entry(tf, textvariable=self.ts_var).pack(fill="x")
            r = ttk.Frame(tf)
            r.pack(fill="x", pady=3)
            ttk.Button(r, text="Sfoglia…", command=self.browse_ts).pack(side="left")
            ttk.Button(r, text="Rileva", command=self.detect_ts).pack(side="left", padx=4)
            self.ts_lbl = ttk.Label(tf, text="", style="Muted.TLabel", wraplength=320, justify="left")
            self.ts_lbl.pack(anchor="w")
            self.ts_var.trace_add("write", lambda *_: self._ts_changed())
            self._ts_changed()
            ttk.Label(tab3, style="Muted.TLabel", wraplength=340, justify="left", text=(
                "Il pcap non viene modificato né riscritto: si ottiene un report testuale (riepilogo, flussi, DNS, "
                "HTTP, TLS, altri protocolli, anteprime, anomalie, pacchetti) con dati falsi coerenti con il resto "
                "del programma. La mappatura e' condivisa: «Salva sessione» nella finestra principale permette "
                "di ripristinare le risposte dell'AI.")).pack(anchor="w", pady=6)
            right = ttk.Frame(body)
            body.add(right, weight=1)
            ys = ttk.Scrollbar(right, command=self._yview)
            ys.pack(side="right", fill="y")
            panes = ttk.PanedWindow(right, orient="horizontal")
            panes.pack(fill="both", expand=True)
            self.texts = []
            for title in ("ORIGINALE (non inviare all'AI)", "ANONIMIZZATO (da inviare)"):
                fr = ttk.Frame(panes)
                panes.add(fr, weight=1)
                ttk.Label(fr, text=title, style="Muted.TLabel").pack(anchor="w")
                t = tk.Text(fr, wrap="none", undo=False, font=app._mono(), bg=THEME["card"],
                            fg=THEME["fg"], relief="flat", borderwidth=0, width=40)
                xs = ttk.Scrollbar(fr, orient="horizontal", command=t.xview)
                t.configure(xscrollcommand=xs.set, yscrollcommand=lambda a, b, ys=ys: ys.set(a, b))
                xs.pack(side="bottom", fill="x")
                t.pack(fill="both", expand=True)
                for g, c in GROUP_COLOR.items():
                    t.tag_configure(g, background=c, foreground="black")
                t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                                relief="solid", borderwidth=2)
                t.bind("<MouseWheel>", self._wheel)
                t.bind("<Button-4>", self._wheel)
                t.bind("<Button-5>", self._wheel)
                t.bind("<ButtonRelease-1>", lambda e, i=len(self.texts): self._click(i))
                for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                    t.bind(ev, lambda e, i=len(self.texts): self._popup(i, e))
                self.texts.append(t)
            self.orig, self.out = self.texts
            self.status = tk.StringVar(value="Scegli un file .pcap o .pcapng.")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(fill="x", padx=10, pady=4)

        # -- profilo scelto in questa finestra
        def _prof_data(self):
            """Impostazioni del profilo scelto (per quello attivo: i valori correnti dei widget)."""
            app = self.app
            if self.prof_name == app.active:
                return app.current_settings()
            return sanitize_profile(app.profiles.get(self.prof_name))

        def _pcfg(self):
            return sanitize_pcap(self._prof_data().get("pcap"))

        def _store(self, key, value):
            """Scrive una chiave del profilo scelto e salva la configurazione."""
            app = self.app
            prof = app.profiles.get(self.prof_name)
            if prof is None:
                return
            prof[key] = value
            if self.prof_name == app.active and key == "pcap":
                app.pcap_cfg = dict(value)
            app._write_config()
            app._update_dirty_label()

        def _params(self):
            d = self._prof_data()
            opts = dict(d["options"])
            opts["num"] = dict(d["number_options"])
            return opts, d["custom_terms"], d["ignore_values"], not self.app.persist.get()

        def _on_profile(self):
            name = self.prof_var.get()
            if name in self.app.profiles and name != self.prof_name:
                self.prof_name = name
                self._load_profile()

        def refresh_profiles(self):
            self.prof_box.configure(values=list(self.app.profiles))
            if self.prof_name not in self.app.profiles:
                self.prof_name = self.app.active
                self.prof_var.set(self.prof_name)
                self._load_profile()

        def _load_profile(self):
            """Porta nei widget le impostazioni del profilo scelto (spunte, regole, liste)."""
            pc = self._pcfg()
            self._loading = True
            try:
                for k, v in self.vars.items():
                    v.set(pc[k])
                for k, v in self.combos.items():
                    v.set(dict(PCAP_CHOICES[k])[pc[k]])
                dflt = pcap_rules({}, self._prof_data()["options"])
                eff = pcap_rules(pc, self._prof_data()["options"])
                for k, v in self.rule_vars.items():
                    v.set(eff.get(k, dflt.get(k, False)))
                d = self._prof_data()
                for kind, key in (("custom", "custom_terms"), ("ignore", "ignore_values")):
                    t = self.list_w[kind]
                    t.delete("1.0", "end")
                    t.insert("1.0", d[key])
            finally:
                self._loading = False
            self._schedule()

        def _build_rules(self, parent, pc):
            ttk.Label(parent, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Le altre regole di rilevamento del testo (nomi, email, SQL, IBAN…): possono comparire nei "
                "contenuti dei pacchetti. Quelle in rosso di default sono spente perché rovinerebbero la "
                "struttura (numeri, orari, codici).")).pack(anchor="w")
            wrap = ttk.Frame(parent)
            wrap.pack(fill="both", expand=True, pady=4)
            cv = tk.Canvas(wrap, highlightthickness=0, bd=0, bg=THEME["bg"], width=320)
            sb = ttk.Scrollbar(wrap, command=cv.yview)
            cv.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            cv.pack(side="left", fill="both", expand=True)
            inner = ttk.Frame(cv)
            cv.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
            eff = pcap_rules(pc, self._prof_data()["options"])
            for k, lab, _dv in OPTIONS:
                if k in PCAP_COVERED:
                    continue
                v = tk.BooleanVar(value=eff[k])
                v.trace_add("write", lambda *_: self._push())
                self.rule_vars[k] = v
                ttk.Checkbutton(inner, text=lab + ("  ⚠" if k in PCAP_RISKY else ""), variable=v).pack(anchor="w")
            for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                cv.bind(ev, lambda e: cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0)
                                                     else 1, "units"))

        # -- liste «sempre / mai» del profilo scelto
        def _build_lists(self, parent):
            app = self.app
            self.list_w = {}
            d = self._prof_data()
            for kind, key, title, hint in (
                    ("custom", "custom_terms", "Parole da sostituire SEMPRE",
                     "una per riga · «word:», «name:», «regex:» come nella finestra principale"),
                    ("ignore", "ignore_values", "Valori da NON toccare MAI",
                     "uno per riga (es. un host o un IP di test)")):
                lf = ttk.LabelFrame(parent, text=title, padding=6)
                lf.pack(fill="both", expand=True, pady=(0, 6))
                ttk.Label(lf, text=hint, style="Muted.TLabel", wraplength=320, justify="left").pack(anchor="w")
                t = tk.Text(lf, height=7, width=34, font=app._mono(), wrap="none")
                t.insert("1.0", d[key])
                t.pack(fill="both", expand=True)
                t.bind("<KeyRelease>", lambda e, k=kind: self._list_edited(k))
                self.list_w[kind] = t
            ttk.Label(parent, style="Muted.TLabel", wraplength=330, justify="left", text=(
                "Liste del profilo scelto qui sopra. Tasto destro su un dato evidenziato nei pannelli per "
                "aggiungerlo.")).pack(anchor="w")
            self.bind("<FocusIn>", lambda e: self._focus_sync(e), add="+")

        def _focus_sync(self, e):
            if e.widget is self:
                self.refresh_profiles()

        def _set_list(self, kind, txt):
            app = self.app
            if self.prof_name == app.active:
                w = app.ignore if kind == "ignore" else app.custom
                if w.get("1.0", "end-1c") != txt:
                    w.delete("1.0", "end")
                    w.insert("1.0", txt)
                app._commit_lists()
            else:
                self._store("ignore_values" if kind == "ignore" else "custom_terms", txt)

        def _list_edited(self, kind):
            txt = self.list_w[kind].get("1.0", "end-1c")
            cur = self._prof_data()["ignore_values" if kind == "ignore" else "custom_terms"]
            if txt != cur:
                self._set_list(kind, txt)
                self._schedule()

        def _schedule(self):
            if self.loaded is not None:
                if self._after is not None:
                    self.after_cancel(self._after)
                self._after = self.after(600, self._auto)

        def _show_cov(self, res):
            """Scheda «Copertura»: quanto della cattura e' finito nel report."""
            t = self.cov_text
            t.configure(state="normal")
            t.delete("1.0", "end")
            if res is None:
                t.insert("1.0", "Apri un pcap: qui vedi quante informazioni del file originale sono nel report "
                                "(pacchetti, flussi, DNS, HTTP, TLS…).")
            else:
                an = res.analyzer
                L = [f"Cattura: {an.pkts:,} pacchetti, {fmt_size(an.bytes)} sul filo",
                     f"Report: {fmt_size(len(res.text.encode('utf-8')))} di testo", ""]
                for lab, a, b, pc in coverage_lines(res.coverage):
                    bar = "█" * int(round(pc / 10)) + "░" * (10 - int(round(pc / 10)))
                    L.append(f"{lab}\n  {bar} {a:,} / {b:,} ({pc:.0f}%)")
                state, part = coverage_state(res.coverage)
                L += ["", "Lettura: " + ("COMPLETA. Ogni flusso ed evento decodificato è nel report; l'elenco dei "
                                         "pacchetti è solo un campione (tutti i pacchetti sono però contati nei "
                                         "flussi)." if state == "completa" else
                                         "PARZIALE (" + ", ".join(f"{n} {pc:.0f}%" for n, pc in part) +
                                         "). Alza il livello di dettaglio per includere di più."),
                      "", "Non incluso: contenuto cifrato (TLS), byte grezzi oltre le anteprime, dettagli dei singoli "
                          "pacchetti fuori dal campione."]
                if an.flows_dropped:
                    L.append(f"Flussi non tracciati (limite): {an.flows_dropped:,} pacchetti.")
                bad = an.anom.get("Packets that could not be decoded")
                if bad:
                    L.append(f"Pacchetti illeggibili saltati: {bad:,}.")
                t.insert("1.0", "\n".join(L))
            t.configure(state="disabled")

        # -- due pannelli sincronizzati
        def _yview(self, *a):
            for t in self.texts:
                t.yview(*a)

        def _wheel(self, e):
            d = -1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 1
            self._yview("scroll", 3 * d, "units")
            return "break"

        def _word_at(self, i, e):
            """Valore ORIGINALE sotto il cursore (dal pannello sinistro o da quello anonimizzato)."""
            res = self.result
            t = self.texts[i]
            ln, col = (int(x) for x in t.index(f"@{e.x},{e.y}").split("."))
            off = self.starts[i][min(ln, len(self.starts[i])) - 1] + col
            if res is None or not res.items:
                return None
            if i == 0:
                k = bisect.bisect_right(self.ins, off) - 1
                it = res.items[k] if k >= 0 else None
                ok = it is not None and it.start <= off < max(it.end, it.start + 1)
            else:
                k = bisect.bisect_right(self.outs, off) - 1
                it = res.items[self.by_out[k]] if k >= 0 else None
                ok = it is not None and it.out_start <= off < max(it.out_end, it.out_start + 1)
            return it.orig if ok else None

        def _popup(self, i, e):
            val = self._word_at(i, e)
            m = tk.Menu(self, tearoff=0)
            short = (val if val and len(val) <= 40 else (val[:37] + "…" if val else None))
            for kind, lab in (("ignore", "🛡 Non sostituire mai"), ("custom", "➕ Sostituisci sempre")):
                m.add_command(label=f"{lab} «{short}»" if short else lab + " questo",
                              state="normal" if val else "disabled",
                              command=lambda k=kind, v=val: self._add(k, v))
            try:
                m.tk_popup(e.x_root, e.y_root)
            finally:
                m.grab_release()
            return "break"

        def _add(self, kind, val):
            vals = [v.strip() for v in [val] if v and v.strip() and "\n" not in v]
            if not vals:
                return
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if kind == "ignore" else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._prof_data()[key], lines)
            if added:
                self._set_list(kind, txt)
                t = self.list_w[kind]
                t.delete("1.0", "end")
                t.insert("1.0", txt)
                self._schedule()
            self.status.set((f"Aggiunto a «{'Non toccare mai' if kind == 'ignore' else 'Sostituisci sempre'}» "
                             f"del profilo «{self.prof_name}»") if added else "Gia' presente nella lista")

        def _click(self, i):
            """Clic su una riga: evidenzia la riga corrispondente nell'altro pannello."""
            src, dst = self.texts[i], self.texts[1 - i]
            try:
                ln, col = (int(x) for x in src.index("insert").split("."))
            except tk.TclError:
                return
            res = self.result
            if res is not None and res.items:
                off = self.starts[i][min(ln, len(self.starts[i])) - 1] + col
                if i == 0:
                    k = bisect.bisect_right(self.ins, off) - 1
                    it = res.items[k] if k >= 0 else None
                    hit = it is not None and it.start <= off < max(it.end, it.start + 1)
                else:
                    k = bisect.bisect_right(self.outs, off) - 1
                    it = res.items[self.by_out[k]] if k >= 0 else None
                    hit = it is not None and it.out_start <= off < max(it.out_end, it.out_start + 1)
                if hit:
                    a = self.app
                    for t in self.texts:
                        t.tag_remove("focus", "1.0", "end")
                    p0 = a._tk_index(self.starts[0], it.start), a._tk_index(self.starts[0], it.end)
                    p1 = a._tk_index(self.starts[1], it.out_start), a._tk_index(self.starts[1], it.out_end)
                    self.orig.tag_add("focus", *p0)
                    self.out.tag_add("focus", *p1)
                    self.orig.see(p0[0])
                    self.out.see(p1[0])
                    return
            for t in self.texts:
                t.tag_remove("focus", "1.0", "end")
            for t in self.texts:
                t.tag_add("focus", f"{ln}.0", f"{ln}.end")
            dst.see(f"{ln}.0")

        # -- impostazioni
        def _cfg(self):
            c = {k: v.get() for k, v in self.vars.items()}
            for k, v in self.combos.items():
                for val, lab in PCAP_CHOICES[k]:
                    if lab == v.get():
                        c[k] = val
            dflt = pcap_rules({}, self._prof_data()["options"])
            c["rules"] = {k: v.get() for k, v in self.rule_vars.items() if v.get() != dflt.get(k)}
            return sanitize_pcap(c)

        def _push(self):
            if self._loading:
                return
            self._store("pcap", self._cfg())
            if self.loaded is not None:          # ricalcolo dal testo gia' letto, senza toccare il file
                if self._after is not None:
                    self.after_cancel(self._after)
                self._after = self.after(250, self._auto)

        def _auto(self):
            self._after = None
            if self.app.busy:
                self._after = self.after(400, self._auto)
                return
            if self._small():
                self.regenerate()
            else:
                self.status.set("Impostazioni cambiate: premi «Rigenera» (file grande).")

        def _small(self):
            return self.loaded is not None and self.loaded.an.pkts <= PCAP_AUTO_PKTS

        def _ts_changed(self):
            self.app.tshark_path = self.ts_var.get().strip()
            exe = find_tshark(self.app.tshark_path)
            self.ts_lbl.configure(text=(f"Trovato: {exe}" if exe else
                                        "Non trovato: uso il lettore interno (funziona lo stesso, con meno dettagli)."))

        def browse_ts(self):
            p = filedialog.askopenfilename(title="Percorso di tshark", parent=self)
            if p:
                self.ts_var.set(p)

        def detect_ts(self):
            self.ts_var.set("")
            self._ts_changed()

        # -- azioni
        def open_pcap(self):
            p = filedialog.askopenfilename(
                parent=self, title="Apri cattura",
                filetypes=[("Catture", "*.pcap *.pcapng *.cap"), ("Tutti i file", "*.*")])
            if p:
                self.path = p
                self.file_lbl.configure(text=os.path.basename(p))
                self.regenerate()

        def regenerate(self, reload=False):
            app = self.app
            if not self.path:
                self.open_pcap()
                return
            if app.busy:
                self.status.set("Un'altra elaborazione e' in corso.")
                return
            cfg, path = self._cfg(), self.path
            opts, custom, ignore, reset = self._params()
            exe = find_tshark(app.tshark_path)
            engine = app.engine
            cached = (not reload and self.loaded is not None and self.loaded.key == pcap_key(path, cfg, exe))
            if reset and not cached:
                engine.reset()
            if cached and self._small():          # pcap medio-piccolo: rigenero subito dal testo letto
                try:
                    res = pcap_render(engine, self.loaded, path, cfg, opts, custom, ignore)
                except Exception as e:
                    self._done(None, e)
                    return
                self._done(res, None)
                return

            def func(progress, cancel):
                loaded = self.loaded if cached else pcap_load(path, cfg, cancel, lambda f: progress(f * 0.9), exe)
                return loaded, pcap_render(engine, loaded, path, cfg, opts, custom, ignore, cancel, progress)
            app._run_task("Analizzo il pcap" if not cached else "Rigenero il report", func,
                          self._done_task, determinate=True)

        def _done_task(self, val, err):
            if err is not None:
                self._done(None, err)
                return
            self.loaded = val[0]
            self._done(val[1], None)

        def _done(self, res, err):
            if err is not None:
                if isinstance(err, Cancelled):
                    self.status.set("Annullato.")
                elif isinstance(err, PcapError):
                    self.status.set(f"File non valido: {err}")
                    messagebox.showerror("PCAP", str(err), parent=self)
                else:
                    self.status.set("Errore durante l'analisi.")
                    messagebox.showerror("Errore", f"{type(err).__name__}: {err}", parent=self)
                return
            self.result = res
            for t, body in ((self.orig, res.original), (self.out, res.text)):
                t.delete("1.0", "end")
                t.insert("1.0", body)
            self._highlight(res)
            self._show_cov(res)
            self.app._refresh_map()
            n = sum(res.counts.values())
            self.status.set(f"{res.analyzer.pkts:,} pacchetti analizzati, {n:,} dati sostituiti." +
                            "".join("  · " + x for x in res.notes))

        def _highlight(self, res):
            app = self.app
            self.starts = [app._line_starts(res.original), app._line_starts(res.text)]
            self.ins = [it.start for it in res.items]
            self.outs = sorted(it.out_start for it in res.items)
            self.by_out = sorted(range(len(res.items)), key=lambda k: res.items[k].out_start)
            for t in self.texts:
                for g in GROUP_COLOR:
                    t.tag_remove(g, "1.0", "end")
                t.tag_remove("focus", "1.0", "end")
            idx = ({}, {})
            for it in res.items:
                g = GROUP.get(it.cat, "code")
                idx[0].setdefault(g, []).extend((app._tk_index(self.starts[0], it.start),
                                                 app._tk_index(self.starts[0], it.end)))
                idx[1].setdefault(g, []).extend((app._tk_index(self.starts[1], it.out_start),
                                                 app._tk_index(self.starts[1], it.out_end)))
            for t, d in zip(self.texts, idx):
                for g, ix in d.items():
                    t.tag_add(g, *ix)

        def _text(self):
            return self.out.get("1.0", "end-1c")

        def copy(self):
            t = self._text()
            if t.strip():
                self.clipboard_clear()
                self.clipboard_append(t)
                self.status.set("Report copiato negli appunti.")

        def save(self):
            t = self._text()
            if not t.strip():
                return
            base = os.path.splitext(os.path.basename(self.path or "pcap"))[0]
            p = filedialog.asksaveasfilename(parent=self, defaultextension=".txt",
                                             initialfile=base + "_anonimizzato.txt",
                                             filetypes=[("Testo", "*.txt"), ("Tutti i file", "*.*")])
            if p:
                try:
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(t)
                    self.status.set(f"Salvato: {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e), parent=self)

        def verify(self):
            t = self._text()
            if not t.strip() or self.result is None:
                self.status.set("Niente da verificare.")
                return
            try:
                fnd, trunc, notes = self.app.engine.verify(text_blocks(t), self.result.opts)
            except Exception as e:
                messagebox.showerror("Verifica", f"{type(e).__name__}: {e}", parent=self)
                return
            if not fnd:
                self.status.set("✔ Verifica: nessun dato sospetto nel report.")
                messagebox.showinfo("Verifica", "Nessun dato sospetto trovato nel report.", parent=self)
                return
            lines = [f"{f.kind}: [{f.cat}] {f.value}  (x{f.count}, riga {f.line + 1})" for f in fnd[:40]]
            self.status.set(f"Verifica: {len(fnd)} elementi sospetti.")
            messagebox.showwarning("Verifica", f"{len(fnd)}{'+' if trunc else ''} elementi sospetti:\n\n" +
                                   "\n".join(lines), parent=self)
