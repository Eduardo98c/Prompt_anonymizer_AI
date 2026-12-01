# -*- coding: utf-8 -*-
"""GUI: dialoghi di verifica finale e di import elenchi

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import time
from .compat import ScrolledText, tk, ttk
from .constants import GROUP, GROUP_LABEL, THEME
from .faker import Faker
from .local_ai import LLM_PROVIDERS, LocalAIError, llm_check_url, llm_models, llm_probe, sanitize_llm
from .terms import compile_id_template, extract_terms, guess_column, guess_header
if tk is not None:
    from .gui_theme import gradient_strip

if tk is not None:

    class VerifyDialog(tk.Toplevel):
        """Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun."""
        def __init__(self, master, findings, trunc, notes, can_proceed, proceed_label, head=None, intro=None):
            super().__init__(master)
            self.app, self.findings, self.result, self.added = master, list(findings), "cancel", False
            self.title("Verifica finale del risultato")
            self.transient(master)
            self.geometry("940x520")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            n = len(findings)
            head = head or (f"⚠ {n}{'+' if trunc else ''} elementi sospetti nel risultato: controllali prima di "
                            "incollarlo in un'AI esterna.")
            ttk.Label(self, text=head, style="Title.TLabel", wraplength=900).pack(anchor="w", padx=12, pady=(10, 2))
            ttk.Label(self, style="Muted.TLabel", wraplength=900, justify="left", text=(
                (intro or "«Sospetto» = un rilevatore trova ancora un dato che non e' un falso generato · "
                 "«Originale rimasto» = un valore gia' sostituito altrove compare ancora uguale. "
                 "Seleziona le righe e scegli cosa fare: le liste del profilo attivo vengono aggiornate.")
                + ("".join("\n" + x for x in notes)))).pack(anchor="w", padx=12)
            fr = ttk.Frame(self, padding=(12, 8))
            fr.pack(fill="both", expand=True)
            cols = ("kind", "cat", "value", "n", "line")
            self.tree = ttk.Treeview(fr, columns=cols, show="headings", selectmode="extended")
            for c, w, lab in (("kind", 120, "Esito"), ("cat", 130, "Tipo"), ("value", 380, "Valore"),
                              ("n", 50, "Volte"), ("line", 70, "Riga")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor="w")
            sb = ttk.Scrollbar(fr, command=self.tree.yview)
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.pack(side="left", fill="both", expand=True)
            sb.pack(side="left", fill="y")
            self.ctx_var = tk.StringVar()
            ttk.Label(self, textvariable=self.ctx_var, style="Muted.TLabel", wraplength=900,
                      justify="left").pack(fill="x", padx=12)
            self.msg = tk.StringVar()
            ttk.Label(self, textvariable=self.msg, style="Warn.TLabel", wraplength=900).pack(fill="x", padx=12, pady=(2, 0))
            bf = ttk.Frame(self, padding=(12, 8))
            bf.pack(fill="x")
            ttk.Button(bf, text="➕ Sostituisci sempre i selezionati",
                       command=lambda: self._add("custom")).pack(side="left")
            ttk.Button(bf, text="🛡 Non sostituire mai i selezionati",
                       command=lambda: self._add("ignore")).pack(side="left", padx=6)
            self.rerun_btn = ttk.Button(bf, text="↻ Rianonimizza con le nuove liste", command=self._rerun)
            ttk.Button(bf, text="Annulla", command=self.destroy).pack(side="right")
            if can_proceed:
                ttk.Button(bf, text=proceed_label, style="Accent.TButton",
                           command=self._proceed).pack(side="right", padx=6)
            self._rows = {}
            for f in self.findings:
                lab = ("Originale rimasto" if f.kind == "residuo" else
                       "IA locale" if f.kind == "ia" else "Sospetto")
                cat = ("—" if f.kind == "residuo" else f.cat if f.kind == "ia" else
                       GROUP_LABEL.get(GROUP.get(f.cat, "code"), f.cat))
                iid = self.tree.insert("", "end", values=(lab, cat, f.value, f.count, f.line))
                self._rows[iid] = f
            self.tree.bind("<<TreeviewSelect>>", self._sel)
            if self.findings:
                first = self.tree.get_children()[0]
                self.tree.selection_set(first)
            self.protocol("WM_DELETE_WINDOW", self.destroy)
            self.bind("<Escape>", lambda e: self.destroy())
            try:
                self.grab_set()
            except tk.TclError:
                pass

        def _sel(self, e=None):
            sel = self.tree.selection()
            if len(sel) == 1:
                self.ctx_var.set("Riga: " + self._rows[sel[0]].ctx)
            else:
                self.ctx_var.set("")

        def _add(self, kind):
            sel = self.tree.selection()
            if not sel:
                self.msg.set("Seleziona prima una o più righe.")
                return
            vals = [self._rows[i].value for i in sel]
            ok = self.app.add_to_list(kind, vals, quiet=True)
            for i in sel:
                self.tree.delete(i)
            self.added = True
            self.msg.set(f"{ok} valori aggiunti alle liste del profilo «{self.app.active}». "
                         "Per applicarli premi «Rianonimizza».")
            if not self.rerun_btn.winfo_ismapped():
                self.rerun_btn.pack(side="left", padx=6)

        def _rerun(self):
            self.result = "rerun"
            self.destroy()

        def _proceed(self):
            self.result = "proceed"
            self.destroy()


    class AIProgress(tk.Toplevel):
        """Finestrella «IA locale al lavoro»: fase, blocco, tempo trascorso, dati trovati, Annulla."""
        SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

        def __init__(self, master, title, cancel_cb, status_var=None):
            super().__init__(master)
            self.status_var = status_var
            self.title(title)
            self.transient(master)
            self.geometry("560x230")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            self.state, self.t0, self.i, self.cancel_cb = {"phase": "connect"}, time.time(), 0, cancel_cb
            self.head = tk.StringVar()
            self.sub = tk.StringVar()
            ttk.Label(self, textvariable=self.head, style="Title.TLabel", wraplength=520, justify="left").pack(
                anchor="w", padx=14, pady=(12, 2))
            ttk.Label(self, textvariable=self.sub, wraplength=520, justify="left").pack(anchor="w", padx=14)
            self.bar = ttk.Progressbar(self, mode="determinate", maximum=100)
            self.bar.pack(fill="x", padx=14, pady=10)
            ttk.Label(self, style="Muted.TLabel", wraplength=520, justify="left", text=(
                "Con un modello locale ogni blocco puo' richiedere da pochi secondi a qualche minuto (il primo e' il piu' "
                "lento: il modello viene caricato in memoria). Non e' bloccato: il contatore del tempo continua.")).pack(
                anchor="w", padx=14)
            ttk.Button(self, text="Annulla", command=self._cancel).pack(side="bottom", anchor="e", padx=14, pady=10)
            self.protocol("WM_DELETE_WINDOW", self._cancel)
            self._tick()

        def set(self, phase, **kw):                      # chiamata dal thread di lavoro: solo dati, niente widget
            self.state = dict(kw, phase=phase)

        def _cancel(self):
            self.head.set("Annullo…")
            self.cancel_cb()

        def _tick(self):
            if not self.winfo_exists():
                return
            st = self.state
            el = int(time.time() - self.t0)
            spin = self.SPIN[self.i % len(self.SPIN)]
            self.i += 1
            if st["phase"] == "connect":
                self.head.set(f"{spin} Collegamento al server locale…")
                self.sub.set(f"{st.get('url', '')}  ·  controllo che il modello «{st.get('model', '')}» sia disponibile")
                self.bar["value"] = 0
            else:
                k, n = st.get("k", 1), st.get("n", 1)
                if st["phase"] == "chunk":
                    self.head.set(f"{spin} Il modello legge il blocco {k} di {n}…")
                    self.bar["value"] = 100 * (k - 1) / n
                else:
                    self.head.set(f"{spin} Blocco {k} di {n} completato")
                    self.bar["value"] = 100 * k / n
                extra = f" · {st['chars']:,} caratteri inviati" if st["phase"] == "chunk" else ""
                self.sub.set(f"Modello {st.get('model', '')}{extra}  ·  dati trovati finora: {st.get('found', 0)}")
            self.sub.set(self.sub.get() + f"  ·  trascorso {el // 60}:{el % 60:02d}")
            if self.status_var is not None:
                self.status_var.set("🤖 " + self.head.get() + "  " + self.sub.get())
            self.after(250, self._tick)


    class LocalAIDialog(tk.Toplevel):
        """Impostazioni dell'IA locale (opzionale): server, modello, prova di connessione."""
        def __init__(self, master):
            super().__init__(master)
            self.app = master
            c = master.llm_cfg
            self.title("IA locale (opzionale)")
            self.transient(master)
            self.geometry("640x470")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            ttk.Label(self, text="IA locale", style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", wraplength=600, justify="left", text=(
                "Usa un modello che gira sul tuo computer (Ollama, LM Studio, llama.cpp…) per due controlli in piu': "
                "«cerca altri dati» (prima di anonimizzare) e «verifica con IA» (sul risultato). "
                "Il testo va SOLO al server che indichi qui: per sicurezza sono ammessi solo localhost e indirizzi "
                "locali, mai server su Internet, e le richieste non passano da proxy. Nulla parte se non premi i pulsanti. "
                "I modelli piccoli sbagliano: ogni proposta va controllata, e un valore viene considerato solo se compare "
                "davvero nel testo.")).pack(anchor="w", padx=12, pady=(0, 6))
            fr = ttk.Frame(self, padding=(12, 4))
            fr.pack(fill="x")
            self.prov = tk.StringVar(value=dict(LLM_PROVIDERS)[c["provider"]])
            self.url = tk.StringVar(value=c["url"])
            self.model = tk.StringVar(value=c["model"])
            self.lan = tk.BooleanVar(value=c["allow_lan"])
            self.chunk = tk.IntVar(value=c["chunk"])
            self.maxc = tk.IntVar(value=c["max_chunks"])
            rows = (("Tipo di server", ttk.Combobox(fr, state="readonly", textvariable=self.prov,
                                                    values=[x[1] for x in LLM_PROVIDERS])),
                    ("Indirizzo", ttk.Entry(fr, textvariable=self.url)))
            for i, (lab, w) in enumerate(rows):
                ttk.Label(fr, text=lab).grid(row=i, column=0, sticky="w", pady=3)
                w.grid(row=i, column=1, sticky="ew", padx=6, pady=3)
            self.model_box = ttk.Combobox(fr, textvariable=self.model)
            ttk.Label(fr, text="Modello").grid(row=2, column=0, sticky="w", pady=3)
            self.model_box.grid(row=2, column=1, sticky="ew", padx=6, pady=3)
            fr.columnconfigure(1, weight=1)
            bf = ttk.Frame(self, padding=(12, 2))
            bf.pack(fill="x")
            ttk.Button(bf, text="🔎 Rileva server locali", command=self._detect).pack(side="left")
            ttk.Button(bf, text="↻ Elenca modelli / prova", command=self._test).pack(side="left", padx=6)
            ttk.Checkbutton(self, text="Consenti un server nella mia rete locale (indirizzo IP privato)",
                            variable=self.lan).pack(anchor="w", padx=12, pady=(6, 0))
            sf = ttk.Frame(self, padding=(12, 4))
            sf.pack(fill="x")
            ttk.Label(sf, text="Caratteri per richiesta").pack(side="left")
            ttk.Spinbox(sf, from_=500, to=12000, increment=500, width=7, textvariable=self.chunk).pack(side="left", padx=6)
            ttk.Label(sf, text="Richieste al massimo").pack(side="left", padx=(12, 0))
            ttk.Spinbox(sf, from_=1, to=500, width=5, textvariable=self.maxc).pack(side="left", padx=6)
            self.msg = tk.StringVar()
            ttk.Label(self, textvariable=self.msg, style="Muted.TLabel", wraplength=600, justify="left").pack(
                anchor="w", padx=12, pady=6)
            ef = ttk.Frame(self, padding=(12, 6))
            ef.pack(fill="x", side="bottom")
            ttk.Button(ef, text="Annulla", command=self.destroy).pack(side="right")
            ttk.Button(ef, text="Salva", style="Accent.TButton", command=self._save).pack(side="right", padx=6)
            self.bind("<Escape>", lambda e: self.destroy())

        def _cfg(self):
            prov = next((k for k, v in LLM_PROVIDERS if v == self.prov.get()), "ollama")
            return sanitize_llm({"provider": prov, "url": self.url.get(), "model": self.model.get(),
                                 "allow_lan": self.lan.get(), "chunk": self._int(self.chunk, 3000),
                                 "max_chunks": self._int(self.maxc, 60)})

        @staticmethod
        def _int(var, dv):
            try:
                return int(var.get())
            except (tk.TclError, ValueError):
                return dv

        def _detect(self):
            self.msg.set("Cerco server locali…")
            self.update_idletasks()
            found = llm_probe()
            if not found:
                self.msg.set("Nessun server locale trovato (provati Ollama 11434, LM Studio 1234, llama.cpp 8080). "
                             "Avvia il server e riprova, oppure inserisci l'indirizzo a mano.")
                return
            prov, url, models = found[0]
            self.prov.set(dict(LLM_PROVIDERS)[prov])
            self.url.set(url)
            self.model_box["values"] = models
            if models and not self.model.get():
                self.model.set(models[0])
            self.msg.set(f"Trovato: {url} ({len(models)} modelli).")

        def _test(self):
            c = self._cfg()
            try:
                models = llm_models(c, 6)
            except LocalAIError as e:
                self.msg.set(f"Il server non risponde: {e}")
                return
            self.model_box["values"] = models
            if models and not self.model.get():
                self.model.set(models[0])
            self.msg.set(f"Connessione riuscita: {len(models)} modelli disponibili." if models else
                         "Connesso, ma non risultano modelli installati.")

        def _save(self):
            c = self._cfg()
            try:
                llm_check_url(c["url"], c["allow_lan"])
            except LocalAIError as e:
                self.msg.set(f"Indirizzo non ammesso: {e}")
                return
            self.app.llm_cfg = c
            self.app._write_config()
            self.app.status.set("Impostazioni dell'IA locale salvate.")
            self.destroy()


    class IdPatternDialog(tk.Toplevel):
        """Crea un modello di matricola/username (id:...) con prova dal vivo; add_cb(riga) lo aggiunge al profilo."""
        EXAMPLES = ("STCPSS##", "xs#+", "@@@-#####", "U#{6}", "mc.@@@@@+")

        def __init__(self, master, add_cb, sample=""):
            super().__init__(master)
            self.add_cb = add_cb
            mono = (getattr(master, "_mono", None) or master.app._mono)()
            self.title("Modello di matricola / username")
            self.transient(master)
            self.geometry("680x560")
            self.configure(bg=THEME["bg"])
            ttk.Label(self, text="Modello di matricola / username", style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", wraplength=640, justify="left", text=(
                "Descrivi la FORMA dei tuoi identificativi: «#» = una cifra · «@» = una lettera · «*» = lettera o cifra · "
                "«?» = un carattere qualsiasi; dopo un simbolo «+» = uno o piu', «{4}» o «{2,5}» = quantita'. "
                "Il resto e' testo fisso (maiuscole indifferenti). Ogni valore trovato viene sostituito da uno "
                "della stessa forma con caratteri diversi (STCPSS01 → KQWMRT58), sempre lo stesso per lo stesso "
                "valore, e si ripristina. Vale per testo, cartelle e PCAP.")).pack(anchor="w", padx=12, pady=(0, 6))
            fr = ttk.Frame(self, padding=(12, 2))
            fr.pack(fill="x")
            ttk.Label(fr, text="Modello").pack(side="left")
            self.tpl = tk.StringVar()
            en = ttk.Entry(fr, textvariable=self.tpl, font=mono)
            en.pack(side="left", fill="x", expand=True, padx=6)
            ttk.Button(fr, text="➕ Aggiungi al profilo", command=self._add).pack(side="left")
            ex = ttk.Frame(self, padding=(12, 2))
            ex.pack(fill="x")
            ttk.Label(ex, text="Esempi:", style="Muted.TLabel").pack(side="left")
            for t in self.EXAMPLES:
                ttk.Button(ex, text=t, command=lambda t=t: self.tpl.set(t)).pack(side="left", padx=3)
            self.err = tk.StringVar()
            ttk.Label(self, textvariable=self.err, foreground="#b00020", wraplength=640).pack(anchor="w", padx=12)
            ttk.Label(self, text="Prova (incolla un testo con alcune matricole reali):").pack(anchor="w", padx=12, pady=(6, 0))
            self.txt = ScrolledText(self, height=10, font=mono, wrap="word")
            self.txt.pack(fill="both", expand=True, padx=12, pady=4)
            self.txt.tag_configure("hit", background="#ffcfe8")
            self.txt.insert("1.0", sample or "utente STCPSS01 ha aperto il ticket\nlogin=xs4521 da 10.0.0.5, poi STCPSS47\n"
                                              "badge ABC-12345 (non e' una matricola: STCPSS1)\n")
            self.res = tk.StringVar()
            ttk.Label(self, textvariable=self.res, style="Muted.TLabel", wraplength=640, justify="left").pack(anchor="w", padx=12)
            ttk.Button(self, text="Chiudi", command=self.destroy).pack(side="bottom", anchor="e", padx=12, pady=8)
            self.tpl.trace_add("write", lambda *_: self._preview())
            self.txt.bind("<KeyRelease>", lambda e: self._preview())
            self.bind("<Escape>", lambda e: self.destroy())
            self.tpl.set("STCPSS##")
            en.focus_set()

        def _preview(self):
            self.txt.tag_remove("hit", "1.0", "end")
            rx, err = compile_id_template(self.tpl.get())
            self.err.set(("⚠ " + err) if err and self.tpl.get().strip() else "")
            if rx is None:
                self.res.set("")
                return
            text = self.txt.get("1.0", "end-1c")
            fk, shown, n = Faker(), [], 0
            for m in rx.finditer(text):
                n += 1
                self.txt.tag_add("hit", f"1.0+{m.start()}c", f"1.0+{m.end()}c")
                if len(shown) < 4 and m.group() not in [a for a, _b in shown]:
                    shown.append((m.group(), fk.fake("id", m.group())))
            self.res.set(f"{n} valori trovati nel testo di prova" +
                         (" — es.: " + ", ".join(f"{a} → {b}" for a, b in shown) if shown else "."))

        def _add(self):
            tpl = self.tpl.get().strip()
            rx, err = compile_id_template(tpl)
            if rx is None:
                self.err.set("⚠ " + (err or "modello non valido"))
                return
            self.add_cb("id:" + tpl)
            self.res.set(f"Aggiunto «id:{tpl}» al profilo. Puoi aggiungerne altri.")


    class ImportListDialog(tk.Toplevel):
        """Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo."""
        def __init__(self, master, path, rows):
            super().__init__(master)
            self.result = None
            self.rows = rows
            self.title("Importa elenco")
            self.transient(master)
            self.geometry("780x560")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            ncol = max(len(r) for r in rows)
            ttk.Label(self, text=os.path.basename(path), style="Title.TLabel").pack(anchor="w", padx=12, pady=(10, 0))
            ttk.Label(self, style="Muted.TLabel", text=f"{len(rows):,} righe · {ncol} colonne").pack(anchor="w", padx=12)
            fr = ttk.Frame(self, padding=(12, 6))
            fr.pack(fill="x")
            cols = [f"c{i}" for i in range(ncol)]
            tv = ttk.Treeview(fr, columns=cols, show="headings", height=6)
            for i, c in enumerate(cols):
                tv.heading(c, text=f"Colonna {i + 1}")
                tv.column(c, width=120, anchor="w")
            for r in rows[:8]:
                tv.insert("", "end", values=r + [""] * (ncol - len(r)))
            tv.pack(fill="x")
            op = ttk.LabelFrame(self, text="Opzioni", padding=8)
            op.pack(fill="x", padx=12, pady=4)
            self.header = tk.BooleanVar(value=guess_header(rows))
            ttk.Checkbutton(op, text="La prima riga è l'intestazione (non importarla)",
                            variable=self.header, command=self._update).grid(row=0, column=0, columnspan=3, sticky="w")
            ttk.Label(op, text="Colonna da importare:").grid(row=1, column=0, sticky="w", pady=4)
            self.col = tk.StringVar()
            self.colbox = ttk.Combobox(op, textvariable=self.col, state="readonly", width=34)
            self.colbox.grid(row=1, column=1, sticky="w", padx=6)
            self.colbox.bind("<<ComboboxSelected>>", lambda e: self._update())
            self.split = tk.BooleanVar(value=False)
            ttk.Checkbutton(op, text="Aggiungi anche le singole parole (nome e cognome separati)",
                            variable=self.split, command=self._update).grid(row=2, column=0, columnspan=3, sticky="w")
            ttk.Label(op, text="Lunghezza minima:").grid(row=3, column=0, sticky="w", pady=4)
            self.minlen = tk.IntVar(value=3)
            sp = ttk.Spinbox(op, from_=1, to=20, width=5, textvariable=self.minlen, command=self._update)
            sp.grid(row=3, column=1, sticky="w", padx=6)
            sp.bind("<KeyRelease>", lambda e: self._update())
            self.mode = tk.StringVar(value="word")
            ttk.Label(op, text="Come sostituirli:").grid(row=4, column=0, sticky="nw", pady=(6, 0))
            mf = ttk.Frame(op)
            mf.grid(row=4, column=1, columnspan=2, sticky="w", padx=6, pady=(6, 0))
            for v, t in (("word", "Etichetta generica ENTITA_01, parola intera (consigliato)"),
                         ("name", "Nome di persona finto, parola intera"),
                         ("plain", "Etichetta generica, anche dentro ad altre parole"),
                         ("ignore", "NON sostituire mai questi valori (lista «da non toccare»)")):
                ttk.Radiobutton(mf, text=t, variable=self.mode, value=v).pack(anchor="w")
            self.info = tk.StringVar()
            ttk.Label(self, textvariable=self.info, style="Muted.TLabel", wraplength=740, justify="left").pack(
                fill="x", padx=12, pady=4)
            bf = ttk.Frame(self, padding=(12, 6))
            bf.pack(fill="x", side="bottom")
            ttk.Button(bf, text="Annulla", command=self.destroy).pack(side="right")
            ttk.Button(bf, text="Importa", style="Accent.TButton", command=self._ok).pack(side="right", padx=6)
            self._refill()
            self.protocol("WM_DELETE_WINDOW", self.destroy)
            try:
                self.grab_set()
            except tk.TclError:
                pass

        def _refill(self):
            hdr = self.header.get()
            names = []
            for i in range(max(len(r) for r in self.rows)):
                h = self.rows[0][i] if hdr and i < len(self.rows[0]) else ""
                names.append(f"Colonna {i + 1}" + (f" — {h}" if h else ""))
            self._names = names
            vals = names + (["Tutte le colonne"] if len(names) > 1 else [])
            self.colbox.configure(values=vals)
            self.col.set(names[guess_column(self.rows, hdr)])
            self._update()

        def _column(self):
            v = self.col.get()
            return self._names.index(v) if v in self._names else None

        def _terms(self):
            try:
                ml = max(1, int(self.minlen.get()))
            except (tk.TclError, ValueError):
                ml = 3
            return extract_terms(self.rows, self._column(), self.header.get(), self.split.get(), ml)

        def _update(self):
            names = self._names
            hdr = self.header.get()
            # se cambia la spunta dell'intestazione aggiorno i nomi delle colonne
            if hdr != getattr(self, "_hdr_prev", hdr):
                self._hdr_prev = hdr
                self._refill()
                return
            self._hdr_prev = hdr
            t = self._terms()
            sample = ", ".join(t[:6]) + ("…" if len(t) > 6 else "")
            self.info.set(f"{len(t):,} termini da importare.  Esempi: {sample}" if t else "Nessun termine valido.")

        def _ok(self):
            t = self._terms()
            if not t:
                return
            self.result = {"terms": t, "mode": self.mode.get()}
            self.destroy()
