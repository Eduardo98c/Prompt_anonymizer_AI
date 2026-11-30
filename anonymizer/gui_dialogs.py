# -*- coding: utf-8 -*-
"""GUI: dialoghi di verifica finale e di import elenchi

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
from .compat import tk, ttk
from .constants import GROUP, GROUP_LABEL, THEME
from .terms import extract_terms, guess_column, guess_header
if tk is not None:
    from .gui_theme import gradient_strip

if tk is not None:

    class VerifyDialog(tk.Toplevel):
        """Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun."""
        def __init__(self, master, findings, trunc, notes, can_proceed, proceed_label):
            super().__init__(master)
            self.app, self.findings, self.result, self.added = master, list(findings), "cancel", False
            self.title("Verifica finale del risultato")
            self.transient(master)
            self.geometry("940x520")
            self.configure(bg=THEME["bg"])
            gradient_strip(self, 3).pack(fill="x")
            n = len(findings)
            head = (f"⚠ {n}{'+' if trunc else ''} elementi sospetti nel risultato: controllali prima di "
                    "incollarlo in un'AI esterna.")
            ttk.Label(self, text=head, style="Title.TLabel", wraplength=900).pack(anchor="w", padx=12, pady=(10, 2))
            ttk.Label(self, style="Muted.TLabel", wraplength=900, justify="left", text=(
                "«Sospetto» = un rilevatore trova ancora un dato che non e' un falso generato · "
                "«Originale rimasto» = un valore gia' sostituito altrove compare ancora uguale. "
                "Seleziona le righe e scegli cosa fare: le liste del profilo attivo vengono aggiornate."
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
                lab = ("Originale rimasto" if f.kind == "residuo" else "Sospetto")
                cat = "—" if f.kind == "residuo" else GROUP_LABEL.get(GROUP.get(f.cat, "code"), f.cat)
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
