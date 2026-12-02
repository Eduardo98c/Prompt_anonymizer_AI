# -*- coding: utf-8 -*-
"""GUI: finestra principale (classe App)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import json
import os
import queue
import re
import sys
import threading
import time
from collections import Counter
from .compat import ScrolledText, filedialog, messagebox, simpledialog, tk, ttk
from .config import clean_name, config_path, default_config, load_config, make_profile, sanitize_profile, save_config, unique_name
from .constants import DATE_NUM_KEYS, GROUP, GROUP_COLOR, GROUP_LABEL, OPTIONS, THEME
from .engine import Anonymizer
from .local_ai import llm_scan, sanitize_llm
from .patterns import DEFAULT_NUM, NUM_DECIMALS, NUM_MODES
from .pcap_defs import PCAP_DEFAULTS
from .session import SessionError, session_dumps, session_is_encrypted, session_loads
from .session_store import session_autosave
from .terms import format_terms, merge_lines, parse_table, read_text_guess
from .textio import Cancelled, ChangeIndex, FileLines, GROUP_KEYS, LARGE_TEXT, MAP_VIEW_MAX, PREVIEW_CHARS, TextLines, open_text_source, text_blocks
if tk is not None:
    from .gui_batch import BatchWindow
    from .gui_dialogs import AIProgress, IdPatternDialog, ImportListDialog, LocalAIDialog, VerifyDialog
    from .gui_pcap import PcapWindow, RestoreWindow, SessionsWindow
    from .gui_review import ReviewWindow
    from .gui_theme import apply_theme, gradient_strip, tip

if tk is not None:

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("Prompt Anonymizer — sostituisce i dati sensibili con dati falsi")
            self.geometry("1400x820")
            self.minsize(1000, 600)
            self.engine = Anonymizer()
            self.pcap_cfg = dict(PCAP_DEFAULTS)
            self.tshark_path = ""
            self.pcap_win = None
            self.batch_win = None
            self.vars = {k: tk.BooleanVar(value=d) for k, _, d in OPTIONS}
            self.persist = tk.BooleanVar(value=True)
            self.restore_numbers = tk.BooleanVar(value=True)
            self.verify_on = tk.BooleanVar(value=True)
            self.line_focus = tk.BooleanVar(value=False)    # clic fuori da un dato: evidenzia la riga (tenue)
            self.sess_auto = tk.BooleanVar(value=True)       # salva la sessione al termine di PCAP/cartelle
            self.sess_encrypt = tk.BooleanVar(value=False)
            self.session_pw = None                           # password in memoria (mai su disco)
            self.last_session = ""
            self.sessions_win = None
            self.restore_win = None
            self.num_decimals = tk.StringVar(value=dict(NUM_DECIMALS)[DEFAULT_NUM["decimals"]])
            self.num_mode = tk.StringVar(value=dict(NUM_MODES)[DEFAULT_NUM["mode"]])
            self.num_scale = tk.IntVar(value=DEFAULT_NUM["scale_pct"])
            self.num_min = tk.IntVar(value=DEFAULT_NUM["min_digits"])
            self.num_years = tk.BooleanVar(value=DEFAULT_NUM["skip_years"])
            self.spacy_warned = False
            apply_theme(self)
            self._build()
            self._init_profiles(load_config())
            self.bind("<Control-Return>", lambda e: self.anonymize())
            self.protocol("WM_DELETE_WINDOW", self.on_close)

        # -- costruzione UI --------------------------------------------------
        def _mono(self):
            return ("Consolas" if sys.platform.startswith("win") else
                    "Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono", 10)

        def _text(self, parent, **kw):
            t = ScrolledText(parent, wrap="word", font=self._mono(), undo=True, **kw)
            for g, c in GROUP_COLOR.items():
                t.tag_configure(g, background=c, foreground="black")
            # marcature manuali (create dopo: hanno priorita' sui colori dei gruppi)
            t.tag_configure("m_force", background="#ff9db0", foreground="black", underline=True)
            t.tag_configure("m_protect", background="#a8e8c4", foreground="black",
                            relief="solid", borderwidth=1)
            # indicatore del "corrispondente" (clic su un dato): sopra a tutto
            t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                            relief="solid", borderwidth=2)
            t.tag_configure("focusline", background="#fff3c4")      # riga cliccata (modo opzionale, tenue)
            try:
                t.tag_raise("sel")           # la selezione resta sempre visibile (anche sopra ai colori)
            except tk.TclError:
                pass
            return t

        def _build(self):
            gradient_strip(self, 4).pack(fill="x")
            bar = ttk.Frame(self, padding=(10, 8, 10, 2))
            bar.pack(fill="x")

            def group(title):
                g = ttk.LabelFrame(bar, text=title, padding=(6, 2))
                g.pack(side="left", padx=(0, 8))
                return g

            def menu_btn(parent, text, items, width=None):
                mb = ttk.Menubutton(parent, text=text + " ▾", **({"width": width} if width else {}))
                m = tk.Menu(mb, tearoff=0)
                for it in items:
                    if it is None:
                        m.add_separator()
                    elif len(it) == 3:
                        m.add_checkbutton(label=it[0], variable=it[1], command=it[2])
                    else:
                        m.add_command(label=it[0], command=it[1])
                mb["menu"] = m
                return mb

            g1 = group("① Testo")
            tip(menu_btn(g1, "📂 Carica", [
                ("Incolla dagli appunti e anonimizza", self.paste_and_run),
                ("Apri un file di testo nel riquadro…", self.open_file),
                ("Anonimizza un file (Word, Excel, PDF, log…)…", self.anonymize_file)]),
                "Porta il testo da proteggere: incolla dagli appunti o apri un file.").pack(side="left")
            ttk.Button(g1, text="Pulisci", command=self.clear).pack(side="left", padx=(4, 0))
            g2 = group("② Anonimizza")
            tip(ttk.Button(g2, text="▶ Anonimizza", style="Accent.TButton", command=self.anonymize),
                "Sostituisce i dati sensibili con dati finti coerenti (Ctrl+Invio).").pack(side="left")
            g3 = group("③ Usa il risultato")
            tip(ttk.Button(g3, text="📋 Copia", command=self.copy_out),
                "Copia il testo anonimizzato da incollare nella chat dell'IA.").pack(side="left")
            tip(ttk.Button(g3, text="💾 Salva…", command=self.save_out),
                "Salva il testo anonimizzato in un file.").pack(side="left", padx=(4, 0))
            g4 = group("Controlla")
            tip(menu_btn(g4, "🔍 Controlla", [
                ("Revisione manuale (evidenzia e correggi)", self.open_review),
                ("Verifica con le regole", self.verify_now),
                None,
                ("🤖 Cerca dati con IA locale", lambda: self.ai_scan("find")),
                ("🤖 Verifica risultato con IA locale", lambda: self.ai_scan("review")),
                ("⚙ Impostazioni IA locale…", self.open_llm_settings)]),
                "Controlli aggiuntivi: revisione a mano, verifica con regole, IA locale (opzionale).").pack(side="left")
            g5 = group("Altre sorgenti")
            tip(ttk.Button(g5, text="📡 PCAP…", command=self.open_pcap),
                "Analizza e anonimizza una cattura di rete (.pcap/.pcapng).").pack(side="left")
            tip(ttk.Button(g5, text="🗂 Cartella…", command=self.open_batch),
                "Anonimizza in blocco tutti i file di una cartella.").pack(side="left", padx=(4, 0))
            tip(menu_btn(bar, "⋯ Altro", [
                ("Mantieni la stessa mappatura tra un'esecuzione e l'altra", self.persist, lambda: None),
                ("Evidenzia la riga al clic fuori da un dato", self.line_focus, lambda: None),
                ("Azzera la mappatura (nuovi dati finti)", self.reset_map),
                None,
                ("Ripristina una risposta dell'IA…", self.open_restore),
                ("Sessioni salvate…", self.open_sessions),
                None,
                ("Guida rapida…", self.show_guide)]),
                "Mappatura, azzeramento e guida.").pack(side="right")
            self.guide_lbl = ttk.Label(self, style="Muted.TLabel", padding=(12, 0, 10, 4), text=(
                "Flusso: ① carica il testo → ② Anonimizza → ③ Copia e incolla nell'IA → "
                "④ incolla la risposta nella scheda «Ripristina risposta AI» per riavere i dati originali."))
            self.guide_lbl.pack(fill="x")

            body = self.body = ttk.PanedWindow(self, orient="horizontal")
            body.pack(fill="both", expand=True, padx=8, pady=(0, 4))

            # opzioni
            left = ttk.Frame(body, width=340)
            body.add(left, weight=0)
            lf = ttk.LabelFrame(left, text="Impostazioni", padding=6)
            lf.pack(side="bottom", fill="x", pady=(6, 0))
            pf = ttk.LabelFrame(left, text="Profilo di regole", padding=6)
            pf.pack(side="top", fill="x", pady=(0, 6))
            r0 = ttk.Frame(pf)
            r0.pack(fill="x")
            self.profile_var = tk.StringVar()
            self.profile_box = ttk.Combobox(r0, textvariable=self.profile_var, state="readonly")
            self.profile_box.pack(side="left", fill="x", expand=True)
            self.profile_box.bind("<<ComboboxSelected>>", self.on_profile_selected)
            ttk.Button(r0, text="💾 Salva", width=8, command=self.save_profile).pack(side="left", padx=(4, 0))
            pmb = ttk.Menubutton(r0, text="Gestisci ▾", width=10)
            pmenu = tk.Menu(pmb, tearoff=0)
            pmenu.add_command(label="Salva con nome… (nuovo profilo dalle impostazioni attuali)",
                              command=lambda: self.new_profile(True))
            pmenu.add_command(label="Nuovo profilo dai valori di default…",
                              command=lambda: self.new_profile(False))
            pmenu.add_command(label="Rinomina…", command=self.rename_profile)
            pmenu.add_command(label="Elimina…", command=self.delete_profile)
            pmenu.add_separator()
            pmenu.add_command(label="Scarta le modifiche non salvate", command=self.discard_changes)
            pmenu.add_separator()
            pmenu.add_command(label="Importa profili…", command=self.import_profiles)
            pmenu.add_command(label="Esporta questo profilo…", command=self.export_profile)
            pmenu.add_command(label="Esporta tutti i profili…", command=self.export_all_profiles)
            pmb["menu"] = pmenu
            pmb.pack(side="left", padx=(4, 0))
            self.dirty_lbl = ttk.Label(pf, text="", style="Warn.TLabel")
            self.dirty_lbl.pack(anchor="w")
            lnb = self.left_nb = ttk.Notebook(left)
            lnb.pack(side="top", fill="both", expand=True)
            tab_a = ttk.Frame(lnb, padding=6)
            lnb.add(tab_a, text="Rilevamento")
            tab_b = ttk.Frame(lnb, padding=6)
            lnb.add(tab_b, text="Date e numeri")
            tab_c = ttk.Frame(lnb, padding=6)
            lnb.add(tab_c, text="Liste")
            ttk.Label(tab_b, wraplength=310, style="Muted.TLabel", justify="left",
                      text="Date riconosciute: 15/03/2024 · 3.4.25 · 03/15/2024 · 2024-03-15T10:22Z · "
                           "15 marzo 2024 · 1° gen 2023 · March 15th, 2024 · 15-mar-2024 · "
                           "20240315 · timestamp Unix (it/en/fr/de/es)."
                 ).pack(anchor="w", pady=(0, 6))
            for k, label, _ in OPTIONS:
                parent = tab_b if k in DATE_NUM_KEYS else tab_a
                ttk.Checkbutton(parent, text=label, variable=self.vars[k]).pack(anchor="w")
            self._build_number_options(tab_b)
            row = ttk.Frame(lf)
            row.pack(fill="x", pady=(4, 0))
            ttk.Button(row, text="Tutti", width=7, command=lambda: self._set_all(True)).pack(side="left")
            ttk.Button(row, text="Nessuno", width=8, command=lambda: self._set_all(False)).pack(side="left", padx=4)
            ttk.Button(row, text="Default", width=8, command=self._defaults).pack(side="left")
            self.autosave = tk.BooleanVar(value=True)
            ttk.Checkbutton(lf, text="Salva il profilo attivo alla chiusura",
                            variable=self.autosave).pack(anchor="w", pady=(4, 0))
            ttk.Checkbutton(lf, text="Verifica il risultato prima di copiare/salvare",
                            variable=self.verify_on).pack(anchor="w")
            cf = ttk.LabelFrame(tab_c, text="Termini sempre da sostituire\n(uno per riga · word:… parola intera · "
                                            "name:… nome persona · id:… matricola · regex:…)", padding=4)
            cf.pack(fill="both", expand=True, pady=(6, 0))
            bf = ttk.Frame(cf)
            bf.pack(anchor="w", pady=(0, 4))
            ttk.Button(bf, text="📥 Importa elenco…", command=self.import_list).pack(side="left")
            ttk.Button(bf, text="🆔 Modello matricola…", command=self.open_id_pattern).pack(side="left", padx=4)
            self.custom = tk.Text(cf, height=5, width=32, font=self._mono())
            self.custom.pack(fill="both", expand=True)
            igf = ttk.LabelFrame(tab_c, text="Valori da NON toccare (uno per riga)", padding=4)
            igf.pack(fill="both", expand=True, pady=(6, 0))
            self.ignore = tk.Text(igf, height=4, width=32, font=self._mono())
            self.ignore.pack(fill="both", expand=True)

            # input
            mid = ttk.LabelFrame(body, text="Prompt originale (evidenziati i dati rilevati)", padding=4)
            body.add(mid, weight=3)
            mb = ttk.Frame(mid)
            mb.pack(fill="x", pady=(0, 2))
            ttk.Button(mb, text="🚫 Censura", command=lambda: self.mark("m_force")).pack(side="left")
            ttk.Button(mb, text="🛡 Proteggi", command=lambda: self.mark("m_protect")).pack(side="left", padx=4)
            ttk.Button(mb, text="✖ Rimuovi", command=self.unmark).pack(side="left")
            ttk.Button(mb, text="▶ Solo sel.",
                       command=lambda: self.anonymize(selection_only=True)).pack(side="left", padx=4)
            hint = ttk.Label(mid, wraplength=380, style="Muted.TLabel", justify="left",
                             text="Seleziona del testo: Censura = sostituiscilo sempre (rosso) · "
                                  "Proteggi = non toccarlo (verde) · Solo sel. = anonimizza "
                                  "solo quella parte. Anche con il tasto destro. "
                                  "Clic su un dato evidenziato = lo trovi nell'altro testo (F3: successivo).")
            hint.pack(fill="x", pady=(0, 4))
            mid.bind("<Configure>", lambda e: hint.configure(wraplength=max(200, e.width - 30)))
            self.inp = self._text(mid)
            self.inp.pack(fill="both", expand=True)
            self.ctx = tk.Menu(self, tearoff=0)
            self.ctx.add_command(label="🚫 Censura selezione", command=lambda: self.mark("m_force"))
            self.ctx.add_command(label="🛡 Proteggi selezione", command=lambda: self.mark("m_protect"))
            self.ctx.add_command(label="✖ Rimuovi marcature", command=self.unmark)
            self.ctx.add_separator()
            self.ctx.add_command(label="▶ Anonimizza solo la selezione",
                                 command=lambda: self.anonymize(selection_only=True))
            self.ctx.add_separator()
            self.ctx.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._ctx_add("ignore"))
            self.ctx.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._ctx_add("custom"))
            self._ctx_first = self.ctx.index("end") - 1       # indice di «Non sostituire mai»
            self.ctx_out = tk.Menu(self, tearoff=0)
            self.ctx_out.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._ctx_add("ignore"))
            self.ctx_out.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._ctx_add("custom"))
            self._ctx_val = None
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.inp.bind(ev, self._popup)

            # output a schede
            nb = ttk.Notebook(body)
            body.add(nb, weight=3)
            t1 = ttk.Frame(nb, padding=4)
            nb.add(t1, text="Prompt anonimizzato")
            self.out = self._text(t1)
            self.out.pack(fill="both", expand=True)
            self.right_nb = nb

            def _init_sashes(body=body):
                try:
                    w = body.winfo_width()
                    if w > 700:
                        body.sashpos(0, 430)
                        body.sashpos(1, 430 + int((w - 430) * 0.45))
                except tk.TclError:
                    pass
            self.after(150, _init_sashes)
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.out.bind(ev, self._popup_out)
            self.inp.bind("<ButtonRelease-1>", lambda e: self._nav_click("in", e), add="+")
            self.out.bind("<ButtonRelease-1>", lambda e: self._nav_click("out", e), add="+")
            self.bind("<F3>", lambda e: self._nav_step(1))
            self.bind("<Shift-F3>", lambda e: self._nav_step(-1))
            self.bind("<Alt-Down>", lambda e: self._nav_step(1))
            self.bind("<Alt-Up>", lambda e: self._nav_step(-1))

            t2 = ttk.Frame(nb, padding=4)
            nb.add(t2, text="Mappatura")
            cols = ("cat", "orig", "fake")
            self.tree = ttk.Treeview(t2, columns=cols, show="headings")
            for c, w, lab in (("cat", 90, "Tipo"), ("orig", 220, "Originale"), ("fake", 220, "Falso")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor="w")
            self.tree.pack(fill="both", expand=True)
            b2 = ttk.Frame(t2)
            b2.pack(fill="x", pady=(4, 0))
            ttk.Button(b2, text="Copia come JSON", command=self.copy_map).pack(side="left")
            ttk.Button(b2, text="Esporta JSON…", command=self.export_map).pack(side="left", padx=6)
            ttk.Label(b2, text="⚠ contiene i dati originali: non condividerla", style="Danger.TLabel").pack(side="left")
            b2b = ttk.Frame(t2)
            b2b.pack(fill="x", pady=(4, 0))
            ttk.Button(b2b, text="💾 Salva sessione…", command=self.save_session).pack(side="left")
            ttk.Button(b2b, text="📂 Carica sessione…", command=self.load_session).pack(side="left", padx=6)
            ttk.Button(b2b, text="🗂 Gestisci sessioni…", command=self.open_sessions).pack(side="left")
            ttk.Label(b2b, text="  per ripristinare le risposte anche dopo aver chiuso il programma",
                      style="Muted.TLabel").pack(side="left")

            t3 = ttk.Frame(nb, padding=4)
            nb.add(t3, text="Ripristina risposta AI")
            ttk.Label(t3, text="Incolla qui la risposta dell'AI (con i dati finti):").pack(anchor="w")
            self.resp = self._text(t3, height=10)
            self.resp.pack(fill="both", expand=True)
            rb = ttk.Frame(t3)
            rb.pack(fill="x", pady=4)
            ttk.Button(rb, text="⟲ Ripristina dati originali", command=self.restore).pack(side="left")
            ttk.Button(rb, text="Copia", command=self.copy_restored).pack(side="left", padx=6)
            ttk.Checkbutton(rb, text="Ripristina anche i numeri",
                            variable=self.restore_numbers).pack(side="left", padx=10)
            ttk.Button(rb, text="File / cartella / altra sessione…", command=self.open_restore).pack(side="left")
            ttk.Label(t3, text="Risposta con i dati originali:").pack(anchor="w")
            self.restored = self._text(t3, height=10)
            self.restored.pack(fill="both", expand=True)

            self.status = tk.StringVar(value="Incolla un prompt a sinistra e premi Anonimizza.")
            self.busy = False
            self.cancel_ev = None
            self.out_full = None       # risultato completo quando nella finestra c'e' solo l'anteprima
            self.nav = None            # elenco sostituzioni dell'ultimo risultato (clic -> corrispondente)
            self.review_ctx = None     # dati per la revisione prima/dopo di file/testi grandi
            self.review_win = None
            self.last_file = None      # ultimo file anonimizzato (per «Verifica» su file)
            sb = ttk.Frame(self)
            sb.pack(fill="x", side="bottom")
            ttk.Label(sb, textvariable=self.status, style="Status.TLabel", anchor="w").pack(
                side="left", fill="x", expand=True)
            self.prog = ttk.Progressbar(sb, length=200, maximum=100, mode="determinate")
            self.cancel_btn = ttk.Button(sb, text="Annulla", command=self._cancel_job)
            self._build_task_card()
            self.inp_preview = None    # percorso del file di cui il riquadro mostra solo l'anteprima
            self._ix_sig, self._ix_in, self._ix_cur = None, True, None

        # -- azioni --------------------------------------------------------------
        def _build_number_options(self, parent):
            f = ttk.LabelFrame(parent, text="Opzioni numeri", padding=6)
            f.pack(fill="x", pady=(8, 0))
            ttk.Label(f, text="Parte decimale:").pack(anchor="w")
            ttk.Combobox(f, textvariable=self.num_decimals, state="readonly", width=38,
                         values=[l for _, l in NUM_DECIMALS]).pack(fill="x", pady=(0, 4))
            ttk.Label(f, text="Metodo di sostituzione:").pack(anchor="w")
            ttk.Combobox(f, textvariable=self.num_mode, state="readonly", width=38,
                         values=[l for _, l in NUM_MODES]).pack(fill="x", pady=(0, 4))
            r1 = ttk.Frame(f)
            r1.pack(fill="x", pady=2)
            ttk.Label(r1, text="Variazione ± % (metodo ±%):").pack(side="left")
            ttk.Spinbox(r1, from_=1, to=90, width=4, textvariable=self.num_scale).pack(side="left", padx=6)
            r2 = ttk.Frame(f)
            r2.pack(fill="x", pady=2)
            ttk.Label(r2, text="Ignora numeri con meno di").pack(side="left")
            ttk.Spinbox(r2, from_=1, to=12, width=3, textvariable=self.num_min).pack(side="left", padx=6)
            ttk.Label(r2, text="cifre").pack(side="left")
            ttk.Checkbutton(f, text="Ignora gli anni (1900-2100)", variable=self.num_years).pack(anchor="w")
            ttk.Label(f, wraplength=300, style="Muted.TLabel", justify="left",
                      text="Formato, separatori (1.234,56) e numero di cifre sono mantenuti. "
                           "Versioni (1.2.3), IP, date e orari non sono toccati come numeri."
                      ).pack(anchor="w", pady=(4, 0))

        def _int(self, var, default, lo, hi):
            try:
                v = int(var.get())
            except (tk.TclError, ValueError):
                v = default
            return max(lo, min(hi, v))

        def num_opts(self):
            rd = {l: k for k, l in NUM_DECIMALS}
            rm = {l: k for k, l in NUM_MODES}
            return {"decimals": rd.get(self.num_decimals.get(), "all"),
                    "mode": rm.get(self.num_mode.get(), "random"),
                    "scale_pct": self._int(self.num_scale, 30, 1, 90),
                    "min_digits": self._int(self.num_min, 2, 1, 12),
                    "skip_years": bool(self.num_years.get())}

        def apply_num_config(self, d):
            if not isinstance(d, dict):
                return
            dec, mode = dict(NUM_DECIMALS), dict(NUM_MODES)
            if d.get("decimals") in dec:
                self.num_decimals.set(dec[d["decimals"]])
            if d.get("mode") in mode:
                self.num_mode.set(mode[d["mode"]])
            for var, key in ((self.num_scale, "scale_pct"), (self.num_min, "min_digits")):
                v = d.get(key)
                if isinstance(v, int) and not isinstance(v, bool):
                    var.set(v)
            if isinstance(d.get("skip_years"), bool):
                self.num_years.set(d["skip_years"])

        # -- selezione parziale ----------------------------------------------------
        def _item_at(self, side, e):
            """Indice della sostituzione sotto il puntatore (o None)."""
            n = self.nav
            if not n or not self._nav_valid():
                return None
            w, starts = (self.inp, n["si"]) if side == "in" else (self.out, n["so"])
            off = self._nav_offset(w, starts, e)
            if off is None:
                return None
            keys = n["ins"] if side == "in" else n["outs"]
            i = bisect.bisect_right(keys, off) - 1
            if i < 0:
                return None
            it = n["items"][i]
            return i if off < max(it.end if side == "in" else it.out_end, keys[i] + 1) else None

        def _ctx_value(self, side, e):
            ix = None if self.nav else self._ix_ready()
            if ix is not None:
                w = self.inp if side == "in" else self.out
                k, _pos = self._ix_at(ix, side, w, e)
                if k is not None and getattr(self, "_ix_in", True):
                    a = f"{ix.in_line[k] + 1}.{ix.in_col[k]}"
                    return self.inp.get(a, f"{ix.in_line[k] + 1}.{ix.in_col[k] + ix.in_len[k]}") or None
            i = self._item_at(side, e)
            if i is not None:
                return self.nav["items"][i].orig
            if side == "in":
                r = self.inp.tag_ranges("sel")
                if r and str(r[0]) != str(r[1]):
                    return self.inp.get(r[0], r[1]).strip() or None
            return None

        def _show_ctx(self, menu, e, val):
            self._ctx_val = val
            short = None if val is None else (val if len(val) <= 40 else val[:37] + "…")
            first = self._ctx_first if menu is self.ctx else 0
            for k, (txt, st) in enumerate((("🛡 Non sostituire mai «%s»", None),
                                           ("➕ Sostituisci sempre «%s»", None))):
                menu.entryconfig(first + k, label=(txt % short) if short else txt.replace(" «%s»", " questo"),
                                 state="normal" if val and "\n" not in val else "disabled")
            try:
                menu.tk_popup(e.x_root, e.y_root)
            finally:
                menu.grab_release()
            return "break"

        def _popup(self, e):
            return self._show_ctx(self.ctx, e, self._ctx_value("in", e))

        def _popup_out(self, e):
            return self._show_ctx(self.ctx_out, e, self._ctx_value("out", e))

        def _ctx_add(self, kind):
            v = self._ctx_val
            if not v:
                return
            if self.add_to_list(kind, [v]) and self.nav is not None and not self.busy:
                self.after(50, self.anonymize)      # applico subito la correzione

        # -- liste del profilo: «non sostituire mai» / «sostituisci sempre» / import ----
        def add_to_list(self, kind, values, quiet=False, raw=False):
            """Aggiunge valori alla lista (kind: 'ignore' | 'custom') del profilo attivo e salva.
            Restituisce quanti ne ha aggiunti."""
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                self.status.set("Valore non aggiungibile (vuoto o su piu' righe).")
                return 0
            widget = self.ignore if kind == "ignore" else self.custom
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, dup = merge_lines(widget.get("1.0", "end-1c"), lines)
            if added:
                widget.delete("1.0", "end")
                widget.insert("1.0", txt)
            self._commit_lists()
            if not quiet:
                nm = "«Valori da NON toccare»" if kind == "ignore" else "«Termini sempre da sostituire»"
                self.status.set((f"{added} valore/i aggiunti a {nm} del profilo «{self.active}»" if added
                                 else "Gia' presente nella lista") +
                                ("; riesegui l'anonimizzazione per applicarlo." if added and self.nav is None else "."))
            return added

        def _commit_lists(self):
            """Salva nel profilo attivo (e su disco) solo le due liste di termini."""
            prof = self.profiles.get(self.active)
            if prof is None:
                return
            prof["custom_terms"] = self.custom.get("1.0", "end-1c")
            prof["ignore_values"] = self.ignore.get("1.0", "end-1c")
            self._write_config()
            self._update_dirty_label()

        def open_id_pattern(self):
            IdPatternDialog(self, lambda line: self.add_to_list("custom", [line], raw=True))

        def import_list(self):
            path = filedialog.askopenfilename(
                title="Elenco da importare (CSV, TXT)",
                filetypes=[("Elenchi", "*.csv *.txt *.tsv *.lst"), ("Tutti i file", "*.*")])
            if not path:
                return
            try:
                rows = parse_table(read_text_guess(path))
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            if not rows:
                messagebox.showinfo("Importa elenco", "Il file e' vuoto.")
                return
            dlg = ImportListDialog(self, path, rows)
            self.wait_window(dlg)
            r = dlg.result
            if not r:
                return
            kind = "ignore" if r["mode"] == "ignore" else "custom"
            lines = r["terms"] if kind == "ignore" else format_terms(r["terms"], r["mode"])
            widget = self.ignore if kind == "ignore" else self.custom
            txt, added, dup = merge_lines(widget.get("1.0", "end-1c"), lines)
            widget.delete("1.0", "end")
            widget.insert("1.0", txt)
            self._commit_lists()
            self.left_nb.select(2)
            self.status.set(f"Importati {added:,} termini ({dup:,} gia' presenti o duplicati) "
                            f"nel profilo «{self.active}».")

        def _tag_offsets(self, tag):
            n = len(self.inp.get("1.0", "end-1c"))
            r = [str(x) for x in self.inp.tag_ranges(tag)]
            return [(min(len(self.inp.get("1.0", r[i])), n), min(len(self.inp.get("1.0", r[i + 1])), n))
                    for i in range(0, len(r), 2)]

        def mark(self, tag):
            r = self.inp.tag_ranges("sel")
            if not r:
                self.status.set("Seleziona prima del testo nel prompt originale.")
                return
            other = "m_protect" if tag == "m_force" else "m_force"
            self.inp.tag_remove(other, r[0], r[1])
            self.inp.tag_add(tag, r[0], r[1])
            self.inp.tag_remove("sel", "1.0", "end")
            self.status.set("Selezione marcata come " +
                            ("DA CENSURARE (rosso)" if tag == "m_force" else "DA NON TOCCARE (verde)") +
                            ". Premi Anonimizza.")

        def unmark(self):
            r = self.inp.tag_ranges("sel")
            a, b = (r[0], r[1]) if r else ("1.0", "end")
            for t in ("m_force", "m_protect"):
                self.inp.tag_remove(t, a, b)
            self.status.set("Marcature rimosse" + (" dalla selezione." if r else " da tutto il testo."))

        def _set_all(self, v):
            for k, var in self.vars.items():
                if k not in ("placeholders", "keep_known_hosts"):   # stile/eccezione, non regole di rilevamento
                    var.set(v)

        def _defaults(self):
            for k, _, d in OPTIONS:
                self.vars[k].set(d)
            self.apply_num_config(DEFAULT_NUM)

        # -- profili e configurazione -----------------------------------------------
        def current_settings(self):
            """Impostazioni attuali dei widget, nella forma di un profilo."""
            return {"options": {k: bool(v.get()) for k, v in self.vars.items()},
                    "number_options": self.num_opts(),
                    "custom_terms": self.custom.get("1.0", "end-1c"),
                    "ignore_values": self.ignore.get("1.0", "end-1c"),
                    "pcap": dict(self.pcap_cfg)}

        def load_settings(self, prof):
            """Mette un profilo nei widget (spunte, numeri, liste)."""
            prof = sanitize_profile(prof)
            for k, v in prof["options"].items():
                self.vars[k].set(v)
            self.apply_num_config(prof["number_options"])
            self.pcap_cfg = dict(prof["pcap"])
            for widget, key in ((self.custom, "custom_terms"), (self.ignore, "ignore_values")):
                widget.delete("1.0", "end")
                widget.insert("1.0", prof[key])

        def config_dict(self):
            return {"version": 2, "active_profile": self.active, "profiles": self.profiles,
                    "persist_mapping": self.persist.get(),
                    "restore_numbers": self.restore_numbers.get(),
                    "verify_before_copy": self.verify_on.get(),
                    "session_auto": self.sess_auto.get(), "session_encrypt": self.sess_encrypt.get(),
                    "line_focus": self.line_focus.get(),
                    "autosave": self.autosave.get(), "geometry": self.geometry(),
                    "tshark_path": self.tshark_path, "local_ai": self.llm_cfg}

        def _write_config(self, quiet=True):
            try:
                save_config(self.config_dict())
                return True
            except OSError as e:
                if not quiet:
                    messagebox.showerror("Errore", f"Impossibile salvare le impostazioni:\n{e}")
                return False

        def _init_profiles(self, cfg):
            cfg = cfg or default_config()
            self.profiles, self.active = cfg["profiles"], cfg["active_profile"]
            self.tshark_path = cfg.get("tshark_path", "")
            self.llm_cfg = sanitize_llm(cfg.get("local_ai"))
            for var, key in ((self.persist, "persist_mapping"), (self.autosave, "autosave"),
                             (self.restore_numbers, "restore_numbers"),
                             (self.verify_on, "verify_before_copy"), (self.sess_auto, "session_auto"),
                             (self.sess_encrypt, "session_encrypt"), (self.line_focus, "line_focus")):
                if isinstance(cfg.get(key), bool):
                    var.set(cfg[key])
            geo = cfg.get("geometry")
            if isinstance(geo, str) and re.fullmatch(r"\d+x\d+(\+-?\d+\+-?\d+)?", geo):
                try:
                    self.geometry(geo)
                except tk.TclError:
                    pass
            self.load_settings(self.profiles[self.active])
            self._refresh_profiles()
            self._dirty_job = self.after(500, self._poll_dirty)

        def _refresh_profiles(self):
            pw = getattr(self, "pcap_win", None)
            if pw is not None:
                try:
                    pw.refresh_profiles()
                except tk.TclError:
                    self.pcap_win = None
            self.profile_box.configure(values=list(self.profiles))
            self.profile_var.set(self.active)
            self._update_dirty_label()

        def _is_dirty(self):
            return self.current_settings() != self.profiles.get(self.active)

        def _update_dirty_label(self):
            self.dirty_lbl.configure(text="● modifiche non salvate" if self._is_dirty() else "")

        def _poll_dirty(self):
            try:
                self._update_dirty_label()
                self._dirty_job = self.after(500, self._poll_dirty)
            except tk.TclError:          # finestra chiusa
                pass

        def _confirm_leave(self):
            """True se si puo' lasciare il profilo attivo (modifiche salvate o scartate)."""
            if not self._is_dirty():
                return True
            ans = messagebox.askyesnocancel(
                "Profilo modificato",
                f"Il profilo «{self.active}» ha modifiche non salvate.\n\n"
                "SI = salvale   |   NO = scartale   |   ANNULLA = resta qui")
            if ans is None:
                return False
            if ans:
                self.save_profile()
            return True

        def _activate(self, name):
            self.active = name
            self.load_settings(self.profiles[name])
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Profilo «{name}» attivo.")

        def on_profile_selected(self, _e=None):
            new = self.profile_var.get()
            if new == self.active or new not in self.profiles:
                self.profile_var.set(self.active)
                return
            if not self._confirm_leave():
                self.profile_var.set(self.active)
                return
            self._activate(new)

        def save_profile(self):
            self.profiles[self.active] = sanitize_profile(self.current_settings())
            ok = self._write_config(quiet=False)
            self._update_dirty_label()
            if ok:
                self.status.set(f"Profilo «{self.active}» salvato in {config_path()}")

        def _ask_name(self, title, initial=""):
            name = simpledialog.askstring(title, "Nome del profilo:", initialvalue=initial, parent=self)
            return clean_name(name)

        def new_profile(self, from_current=True):
            """from_current=True: copia delle impostazioni attuali ("salva con nome");
            False: parte dai valori di default."""
            if not from_current and not self._confirm_leave():
                return
            name = self._ask_name("Nuovo profilo" if not from_current else "Salva con nome")
            if not name:
                return
            if name in self.profiles:
                messagebox.showwarning("Nome gia' usato", f"Esiste gia' un profilo chiamato «{name}».")
                return
            self.profiles[name] = sanitize_profile(self.current_settings() if from_current
                                                   else make_profile())
            self._activate(name)

        def rename_profile(self):
            name = self._ask_name("Rinomina profilo", self.active)
            if not name or name == self.active:
                return
            if name in self.profiles:
                messagebox.showwarning("Nome gia' usato", f"Esiste gia' un profilo chiamato «{name}».")
                return
            self.profiles = {(name if k == self.active else k): v for k, v in self.profiles.items()}
            self.active = name
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Profilo rinominato in «{name}».")

        def delete_profile(self):
            if len(self.profiles) <= 1:
                messagebox.showinfo("Non possibile", "Deve esistere almeno un profilo.")
                return
            if not messagebox.askyesno("Elimina profilo", f"Eliminare il profilo «{self.active}»?"):
                return
            names = list(self.profiles)
            i = names.index(self.active)
            del self.profiles[self.active]
            self._activate(list(self.profiles)[min(i, len(self.profiles) - 1)])

        def discard_changes(self):
            self.load_settings(self.profiles[self.active])
            self._update_dirty_label()
            self.status.set(f"Modifiche scartate: profilo «{self.active}» ripristinato.")

        def _safe_filename(self, s):
            return re.sub(r"[^\w\-. ]+", "_", s).strip() or "profilo"

        def export_profile(self):
            p = filedialog.asksaveasfilename(
                defaultextension=".json", title="Esporta profilo",
                initialfile=f"profilo_{self._safe_filename(self.active)}.json")
            if p:
                try:
                    save_config({"version": 2, "profile_name": self.active,
                                 "profile": self.current_settings()}, p)
                    self.status.set(f"Profilo «{self.active}» esportato in {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e))

        def export_all_profiles(self):
            p = filedialog.asksaveasfilename(defaultextension=".json", title="Esporta tutti i profili",
                                             initialfile="profili_prompt_anonymizer.json")
            if p:
                profs = dict(self.profiles)
                profs[self.active] = sanitize_profile(self.current_settings())
                try:
                    save_config({"version": 2, "active_profile": self.active, "profiles": profs}, p)
                    self.status.set(f"{len(profs)} profili esportati in {p}")
                except OSError as e:
                    messagebox.showerror("Errore", str(e))

        def import_profiles(self):
            p = filedialog.askopenfilename(title="Importa profili",
                                           filetypes=[("JSON", "*.json"), ("Tutti", "*.*")])
            if not p:
                return
            cfg = load_config(p)
            if not cfg:
                messagebox.showwarning("File non valido", "Il file non contiene profili validi.")
                return
            added = []
            for name, prof in cfg["profiles"].items():
                n = unique_name(name, self.profiles)
                self.profiles[n] = prof
                added.append(n)
            self._refresh_profiles()
            self._write_config()
            self.status.set(f"Importati {len(added)} profili: " + ", ".join(added) +
                            "  (selezionali dall'elenco)")

        def on_close(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
            if getattr(self, "_dirty_job", None):
                try:
                    self.after_cancel(self._dirty_job)
                except tk.TclError:
                    pass
            if self.autosave.get():
                self.profiles[self.active] = sanitize_profile(self.current_settings())
            self._write_config()
            self.destroy()

        # -- schermata di avanzamento (caricamento / anonimizzazione di testi e file grandi) --------
        def _build_task_card(self):
            c = tk.Frame(self, bg=THEME["bg"])
            inner = tk.Frame(c, bg=THEME["bg"])
            inner.place(relx=0.5, rely=0.42, anchor="center")
            self.tc_title = ttk.Label(inner, text="", style="Title.TLabel", wraplength=560, justify="center")
            self.tc_title.pack(pady=(0, 6))
            self.tc_info = ttk.Label(inner, text="", style="Muted.TLabel", wraplength=560, justify="center")
            self.tc_info.pack(pady=(0, 12))
            self.tc_bar = ttk.Progressbar(inner, mode="determinate", length=460, maximum=100)
            self.tc_bar.pack(pady=(0, 8))
            self.tc_pct = ttk.Label(inner, text="", style="Title.TLabel")
            self.tc_pct.pack()
            self.tc_time = ttk.Label(inner, text="", style="Muted.TLabel")
            self.tc_time.pack(pady=(2, 10))
            ttk.Button(inner, text="Annulla", command=self._cancel_job).pack()
            self._task_card, self._tc_on, self._tc_t0, self._tc_det = c, False, 0.0, True

        def _tc_show(self, title, info, determinate):
            self.tc_title.configure(text=title)
            self.tc_info.configure(text=info or "")
            self._tc_t0, self._tc_det, self._tc_on = time.time(), determinate, True
            self.tc_bar.stop()
            self.tc_bar.configure(mode="determinate" if determinate else "indeterminate", value=0)
            self.tc_pct.configure(text="0%" if determinate else "in corso…")
            self.tc_time.configure(text="")
            self._task_card.place(in_=self.body, relx=0, rely=0, relwidth=1, relheight=1)
            self._task_card.lift()
            if not determinate:
                self.tc_bar.start(12)

        def _tc_update(self, frac=None, phase=None):
            if not self._tc_on:
                return
            el = time.time() - self._tc_t0
            txt = f"trascorso {int(el // 60)}:{int(el % 60):02d}"
            if self._tc_det and frac is not None:
                f = max(0.0, min(1.0, frac))
                self.tc_bar.configure(value=f * 100)
                self.tc_pct.configure(text=f"{f * 100:.0f}%")
                if f > 0.04 and el > 3:
                    rest = el * (1 - f) / f
                    txt += f"  ·  restano circa {int(rest // 60)}:{int(rest % 60):02d}"
            if phase:
                self.tc_info.configure(text=phase)
            self.tc_time.configure(text=txt)

        def _tc_hide(self):
            if self._tc_on:
                self.tc_bar.stop()
                self._task_card.place_forget()
                self._tc_on = False

        # -- elaborazione in background: la finestra resta reattiva -------------------
        def _set_busy(self, busy, determinate=True):
            self.busy = busy
            if not busy:
                self._tc_hide()
            if busy:
                self.prog.configure(mode="determinate" if determinate else "indeterminate", value=0)
                self.prog.pack(side="right", padx=(6, 8), pady=2)
                if determinate:
                    self.cancel_btn.pack(side="right")
                else:
                    self.prog.start(12)
            else:
                self.prog.stop()
                self.prog.pack_forget()
                self.cancel_btn.pack_forget()

        def _cancel_job(self):
            if self.cancel_ev is not None:
                self.cancel_ev.set()
                self.status.set("Annullamento in corso…")

        def _run_task(self, label, func, finish, determinate, card=None):
            """Esegue func(progress, cancel) in un thread; finish(risultato, errore) gira
            poi nel thread della GUI (gli unici a toccare i widget). card: testo di dettaglio ->
            mostra la schermata di avanzamento con percentuale."""
            self.cancel_ev = threading.Event()
            ev, q = self.cancel_ev, queue.Queue()
            self._set_busy(True, determinate)
            if card is not None:
                self._tc_show(label, card, determinate)
            self.status.set(f"{label}…")

            def work():
                try:
                    q.put(("done", func(lambda f: q.put(("p", f)), ev)))
                except BaseException as e:      # incluso Cancelled
                    q.put(("err", e))
            threading.Thread(target=work, daemon=True).start()
            self._poll_task(q, finish, label, determinate)

        def _poll_task(self, q, finish, label, determinate):
            last, done = None, None
            try:
                while True:
                    kind, val = q.get_nowait()
                    if kind == "p":
                        last = val
                    else:
                        done = (kind, val)
            except queue.Empty:
                pass
            if done is None:
                self._tc_update(last if determinate else None)
                if last is not None and determinate and not self.cancel_ev.is_set():
                    self.prog.configure(value=last * 100)
                    self.status.set(f"{label}… {last * 100:.0f}%")
                self.after(100, self._poll_task, q, finish, label, determinate)
                return
            self._set_busy(False)
            kind, val = done
            finish(val if kind == "done" else None, val if kind == "err" else None)

        def _job_error(self, err):
            if isinstance(err, Cancelled):
                self.status.set("Annullato.")
            else:
                self.status.set("Errore durante l'elaborazione.")
                messagebox.showerror("Errore", f"{type(err).__name__}: {err}")

        def _job_params(self):
            opts = {k: v.get() for k, v in self.vars.items()}
            opts["num"] = self.num_opts()
            return (opts, self.custom.get("1.0", "end-1c"), self.ignore.get("1.0", "end-1c"),
                    not self.persist.get())

        def _counts_text(self, counts):
            """counts: Counter {categoria: n} -> 'N elementi sostituiti — Nomi: 3, ...'"""
            groups = Counter()
            for cat, n in counts.items():
                groups[GROUP.get(cat, "code")] += n
            tot = sum(groups.values())
            note = ""
            if getattr(self.engine, "mode_reset", False):
                self.engine.mode_reset = False
                note = "  [stile cambiato: mappatura ripartita da zero]"
            if not tot:
                return "Nessun dato sensibile rilevato (controlla le opzioni a sinistra)." + note
            det = ", ".join(f"{GROUP_LABEL[g]}: {c}" for g, c in groups.most_common())
            return f"{tot} elementi sostituiti  —  {det}{note}"

        # -- indici Tk: "riga.colonna" (veloce) invece di "1.0+Nc" (lento su testi lunghi) --
        @staticmethod
        def _line_starts(s):
            starts, i = [0], s.find("\n")
            while i != -1:
                starts.append(i + 1)
                i = s.find("\n", i + 1)
            return starts

        @staticmethod
        def _tk_index(starts, off):
            ln = bisect.bisect_right(starts, off) - 1
            return f"{ln + 1}.{off - starts[ln]}"

        def _show_output(self, full, preview=False):
            self.out.config(state="normal")
            self.out.delete("1.0", "end")
            for g in GROUP_COLOR:
                self.out.tag_remove(g, "1.0", "end")
            if preview and len(full) > PREVIEW_CHARS:
                self.out_full = full
                self.out.insert("1.0", full[:PREVIEW_CHARS] +
                                f"\n\n… [ANTEPRIMA: primi {PREVIEW_CHARS:,} caratteri su {len(full):,}. "
                                "Usa «Copia» o «Salva…» per il testo completo, «🔍 Revisione» per controllare prima/dopo] …")
            else:
                self.out_full = None
                self.out.insert("1.0", full)

        def _out_text(self):
            return self.out_full if self.out_full is not None else self.out.get("1.0", "end-1c")

        def _apply_result(self, res, text):
            for g in GROUP_COLOR:
                self.inp.tag_remove(g, "1.0", "end")
            self._ix_sig = None
            self._show_output(res.text)
            si, so = self._line_starts(text), self._line_starts(res.text)
            idx_in, idx_out, counts = {}, {}, Counter()
            for it in res.items:
                g = GROUP.get(it.cat, "code")
                counts[it.cat] += 1
                idx_in.setdefault(g, []).extend((self._tk_index(si, it.start), self._tk_index(si, it.end)))
                idx_out.setdefault(g, []).extend((self._tk_index(so, it.out_start),
                                                  self._tk_index(so, it.out_end)))
            for g, idx in idx_in.items():          # una sola chiamata a Tk per gruppo
                self.inp.tag_add(g, *idx)
            for g, idx in idx_out.items():
                self.out.tag_add(g, *idx)
            self._refresh_map()
            self.status.set(self._counts_text(counts))
            order = sorted(range(len(res.items)), key=lambda k: res.items[k].start)
            items = [res.items[k] for k in order]
            self.last_file = None
            self.nav = {"text": text, "out": res.text, "items": items,
                        "ins": [it.start for it in items], "outs": [it.out_start for it in items],
                        "si": si, "so": so, "cur": None}
            self.review_ctx = None

        # -- clic su un dato -> indicatore sul corrispondente ------------------------
        def _nav_offset(self, w, starts, event):
            idx = w.index(f"@{event.x},{event.y}")
            ln, col = (int(v) for v in idx.split("."))
            if ln - 1 >= len(starts):
                return None
            return starts[ln - 1] + col

        def _nav_valid(self):
            n = self.nav
            return bool(n) and self.out_full is None and \
                self.inp.get("1.0", "end-1c") == n["text"] and self.out.get("1.0", "end-1c") == n["out"]

        # -- testi/file grandi: stesso «clic = corrispondente» tramite l'indice delle sostituzioni ----
        def _ix_ready(self):
            ctx, sig = self.review_ctx, getattr(self, "_ix_sig", None)
            if self.nav or not ctx or "ix" not in ctx or sig is None:
                return None
            if sig != (self.inp.index("end-1c"), self.out.index("end-1c")):
                return None
            return ctx["ix"]

        @staticmethod
        def _ix_keys(ix, side):
            cache = ix.__dict__.setdefault("_kc", {})
            if side not in cache:
                keys = [(l << 24) | min(c, 0xFFFFFF) for l, c in zip(getattr(ix, side + "_line"),
                                                                    getattr(ix, side + "_col"))]
                perm = None
                srt = sorted(keys)
                if srt != keys:
                    perm = sorted(range(len(keys)), key=keys.__getitem__)
                    keys = srt
                cache[side] = (keys, perm)
            return cache[side]

        def _ix_at(self, ix, side, widget, event):
            """(k, pos) della sostituzione sotto il clic, oppure (None, None)."""
            if side == "in" and not getattr(self, "_ix_in", True):
                return None, None
            line, col = (int(v) for v in widget.index(f"@{event.x},{event.y}").split("."))
            keys, perm = self._ix_keys(ix, side)
            i = bisect.bisect_right(keys, ((line - 1) << 24) | min(col, 0xFFFFFF)) - 1
            if i < 0:
                return None, None
            k = perm[i] if perm else i
            c0, ln = getattr(ix, side + "_col")[k], getattr(ix, side + "_len")[k]
            if getattr(ix, side + "_line")[k] != line - 1 or not (c0 <= col < c0 + max(ln, 1)):
                return None, None
            return k, i

        def _ix_focus(self, ix, k, pos):
            self._clear_line()
            self._ix_cur = pos
            nin = int(self.inp.index("end-1c").split(".")[0])
            nout = int(self.out.index("end-1c").split(".")[0])
            a = f"{ix.in_line[k] + 1}.{ix.in_col[k]}"
            b = f"{ix.in_line[k] + 1}.{ix.in_col[k] + ix.in_len[k]}"
            c = f"{ix.out_line[k] + 1}.{ix.out_col[k]}"
            d = f"{ix.out_line[k] + 1}.{ix.out_col[k] + ix.out_len[k]}"
            orig = fake = None
            if getattr(self, "_ix_in", True) and ix.in_line[k] + 1 <= nin:
                self.inp.tag_add("focus", a, b)
                self.inp.see(a)
                orig = self.inp.get(a, b)
            if ix.out_line[k] + 1 <= nout:
                self.out.tag_add("focus", c, d)
                self.out.see(c)
                fake = self.out.get(c, d)
            try:
                self.right_nb.select(0)
            except tk.TclError:
                pass
            short = lambda v: "…" if v is None else (v if len(v) <= 60 else v[:57] + "…")
            tail = "" if fake is not None else "  (il corrispondente e' fuori dall'anteprima: usa «🔍 Revisione»)"
            self.status.set(f"«{short(orig)}» → «{short(fake)}»{tail}   (F3 / Maiusc+F3: successivo / precedente)")

        def _focus_line(self, side, event):
            """Clic fuori da un dato: toglie l'indicatore; con l'opzione «Evidenzia la riga» colora la riga (tenue)."""
            self._clear_line()
            if not self.line_focus.get():
                return
            w0 = self.inp if side == "in" else self.out
            try:
                ln = int(w0.index(f"@{event.x},{event.y}").split(".")[0])
            except tk.TclError:
                return
            for w in (self.inp, self.out):
                w.tag_add("focusline", f"{ln}.0", f"{ln}.end")
            (self.out if side == "in" else self.inp).see(f"{ln}.0")

        def _clear_line(self):
            for w in (self.inp, self.out):
                w.tag_remove("focus", "1.0", "end")
                w.tag_remove("focusline", "1.0", "end")

        def _nav_click(self, side, event):
            w0 = self.inp if side == "in" else self.out
            sel = w0.tag_ranges("sel")
            if sel and str(sel[0]) != str(sel[1]):
                return                       # sta selezionando del testo: non intervengo
            n = self.nav
            if n and not self._nav_valid():
                self.nav = n = None
            ix = None if n else self._ix_ready()
            if not n and ix is None:
                return
            if ix is not None:
                k, pos = self._ix_at(ix, side, w0, event)
                if k is not None:
                    self._ix_focus(ix, k, pos)
                else:
                    self._focus_line(side, event)
                return
            w, starts = (self.inp, n["si"]) if side == "in" else (self.out, n["so"])
            off = self._nav_offset(w, starts, event)
            keys = n["ins"] if side == "in" else n["outs"]
            i = bisect.bisect_right(keys, off) - 1 if off is not None else -1
            if i >= 0:
                it = n["items"][i]
                end = it.end if side == "in" else it.out_end
                if off < max(end, keys[i] + 1):
                    self._focus_item(i)
                    return
            self._focus_line(side, event)

        def _focus_item(self, i):
            n = self.nav
            it = n["items"][i]
            n["cur"] = i
            self._clear_line()
            a, b = self._tk_index(n["si"], it.start), self._tk_index(n["si"], it.end)
            c, d = self._tk_index(n["so"], it.out_start), self._tk_index(n["so"], it.out_end)
            self.inp.tag_add("focus", a, b)
            self.out.tag_add("focus", c, d)
            self.inp.see(a)
            self.out.see(c)
            try:
                self.right_nb.select(0)
            except tk.TclError:
                pass
            o = it.orig if len(it.orig) <= 60 else it.orig[:57] + "…"
            f = it.fake if len(it.fake) <= 60 else it.fake[:57] + "…"
            self.status.set(f"{i + 1}/{len(n['items'])}  «{o}» → «{f}»   (F3 / Maiusc+F3: successivo / precedente)")

        def _nav_step(self, d):
            ix = None if self.nav else self._ix_ready()
            if ix is not None:
                keys, perm = self._ix_keys(ix, "in")
                nin = int(self.inp.index("end-1c").split(".")[0])
                vis = bisect.bisect_left(keys, nin << 24)          # voci con riga visibile nel riquadro
                if vis == 0 or not getattr(self, "_ix_in", True):
                    return "break"
                cur = getattr(self, "_ix_cur", None)
                if cur is None:
                    try:
                        ln, col = (int(v) for v in self.inp.index("insert").split("."))
                    except tk.TclError:
                        ln, col = 1, 0
                    p = bisect.bisect_left(keys, ((ln - 1) << 24) | min(col, 0xFFFFFF))
                    i = p if d > 0 else p - 1
                else:
                    i = cur + d
                i %= vis
                self._ix_focus(ix, perm[i] if perm else i, i)
                return "break"
            if not self.nav or not self._nav_valid() or not self.nav["items"]:
                return "break"
            n = self.nav
            cur, k = n["cur"], len(n["items"])
            if cur is None:
                try:
                    off = self.inp.count("1.0", "insert", "chars")[0]
                except (tk.TclError, TypeError):
                    off = 0
                p = bisect.bisect_left(n["ins"], off)
                i = p % k if d > 0 else (p - 1) % k
            else:
                i = (cur + d) % k
            self._focus_item(i)
            return "break"

        def anonymize(self, selection_only=False, copy=False):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            text = self.inp.get("1.0", "end-1c")
            if not text.strip():
                self.status.set("Nessun testo da anonimizzare.")
                return
            if self.inp_preview:
                src, self.inp_preview = self.inp_preview, None
                if messagebox.askyesno("Anteprima di un file", "Il riquadro contiene solo l'ANTEPRIMA di:\n"
                                       f"{src}\n\nAnonimizzare il file intero?\n(No = anonimizza solo l'anteprima)"):
                    self.anonymize_file(src)
                    return
            scope = None
            if selection_only:
                sel = self._tag_offsets("sel")
                if not sel:
                    self.status.set("Seleziona prima la parte di testo da anonimizzare.")
                    return
                scope = sel
            if len(text) > LARGE_TEXT:
                self._anonymize_large(text, copy)
                return
            opts, custom, ignore, reset = self._job_params()
            force, protect = self._tag_offsets("m_force"), self._tag_offsets("m_protect")

            def func(progress, cancel):
                return self.engine.run(text, opts, custom, ignore, reset=reset, scope=scope,
                                       force=force, protect=protect)

            def finish(res, err):
                if err is not None:
                    self._job_error(err)
                    return
                if opts.get("spacy") and self.engine.spacy_error and not self.spacy_warned:
                    self.spacy_warned = True
                    messagebox.showinfo("spaCy non disponibile", self.engine.spacy_error)
                self._apply_result(res, text)
                if copy:
                    self.copy_out()
            self._run_task("Anonimizzo", func, finish, determinate=False,
                           card=(f"{len(text):,} caratteri" if len(text) > 150_000 else None))

        def _highlight_ix(self, ix, in_widget=True, out_lines=None, cap=20000):
            """Evidenzia, con l'indice delle sostituzioni, solo cio' che e' mostrato (entro `cap` voci per lato)."""
            for g in GROUP_COLOR:
                self.inp.tag_remove(g, "1.0", "end")
                self.out.tag_remove(g, "1.0", "end")
            self._ix_sig = (self.inp.index("end-1c"), self.out.index("end-1c"))
            self._ix_in, self._ix_cur = in_widget, None
            n = len(ix)
            if n == 0:
                return 0
            if out_lines is None:
                out_lines = int(self.out.index("end-1c").split(".")[0])
            for side, w, ok in (("in", self.inp, in_widget), ("out", self.out, True)):
                if not ok:
                    continue
                ln = getattr(ix, side + "_line")
                col = getattr(ix, side + "_col")
                ln_len = getattr(ix, side + "_len")
                limit = int(w.index("end-1c").split(".")[0]) if side == "in" else out_lines
                per = {}
                shown = 0
                order = range(n) if side == "in" else sorted(range(n), key=lambda k: ix.out_line[k])
                for k in order:
                    if ln[k] >= limit or shown >= cap:
                        if side == "in" and ln[k] >= limit:
                            continue
                        break
                    name = GROUP_KEYS[ix.grp[k]]
                    per.setdefault(name, []).extend((f"{ln[k] + 1}.{col[k]}", f"{ln[k] + 1}.{col[k] + ln_len[k]}"))
                    shown += 1
                for name, idx in per.items():
                    w.tag_add(name, *idx)
            return min(n, cap)

        def _anonymize_large(self, text, copy=False):
            """Testi molto grandi: a blocchi, con barra di avanzamento, senza evidenziazione."""
            opts, custom, ignore, reset = self._job_params()
            parts = []

            def func(progress, cancel):
                ix = ChangeIndex()
                counts = self.engine.process(text_blocks(text), parts.append, opts, custom, ignore,
                                             reset=reset, progress=progress, cancel=cancel, index=ix)
                full = "".join(parts)
                ctx = {"in": TextLines(text), "out": TextLines(full), "ix": ix,
                       "title": "Revisione prima/dopo"}
                return counts, full, ctx

            def finish(res, err):
                if err is not None:
                    self._job_error(err)
                    return
                counts, full, ctx = res
                for g in GROUP_COLOR:
                    self.inp.tag_remove(g, "1.0", "end")
                self._show_output(full, preview=True)
                self.nav = None
                self.last_file = None
                self.review_ctx = ctx
                self._refresh_map()
                hl = self._highlight_ix(ctx["ix"], in_widget=bool(self.inp.get("1.0", "1.1").strip()))
                self.status.set(f"(testo grande: evidenziate le prime {hl:,} sostituzioni visibili; tutto in "
                                "«🔍 Revisione»)  " + self._counts_text(counts))
                if copy:
                    self.copy_out()
            self.inp_preview = None
            self._run_task("Anonimizzo a blocchi", func, finish, determinate=True,
                           card=f"{len(text):,} caratteri")

        def anonymize_file(self, path=None):
            """File -> file, senza caricarlo nelle caselle di testo (consigliato oltre ~2 MB)."""
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            path = path or filedialog.askopenfilename(title="File da anonimizzare")
            if not path:
                return
            base, ext = os.path.splitext(path)
            dst = filedialog.asksaveasfilename(
                title="Salva il file anonimizzato come", defaultextension=ext,
                initialdir=os.path.dirname(path),
                initialfile=os.path.basename(base) + ".anonimizzato" + ext)
            if not dst:
                return
            if os.path.abspath(dst) == os.path.abspath(path):
                messagebox.showerror("Errore", "Il file di destinazione deve essere diverso dall'originale.")
                return
            tmp = dst + ".part"
            try:
                blocks, enc, bom, errors = open_text_source(path)
                out = open(tmp, "wb")
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            if bom:
                out.write(bom)
            opts, custom, ignore, reset = self._job_params()

            def func(progress, cancel):
                ix = ChangeIndex()
                counts = self.engine.process(blocks, lambda s: out.write(s.encode(enc, errors)),
                                             opts, custom, ignore, reset=reset, progress=progress,
                                             cancel=cancel, index=ix)
                ctx = None
                if enc == "utf-8":
                    out.flush()
                    ctx = {"in": FileLines(path, enc, errors, bom), "out": FileLines(tmp, enc, errors, bom),
                           "ix": ix, "title": "Revisione prima/dopo — " + os.path.basename(path)}
                return counts, ctx

            def finish(res, err):
                counts, ctx = res if err is None else (None, None)
                try:
                    out.close()
                except OSError:
                    pass
                if err is not None:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    self._job_error(err)
                    return
                try:
                    os.replace(tmp, dst)
                except OSError as e:
                    messagebox.showerror("Errore", str(e))
                    return
                self._refresh_map()
                self.nav = None
                self.last_file = dst
                msg = self._counts_text(counts)
                if ctx:
                    self._preview_file_result(path, dst, ctx, enc)
                self.status.set(f"Fatto → {dst}   |   {msg}")
                if ctx:
                    ctx["out"].path = dst
                    self.review_ctx = ctx
                note = ("La mappatura e' in memoria: se ti serve dopo aver chiuso il programma salvala "
                        "(scheda Mappatura → «Salva sessione»). «✔ Verifica» controlla il file prodotto.")
                if ctx and counts:
                    if messagebox.askyesno("Completato", f"File anonimizzato salvato in:\n{dst}\n\n{msg}\n\n"
                                           f"{note}\n\nAprire ora la revisione prima/dopo?"):
                        self.open_review()
                else:
                    messagebox.showinfo("Completato", f"File anonimizzato salvato in:\n{dst}\n\n{msg}\n\n{note}"
                                        + ("" if ctx else "\n\n(Revisione prima/dopo disponibile solo per file UTF-8.)"))
            try:
                fsz = os.path.getsize(path) / 1e6
            except OSError:
                fsz = 0
            self._run_task("Anonimizzo il file", func, finish, determinate=True,
                           card=f"{os.path.basename(path)} · {fsz:.1f} MB")

        def _preview_file_result(self, src, dst, ctx, enc):
            """Mostra nei riquadri l'anteprima (primi PREVIEW_CHARS) di originale e anonimizzato, evidenziata."""
            try:
                with open(src, "r", encoding=enc, errors="replace", newline=None) as f:
                    a = f.read(PREVIEW_CHARS)
                with open(dst, "r", encoding=enc, errors="replace", newline=None) as f:
                    b = f.read(PREVIEW_CHARS)
            except OSError:
                return
            note = f"\n\n… [ANTEPRIMA: primi {PREVIEW_CHARS:,} caratteri del file; l'originale e il risultato completi sono su disco] …"
            self.inp.delete("1.0", "end")
            self.inp.insert("1.0", a + (note if len(a) >= PREVIEW_CHARS else ""))
            self.out.config(state="normal")
            self.out.delete("1.0", "end")
            self.out.insert("1.0", b + (note if len(b) >= PREVIEW_CHARS else ""))
            self.out_full = None
            self.inp_preview = src if (len(a) >= PREVIEW_CHARS or len(b) >= PREVIEW_CHARS) else None
            self._highlight_ix(ctx["ix"], out_lines=b.count("\n") + 1)

        def open_batch(self):
            w = self.batch_win
            if w is not None:
                try:
                    w.deiconify()
                    w.lift()
                    return
                except tk.TclError:
                    pass
            self.batch_win = BatchWindow(self)

        def open_pcap(self):
            w = self.pcap_win
            if w is not None:
                try:
                    w.deiconify()
                    w.lift()
                    return
                except tk.TclError:
                    pass
            self.pcap_win = PcapWindow(self)

        def open_review(self):
            ctx = self.review_ctx
            if not ctx:
                messagebox.showinfo("Revisione", "Nessun risultato da rivedere: anonimizza prima un file "
                                    "o un testo grande (per i testi piccoli basta cliccare sui dati evidenziati).")
                return
            if not len(ctx["ix"]):
                messagebox.showinfo("Revisione", "Nessuna sostituzione effettuata.")
                return
            if self.review_win is not None:
                try:
                    self.review_win.destroy()
                except tk.TclError:
                    pass
            self.review_win = ReviewWindow(self, ctx, self._mono())

        def _refresh_map(self):
            self.tree.delete(*self.tree.get_children())
            rows = self.engine.faker.rows
            for cat, orig, fake in rows[:MAP_VIEW_MAX]:
                self.tree.insert("", "end", values=(GROUP_LABEL.get(GROUP.get(cat, "code"), cat) if cat != "name" else "Nome", orig, fake))
            if len(rows) > MAP_VIEW_MAX:
                self.tree.insert("", "end", values=(
                    "…", f"altre {len(rows) - MAP_VIEW_MAX:,} voci non mostrate", "(usa Esporta JSON)"))

        def _clip(self, s, msg):
            self.clipboard_clear()
            self.clipboard_append(s)
            self.status.set(msg)

        def copy_out(self):
            self._guarded(lambda: self._clip(self._out_text(), "Prompt anonimizzato copiato negli appunti."),
                          "Copia comunque")

        # -- verifica finale del risultato ----------------------------------------------
        def _guarded(self, action, label):
            """Esegue action(), dopo la verifica finale se attiva e se c'e' un risultato."""
            if self.verify_on.get() and not self.busy and self._out_text().strip():
                self.verify_now(action, label)
            else:
                action()

        def verify_now(self, action=None, label="Procedi"):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            opts, custom, ignore, _ = self._job_params()
            if action is None and self.last_file and os.path.exists(self.last_file):
                path = self.last_file

                def func(progress, cancel):
                    return self.engine.verify(open_text_source(path)[0], opts, custom, ignore,
                                              progress=progress, cancel=cancel)
                self._run_task("Verifico il file", func,
                               lambda r, err: self._verify_done(r, err, None, label), determinate=True)
                return
            text = self._out_text()
            if not text.strip():
                self.status.set("Niente da verificare: anonimizza prima un testo.")
                return
            if len(text) <= LARGE_TEXT:
                try:
                    r = self.engine.verify(text_blocks(text), opts, custom, ignore)
                except Exception as e:             # la verifica non deve mai bloccare la copia
                    self._verify_done(None, e, action, label)
                    return
                self._verify_done(r, None, action, label)
                return

            def func(progress, cancel):
                return self.engine.verify(text_blocks(text), opts, custom, ignore,
                                          progress=progress, cancel=cancel)
            self._run_task("Verifico il risultato", func,
                           lambda r, err: self._verify_done(r, err, action, label), determinate=True)

        def _verify_done(self, res, err, action, label):
            if err is not None:
                if isinstance(err, Cancelled):
                    self.status.set("Verifica annullata.")
                    return
                self.status.set(f"Verifica non riuscita ({type(err).__name__}): {err}")
                if action and messagebox.askyesno("Verifica", "La verifica non e' riuscita.\nProcedo comunque?"):
                    action()
                return
            findings, trunc, notes = res
            if not findings:
                self.status.set("✔ Verifica: nessun dato sospetto nel risultato." +
                                ("  " + " ".join(notes) if notes else ""))
                if action:
                    action()
                return
            decision = self._show_verify(findings, trunc, notes, action is not None, label)
            if decision == "proceed" and action:
                action()
            elif decision == "rerun":
                if self.nav is not None or self.last_file is None:
                    self.after(50, self.anonymize)
                else:
                    self.status.set("Liste aggiornate: riesegui l'anonimizzazione del file.")
            else:
                self.status.set(f"Verifica: {len(findings)} elementi sospetti nel risultato.")

        def show_guide(self):
            messagebox.showinfo("Guida rapida", (
                "1. CARICA il testo (incolla o apri un file) nel riquadro a sinistra.\n"
                "2. ANONIMIZZA: i dati sensibili diventano dati finti coerenti.\n"
                "3. COPIA il risultato e incollalo nella chat dell'IA.\n"
                "4. Quando l'IA risponde, incolla la risposta nella scheda «Ripristina risposta AI» "
                "e premi Ripristina: tornano i dati originali (anche in file Word/PDF).\n\n"
                "Altre sorgenti: PCAP (catture di rete) e Cartella (molti file insieme).\n"
                "Regole: scegli un PROFILO a sinistra; nella scheda «Liste» aggiungi termini, matricole (id:) "
                "e valori da non toccare.\n"
                "Controlla: revisione manuale, verifica con regole, IA locale opzionale."), parent=self)

        def open_llm_settings(self):
            LocalAIDialog(self)

        def ai_scan(self, mode, text=None, rerun=None, parent=None):
            """IA locale (opzionale). mode 'find': cerca altri dati nel testo ORIGINALE; 'review': controlla il RISULTATO.
            Le proposte si vedono in una finestra: l'utente sceglie cosa aggiungere alle liste del profilo."""
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            c = sanitize_llm(self.llm_cfg)
            if not c["model"]:
                if messagebox.askyesno("IA locale", "L'IA locale non e' ancora configurata.\nVuoi impostarla ora?",
                                       parent=parent or self):
                    self.open_llm_settings()
                return
            if text is None:
                text = self.inp.get("1.0", "end-1c") if mode == "find" else self._out_text()
            if not text.strip():
                self.status.set("Niente da controllare: " + ("scrivi o incolla un testo." if mode == "find"
                                                              else "anonimizza prima un testo."))
                return
            opts, _custom, _ign, _ = self._job_params()
            label = "L'IA locale cerca altri dati" if mode == "find" else "L'IA locale verifica il risultato"

            win = AIProgress(parent or self, "IA locale: " + ("ricerca di altri dati" if mode == "find" else "verifica"),
                             lambda: self.cancel_ev.set(), self.status)

            def report(phase, **kw):
                win.set(phase, **kw)                      # solo dati: la finestra li legge dal thread della GUI

            def func(progress, cancel):
                return llm_scan(text, c, mode, self.engine, opts, progress, cancel, report)

            def finish(res, err):
                try:
                    win.destroy()
                except tk.TclError:
                    pass
                if err is not None:
                    if isinstance(err, Cancelled):
                        self.status.set("IA locale: annullato.")
                    else:
                        self.status.set(f"IA locale: {err}")
                        messagebox.showerror("IA locale", f"{err}", parent=parent or self)
                    return
                findings, notes = res
                if not findings:
                    self.status.set("🤖 IA locale: nessun dato da segnalare." + ("  " + " ".join(notes) if notes else ""))
                    return
                if mode == "find":
                    head = f"🤖 L'IA locale propone {len(findings)} dati da censurare."
                    intro = ("Sono valori che i rilevatori automatici non hanno trovato. Controlla: i modelli piccoli "
                             "sbagliano. «Sostituisci sempre» li aggiunge ai termini del profilo; poi rianonimizza.")
                else:
                    head = f"🤖 L'IA locale segnala {len(findings)} possibili dati rimasti nel risultato."
                    intro = ("Possibili dati reali rimasti (i falsi generati sono gia' esclusi). Controlla: puo' sbagliare. "
                             "«Sostituisci sempre» li aggiunge ai termini del profilo; poi rianonimizza.")
                dlg = VerifyDialog(parent or self, findings, False, notes, False, "", head, intro)
                dlg.app = self
                (parent or self).wait_window(dlg)
                if dlg.result == "rerun":
                    if rerun:
                        rerun()
                    else:
                        self.after(50, self.anonymize)
            self._run_task(label, func, finish, determinate=True)

        def _show_verify(self, findings, trunc, notes, can_proceed, label):
            dlg = VerifyDialog(self, findings, trunc, notes, can_proceed, label)
            self.wait_window(dlg)
            return dlg.result

        def paste_and_run(self):
            if self.busy:
                self.status.set("Elaborazione gia' in corso… attendi oppure premi Annulla.")
                return
            try:
                txt = self.clipboard_get()
            except tk.TclError:
                return
            if len(txt) > LARGE_TEXT:      # non lo metto nemmeno nella casella: troppo lento
                self.inp.delete("1.0", "end")
                self._anonymize_large(txt, copy=True)
                return
            self.inp.delete("1.0", "end")
            self.inp.insert("1.0", txt)
            self.anonymize(copy=True)

        def open_file(self):
            p = filedialog.askopenfilename(title="Apri file di testo")
            if not p:
                return
            size = os.path.getsize(p)
            if size > 2_000_000:
                ans = messagebox.askyesnocancel(
                    "File grande",
                    f"Il file pesa {size / 1e6:.1f} MB.\n\n"
                    "SI  = anonimizzalo direttamente su file (consigliato: veloce, la finestra resta reattiva)\n"
                    "NO  = caricalo nell'editor (lento, la finestra potrebbe bloccarsi per un po')\n"
                    "ANNULLA = non fare nulla")
                if ans is None:
                    return
                if ans:
                    self.anonymize_file(p)
                    return
            self._load_into_editor(p, size)

        def _load_into_editor(self, p, size):
            """Legge il file a blocchi (thread) e lo inserisce nel riquadro a pezzi, con schermata di avanzamento."""
            if self.busy:
                return
            name = f"{os.path.basename(p)} · {size / 1e6:.1f} MB"

            def func(progress, cancel):
                import codecs
                dec, parts, done = codecs.getincrementaldecoder("utf-8")("replace"), [], 0
                with open(p, "rb") as f:
                    while True:
                        blk = f.read(1 << 22)
                        if not blk:
                            break
                        if cancel.is_set():
                            raise Cancelled()
                        parts.append(dec.decode(blk))
                        done += len(blk)
                        progress(0.5 * done / max(1, size))
                parts.append(dec.decode(b"", final=True))
                return "".join(parts)

            def finish(data, err):
                if err is not None:
                    self._job_error(err)
                    return
                self.inp_preview = None
                self.inp.delete("1.0", "end")
                total, pos, step = len(data), 0, 1_000_000
                self._set_busy(True, True)
                self._tc_show("Carico nel riquadro", name, True)
                self.cancel_ev = threading.Event()

                def tick():
                    nonlocal pos
                    if self.cancel_ev.is_set():
                        self._set_busy(False)
                        self.status.set("Caricamento annullato (testo parziale nel riquadro).")
                        return
                    self.inp.insert("end", data[pos:pos + step])
                    pos += step
                    self._tc_update(0.5 + 0.5 * min(1.0, pos / max(1, total)))
                    self.prog.configure(value=(0.5 + 0.5 * min(1.0, pos / max(1, total))) * 100)
                    if pos < total:
                        self.after(1, tick)
                    else:
                        self._set_busy(False)
                        self.inp.see("1.0")
                        self.status.set(f"Caricato: {os.path.basename(p)} ({total:,} caratteri). "
                                        "Premi «▶ Anonimizza» per procedere.")
                self.after(1, tick)
            self._run_task("Leggo il file", func, finish, determinate=True, card=name)

        def save_out(self):
            self._guarded(self._save_out_now, "Salva comunque")

        def _save_out_now(self):
            p = filedialog.asksaveasfilename(defaultextension=".txt", title="Salva prompt anonimizzato")
            if p:
                with open(p, "w", encoding="utf-8", errors="replace", newline="") as f:
                    f.write(self._out_text())

        def clear(self):
            for w in (self.inp, self.out):
                w.delete("1.0", "end")
            self.out_full = None
            self.nav = None
            self._ix_sig = None
            self.last_file = None
            self.review_ctx = None
            self.status.set("Pulito.")

        def reset_map(self):
            self.engine.reset()
            self._refresh_map()
            self.status.set("Mappatura azzerata: i prossimi falsi saranno diversi.")

        def _map_json(self):
            return json.dumps([{"tipo": c, "originale": o, "falso": f}
                               for c, o, f in self.engine.faker.rows], ensure_ascii=False, indent=2)

        def copy_map(self):
            self._clip(self._map_json(), "Mappatura copiata (JSON).")

        def export_map(self):
            p = filedialog.asksaveasfilename(defaultextension=".json", title="Esporta mappatura")
            if p:
                with open(p, "w", encoding="utf-8") as f:
                    f.write(self._map_json())

        # -- libreria di sessioni: salvataggio automatico, finestre «Sessioni» e «Ripristina» ----------
        def ensure_session_password(self, parent):
            """Se il salvataggio automatico e' cifrato e manca la password, la chiede (due volte). False se annullato."""
            if not (self.sess_auto.get() and self.sess_encrypt.get()) or self.session_pw:
                return True
            while True:
                pw = simpledialog.askstring("Password delle sessioni",
                                            "Password per cifrare le sessioni salvate automaticamente.\n"
                                            "Non viene scritta su disco: senza di essa non potrai riaprirle.",
                                            show="*", parent=parent)
                if not pw:
                    return False
                pw2 = simpledialog.askstring("Password delle sessioni", "Ripeti la password:", show="*", parent=parent)
                if pw2 is None:
                    return False
                if pw == pw2:
                    self.session_pw = pw
                    return True
                messagebox.showerror("Sessione", "Le due password non coincidono.", parent=parent)

        def autosave_session(self, kind, source="", extra_dir=None):
            """Salva la mappatura attuale nella libreria (e accanto all'output). Restituisce una frase di stato."""
            if not self.sess_auto.get():
                return ""
            st = self.engine.faker.export_state()
            if not st["rows"]:
                return ""
            pw = self.session_pw if self.sess_encrypt.get() else None
            if self.sess_encrypt.get() and not pw:
                return "Sessione NON salvata: manca la password."
            try:
                paths = session_autosave(st, kind, source, pw, extra_dir)
            except OSError as e:
                return f"Sessione non salvata: {e}"
            self.last_session = paths[0]
            if self.sessions_win is not None and self.sessions_win.winfo_exists():
                self.sessions_win.refresh()
            return (f"Sessione salvata ({len(st['rows']):,} voci" + (", cifrata" if pw else ", IN CHIARO") +
                    f"): {os.path.basename(paths[0])}")

        def open_sessions(self):
            if self.sessions_win is not None and self.sessions_win.winfo_exists():
                self.sessions_win.refresh()
                self.sessions_win.lift()
                return
            self.sessions_win = SessionsWindow(self)

        def open_restore(self, session_path=None):
            if self.restore_win is not None and self.restore_win.winfo_exists():
                self.restore_win._fill_maps(session_path)
                self.restore_win.lift()
                return
            self.restore_win = RestoreWindow(self, session_path)

        # -- sessione: salva / ricarica la mappatura (opzionalmente con password) ----------
        def save_session(self):
            f = self.engine.faker
            if not f.rows:
                messagebox.showinfo("Sessione", "La mappatura e' vuota: non c'e' nulla da salvare.")
                return
            pw = simpledialog.askstring(
                "Password (facoltativa)",
                "Il file contiene i dati ORIGINALI.\nScrivi una password per cifrarlo, oppure lascia vuoto "
                "per salvarlo in chiaro:", show="*", parent=self)
            if pw is None:
                return
            if pw:
                pw2 = simpledialog.askstring("Password", "Ripeti la password:", show="*", parent=self)
                if pw2 is None:
                    return
                if pw2 != pw:
                    messagebox.showerror("Sessione", "Le due password non coincidono.")
                    return
            p = filedialog.asksaveasfilename(
                defaultextension=".json", title="Salva sessione", initialfile="sessione_anonimizzazione.json",
                filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                data = session_dumps(f.export_state(), pw or None)
                tmp = p + ".part"
                with open(tmp, "w", encoding="utf-8") as fh:
                    fh.write(data)
                os.replace(tmp, p)
            except OSError as e:
                messagebox.showerror("Errore", str(e))
                return
            self.status.set(f"Sessione salvata ({len(f.rows):,} voci, " +
                            ("cifrata con password" if pw else "IN CHIARO") + f") → {p}")

        def load_session(self):
            p = filedialog.askopenfilename(title="Carica sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError) as e:
                messagebox.showerror("Errore", str(e))
                return
            pw = None
            st = None
            for attempt in range(3):
                if session_is_encrypted(text):
                    pw = simpledialog.askstring("Password", "Il file e' protetto. Password:", show="*", parent=self)
                    if pw is None:
                        return
                try:
                    st = session_loads(text, pw)
                    break
                except SessionError as e:
                    if session_is_encrypted(text) and attempt < 2 and "Password" in str(e):
                        messagebox.showerror("Sessione", str(e) + " Riprova.")
                        continue
                    messagebox.showerror("Sessione", str(e))
                    return
            if st is None:
                return
            if self.engine.faker.rows and not messagebox.askyesno(
                    "Carica sessione", "La mappatura attuale verra' sostituita da quella del file.\nContinuo?"):
                return
            try:
                self.engine.load_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}")
                return
            self.persist.set(True)         # altrimenti il prossimo job azzererebbe la mappatura
            self._refresh_map()
            self.status.set(f"Sessione caricata: {len(self.engine.faker.rows):,} voci. "
                            "Ora puoi ripristinare le risposte dell'AI (scheda «Ripristina»).")

        def restore(self):
            txt = self.resp.get("1.0", "end-1c")
            self.restored.delete("1.0", "end")
            self.restored.insert("1.0", self.engine.restore(txt, self.restore_numbers.get()))
            self.status.set("Dati originali ripristinati nella risposta.")

        def copy_restored(self):
            self._clip(self.restored.get("1.0", "end-1c"), "Risposta ripristinata copiata.")
