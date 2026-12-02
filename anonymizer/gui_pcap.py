# -*- coding: utf-8 -*-
"""GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from .batch import fmt_size
from .compat import ScrolledText, filedialog, messagebox, simpledialog, tk, ttk
from .config import sanitize_profile
from .constants import GROUP, GROUP_COLOR, OPTIONS, THEME
from .faker import Faker
from .pcap_defs import PCAP_AUTO_PKTS, PCAP_CHOICES, PCAP_COVERED, PCAP_FIELD_LABELS, PCAP_RISKY, PcapError, pcap_rules, sanitize_pcap
from .pcap_report import coverage_lines, coverage_state
from .pcap_run import pcap_key, pcap_load, pcap_render
from .pcap_tshark import find_tshark
from .pcap_zeek import ZEEK_IMAGE, find_zeek, zeek_probe, zeek_pull_image, zeek_status_text
from .restore_docs import DOC_EXTS, RESTORE_NOTES
from .session import SessionError, session_info, session_is_encrypted, session_loads
from .session_store import SESSION_KINDS, restore_file, restore_folder, session_default_label, session_list, session_unique_path, session_write, sessions_dir
from .terms import format_terms, merge_lines
from .textio import Cancelled, ChangeIndex, LARGE_TEXT, TextLines, open_text_source, text_blocks
if tk is not None:
    from .gui_dialogs import IdPatternDialog, VerifyDialog
    from .gui_review import ReviewWindow
    from .gui_theme import gradient_strip, tip

if tk is not None:

    def open_folder(path):
        try:
            if sys.platform.startswith("win"):
                os.startfile(path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError:
            pass


    def session_state_interactive(app, parent, path):
        """Legge una sessione chiedendo la password se serve (3 tentativi). None se annullato o non valida."""
        try:
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            messagebox.showerror("Sessione", str(e), parent=parent)
            return None
        pw = None
        for attempt in range(3):
            if session_is_encrypted(text):
                if app.session_pw and attempt == 0:
                    pw = app.session_pw
                else:
                    pw = simpledialog.askstring("Password", f"«{os.path.basename(path)}» e' protetta. Password:",
                                                show="*", parent=parent)
                    if pw is None:
                        return None
            try:
                return session_loads(text, pw)
            except SessionError as e:
                if session_is_encrypted(text) and attempt < 2 and "Password" in str(e):
                    messagebox.showerror("Sessione", str(e) + " Riprova.", parent=parent)
                    pw = None
                    app.session_pw = app.session_pw if attempt else None
                    continue
                messagebox.showerror("Sessione", str(e), parent=parent)
                return None
        return None


    class SessionsWindow(tk.Toplevel):
        """Libreria delle sessioni di mappatura: carica, unisci, rinomina, elimina, importa, ripristina."""
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("Sessioni di mappatura")
            self.configure(bg=THEME["bg"])
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(900, sw - 60)}x{min(560, sh - 110)}+60+60")
            self.minsize(700, 420)
            self.items = []
            gradient_strip(self, 4).pack(fill="x")
            self.status = tk.StringVar(value="")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(
                fill="x", side="bottom", padx=10, pady=4)
            top = ttk.Frame(self, padding=(10, 8, 10, 0))
            top.pack(fill="x")
            self.active_lbl = ttk.Label(top, text="")
            self.active_lbl.pack(side="left")
            ttk.Button(top, text="Azzera la mappatura attuale", command=self.reset_current).pack(side="right")
            of = ttk.LabelFrame(self, text="Salvataggio automatico", padding=8)
            of.pack(fill="x", padx=10, pady=6)
            ttk.Checkbutton(of, text="Al termine di ogni PCAP e di ogni cartella salva la sessione "
                                     "(nella libreria; se cifrata, per le cartelle anche accanto all'output)",
                            variable=app.sess_auto).pack(anchor="w")
            ttk.Checkbutton(of, text="Cifra con password (chiesta una volta, tenuta in memoria finche' il programma "
                                     "resta aperto)", variable=app.sess_encrypt,
                            command=self._enc_toggled).pack(anchor="w")
            ttk.Label(of, style="Muted.TLabel", wraplength=820, justify="left", text=(
                "Una sessione contiene i dati ORIGINALI: senza password sono leggibili da chiunque abbia il file. "
                "Con la cifratura il nome del file elaborato resta dentro la parte protetta.")).pack(anchor="w")
            fr = ttk.Frame(self, padding=(10, 0))
            fr.pack(fill="both", expand=True)
            cols = ("name", "kind", "created", "entries", "enc")
            self.tree = ttk.Treeview(fr, columns=cols, show="headings", selectmode="browse")
            for c, w, lab, an in (("name", 330, "Sessione", "w"), ("kind", 80, "Tipo", "w"),
                                  ("created", 140, "Creata", "w"), ("entries", 70, "Voci", "e"),
                                  ("enc", 80, "Cifrata", "center")):
                self.tree.heading(c, text=lab)
                self.tree.column(c, width=w, anchor=an, stretch=(c == "name"))
            ys = ttk.Scrollbar(fr, command=self.tree.yview)
            self.tree.configure(yscrollcommand=ys.set)
            ys.pack(side="right", fill="y")
            self.tree.pack(fill="both", expand=True)
            self.tree.bind("<Double-1>", lambda e: self.load())
            b1 = ttk.Frame(self, padding=(10, 6, 10, 0))
            b1.pack(fill="x")
            ttk.Button(b1, text="Carica (sostituisce)", style="Accent.TButton", command=self.load).pack(side="left")
            ttk.Button(b1, text="Unisci alla mappatura attuale", command=self.merge).pack(side="left", padx=6)
            ttk.Button(b1, text="⟲ Ripristina una risposta AI con questa…", command=self.restore_with).pack(side="left")
            b2 = ttk.Frame(self, padding=(10, 4, 10, 4))
            b2.pack(fill="x")
            ttk.Button(b2, text="Rinomina…", command=self.rename).pack(side="left")
            ttk.Button(b2, text="Elimina…", command=self.delete).pack(side="left", padx=6)
            ttk.Button(b2, text="Importa da file…", command=self.import_file).pack(side="left")
            ttk.Button(b2, text="Salva la mappatura attuale…", command=self.save_current).pack(side="left", padx=6)
            ttk.Button(b2, text="📂 Apri cartella", command=lambda: open_folder(sessions_dir())).pack(side="left")
            self.refresh()

        # -- elenco
        def _enc_toggled(self):
            if self.app.sess_encrypt.get():
                if not self.app.ensure_session_password(self):
                    self.app.sess_encrypt.set(False)
            else:
                self.app.session_pw = None

        def refresh(self):
            app = self.app
            n = len(app.engine.faker.rows)
            self.active_lbl.configure(text=f"Mappatura attuale: {n:,} voci" + (f"  ·  ultima sessione salvata: "
                                      f"{os.path.basename(app.last_session)}" if app.last_session else ""))
            keep = None
            sel = self.tree.selection()
            if sel and int(sel[0]) < len(self.items):
                keep = self.items[int(sel[0])]["path"]
            self.items = session_list()
            self.tree.delete(*self.tree.get_children())
            for k, it in enumerate(self.items):
                self.tree.insert("", "end", iid=str(k), values=(
                    it["name"], SESSION_KINDS.get(it["kind"], it["kind"] or "-"), it["created"][:16],
                    f"{it['entries']:,}", "sì" if it["encrypted"] else "no"))
                if it["path"] == keep:
                    self.tree.selection_set(str(k))
            self.status.set(f"{len(self.items)} sessioni in {sessions_dir(False)}" if self.items else
                            f"Nessuna sessione salvata in {sessions_dir(False)}")

        def _sel(self):
            s = self.tree.selection()
            if not s:
                messagebox.showinfo("Sessioni", "Seleziona una sessione dall'elenco.", parent=self)
                return None
            return self.items[int(s[0])]

        # -- azioni
        def load(self):
            it = self._sel()
            if not it:
                return
            if self.app.engine.faker.rows and not messagebox.askyesno(
                    "Carica sessione", "La mappatura attuale verra' sostituita da quella della sessione.\n"
                                       "(Per tenere entrambe usa «Unisci».)\nContinuo?", parent=self):
                return
            st = session_state_interactive(self.app, self, it["path"])
            if st is None:
                return
            try:
                self.app.engine.load_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                return
            self.app.persist.set(True)
            self.app._refresh_map()
            self.refresh()
            self.status.set(f"Caricata «{it['name']}»: {len(self.app.engine.faker.rows):,} voci.")

        def merge(self):
            it = self._sel()
            if not it:
                return
            st = session_state_interactive(self.app, self, it["path"])
            if st is None:
                return
            try:
                added, conflicts = self.app.engine.merge_state(st)
            except (ValueError, TypeError, KeyError) as e:
                messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                return
            self.app.persist.set(True)
            self.app._refresh_map()
            self.refresh()
            msg = f"Unite {added:,} voci nuove da «{it['name']}»."
            if conflicts:
                msg += (f" {conflicts:,} voci in conflitto (stesso originale con falso diverso, o stesso falso per "
                        "originali diversi) sono rimaste come nella mappatura attuale: per ripristinare quelle "
                        "risposte usa «Ripristina una risposta AI con questa».")
            self.status.set(msg)
            if conflicts:
                messagebox.showwarning("Unione", msg, parent=self)

        def restore_with(self):
            it = self._sel()
            if it:
                self.app.open_restore(it["path"])

        def rename(self):
            it = self._sel()
            if not it:
                return
            new = simpledialog.askstring("Rinomina", "Nuovo nome della sessione:", initialvalue=it["name"], parent=self)
            if not new or new.strip() == it["name"]:
                return
            try:
                os.replace(it["path"], session_unique_path(os.path.dirname(it["path"]), new.strip()))
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def delete(self):
            it = self._sel()
            if not it or not messagebox.askyesno(
                    "Elimina", f"Eliminare «{it['name']}»?\nSenza di essa non potrai piu' ripristinare le risposte "
                               "dell'AI relative a quell'elaborazione.", icon="warning", parent=self):
                return
            try:
                os.remove(it["path"])
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def import_file(self):
            p = filedialog.askopenfilename(parent=self, title="Importa sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if not p:
                return
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    info = session_info(fh.read())
                if info is None:
                    messagebox.showerror("Sessione", "Non e' un file di sessione di Prompt Anonymizer.", parent=self)
                    return
                shutil.copy2(p, session_unique_path(sessions_dir(), os.path.splitext(os.path.basename(p))[0]))
            except (OSError, UnicodeDecodeError) as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def save_current(self):
            app = self.app
            st = app.engine.faker.export_state()
            if not st["rows"]:
                messagebox.showinfo("Sessione", "La mappatura attuale e' vuota.", parent=self)
                return
            name = simpledialog.askstring("Salva sessione", "Nome della sessione:",
                                          initialvalue=session_default_label("mappatura", "", False), parent=self)
            if not name:
                return
            pw = app.session_pw if app.sess_encrypt.get() else None
            if not pw:
                pw = simpledialog.askstring("Password (facoltativa)", "Password per cifrare la sessione "
                                            "(vuoto = in chiaro):", show="*", parent=self)
                if pw is None:
                    return
            try:
                session_write(session_unique_path(sessions_dir(), name.strip()), st, pw or None,
                              {"kind": "mappatura"})
            except OSError as e:
                messagebox.showerror("Sessione", str(e), parent=self)
                return
            self.refresh()

        def reset_current(self):
            if self.app.engine.faker.rows and not messagebox.askyesno(
                    "Azzera", "Azzerare la mappatura attuale?\nSe non e' salvata in una sessione, non potrai "
                              "ripristinare le risposte dell'AI.", icon="warning", parent=self):
                return
            self.app.reset_map()
            self.refresh()


    class RestoreWindow(tk.Toplevel):
        """Dal testo (o dai file/cartelle) con i dati finti ai dati originali, con la mappatura attuale
        oppure con una sessione salvata."""
        CURRENT = "Mappatura attuale"
        FILETYPES = [("Testo, Word, Excel, PowerPoint, OpenDocument, PDF",
                      "*.txt *.md *.csv *.json *.log *.docx *.xlsx *.pptx *.odt *.ods *.odp *.pdf"),
                     ("Tutti i file", "*.*")]

        def __init__(self, app, session_path=None):
            super().__init__(app)
            self.app = app
            self.title("Ripristina i dati originali (risposta dell'AI)")
            self.configure(bg=THEME["bg"])
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1000, sw - 60)}x{min(680, sh - 110)}+50+50")
            self.minsize(760, 460)
            self.sessions = []
            self._cache = {}            # percorso sessione -> Faker (una sola decifratura)
            self._warned = set()
            gradient_strip(self, 4).pack(fill="x")
            self.status = tk.StringVar(value="")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w", wraplength=960).pack(
                fill="x", side="bottom", padx=10, pady=4)
            top = ttk.Frame(self, padding=(10, 8))
            top.pack(fill="x")
            ttk.Label(top, text="Mappatura da usare:").pack(side="left")
            self.map_var = tk.StringVar()
            self.map_box = ttk.Combobox(top, state="readonly", textvariable=self.map_var, width=52)
            self.map_box.pack(side="left", padx=6)
            ttk.Button(top, text="Altro file…", command=self.pick_file).pack(side="left")
            ttk.Button(top, text="Sessioni…", command=app.open_sessions).pack(side="left", padx=6)
            self.nums = tk.BooleanVar(value=app.restore_numbers.get())
            ttk.Checkbutton(top, text="Ripristina anche i numeri", variable=self.nums).pack(side="left", padx=10)
            nb = ttk.Notebook(self)
            nb.pack(fill="both", expand=True, padx=10, pady=(0, 4))
            t1, t2 = ttk.Frame(nb, padding=6), ttk.Frame(nb, padding=6)
            nb.add(t1, text="Testo o file")
            nb.add(t2, text="Cartella")
            # -- testo
            ttk.Label(t1, style="Muted.TLabel", wraplength=940, justify="left", text=(
                "Incolla qui il testo della risposta dell'AI, oppure apri un file: i documenti Word, Excel, PowerPoint, "
                "OpenDocument (.docx .xlsx .pptx .odt .ods .odp) e i PDF vengono ripristinati restando nello stesso "
                "formato e vengono salvati come nuovo file. Nei PDF il testo viene sostituito sul posto: se il font "
                "non ha tutti i caratteri la riga usa Helvetica; meglio chiedere all'AI un .docx/.xlsx.")).pack(anchor="w", pady=(0, 4))
            ttk.Label(t1, text="Incolla qui la risposta dell'AI (con i dati finti):").pack(anchor="w")
            self.src = ScrolledText(t1, wrap="word", height=8, font=app._mono(), undo=True)
            self.src.pack(fill="both", expand=True)
            rb = ttk.Frame(t1)
            rb.pack(fill="x", pady=4)
            ttk.Button(rb, text="⟲ Ripristina", style="Accent.TButton", command=self.run_text).pack(side="left")
            ttk.Button(rb, text="Apri file (testo, Word, Excel, PDF…)…", command=self.open_text).pack(side="left", padx=6)
            ttk.Button(rb, text="Copia", command=self.copy).pack(side="left")
            ttk.Button(rb, text="Salva…", command=self.save).pack(side="left", padx=6)
            ttk.Button(rb, text="Ripristina un file e salva…", command=self.run_file).pack(side="left", padx=6)
            ttk.Label(t1, text="Risposta con i dati originali:").pack(anchor="w")
            self.dst = ScrolledText(t1, wrap="word", height=8, font=app._mono())
            self.dst.pack(fill="both", expand=True)
            # -- cartella
            ttk.Label(t2, style="Muted.TLabel", wraplength=900, justify="left", text=(
                "Ripristina tutti i file di una cartella (risposte dell'AI salvate come .txt/.md/.csv/…, documenti "
                "Word/Excel/PowerPoint/OpenDocument e PDF restano nello stesso formato), mantenendo la struttura. I file originali non vengono modificati: i ripristinati vanno in un'altra "
                "cartella.")).pack(anchor="w", pady=(0, 6))
            self.in_var, self.out_var = tk.StringVar(), tk.StringVar()
            for lab, var, cmd in (("Cartella con le risposte dell'AI", self.in_var, self.pick_in),
                                  ("Cartella di output", self.out_var, self.pick_out)):
                fr = ttk.Frame(t2)
                fr.pack(fill="x", pady=2)
                ttk.Label(fr, text=lab, width=32).pack(side="left")
                ttk.Entry(fr, textvariable=var).pack(side="left", fill="x", expand=True)
                ttk.Button(fr, text="Sfoglia…", command=cmd).pack(side="left", padx=4)
            fb = ttk.Frame(t2)
            fb.pack(fill="x", pady=6)
            self.go = ttk.Button(fb, text="⟲ Ripristina la cartella", style="Accent.TButton", command=self.run_folder)
            self.go.pack(side="left")
            self.log = ScrolledText(t2, wrap="none", height=12, font=app._mono(), state="disabled")
            self.log.pack(fill="both", expand=True)
            self._fill_maps(session_path)

        # -- mappatura da usare
        def _fill_maps(self, select=None):
            self.sessions = session_list()
            names = [f"{self.CURRENT} ({len(self.app.engine.faker.rows):,} voci)"]
            names += [f"{it['name']}  ·  {SESSION_KINDS.get(it['kind'], '-')}  ·  {it['entries']:,} voci"
                      + ("  ·  cifrata" if it["encrypted"] else "") for it in self.sessions]
            self.map_box.configure(values=names)
            self.paths = [None] + [it["path"] for it in self.sessions]
            idx = 0
            if select:
                if select not in self.paths:
                    self.paths.append(select)
                    names.append(os.path.basename(select))
                    self.map_box.configure(values=names)
                idx = self.paths.index(select)
            self.map_box.current(idx)

        def pick_file(self):
            p = filedialog.askopenfilename(parent=self, title="File di sessione",
                                           filetypes=[("Sessione", "*.json"), ("Tutti i file", "*.*")])
            if p:
                self._fill_maps(p)

        def _warn_dups(self, f):
            """Sessioni create con versioni precedenti possono avere lo stesso falso per piu' originali."""
            if id(f) in self._warned:
                return
            self._warned.add(id(f))
            d = f.duplicates()
            if d:
                ex = "; ".join(f"{k} ← {' / '.join(v[:3])}" for k, v in list(d.items())[:3])
                messagebox.showwarning(
                    "Mappatura ambigua",
                    f"{len(d):,} valori finti corrispondono a piu' originali (la sessione e' stata creata con una "
                    f"versione precedente del programma). Il ripristino di quei valori puo' dare l'originale "
                    f"sbagliato.\n\nEsempi: {ex}\n\nLe nuove elaborazioni non hanno questo problema: rigenera i "
                    "file se puoi.", parent=self)

        def _faker(self):
            """Faker da usare per il ripristino (None se annullato)."""
            i = self.map_box.current()
            path = self.paths[i] if 0 <= i < len(self.paths) else None
            if path is None:
                if not self.app.engine.faker.rows:
                    messagebox.showinfo("Ripristino", "La mappatura attuale e' vuota: scegli una sessione salvata "
                                                      "(o carica un file di sessione).", parent=self)
                    return None
                self._warn_dups(self.app.engine.faker)
                return self.app.engine.faker
            if path not in self._cache:
                st = session_state_interactive(self.app, self, path)
                if st is None:
                    return None
                try:
                    f = Faker()
                    f.import_state(st)
                except (ValueError, TypeError, KeyError) as e:
                    messagebox.showerror("Sessione", f"File non valido: {e}", parent=self)
                    return None
                self._cache[path] = f
            self._warn_dups(self._cache[path])
            return self._cache[path]

        # -- testo / file
        def run_text(self):
            f = self._faker()
            if f is None:
                return
            stats = [0]
            out = f.restore(self.src.get("1.0", "end-1c"), self.nums.get(), stats)
            self.dst.delete("1.0", "end")
            self.dst.insert("1.0", out)
            self.status.set(f"{stats[0]:,} valori originali reinseriti." if stats[0] else
                            "Nessun valore da ripristinare: la mappatura scelta e' quella giusta per questa risposta?")

        def open_text(self):
            p = filedialog.askopenfilename(parent=self, title="Apri la risposta dell'AI", filetypes=self.FILETYPES)
            if not p:
                return
            if os.path.splitext(p)[1].lower() in DOC_EXTS:
                self._restore_doc(p)
                return
            try:
                blocks, _e, _b, _er = open_text_source(p)
                text = "".join(b for b, _f in blocks)
            except OSError as e:
                messagebox.showerror("Ripristino", str(e), parent=self)
                return
            self.src.delete("1.0", "end")
            self.src.insert("1.0", text)
            self.run_text()

        def copy(self):
            self.clipboard_clear()
            self.clipboard_append(self.dst.get("1.0", "end-1c"))
            self.status.set("Testo ripristinato copiato.")

        def save(self):
            p = filedialog.asksaveasfilename(parent=self, defaultextension=".txt", title="Salva il testo ripristinato")
            if p:
                with open(p, "w", encoding="utf-8", errors="replace", newline="") as fh:
                    fh.write(self.dst.get("1.0", "end-1c"))

        def run_file(self):
            f = self._faker()
            if f is None:
                return
            p = filedialog.askopenfilename(parent=self, title="File con la risposta dell'AI", filetypes=self.FILETYPES)
            if not p:
                return
            self._restore_doc(p, f)

        def _restore_doc(self, p, f=None):
            """Ripristina un file (anche Word/Excel/PDF) e lo salva con lo stesso formato."""
            if f is None:
                f = self._faker()
                if f is None:
                    return
            base, ext = os.path.splitext(p)
            q = filedialog.asksaveasfilename(parent=self, title="Salva il file ripristinato",
                                             initialfile=os.path.basename(base) + "_ripristinato" + ext)
            if not q:
                return
            if os.path.abspath(q) == os.path.abspath(p):
                messagebox.showerror("Ripristino", "Scegli un file di destinazione diverso dall'originale.", parent=self)
                return
            self.status.set("Ripristino in corso…")
            self.update_idletasks()
            try:
                n = restore_file(f, p, q, self.nums.get())
            except (OSError, ValueError, zipfile.BadZipFile) as e:
                messagebox.showerror("Ripristino", f"Non riesco a ripristinare il file: {e}", parent=self)
                return
            notes = list(RESTORE_NOTES)
            self.status.set(f"{n:,} valori originali reinseriti → {q}" +
                            ("" if n else " — nessun valore trovato: mappatura sbagliata?"))
            if notes:
                messagebox.showwarning("Ripristino", "\n\n".join(notes), parent=self)

        # -- cartella
        def pick_in(self):
            d = filedialog.askdirectory(parent=self, title="Cartella con le risposte dell'AI")
            if d:
                self.in_var.set(d)
                if not self.out_var.get():
                    self.out_var.set(d.rstrip("/\\") + "_ripristinato")

        def pick_out(self):
            d = filedialog.askdirectory(parent=self, title="Cartella di output")
            if d:
                self.out_var.set(d)

        def _log(self, line):
            self.log.configure(state="normal")
            self.log.insert("end", line + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")

        def run_folder(self):
            src, dst = self.in_var.get().strip(), self.out_var.get().strip()
            if not src or not os.path.isdir(src) or not dst:
                messagebox.showerror("Ripristino", "Scegli la cartella delle risposte e quella di output.", parent=self)
                return
            if os.path.abspath(src) == os.path.abspath(dst):
                messagebox.showerror("Ripristino", "L'output deve essere diverso dalla cartella di origine.", parent=self)
                return
            if self.app.busy:
                self.status.set("Un'altra elaborazione e' in corso.")
                return
            f = self._faker()
            if f is None:
                return
            numbers = self.nums.get()
            self.log.configure(state="normal")
            self.log.delete("1.0", "end")
            self.log.configure(state="disabled")

            def func(progress, cancel):
                return restore_folder(f, src, dst, numbers, cancel, progress)

            def done(res, err):
                if err is not None:
                    self.status.set("Annullato." if isinstance(err, Cancelled) else f"Errore: {err}")
                    return
                ok = [r for r in res if r[1] == "ok"]
                for rel, st, info in res:
                    self._log(f"{st:8} {rel}" + (f"  ({info:,} valori)" if st == "ok" else f"  ({info})"))
                tot = sum(r[2] for r in ok)
                self.status.set(f"{len(ok)} file ripristinati ({tot:,} valori) → {dst}")
                if ok and not tot:
                    self.status.set(self.status.get() + " — nessun valore trovato: mappatura sbagliata?")
            self.app._run_task("Ripristino la cartella", func, done, True)


    class PcapWindow(tk.Toplevel):
        """Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato."""
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("PCAP → testo anonimizzato per l'AI")
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            self.geometry(f"{min(1180, sw - 60)}x{min(760, sh - 110)}+30+30")
            self.minsize(860, 480)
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
            self.status = tk.StringVar(value="Scegli un file .pcap o .pcapng.")
            ttk.Label(self, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(
                fill="x", side="bottom", padx=10, pady=4)          # per prima: resta visibile anche con finestra bassa
            bar = ttk.Frame(self, padding=(10, 8, 10, 2))
            bar.pack(fill="x")

            def group(title):
                g = ttk.LabelFrame(bar, text=title, padding=(6, 2))
                g.pack(side="left", padx=(0, 8))
                return g

            def menu_btn(parent, text, items):
                mb = ttk.Menubutton(parent, text=text + " ▾")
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

            g1 = group("① Cattura")
            tip(ttk.Button(g1, text="📂 Apri pcap/pcapng…", command=self.open_pcap),
                "Scegli il file di cattura di rete da anonimizzare.").pack(side="left")
            g2 = group("② Anonimizza")
            self.start_btn = tip(ttk.Button(g2, text="▶ Avvia", style="Accent.TButton", command=self.start),
                                 "Analizza la cattura e produce il report anonimizzato.")
            self.start_btn.pack(side="left")
            tip(ttk.Button(g2, text="↻ Rigenera", command=lambda: self.regenerate()),
                "Rifa' il report con le impostazioni e le liste attuali, senza rileggere il file.").pack(
                side="left", padx=(4, 0))
            g3 = group("③ Usa il report")
            tip(ttk.Button(g3, text="📋 Copia", command=self.copy), "Copia il report da incollare nell'IA.").pack(side="left")
            tip(ttk.Button(g3, text="💾 Salva…", command=self.save), "Salva il report in un file .txt.").pack(
                side="left", padx=(4, 0))
            g4 = group("Controlla")
            tip(menu_btn(g4, "🔍 Controlla", [
                ("Revisione manuale (prima/dopo)…", self.open_review),
                ("Verifica con le regole", self.verify),
                None,
                ("🤖 Cerca dati con IA locale", self.ai_find),
                ("🤖 Verifica risultato con IA locale", self.ai_review)]),
                "Cerca dati sensibili rimasti nel report.").pack(side="left")
            tip(menu_btn(bar, "⋯ Altro", [
                ("Verifica il report prima di copiare/salvare", app.verify_on, lambda: None),
                ("Evidenzia la riga al clic fuori da un dato", app.line_focus, lambda: None),
                None,
                ("Ripristina una risposta dell'IA…", app.open_restore),
                ("Sessioni salvate…", app.open_sessions)]),
                "Ripristino dei dati originali e sessioni.").pack(side="right")
            fr_l = ttk.Frame(self, padding=(12, 0, 10, 2))
            fr_l.pack(fill="x")
            self.file_lbl = ttk.Label(fr_l, text="(nessun file)", style="Muted.TLabel")
            self.file_lbl.pack(side="left")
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
            nb.add(tab1, text="Cosa anonimizzare")
            nb.add(tab_r, text="Regole")
            nb.add(tab2, text="Parole / ID")
            nb.add(tab_c, text="Copertura")
            nb.add(tab3, text="Strumenti")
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
            for k, lab in (("engine", "Motore"), ("zeek", "Zeek (analisi aggiuntiva)"), ("detail", "Livello di dettaglio"),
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
            zf = ttk.LabelFrame(tab3, text="Zeek (facoltativo)", padding=8)
            zf.pack(fill="x", pady=(8, 0))
            self.zk_lbl = ttk.Label(zf, text="Rilevo…", style="Muted.TLabel", wraplength=320, justify="left")
            self.zk_lbl.pack(anchor="w")
            zr = ttk.Frame(zf)
            zr.pack(fill="x", pady=3)
            ttk.Button(zr, text="Rileva", command=lambda: self.detect_zeek(True)).pack(side="left")
            self.zk_pull = ttk.Button(zr, text="Scarica immagine Docker…", command=self.pull_zeek)
            self.zk_pull.pack(side="left", padx=4)
            self.after(300, lambda: self.detect_zeek(False))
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
                # il pannello e' in sola lettura (state=disabled): Tk non gli da' il focus da solo -> niente Ctrl+C
                t.tag_configure("focusline", background="#fff3c4")
                t.bind("<Button-1>", lambda e, t=t: t.focus_set(), add="+")
                for key in ("<Control-c>", "<Control-C>", "<Control-Insert>", "<Command-c>"):
                    t.bind(key, lambda e, t=t: (t.event_generate("<<Copy>>"), "break")[1])
                t.bind("<Control-a>", lambda e, t=t: (t.tag_add("sel", "1.0", "end-1c"), "break")[1])
                try:
                    t.tag_raise("sel")
                except tk.TclError:
                    pass
                self.texts.append(t)
            self.orig, self.out = self.texts
            self._cur = None
            for key, d in (("<F3>", 1), ("<Shift-F3>", -1), ("<Alt-Down>", 1), ("<Alt-Up>", -1)):
                self.bind(key, lambda e, d=d: self._step(d))
            self._build_card(right)
            self._pfrac, self._pphase, self._pt0 = 0.0, "", 0.0
            self._card_idle()

        # -- schermata di avvio / avanzamento (sopra i due pannelli) ---------------------------
        def _build_card(self, parent):
            self.card = tk.Frame(parent, bg=THEME["bg"])
            self.card.place(relx=0, rely=0, relwidth=1, relheight=1)
            inner = tk.Frame(self.card, bg=THEME["bg"])
            inner.place(relx=0.5, rely=0.42, anchor="center")
            self.card_title = ttk.Label(inner, text="", style="Title.TLabel", wraplength=560, justify="center")
            self.card_title.pack(pady=(0, 6))
            self.card_info = ttk.Label(inner, text="", style="Muted.TLabel", wraplength=560, justify="center")
            self.card_info.pack(pady=(0, 12))
            self.card_bar = ttk.Progressbar(inner, mode="determinate", length=460, maximum=100)
            self.card_phase = ttk.Label(inner, text="", wraplength=560, justify="center")
            self.card_time = ttk.Label(inner, text="", style="Muted.TLabel")
            self.card_go = ttk.Button(inner, text="▶ Avvia", style="Accent.TButton", command=self.start)
            self.card_open = ttk.Button(inner, text="📂 Apri pcap/pcapng…", command=self.open_pcap)
            self.card_cancel = ttk.Button(inner, text="Annulla", command=self._cancel_load)
            self._card_widgets = (self.card_bar, self.card_phase, self.card_time, self.card_go, self.card_open,
                                  self.card_cancel)

        def _card_clear(self):
            for w in self._card_widgets:
                w.pack_forget()
            self.card.lift()

        def _file_summary(self):
            """Riepilogo di cosa verra' fatto con il file scelto e le impostazioni correnti."""
            cfg = self._cfg()
            try:
                mb = os.path.getsize(self.path) / 1e6
            except OSError:
                mb = 0
            exe = find_tshark(self.app.tshark_path)
            eng = {"internal": "lettore interno", "tshark": "tshark" if exe else "lettore interno (tshark non trovato)",
                   "auto": "tshark + lettore interno" if exe else "lettore interno (tshark non trovato)"}[cfg["engine"]]
            lines = [f"{mb:,.1f} MB  ·  motore: {eng}  ·  dettaglio: {dict(PCAP_CHOICES['detail'])[cfg['detail']].split(' (')[0]}"]
            if cfg.get("zeek", "off") != "off":
                zr, why = find_zeek(cfg["zeek"])
                lines.append("Zeek: " + (zr.label if zr else f"non disponibile ({why[:90]})"))
            if mb > 100:
                lines.append("File grande: puo' richiedere diversi minuti. Puoi cambiare le impostazioni a sinistra "
                             "prima di avviare.")
            else:
                lines.append("Puoi cambiare le impostazioni a sinistra prima di avviare.")
            return "\n".join(lines)

        def _card_idle(self):
            """Nessun elaborazione in corso: invita ad aprire un file o ad avviare."""
            self._card_clear()
            self._loading_card = False
            if not self.path:
                self.card_title.configure(text="Apri una cattura")
                self.card_info.configure(text="Scegli un file .pcap, .pcapng o .cap. L'elaborazione parte solo "
                                              "quando premi «Avvia».")
                self.card_open.pack(pady=4)
                self.start_btn.configure(state="disabled")
            else:
                self.card_title.configure(text=os.path.basename(self.path))
                self.card_info.configure(text=self._file_summary())
                self.card_go.pack(pady=4)
                self.card_open.pack(pady=2)
                self.start_btn.configure(state="normal")

        def _card_running(self, title):
            self._card_clear()
            self._loading_card = True
            self._pfrac, self._pphase, self._pt0 = 0.0, "Avvio…", time.time()
            self.status.set(f"{title}… (puoi annullare dalla schermata di avanzamento)")
            self.card_title.configure(text=title)
            self.card_info.configure(text=os.path.basename(self.path or ""))
            self.card_bar.configure(value=0)
            self.card_bar.pack(pady=(0, 8))
            self.card_phase.pack()
            self.card_time.pack(pady=(2, 8))
            self.card_cancel.pack()
            self.start_btn.configure(state="disabled")
            self._card_tick()

        def _card_tick(self):
            if not self._loading_card:
                return
            try:
                el = time.time() - self._pt0
                f = max(0.0, min(1.0, self._pfrac))
                self.card_bar.configure(value=f * 100)
                self.card_phase.configure(text=self._pphase)
                self.card_time.configure(text=f"{f * 100:.0f}%  ·  trascorso {int(el // 60)}:{int(el % 60):02d}")
                self.after(200, self._card_tick)
            except tk.TclError:
                pass

        def _card_hide(self):
            self._loading_card = False
            self.card.lower()
            self.start_btn.configure(state="normal" if self.path else "disabled")

        def _cancel_load(self):
            ev = getattr(self.app, "cancel_ev", None)
            if ev is not None:
                ev.set()
            self._pphase = "Annullamento…"

        def start(self):
            """Avvia (o riavvia) la lettura del file scelto."""
            if not self.path:
                self.open_pcap()
                return
            self.regenerate(reload=True)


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
                     "una per riga · «word:», «name:», «id:» (matricole), «regex:» come nella finestra principale"),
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
                if kind == "custom":
                    ttk.Button(lf, text="🆔 Modello matricola…",
                               command=lambda: IdPatternDialog(self, lambda line: self._add("custom", line, raw=True))
                               ).pack(anchor="w", pady=(4, 0))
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
            has_sel = bool(self.texts[i].tag_ranges("sel"))
            m.add_command(label="📋 Copia la selezione", state="normal" if has_sel else "disabled",
                          command=lambda t=self.texts[i]: t.event_generate("<<Copy>>"))
            m.add_separator()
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

        def _add(self, kind, val, raw=False):
            vals = [v.strip() for v in [val] if v and v.strip() and "\n" not in v]
            if not vals:
                return
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._prof_data()[key], lines)
            if added:
                self._set_list(kind, txt)
                t = self.list_w[kind]
                t.delete("1.0", "end")
                t.insert("1.0", txt)
                self._schedule()
            self.status.set((f"Aggiunto a «{'Non toccare mai' if kind == 'ignore' else 'Sostituisci sempre'}» "
                             f"del profilo «{self.prof_name}»") if added else "Gia' presente nella lista")

        def _clear_line(self):
            for t in self.texts:
                t.tag_remove("focus", "1.0", "end")
                t.tag_remove("focusline", "1.0", "end")

        def _focus_k(self, k):
            """Evidenzia nei due pannelli la sostituzione k e ne mostra «originale → falso» nello stato."""
            res, a = self.result, self.app
            it = res.items[k]
            self._cur = k
            self._clear_line()
            p0 = a._tk_index(self.starts[0], it.start), a._tk_index(self.starts[0], it.end)
            p1 = a._tk_index(self.starts[1], it.out_start), a._tk_index(self.starts[1], it.out_end)
            self.orig.tag_add("focus", *p0)
            self.out.tag_add("focus", *p1)
            self.orig.see(p0[0])
            self.out.see(p1[0])
            short = lambda v: v if len(v) <= 60 else v[:57] + "…"
            self.status.set(f"{k + 1}/{len(res.items)}  «{short(it.orig)}» → «{short(it.fake)}»   "
                            "(F3 / Maiusc+F3: successivo / precedente)")

        def _step(self, d):
            res = self.result
            if res is None or not res.items:
                return "break"
            n, cur = len(res.items), getattr(self, "_cur", None)
            if cur is None:
                try:
                    ln, col = (int(x) for x in self.orig.index("insert").split("."))
                    off = self.starts[0][min(ln, len(self.starts[0])) - 1] + col
                except (tk.TclError, IndexError):
                    off = 0
                p = bisect.bisect_left(self.ins, off)
                k = p % n if d > 0 else (p - 1) % n
            else:
                k = (cur + d) % n
            self._focus_k(k)
            return "break"

        def _click(self, i):
            """Clic su una riga: evidenzia la riga corrispondente nell'altro pannello."""
            src, dst = self.texts[i], self.texts[1 - i]
            if src.tag_ranges("sel"):
                return                       # sta selezionando del testo: non intervengo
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
                    self._focus_k(k if i == 0 else self.by_out[k])
                    return
            self._clear_line()                   # clic fuori da un dato: toglie l'indicatore
            if self.app.line_focus.get():        # opzione «Evidenzia la riga» (colore tenue, selezionabile)
                for t in self.texts:
                    t.tag_add("focusline", f"{ln}.0", f"{ln}.end")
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
            if self.path and self.loaded is None and not self._loading_card:
                self._card_idle()                # il riepilogo (motore, Zeek, dettaglio) segue le impostazioni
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

        def detect_zeek(self, refresh=False):
            """Controlla in un thread (docker/wsl possono impiegare qualche secondo)."""
            self.zk_lbl.configure(text="Controllo Zeek (locale, WSL, Docker)…")

            def work():
                try:
                    txt = zeek_status_text(self.pc_zeek_mode(), refresh)
                    can = zeek_probe()["docker"].get("can_pull", False)
                except Exception as e:                      # mai bloccare la GUI per un controllo
                    txt, can = f"Controllo non riuscito: {e}", False
                try:
                    self.after(0, lambda: self._zeek_shown(txt, can))
                except (tk.TclError, RuntimeError):
                    pass
            threading.Thread(target=work, daemon=True).start()

        def pc_zeek_mode(self):
            v = self.combos["zeek"].get()
            return next((val for val, lab in PCAP_CHOICES["zeek"] if lab == v), "off")

        def _zeek_shown(self, txt, can_pull):
            try:
                self.zk_lbl.configure(text=txt)
                self.zk_pull.configure(state="normal" if can_pull else "disabled")
            except tk.TclError:
                pass

        def pull_zeek(self):
            if not messagebox.askyesno("Zeek in Docker", f"Scaricare l'immagine {ZEEK_IMAGE}?\n"
                                       "Sono circa 1 GB, una volta sola. Serve connessione a Internet.", parent=self):
                return

            def done(val, err):
                if err is not None:
                    self.status.set("Download annullato." if isinstance(err, Cancelled) else f"Errore: {err}")
                else:
                    self.status.set(val[1])
                self.detect_zeek(True)
            self.app._run_task("Scarico l'immagine di Zeek", lambda prog, cancel: zeek_pull_image(cancel, prog), done,
                               True)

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
                self.loaded = None
                self.result = None
                self.file_lbl.configure(text=os.path.basename(p))
                for t in self.texts:
                    t.delete("1.0", "end")
                self._card_idle()
                self.status.set("Pronto: controlla le impostazioni e premi «Avvia».")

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
            if not cached and not app.ensure_session_password(self):
                self.status.set("Annullato: serve la password per cifrare la sessione (o disattiva la cifratura).")
                return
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
                def prog(f):
                    self._pfrac = f
                    progress(f)

                def phase(t):
                    self._pphase = t
                loaded = self.loaded if cached else pcap_load(path, cfg, cancel, lambda f: prog(f * 0.9), exe, phase)
                phase("Anonimizzazione e costruzione del report")
                return loaded, pcap_render(engine, loaded, path, cfg, opts, custom, ignore, cancel,
                                           lambda f: prog(0.9 + 0.1 * f))
            self._card_running("Analizzo il pcap" if not cached else "Rigenero il report")
            app._run_task("Analizzo il pcap" if not cached else "Rigenero il report", func,
                          self._done_task, determinate=True)

        def _done_task(self, val, err):
            if err is not None:
                self._done(None, err)
                if self.loaded is None:
                    self._card_idle()               # annullato o in errore: si puo' riprovare con «Avvia»
                else:
                    self._card_hide()
                return
            self._card_hide()
            fresh = self.loaded is not val[0]
            self.loaded = val[0]
            self._done(val[1], None)
            if fresh:                      # appena letto dal file: la mappatura va conservata
                msg = self.app.autosave_session("pcap", self.path or "")
                if msg:
                    self.status.set(self.status.get() + "  ·  " + msg)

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
            kb = len(res.text.encode("utf-8")) / 1024
            size = f"{kb / 1024:.1f} MB" if kb >= 1024 else f"{kb:.0f} KB"
            tok = len(res.text) // 4
            warn = ("  ⚠ troppo lungo per molte AI: usa un livello di dettaglio piu' basso"
                    if tok > 150000 else "")
            self.status.set(f"{res.analyzer.pkts:,} pacchetti analizzati, {n:,} dati sostituiti · report {size} "
                            f"(~{tok // 1000}k token){warn}." + "".join("  · " + x for x in res.notes))

        def _highlight(self, res):
            app = self.app
            self._cur = None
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

        def _guarded(self, action, label):
            """Come nella finestra principale: verifica finale del report prima di copiare/salvare, se attiva."""
            if self.app.verify_on.get() and self.result is not None and self._text().strip():
                self.verify(action, label)
            else:
                action()

        def copy(self):
            self._guarded(self._copy_now, "Copia comunque")

        def _copy_now(self):
            t = self._text()
            if t.strip():
                self.clipboard_clear()
                self.clipboard_append(t)
                self.status.set("Report copiato negli appunti.")

        def save(self):
            self._guarded(self._save_now, "Salva comunque")

        def _save_now(self):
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

        # -- liste del profilo (usate da VerifyDialog / ReviewWindow, come nella finestra principale)
        @property
        def active(self):
            return self.prof_name

        def add_to_list(self, kind, values, quiet=False, raw=False):
            vals = [v.strip() for v in values if v and v.strip() and "\n" not in v]
            if not vals:
                return 0
            key = "ignore_values" if kind == "ignore" else "custom_terms"
            lines = vals if (kind == "ignore" or raw) else format_terms(vals, "word")
            txt, added, _dup = merge_lines(self._prof_data()[key], lines)
            if added:
                self._set_list(kind, txt)
                t = self.list_w[kind]
                t.delete("1.0", "end")
                t.insert("1.0", txt)
                self._schedule()
            if not quiet:
                self.status.set(f"{added} valore/i aggiunti a «{'Non toccare mai' if kind == 'ignore' else 'Sostituisci sempre'}» "
                                f"del profilo «{self.prof_name}»" if added else "Gia' presente nella lista")
            return added

        # -- revisione prima/dopo (stessa finestra della principale)
        def open_review(self):
            res = self.result
            if res is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            if not res.items:
                messagebox.showinfo("Revisione", "Nessuna sostituzione effettuata.", parent=self)
                return
            ix = ChangeIndex()
            ix.add_chunk(res.original, res)
            ctx = {"in": TextLines(res.original), "out": TextLines(res.text), "ix": ix,
                   "title": "Revisione prima/dopo — report pcap"}
            w = getattr(self, "review_win", None)
            if w is not None:
                try:
                    w.destroy()
                except tk.TclError:
                    pass
            self.review_win = ReviewWindow(self, ctx, self.app._mono())

        # -- verifica finale del report (elenco sospetti, aggiunta alle liste, «Rianonimizza»)
        def verify(self, action=None, label="Procedi"):
            t = self._text()
            if not t.strip() or self.result is None:
                self.status.set("Niente da verificare: avvia prima l'analisi del pcap.")
                return
            opts, custom, ignore, _ = self._params()
            engine = self.app.engine
            if len(t) <= LARGE_TEXT:
                try:
                    r = engine.verify(text_blocks(t), opts, custom, ignore)
                except Exception as e:
                    self._verify_done(None, e, action, label)
                    return
                self._verify_done(r, None, action, label)
                return
            q, ev = queue.Queue(), threading.Event()
            self.status.set("Verifico il report…")

            def work():
                try:
                    q.put(("done", engine.verify(text_blocks(t), opts, custom, ignore,
                                                 progress=lambda f: q.put(("p", f)), cancel=ev)))
                except BaseException as e:
                    q.put(("err", e))
            threading.Thread(target=work, daemon=True).start()

            def poll():
                done = None
                try:
                    while True:
                        k, v = q.get_nowait()
                        if k == "p":
                            self.status.set(f"Verifico il report… {v * 100:.0f}%")
                        else:
                            done = (k, v)
                except queue.Empty:
                    pass
                if done is None:
                    self.after(120, poll)
                else:
                    self._verify_done(done[1] if done[0] == "done" else None,
                                      done[1] if done[0] == "err" else None, action, label)
            self.after(120, poll)

        def _verify_done(self, res, err, action, label):
            if err is not None:
                self.status.set(f"Verifica non riuscita ({type(err).__name__}): {err}")
                if action and messagebox.askyesno("Verifica", "La verifica non e' riuscita.\nProcedo comunque?",
                                                  parent=self):
                    action()
                return
            findings, trunc, notes = res
            if not findings:
                self.status.set("✔ Verifica: nessun dato sospetto nel report." + ("  " + " ".join(notes) if notes else ""))
                if action:
                    action()
                return
            dlg = VerifyDialog(self, findings, trunc, notes, action is not None, label)
            self.wait_window(dlg)
            if dlg.result == "proceed" and action:
                action()
            elif dlg.result == "rerun":
                self.regenerate()
            else:
                self.status.set(f"Verifica: {len(findings)} elementi sospetti nel report.")

        def ai_find(self):
            if self.result is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            self.app.ai_scan("find", self.result.original, lambda: self.regenerate(), self)

        def ai_review(self):
            if self.result is None:
                self.status.set("Avvia prima l'analisi del pcap.")
                return
            self.app.ai_scan("review", self._text(), lambda: self.regenerate(), self)
