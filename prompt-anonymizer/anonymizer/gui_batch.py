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
from .constants import THEME
from .pcap_tshark import find_tshark
from .textio import Cancelled
if tk is not None:
    from .gui_theme import gradient_strip

if tk is not None:

    class BatchWindow(tk.Toplevel):
        def __init__(self, app):
            super().__init__(app)
            self.app = app
            self.title("Anonimizza una cartella")
            self.geometry("1060x700")
            self.configure(bg=THEME["bg"])
            self.items, self.running, self.cancel_ev, self.q = [], False, None, None
            self.prof_name = app.active
            gradient_strip(self, 4).pack(fill="x")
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
            op = ttk.LabelFrame(self, text="Opzioni", padding=8)
            op.pack(fill="x", padx=12)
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
            ttk.Label(r2, text="   Profilo:").pack(side="left")
            self.prof_var = tk.StringVar(value=self.prof_name)
            self.prof_box = ttk.Combobox(r2, state="readonly", textvariable=self.prof_var, width=22,
                                         values=list(app.profiles))
            self.prof_box.pack(side="left", padx=6)
            self.prof_box.bind("<<ComboboxSelected>>", lambda ev: setattr(self, "prof_name", self.prof_var.get()))
            self.scan_lbl = ttk.Label(self, text="Scegli la cartella da anonimizzare.", style="Muted.TLabel")
            self.scan_lbl.pack(anchor="w", padx=14, pady=(8, 2))
            mid = ttk.Frame(self)
            mid.pack(fill="both", expand=True, padx=12)
            cols = ("tipo", "dim", "stato", "sost")
            self.tree = ttk.Treeview(mid, columns=cols, show="tree headings", selectmode="browse")
            self.tree.heading("#0", text="File")
            for c, t, w in (("tipo", "Tipo", 70), ("dim", "Dimensione", 90), ("stato", "Stato", 230),
                            ("sost", "Sostituzioni", 110)):
                self.tree.heading(c, text=t)
                self.tree.column(c, width=w, anchor="w" if c in ("tipo", "stato") else "e", stretch=(c == "stato"))
            self.tree.column("#0", width=420, stretch=True)
            ys = ttk.Scrollbar(mid, command=self.tree.yview)
            self.tree.configure(yscrollcommand=ys.set)
            ys.pack(side="right", fill="y")
            self.tree.pack(fill="both", expand=True)
            self.tree.tag_configure("ok", foreground="#1b7f4b")
            self.tree.tag_configure("err", foreground="#c0392b")
            self.tree.tag_configure("skip", foreground="#7f8c9a")
            self.tree.tag_configure("run", background="#fff3c4")
            bot = ttk.Frame(self, padding=(12, 8))
            bot.pack(fill="x")
            self.prog = ttk.Progressbar(bot, mode="determinate", maximum=100)
            self.prog.pack(fill="x")
            self.info = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.info, anchor="w").pack(fill="x", pady=(4, 0))
            self.eta = tk.StringVar(value="")
            ttk.Label(bot, textvariable=self.eta, anchor="w", style="Muted.TLabel").pack(fill="x")
            btns = ttk.Frame(bot)
            btns.pack(fill="x", pady=(6, 0))
            self.go_btn = ttk.Button(btns, text="▶ Avvia", style="Accent.TButton", command=self.start)
            self.go_btn.pack(side="left")
            self.cancel_btn = ttk.Button(btns, text="Annulla", command=self.cancel, state="disabled")
            self.cancel_btn.pack(side="left", padx=6)
            self.open_btn = ttk.Button(btns, text="📂 Apri cartella di output", command=self.open_out, state="disabled")
            self.open_btn.pack(side="left")
            ttk.Button(btns, text="Salva sessione (mappatura)…", command=app.save_session).pack(side="left", padx=6)
            self.protocol("WM_DELETE_WINDOW", self._close)
            self._after = None
            self.bind("<FocusIn>", lambda ev: self._focus_sync(ev))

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
                                                        ""), tags=("skip",) if it.kind == "binary" else ())
            todo = [it for it in self.items if it.kind != "binary"]
            nb = len(self.items) - len(todo)
            tot = sum(it.size for it in todo)
            self.scan_lbl.configure(text=f"{len(todo)} file da elaborare ({fmt_size(tot)})"
                                    + (f" · {nb} binari saltati" if nb else "")
                                    + (f" · {sum(1 for it in todo if it.kind == 'pcap')} pcap" if any(
                                        it.kind == "pcap" for it in todo) else ""))

        # -- esecuzione
        def _params(self):
            app = self.app
            d = app.current_settings() if self.prof_name == app.active else sanitize_profile(
                app.profiles.get(self.prof_name))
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
            exe = find_tshark(app.tshark_path)
            self.cancel_ev, self.q = threading.Event(), queue.Queue()
            self.running, app.busy = True, True
            self.go_btn.configure(state="disabled")
            self.cancel_btn.configure(state="normal")
            self.open_btn.configure(state="disabled")
            self.t0 = time.time()
            self.total = sum(max(1, it.size) for it in todo)
            self.meter = EtaMeter(self.total)
            self.todo_idx = {id(it): k for k, it in enumerate(self.items)}
            self.results, self.skipped_bin = [], [it for it in self.items if it.kind == "binary"]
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

        def nfiles(self):
            return sum(1 for it in self.items if it.kind != "binary")

        def _finish(self, res, err):
            app = self.app
            app.busy = False
            self.running = False
            self.go_btn.configure(state="normal")
            self.cancel_btn.configure(state="disabled")
            self.open_btn.configure(state="normal")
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
            app.status.set("Cartella elaborata. La mappatura è in memoria: salva la sessione se ti serve dopo.")

        def open_out(self):
            d = self.dst_var.get()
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
