# -*- coding: utf-8 -*-
"""GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import bisect
import sys
from collections import Counter
from .compat import tk, ttk
from .constants import GROUP_COLOR, GROUP_LABEL, THEME
from .textio import GROUP_KEYS, find_line
if tk is not None:
    from .gui_theme import gradient_strip

if tk is not None:

    class ReviewWindow(tk.Toplevel):
        """Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
        sostituzioni evidenziate. Legge da disco solo le righe visibili (funziona su file enormi)."""
        PAGE = 200
        PFX = 10
        MAXLINE = 4000

        def __init__(self, master, ctx, mono):
            super().__init__(master)
            self.ctx, self.src_in, self.src_out, self.ix = ctx, ctx["in"], ctx["out"], ctx["ix"]
            self.title(ctx.get("title", "Revisione prima/dopo"))
            self.geometry("1360x720")
            self.mono = mono
            self.a = 0
            self.o0 = 0
            self.l_in, self.l_out = [], []
            self.cur = None
            self.cand = {}
            self.nrep = len(self.ix)
            self._build()
            self.load(0)

        # -- interfaccia -----------------------------------------------------------
        def _build(self):
            gradient_strip(self, 3).pack(fill="x")
            top = ttk.Frame(self, padding=(8, 6))
            top.pack(fill="x")
            ttk.Button(top, text="⏮", width=3, command=lambda: self.load(0)).pack(side="left")
            ttk.Button(top, text="◀ Pagina", command=lambda: self.load(self.a - self.PAGE)).pack(side="left", padx=2)
            ttk.Button(top, text="Pagina ▶", command=lambda: self.load(self.a + self.PAGE)).pack(side="left")
            ttk.Button(top, text="⏭", width=3, command=lambda: self.load(self.src_in.n - self.PAGE)).pack(side="left", padx=2)
            ttk.Label(top, text="  Vai a riga:").pack(side="left")
            self.goto_var = tk.StringVar()
            e = ttk.Entry(top, textvariable=self.goto_var, width=9)
            e.pack(side="left")
            e.bind("<Return>", lambda ev: self.goto())
            ttk.Label(top, text=" Sostituzioni:").pack(side="left")
            cnt = Counter(self.ix.grp)
            self.cat_names = ["Tutte (%s)" % f"{self.nrep:,}"] + [
                f"{GROUP_LABEL[g]} ({cnt[k]:,})" for k, g in enumerate(GROUP_KEYS) if cnt.get(k)]
            self.cat_keys = [None] + [k for k in range(len(GROUP_KEYS)) if cnt.get(k)]
            self.cat = ttk.Combobox(top, values=self.cat_names, state="readonly", width=22)
            self.cat.current(0)
            self.cat.pack(side="left", padx=4)
            ttk.Button(top, text="◀ Prec.", command=lambda: self.step(-1)).pack(side="left")
            ttk.Button(top, text="Succ. ▶", command=lambda: self.step(1)).pack(side="left", padx=2)
            self.pos = ttk.Label(top, text="")
            self.pos.pack(side="right")

            sr = ttk.Frame(self, padding=(6, 0, 6, 4))
            sr.pack(fill="x")
            ttk.Label(sr, text="Cerca:").pack(side="left")
            self.q = tk.StringVar()
            qe = ttk.Entry(sr, textvariable=self.q, width=30)
            qe.pack(side="left", padx=4)
            qe.bind("<Return>", lambda ev: self.find())
            self.qside = tk.StringVar(value="in")
            ttk.Radiobutton(sr, text="nell'originale", variable=self.qside, value="in").pack(side="left")
            ttk.Radiobutton(sr, text="nell'anonimizzato", variable=self.qside, value="out").pack(side="left", padx=4)
            ttk.Button(sr, text="Trova successivo", command=self.find).pack(side="left")
            self.info = ttk.Label(sr, text="Clic su un dato evidenziato: compare il corrispondente dall'altra parte.",
                                  style="Muted.TLabel")
            self.info.pack(side="left", padx=12)

            body = ttk.Frame(self)
            body.pack(fill="both", expand=True, padx=6)
            body.columnconfigure(0, weight=1, uniform="p")
            body.columnconfigure(1, weight=1, uniform="p")
            body.rowconfigure(1, weight=1)
            ttk.Label(body, text="ORIGINALE", font=("TkDefaultFont", 9, "bold")).grid(row=0, column=0, sticky="w")
            ttk.Label(body, text="ANONIMIZZATO", font=("TkDefaultFont", 9, "bold")).grid(row=0, column=1, sticky="w", padx=(6, 0))
            self.tl = self._pane(body, 0)
            self.tr = self._pane(body, 1)
            self.vs = ttk.Scrollbar(body, orient="vertical", command=self._yview)
            self.vs.grid(row=1, column=2, sticky="ns")
            self.hs = ttk.Scrollbar(self, orient="horizontal", command=self._xview)
            self.hs.pack(fill="x", padx=6)
            for t in (self.tl, self.tr):
                t.configure(yscrollcommand=self.vs.set, xscrollcommand=self.hs.set)
            self.tl.bind("<ButtonRelease-1>", lambda ev: self._click("in", ev), add="+")
            self.tr.bind("<ButtonRelease-1>", lambda ev: self._click("out", ev), add="+")
            self.menu = tk.Menu(self, tearoff=0)
            self.menu.add_command(label="🛡 Non sostituire mai questo", command=lambda: self._add("ignore"))
            self.menu.add_command(label="➕ Sostituisci sempre questo", command=lambda: self._add("custom"))
            self._menu_val = None
            for ev in (("<Button-3>", "<Button-2>") if sys.platform == "darwin" else ("<Button-3>",)):
                self.tl.bind(ev, lambda e: self._popup("in", e))
                self.tr.bind(ev, lambda e: self._popup("out", e))
            self.bind("<F3>", lambda ev: self.step(1))
            self.bind("<Shift-F3>", lambda ev: self.step(-1))
            self.bind("<Prior>", lambda ev: self.load(self.a - self.PAGE))
            self.bind("<Next>", lambda ev: self.load(self.a + self.PAGE))
            self.status = ttk.Label(self, anchor="w", style="Status.TLabel")
            self.status.pack(fill="x", side="bottom")

        def _pane(self, parent, col):
            t = tk.Text(parent, wrap="none", font=self.mono, undo=False,
                        height=10, width=10, cursor="arrow", exportselection=False)
            t.grid(row=1, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0))
            for g, c in GROUP_COLOR.items():
                t.tag_configure(g, background=c, foreground="black")
            t.tag_configure("ln", foreground=THEME["muted"], background=THEME["bg"])
            t.tag_configure("found", background="#9fd3ff", foreground="black")
            t.tag_configure("focus", background="#ffd54f", foreground="black", underline=True,
                            relief="solid", borderwidth=2)
            t.bind("<MouseWheel>", self._wheel)
            t.bind("<Button-4>", self._wheel)
            t.bind("<Button-5>", self._wheel)
            return t

        def _yview(self, *a):
            self.tl.yview(*a)
            self.tr.yview(*a)

        def _xview(self, *a):
            self.tl.xview(*a)
            self.tr.xview(*a)

        def _wheel(self, e):
            d = -1 if (getattr(e, "num", 0) == 4 or getattr(e, "delta", 0) > 0) else 1
            n = 3 * d
            self.tl.yview_scroll(n, "units")
            self.tr.yview_scroll(n, "units")
            return "break"

        # -- caricamento pagina ------------------------------------------------------
        def load(self, a):
            a = max(0, min(a, max(0, self.src_in.n - self.PAGE)))
            self.a = a
            b = min(self.src_in.n, a + self.PAGE)
            self.o0 = self.ix.out_line_for(a)
            o1 = min(self.src_out.n, self.ix.out_line_for(b) + 1) if b < self.src_in.n else self.src_out.n
            self.l_in = self.src_in.lines(a, b)
            self.l_out = self.src_out.lines(self.o0, max(o1, self.o0))
            self.cur = None
            self._fill(self.tl, self.l_in, a, self.ix.range_in(a, b), "in")
            self._fill(self.tr, self.l_out, self.o0, self.ix.range_out(self.o0, max(o1, self.o0)), "out")
            self.pos.config(text=f"righe originali {a + 1:,}–{b:,} di {self.src_in.n:,}")
            self.status.config(text=f"{self.nrep:,} sostituzioni in totale.  Righe più lunghe di "
                                    f"{self.MAXLINE} caratteri troncate solo nella visualizzazione.")
            self.tl.yview_moveto(0)
            self.tr.yview_moveto(0)

        def _fill(self, w, lines, first, rng, side):
            w.config(state="normal")
            w.delete("1.0", "end")
            P, M = self.PFX, self.MAXLINE
            w.insert("1.0", "\n".join(f"{first + k + 1:>7} │ " + (ln if len(ln) <= M else ln[:M] + "…")
                                      for k, ln in enumerate(lines)))
            for k in range(len(lines)):
                w.tag_add("ln", f"{k + 1}.0", f"{k + 1}.{P}")
            ix = self.ix
            line, col, ln_ = ((ix.in_line, ix.in_col, ix.in_len) if side == "in"
                              else (ix.out_line, ix.out_col, ix.out_len))
            per = {}
            for j in range(*rng):
                k = line[j] - first
                if not 0 <= k < len(lines):
                    continue
                c0 = col[j]
                if c0 >= M:
                    continue
                c1 = min(c0 + max(1, ln_[j]), len(lines[k]), M)
                if c1 <= c0:
                    c1 = c0 + 1
                per.setdefault(ix.grp[j], []).extend((f"{k + 1}.{P + c0}", f"{k + 1}.{P + c1}"))
            for g, idx in per.items():
                w.tag_add(GROUP_KEYS[g], *idx)
            w.config(state="disabled")

        # -- clic / selezione --------------------------------------------------------
        def _click(self, side, e):
            w = self.tl if side == "in" else self.tr
            sel = w.tag_ranges("sel")
            if sel and str(sel[0]) != str(sel[1]):
                return
            ln, col = (int(v) for v in w.index(f"@{e.x},{e.y}").split("."))
            col -= self.PFX
            first = self.a if side == "in" else self.o0
            if col < 0 or ln > len(self.l_in if side == "in" else self.l_out):
                return
            f = self.ix.find_in if side == "in" else self.ix.find_out
            j = f(first + ln - 1, col)
            if j is not None:
                self.select(j)

        def _popup(self, side, e):
            w = self.tl if side == "in" else self.tr
            ln, col = (int(v) for v in w.index(f"@{e.x},{e.y}").split("."))
            col -= self.PFX
            first = self.a if side == "in" else self.o0
            lines = self.l_in if side == "in" else self.l_out
            j = None
            if col >= 0 and ln <= len(lines):
                j = (self.ix.find_in if side == "in" else self.ix.find_out)(first + ln - 1, col)
            val = None
            if j is not None and self.ix.in_end[j] == self.ix.in_line[j]:
                k = self.ix.in_line[j] - self.a
                if 0 <= k < len(self.l_in):
                    val = self.l_in[k][self.ix.in_col[j]:self.ix.in_col[j] + self.ix.in_len[j]]
            self._menu_val = val or None
            short = (val if val and len(val) <= 40 else (val[:37] + "…" if val else None))
            for k, t in enumerate(("🛡 Non sostituire mai", "➕ Sostituisci sempre")):
                self.menu.entryconfig(k, label=f"{t} «{short}»" if short else t + " questo",
                                      state="normal" if val else "disabled")
            if j is not None:
                self.select(j)
            try:
                self.menu.tk_popup(e.x_root, e.y_root)
            finally:
                self.menu.grab_release()
            return "break"

        def _add(self, kind):
            if self._menu_val and self.master.add_to_list(kind, [self._menu_val]):
                self.status.config(text="Aggiunto alle liste del profilo: per applicarlo rilancia "
                                        "l'anonimizzazione del file.")

        def _visible(self, j):
            return (self.a <= self.ix.in_line[j] < self.a + len(self.l_in) and
                    self.o0 <= self.ix.out_line[j] < self.o0 + len(self.l_out))

        def select(self, j):
            if not self._visible(j):
                self.load(max(0, self.ix.in_line[j] - self.PAGE // 2))
            if not self._visible(j):
                self.status.config(text="Corrispondente fuori dalla pagina: usa Vai a riga.")
                return
            self.cur = j
            ix, P = self.ix, self.PFX
            for w in (self.tl, self.tr):
                w.tag_remove("focus", "1.0", "end")
            ki, ko = ix.in_line[j] - self.a + 1, ix.out_line[j] - self.o0 + 1
            li, lo = self.l_in[ki - 1], self.l_out[ko - 1]
            ci, co = ix.in_col[j], ix.out_col[j]
            if ci < self.MAXLINE:
                self.tl.tag_add("focus", f"{ki}.{P + ci}", f"{ki}.{P + min(ci + max(1, ix.in_len[j]), len(li), self.MAXLINE)}")
            if co < self.MAXLINE:
                self.tr.tag_add("focus", f"{ko}.{P + co}", f"{ko}.{P + min(co + max(1, ix.out_len[j]), len(lo), self.MAXLINE)}")
            for w, k in ((self.tl, ki), (self.tr, ko)):
                w.see(f"{k}.0")
            # porto la riga scelta circa a meta' pannello
            for w, k in ((self.tl, ki), (self.tr, ko)):
                try:
                    vis = max(4, int(w.winfo_height() / max(1, w.dlineinfo("1.0")[3])) if w.dlineinfo("1.0") else 20)
                except tk.TclError:
                    vis = 20
                w.yview_moveto(max(0, (k - 1 - vis // 2)) / max(1, int(w.index("end-1c").split(".")[0])))
            orig = li[ci:ci + ix.in_len[j]] if ix.in_end[j] == ix.in_line[j] else li[ci:] + " …"
            fake = lo[co:co + ix.out_len[j]] if ix.out_end[j] == ix.out_line[j] else lo[co:] + " …"
            cut = lambda s: s if len(s) <= 70 else s[:67] + "…"
            self.info.config(text=f"{GROUP_LABEL[GROUP_KEYS[ix.grp[j]]]}:  «{cut(orig)}» → «{cut(fake)}»")
            self.pos.config(text=f"sostituzione {j + 1:,}/{self.nrep:,} · riga {ix.in_line[j] + 1:,}")

        def _candidates(self):
            key = self.cat_keys[self.cat.current()]
            if key is None:
                return None
            if key not in self.cand:
                self.cand[key] = [j for j, g in enumerate(self.ix.grp) if g == key]
            return self.cand[key]

        def step(self, d):
            if not self.nrep:
                return
            cand = self._candidates()
            if self.cur is None:
                j0 = bisect.bisect_left(self.ix.in_line, self.a)
                ref = j0 - 1 if d > 0 else j0
            else:
                ref = self.cur
            if cand is None:
                j = (ref + d) % self.nrep
            else:
                p = bisect.bisect_right(cand, ref) if d > 0 else bisect.bisect_left(cand, ref) - 1
                if not cand:
                    return
                j = cand[p % len(cand)]
            self.select(j)

        def goto(self):
            try:
                n = int(self.goto_var.get().replace(".", "").replace(",", "").strip())
            except ValueError:
                return
            self.load(n - 1 - 3)

        def find(self):
            needle = self.q.get()
            if not needle:
                return
            side = self.qside.get()
            src = self.src_in if side == "in" else self.src_out
            cur_line = (self.a if side == "in" else self.o0) + 3
            if self.cur is not None:
                cur_line = (self.ix.in_line[self.cur] if side == "in" else self.ix.out_line[self.cur]) + 1
            self.status.config(text="Ricerca in corso…")

            def tick(line):
                self.status.config(text=f"Ricerca in corso… riga {line:,}/{src.n:,}")
                self.update()
            r = find_line(src, needle, cur_line, tick=tick)
            wrapped = False
            if r is None and cur_line > 0:
                r = find_line(src, needle, 0, stop=cur_line, tick=tick)
                wrapped = r is not None
            if r is None:
                self.status.config(text=f"«{needle}» non trovato.")
                return
            line, col = r
            oline = line if side == "in" else self.ix.in_line_for(line)
            if not (self.a <= oline < self.a + len(self.l_in)):
                self.load(max(0, oline - 5))
            for w in (self.tl, self.tr):
                w.tag_remove("focus", "1.0", "end")
            w, first = (self.tl, self.a) if side == "in" else (self.tr, self.o0)
            k = line - first + 1
            if 1 <= k <= len(self.l_in if side == "in" else self.l_out):
                w.tag_add("focus", f"{k}.{self.PFX + col}", f"{k}.{self.PFX + col + len(needle)}")
                w.see(f"{k}.0")
                w.yview_moveto(max(0, k - 1 - 8) / max(1, int(w.index("end-1c").split(".")[0])))
            self.status.config(text=f"Trovato alla riga {line + 1:,} "
                                    f"({'originale' if side == 'in' else 'anonimizzato'})" +
                                    ("  — ricominciato dall'inizio" if wrapped else ""))
