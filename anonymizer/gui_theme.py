# -*- coding: utf-8 -*-
"""GUI: tema, stile ttk, barra a gradiente

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import sys
from .compat import tk, ttk
from .constants import THEME

if tk is not None:

    import tkinter.font as tkfont


    def apply_theme(root):
        """Stile unico per tutta l'applicazione (ttk 'clam' ritoccato)."""
        T = THEME
        try:
            ttk.Style().theme_use("clam")
        except tk.TclError:
            pass
        fam = ("Segoe UI" if sys.platform.startswith("win") else
               "Helvetica Neue" if sys.platform == "darwin" else "Noto Sans")
        for nm in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                f = tkfont.nametofont(nm)
                avail = {x.lower() for x in tkfont.families(root)}
                f.configure(family=fam if fam.lower() in avail else f.cget("family"), size=10)
            except tk.TclError:
                pass
        root.configure(bg=T["bg"])
        root.option_add("*Text.background", T["card"])
        root.option_add("*Text.foreground", T["fg"])
        root.option_add("*Text.selectBackground", T["sel"])
        root.option_add("*Text.selectForeground", T["fg"])
        root.option_add("*Text.insertBackground", T["accent"])
        root.option_add("*Text.relief", "flat")
        root.option_add("*Text.highlightThickness", 1)
        root.option_add("*Text.highlightBackground", T["border"])
        root.option_add("*Text.highlightColor", T["accent"])
        root.option_add("*Text.padX", 8)
        root.option_add("*Text.padY", 6)
        root.option_add("*TCombobox*Listbox.background", T["card"])
        root.option_add("*TCombobox*Listbox.foreground", T["fg"])
        root.option_add("*TCombobox*Listbox.selectBackground", T["accent"])
        root.option_add("*TCombobox*Listbox.selectForeground", "white")
        st = ttk.Style()
        st.configure(".", background=T["bg"], foreground=T["fg"], bordercolor=T["border"],
                     troughcolor=T["soft"], focuscolor=T["bg"], lightcolor=T["bg"], darkcolor=T["bg"])
        st.configure("TFrame", background=T["bg"])
        st.configure("TLabel", background=T["bg"], foreground=T["fg"])
        st.configure("TLabelframe", background=T["bg"], bordercolor=T["border"], relief="solid", borderwidth=1)
        st.configure("TLabelframe.Label", background=T["bg"], foreground=T["accent"],
                     font=("TkDefaultFont", 9, "bold"))
        st.configure("TButton", background=T["soft"], foreground=T["fg"], bordercolor=T["border"],
                     lightcolor=T["soft"], darkcolor=T["soft"], padding=(9, 4), relief="flat", focusthickness=0, width=0)
        st.map("TButton", background=[("pressed", T["soft_hi"]), ("active", T["soft_hi"])],
               foreground=[("disabled", T["muted"])])
        st.configure("Accent.TButton", background=T["accent"], foreground="white", bordercolor=T["accent"],
                     lightcolor=T["accent"], darkcolor=T["accent"], padding=(14, 4), width=0,
                     font=("TkDefaultFont", 10, "bold"))
        st.map("Accent.TButton", background=[("pressed", T["accent_hi"]), ("active", T["accent_hi"])],
               foreground=[("disabled", "#dfe3ff")])
        st.configure("TCheckbutton", background=T["bg"], foreground=T["fg"], focusthickness=0)
        st.map("TCheckbutton", background=[("active", T["bg"])], indicatorcolor=[("selected", T["accent"]), ("!selected", T["card"])],
               indicatorbackground=[("selected", T["accent"]), ("!selected", T["card"])])
        st.configure("TRadiobutton", background=T["bg"], foreground=T["fg"], focusthickness=0)
        st.map("TRadiobutton", background=[("active", T["bg"])], indicatorcolor=[("selected", T["accent"]), ("!selected", T["card"])],
               indicatorbackground=[("selected", T["accent"]), ("!selected", T["card"])])
        st.configure("TEntry", fieldbackground=T["card"], foreground=T["fg"], bordercolor=T["border"],
                     lightcolor=T["card"], darkcolor=T["card"], padding=4, insertcolor=T["accent"])
        st.map("TEntry", bordercolor=[("focus", T["accent"])], lightcolor=[("focus", T["accent"])])
        st.configure("TCombobox", fieldbackground=T["card"], background=T["soft"], foreground=T["fg"],
                     bordercolor=T["border"], lightcolor=T["card"], darkcolor=T["card"],
                     arrowcolor=T["accent"], padding=4)
        st.map("TCombobox", fieldbackground=[("readonly", T["card"])], bordercolor=[("focus", T["accent"])],
               selectbackground=[("readonly", T["card"])], selectforeground=[("readonly", T["fg"])])
        st.configure("TSpinbox", fieldbackground=T["card"], arrowcolor=T["accent"], bordercolor=T["border"])
        st.configure("TNotebook", background=T["bg"], bordercolor=T["border"], tabmargins=(2, 4, 2, 0))
        st.configure("TNotebook.Tab", background=T["tab"], foreground=T["muted"], padding=(16, 7),
                     bordercolor=T["border"], lightcolor=T["tab"], darkcolor=T["tab"])
        st.map("TNotebook.Tab", background=[("selected", T["card"]), ("active", T["soft_hi"])],
               foreground=[("selected", T["accent"])], lightcolor=[("selected", T["card"])])
        st.configure("Treeview", background=T["card"], fieldbackground=T["card"], foreground=T["fg"],
                     rowheight=24, bordercolor=T["border"], lightcolor=T["card"], darkcolor=T["card"])
        st.map("Treeview", background=[("selected", T["sel"])], foreground=[("selected", T["fg"])])
        st.configure("Treeview.Heading", background=T["soft"], foreground=T["accent"], relief="flat",
                     padding=(8, 5), font=("TkDefaultFont", 9, "bold"), bordercolor=T["border"])
        st.map("Treeview.Heading", background=[("active", T["soft_hi"])])
        for o in ("Vertical", "Horizontal"):
            st.configure(f"{o}.TScrollbar", background=T["soft_hi"], troughcolor=T["bg"], bordercolor=T["bg"],
                         arrowcolor=T["accent"], lightcolor=T["soft_hi"], darkcolor=T["soft_hi"], gripcount=0)
            st.map(f"{o}.TScrollbar", background=[("active", T["accent"])])
        st.configure("Horizontal.TProgressbar", background=T["accent2"], troughcolor=T["soft"],
                     bordercolor=T["soft"], lightcolor=T["accent2"], darkcolor=T["accent2"])
        st.configure("TPanedwindow", background=T["bg"])
        st.configure("Sash", sashthickness=8, gripcount=0, background=T["bg"])
        st.configure("Status.TLabel", background=T["soft"], foreground=T["fg"], padding=(12, 5))
        st.configure("Muted.TLabel", foreground=T["muted"])
        st.configure("Warn.TLabel", foreground=T["warn"])
        st.configure("Danger.TLabel", foreground=T["danger"])
        st.configure("Title.TLabel", font=("TkDefaultFont", 13, "bold"), foreground=T["fg"])


    class Tooltip:
        """Suggerimento che compare passando il mouse su un controllo."""
        def __init__(self, widget, text):
            self.w, self.text, self.tw, self.job = widget, text, None, None
            widget.bind("<Enter>", self._enter, add="+")
            widget.bind("<Leave>", self._hide, add="+")
            widget.bind("<ButtonPress>", self._hide, add="+")

        def _enter(self, _e=None):
            self._hide()
            self.job = self.w.after(450, self._show)

        def _show(self):
            try:
                x, y = self.w.winfo_rootx() + 10, self.w.winfo_rooty() + self.w.winfo_height() + 4
                self.tw = tk.Toplevel(self.w)
                self.tw.wm_overrideredirect(True)
                self.tw.wm_geometry(f"+{x}+{y}")
                tk.Label(self.tw, text=self.text, justify="left", wraplength=320, bg="#fffbe6", fg="#222",
                         relief="solid", borderwidth=1, padx=6, pady=3).pack()
            except tk.TclError:
                self.tw = None

        def _hide(self, _e=None):
            if self.job:
                try:
                    self.w.after_cancel(self.job)
                except tk.TclError:
                    pass
                self.job = None
            if self.tw is not None:
                try:
                    self.tw.destroy()
                except tk.TclError:
                    pass
                self.tw = None


    def tip(widget, text):
        Tooltip(widget, text)
        return widget


    def gradient_strip(parent, height=4, c1=None, c2=None):
        """Sottile barra sfumata indaco -> turchese."""
        c1, c2 = c1 or THEME["accent"], c2 or THEME["accent2"]
        cv = tk.Canvas(parent, height=height, highlightthickness=0, bd=0, bg=THEME["bg"])

        def hx(c):
            return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))

        def draw(e=None):
            cv.delete("all")
            w = max(2, cv.winfo_width())
            a, b = hx(c1), hx(c2)
            step = 4
            for x in range(0, w, step):
                t = x / w
                col = "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))
                cv.create_rectangle(x, 0, x + step, height, fill=col, outline=col)
        cv.bind("<Configure>", draw)
        return cv
