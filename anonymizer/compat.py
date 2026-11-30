# -*- coding: utf-8 -*-
"""Import opzionali (Tkinter) con fallback: senza Tk il motore resta usabile da riga di comando

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""


try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
    from tkinter.scrolledtext import ScrolledText
except Exception:  # ambiente senza Tk: il motore resta utilizzabile (--cli)
    tk = None
