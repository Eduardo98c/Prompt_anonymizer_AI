# -*- coding: utf-8 -*-
"""Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import os
import sys
import zipfile
from .compat import tk
from .config import default_config, get_profile, load_config
from .engine import Anonymizer
from .faker import Faker
from .pcap_defs import PcapError
from .pcap_run import pcap_to_text
from .pcap_tshark import find_tshark
from .pcap_zeek import zeek_pull_image, zeek_status_text
from .restore_docs import DOC_EXTS, RESTORE_NOTES
from .session import SessionError, session_is_encrypted, session_loads
from .session_store import SESSION_KINDS, restore_file, restore_folder, session_list
from .textio import open_text_source, text_blocks
if tk is not None:
    from .gui_app import App

def main():
    if "--list-profiles" in sys.argv:
        cfg = load_config() or default_config()
        for n in cfg["profiles"]:
            print(("* " if n == cfg["active_profile"] else "  ") + n)
        return
    if "--zeek-status" in sys.argv:
        print(zeek_status_text("auto", True))
        return
    if "--zeek-pull" in sys.argv:
        ok, msg = zeek_pull_image()
        print(msg)
        sys.exit(0 if ok else 1)
    if "--sessions" in sys.argv:
        for it in session_list():
            print(f"{it['created'][:16]}  {it['entries']:>7,} voci  {'cifrata' if it['encrypted'] else 'chiaro '}  "
                  f"{SESSION_KINDS.get(it['kind'], it['kind'] or '-'):9} {it['path']}")
        return
    if "--restore" in sys.argv:
        # --restore FILE|CARTELLA --session SESSIONE.json [-o OUTPUT] [--no-numbers]
        args = [a for a in sys.argv[1:] if a != "--restore"]
        no_num = "--no-numbers" in args
        args = [a for a in args if a != "--no-numbers"]

        def take(flag):
            if flag in args:
                k = args.index(flag)
                v = args[k + 1] if k + 1 < len(args) else None
                del args[k:k + 2]
                return v
        sess, out_path = take("--session"), take("-o")
        if not sess or len(args) != 1:
            print("Uso: --restore FILE|CARTELLA --session SESSIONE.json [-o OUTPUT] [--no-numbers]\n"
                  "     (password della sessione: variabile PA_SESSION_PASSWORD, altrimenti la chiede)", file=sys.stderr)
            sys.exit(2)
        src = args[0]
        try:
            with open(sess, "r", encoding="utf-8") as fh:
                text = fh.read()
            pw = None
            if session_is_encrypted(text):
                pw = os.environ.get("PA_SESSION_PASSWORD") or __import__("getpass").getpass("Password della sessione: ")
            fk = Faker()
            fk.import_state(session_loads(text, pw))
        except (OSError, SessionError, ValueError, TypeError, KeyError) as e:
            print(f"Sessione non valida: {e}", file=sys.stderr)
            sys.exit(1)
        try:
            if os.path.isdir(src):
                dst = out_path or src.rstrip("/\\") + "_ripristinato"
                if os.path.abspath(dst) == os.path.abspath(src):
                    print("L'output deve essere diverso dalla cartella di origine.", file=sys.stderr)
                    sys.exit(2)
                tot = 0
                for rel, st, info in restore_folder(fk, src, dst, not no_num):
                    print(f"{st:8} {rel}" + (f"  ({info} valori)" if st == "ok" else f"  ({info})"), file=sys.stderr)
                    tot += info if st == "ok" else 0
                print(f"Ripristinati {tot} valori in {dst}", file=sys.stderr)
            else:
                if out_path:
                    n = restore_file(fk, src, out_path, not no_num)
                    print(f"Ripristinati {n} valori in {out_path}", file=sys.stderr)
                    for note in RESTORE_NOTES:
                        print(f"Avviso: {note}", file=sys.stderr)
                elif os.path.splitext(src)[1].lower() in DOC_EXTS:
                    print("Per Word/Excel/PowerPoint/OpenDocument/PDF indica il file di uscita con -o.", file=sys.stderr)
                    sys.exit(2)
                else:
                    blocks, _e, _b, _er = open_text_source(src)
                    sys.stdout.buffer.write(fk.restore("".join(b for b, _f in blocks), not no_num).encode("utf-8", "replace"))
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            print(f"Errore: {e}", file=sys.stderr)
            sys.exit(1)
        return
    if "--pcap" in sys.argv:
        # --pcap file.pcap [-o out.txt] [--profile NOME] [--engine auto|internal|tshark]
        args = [a for a in sys.argv[1:] if a != "--pcap"]

        def take(flag):
            if flag in args:
                k = args.index(flag)
                v = args[k + 1] if k + 1 < len(args) else None
                del args[k:k + 2]
                return v
        out_path, prof_name, eng, zeek_mode = take("-o"), take("--profile"), take("--engine"), take("--zeek")
        cfg = load_config() or default_config()
        prof = get_profile(cfg, prof_name)
        if prof is None or not args:
            print("Uso: --pcap file.pcap [-o out.txt] [--profile NOME] [--engine auto|internal|tshark] "
                  "[--zeek off|auto|native|wsl|docker]", file=sys.stderr)
            sys.exit(2)
        pc = dict(prof["pcap"])
        if eng:
            pc["engine"] = eng
        if zeek_mode:
            pc["zeek"] = zeek_mode
        opts = dict(prof["options"])
        opts["num"] = dict(prof["number_options"])
        exe = find_tshark(cfg.get("tshark_path", ""))
        try:
            res = pcap_to_text(Anonymizer(), args[0], pc, opts, prof["custom_terms"], prof["ignore_values"],
                               tshark=exe)
        except PcapError as e:
            print(f"File non valido: {e}", file=sys.stderr)
            sys.exit(1)
        for n in res.notes:
            print(n, file=sys.stderr)
        if out_path:
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(res.text)
        else:
            sys.stdout.buffer.write(res.text.encode("utf-8", "replace"))
        return
    if "--cli" in sys.argv:
        args = [a for a in sys.argv[1:] if a != "--cli"]
        out_path = None
        if "-o" in args:                      # --cli file_in -o file_out
            k = args.index("-o")
            out_path = args[k + 1] if k + 1 < len(args) else None
            del args[k:k + 2]
        prof_name = None
        if "--profile" in args:               # --cli --profile "Rete e log" file_in
            k = args.index("--profile")
            prof_name = args[k + 1] if k + 1 < len(args) else None
            del args[k:k + 2]
        cfg = load_config() or default_config()   # stesse impostazioni salvate dalla GUI
        prof = get_profile(cfg, prof_name)
        if prof is None:
            print(f"Profilo «{prof_name}» non trovato. Disponibili: " + ", ".join(cfg["profiles"]),
                  file=sys.stderr)
            sys.exit(2)
        opts = dict(prof["options"])
        opts["num"] = dict(prof["number_options"])
        if args:
            blocks, enc, bom, errors = open_text_source(args[0])
        else:
            blocks, enc, bom, errors = text_blocks(sys.stdin.read()), "utf-8", b"", "surrogateescape"
        out = open(out_path, "wb") if out_path else sys.stdout.buffer
        if bom:
            out.write(bom)
        Anonymizer().process(blocks, lambda s: out.write(s.encode(enc, errors)), opts,
                             prof["custom_terms"], prof["ignore_values"])
        out.flush()
        if out_path:
            out.close()
        return
    if tk is None:
        print("Tkinter non disponibile: installalo (es. sudo apt install python3-tk) "
              "oppure usa --cli.")
        sys.exit(1)
    App().mainloop()


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()                 # exe di PyInstaller: i processi figli ripartono da qui
    main()
