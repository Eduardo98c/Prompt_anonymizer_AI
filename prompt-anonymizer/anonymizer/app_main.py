# -*- coding: utf-8 -*-
"""Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""

import sys
from .compat import tk
from .config import default_config, get_profile, load_config
from .engine import Anonymizer
from .pcap_defs import PcapError
from .pcap_run import pcap_to_text
from .pcap_tshark import find_tshark
from .textio import open_text_source, text_blocks
if tk is not None:
    from .gui_app import App

def main():
    if "--list-profiles" in sys.argv:
        cfg = load_config() or default_config()
        for n in cfg["profiles"]:
            print(("* " if n == cfg["active_profile"] else "  ") + n)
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
        out_path, prof_name, eng = take("-o"), take("--profile"), take("--engine")
        cfg = load_config() or default_config()
        prof = get_profile(cfg, prof_name)
        if prof is None or not args:
            print("Uso: --pcap file.pcap [-o out.txt] [--profile NOME] [--engine auto|internal|tshark]",
                  file=sys.stderr)
            sys.exit(2)
        pc = dict(prof["pcap"])
        if eng:
            pc["engine"] = eng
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
    main()
