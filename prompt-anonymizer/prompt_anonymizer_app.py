#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Avvio della versione spezzata (generato da split_project.py).
    python prompt_anonymizer_app.py             # interfaccia grafica
    python prompt_anonymizer_app.py --cli ...   # riga di comando
    python prompt_anonymizer_app.py --pcap ...  # report di un pcap
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from anonymizer.app_main import main  # noqa: E402

if __name__ == "__main__":
    main()
