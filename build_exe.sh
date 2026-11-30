#!/usr/bin/env bash
# Crea l'eseguibile unico "PromptAnonymizer" per il sistema su cui lo lanci
# (macOS -> dist/PromptAnonymizer.app, Linux -> dist/PromptAnonymizer).
# Serve Python 3.9+ con Tkinter (Linux: sudo apt install python3-tk python3-venv).
# Uso:  ./build_exe.sh        (opzionale: PYTHON=/percorso/python3.12 ./build_exe.sh)
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"

"$PY" -c "import tkinter" 2>/dev/null || {
  echo "Tkinter non disponibile in $PY (Linux: sudo apt install python3-tk; macOS: usa python.org)"; exit 1; }

echo "[1/3] Ambiente di build isolato..."
"$PY" -m venv .build_venv
# shellcheck disable=SC1091
source .build_venv/bin/activate

echo "[2/3] Installo PyInstaller..."
python -m pip install --quiet --upgrade pip pyinstaller

echo "[3/3] Creo l'eseguibile..."
python -m PyInstaller --noconfirm --clean --onefile --windowed \
    --paths . --paths . --name PromptAnonymizer --exclude-module spacy prompt_anonymizer_app.py

echo
echo "Fatto! Risultato in: $(pwd)/dist/"
ls -1 dist
