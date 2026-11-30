@echo off
REM ==========================================================================
REM  Crea PromptAnonymizer.exe (file unico, senza bisogno di Python per chi lo usa)
REM  Da eseguire UNA volta su un PC Windows con Python 3.9+ installato.
REM  Risultato: dist\PromptAnonymizer.exe  -> e' l'unico file da distribuire.
REM ==========================================================================
setlocal
cd /d "%~dp0"

where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
%PY% --version >nul 2>nul
if errorlevel 1 (
    echo Python non trovato. Installalo da https://www.python.org/downloads/
    echo e spunta "Add python.exe to PATH" durante l'installazione.
    pause
    exit /b 1
)

echo [1/3] Ambiente di build isolato...
%PY% -m venv .build_venv
if errorlevel 1 ( echo Impossibile creare l'ambiente virtuale. & pause & exit /b 1 )
call .build_venv\Scripts\activate.bat

echo [2/3] Installo PyInstaller...
python -m pip install --quiet --upgrade pip pyinstaller
if errorlevel 1 ( echo Installazione di PyInstaller fallita. & pause & exit /b 1 )

echo [3/3] Creo l'eseguibile...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --paths . --paths . --name PromptAnonymizer --exclude-module spacy prompt_anonymizer_app.py
if errorlevel 1 ( echo Build fallita. & pause & exit /b 1 )

echo.
echo ==========================================================
echo  Fatto!  Eseguibile:  %~dp0dist\PromptAnonymizer.exe
echo  Copialo dove vuoi: la configurazione verra' salvata
echo  nella stessa cartella (prompt_anonymizer_config.json).
echo ==========================================================
pause
