# Prompt Anonymizer

Applicazione desktop (Python + Tkinter) che **anonimizza testi, file e catture di rete (pcap)** prima di inviarli a
un'intelligenza artificiale, sostituendo i dati sensibili con **dati falsi coerenti e ripristinabili**. Quando
l'AI risponde, un clic rimette i valori reali. Tutto avviene **in locale**: il programma non usa la rete e usa solo
la libreria standard di Python.

![Anonimizzazione di un testo]
<img width="1783" height="922" alt="image" src="https://github.com/user-attachments/assets/89a25809-fe32-443b-b177-ea0b9ce02471" />
<img width="597" height="827" alt="image" src="https://github.com/user-attachments/assets/0a85b558-ab63-4100-b55b-d001354c94af" />


## Cosa fa

- **Sostituisce** nomi e cognomi, email, telefoni, IP (v4/v6, anche parziali come `10.10.x.x`), MAC address, codici
  fiscali e partite IVA, IBAN e carte, token/chiavi/JWT, password in `chiave=valore` (anche a metà frase) e in
  JSON/YAML/SQL, URL con credenziali, hostname e domini, indirizzi, UUID/hash, stringhe ad alta entropia, utenti nei
  percorsi, date e numeri (opzionali).
- **È coerente**: lo stesso originale diventa sempre lo stesso falso, così l'AI capisce le relazioni
  (chi parla con chi, quale server risponde) senza vedere i dati veri.
- **È reversibile**: incolli la risposta dell'AI nella scheda «Ripristina risposta AI» e ritrovi i valori originali.
  La mappatura si può salvare in una sessione (con password opzionale) e ricaricare.
- **Segnaposto** opzionali (`[NOME_1]`, `[IP_2]`…) al posto dei dati falsi.

## Funzionalità principali

| | |
|---|---|
| **Revisione** | evidenziazione colorata dei dati trovati, clic su un dato per vedere il corrispondente anonimizzato (F3 / Maiusc‑F3 per scorrere), censura/protezione di una selezione, tasto destro «Non sostituire mai / Sostituisci sempre» |
| **File grandi** | elaborazione a blocchi (20–30 MB senza bloccare la finestra), revisione prima/dopo, salvataggio su file |
| **Profili** | insiemi di regole con liste personalizzate (`word:`, `name:`, `regex:`, valori da non toccare), import da CSV/TXT |
| **Verifica finale** | controllo dei residui sospetti prima di copiare o salvare |
| **PCAP** | trasforma una cattura in un **report testuale anonimizzato** adatto all'AI (vedi sotto) |

### Sezione PCAP

Apri un `.pcap`/`.pcapng` dal pulsante **📡 PCAP…** e ottieni un report che conserva la *struttura* della cattura
(riepilogo, flussi, host, DNS, HTTP, TLS, DHCP/ARP/ICMP e altri protocolli, anteprime dei payload, anomalie come
scansioni di porte e ritrasmissioni, elenco pacchetti) con IP, MAC, hostname, utenti, cookie, token e password
anonimizzati. Originale e anonimizzato sono affiancati e evidenziati; cambiando le spunte il report si ricalcola
senza rileggere il file. Quattro livelli di dettaglio, da «Compatto» a «Molto dettagliato». Se Wireshark è
installato, `tshark` arricchisce le righe dei pacchetti; altrimenti funziona il lettore interno.

![Sezione PCAP](docs/screenshot-pcap.png)
<img width="1651" height="987" alt="image" src="https://github.com/user-attachments/assets/514dfda9-6260-4013-adea-3864ef6fedb3" />


> Il pcap originale non viene riscritto: l'output è testo, pensato per essere incollato in una chat o allegato.

## Requisiti e avvio

- **Python 3.9+** con Tkinter (su Debian/Ubuntu: `sudo apt install python3-tk`). Nessuna dipendenza da installare.
- Opzionale: `spaCy` per un riconoscimento dei nomi più accurato (`requirements-optional.txt`).

```bash
python prompt_anonymizer_app.py          # interfaccia grafica
python -m anonymizer                     # equivalente
```

### Riga di comando

```bash
python prompt_anonymizer_app.py --cli < input.txt > output.txt
python prompt_anonymizer_app.py --pcap cattura.pcap -o report.txt [--profile NOME] [--engine auto|internal|tshark]
```

### Eseguibile (senza Python per chi lo usa)

```bash
build_exe.bat        # Windows  -> dist\PromptAnonymizer.exe
./build_exe.sh       # macOS/Linux -> dist/PromptAnonymizer
```

La configurazione e i profili vengono salvati nel file `prompt_anonymizer_config.json`, accanto al programma.

## Uso consigliato

1. Incolla il testo (o apri un file / un pcap) e premi **Anonimizza**.
2. Controlla i dati evidenziati; correggi con il tasto destro o con le liste «sempre / mai».
3. Premi **✔ Verifica**, poi **Copia** e invia il risultato all'AI.
4. Incolla la risposta in **Ripristina risposta AI** per riavere i valori reali.

## Sicurezza e limiti

- Il rilevamento è **euristico**: nessun anonimizzatore garantisce il 100 %. Rileggi sempre il risultato (la
  verifica finale aiuta) prima di inviarlo, soprattutto con dati molto sensibili.
- Il file di sessione è cifrato con PBKDF2‑HMAC‑SHA256 + keystream HMAC + MAC, usando solo la libreria standard:
  **non è stato verificato da terzi**. Non usarlo come unica protezione per segreti critici.
- PCAP: niente decifratura del traffico TLS, niente riscrittura del file, niente `.gz`. L'integrazione con `tshark`
  è stata provata solo con uno script simulato.
- Le regole che toccano numeri, orari e codici sono spente di default nei report PCAP perché ne rovinerebbero la
  struttura (si possono attivare dalla scheda «Regole»).

## Struttura del repository

```
prompt_anonymizer_app.py     avvio
anonymizer/                  il programma, un modulo per funzionalità
build_exe.bat / .sh          creazione dell'eseguibile (PyInstaller)
tests_data/                  catture pcap sintetiche + generatore
docs/ARCHITECTURE.md         mappa dei moduli e delle dipendenze (generata)
docs/PROJECT_NOTES.md        note di progetto, limiti, cronologia
tools/                       file unico di origine + script che genera questo repository
```

## Sviluppo

Il codice nasce come **un unico file** (`tools/prompt_anonymizer.py`) ed è la sorgente di verità; il pacchetto
`anonymizer/`, `docs/ARCHITECTURE.md` e questa struttura vengono rigenerati con:

```bash
python tools/split_project.py --check
```

Lo script divide il file unico in moduli usando i marcatori `# @module:`, evita dipendenze circolari e verifica che
la versione spezzata funzioni (import, `python -m anonymizer`, `--cli`, `--pcap`). **Non modificare a mano** i file
di `anonymizer/`: modifica il file unico e rigenera. Per contribuire con un'AI, dalle `docs/ARCHITECTURE.md` e
`docs/PROJECT_NOTES.md` come contesto.

## Licenza

Da definire: aggiungi un file `LICENSE` prima di rendere pubblico il repository.
