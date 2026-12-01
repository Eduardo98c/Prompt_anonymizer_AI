# Prompt Anonymizer

Applicazione desktop (Python + Tkinter) che **anonimizza testi, file e catture di rete (pcap)** prima di inviarli a
un'intelligenza artificiale, sostituendo i dati sensibili con **dati falsi coerenti e ripristinabili**. Quando
l'AI risponde, un clic rimette i valori reali. Tutto avviene **in locale**: il programma non usa la rete e usa solo
la libreria standard di Python.

![Anonimizzazione di un testo](docs/screenshot-testo.png)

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
| **Profili** | insiemi di regole con liste personalizzate (`word:`, `name:`, `id:` per matricole/username, `regex:`, valori da non toccare), import da CSV/TXT |
| **Verifica finale** | controllo dei residui sospetti prima di copiare o salvare |
| **Cartelle** | pulsante **🗂 Cartella…**: anonimizza tutti i file di una directory (anche sottocartelle) in una cartella di output con la stessa struttura; barra di avanzamento, **stima del tempo residuo**, velocità e stato di ogni file; mappatura condivisa tra i file |
| **PCAP** | trasforma una cattura in un **report testuale anonimizzato** adatto all'AI (vedi sotto) |

### Anonimizzare un'intera cartella

Dal pulsante **🗂 Cartella…** scegli la cartella di origine e quella di output (proposta: `<origine>_anonimizzato`).

Dalla stessa finestra puoi scegliere il **profilo** e modificarne al volo regole, parole e impostazioni PCAP
(livello di dettaglio, motore, tempi, campi): le schede salvano subito nel profilo. Per ogni pcap la colonna
**Copertura pcap** e la riga di dettaglio mostrano quanto del file originale (pacchetti, flussi, DNS, HTTP, TLS…)
è finito nel report e quanto pesa rispetto alla cattura.
I file di testo vengono anonimizzati mantenendo l'alberatura; i `.pcap/.pcapng` diventano report `.pcap.txt`; i file
binari vengono saltati e riportati nel riepilogo (`_riepilogo_anonimizzazione.txt`, che non contiene dati originali).
Puoi limitare le estensioni, scegliere il profilo di regole, sovrascrivere i file già presenti, verificare ogni file
prodotto e annullare in qualsiasi momento (i file già completati restano). Lo stesso originale diventa lo stesso
falso in tutti i file, quindi la mappatura salvata ripristina qualunque risposta dell'AI.

![Anonimizzazione di una cartella](docs/screenshot-cartella.png)

### Sezione PCAP

Apri un `.pcap`/`.pcapng` dal pulsante **📡 PCAP…** e ottieni un report che conserva la *struttura* della cattura
(riepilogo, flussi, host, DNS, HTTP, TLS, DHCP/ARP/ICMP e altri protocolli, anteprime dei payload, anomalie come
scansioni di porte e ritrasmissioni, elenco pacchetti) con IP, MAC, hostname, utenti, cookie, token e password
anonimizzati. Originale e anonimizzato sono affiancati e evidenziati; cambiando le spunte il report si ricalcola
senza rileggere il file. Quattro livelli di dettaglio, da «Compatto» a «Molto dettagliato». Se Wireshark è
installato, `tshark` arricchisce le righe dei pacchetti; altrimenti funziona il lettore interno.

![Sezione PCAP](docs/screenshot-pcap.png)

> Il pcap originale non viene riscritto: l'output è testo, pensato per essere incollato in una chat o allegato.

### Sessioni di mappatura e ripristino delle risposte dell'AI
Dopo ogni PCAP e ogni cartella il programma salva la mappatura (originale ↔ falso) nella **libreria di sessioni**
(cartella `sessioni/` accanto alla configurazione), anche con **password** (la sessione cifrata si copia pure accanto
all'output della cartella; in chiaro resta solo nella libreria). Da qualsiasi finestra (principale, PCAP, Cartella):

- **🗂 Sessioni…**: elenco con tipo, data, numero di voci; carica (sostituisce), **unisci** alla mappatura attuale
  (i conflitti restano come nella mappatura attuale e vengono segnalati), rinomina, elimina, importa da file,
  salva la mappatura attuale, azzera.
- **⟲ Ripristina AI…**: incolla (o apri) la risposta dell'AI e riottieni i dati originali, oppure ripristina **una
  cartella intera** di risposte (struttura mantenuta, file originali intatti). Si puo' usare la mappatura attuale
  oppure **una qualsiasi sessione salvata senza sostituire quella in uso**.
- **Prestazioni**: sui PCAP grandi il lettore interno e tshark lavorano insieme, e tshark elabora la cattura divisa in blocchi
  su piu' processi (fino a 6, un core resta libero); con piu' core le passate accessorie (gerarchia protocolli, expert)
  coprono piu' pacchetti. Sui testi grandi il rilevamento gira su processi paralleli mentre la sostituzione resta in
  ordine (stessa mappatura coerente). Il ripristino usa una ricerca ad albero lineare nel testo (decine di migliaia di
  falsi senza rallentare). Si puo' disattivare il parallelismo con la variabile d'ambiente `PA_NO_POOL=1`.
- **IA locale (opzionale)**: con Ollama, LM Studio, llama.cpp o vLLM in esecuzione sul tuo computer (⚙ accanto ai pulsanti) hai
  due controlli in piu', ognuno col suo pulsante, anche nella finestra PCAP: **🤖 Cerca con IA** (sul testo originale, propone
  nomi di persone/aziende/progetti/identificativi che i rilevatori non hanno trovato) e **🤖 Verifica con IA** (sul risultato:
  segnala dati reali rimasti, escludendo i falsi generati). Le proposte si vedono in una finestra: scegli cosa aggiungere ai
  termini da sostituire e rianonimizzi. Sicurezza: solo `localhost` (o IP privati se lo consenti), mai domini o Internet,
  nessun proxy; un valore proposto conta solo se compare davvero nel testo. Nulla parte se non premi i pulsanti. Durante il lavoro compare una finestra con la fase (collegamento, blocco k di n),
  i dati trovati, il tempo trascorso e «Annulla» (immediato); server spento o modello inesistente danno un messaggio chiaro.
- **Zeek veloce su Windows**: con WSL il pcap viene copiato nel disco di WSL (la lettura da `/mnt/c` e' lenta) e i log tornano
  alla fine; con Docker su Windows/macOS il pcap entra dallo stdin invece che da un bind mount (`PA_ZEEK_DOCKER_STDIN=0/1`
  per forzare). Il risultato mostra i **tempi per fase** (lettore interno, tshark, Zeek) e la **dimensione del report**
  con avviso se supera ~150k token.
- **Dati codificati e cifrati**: oltre a «Stringhe ad alta entropia» (token ignoti, ora attivabile da sola anche nei PCAP),
  la regola «Dati codificati/cifrati» trova base64/base64url (anche senza `=`), blocchi esadecimali lunghi e fingerprint
  `AA:BB:…` (cookie, ticket di sessione TLS, seriali/impronte di certificati, payload cifrati stampati come testo). Con
  «decodifica il base64 testuale» un blob che contiene testo (JSON, XML, `utente:password` di Basic auth) viene anonimizzato
  *dentro* e ricodificato; il ripristino lo riporta all'originale. Identificatori, percorsi e nomi di cipher suite restano intatti.
- **Documenti dell'AI (Word, Excel, PowerPoint, OpenDocument, PDF)**: se ti fai produrre un report, puoi aprirlo in
  «Ripristina AI…» (o metterlo nella cartella) e ottieni **lo stesso file con i valori originali**. `.docx/.xlsx/.pptx/
  .odt/.ods/.odp`: cambia solo il testo, stili, tabelle e immagini restano identici (anche se un valore e' spezzato su piu'
  formattazioni). `.pdf`: il testo viene sostituito sul posto con un aggiornamento incrementale; se il font incorporato
  non ha tutti i caratteri la riga usa Helvetica (avviso mostrato); non funziona su PDF protetti o con testo in immagini.
  Per un risultato perfetto chiedi all'AI un .docx/.xlsx.
- Riga di comando: `--sessions` (elenco), `--restore FILE|CARTELLA --session SESSIONE.json [-o OUT] [--no-numbers]`
  (password: variabile `PA_SESSION_PASSWORD` oppure richiesta).

### Zeek (facoltativo) per i PCAP
Oltre a tshark si puo' aggiungere **Zeek** (log di connessioni, DNS, HTTP, TLS, file, `notice`/`weird`). Il programma
rileva da solo: installazione locale, **WSL** (Windows) o **container Docker** (`zeek/zeek`, con pulsante per scaricare
l'immagine); se nessuno e' disponibile lo dice e il report resta quello normale. Impostazione «Zeek» nella scheda
Campi (PCAP o Cartella) o `--pcap file.pcap --zeek auto|native|wsl|docker`; `--zeek-status`, `--zeek-pull`.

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

Questo progetto è distribuito sotto la licenza **Apache License 2.0**. Consulta il file [LICENSE](LICENSE) per i dettagli completi.


## Misurare la qualità dell'anonimizzazione PCAP
`tools/pcap_audit.py` confronta il report con tshark e con un corpus di catture con segreti noti (leak, informazioni
tecniche conservate, problemi di rete segnalati, coerenza delle sottoreti). Vedi [docs/PCAP_AUDIT.md](docs/PCAP_AUDIT.md).


## Matricole e username aziendali (`id:`)

Nelle liste personalizzate (testo, cartelle e PCAP) una riga `id:<modello>` descrive la forma degli identificativi:
`#` cifra · `@` lettera · `*` lettera o cifra · `?` qualsiasi · `+` uno o piu' · `{n}` / `{n,m}` quantita' · `\` escape.
Esempi: `id:STCPSS##` (STCPSS01), `id:xs#+` (xs4521), `id:@@@-#####`.
Ogni valore diventa uno della stessa forma (stesso valore = stesso falso, ripristinabile); se coincide con uno
username rilevato nei PCAP usa lo stesso falso. Il pulsante **🆔 Modello matricola…** apre un editor con prova dal vivo.
Modelli troppo generici (es. solo `#`) sono rifiutati.
