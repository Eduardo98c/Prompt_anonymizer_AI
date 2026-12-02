# Prompt Anonymizer

Applicazione desktop (Python + Tkinter) che **anonimizza testi, file, cartelle e catture di rete (pcap)** prima di
inviarli a un'intelligenza artificiale, sostituendo i dati sensibili con **dati falsi coerenti e ripristinabili**.
Quando l'AI risponde, un clic rimette i valori reali, anche dentro un file Word, Excel o PDF. Tutto avviene
**in locale**: il programma non usa la rete e usa solo la libreria standard di Python.

![Anonimizzazione di un testo: originale a sinistra con i dati evidenziati, risultato a destra](docs/screenshot-testo.png)

*Originale (al centro) e anonimizzato (a destra): ogni categoria di dato ha un colore. Un clic su un valore mostra il
corrispondente nell'altro testo; F3 / Maiusc‑F3 scorrono i dati.*

## Indice

- [Come si usa in 4 passi](#come-si-usa-in-4-passi)
- [Cosa fa](#cosa-fa)
- [Funzionalità di rilievo](#funzionalità-di-rilievo)
  - [Matricole e username aziendali](#matricole-e-username-aziendali-id)
  - [File grandi con avanzamento](#file-grandi-con-avanzamento)
  - [Revisione prima/dopo e verifica finale](#revisione-primadopo-e-verifica-finale)
  - [Ripristino della risposta dell'AI](#ripristino-della-risposta-dellai)
  - [Cartelle](#anonimizzare-unintera-cartella)
  - [PCAP](#sezione-pcap)
  - [IA locale (opzionale)](#ia-locale-opzionale)
- [Sessioni, prestazioni e dettagli tecnici](#sessioni-prestazioni-e-dettagli-tecnici)
- [Requisiti e avvio](#requisiti-e-avvio)
- [Sicurezza e limiti](#sicurezza-e-limiti)
- [Struttura del repository e sviluppo](#struttura-del-repository)
- [Licenza](#licenza)

## Come si usa in 4 passi

1. **① Carica** il testo (incolla, apri un file o usa «Anonimizza un file…») e premi **② Anonimizza**.
2. **Controlla** i dati evidenziati; se serve, usa il menu **🔍 Controlla** (revisione manuale, verifica con le regole,
   IA locale) e correggi con il tasto destro o con le liste «sempre / mai».
3. **③ Copia** il risultato e incollalo nella chat dell'AI.
4. Incolla la risposta dell'AI nella scheda **Ripristina risposta AI** per riavere i valori reali.

I pulsanti sono raggruppati nello stesso ordine in tutte le finestre (principale, PCAP, Cartella); passando il mouse
su un pulsante compare un suggerimento, e **⋯ Altro ▸ Guida rapida** riassume il flusso.

## Cosa fa

- **Sostituisce** nomi e cognomi, email, telefoni, IP (v4/v6, anche parziali come `10.10.x.x`), MAC address, codici
  fiscali e partite IVA, IBAN e carte, token/chiavi/JWT, password in `chiave=valore` (anche a metà frase) e in
  JSON/YAML/SQL, URL con credenziali, hostname e domini, indirizzi, UUID/hash, stringhe ad alta entropia, dati
  codificati o cifrati (base64, blocchi esadecimali, fingerprint), utenti nei percorsi, **matricole/username
  aziendali definiti da te**, date e numeri (opzionali).
- **È coerente**: lo stesso originale diventa sempre lo stesso falso, così l'AI capisce le relazioni
  (chi parla con chi, quale server risponde) senza vedere i dati veri.
- **È reversibile**: la mappatura originale ↔ falso si salva in una sessione (anche con password) e si ricarica.
- **Segnaposto** opzionali (`[NOME_1]`, `[IP_2]`, `[MATRICOLA_3]`…) al posto dei dati falsi.

## Funzionalità di rilievo

### Matricole e username aziendali (`id:`)

Se nella tua azienda gli utenti hanno matricole come `STCPSS01` o `xs4521`, descrivi la **forma** dell'identificativo
e il programma lo cerca ovunque: nel testo, nelle cartelle e nei PCAP.
Dal pulsante **🆔 Modello matricola…** (finestra principale e PCAP) apri un editor con **prova dal vivo**: incolli un
testo, vedi evidenziato ciò che viene trovato e un esempio del valore falso, poi **➕ Aggiungi al profilo**.

![Editor del modello di matricola con prova dal vivo](docs/screenshot-matricola.png)

Nelle liste personalizzate (testo, cartelle e PCAP) una riga `id:<modello>` descrive la forma:

| Simbolo | Significato |
|---|---|
| `#` | una cifra |
| `@` | una lettera |
| `*` | una lettera o una cifra |
| `?` | un carattere qualsiasi |
| `+` dopo un simbolo | uno o più (`xs#+`) |
| `{n}` / `{n,m}` | quantità esatta o intervallo (`U#{6}`, `@{2,4}`) |
| `\` | rende letterale il carattere successivo |

Esempi: `id:STCPSS##` (STCPSS01, STCPSS47) · `id:xs#+` (xs4521, xs12) · `id:@@@-#####` (ABC-12345).
Il resto del modello è testo fisso (maiuscole indifferenti); i valori attaccati a lettere o cifre non vengono presi.
Ogni valore diventa uno della stessa forma (stesso valore = stesso falso, ripristinabile); se coincide con uno
username rilevato nei PCAP usa lo stesso falso. Modelli troppo generici (per esempio solo `#`) sono rifiutati.

### File grandi con avanzamento

Caricare o anonimizzare file da decine di MB non blocca la finestra: una schermata a tutto riquadro mostra l'operazione,
la **percentuale**, il tempo trascorso e quello stimato rimanente, con **Annulla** immediato. Vale per il caricamento
nell'editor, per «Anonimizza un file…» e per i testi molto lunghi (elaborati a blocchi). Anche sui testi grandi
restano l'evidenziazione (della parte visibile), il clic sul corrispondente e la revisione completa.

![Avanzamento con percentuale durante l'anonimizzazione di un testo grande](docs/screenshot-avanzamento.png)

### Revisione prima/dopo e verifica finale

- **Revisione manuale** (menu **🔍 Controlla**): due pannelli affiancati con numeri di riga, filtro per categoria, ricerca,
  «Vai a riga», paginazione per file grandi; un clic su un dato evidenziato mostra il corrispondente.
  Sempre disponibile anche per i **report PCAP** e per ogni file prodotto in modalità Cartella.
- **Verifica finale**: cerca dati sospetti rimasti nel risultato (un rilevatore trova ancora qualcosa che non è un falso
  generato, oppure un valore originale compare uguale). Dal dialogo scegli per ogni voce **«Sostituisci sempre»** o
  **«Non sostituire mai»**: le liste del profilo si aggiornano e **Rianonimizza** rifà il lavoro. Con l'opzione
  «Verifica il risultato prima di copiare/salvare» il controllo parte da solo a ogni **Copia** e **Salva**
  (finestra principale e PCAP).

![Revisione prima/dopo](docs/screenshot-revisione.png)

![Verifica finale con i dati sospetti rimasti](docs/screenshot-verifica.png)

Altre funzioni di revisione, uguali nella finestra principale e in quella PCAP: clic su un dato = evidenzia il
corrispondente nell'altro testo e mostra «originale → falso» nella barra di stato; clic fuori da un dato = (opzionale,
**⋯ Altro ▸ Evidenzia la riga al clic**) evidenzia la riga; **F3 / Maiusc‑F3** = dato successivo/precedente; tasto
destro = «Non sostituire mai / Sostituisci sempre»; **Censura** / **Proteggi** su una selezione. I testi restano
sempre selezionabili e copiabili.

### Ripristino della risposta dell'AI

Incolla la risposta (con i dati finti) nella scheda **Ripristina risposta AI** e premi **⟲ Ripristina dati originali**.
La scheda **Mappatura** mostra tutte le coppie originale ↔ falso della sessione.

![Ripristino di una risposta dell'AI](docs/screenshot-ripristino.png)

![Tabella di mappatura originale/falso](docs/screenshot-mappatura.png)

Se ti fai produrre un report, puoi aprirlo con **File / cartella / altra sessione…** (o da «Ripristina AI…») e ottieni
**lo stesso file con i valori originali**: `.docx/.xlsx/.pptx/.odt/.ods/.odp` cambiano solo il testo (stili, tabelle e
immagini restano identici, anche se un valore è spezzato su più formattazioni); `.pdf` viene aggiornato sul posto
(se il font incorporato non ha tutti i caratteri la riga usa Helvetica, con avviso; non funziona su PDF protetti o con
testo in immagini). Per un risultato perfetto chiedi all'AI un `.docx`/`.xlsx`.

### Anonimizzare un'intera cartella

Dal pulsante **🗂 Cartella…** scegli la cartella di origine e quella di output (proposta: `<origine>_anonimizzato`):
tutti i file di testo (anche nelle sottocartelle) vengono anonimizzati mantenendo l'alberatura, i `.pcap/.pcapng`
diventano report `.pcap.txt`, i binari vengono saltati e riportati in `_riepilogo_anonimizzazione.txt` (senza dati
originali). Barra di avanzamento con stima del tempo, velocità e stato di ogni file; **Annulla** in qualsiasi momento
(i file già completati restano). Lo stesso originale diventa lo stesso falso in tutti i file.

Dalla stessa finestra scegli il **profilo** e ne modifichi al volo regole, parole e impostazioni PCAP (le schede salvano
subito). Per ogni pcap la colonna **Copertura pcap** mostra quanto del file originale è finito nel report.

**Controllo dei risultati.** Dopo l'elaborazione il menu **🔍 Controlla i risultati** cerca dati rimasti nei file
prodotti, **pcap inclusi**: un file solo (anche con doppio clic) o **tutti**. La colonna *Stato* mostra «verifica: N
sospetti» o «pulito»; dal dialogo aggiungi i valori alle liste del profilo e **Rianonimizza solo quel file**, senza
rilanciare l'intera cartella.

![Anonimizzazione di una cartella con verifica dei risultati](docs/screenshot-cartella.png)

### Sezione PCAP

Apri un `.pcap`/`.pcapng` dal pulsante **📡 PCAP…** e ottieni un report che conserva la *struttura* della cattura
(riepilogo, flussi, host, DNS, HTTP, TLS, DHCP/ARP/ICMP e altri protocolli, anteprime dei payload, anomalie come
scansioni di porte e ritrasmissioni, elenco pacchetti) con IP, MAC, hostname, utenti, cookie, token e password
anonimizzati. Originale e anonimizzato sono affiancati e evidenziati; cambiando le spunte il report si ricalcola
(**↻ Rigenera**) senza rileggere il file. Quattro livelli di dettaglio, da «Compatto» a «Molto dettagliato». Se
Wireshark è installato, `tshark` arricchisce le righe dei pacchetti; altrimenti funziona il lettore interno.

La finestra PCAP ha gli stessi controlli della principale: **🔍 Controlla** (revisione prima/dopo, verifica con le
regole, IA locale), verifica automatica prima di Copia/Salva, clic sul corrispondente, F3, matricole `id:`.

![Sezione PCAP: report originale e anonimizzato affiancati](docs/screenshot-pcap.png)

> Il pcap originale non viene riscritto: l'output è testo, pensato per essere incollato in una chat o allegato.

**Zeek (facoltativo).** Oltre a tshark si può aggiungere **Zeek** (log di connessioni, DNS, HTTP, TLS, file,
`notice`/`weird`). Il programma rileva da solo: installazione locale, **WSL** (Windows) o **container Docker**
(`zeek/zeek`, con pulsante per scaricare l'immagine); se nessuno è disponibile lo dice e il report resta quello
normale. Impostazione «Zeek» nella scheda *Strumenti* o `--pcap file.pcap --zeek auto|native|wsl|docker`;
`--zeek-status`, `--zeek-pull`. Su Windows con WSL il pcap viene copiato nel disco di WSL (la lettura da `/mnt/c` è
lenta); con Docker su Windows/macOS entra dallo stdin (`PA_ZEEK_DOCKER_STDIN=0/1` per forzare). Il risultato mostra i
**tempi per fase** e la **dimensione del report**, con avviso se supera ~150k token.

### IA locale (opzionale)

Con Ollama, LM Studio, llama.cpp o vLLM in esecuzione sul tuo computer hai due controlli in più, nel menu
**🔍 Controlla** (finestra principale e PCAP): **🤖 Cerca dati con IA locale** (sul testo originale, propone nomi di
persone/aziende/progetti/identificativi che i rilevatori non hanno trovato) e **🤖 Verifica risultato con IA locale**
(sul risultato: segnala dati reali rimasti, escludendo i falsi generati). Le impostazioni sono in
**⚙ Impostazioni IA locale…**.

![Impostazioni dell'IA locale](docs/screenshot-ia-locale.png)

Sicurezza: solo `localhost` (o IP privati se lo consenti), mai domini o Internet, nessun proxy; un valore proposto
conta solo se compare davvero nel testo; nulla parte se non lo richiedi. Durante il lavoro una finestra mostra la
fase (collegamento, blocco k di n), i dati trovati e il tempo, con «Annulla» immediato; server spento o modello
inesistente danno un messaggio chiaro.

## Sessioni, prestazioni e dettagli tecnici

**Sessioni.** Dopo ogni PCAP e ogni cartella il programma salva la mappatura nella **libreria di sessioni** (cartella
`sessioni/` accanto alla configurazione), anche con **password** (la sessione cifrata si copia pure accanto all'output
della cartella; in chiaro resta solo nella libreria). Da **⋯ Altro** di ogni finestra: **Sessioni salvate…** (carica,
**unisci** segnalando i conflitti, rinomina, elimina, importa, salva, azzera) e **Ripristina…** (una risposta o **una
cartella intera** di risposte, con la mappatura attuale o con qualsiasi sessione salvata senza sostituire quella in uso).

**Prestazioni.** Sui PCAP grandi il lettore interno e tshark lavorano insieme, e tshark elabora la cattura divisa in
blocchi su più processi (fino a 6, un core resta libero); con più core le passate accessorie coprono più pacchetti.
Sui testi grandi il rilevamento gira su processi paralleli mentre la sostituzione resta in ordine (mappatura coerente).
Il ripristino usa una ricerca ad albero lineare (decine di migliaia di falsi senza rallentare). Si può disattivare il
parallelismo con `PA_NO_POOL=1`.

**Dati codificati e cifrati.** Oltre a «Stringhe ad alta entropia» (token ignoti, attivabile da sola anche nei PCAP),
la regola «Dati codificati/cifrati» trova base64/base64url (anche senza `=`), blocchi esadecimali lunghi e fingerprint
`AA:BB:…` (cookie, ticket di sessione TLS, seriali/impronte di certificati). Con «decodifica il base64 testuale» un
blob che contiene testo (JSON, XML, `utente:password` di Basic auth) viene anonimizzato *dentro* e ricodificato; il
ripristino lo riporta all'originale. Identificatori, percorsi e nomi di cipher suite restano intatti.

**Riga di comando.** `--sessions` (elenco), `--restore FILE|CARTELLA --session SESSIONE.json [-o OUT] [--no-numbers]`
(password: variabile `PA_SESSION_PASSWORD` oppure richiesta).

## Requisiti e avvio

- **Python 3.9+** con Tkinter (su Debian/Ubuntu: `sudo apt install python3-tk`). Nessuna dipendenza da installare.
- Opzionale: `spaCy` per un riconoscimento dei nomi più accurato (`requirements-optional.txt`).

```bash
python prompt_anonymizer_app.py          # interfaccia grafica
python -m anonymizer                     # equivalente
```

```bash
python prompt_anonymizer_app.py --cli < input.txt > output.txt
python prompt_anonymizer_app.py --pcap cattura.pcap -o report.txt [--profile NOME] [--engine auto|internal|tshark]
```

**Eseguibile** (senza Python per chi lo usa):

```bash
build_exe.bat        # Windows  -> dist\PromptAnonymizer.exe
./build_exe.sh       # macOS/Linux -> dist/PromptAnonymizer
```

La configurazione e i profili vengono salvati nel file `prompt_anonymizer_config.json`, accanto al programma.
Non versionarlo né le sessioni (`sessioni/`): contengono i dati originali.

## Sicurezza e limiti

- Il rilevamento è **euristico**: nessun anonimizzatore garantisce il 100 %. Rileggi sempre il risultato (la
  revisione e la verifica finale aiutano) prima di inviarlo, soprattutto con dati molto sensibili.
- Il file di sessione è cifrato con PBKDF2‑HMAC‑SHA256 + keystream HMAC + MAC, usando solo la libreria standard:
  **non è stato verificato da terzi**. Non usarlo come unica protezione per segreti critici.
- PCAP: niente decifratura del traffico TLS, niente riscrittura del file, niente `.gz`. L'integrazione con `tshark`
  è stata provata solo con uno script simulato.
- Le regole che toccano numeri, orari e codici sono spente di default nei report PCAP perché ne rovinerebbero la
  struttura (si possono attivare dalla scheda «Regole»).
- Gli screenshot di questo README usano dati inventati.

## Misurare la qualità dell'anonimizzazione PCAP

`tools/pcap_audit.py` confronta il report con tshark e con un corpus di catture con segreti noti (leak, informazioni
tecniche conservate, problemi di rete segnalati, coerenza delle sottoreti). Vedi [docs/PCAP_AUDIT.md](docs/PCAP_AUDIT.md).

## Struttura del repository

```
prompt_anonymizer_app.py     avvio
anonymizer/                  il programma, un modulo per funzionalità
build_exe.bat / .sh          creazione dell'eseguibile (PyInstaller)
tests_data/                  catture pcap sintetiche, generatore e test dell'interfaccia
docs/                        immagini del README, ARCHITECTURE.md, PROJECT_NOTES.md, PCAP_AUDIT.md
tools/                       file unico di origine + script che genera questo repository
LICENSE                      Apache License 2.0
```

### Sviluppo

Il codice nasce come **un unico file** (`tools/prompt_anonymizer.py`) ed è la sorgente di verità; il pacchetto
`anonymizer/`, `docs/ARCHITECTURE.md` e questa struttura vengono rigenerati con:

```bash
python tools/split_project.py --check
```

Lo script divide il file unico in moduli usando i marcatori `# @module:`, evita dipendenze circolari e verifica che
la versione spezzata funzioni (import, `python -m anonymizer`, `--cli`, `--pcap`). **Non modificare a mano** i file
di `anonymizer/`: modifica il file unico e rigenera. Per contribuire con un'AI usa `docs/ARCHITECTURE.md` e
`docs/PROJECT_NOTES.md` come contesto.

## Licenza

Questo progetto è distribuito sotto la licenza Apache License 2.0. Consulta il file [LICENSE](https://github.com/Eduardo98c/Prompt_anonymizer_AI/blob/main/LICENSE) per i dettagli completi.
