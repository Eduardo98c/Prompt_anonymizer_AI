# Prompt Anonymizer — architettura e mappa dei moduli

> File **generato automaticamente** da `split_project.py` — non modificarlo a mano.
> Sorgente: `prompt_anonymizer.py` (12,465 righe, sha256 `d9801dcc448a`) · generato il 2026-12-02

## Come riprendere il lavoro (anche con un'altra AI)

1. Il programma esiste in **due forme equivalenti**: il file unico `prompt_anonymizer.py` (**sorgente di verita'**, quello che si modifica) e la versione spezzata in `anonymizer/` (generata, una funzionalita' per file, comoda da leggere/passare a un'AI).
2. Dopo ogni modifica al file unico (`tools/prompt_anonymizer.py`): `python tools/split_project.py --check` rigenera il pacchetto, questo file e verifica che la versione spezzata funzioni.
3. Per far lavorare un'AI su una funzionalita': fornisci questo file + il modulo interessato + i moduli da cui dipende (vedi «Dipende da»). Le modifiche vanno poi riportate nel file unico (i marcatori `# @module:` decidono in quale modulo finisce ogni blocco).
4. Le note di progetto (decisioni, limiti, test, cronologia) sono in fondo.

## Struttura del repository

```
prompt-anonymizer/
├── README.md                    # presentazione per GitHub (scritto a mano)
├── prompt_anonymizer_app.py        # avvio del programma
├── anonymizer/                  # il programma, un modulo per funzionalita'
│   ├── compat.py
│   ├── data_names.py
│   ├── checks.py
│   ├── constants.py
│   ├── patterns.py
│   ├── faker.py
│   ├── textio.py
│   ├── session.py
│   ├── terms.py
│   ├── engine.py
│   ├── config.py
│   ├── session_store.py
│   ├── restore_docs.py
│   ├── pcap_defs.py
│   ├── pcap_reader.py
│   ├── pcap_dissect.py
│   ├── pcap_protocols.py
│   ├── pcap_analyzer.py
│   ├── pcap_report.py
│   ├── pcap_tshark.py
│   ├── pcap_zeek.py
│   ├── pcap_run.py
│   ├── batch.py
│   ├── local_ai.py
│   ├── gui_theme.py
│   ├── gui_review.py
│   ├── gui_dialogs.py
│   ├── gui_pcap.py
│   ├── gui_batch.py
│   ├── gui_app.py
│   ├── app_main.py
│   └── __main__.py              # python -m anonymizer
├── build_exe.bat / build_exe.sh # crea l'eseguibile con PyInstaller
├── requirements-optional.txt    # dipendenze opzionali (spaCy)
├── tests_data/                  # catture pcap sintetiche + generatore
├── docs/ARCHITECTURE.md         # questo file (generato)
├── docs/PROJECT_NOTES.md        # note di progetto (a mano)
└── tools/                       # sorgente unico + script che rigenera tutto
    ├── prompt_anonymizer.py
    └── split_project.py
```

## Avvio

Servono Python 3.9+ (con Tkinter per la GUI) e nient'altro.

```
python prompt_anonymizer_app.py                    # interfaccia grafica
python -m anonymizer                      # equivalente
python prompt_anonymizer_app.py --cli < in.txt     # riga di comando (testo da stdin)
python prompt_anonymizer_app.py --pcap cattura.pcap -o report.txt
```

Eseguibile: `build_exe.bat` (Windows) o `./build_exe.sh` (macOS/Linux) → cartella `dist/`.

## Grafo delle dipendenze (livelli)

Un modulo importa solo da livelli inferiori: nessun ciclo.

- **Livello 0**: `compat`, `data_names`, `checks`, `constants`, `patterns`, `session`, `pcap_dissect`
- **Livello 1**: `textio`, `pcap_defs`, `pcap_protocols`, `gui_theme`
- **Livello 2**: `faker`, `terms`, `restore_docs`, `pcap_reader`, `pcap_analyzer`, `pcap_tshark`, `pcap_zeek`, `gui_review`
- **Livello 3**: `engine`, `pcap_report`
- **Livello 4**: `pcap_run`, `local_ai`
- **Livello 5**: `config`, `batch`, `gui_dialogs`
- **Livello 6**: `session_store`, `gui_batch`
- **Livello 7**: `gui_pcap`
- **Livello 8**: `gui_app`
- **Livello 9**: `app_main`

## Moduli

### `anonymizer/compat.py` — Import opzionali (Tkinter) con fallback: senza Tk il motore resta usabile da riga di comando

~6 righe · dipende da: — · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`

- costanti/variabili (righe 66-71): `ScrolledText`, `filedialog`, `messagebox`, `simpledialog`, `tk`, `ttk`

### `anonymizer/data_names.py` — Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

~70 righe · dipende da: — · usato da: `engine`, `faker`, `pcap_analyzer`, `terms`

- costanti/variabili (righe 77-152): `CODE_ALLOW`, `FAKE_CITIES`, `FAKE_FIRST`, `FAKE_LAST`, `FAKE_STREETS`, `FIRST_NAMES`, `LAST_NAMES`, `PARTICLES`, `SAFE_HOSTS`, `SAFE_USERS`, `STOP`, `TOKEN_PREFIXES`, `_FIRST`, `_LAST`, `_STOP`

### `anonymizer/checks.py` — Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

~101 righe · dipende da: — · usato da: `engine`, `faker`, `pcap_run`, `pcap_tshark`

- `_cpus()` (righe 159-163)
- `trie_regex(words)` (righe 166-184) Alternativa di molte stringhe come albero di prefissi: la ricerca resta lineare nel testo
- **class `_EitherSet`** (righe 187-193) Evento 'annulla' che scatta se lo e' uno dei due.
  - metodi: __init__, is_set
- `shannon(s)` (righe 196-198)
- `b64_plausible(v)` (righe 201-217) True se v (gia' trovato da RE_B64) sembra davvero un blob base64/base64url e non un identificatore o un percor
- `b64_decode_text(v)` (righe 220-234) Se v e' base64 (anche url-safe, anche senza '=') di un testo leggibile restituisce (testo, urlsafe, padding),
- `luhn_ok(digits)` (righe 237-246)
- `luhn_check_digit(payload)` (righe 249-258)
- `_iban_num(s)` (righe 261-262)
- `iban_ok(s)` (righe 265-269)
- costanti/variabili (righe 272-273): `_CF_ODD`
- `cf_check(s15)` (righe 276-281)

### `anonymizer/constants.py` — Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS

~66 righe · dipende da: — · usato da: `batch`, `config`, `engine`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `local_ai`, `pcap_defs`, `pcap_run`, `textio`

- costanti/variabili (righe 288-2551): `DATE_NUM_KEYS`, `DEFAULT_OPTS`, `Finding`, `GROUP`, `GROUP_COLOR`, `GROUP_LABEL`, `Item`, `Match`, `OPTIONS`, `P`, `Result`, `THEME`

### `anonymizer/patterns.py` — Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

~144 righe · dipende da: — · usato da: `config`, `engine`, `faker`, `gui_app`, `pcap_run`, `terms`

- costanti/variabili (righe 366-524): `DEFAULT_NUM`, `MONTHS`, `MONTH_LOOKUP`, `NUM_DECIMALS`, `NUM_MODES`, `RE_ADDRESS`, `RE_B64`, `RE_BASIC`, `RE_BEARER`, `RE_CAPSEQ`, `RE_CARD`, `RE_CF`, `RE_CLI`, `RE_CODE1`, `RE_CODE2`, `RE_CONN`, `RE_D_COMPACT`, `RE_D_DMY`, `RE_D_EPOCH`, `RE_D_ISO`, `RE_D_TEXT`, `RE_EMAIL`, `RE_ENTROPY`, `RE_HASH`, `RE_HEXBLOB`, `RE_HEXCOLON`, `RE_HOST`, `RE_IBAN`, `RE_IKV`, `RE_INSERT` …

### `anonymizer/faker.py` — Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

~708 righe · dipende da: `checks`, `data_names`, `patterns`, `textio` · usato da: `app_main`, `engine`, `gui_dialogs`, `gui_pcap`, `pcap_report`

- costanti/variabili (righe 527-556): `KEY_CATS`, `NON_PERSON`, `PLACEHOLDER`
- `key_category(key)` (righe 560-576)
- `is_stop_word(t)` (righe 579-580)
- `person_shape(v)` (righe 583-585)
- costanti/variabili (righe 591-601): `LOWER_KEY`, `PH_LABEL`
- **class `Faker`** (righe 604-1251) 
  - metodi: __init__, set_text, _unique, _rand_like, fake_like, _ph, _name_token, _tokens, fake, export_state, import_state, duplicates, merge_state, restore_spans, restore, _fake_num, _shift_year, _fake_time, _fake_numdate, _fake_textdate, _fake_date, _fake_ip_parts, _ip_taken, _ip_overflow, _pick_octet, _gen

### `anonymizer/textio.py` — Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

~236 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `engine`, `faker`, `gui_app`, `gui_batch`, `gui_pcap`, `gui_review`, `local_ai`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session_store`, `terms`

- costanti/variabili (righe 1261-1266): `CHUNK_CHARS`, `LARGE_TEXT`, `LIGHT_TEXT`, `MAP_VIEW_MAX`, `MAX_CHUNK_CHARS`, `PREVIEW_CHARS`
- **class `Cancelled`** (righe 1269-1270) 
- `text_blocks(text, size=CHUNK_CHARS)` (righe 1390-1393)
- `open_text_source(path, size=CHUNK_CHARS)` (righe 1396-1427) Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
- `chunk_stream(blocks, size=CHUNK_CHARS)` (righe 1430-1456) Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
- costanti/variabili (righe 1458-1458): `GROUP_KEYS`
- `line_starts(s)` (righe 1461-1468) Offset di inizio di ogni riga (righe separate da \n).
- **class `ChangeIndex`** (righe 1471-1551) Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
  - metodi: __init__, __len__, add_chunk, out_line_for, in_line_for, range_in, range_out, _find, find_in, find_out
- **class `TextLines`** (righe 1554-1564) Righe di un testo in memoria (stessa interfaccia di FileLines).
  - metodi: __init__, lines
- **class `FileLines`** (righe 1567-1614) Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe).
  - metodi: __init__, lines
- `find_line(src, needle, start, stop=None, step=2000, tick=None)` (righe 1617-1631) Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None
- costanti/variabili (righe 1634-1634): `_TERM_CACHE`

### `anonymizer/session.py` — Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

~96 righe · dipende da: — · usato da: `app_main`, `gui_app`, `gui_pcap`, `session_store`

- costanti/variabili (righe 1277-1278): `KDF_ITER`, `SESSION_FORMAT`
- **class `SessionError`** (righe 1281-1282) 
- `_keystream_xor(key, nonce, data)` (righe 1285-1292) Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore).
- `_derive(password, salt, iters)` (righe 1295-1297)
- `session_dumps(state, password=None, meta=None)` (righe 1300-1320) Stato del Faker -> testo JSON (cifrato se password non vuota). meta: tipo (pcap/cartella/testo), origine…
- `session_info(text)` (righe 1323-1339) Dati leggibili senza password: {encrypted, kind, entries, created, source}. None se non e' una sessione.
- `session_is_encrypted(text)` (righe 1342-1347)
- `session_loads(text, password=None)` (righe 1350-1386) Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}].

### `anonymizer/terms.py` — Termini personalizzati (word:/name:/regex:/id:), import da CSV/TXT, unione di liste

~162 righe · dipende da: `data_names`, `patterns`, `textio` · usato da: `engine`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`

- costanti/variabili (righe 1637-1638): `_ID_CLASSES`, `_ID_TPL_CACHE`
- `compile_id_template(tpl)` (righe 1641-1698) Modello di matricola/username -> (regex compilata, None) oppure (None, messaggio d'errore).
- `term_patterns(terms, whole=False, batch=500)` (righe 1702-1723) Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
- `read_text_guess(path, limit=64000000)` (righe 1729-1740) Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252).
- `parse_table(text)` (righe 1743-1763) Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
- costanti/variabili (righe 1766-1767): `NAME_COLUMN_HINTS`
- `guess_header(rows)` (righe 1770-1774) True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra).
- `guess_column(rows, header)` (righe 1777-1782)
- `extract_terms(rows, column=None, header=False, split_words=False, min_len=3)` (righe 1785-1799) column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione).
- `format_terms(terms, mode='word')` (righe 1802-1805) mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice).
- `merge_lines(existing, new_lines)` (righe 1808-1822) Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.

### `anonymizer/engine.py` — Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

~712 righe · dipende da: `checks`, `constants`, `data_names`, `faker`, `patterns`, `terms`, `textio` · usato da: `app_main`, `gui_app`, `local_ai`

- costanti/variabili (righe 1826-1826): `_POOL`
- `pool_size()` (righe 1829-1831) Processi per il rilevamento in parallelo: un core resta libero per la sostituzione (e per la GUI).
- `detect_pool()` (righe 1834-1848) Pool di processi (avvio 'spawn': sicuro con la GUI e con l'exe di PyInstaller) oppure None.
- costanti/variabili (righe 1851-1851): `_WORKER_ANON`
- `_detect_worker(args)` (righe 1854-1859) Eseguita in un processo figlio: solo rilevamento (nessuno stato condiviso).
- **class `Anonymizer`** (righe 1862-2547) 
  - metodi: __init__, reset, load_state, _load_spacy, _detect, _detect_dates, _detect_numbers, _detect_kv, _detect_inserts, _detect_names, run, restore, _fake_b64, merge_state, process, _is_known_fake, verify

### `anonymizer/config.py` — Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

~135 righe · dipende da: `constants`, `local_ai`, `patterns`, `pcap_defs` · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_pcap`, `session_store`

- `config_path()` (righe 2558-2571) File di configurazione nella stessa cartella del programma.
- `save_config(data, path=None)` (righe 2574-2578)
- costanti/variabili (righe 2583-2584): `DEFAULT_PROFILE_NAME`, `MAX_PROFILE_NAME`
- `make_profile(enabled=None, num=None, custom='', ignore='')` (righe 7119-7123) enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate.
- costanti/variabili (righe 7127-7137): `PRESET_PROFILES`
- `clean_name(name)` (righe 7140-7141)
- `unique_name(base, existing)` (righe 7144-7151)
- `sanitize_profile(d)` (righe 7154-7185) Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default).
- `normalize_config(d)` (righe 7188-7219) Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
- `default_config()` (righe 7222-7225)
- `get_profile(cfg, name=None)` (righe 7228-7240) Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste.
- `load_config(path=None)` (righe 7243-7249) Configurazione in formato v2, oppure {} se il file manca o non e' valido.

### `anonymizer/session_store.py` — Libreria di sessioni di mappatura su disco (salvataggio automatico, elenco, unione) e ripristino di cartelle

~163 righe · dipende da: `batch`, `config`, `restore_docs`, `session`, `textio` · usato da: `app_main`, `gui_app`, `gui_pcap`

- costanti/variabili (righe 2587-2589): `AUTO_SESSION_FILE`, `SESSION_DIRNAME`, `SESSION_KINDS`
- `sessions_dir(create=True)` (righe 2592-2599)
- `_slug(s, n=40)` (righe 2602-2604)
- `session_write(path, state, password=None, meta=None)` (righe 2607-2615) Scrive la sessione in modo atomico.
- `session_unique_path(directory, label)` (righe 2618-2625)
- `session_default_label(kind, source, encrypted)` (righe 2628-2634) Con la cifratura il nome del file originale non finisce nel nome della sessione (sarebbe in chiaro).
- `session_autosave(state, kind, source='', password=None, extra_dir=None, directory=None)` (righe 2637-2649) Salva la mappatura nella libreria (e, se extra_dir, anche accanto all'output). Restituisce i percorsi scritti.
- `session_list(directory=None)` (righe 2652-2679) Sessioni della libreria, le piu' recenti prima: dict(path, name, kind, created, entries, encrypted, size, sour
- `session_state_from_file(path, password=None)` (righe 2682-2689) Legge una sessione da file. Solleva SessionError (password mancante/errata, file non valido).
- `_is_session_file(path)` (righe 2695-2702)
- `restore_file(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2705-2734) Ripristina i dati originali in un file (risposta dell'AI): testo, Word/Excel/PowerPoint/OpenDocument (formato
- `restore_folder(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2737-2774) Ripristina tutti i file di testo di una cartella (struttura mantenuta). Restituisce

### `anonymizer/restore_docs.py` — Ripristino dei dati originali dentro file Word/Excel/PowerPoint/OpenDocument (formato mantenuto)

~690 righe · dipende da: `textio` · usato da: `app_main`, `gui_pcap`, `session_store`

- costanti/variabili (righe 2782-2784): `DOC_EXTS`, `OFFICE_EXTS`, `_XML_UNESC`
- `_xml_unescape(t)` (righe 2787-2790)
- `_xml_escape(t)` (righe 2793-2794)
- `_restore_runs(faker, texts, numbers, stats)` (righe 2797-2818) Ripristina sul testo unito di piu' run e restituisce i nuovi testi dei run (stesso numero di run).
- `_restore_xml(xml, faker, numbers, stats, para_re, node_re)` (righe 2821-2847) Applica _restore_runs a ogni paragrafo di un file XML, lasciando intatto tutto il resto.
- costanti/variabili (righe 2850-2864): `_OOXML_PARTS`, `_XLSX_NUM_CELL`
- `restore_office(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2867-2906) Ripristina i valori originali in un .docx/.xlsx/.pptx/.odt/.ods/.odp mantenendone il formato.
- costanti/variabili (righe 2915-2917): `RESTORE_NOTES`, `_PDF_DELIM`, `_PDF_WS`
- **class `_PdfName`** (righe 2920-2921) 
- **class `_PdfRef`** (righe 2924-2925) 
- `_pdf_tokens(d, pos=0, end=None)` (righe 2928-3014) Generatore di token (tipo, inizio, fine, valore): num name str hex op e i simboli [ ] << >>.
- `_pdf_parse(toks, first=None)` (righe 3017-3056) Valore PDF da un iteratore di token (dizionario, array, nome, numero, riferimento…).
- `_pdf_flate(raw, dct)` (righe 3059-3087) Decodifica il flusso: ammessi Flate, ASCII85 e ASCIIHex (anche in catena); altro -> None.
- **class `_PdfDoc`** (righe 3090-3167) Oggetti di un PDF letti per scansione (senza usare la xref: funziona anche con file incrementali o rovinati).
  - metodi: __init__, get, stream_data
- `_cmap_parse(raw)` (righe 3170-3198) ToUnicode CMap -> (larghezza del codice in byte, {codice: testo}).
- **class `_PdfFont`** (righe 3201-3240) 
  - metodi: __init__, decode, encode
- `_pdf_literal(b)` (righe 3243-3252)
- `_pdf_content_edit(doc, data, fonts, faker, numbers, stats, fails, fb=None)` (righe 3255-3345) Sostituisce nel contenuto di una pagina i falsi con gli originali. Restituisce i nuovi byte o None.
- `_pdf_ser(v)` (righe 3348-3368) Serializza un valore PDF letto da _pdf_parse.
- `restore_pdf(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 3371-3515) Ripristina i dati originali in un PDF sostituendo il testo sul posto (aggiornamento incrementale).

### `anonymizer/pcap_defs.py` — PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

~62 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `config`, `gui_app`, `gui_batch`, `gui_pcap`, `pcap_analyzer`, `pcap_reader`, `pcap_run`, `pcap_tshark`

- **class `PcapError`** (righe 3524-3525) 
- costanti/variabili (righe 3528-3568): `PCAP_AUTO_PKTS`, `PCAP_CHOICES`, `PCAP_COVERED`, `PCAP_DEFAULTS`, `PCAP_DETAIL`, `PCAP_FIELD_LABELS`, `PCAP_RISKY`, `TXT_PER_FLOW`
- `sanitize_pcap(d)` (righe 3571-3586)
- `pcap_rules(cfg, profile_opts)` (righe 3589-3593) Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente).

### `anonymizer/pcap_reader.py` — PCAP: lettore in streaming di pcap e pcapng

~78 righe · dipende da: `pcap_defs` · usato da: `pcap_run`

- `iter_pcap(path)` (righe 3598-3632) Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file).
- `_iter_pcapng(f)` (righe 3635-3677)

### `anonymizer/pcap_dissect.py` — PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

~169 righe · dipende da: — · usato da: `pcap_analyzer`, `pcap_protocols`, `pcap_report`

- costanti/variabili (righe 3682-3694): `IP_PROTOS`, `PORT_NAMES`, `TCP_FLAG_NAMES`, `TEXT_PORTS`
- `_ip4(b)` (righe 3697-3698)
- `_ip6(b)` (righe 3701-3702)
- `tcp_flags_text(fl)` (righe 3705-3706)
- `dissect(link, data)` (righe 3709-3775) Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
- `_dissect_ipv4(pk, data, off, n)` (righe 3778-3792)
- `_dissect_ipv6(pk, data, off, n)` (righe 3795-3819)
- `_dissect_l4(pk, proto, l4)` (righe 3822-3838)
- `printable_ratio(b)` (righe 3842-3846)
- `entropy(b)` (righe 3849-3855)
- costanti/variabili (righe 3858-3859): `_RE_ASCII_RUN`, `_RE_U16_RUN`
- `ascii_runs(b, limit=160)` (righe 3862-3873) Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario.

### `anonymizer/pcap_protocols.py` — PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

~323 righe · dipende da: `pcap_dissect` · usato da: `pcap_analyzer`, `pcap_report`

- costanti/variabili (righe 3878-3880): `DNS_RCODES`, `DNS_TYPES`
- `_dns_name(d, pos)` (righe 3883-3902)
- `parse_dns(d)` (righe 3905-3943) -> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None.
- `_txt_idx(rd)` (righe 3946-3951)
- `arpa_to_ip(name)` (righe 3954-3969) 4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso.
- costanti/variabili (righe 3973-3973): `HTTP_METHODS`
- `parse_http(p)` (righe 3976-3995) -> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None.
- costanti/variabili (righe 3999-4014): `TLS_ALERTS`, `TLS_CIPHERS`, `TLS_VERSIONS`
- `looks_like_tls(p)` (righe 4017-4020)
- `_is_grease(v)` (righe 4023-4024)
- `_der_strings(der, oid)` (righe 4027-4038) Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine.
- `_der_san(der)` (righe 4041-4056)
- `parse_tls(p, tls)` (righe 4059-4076) Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS.
- `_tls_handshake(rec, tls)` (righe 4079-4151)
- costanti/variabili (righe 4155-4155): `DHCP_TYPES`
- `parse_dhcp(p)` (righe 4158-4193)
- costanti/variabili (righe 4196-4197): `SNMP_PDUS`
- `parse_snmp(p)` (righe 4200-4216)
- `parse_nbns(p)` (righe 4219-4228) Nome NetBIOS del primo quesito (codifica 'first level').
- costanti/variabili (righe 4231-4237): `ICMP6_NAMES`, `ICMP_NAMES`
- `icmp_name(proto, t, c)` (righe 4240-4243)

### `anonymizer/pcap_analyzer.py` — PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

~351 righe · dipende da: `data_names`, `pcap_defs`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_report`, `pcap_run`

- **class `PcapFlow`** (righe 4247-4257) 
  - metodi: __init__
- costanti/variabili (righe 4260-4260): `SPECIAL_IPS`
- `is_special_ip(v)` (righe 4263-4270)
- `is_special_mac(v)` (righe 4273-4275)
- `is_safe_host(v)` (righe 4278-4280)
- **class `PcapAnalyzer`** (righe 4283-4607) Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
  - metodi: __init__, _anom, _flow, feed, _arp, _icmp, _tcp, _tcp_payload, _other, _unknown, _udp, _dns, finish

### `anonymizer/pcap_report.py` — PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

~970 righe · dipende da: `faker`, `pcap_analyzer`, `pcap_dissect`, `pcap_protocols`, `pcap_tshark` · usato da: `batch`, `gui_pcap`, `pcap_run`

- costanti/variabili (righe 4612-4618): `SPECIAL_IGNORE`, `_CAT_FLAG`
- **class `Rep`** (righe 4621-4694) Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
  - metodi: __init__, t, nl, v, keep, ep, marks, text
- costanti/variabili (righe 4697-4697): `_RX_MAC`
- `_addr(rep, a)` (righe 4700-4714) Indirizzo come lo mostra tshark (IP, MAC o nome): marcato con la categoria giusta.
- `_hb(n)` (righe 4717-4721)
- `_ts(t)` (righe 4724-4725)
- `emit_url(rep, url)` (righe 4728-4738)
- costanti/variabili (righe 4742-4747): `KEEP_WORDS`, `_RX_CLASSES`
- `looks_secret(tok)` (righe 4750-4755) Sembra una password/token? (lunghezza e varieta' di caratteri)
- costanti/variabili (righe 4758-4759): `_RX_SQLISH`, `_RX_VERSION`
- `_unknown_token(rep, tok)` (righe 4762-4777)
- `emit_unknown_text(rep, text)` (righe 4780-4801) Testo ricavato da un contenuto non riconosciuto (spesso binario con stringhe): i pezzi non noti vengono nascos
- costanti/variabili (righe 4804-4810): `_RX_AUTHLOG`, `_RX_HELO`, `_RX_IMAP_LOGIN`, `_RX_PROMPT_PASS`, `_RX_PROMPT_USER`, `_RX_SIP_URI`, `_RX_SYSLOG_HOST`
- `emit_proto_line(rep, kind, ln, state, fid)` (righe 4813-4859) Una riga di un protocollo testuale (SMTP, POP3, IMAP, FTP, Telnet, Syslog, SIP...): marca nomi, utenti e segre
- costanti/variabili (righe 4862-4873): `_BENIGN_QKEYS`, `_TEXT_SECRETS`
- `_query_value_sensitive(k, val)` (righe 4876-4888) Il valore di un parametro URL va nascosto? Si' se la chiave lo suggerisce o se sembra un identificativo/token;
- `emit_uri(rep, uri)` (righe 4891-4912)
- costanti/variabili (righe 4915-4918): `_KV_SECRET`, `_KV_USER`, `_PROTECT_HDR`
- `emit_text(rep, text, form=False)` (righe 4921-4939) Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
- costanti/variabili (righe 4942-4942): `_SECRET_HDR`
- `_short(s, n)` (righe 4945-4947)
- `_link_names(links)` (righe 4950-4953)
- costanti/variabili (righe 4956-4958): `COV_LABELS`
- `_cov(cfg, key, shown, total)` (righe 4961-4965) Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total).
- costanti/variabili (righe 4968-4970): `COV_LABELS_EN`
- `coverage_lines(cov, en=False)` (righe 4973-4977) [(etichetta, mostrati, totali, percentuale)] nell'ordine di COV_LABELS.
- `coverage_state(cov)` (righe 4980-4983) ('completa'|'parziale', [sezioni incomplete]): l'elenco pacchetti e' sempre un campione e non conta.
- `coverage_short(cov)` (righe 4986-4990)
- `_cap_note(rep, shown, total, what, key=None)` (righe 4993-4996)
- costanti/variabili (righe 5002-5042): `ZEEK_ORDER`, `ZEEK_SPECS`, `ZEEK_STATES`
- `_zeek_kind(key, val)` (righe 5045-5061)
- `_zput(r, kind, val)` (righe 5064-5084)
- `_zrow(r, name, d, t0, cfg)` (righe 5087-5107)
- `zeek_sections(zk, cfg)` (righe 5110-5150) Sezioni del report con quanto trovato da Zeek (log JSON).
- `render_report(an, cfg, path, ts=None, zk=None)` (righe 5154-5657) Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale).

### `anonymizer/pcap_tshark.py` — PCAP: integrazione opzionale con tshark (Wireshark)

~385 righe · dipende da: `checks`, `pcap_defs`, `textio` · usato da: `app_main`, `gui_batch`, `gui_pcap`, `pcap_report`, `pcap_run`

- `find_tshark(custom='')` (righe 5662-5672)
- `_tshark_cmd(exe, path, *args)` (righe 5675-5676)
- `_popen(cmd, errfile=None)` (righe 5679-5683)
- `_tshark_text(exe, path, args, cancel, timeout=600)` (righe 5686-5700) Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento.
- costanti/variabili (righe 5704-5717): `TSHARK_SENS`, `_INFO_SECRET`, `_TSHARK_FIELDS_CACHE`
- `tshark_valid_fields(exe)` (righe 5720-5733) Insieme dei campi noti alla tshark installata (versioni diverse hanno campi diversi); None se non ricavabile.
- costanti/variabili (righe 5737-5739): `PARALLEL_MIN_BYTES`, `SIDE_PASS_PACKETS`, `SIDE_PASS_TIMEOUT`
- `_run_tshark_single(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 5742-5820) Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),
- costanti/variabili (righe 5821-5821): `_RE_ANOM`
- `pcap_split_plan(path, nparts, cancel=None)` (righe 5824-5890) Divide un pcap/pcapng in blocchi di pacchetti interi di dimensione simile, senza copiarlo.
- `_ts_write_part(path, prefix, a, b, dst)` (righe 5893-5903)
- `run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 5906-5931) Come _run_tshark_single, ma divide la cattura in blocchi elaborati da piu' processi tshark insieme.
- `_run_tshark_parts(exe, path, prefix, parts, tmp, cfg, cancel, progress, notes)` (righe 5934-6072)

### `anonymizer/pcap_zeek.py` — PCAP: integrazione opzionale con Zeek (installazione nativa, WSL o container Docker)

~285 righe · dipende da: `textio` · usato da: `app_main`, `gui_pcap`, `pcap_run`

- costanti/variabili (righe 6076-6083): `ZEEK_IMAGE`, `ZEEK_KINDS`, `ZEEK_TIMEOUT`, `ZeekRunner`, `_ZEEK_NATIVE_PATHS`, `_ZEEK_PROBE`
- `_quick(cmd, timeout=20)` (righe 6086-6097) Esegue un comando breve: (codice, output testo) oppure (None, '') se non parte o scade.
- `zeek_probe(refresh=False)` (righe 6100-6154) Controlla i tre modi di avere Zeek. Restituisce {kind: dict(ok, msg, runner, can_pull)} (cache di 60 s).
- `find_zeek(mode='auto', refresh=False)` (righe 6157-6170) (ZeekRunner | None, messaggio). mode: auto (locale, poi WSL, poi Docker) | native | wsl | docker | off.
- `zeek_status_text(mode='auto', refresh=False)` (righe 6173-6182) Righe di stato per la GUI.
- `_kill_proc(p)` (righe 6185-6189)
- `zeek_pull_image(cancel=None, progress=None)` (righe 6192-6216) Scarica l'immagine Docker di Zeek. Restituisce (ok, messaggio).
- `_win_to_wsl(path)` (righe 6219-6224) C:\dir\file -> /mnt/c/dir/file (None se non e' un percorso con lettera di unita').
- costanti/variabili (righe 6227-6230): `ZEEK_MAX_KEYS`, `ZEEK_ROWS`, `ZEEK_SKIP_LOGS`
- `_zeek_command(runner, path, tmp, name)` (righe 6233-6256)
- `_zeek_docker_stdin()` (righe 6259-6260)
- `run_zeek(runner, path, cfg, cancel=None, progress=None, notes=None)` (righe 6263-6320) Esegue Zeek sul pcap e legge i log JSON. Restituisce dict per render_report (o None se fallisce).
- `_zeek_num(x)` (righe 6323-6324)
- `_zeek_read_logs(tmp, logs, cap, cancel)` (righe 6327-6386) Per ogni log: numero di righe, prime righe e, per conn.log, aggregati (servizi, stati, maggiori per byte).

### `anonymizer/pcap_run.py` — PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

~239 righe · dipende da: `checks`, `constants`, `patterns`, `pcap_analyzer`, `pcap_defs`, `pcap_reader`, `pcap_report`, `pcap_tshark`, `pcap_zeek`, `textio` · usato da: `app_main`, `batch`, `gui_pcap`

- costanti/variabili (righe 6393-6393): `PcapResult`
- `pcap_analyze(path, cfg, cancel=None, progress=None)` (righe 6396-6420)
- `pcap_engine_opts(cfg, profile_opts)` (righe 6423-6433) Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
- costanti/variabili (righe 6436-6436): `PcapLoaded`
- `pcap_key(path, cfg, tshark)` (righe 6439-6448) Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
- `_mmss(sec)` (righe 6451-6453)
- `pcap_load(path, cfg, cancel=None, progress=None, tshark=None, phase=None)` (righe 6456-6546) Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola.
- costanti/variabili (righe 6549-6551): `_COMMON_TOKENS`
- `_alias_labels(val, cat)` (righe 6554-6565) Forme brevi di un valore appreso che compaiono da sole nel testo (es. srv-fatture da srv-fatture.acme.it).
- `learned_pass(secs, cfg)` (righe 6568-6605) Ogni host/utente/segreto riconosciuto in una sezione va sostituito ANCHE dove compare senza contesto
- `pcap_render(engine, loaded, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None)` (righe 6608-6645) Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
- `pcap_to_text(engine, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None, tsha…)` (righe 6648-6653) Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma).

### `anonymizer/batch.py` — Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi

~172 righe · dipende da: `constants`, `pcap_defs`, `pcap_report`, `pcap_run`, `textio` · usato da: `gui_batch`, `gui_pcap`, `session_store`

- costanti/variabili (righe 6655-6657): `BATCH_SUMMARY`, `BatchItem`, `PCAP_EXTS`
- `fmt_dur(sec)` (righe 6660-6665) Secondi -> 'm:ss' oppure 'h:mm:ss'.
- `fmt_size(n)` (righe 6668-6672)
- `_looks_binary(path)` (righe 6675-6683)
- `batch_scan(src, dst, recursive=True, exts='', include_pcap=True, cancel=None)` (righe 6686-6716) Elenca i file da elaborare. exts: estensioni separate da spazi/virgole (vuoto = tutti i file di testo).
- `batch_dest(item, dst)` (righe 6719-6721)
- **class `EtaMeter`** (righe 6724-6742) Velocita' media sugli ultimi secondi -> tempo residuo stimato.
  - metodi: __init__, update, snapshot
- `batch_run(engine, items, dst, opts, custom='', ignore='', reset=False, pcap_cfg=None, tshark=None…)` (righe 6745-6814) Anonimizza i file in dst mantenendo la struttura delle cartelle (mappatura condivisa tra tutti i file).
- `_rm(path)` (righe 6817-6821)
- `batch_summary_text(results, skipped_binary, elapsed, src, dst)` (righe 6824-6844) Riepilogo SENZA dati originali: solo nomi di file e conteggi per categoria.

### `anonymizer/local_ai.py` — IA locale opzionale (Ollama, LM Studio, llama.cpp…): cerca altri dati sensibili e verifica l'output

~236 righe · dipende da: `constants`, `engine`, `textio` · usato da: `config`, `gui_app`, `gui_dialogs`

- costanti/variabili (righe 6852-6856): `LLM_DEFAULTS`, `LLM_PROBES`, `LLM_PROVIDERS`
- **class `LocalAIError`** (righe 6859-6860) 
- `sanitize_llm(d)` (righe 6863-6876)
- `llm_check_url(url, allow_lan=False)` (righe 6879-6896) Solo IA sul proprio computer (o, se consentito, in rete locale): il testo da anonimizzare non deve mai uscire.
- `_llm_http(url, cfg, payload=None, timeout=None)` (righe 6899-6915)
- `llm_models(cfg, timeout=4)` (righe 6918-6925) Elenco dei modelli del server configurato (solleva LocalAIError se non risponde).
- `llm_probe(timeout=1.2)` (righe 6928-6937) Cerca server locali noti: [(provider, url, [modelli])].
- `llm_chat(cfg, system, user)` (righe 6940-6957) Una richiesta (temperatura 0, risposta JSON) al modello locale; restituisce il testo della risposta.
- costanti/variabili (righe 6960-6976): `LLM_SYS_FIND`, `LLM_SYS_REVIEW`
- `_llm_parse(raw)` (righe 6979-6995) Estrae l'elenco `items` dalla risposta (anche se il modello ha aggiunto testo attorno al JSON).
- `_llm_chunks(text, size, limit)` (righe 6998-7019) Blocchi di righe intere di circa `size` caratteri; se sono troppi ne tiene `limit` distribuiti su tutto il tes
- `_interruptible(fn, cancel)` (righe 7022-7041) Esegue fn() in un thread e lascia annullare subito (la richiesta in corso viene abbandonata).
- `llm_preflight(cfg, status=None, cancel=None)` (righe 7044-7057) Controlla che il server risponda e che il modello esista, con messaggi chiari.
- `llm_scan(text, cfg, mode, engine=None, opts=None, progress=None, cancel=None, status=None)` (righe 7060-7113) Chiede al modello locale i dati sensibili in `text`.

### `anonymizer/gui_theme.py` — GUI: tema, stile ttk, barra a gradiente

~147 righe · dipende da: `compat`, `constants` · usato da: `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`

- costanti/variabili (righe 7257-7257): `tkfont`
- `apply_theme(root)` (righe 7259-7346) Stile unico per tutta l'applicazione (ttk 'clam' ritoccato).
- **class `Tooltip`** (righe 7348-7383) Suggerimento che compare passando il mouse su un controllo.
  - metodi: __init__, _enter, _show, _hide
- `tip(widget, text)` (righe 7385-7387)
- `gradient_strip(parent, height=4, c1=None, c2=None)` (righe 7389-7407) Sottile barra sfumata indaco -> turchese.

### `anonymizer/gui_review.py` — GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

~324 righe · dipende da: `compat`, `constants`, `gui_theme`, `textio` · usato da: `gui_app`, `gui_pcap`

- **class `ReviewWindow`** (righe 7411-7734) Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
  - metodi: __init__, _build, _pane, _yview, _xview, _wheel, load, _fill, _click, _popup, _add, _visible, select, _candidates, step, goto, find

### `anonymizer/gui_dialogs.py` — GUI: dialoghi di verifica finale e di import elenchi

~446 righe · dipende da: `compat`, `constants`, `faker`, `gui_theme`, `local_ai`, `terms` · usato da: `gui_app`, `gui_batch`, `gui_pcap`

- **class `VerifyDialog`** (righe 7738-7832) Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun.
  - metodi: __init__, _sel, _add, _rerun, _proceed
- **class `AIProgress`** (righe 7835-7894) Finestrella «IA locale al lavoro»: fase, blocco, tempo trascorso, dati trovati, Annulla.
  - metodi: __init__, set, _cancel, _tick
- **class `LocalAIDialog`** (righe 7897-8007) Impostazioni dell'IA locale (opzionale): server, modello, prova di connessione.
  - metodi: __init__, _cfg, _int, _detect, _test, _save
- **class `IdPatternDialog`** (righe 8010-8082) Crea un modello di matricola/username (id:...) con prova dal vivo; add_cb(riga) lo aggiunge al profilo.
  - metodi: __init__, _preview, _add
- **class `ImportListDialog`** (righe 8085-8191) Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo.
  - metodi: __init__, _refill, _column, _terms, _update, _ok

### `anonymizer/gui_pcap.py` — GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

~1,516 righe · dipende da: `batch`, `compat`, `config`, `constants`, `faker`, `gui_dialogs`, `gui_review`, `gui_theme`, `pcap_defs`, `pcap_report`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session`, `session_store`, `terms`, `textio` · usato da: `gui_app`

- `open_folder(path)` (righe 8195-8204)
- `session_state_interactive(app, parent, path)` (righe 8206-8234) Legge una sessione chiedendo la password se serve (3 tentativi). None se annullato o non valida.
- **class `SessionsWindow`** (righe 8236-8455) Libreria delle sessioni di mappatura: carica, unisci, rinomina, elimina, importa, ripristina.
  - metodi: __init__, _enc_toggled, refresh, _sel, load, merge, restore_with, rename, delete, import_file, save_current, reset_current
- **class `RestoreWindow`** (righe 8457-8726) Dal testo (o dai file/cartelle) con i dati finti ai dati originali, con la mappatura attuale
  - metodi: __init__, _fill_maps, pick_file, _warn_dups, _faker, run_text, open_text, copy, save, run_file, _restore_doc, pick_in, pick_out, _log, run_folder
- **class `PcapWindow`** (righe 8729-9715) Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato.
  - metodi: __init__, _build_card, _card_clear, _file_summary, _card_idle, _card_running, _card_tick, _card_hide, _cancel_load, start, _prof_data, _pcfg, _store, _params, _on_profile, refresh_profiles, _load_profile, _build_rules, _build_lists, _focus_sync, _set_list, _list_edited, _schedule, _show_cov, _yview, _wheel, _word_at, _popup, _add, _clear_line, _focus_k, _step, _click, _cfg, _push, _auto, _small, _ts_changed, detect_zeek, pc_zeek_mode …

### `anonymizer/gui_batch.py` — GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)

~743 righe · dipende da: `batch`, `compat`, `config`, `constants`, `gui_dialogs`, `gui_theme`, `pcap_defs`, `pcap_tshark`, `terms`, `textio` · usato da: `gui_app`

- **class `BatchWindow`** (righe 9718-10460) 
  - metodi: __init__, _pdata, _store, _on_profile, _build_rules_tab, _opt_changed, _build_words_tab, _list_key, _list_edited, _build_pcap_tab, _open_pcap_win, _pcap_changed, _load_profile, pick_src, pick_dst, _focus_sync, _rescan_later, _scan, _params, start, cancel, _poll, _show_detail, nfiles, active, add_to_list, _out_of, verify_selected, verify_all, open_selected, _run_verify, _show_findings, _rerun_item, _finish, open_out, _os_open, _close

### `anonymizer/gui_app.py` — GUI: finestra principale (classe App)

~1,840 righe · dipende da: `compat`, `config`, `constants`, `engine`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `local_ai`, `patterns`, `pcap_defs`, `session`, `session_store`, `terms`, `textio` · usato da: `app_main`

- **class `App`** (righe 10465-12304) 
  - metodi: __init__, _mono, _text, _build, _build_number_options, _int, num_opts, apply_num_config, _item_at, _ctx_value, _show_ctx, _popup, _popup_out, _ctx_add, add_to_list, _commit_lists, open_id_pattern, import_list, _tag_offsets, mark, unmark, _set_all, _defaults, current_settings, load_settings, config_dict, _write_config, _init_profiles, _refresh_profiles, _is_dirty, _update_dirty_label, _poll_dirty, _confirm_leave, _activate, on_profile_selected, save_profile, _ask_name, new_profile, rename_profile, delete_profile …

### `anonymizer/app_main.py` — Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

~155 righe · dipende da: `compat`, `config`, `engine`, `faker`, `gui_app`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session`, `session_store`, `textio` · usato da: —

- `main()` (righe 12308-12458)
- costanti/variabili (righe 12461-12464): `multiprocessing`

---

## Note di progetto (scritte a mano: aggiornarle a ogni modifica rilevante)

### Scopo e vincoli
- Applicazione Python con interfaccia grafica (Tkinter) che **anonimizza prompt/testi/file/pcap** sostituendo i dati
  sensibili con **dati falsi coerenti e ripristinabili** (stesso originale → sempre lo stesso falso), per poterli
  mandare a un'AI e poi rimettere i valori reali nella risposta.
- Solo **libreria standard** (spaCy opzionale per i nomi). Interfaccia e messaggi **in italiano**. Il file di
  configurazione (`prompt_anonymizer_config.json`) sta accanto al file lanciato (o all'exe).
- L'utente costruisce l'exe con `build_exe.bat` / `build_exe.sh` (PyInstaller) sul **file unico**: va rilanciato
  dopo ogni aggiornamento.

### Flusso di lavoro (importante)
- **Si modifica solo il file unico** (`prompt_anonymizer.py`, nel repo: `tools/prompt_anonymizer.py`).
  `python split_project.py --check` (o `python tools/split_project.py --check` dentro il repo) genera la cartella
  **`prompt-anonymizer/`** (pronta per GitHub: `anonymizer/*.py`, `prompt_anonymizer_app.py`, `README.md`,
  `build_exe.*`, `.gitignore`, `tests_data/`, `docs/`, `tools/`) e verifica che la versione spezzata funzioni
  (import, `python -m anonymizer`, `--cli`, `--pcap`). Non modificare i file generati.
- `README.md` del repo = `README_GITHUB.md` (scritto a mano, per gli utenti; immagini in `docs_assets/` →
  `docs/`); `docs/ARCHITECTURE.md` = mappa moduli generata. Aggiornare `README_GITHUB.md` se cambiano funzioni/uso.
- La versione spezzata e' **eseguibile** (`python prompt_anonymizer_app.py`, `python -m anonymizer`) e si puo'
  trasformare in exe con i `build_exe.*` del repo (PyInstaller sul launcher; provato su Linux).
- I marcatori `# @module: nome | descrizione` nel file unico decidono dove va ogni blocco. Regole: i moduli devono
  restare **senza cicli** (lo script lo controlla). Per una funzionalita' nuova: aggiungere un marcatore prima del
  suo codice; il codice grafico sta dentro `if tk is not None:`.
- Dopo ogni modifica: rigenerare, aggiornare questa sezione (cronologia in fondo), consegnare file unico + zip.

### Funzionalita' (tutte nel file unico)
- Anonimizzazione testo: nomi/cognomi, email, telefoni, IP (anche parziali 10.x.x.x), MAC, CF/P.IVA, IBAN/carte,
  token/chiavi/JWT/PEM, chiave=valore (anche **inline** a meta' frase), JSON/YAML/SQL, URL con credenziali,
  hostname/domini (opzione per non toccare domini pubblici noti), indirizzi, UUID/hash, alta entropia, codici,
  utenti nei percorsi, date (molti formati), numeri (opzionale, con modalita').
- Termini personalizzati (`word:`, `name:`, `regex:`), valori da non toccare, import da CSV/TXT, censura/protezione
  di una selezione, ripristino della risposta dell'AI.
- File grandi a blocchi (non si blocca la GUI), **revisione prima/dopo** (`ReviewWindow`), clic su un dato →
  marcatore sul corrispondente, F3/Shift-F3.
- Profili di regole (config v2), tema chiaro «futuristico», segnaposto `[NOME_1]` al posto dei falsi,
  salvataggio/caricamento sessione (mappatura) con password opzionale, verifica finale prima di copiare/salvare.
- **Cartella** (`BatchWindow`, `batch_scan`/`batch_run`/`EtaMeter` nel modulo `batch`): tutti i file di una directory →
  directory di output con la stessa alberatura; testo a blocchi, pcap → `.pcap.txt`, binari saltati; progresso a byte,
  ETA su finestra mobile di 20 s, annullabile, errore su un file non ferma il batch, riepilogo senza dati originali,
  mappatura condivisa tra file, profilo scelto nella finestra.
- **PCAP → report testuale** (finestra «📡 PCAP…», CLI `--pcap`): lettore pcap/pcapng interno + tshark opzionale;
  sezioni: riepilogo, flussi, HOSTS (livelli dettagliati), DNS, HTTP, TLS, DHCP/ARP/ICMP/altri, payload non
  riconosciuti, anomalie, pacchetti. Pannelli originale/anonimizzato affiancati con evidenziazione, ricalcolo dalla
  lettura in cache quando si cambiano le spunte (≤ `PCAP_AUTO_PKTS` pacchetti), profilo scelto nella finestra
  (regole, liste «sempre/mai» e impostazioni PCAP salvate nel profilo), livelli: compatto/normale/dettagliato/
  molto dettagliato. Mappatura condivisa con il resto del programma.

### Architettura in breve
- `Anonymizer.run(text, opts, custom, ignore, reset, scope, force, protect, light)` → `Result(text, items)`;
  `force` = intervalli (s, e[, cat]) da sostituire sempre; `protect` = intervalli mai toccati. `Faker` tiene le mappe
  coerenti (`rows`, `reverse`, …); `Anonymizer.process()` lavora a blocchi con `ChangeIndex`; `verify()` rilegge
  l'output cercando residui.
- PCAP: `iter_pcap` → `PcapAnalyzer.feed` (flussi/eventi) → `render_report` (lista di `Rep` con span tipizzati) →
  `pcap_render` passa ogni sezione a `Anonymizer.run(force=spans, protect=…)`. `pcap_load` (lenta) e `pcap_render`
  (veloce) sono separati per la cache. `pcap_engine_opts`/`pcap_rules` calcolano le opzioni del motore.
- GUI: `App` (finestra principale) + `ReviewWindow`, `VerifyDialog`, `ImportListDialog`, `PcapWindow`. Le
  impostazioni stanno nei profili (`make_profile`, `sanitize_profile`, chiave `pcap`).

### Test (ambiente di sviluppo)
- Python di sistema 3.12 con Tk per i test GUI sotto Xvfb: `xvfb-run -a -s "-screen 0 1400x900x24" python3.12 …`;
  il `python3` predefinito non ha Tk (solo test del motore). I test monkeypatchano `config_path` e i `messagebox`.
- Catture sintetiche in `tests_data/` (generatore `mkpcap.py <cartella>`: ARP, DHCP, DNS, HTTP con credenziali,
  TLS, FTP, SSH, SNMP, NBNS, scan di porte, IPv6, VLAN…). Controllo «nessun segreto residuo» sul report.
- **tshark non e' stato provato con il vero Wireshark** (solo con uno script finto): possibili aggiustamenti ai campi.

### Limiti noti / idee
- Il pcap non viene riscritto (solo report testuale); niente `.gz`; il traffico TLS cifrato non e' decifrato; i
  cifrari offerti dal client sono contati ma non elencati; revisione dei file solo utf-8.
- Crittografia della sessione: PBKDF2-HMAC-SHA256 (400k) + keystream HMAC + MAC, **non verificata da terzi**.
- La regola inline `chiave=valore` aggiunge circa il 35% di tempo su log molto grandi.
- Possibili sviluppi: elencare i cifrari TLS, riscrivere un pcap anonimizzato, filtri per flusso/porta nel report.

### Cronologia (dal piu' recente)
- Fix pcap: `KeyError 'flags'` su pacchetti TCP/UDP/ICMP con intestazione troncata (ora `TCP-trunc`…); ogni pacchetto
  che fallisce e' saltato e contato tra le anomalie; IP malformati/DHCP troncati tollerati; nel batch un file rotto non
  ferma gli altri. Provato con fuzzing (troncamenti/byte casuali su pcap e pcapng).
- Finestra «Cartella»: profilo scelto dalla finestra con schede **File e output / Regole del profilo / Parole / PCAP**
  (modifiche salvate subito nel profilo, sincronizzate con la finestra principale se e' attivo; `_store`, `_pdata`);
  colonna **Copertura pcap** + dettaglio alla selezione (pacchetti/byte → dimensione report, `info["cov*"]`).
- PCAP: sezione «COVERAGE» nel report, scheda «Copertura» in PcapWindow, `PcapResult.coverage`.
- Anonimizzazione di un'intera cartella con barra di avanzamento e stima dei tempi (pulsante «🗂 Cartella…»); barra
  superiore accorciata per far stare i pulsanti.
- README per GitHub (utenti) con screenshot; la mappa dei moduli generata passa in `docs/ARCHITECTURE.md`.
- Cartella generata rinominata `prompt-anonymizer/` (repo GitHub completo, `python -m anonymizer`, build exe dal
  progetto spezzato).
- Versione spezzata + README generato (`split_project.py`, marcatori `# @module:`); regola **inline** `key=value`
  (password/token a meta' frase o dentro URL); `key_category` in cache.
- PCAP: scelta del profilo nella finestra, scheda «Regole» con tutte le spunte, livello «Molto dettagliato»
  (HOSTS, header HTTP completi, seq/ack/TTL).
- PCAP: pannelli originale/anonimizzato con evidenziazione; ricalcolo dalla lettura gia' fatta.
- PCAP: report testuale, lettore pcap/pcapng, tshark opzionale, CLI `--pcap`.
- Segnaposto `[NOME_1]`, salvataggio sessione, verifica finale, correzione con un clic, import CSV/TXT.
- Revisione prima/dopo per file grandi, profili di regole, tema grafico, filtro date, numeri, exe, IP mascherati.


## Banco di prova PCAP (audit) — vedi `docs/PCAP_AUDIT.md`
- `tools/corpus_gen.py` (corpus sintetico con segreti noti) + `tools/pcap_audit.py` (leak / info conservate / expert tshark /
  coerenza mappa IP). Da rilanciare dopo ogni modifica al codice PCAP: `--fail-on-leak` deve dare 0 leak.
- Novità collegate nel codice: `learned_pass` (sostituzione ovunque dei valori appresi), `emit_proto_line`/`emit_unknown_text`,
  `TSHARK_SENS` (campi sensibili tshark per categoria), `_query_value_sensitive`, duplicate-ACK/zero-window/host-sweep,
  cifrari TLS + JA3, `RE_JOINED_NAME` (nome_cognome), ignore-list rispettata dai valori marcati.


## IA locale (opzionale)
- Modulo `local_ai`: `sanitize_llm`, `llm_check_url` (solo loopback / IP privati con consenso, niente proxy), `llm_models`,
  `llm_probe`, `llm_chat` (Ollama `/api/chat`, OpenAI-compatibile `/v1/chat/completions`), `llm_scan(text, cfg, mode)`:
  `find` = testo originale (scarta cio' che i rilevatori coprono gia'), `review` = risultato (scarta i falsi noti); ogni
  valore deve comparire alla lettera nel blocco. Restituisce `Finding(kind="ia")` per `VerifyDialog` (liste del profilo).
- GUI: `LocalAIDialog`, `App.ai_scan(mode, text, rerun, parent)`, pulsanti in App e PcapWindow; config `local_ai` nel JSON.
  Test: `t_llm.py`, `gui_llm.py` (server finto in `fake_llm.py`).

## Prestazioni / parallelismo
- `pcap_load`: lettore interno e `run_tshark` in thread paralleli. `run_tshark` -> `pcap_split_plan` (indici dei pacchetti,
  pcap e pcapng) + `_run_tshark_parts` (un tshark per blocco, file temporanei, selezione righe identica alla versione a processo
  singolo, `frame.time_epoch` ricondotto a tempo relativo); fallback a `_run_tshark_single` (file < 24 MB, 1-2 core, disco
  insufficiente, pcapng a piu' sezioni). `SIDE_PASS_PACKETS` dipende dai core.
- `Anonymizer.process`: dal 3o blocco, `detect_pool()` (ProcessPool 'spawn', `_detect_worker`) fa solo `_detect`; `run(pre=...)`
  applica la sostituzione in ordine. `PA_NO_POOL=1` lo disattiva; `multiprocessing.freeze_support()` in `__main__` per l'exe.
- `Faker.restore_spans`: regex ad albero di prefissi (`trie_regex`, in cache per dimensione mappa) invece di gruppi da 3000.
  Test: `cmp.py` (single vs parallelo), `t_pool.py`, `t_rs.py`.

## Dati codificati/cifrati
- Opzioni `blobs` e `blob_decode`: `RE_B64/RE_BASIC/RE_HEXBLOB/RE_HEXCOLON`, `b64_plausible` (scarta camelCase, percorsi,
  snake/kebab-case, cipher suite), `b64_decode_text`, `Anonymizer._fake_b64` (ricorsione max 3, blob intero in mappatura).
  `entropy` non e' piu' legata a «Credenziali» nei PCAP: compare tra le regole. Test: `t_blob.py`.

## Ripristino di documenti (Office/OpenDocument/PDF)
- Modulo `restore_docs`: `restore_office` (zip di XML, modifica a regex dei nodi di testo, join dei run per paragrafo con
  `_restore_runs`, celle numeriche xlsx, nodi ODF) e `restore_pdf` (scansione oggetti `_PdfDoc`, ObjStm, ToUnicode,
  filtri Flate/ASCII85/ASCIIHex; testo unito per blocco BT..ET e ridistribuito; font senza i caratteri -> fallback
  Helvetica `/PAFH` aggiunto alle risorse; scrittura come aggiornamento incrementale con xref classica). `RESTORE_NOTES`
  contiene gli avvisi (GUI: messagebox / log cartella «avviso»; CLI: «Avviso:»). Test: `t_docs.py`, `t_pdf.py`, `gui_restdoc.py`.
- Limiti noti: PDF cifrati, testo in immagini/font senza ToUnicode, grassetto perso sulle righe in fallback.

## Sessioni, ripristino e Zeek (ultima iterazione)
- Moduli: `session_store` (libreria `sessioni/`, `session_autosave`, `session_list`, `restore_file/restore_folder`,
  `session_info`), metadati in `session_dumps(meta=)` (origine solo dentro la parte cifrata), `Faker.merge_state`,
  `Faker.restore(stats=)`. GUI: `SessionsWindow`, `RestoreWindow`, `App.autosave_session/ensure_session_password`;
  impostazioni `session_auto`, `session_encrypt` (la password resta solo in memoria).
- Sessione in chiaro MAI accanto all'output di una cartella (potrebbe essere condivisa): solo se cifrata.
- Zeek: `pcap_zeek` (`zeek_probe`, `find_zeek`, `run_zeek`, `zeek_pull_image`; native/WSL/Docker, log JSON),
  `zeek_sections` nel report (valori sensibili marcati per categoria), partito in parallelo al lettore interno.
  Testato solo con finti `zeek`/`docker` (nessuna installazione reale in ambiente di sviluppo).
- Prestazioni PCAP grandi: passate accessorie tshark (phs/expert) in parallelo, sui primi `SIDE_PASS_PACKETS`
  pacchetti e con timeout; stderr di tshark su file (una pipe non letta bloccava il processo); `learned_pass`
  con regex ad albero (`trie_regex`).

## Unicita' dei falsi e ripristino affidabile
- Bug trovato: gli IP falsi potevano ripetersi (spazio dei prefissi esaurito, pubblici in sole 2 reti di documentazione) e
  `reverse` ricordava un solo originale -> con ~1500 IP il 27% veniva ripristinato sbagliato.
- Ora: `_ip_taken`/`_ip_overflow` (privato resta privato; pubblico in 198.18.0.0/15 poi 100.64.0.0/10), guardia generale in
  `Faker.fake` (nessun falso uguale a uno gia' dato), `Faker.restore` applica tutti i gruppi di 3000 sul testo di partenza
  (niente sostituzioni a catena), `Faker.duplicates()` + avviso nella finestra «Ripristina» per sessioni vecchie.
- Test: `t_ipuniq` (50/1500/20000 IP, 5 file, ripristino identico), `t_folder_rt` (cartella -> anonimizza -> ripristina).


## Modelli id: (matricole/username)
- `compile_id_template` (modulo `terms`) -> regex con confini; cache `_ID_TPL_CACHE`; rifiuta modelli generici.
- `_detect`: riga `id:` -> categoria `id` priorita' custom; `GROUP/LOWER_KEY/PH_LABEL` aggiornati; `_gen` usa `_rand_like`.
- `fake()`: user e id condividono il falso per lo stesso valore.
- UI: `IdPatternDialog` (App e PcapWindow), `add_to_list(raw=True)`, `PcapWindow._add(raw=True)`.
- Test: tests_data/t_idpat.py


## Barra strumenti raggruppata (UX)
- Finestra principale: gruppi numerati ① Testo (Carica ▾, Pulisci) · ② Anonimizza · ③ Usa il risultato (Copia, Salva) · Controlla ▾ (revisione, verifica, IA locale) · Altre sorgenti (PCAP, Cartella) · ⋯ Altro ▾ (mappatura, guida).
- `Tooltip`/`tip()` su ogni pulsante; riga di flusso sotto la barra; `App.show_guide`; sash iniziali 430 px / 45%.


## Finestre PCAP e Cartella (UX)
- PCAP: barra a gruppi ① Cattura · ② Anonimizza (Avvia, Rigenera) · ③ Usa il report (Copia, Salva) · Controlla ▾ (regole, IA locale) · ⋯ Altro ▾ (Ripristina, Sessioni); schede rinominate (Cosa anonimizzare / Regole / Parole / ID / Copertura / Strumenti).
- Cartella: «🔍 Controlla i risultati ▾» dopo l'elaborazione: verifica il file selezionato (anche doppio clic) o TUTTI i file prodotti (testi e report pcap); colonna Stato mostra «verifica: N sospetti»; `VerifyDialog` per file con aggiunta alle liste del profilo della finestra e «Rianonimizza» del solo file (`_rerun_item`) seguito da nuova verifica.
- `_is_known_fake`: example.com/org/net non sono piu' falsi positivi in verifica.
- Test: tests_data/gui_batchver.py


## Avanzamento e evidenziazione (finestra principale)
- Schermata di avanzamento sovrapposta ai riquadri (`_build_task_card`, `_tc_show/_tc_update/_tc_hide`): titolo, dettaglio, barra %, trascorso e stima rimanente, Annulla. `_run_task(..., card=testo)`; usata per testi >150k caratteri, anonimizzazione a blocchi, «Anonimizza un file» e caricamento file (`_load_into_editor`: lettura a blocchi + inserimento a pezzi).
- Testi/file grandi: `_highlight_ix` evidenzia dall'indice sostituzioni solo la parte mostrata (max 20.000 voci per lato); dopo «Anonimizza un file» `_preview_file_result` mostra l'anteprima evidenziata (flag `inp_preview`: «Anonimizza» chiede se elaborare il file intero).
- Test: tests_data/gui_card.py


## Allineamento finestra principale / PCAP (clic, F3, righe)
- Funzioni comuni: clic su un dato = evidenzia il corrispondente nell'altro pannello e mostra «originale → falso» nello stato; clic fuori da un dato = evidenzia la stessa riga; F3 / Maiusc+F3 (Alt+Giu'/Su) = successivo/precedente; tasto destro = «Non sostituire mai» / «Sostituisci sempre».
- Principale: testi piccoli usano `nav`; testi/file grandi usano l'indice `ChangeIndex` (`_ix_ready/_ix_at/_ix_focus`, firma `_ix_sig` per invalidare se i riquadri cambiano). PCAP: `_focus_k`, `_step`.
- Regola: ogni nuova funzione di navigazione/interazione sul risultato va implementata in entrambe (vedi questa sezione).
- Test: tests_data/gui_align.py

- Clic fuori da un dato: opzione «Evidenzia la riga al clic fuori da un dato» (menu ⋯ Altro, finestra principale e PCAP, condivisa e salvata in config `line_focus`, default spenta). Riga con tag tenue `focusline`, la selezione (`tag_raise("sel")`) resta sopra e copiabile. PCAP: focus esplicito + Ctrl+C + «Copia la selezione». Test: tests_data/gui_sel.py

## Revisione e verifica in PCAP (parita con la finestra principale)
- PcapWindow: «Revisione manuale (prima/dopo)…» (ReviewWindow con ChangeIndex costruito dal risultato), «Verifica con le regole» con VerifyDialog (aggiunta alle liste del profilo della finestra, «Rianonimizza» = regenerate), verifica finale prima di Copia/Salva (`_guarded`, variabile condivisa `app.verify_on`, voce nel menu Altro). `add_to_list` e `active` come BatchWindow. Test: tests_data/gui_pcapver.py
