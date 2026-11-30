# Prompt Anonymizer — architettura e mappa dei moduli

> File **generato automaticamente** da `split_project.py` — non modificarlo a mano.
> Sorgente: `prompt_anonymizer.py` (10,913 righe, sha256 `c65205abb2a6`) · generato il 2026-11-30

## Come riprendere il lavoro (anche con un'altra AI)

1. Il programma esiste in **due forme equivalenti**: il file unico `prompt_anonymizer.py` (**sorgente di verita'**, quello che si modifica) e la versione spezzata in `anonymizer/` (generata, una funzionalita' per file, comoda da leggere/passare a un'AI).
2. Dopo ogni modifica al file unico (`tools/prompt_anonymizer.py`): `python tools/split_project.py --check` rigenera il pacchetto, questo file e verifica che la versione spezzata funzioni.
3. Per far lavorare un'AI su una funzionalita': fornisci questo file + il modulo interessato + i moduli da cui dipende (vedi «Dipende da»). Le modifiche vanno poi riportate nel file unico (i marcatori `# @module:` decidono in quale modulo finisce ogni blocco).
4. Le note di progetto (decisioni, limiti, test, cronologia) sono in fondo.

## Struttura del repository

```
Prompt_anonymizer_AI/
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
- **Livello 2**: `faker`, `terms`, `config`, `restore_docs`, `pcap_reader`, `pcap_analyzer`, `pcap_tshark`, `pcap_zeek`, `gui_review`
- **Livello 3**: `engine`, `pcap_report`, `gui_dialogs`
- **Livello 4**: `pcap_run`
- **Livello 5**: `batch`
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

~66 righe · dipende da: — · usato da: `batch`, `config`, `engine`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `pcap_defs`, `pcap_run`, `textio`

- costanti/variabili (righe 288-2475): `DATE_NUM_KEYS`, `DEFAULT_OPTS`, `Finding`, `GROUP`, `GROUP_COLOR`, `GROUP_LABEL`, `Item`, `Match`, `OPTIONS`, `P`, `Result`, `THEME`

### `anonymizer/patterns.py` — Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

~144 righe · dipende da: — · usato da: `config`, `engine`, `faker`, `gui_app`, `pcap_run`, `terms`

- costanti/variabili (righe 366-524): `DEFAULT_NUM`, `MONTHS`, `MONTH_LOOKUP`, `NUM_DECIMALS`, `NUM_MODES`, `RE_ADDRESS`, `RE_B64`, `RE_BASIC`, `RE_BEARER`, `RE_CAPSEQ`, `RE_CARD`, `RE_CF`, `RE_CLI`, `RE_CODE1`, `RE_CODE2`, `RE_CONN`, `RE_D_COMPACT`, `RE_D_DMY`, `RE_D_EPOCH`, `RE_D_ISO`, `RE_D_TEXT`, `RE_EMAIL`, `RE_ENTROPY`, `RE_HASH`, `RE_HEXBLOB`, `RE_HEXCOLON`, `RE_HOST`, `RE_IBAN`, `RE_IKV`, `RE_INSERT` …

### `anonymizer/faker.py` — Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

~701 righe · dipende da: `checks`, `data_names`, `patterns`, `textio` · usato da: `app_main`, `engine`, `gui_pcap`, `pcap_report`

- costanti/variabili (righe 527-556): `KEY_CATS`, `NON_PERSON`, `PLACEHOLDER`
- `key_category(key)` (righe 560-576)
- `is_stop_word(t)` (righe 579-580)
- `person_shape(v)` (righe 583-585)
- costanti/variabili (righe 591-601): `LOWER_KEY`, `PH_LABEL`
- **class `Faker`** (righe 604-1244) 
  - metodi: __init__, set_text, _unique, _rand_like, fake_like, _ph, _name_token, _tokens, fake, export_state, import_state, duplicates, merge_state, restore_spans, restore, _fake_num, _shift_year, _fake_time, _fake_numdate, _fake_textdate, _fake_date, _fake_ip_parts, _ip_taken, _ip_overflow, _pick_octet, _gen

### `anonymizer/textio.py` — Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

~236 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `engine`, `faker`, `gui_app`, `gui_batch`, `gui_pcap`, `gui_review`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session_store`, `terms`

- costanti/variabili (righe 1254-1259): `CHUNK_CHARS`, `LARGE_TEXT`, `LIGHT_TEXT`, `MAP_VIEW_MAX`, `MAX_CHUNK_CHARS`, `PREVIEW_CHARS`
- **class `Cancelled`** (righe 1262-1263) 
- `text_blocks(text, size=CHUNK_CHARS)` (righe 1383-1386)
- `open_text_source(path, size=CHUNK_CHARS)` (righe 1389-1420) Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
- `chunk_stream(blocks, size=CHUNK_CHARS)` (righe 1423-1449) Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
- costanti/variabili (righe 1451-1451): `GROUP_KEYS`
- `line_starts(s)` (righe 1454-1461) Offset di inizio di ogni riga (righe separate da \n).
- **class `ChangeIndex`** (righe 1464-1544) Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
  - metodi: __init__, __len__, add_chunk, out_line_for, in_line_for, range_in, range_out, _find, find_in, find_out
- **class `TextLines`** (righe 1547-1557) Righe di un testo in memoria (stessa interfaccia di FileLines).
  - metodi: __init__, lines
- **class `FileLines`** (righe 1560-1607) Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe).
  - metodi: __init__, lines
- `find_line(src, needle, start, stop=None, step=2000, tick=None)` (righe 1610-1624) Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None
- costanti/variabili (righe 1627-1627): `_TERM_CACHE`

### `anonymizer/session.py` — Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

~96 righe · dipende da: — · usato da: `app_main`, `gui_app`, `gui_pcap`, `session_store`

- costanti/variabili (righe 1270-1271): `KDF_ITER`, `SESSION_FORMAT`
- **class `SessionError`** (righe 1274-1275) 
- `_keystream_xor(key, nonce, data)` (righe 1278-1285) Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore).
- `_derive(password, salt, iters)` (righe 1288-1290)
- `session_dumps(state, password=None, meta=None)` (righe 1293-1313) Stato del Faker -> testo JSON (cifrato se password non vuota). meta: tipo (pcap/cartella/testo), origine…
- `session_info(text)` (righe 1316-1332) Dati leggibili senza password: {encrypted, kind, entries, created, source}. None se non e' una sessione.
- `session_is_encrypted(text)` (righe 1335-1340)
- `session_loads(text, password=None)` (righe 1343-1379) Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}].

### `anonymizer/terms.py` — Termini personalizzati (word:/name:/regex:), import da CSV/TXT, unione di liste

~102 righe · dipende da: `data_names`, `patterns`, `textio` · usato da: `engine`, `gui_app`, `gui_dialogs`, `gui_pcap`

- `term_patterns(terms, whole=False, batch=500)` (righe 1631-1652) Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
- `read_text_guess(path, limit=64000000)` (righe 1658-1669) Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252).
- `parse_table(text)` (righe 1672-1692) Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
- costanti/variabili (righe 1695-1696): `NAME_COLUMN_HINTS`
- `guess_header(rows)` (righe 1699-1703) True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra).
- `guess_column(rows, header)` (righe 1706-1711)
- `extract_terms(rows, column=None, header=False, split_words=False, min_len=3)` (righe 1714-1728) column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione).
- `format_terms(terms, mode='word')` (righe 1731-1734) mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice).
- `merge_lines(existing, new_lines)` (righe 1737-1751) Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.

### `anonymizer/engine.py` — Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

~707 righe · dipende da: `checks`, `constants`, `data_names`, `faker`, `patterns`, `terms`, `textio` · usato da: `app_main`, `gui_app`

- costanti/variabili (righe 1755-1755): `_POOL`
- `pool_size()` (righe 1758-1760) Processi per il rilevamento in parallelo: un core resta libero per la sostituzione (e per la GUI).
- `detect_pool()` (righe 1763-1777) Pool di processi (avvio 'spawn': sicuro con la GUI e con l'exe di PyInstaller) oppure None.
- costanti/variabili (righe 1780-1780): `_WORKER_ANON`
- `_detect_worker(args)` (righe 1783-1788) Eseguita in un processo figlio: solo rilevamento (nessuno stato condiviso).
- **class `Anonymizer`** (righe 1791-2471) 
  - metodi: __init__, reset, load_state, _load_spacy, _detect, _detect_dates, _detect_numbers, _detect_kv, _detect_inserts, _detect_names, run, restore, _fake_b64, merge_state, process, _is_known_fake, verify

### `anonymizer/config.py` — Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

~133 righe · dipende da: `constants`, `patterns`, `pcap_defs` · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_pcap`, `session_store`

- `config_path()` (righe 2482-2495) File di configurazione nella stessa cartella del programma.
- `save_config(data, path=None)` (righe 2498-2502)
- costanti/variabili (righe 2507-2508): `DEFAULT_PROFILE_NAME`, `MAX_PROFILE_NAME`
- `make_profile(enabled=None, num=None, custom='', ignore='')` (righe 6736-6740) enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate.
- costanti/variabili (righe 6744-6754): `PRESET_PROFILES`
- `clean_name(name)` (righe 6757-6758)
- `unique_name(base, existing)` (righe 6761-6768)
- `sanitize_profile(d)` (righe 6771-6802) Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default).
- `normalize_config(d)` (righe 6805-6834) Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
- `default_config()` (righe 6837-6840)
- `get_profile(cfg, name=None)` (righe 6843-6855) Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste.
- `load_config(path=None)` (righe 6858-6864) Configurazione in formato v2, oppure {} se il file manca o non e' valido.

### `anonymizer/session_store.py` — Libreria di sessioni di mappatura su disco (salvataggio automatico, elenco, unione) e ripristino di cartelle

~163 righe · dipende da: `batch`, `config`, `restore_docs`, `session`, `textio` · usato da: `app_main`, `gui_app`, `gui_pcap`

- costanti/variabili (righe 2511-2513): `AUTO_SESSION_FILE`, `SESSION_DIRNAME`, `SESSION_KINDS`
- `sessions_dir(create=True)` (righe 2516-2523)
- `_slug(s, n=40)` (righe 2526-2528)
- `session_write(path, state, password=None, meta=None)` (righe 2531-2539) Scrive la sessione in modo atomico.
- `session_unique_path(directory, label)` (righe 2542-2549)
- `session_default_label(kind, source, encrypted)` (righe 2552-2558) Con la cifratura il nome del file originale non finisce nel nome della sessione (sarebbe in chiaro).
- `session_autosave(state, kind, source='', password=None, extra_dir=None, directory=None)` (righe 2561-2573) Salva la mappatura nella libreria (e, se extra_dir, anche accanto all'output). Restituisce i percorsi scritti.
- `session_list(directory=None)` (righe 2576-2603) Sessioni della libreria, le piu' recenti prima: dict(path, name, kind, created, entries, encrypted, size, sour
- `session_state_from_file(path, password=None)` (righe 2606-2613) Legge una sessione da file. Solleva SessionError (password mancante/errata, file non valido).
- `_is_session_file(path)` (righe 2619-2626)
- `restore_file(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2629-2658) Ripristina i dati originali in un file (risposta dell'AI): testo, Word/Excel/PowerPoint/OpenDocument (formato
- `restore_folder(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2661-2698) Ripristina tutti i file di testo di una cartella (struttura mantenuta). Restituisce

### `anonymizer/restore_docs.py` — Ripristino dei dati originali dentro file Word/Excel/PowerPoint/OpenDocument (formato mantenuto)

~690 righe · dipende da: `textio` · usato da: `app_main`, `gui_pcap`, `session_store`

- costanti/variabili (righe 2706-2708): `DOC_EXTS`, `OFFICE_EXTS`, `_XML_UNESC`
- `_xml_unescape(t)` (righe 2711-2714)
- `_xml_escape(t)` (righe 2717-2718)
- `_restore_runs(faker, texts, numbers, stats)` (righe 2721-2742) Ripristina sul testo unito di piu' run e restituisce i nuovi testi dei run (stesso numero di run).
- `_restore_xml(xml, faker, numbers, stats, para_re, node_re)` (righe 2745-2771) Applica _restore_runs a ogni paragrafo di un file XML, lasciando intatto tutto il resto.
- costanti/variabili (righe 2774-2788): `_OOXML_PARTS`, `_XLSX_NUM_CELL`
- `restore_office(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 2791-2830) Ripristina i valori originali in un .docx/.xlsx/.pptx/.odt/.ods/.odp mantenendone il formato.
- costanti/variabili (righe 2839-2841): `RESTORE_NOTES`, `_PDF_DELIM`, `_PDF_WS`
- **class `_PdfName`** (righe 2844-2845) 
- **class `_PdfRef`** (righe 2848-2849) 
- `_pdf_tokens(d, pos=0, end=None)` (righe 2852-2938) Generatore di token (tipo, inizio, fine, valore): num name str hex op e i simboli [ ] << >>.
- `_pdf_parse(toks, first=None)` (righe 2941-2980) Valore PDF da un iteratore di token (dizionario, array, nome, numero, riferimento…).
- `_pdf_flate(raw, dct)` (righe 2983-3011) Decodifica il flusso: ammessi Flate, ASCII85 e ASCIIHex (anche in catena); altro -> None.
- **class `_PdfDoc`** (righe 3014-3091) Oggetti di un PDF letti per scansione (senza usare la xref: funziona anche con file incrementali o rovinati).
  - metodi: __init__, get, stream_data
- `_cmap_parse(raw)` (righe 3094-3122) ToUnicode CMap -> (larghezza del codice in byte, {codice: testo}).
- **class `_PdfFont`** (righe 3125-3164) 
  - metodi: __init__, decode, encode
- `_pdf_literal(b)` (righe 3167-3176)
- `_pdf_content_edit(doc, data, fonts, faker, numbers, stats, fails, fb=None)` (righe 3179-3269) Sostituisce nel contenuto di una pagina i falsi con gli originali. Restituisce i nuovi byte o None.
- `_pdf_ser(v)` (righe 3272-3292) Serializza un valore PDF letto da _pdf_parse.
- `restore_pdf(faker, src, dst, numbers=True, cancel=None, progress=None)` (righe 3295-3439) Ripristina i dati originali in un PDF sostituendo il testo sul posto (aggiornamento incrementale).

### `anonymizer/pcap_defs.py` — PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

~62 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `config`, `gui_app`, `gui_batch`, `gui_pcap`, `pcap_analyzer`, `pcap_reader`, `pcap_run`, `pcap_tshark`

- **class `PcapError`** (righe 3448-3449) 
- costanti/variabili (righe 3452-3492): `PCAP_AUTO_PKTS`, `PCAP_CHOICES`, `PCAP_COVERED`, `PCAP_DEFAULTS`, `PCAP_DETAIL`, `PCAP_FIELD_LABELS`, `PCAP_RISKY`, `TXT_PER_FLOW`
- `sanitize_pcap(d)` (righe 3495-3510)
- `pcap_rules(cfg, profile_opts)` (righe 3513-3517) Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente).

### `anonymizer/pcap_reader.py` — PCAP: lettore in streaming di pcap e pcapng

~78 righe · dipende da: `pcap_defs` · usato da: `pcap_run`

- `iter_pcap(path)` (righe 3522-3556) Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file).
- `_iter_pcapng(f)` (righe 3559-3601)

### `anonymizer/pcap_dissect.py` — PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

~169 righe · dipende da: — · usato da: `pcap_analyzer`, `pcap_protocols`, `pcap_report`

- costanti/variabili (righe 3606-3618): `IP_PROTOS`, `PORT_NAMES`, `TCP_FLAG_NAMES`, `TEXT_PORTS`
- `_ip4(b)` (righe 3621-3622)
- `_ip6(b)` (righe 3625-3626)
- `tcp_flags_text(fl)` (righe 3629-3630)
- `dissect(link, data)` (righe 3633-3699) Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
- `_dissect_ipv4(pk, data, off, n)` (righe 3702-3716)
- `_dissect_ipv6(pk, data, off, n)` (righe 3719-3743)
- `_dissect_l4(pk, proto, l4)` (righe 3746-3762)
- `printable_ratio(b)` (righe 3766-3770)
- `entropy(b)` (righe 3773-3779)
- costanti/variabili (righe 3782-3783): `_RE_ASCII_RUN`, `_RE_U16_RUN`
- `ascii_runs(b, limit=160)` (righe 3786-3797) Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario.

### `anonymizer/pcap_protocols.py` — PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

~323 righe · dipende da: `pcap_dissect` · usato da: `pcap_analyzer`, `pcap_report`

- costanti/variabili (righe 3802-3804): `DNS_RCODES`, `DNS_TYPES`
- `_dns_name(d, pos)` (righe 3807-3826)
- `parse_dns(d)` (righe 3829-3867) -> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None.
- `_txt_idx(rd)` (righe 3870-3875)
- `arpa_to_ip(name)` (righe 3878-3893) 4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso.
- costanti/variabili (righe 3897-3897): `HTTP_METHODS`
- `parse_http(p)` (righe 3900-3919) -> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None.
- costanti/variabili (righe 3923-3938): `TLS_ALERTS`, `TLS_CIPHERS`, `TLS_VERSIONS`
- `looks_like_tls(p)` (righe 3941-3944)
- `_is_grease(v)` (righe 3947-3948)
- `_der_strings(der, oid)` (righe 3951-3962) Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine.
- `_der_san(der)` (righe 3965-3980)
- `parse_tls(p, tls)` (righe 3983-4000) Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS.
- `_tls_handshake(rec, tls)` (righe 4003-4075)
- costanti/variabili (righe 4079-4079): `DHCP_TYPES`
- `parse_dhcp(p)` (righe 4082-4117)
- costanti/variabili (righe 4120-4121): `SNMP_PDUS`
- `parse_snmp(p)` (righe 4124-4140)
- `parse_nbns(p)` (righe 4143-4152) Nome NetBIOS del primo quesito (codifica 'first level').
- costanti/variabili (righe 4155-4161): `ICMP6_NAMES`, `ICMP_NAMES`
- `icmp_name(proto, t, c)` (righe 4164-4167)

### `anonymizer/pcap_analyzer.py` — PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

~351 righe · dipende da: `data_names`, `pcap_defs`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_report`, `pcap_run`

- **class `PcapFlow`** (righe 4171-4181) 
  - metodi: __init__
- costanti/variabili (righe 4184-4184): `SPECIAL_IPS`
- `is_special_ip(v)` (righe 4187-4194)
- `is_special_mac(v)` (righe 4197-4199)
- `is_safe_host(v)` (righe 4202-4204)
- **class `PcapAnalyzer`** (righe 4207-4531) Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
  - metodi: __init__, _anom, _flow, feed, _arp, _icmp, _tcp, _tcp_payload, _other, _unknown, _udp, _dns, finish

### `anonymizer/pcap_report.py` — PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

~970 righe · dipende da: `faker`, `pcap_analyzer`, `pcap_dissect`, `pcap_protocols`, `pcap_tshark` · usato da: `batch`, `gui_pcap`, `pcap_run`

- costanti/variabili (righe 4536-4542): `SPECIAL_IGNORE`, `_CAT_FLAG`
- **class `Rep`** (righe 4545-4618) Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
  - metodi: __init__, t, nl, v, keep, ep, marks, text
- costanti/variabili (righe 4621-4621): `_RX_MAC`
- `_addr(rep, a)` (righe 4624-4638) Indirizzo come lo mostra tshark (IP, MAC o nome): marcato con la categoria giusta.
- `_hb(n)` (righe 4641-4645)
- `_ts(t)` (righe 4648-4649)
- `emit_url(rep, url)` (righe 4652-4662)
- costanti/variabili (righe 4666-4671): `KEEP_WORDS`, `_RX_CLASSES`
- `looks_secret(tok)` (righe 4674-4679) Sembra una password/token? (lunghezza e varieta' di caratteri)
- costanti/variabili (righe 4682-4683): `_RX_SQLISH`, `_RX_VERSION`
- `_unknown_token(rep, tok)` (righe 4686-4701)
- `emit_unknown_text(rep, text)` (righe 4704-4725) Testo ricavato da un contenuto non riconosciuto (spesso binario con stringhe): i pezzi non noti vengono nascos
- costanti/variabili (righe 4728-4734): `_RX_AUTHLOG`, `_RX_HELO`, `_RX_IMAP_LOGIN`, `_RX_PROMPT_PASS`, `_RX_PROMPT_USER`, `_RX_SIP_URI`, `_RX_SYSLOG_HOST`
- `emit_proto_line(rep, kind, ln, state, fid)` (righe 4737-4783) Una riga di un protocollo testuale (SMTP, POP3, IMAP, FTP, Telnet, Syslog, SIP...): marca nomi, utenti e segre
- costanti/variabili (righe 4786-4797): `_BENIGN_QKEYS`, `_TEXT_SECRETS`
- `_query_value_sensitive(k, val)` (righe 4800-4812) Il valore di un parametro URL va nascosto? Si' se la chiave lo suggerisce o se sembra un identificativo/token;
- `emit_uri(rep, uri)` (righe 4815-4836)
- costanti/variabili (righe 4839-4842): `_KV_SECRET`, `_KV_USER`, `_PROTECT_HDR`
- `emit_text(rep, text, form=False)` (righe 4845-4863) Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
- costanti/variabili (righe 4866-4866): `_SECRET_HDR`
- `_short(s, n)` (righe 4869-4871)
- `_link_names(links)` (righe 4874-4877)
- costanti/variabili (righe 4880-4882): `COV_LABELS`
- `_cov(cfg, key, shown, total)` (righe 4885-4889) Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total).
- costanti/variabili (righe 4892-4894): `COV_LABELS_EN`
- `coverage_lines(cov, en=False)` (righe 4897-4901) [(etichetta, mostrati, totali, percentuale)] nell'ordine di COV_LABELS.
- `coverage_state(cov)` (righe 4904-4907) ('completa'|'parziale', [sezioni incomplete]): l'elenco pacchetti e' sempre un campione e non conta.
- `coverage_short(cov)` (righe 4910-4914)
- `_cap_note(rep, shown, total, what, key=None)` (righe 4917-4920)
- costanti/variabili (righe 4926-4966): `ZEEK_ORDER`, `ZEEK_SPECS`, `ZEEK_STATES`
- `_zeek_kind(key, val)` (righe 4969-4985)
- `_zput(r, kind, val)` (righe 4988-5008)
- `_zrow(r, name, d, t0, cfg)` (righe 5011-5031)
- `zeek_sections(zk, cfg)` (righe 5034-5074) Sezioni del report con quanto trovato da Zeek (log JSON).
- `render_report(an, cfg, path, ts=None, zk=None)` (righe 5078-5581) Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale).

### `anonymizer/pcap_tshark.py` — PCAP: integrazione opzionale con tshark (Wireshark)

~384 righe · dipende da: `checks`, `pcap_defs`, `textio` · usato da: `app_main`, `gui_batch`, `gui_pcap`, `pcap_report`, `pcap_run`

- `find_tshark(custom='')` (righe 5586-5596)
- `_tshark_cmd(exe, path, *args)` (righe 5599-5600)
- `_popen(cmd, errfile=None)` (righe 5603-5607)
- `_tshark_text(exe, path, args, cancel, timeout=600)` (righe 5610-5624) Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento.
- costanti/variabili (righe 5628-5641): `TSHARK_SENS`, `_INFO_SECRET`, `_TSHARK_FIELDS_CACHE`
- `tshark_valid_fields(exe)` (righe 5644-5657) Insieme dei campi noti alla tshark installata (versioni diverse hanno campi diversi); None se non ricavabile.
- costanti/variabili (righe 5661-5663): `PARALLEL_MIN_BYTES`, `SIDE_PASS_PACKETS`, `SIDE_PASS_TIMEOUT`
- `_run_tshark_single(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 5666-5744) Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),
- costanti/variabili (righe 5745-5745): `_RE_ANOM`
- `pcap_split_plan(path, nparts, cancel=None)` (righe 5748-5814) Divide un pcap/pcapng in blocchi di pacchetti interi di dimensione simile, senza copiarlo.
- `_ts_write_part(path, prefix, a, b, dst)` (righe 5817-5827)
- `run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 5830-5854) Come _run_tshark_single, ma divide la cattura in blocchi elaborati da piu' processi tshark insieme.
- `_run_tshark_parts(exe, path, prefix, parts, tmp, cfg, cancel, progress, notes)` (righe 5857-5995)

### `anonymizer/pcap_zeek.py` — PCAP: integrazione opzionale con Zeek (installazione nativa, WSL o container Docker)

~267 righe · dipende da: `textio` · usato da: `app_main`, `gui_pcap`, `pcap_run`

- costanti/variabili (righe 5999-6006): `ZEEK_IMAGE`, `ZEEK_KINDS`, `ZEEK_TIMEOUT`, `ZeekRunner`, `_ZEEK_NATIVE_PATHS`, `_ZEEK_PROBE`
- `_quick(cmd, timeout=20)` (righe 6009-6020) Esegue un comando breve: (codice, output testo) oppure (None, '') se non parte o scade.
- `zeek_probe(refresh=False)` (righe 6023-6077) Controlla i tre modi di avere Zeek. Restituisce {kind: dict(ok, msg, runner, can_pull)} (cache di 60 s).
- `find_zeek(mode='auto', refresh=False)` (righe 6080-6093) (ZeekRunner | None, messaggio). mode: auto (locale, poi WSL, poi Docker) | native | wsl | docker | off.
- `zeek_status_text(mode='auto', refresh=False)` (righe 6096-6105) Righe di stato per la GUI.
- `_kill_proc(p)` (righe 6108-6112)
- `zeek_pull_image(cancel=None, progress=None)` (righe 6115-6139) Scarica l'immagine Docker di Zeek. Restituisce (ok, messaggio).
- `_win_to_wsl(path)` (righe 6142-6147) C:\dir\file -> /mnt/c/dir/file (None se non e' un percorso con lettera di unita').
- costanti/variabili (righe 6150-6153): `ZEEK_MAX_KEYS`, `ZEEK_ROWS`, `ZEEK_SKIP_LOGS`
- `_zeek_command(runner, path, tmp, name)` (righe 6156-6171)
- `run_zeek(runner, path, cfg, cancel=None, progress=None, notes=None)` (righe 6174-6223) Esegue Zeek sul pcap e legge i log JSON. Restituisce dict per render_report (o None se fallisce).
- `_zeek_num(x)` (righe 6226-6227)
- `_zeek_read_logs(tmp, logs, cap, cancel)` (righe 6230-6289) Per ogni log: numero di righe, prime righe e, per conn.log, aggregati (servizi, stati, maggiori per byte).

### `anonymizer/pcap_run.py` — PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

~224 righe · dipende da: `checks`, `constants`, `patterns`, `pcap_analyzer`, `pcap_defs`, `pcap_reader`, `pcap_report`, `pcap_tshark`, `pcap_zeek`, `textio` · usato da: `app_main`, `batch`, `gui_pcap`

- costanti/variabili (righe 6296-6296): `PcapResult`
- `pcap_analyze(path, cfg, cancel=None, progress=None)` (righe 6299-6323)
- `pcap_engine_opts(cfg, profile_opts)` (righe 6326-6336) Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
- costanti/variabili (righe 6339-6339): `PcapLoaded`
- `pcap_key(path, cfg, tshark)` (righe 6342-6351) Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
- `pcap_load(path, cfg, cancel=None, progress=None, tshark=None, phase=None)` (righe 6354-6432) Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola.
- costanti/variabili (righe 6435-6437): `_COMMON_TOKENS`
- `_alias_labels(val, cat)` (righe 6440-6451) Forme brevi di un valore appreso che compaiono da sole nel testo (es. srv-fatture da srv-fatture.acme.it).
- `learned_pass(secs, cfg)` (righe 6454-6491) Ogni host/utente/segreto riconosciuto in una sezione va sostituito ANCHE dove compare senza contesto
- `pcap_render(engine, loaded, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None)` (righe 6494-6531) Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
- `pcap_to_text(engine, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None, tsha…)` (righe 6534-6539) Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma).

### `anonymizer/batch.py` — Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi

~172 righe · dipende da: `constants`, `pcap_defs`, `pcap_report`, `pcap_run`, `textio` · usato da: `gui_batch`, `gui_pcap`, `session_store`

- costanti/variabili (righe 6541-6543): `BATCH_SUMMARY`, `BatchItem`, `PCAP_EXTS`
- `fmt_dur(sec)` (righe 6546-6551) Secondi -> 'm:ss' oppure 'h:mm:ss'.
- `fmt_size(n)` (righe 6554-6558)
- `_looks_binary(path)` (righe 6561-6569)
- `batch_scan(src, dst, recursive=True, exts='', include_pcap=True, cancel=None)` (righe 6572-6602) Elenca i file da elaborare. exts: estensioni separate da spazi/virgole (vuoto = tutti i file di testo).
- `batch_dest(item, dst)` (righe 6605-6607)
- **class `EtaMeter`** (righe 6610-6628) Velocita' media sugli ultimi secondi -> tempo residuo stimato.
  - metodi: __init__, update, snapshot
- `batch_run(engine, items, dst, opts, custom='', ignore='', reset=False, pcap_cfg=None, tshark=None…)` (righe 6631-6700) Anonimizza i file in dst mantenendo la struttura delle cartelle (mappatura condivisa tra tutti i file).
- `_rm(path)` (righe 6703-6707)
- `batch_summary_text(results, skipped_binary, elapsed, src, dst)` (righe 6710-6730) Riepilogo SENZA dati originali: solo nomi di file e conteggi per categoria.

### `anonymizer/gui_theme.py` — GUI: tema, stile ttk, barra a gradiente

~108 righe · dipende da: `compat`, `constants` · usato da: `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`

- costanti/variabili (righe 6872-6872): `tkfont`
- `apply_theme(root)` (righe 6874-6961) Stile unico per tutta l'applicazione (ttk 'clam' ritoccato).
- `gradient_strip(parent, height=4, c1=None, c2=None)` (righe 6963-6981) Sottile barra sfumata indaco -> turchese.

### `anonymizer/gui_review.py` — GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

~324 righe · dipende da: `compat`, `constants`, `gui_theme`, `textio` · usato da: `gui_app`

- **class `ReviewWindow`** (righe 6985-7308) Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
  - metodi: __init__, _build, _pane, _yview, _xview, _wheel, load, _fill, _click, _popup, _add, _visible, select, _candidates, step, goto, find

### `anonymizer/gui_dialogs.py` — GUI: dialoghi di verifica finale e di import elenchi

~200 righe · dipende da: `compat`, `constants`, `gui_theme`, `terms` · usato da: `gui_app`

- **class `VerifyDialog`** (righe 7312-7404) Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun.
  - metodi: __init__, _sel, _add, _rerun, _proceed
- **class `ImportListDialog`** (righe 7407-7513) Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo.
  - metodi: __init__, _refill, _column, _terms, _update, _ok

### `anonymizer/gui_pcap.py` — GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

~1,298 righe · dipende da: `batch`, `compat`, `config`, `constants`, `faker`, `gui_theme`, `pcap_defs`, `pcap_report`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session`, `session_store`, `terms`, `textio` · usato da: `gui_app`

- `open_folder(path)` (righe 7517-7526)
- `session_state_interactive(app, parent, path)` (righe 7528-7556) Legge una sessione chiedendo la password se serve (3 tentativi). None se annullato o non valida.
- **class `SessionsWindow`** (righe 7558-7777) Libreria delle sessioni di mappatura: carica, unisci, rinomina, elimina, importa, ripristina.
  - metodi: __init__, _enc_toggled, refresh, _sel, load, merge, restore_with, rename, delete, import_file, save_current, reset_current
- **class `RestoreWindow`** (righe 7779-8048) Dal testo (o dai file/cartelle) con i dati finti ai dati originali, con la mappatura attuale
  - metodi: __init__, _fill_maps, pick_file, _warn_dups, _faker, run_text, open_text, copy, save, run_file, _restore_doc, pick_in, pick_out, _log, run_folder
- **class `PcapWindow`** (righe 8051-8819) Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato.
  - metodi: __init__, _build_card, _card_clear, _file_summary, _card_idle, _card_running, _card_tick, _card_hide, _cancel_load, start, _prof_data, _pcfg, _store, _params, _on_profile, refresh_profiles, _load_profile, _build_rules, _build_lists, _focus_sync, _set_list, _list_edited, _schedule, _show_cov, _yview, _wheel, _word_at, _popup, _add, _click, _cfg, _push, _auto, _small, _ts_changed, detect_zeek, pc_zeek_mode, _zeek_shown, pull_zeek, browse_ts …

### `anonymizer/gui_batch.py` — GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)

~537 righe · dipende da: `batch`, `compat`, `config`, `constants`, `gui_theme`, `pcap_defs`, `pcap_tshark`, `textio` · usato da: `gui_app`

- **class `BatchWindow`** (righe 8821-9357) 
  - metodi: __init__, _pdata, _store, _on_profile, _build_rules_tab, _opt_changed, _build_words_tab, _list_key, _list_edited, _build_pcap_tab, _open_pcap_win, _pcap_changed, _load_profile, pick_src, pick_dst, _focus_sync, _rescan_later, _scan, _params, start, cancel, _poll, _show_detail, nfiles, _finish, open_out, _close

### `anonymizer/gui_app.py` — GUI: finestra principale (classe App)

~1,391 righe · dipende da: `compat`, `config`, `constants`, `engine`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `patterns`, `pcap_defs`, `session`, `session_store`, `terms`, `textio` · usato da: `app_main`

- **class `App`** (righe 9362-10752) 
  - metodi: __init__, _mono, _text, _build, _build_number_options, _int, num_opts, apply_num_config, _item_at, _ctx_value, _show_ctx, _popup, _popup_out, _ctx_add, add_to_list, _commit_lists, import_list, _tag_offsets, mark, unmark, _set_all, _defaults, current_settings, load_settings, config_dict, _write_config, _init_profiles, _refresh_profiles, _is_dirty, _update_dirty_label, _poll_dirty, _confirm_leave, _activate, on_profile_selected, save_profile, _ask_name, new_profile, rename_profile, delete_profile, discard_changes …

### `anonymizer/app_main.py` — Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

~155 righe · dipende da: `compat`, `config`, `engine`, `faker`, `gui_app`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `pcap_zeek`, `restore_docs`, `session`, `session_store`, `textio` · usato da: —

- `main()` (righe 10756-10906)
- costanti/variabili (righe 10909-10912): `multiprocessing`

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
