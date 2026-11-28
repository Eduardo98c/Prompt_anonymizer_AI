# Prompt Anonymizer — architettura e mappa dei moduli

> File **generato automaticamente** da `split_project.py` — non modificarlo a mano.
> Sorgente: `prompt_anonymizer.py` (7,192 righe, sha256 `a86c56d02d46`) · generato il 2026-11-28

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
│   ├── pcap_defs.py
│   ├── pcap_reader.py
│   ├── pcap_dissect.py
│   ├── pcap_protocols.py
│   ├── pcap_analyzer.py
│   ├── pcap_report.py
│   ├── pcap_tshark.py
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
- **Livello 2**: `faker`, `terms`, `config`, `pcap_reader`, `pcap_analyzer`, `pcap_tshark`, `gui_review`
- **Livello 3**: `engine`, `pcap_report`, `gui_dialogs`
- **Livello 4**: `pcap_run`
- **Livello 5**: `batch`, `gui_pcap`
- **Livello 6**: `gui_batch`
- **Livello 7**: `gui_app`
- **Livello 8**: `app_main`

## Moduli

### `anonymizer/compat.py` — Import opzionali (Tkinter) con fallback: senza Tk il motore resta usabile da riga di comando

~6 righe · dipende da: — · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`

- costanti/variabili (righe 60-65): `ScrolledText`, `filedialog`, `messagebox`, `simpledialog`, `tk`, `ttk`

### `anonymizer/data_names.py` — Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

~70 righe · dipende da: — · usato da: `engine`, `faker`, `pcap_analyzer`, `terms`

- costanti/variabili (righe 71-146): `CODE_ALLOW`, `FAKE_CITIES`, `FAKE_FIRST`, `FAKE_LAST`, `FAKE_STREETS`, `FIRST_NAMES`, `LAST_NAMES`, `PARTICLES`, `SAFE_HOSTS`, `SAFE_USERS`, `STOP`, `TOKEN_PREFIXES`, `_FIRST`, `_LAST`, `_STOP`

### `anonymizer/checks.py` — Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

~36 righe · dipende da: — · usato da: `engine`, `faker`

- `shannon(s)` (righe 153-155)
- `luhn_ok(digits)` (righe 158-167)
- `luhn_check_digit(payload)` (righe 170-179)
- `_iban_num(s)` (righe 182-183)
- `iban_ok(s)` (righe 186-188)
- costanti/variabili (righe 191-192): `_CF_ODD`
- `cf_check(s15)` (righe 195-200)

### `anonymizer/constants.py` — Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS

~64 righe · dipende da: — · usato da: `batch`, `config`, `engine`, `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `pcap_defs`, `pcap_run`, `textio`

- costanti/variabili (righe 207-2093): `DATE_NUM_KEYS`, `DEFAULT_OPTS`, `Finding`, `GROUP`, `GROUP_COLOR`, `GROUP_LABEL`, `Item`, `Match`, `OPTIONS`, `P`, `Result`, `THEME`

### `anonymizer/patterns.py` — Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

~139 righe · dipende da: — · usato da: `config`, `engine`, `faker`, `gui_app`, `terms`

- costanti/variabili (righe 283-436): `DEFAULT_NUM`, `MONTHS`, `MONTH_LOOKUP`, `NUM_DECIMALS`, `NUM_MODES`, `RE_ADDRESS`, `RE_BEARER`, `RE_CAPSEQ`, `RE_CARD`, `RE_CF`, `RE_CLI`, `RE_CODE1`, `RE_CODE2`, `RE_CONN`, `RE_D_COMPACT`, `RE_D_DMY`, `RE_D_EPOCH`, `RE_D_ISO`, `RE_D_TEXT`, `RE_EMAIL`, `RE_ENTROPY`, `RE_HASH`, `RE_HOST`, `RE_IBAN`, `RE_IKV`, `RE_INSERT`, `RE_IPMASK`, `RE_IPV4`, `RE_IPV6`, `RE_LKV` …

### `anonymizer/faker.py` — Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

~585 righe · dipende da: `checks`, `data_names`, `patterns`, `textio` · usato da: `engine`

- costanti/variabili (righe 439-468): `KEY_CATS`, `NON_PERSON`, `PLACEHOLDER`
- `key_category(key)` (righe 472-486)
- `person_shape(v)` (righe 489-491)
- costanti/variabili (righe 497-507): `LOWER_KEY`, `PH_LABEL`
- **class `Faker`** (righe 510-1038) 
  - metodi: __init__, set_text, _unique, _rand_like, fake_like, _ph, _name_token, _tokens, fake, export_state, import_state, restore, _fake_num, _shift_year, _fake_time, _fake_numdate, _fake_textdate, _fake_date, _fake_ip_parts, _pick_octet, _gen

### `anonymizer/textio.py` — Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

~236 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `engine`, `faker`, `gui_app`, `gui_batch`, `gui_pcap`, `gui_review`, `pcap_run`, `pcap_tshark`, `terms`

- costanti/variabili (righe 1048-1053): `CHUNK_CHARS`, `LARGE_TEXT`, `LIGHT_TEXT`, `MAP_VIEW_MAX`, `MAX_CHUNK_CHARS`, `PREVIEW_CHARS`
- **class `Cancelled`** (righe 1056-1057) 
- `text_blocks(text, size=CHUNK_CHARS)` (righe 1154-1157)
- `open_text_source(path, size=CHUNK_CHARS)` (righe 1160-1191) Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
- `chunk_stream(blocks, size=CHUNK_CHARS)` (righe 1194-1220) Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
- costanti/variabili (righe 1222-1222): `GROUP_KEYS`
- `line_starts(s)` (righe 1225-1232) Offset di inizio di ogni riga (righe separate da \n).
- **class `ChangeIndex`** (righe 1235-1315) Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
  - metodi: __init__, __len__, add_chunk, out_line_for, in_line_for, range_in, range_out, _find, find_in, find_out
- **class `TextLines`** (righe 1318-1328) Righe di un testo in memoria (stessa interfaccia di FileLines).
  - metodi: __init__, lines
- **class `FileLines`** (righe 1331-1378) Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe).
  - metodi: __init__, lines
- `find_line(src, needle, start, stop=None, step=2000, tick=None)` (righe 1381-1395) Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None
- costanti/variabili (righe 1398-1398): `_TERM_CACHE`

### `anonymizer/session.py` — Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

~75 righe · dipende da: — · usato da: `gui_app`

- costanti/variabili (righe 1064-1065): `KDF_ITER`, `SESSION_FORMAT`
- **class `SessionError`** (righe 1068-1069) 
- `_keystream_xor(key, nonce, data)` (righe 1072-1079) Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore).
- `_derive(password, salt, iters)` (righe 1082-1084)
- `session_dumps(state, password=None)` (righe 1087-1103) Stato del Faker -> testo JSON (cifrato se password non vuota).
- `session_is_encrypted(text)` (righe 1106-1111)
- `session_loads(text, password=None)` (righe 1114-1150) Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}].

### `anonymizer/terms.py` — Termini personalizzati (word:/name:/regex:), import da CSV/TXT, unione di liste

~102 righe · dipende da: `data_names`, `patterns`, `textio` · usato da: `engine`, `gui_app`, `gui_dialogs`, `gui_pcap`

- `term_patterns(terms, whole=False, batch=500)` (righe 1402-1423) Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
- `read_text_guess(path, limit=64000000)` (righe 1429-1440) Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252).
- `parse_table(text)` (righe 1443-1463) Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
- costanti/variabili (righe 1466-1467): `NAME_COLUMN_HINTS`
- `guess_header(rows)` (righe 1470-1474) True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra).
- `guess_column(rows, header)` (righe 1477-1482)
- `extract_terms(rows, column=None, header=False, split_words=False, min_len=3)` (righe 1485-1499) column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione).
- `format_terms(terms, mode='word')` (righe 1502-1505) mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice).
- `merge_lines(existing, new_lines)` (righe 1508-1522) Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.

### `anonymizer/engine.py` — Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

~564 righe · dipende da: `checks`, `constants`, `data_names`, `faker`, `patterns`, `terms`, `textio` · usato da: `app_main`, `gui_app`

- **class `Anonymizer`** (righe 1526-2089) 
  - metodi: __init__, reset, load_state, _load_spacy, _detect, _detect_dates, _detect_numbers, _detect_kv, _detect_inserts, _detect_names, run, restore, process, _is_known_fake, verify

### `anonymizer/config.py` — Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

~133 righe · dipende da: `constants`, `patterns`, `pcap_defs` · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_pcap`

- `config_path()` (righe 2100-2113) File di configurazione nella stessa cartella del programma.
- `save_config(data, path=None)` (righe 2116-2120)
- costanti/variabili (righe 2125-2126): `DEFAULT_PROFILE_NAME`, `MAX_PROFILE_NAME`
- `make_profile(enabled=None, num=None, custom='', ignore='')` (righe 4140-4144) enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate.
- costanti/variabili (righe 4148-4158): `PRESET_PROFILES`
- `clean_name(name)` (righe 4161-4162)
- `unique_name(base, existing)` (righe 4165-4172)
- `sanitize_profile(d)` (righe 4175-4206) Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default).
- `normalize_config(d)` (righe 4209-4238) Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
- `default_config()` (righe 4241-4244)
- `get_profile(cfg, name=None)` (righe 4247-4259) Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste.
- `load_config(path=None)` (righe 4262-4268) Configurazione in formato v2, oppure {} se il file manca o non e' valido.

### `anonymizer/pcap_defs.py` — PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

~59 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `config`, `gui_app`, `gui_pcap`, `pcap_analyzer`, `pcap_reader`, `pcap_run`, `pcap_tshark`

- **class `PcapError`** (righe 2133-2134) 
- costanti/variabili (righe 2137-2174): `PCAP_AUTO_PKTS`, `PCAP_CHOICES`, `PCAP_COVERED`, `PCAP_DEFAULTS`, `PCAP_DETAIL`, `PCAP_FIELD_LABELS`, `PCAP_RISKY`
- `sanitize_pcap(d)` (righe 2177-2192)
- `pcap_rules(cfg, profile_opts)` (righe 2195-2199) Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente).

### `anonymizer/pcap_reader.py` — PCAP: lettore in streaming di pcap e pcapng

~78 righe · dipende da: `pcap_defs` · usato da: `pcap_run`

- `iter_pcap(path)` (righe 2204-2238) Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file).
- `_iter_pcapng(f)` (righe 2241-2283)

### `anonymizer/pcap_dissect.py` — PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

~166 righe · dipende da: — · usato da: `pcap_analyzer`, `pcap_protocols`, `pcap_report`

- costanti/variabili (righe 2288-2300): `IP_PROTOS`, `PORT_NAMES`, `TCP_FLAG_NAMES`, `TEXT_PORTS`
- `_ip4(b)` (righe 2303-2304)
- `_ip6(b)` (righe 2307-2308)
- `tcp_flags_text(fl)` (righe 2311-2312)
- `dissect(link, data)` (righe 2315-2381) Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
- `_dissect_ipv4(pk, data, off, n)` (righe 2384-2398)
- `_dissect_ipv6(pk, data, off, n)` (righe 2401-2425)
- `_dissect_l4(pk, proto, l4)` (righe 2428-2441)
- `printable_ratio(b)` (righe 2445-2449)
- `entropy(b)` (righe 2452-2458)
- costanti/variabili (righe 2461-2462): `_RE_ASCII_RUN`, `_RE_U16_RUN`
- `ascii_runs(b, limit=160)` (righe 2465-2476) Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario.

### `anonymizer/pcap_protocols.py` — PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

~309 righe · dipende da: `pcap_dissect` · usato da: `pcap_analyzer`, `pcap_report`

- costanti/variabili (righe 2481-2483): `DNS_RCODES`, `DNS_TYPES`
- `_dns_name(d, pos)` (righe 2486-2505)
- `parse_dns(d)` (righe 2508-2546) -> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None.
- `_txt_idx(rd)` (righe 2549-2554)
- `arpa_to_ip(name)` (righe 2557-2572) 4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso.
- costanti/variabili (righe 2576-2576): `HTTP_METHODS`
- `parse_http(p)` (righe 2579-2598) -> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None.
- costanti/variabili (righe 2602-2617): `TLS_ALERTS`, `TLS_CIPHERS`, `TLS_VERSIONS`
- `looks_like_tls(p)` (righe 2620-2623)
- `_is_grease(v)` (righe 2626-2627)
- `_der_strings(der, oid)` (righe 2630-2641) Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine.
- `_der_san(der)` (righe 2644-2659)
- `parse_tls(p, tls)` (righe 2662-2679) Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS.
- `_tls_handshake(rec, tls)` (righe 2682-2740)
- costanti/variabili (righe 2744-2744): `DHCP_TYPES`
- `parse_dhcp(p)` (righe 2747-2782)
- costanti/variabili (righe 2785-2786): `SNMP_PDUS`
- `parse_snmp(p)` (righe 2789-2805)
- `parse_nbns(p)` (righe 2808-2817) Nome NetBIOS del primo quesito (codifica 'first level').
- costanti/variabili (righe 2820-2826): `ICMP6_NAMES`, `ICMP_NAMES`
- `icmp_name(proto, t, c)` (righe 2829-2832)

### `anonymizer/pcap_analyzer.py` — PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

~331 righe · dipende da: `data_names`, `pcap_defs`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_report`, `pcap_run`

- costanti/variabili (righe 2836-2841): `_TEXT_SECRETS`
- **class `PcapFlow`** (righe 2845-2854) 
  - metodi: __init__
- costanti/variabili (righe 2857-2857): `SPECIAL_IPS`
- `is_special_ip(v)` (righe 2860-2867)
- `is_special_mac(v)` (righe 2870-2872)
- `is_safe_host(v)` (righe 2875-2877)
- **class `PcapAnalyzer`** (righe 2880-3179) Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
  - metodi: __init__, _anom, _flow, feed, _arp, _icmp, _tcp, _tcp_payload, _other, _unknown, _udp, _dns, finish

### `anonymizer/pcap_report.py` — PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

~535 righe · dipende da: `pcap_analyzer`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_run`

- costanti/variabili (righe 3184-3190): `SPECIAL_IGNORE`, `_CAT_FLAG`
- **class `Rep`** (righe 3193-3259) Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
  - metodi: __init__, t, nl, v, keep, ep, marks, text
- `_hb(n)` (righe 3262-3266)
- `_ts(t)` (righe 3269-3270)
- `emit_url(rep, url)` (righe 3273-3283)
- `emit_uri(rep, uri)` (righe 3286-3304)
- costanti/variabili (righe 3307-3310): `_KV_SECRET`, `_KV_USER`, `_PROTECT_HDR`
- `emit_text(rep, text, form=False)` (righe 3313-3331) Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
- costanti/variabili (righe 3334-3334): `_SECRET_HDR`
- `_short(s, n)` (righe 3337-3339)
- `_link_names(links)` (righe 3342-3345)
- `_cap_note(rep, shown, total, what)` (righe 3348-3350)
- `render_report(an, cfg, path, ts=None)` (righe 3353-3742) Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale).

### `anonymizer/pcap_tshark.py` — PCAP: integrazione opzionale con tshark (Wireshark)

~85 righe · dipende da: `pcap_defs`, `textio` · usato da: `app_main`, `gui_batch`, `gui_pcap`, `pcap_run`

- `find_tshark(custom='')` (righe 3747-3757)
- `_tshark_cmd(exe, path, *args)` (righe 3760-3761)
- `_popen(cmd)` (righe 3764-3768)
- `_tshark_text(exe, path, args, cancel, timeout=600)` (righe 3771-3785) Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento.
- `run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 3788-3839) Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),

### `anonymizer/pcap_run.py` — PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

~91 righe · dipende da: `constants`, `pcap_analyzer`, `pcap_defs`, `pcap_reader`, `pcap_report`, `pcap_tshark`, `textio` · usato da: `app_main`, `batch`, `gui_pcap`

- costanti/variabili (righe 3844-3844): `PcapResult`
- `pcap_analyze(path, cfg, cancel=None, progress=None)` (righe 3847-3863)
- `pcap_engine_opts(cfg, profile_opts)` (righe 3866-3876) Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
- costanti/variabili (righe 3879-3879): `PcapLoaded`
- `pcap_key(path, cfg, tshark)` (righe 3882-3891) Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
- `pcap_load(path, cfg, cancel=None, progress=None, tshark=None)` (righe 3894-3906) Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola.
- `pcap_render(engine, loaded, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None)` (righe 3909-3940) Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
- `pcap_to_text(engine, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None, tsha…)` (righe 3943-3948) Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma).

### `anonymizer/batch.py` — Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi

~167 righe · dipende da: `constants`, `pcap_defs`, `pcap_run`, `textio` · usato da: `gui_batch`

- costanti/variabili (righe 3950-3952): `BATCH_SUMMARY`, `BatchItem`, `PCAP_EXTS`
- `fmt_dur(sec)` (righe 3955-3960) Secondi -> 'm:ss' oppure 'h:mm:ss'.
- `fmt_size(n)` (righe 3963-3967)
- `_looks_binary(path)` (righe 3970-3978)
- `batch_scan(src, dst, recursive=True, exts='', include_pcap=True, cancel=None)` (righe 3981-4011) Elenca i file da elaborare. exts: estensioni separate da spazi/virgole (vuoto = tutti i file di testo).
- `batch_dest(item, dst)` (righe 4014-4016)
- **class `EtaMeter`** (righe 4019-4037) Velocita' media sugli ultimi secondi -> tempo residuo stimato.
  - metodi: __init__, update, snapshot
- `batch_run(engine, items, dst, opts, custom='', ignore='', reset=False, pcap_cfg=None, tshark=None…)` (righe 4040-4105) Anonimizza i file in dst mantenendo la struttura delle cartelle (mappatura condivisa tra tutti i file).
- `_rm(path)` (righe 4108-4112)
- `batch_summary_text(results, skipped_binary, elapsed, src, dst)` (righe 4115-4134) Riepilogo SENZA dati originali: solo nomi di file e conteggi per categoria.

### `anonymizer/gui_theme.py` — GUI: tema, stile ttk, barra a gradiente

~108 righe · dipende da: `compat`, `constants` · usato da: `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`

- costanti/variabili (righe 4276-4276): `tkfont`
- `apply_theme(root)` (righe 4278-4365) Stile unico per tutta l'applicazione (ttk 'clam' ritoccato).
- `gradient_strip(parent, height=4, c1=None, c2=None)` (righe 4367-4385) Sottile barra sfumata indaco -> turchese.

### `anonymizer/gui_review.py` — GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

~324 righe · dipende da: `compat`, `constants`, `gui_theme`, `textio` · usato da: `gui_app`

- **class `ReviewWindow`** (righe 4389-4712) Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
  - metodi: __init__, _build, _pane, _yview, _xview, _wheel, load, _fill, _click, _popup, _add, _visible, select, _candidates, step, goto, find

### `anonymizer/gui_dialogs.py` — GUI: dialoghi di verifica finale e di import elenchi

~200 righe · dipende da: `compat`, `constants`, `gui_theme`, `terms` · usato da: `gui_app`

- **class `VerifyDialog`** (righe 4716-4808) Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun.
  - metodi: __init__, _sel, _add, _rerun, _proceed
- **class `ImportListDialog`** (righe 4811-4917) Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo.
  - metodi: __init__, _refill, _column, _terms, _update, _ok

### `anonymizer/gui_pcap.py` — GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

~533 righe · dipende da: `compat`, `config`, `constants`, `gui_theme`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `terms`, `textio` · usato da: `gui_app`

- **class `PcapWindow`** (righe 4921-5453) Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato.
  - metodi: __init__, _prof_data, _pcfg, _store, _params, _on_profile, refresh_profiles, _load_profile, _build_rules, _build_lists, _focus_sync, _set_list, _list_edited, _schedule, _yview, _wheel, _word_at, _popup, _add, _click, _cfg, _push, _auto, _small, _ts_changed, browse_ts, detect_ts, open_pcap, regenerate, _done_task, _done, _highlight, _text, copy, save, verify

### `anonymizer/gui_batch.py` — GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)

~318 righe · dipende da: `batch`, `compat`, `config`, `constants`, `gui_theme`, `pcap_tshark`, `textio` · usato da: `gui_app`

- **class `BatchWindow`** (righe 5455-5772) 
  - metodi: __init__, pick_src, pick_dst, _focus_sync, _rescan_later, _scan, _params, start, cancel, _poll, nfiles, _finish, open_out, _close

### `anonymizer/gui_app.py` — GUI: finestra principale (classe App)

~1,327 righe · dipende da: `compat`, `config`, `constants`, `engine`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `patterns`, `pcap_defs`, `session`, `terms`, `textio` · usato da: `app_main`

- **class `App`** (righe 5777-7103) 
  - metodi: __init__, _mono, _text, _build, _build_number_options, _int, num_opts, apply_num_config, _item_at, _ctx_value, _show_ctx, _popup, _popup_out, _ctx_add, add_to_list, _commit_lists, import_list, _tag_offsets, mark, unmark, _set_all, _defaults, current_settings, load_settings, config_dict, _write_config, _init_profiles, _refresh_profiles, _is_dirty, _update_dirty_label, _poll_dirty, _confirm_leave, _activate, on_profile_selected, save_profile, _ask_name, new_profile, rename_profile, delete_profile, discard_changes …

### `anonymizer/app_main.py` — Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

~83 righe · dipende da: `compat`, `config`, `engine`, `gui_app`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `textio` · usato da: —

- `main()` (righe 7107-7187)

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
