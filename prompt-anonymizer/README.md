# Prompt Anonymizer — struttura del progetto

> README **generato automaticamente** da `split_project.py` — non modificarlo a mano.
> Sorgente: `prompt_anonymizer.py` (7,520 righe, sha256 `f67a95d60404`) · generato il 2026-11-28

## Come riprendere il lavoro (anche con un'altra AI)

1. Il programma esiste in **due forme equivalenti**: il file unico `prompt_anonymizer.py` (**sorgente di verita'**, quello che si modifica) e la versione spezzata in `anonymizer/` (generata, una funzionalita' per file, comoda da leggere/passare a un'AI).
2. Dopo ogni modifica al file unico (`tools/prompt_anonymizer.py`): `python tools/split_project.py --check` rigenera il pacchetto, questo README e verifica che la versione spezzata funzioni.
3. Per far lavorare un'AI su una funzionalita': fornisci questo README + il modulo interessato + i moduli da cui dipende (vedi «Dipende da»). Le modifiche vanno poi riportate nel file unico (i marcatori `# @module:` decidono in quale modulo finisce ogni blocco).
4. Le note di progetto (decisioni, limiti, test, cronologia) sono in fondo.

## Struttura del repository

```
prompt-anonymizer/
├── README.md                    # questo file (generato)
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
- **Livello 5**: `batch`
- **Livello 6**: `gui_pcap`, `gui_batch`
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

- costanti/variabili (righe 207-2096): `DATE_NUM_KEYS`, `DEFAULT_OPTS`, `Finding`, `GROUP`, `GROUP_COLOR`, `GROUP_LABEL`, `Item`, `Match`, `OPTIONS`, `P`, `Result`, `THEME`

### `anonymizer/patterns.py` — Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

~139 righe · dipende da: — · usato da: `config`, `engine`, `faker`, `gui_app`, `terms`

- costanti/variabili (righe 283-436): `DEFAULT_NUM`, `MONTHS`, `MONTH_LOOKUP`, `NUM_DECIMALS`, `NUM_MODES`, `RE_ADDRESS`, `RE_BEARER`, `RE_CAPSEQ`, `RE_CARD`, `RE_CF`, `RE_CLI`, `RE_CODE1`, `RE_CODE2`, `RE_CONN`, `RE_D_COMPACT`, `RE_D_DMY`, `RE_D_EPOCH`, `RE_D_ISO`, `RE_D_TEXT`, `RE_EMAIL`, `RE_ENTROPY`, `RE_HASH`, `RE_HOST`, `RE_IBAN`, `RE_IKV`, `RE_INSERT`, `RE_IPMASK`, `RE_IPV4`, `RE_IPV6`, `RE_LKV` …

### `anonymizer/faker.py` — Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

~588 righe · dipende da: `checks`, `data_names`, `patterns`, `textio` · usato da: `engine`

- costanti/variabili (righe 439-468): `KEY_CATS`, `NON_PERSON`, `PLACEHOLDER`
- `key_category(key)` (righe 472-486)
- `person_shape(v)` (righe 489-491)
- costanti/variabili (righe 497-507): `LOWER_KEY`, `PH_LABEL`
- **class `Faker`** (righe 510-1041) 
  - metodi: __init__, set_text, _unique, _rand_like, fake_like, _ph, _name_token, _tokens, fake, export_state, import_state, restore, _fake_num, _shift_year, _fake_time, _fake_numdate, _fake_textdate, _fake_date, _fake_ip_parts, _pick_octet, _gen

### `anonymizer/textio.py` — Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

~236 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `engine`, `faker`, `gui_app`, `gui_batch`, `gui_pcap`, `gui_review`, `pcap_run`, `pcap_tshark`, `terms`

- costanti/variabili (righe 1051-1056): `CHUNK_CHARS`, `LARGE_TEXT`, `LIGHT_TEXT`, `MAP_VIEW_MAX`, `MAX_CHUNK_CHARS`, `PREVIEW_CHARS`
- **class `Cancelled`** (righe 1059-1060) 
- `text_blocks(text, size=CHUNK_CHARS)` (righe 1157-1160)
- `open_text_source(path, size=CHUNK_CHARS)` (righe 1163-1194) Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
- `chunk_stream(blocks, size=CHUNK_CHARS)` (righe 1197-1223) Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
- costanti/variabili (righe 1225-1225): `GROUP_KEYS`
- `line_starts(s)` (righe 1228-1235) Offset di inizio di ogni riga (righe separate da \n).
- **class `ChangeIndex`** (righe 1238-1318) Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
  - metodi: __init__, __len__, add_chunk, out_line_for, in_line_for, range_in, range_out, _find, find_in, find_out
- **class `TextLines`** (righe 1321-1331) Righe di un testo in memoria (stessa interfaccia di FileLines).
  - metodi: __init__, lines
- **class `FileLines`** (righe 1334-1381) Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe).
  - metodi: __init__, lines
- `find_line(src, needle, start, stop=None, step=2000, tick=None)` (righe 1384-1398) Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None
- costanti/variabili (righe 1401-1401): `_TERM_CACHE`

### `anonymizer/session.py` — Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

~75 righe · dipende da: — · usato da: `gui_app`

- costanti/variabili (righe 1067-1068): `KDF_ITER`, `SESSION_FORMAT`
- **class `SessionError`** (righe 1071-1072) 
- `_keystream_xor(key, nonce, data)` (righe 1075-1082) Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore).
- `_derive(password, salt, iters)` (righe 1085-1087)
- `session_dumps(state, password=None)` (righe 1090-1106) Stato del Faker -> testo JSON (cifrato se password non vuota).
- `session_is_encrypted(text)` (righe 1109-1114)
- `session_loads(text, password=None)` (righe 1117-1153) Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}].

### `anonymizer/terms.py` — Termini personalizzati (word:/name:/regex:), import da CSV/TXT, unione di liste

~102 righe · dipende da: `data_names`, `patterns`, `textio` · usato da: `engine`, `gui_app`, `gui_dialogs`, `gui_pcap`

- `term_patterns(terms, whole=False, batch=500)` (righe 1405-1426) Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
- `read_text_guess(path, limit=64000000)` (righe 1432-1443) Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252).
- `parse_table(text)` (righe 1446-1466) Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
- costanti/variabili (righe 1469-1470): `NAME_COLUMN_HINTS`
- `guess_header(rows)` (righe 1473-1477) True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra).
- `guess_column(rows, header)` (righe 1480-1485)
- `extract_terms(rows, column=None, header=False, split_words=False, min_len=3)` (righe 1488-1502) column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione).
- `format_terms(terms, mode='word')` (righe 1505-1508) mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice).
- `merge_lines(existing, new_lines)` (righe 1511-1525) Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.

### `anonymizer/engine.py` — Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

~564 righe · dipende da: `checks`, `constants`, `data_names`, `faker`, `patterns`, `terms`, `textio` · usato da: `app_main`, `gui_app`

- **class `Anonymizer`** (righe 1529-2092) 
  - metodi: __init__, reset, load_state, _load_spacy, _detect, _detect_dates, _detect_numbers, _detect_kv, _detect_inserts, _detect_names, run, restore, process, _is_known_fake, verify

### `anonymizer/config.py` — Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

~133 righe · dipende da: `constants`, `patterns`, `pcap_defs` · usato da: `app_main`, `gui_app`, `gui_batch`, `gui_pcap`

- `config_path()` (righe 2103-2116) File di configurazione nella stessa cartella del programma.
- `save_config(data, path=None)` (righe 2119-2123)
- costanti/variabili (righe 2128-2129): `DEFAULT_PROFILE_NAME`, `MAX_PROFILE_NAME`
- `make_profile(enabled=None, num=None, custom='', ignore='')` (righe 4224-4228) enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate.
- costanti/variabili (righe 4232-4242): `PRESET_PROFILES`
- `clean_name(name)` (righe 4245-4246)
- `unique_name(base, existing)` (righe 4249-4256)
- `sanitize_profile(d)` (righe 4259-4290) Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default).
- `normalize_config(d)` (righe 4293-4322) Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
- `default_config()` (righe 4325-4328)
- `get_profile(cfg, name=None)` (righe 4331-4343) Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste.
- `load_config(path=None)` (righe 4346-4352) Configurazione in formato v2, oppure {} se il file manca o non e' valido.

### `anonymizer/pcap_defs.py` — PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

~59 righe · dipende da: `constants` · usato da: `app_main`, `batch`, `config`, `gui_app`, `gui_batch`, `gui_pcap`, `pcap_analyzer`, `pcap_reader`, `pcap_run`, `pcap_tshark`

- **class `PcapError`** (righe 2136-2137) 
- costanti/variabili (righe 2140-2177): `PCAP_AUTO_PKTS`, `PCAP_CHOICES`, `PCAP_COVERED`, `PCAP_DEFAULTS`, `PCAP_DETAIL`, `PCAP_FIELD_LABELS`, `PCAP_RISKY`
- `sanitize_pcap(d)` (righe 2180-2195)
- `pcap_rules(cfg, profile_opts)` (righe 2198-2202) Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente).

### `anonymizer/pcap_reader.py` — PCAP: lettore in streaming di pcap e pcapng

~78 righe · dipende da: `pcap_defs` · usato da: `pcap_run`

- `iter_pcap(path)` (righe 2207-2241) Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file).
- `_iter_pcapng(f)` (righe 2244-2286)

### `anonymizer/pcap_dissect.py` — PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

~169 righe · dipende da: — · usato da: `pcap_analyzer`, `pcap_protocols`, `pcap_report`

- costanti/variabili (righe 2291-2303): `IP_PROTOS`, `PORT_NAMES`, `TCP_FLAG_NAMES`, `TEXT_PORTS`
- `_ip4(b)` (righe 2306-2307)
- `_ip6(b)` (righe 2310-2311)
- `tcp_flags_text(fl)` (righe 2314-2315)
- `dissect(link, data)` (righe 2318-2384) Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
- `_dissect_ipv4(pk, data, off, n)` (righe 2387-2401)
- `_dissect_ipv6(pk, data, off, n)` (righe 2404-2428)
- `_dissect_l4(pk, proto, l4)` (righe 2431-2447)
- `printable_ratio(b)` (righe 2451-2455)
- `entropy(b)` (righe 2458-2464)
- costanti/variabili (righe 2467-2468): `_RE_ASCII_RUN`, `_RE_U16_RUN`
- `ascii_runs(b, limit=160)` (righe 2471-2482) Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario.

### `anonymizer/pcap_protocols.py` — PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

~309 righe · dipende da: `pcap_dissect` · usato da: `pcap_analyzer`, `pcap_report`

- costanti/variabili (righe 2487-2489): `DNS_RCODES`, `DNS_TYPES`
- `_dns_name(d, pos)` (righe 2492-2511)
- `parse_dns(d)` (righe 2514-2552) -> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None.
- `_txt_idx(rd)` (righe 2555-2560)
- `arpa_to_ip(name)` (righe 2563-2578) 4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso.
- costanti/variabili (righe 2582-2582): `HTTP_METHODS`
- `parse_http(p)` (righe 2585-2604) -> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None.
- costanti/variabili (righe 2608-2623): `TLS_ALERTS`, `TLS_CIPHERS`, `TLS_VERSIONS`
- `looks_like_tls(p)` (righe 2626-2629)
- `_is_grease(v)` (righe 2632-2633)
- `_der_strings(der, oid)` (righe 2636-2647) Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine.
- `_der_san(der)` (righe 2650-2665)
- `parse_tls(p, tls)` (righe 2668-2685) Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS.
- `_tls_handshake(rec, tls)` (righe 2688-2746)
- costanti/variabili (righe 2750-2750): `DHCP_TYPES`
- `parse_dhcp(p)` (righe 2753-2788)
- costanti/variabili (righe 2791-2792): `SNMP_PDUS`
- `parse_snmp(p)` (righe 2795-2811)
- `parse_nbns(p)` (righe 2814-2823) Nome NetBIOS del primo quesito (codifica 'first level').
- costanti/variabili (righe 2826-2832): `ICMP6_NAMES`, `ICMP_NAMES`
- `icmp_name(proto, t, c)` (righe 2835-2838)

### `anonymizer/pcap_analyzer.py` — PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

~331 righe · dipende da: `data_names`, `pcap_defs`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_report`, `pcap_run`

- costanti/variabili (righe 2842-2847): `_TEXT_SECRETS`
- **class `PcapFlow`** (righe 2851-2860) 
  - metodi: __init__
- costanti/variabili (righe 2863-2863): `SPECIAL_IPS`
- `is_special_ip(v)` (righe 2866-2873)
- `is_special_mac(v)` (righe 2876-2878)
- `is_safe_host(v)` (righe 2881-2883)
- **class `PcapAnalyzer`** (righe 2886-3185) Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
  - metodi: __init__, _anom, _flow, feed, _arp, _icmp, _tcp, _tcp_payload, _other, _unknown, _udp, _dns, finish

### `anonymizer/pcap_report.py` — PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

~588 righe · dipende da: `pcap_analyzer`, `pcap_dissect`, `pcap_protocols` · usato da: `batch`, `gui_pcap`, `pcap_run`

- costanti/variabili (righe 3190-3196): `SPECIAL_IGNORE`, `_CAT_FLAG`
- **class `Rep`** (righe 3199-3265) Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
  - metodi: __init__, t, nl, v, keep, ep, marks, text
- `_hb(n)` (righe 3268-3272)
- `_ts(t)` (righe 3275-3276)
- `emit_url(rep, url)` (righe 3279-3289)
- `emit_uri(rep, uri)` (righe 3292-3310)
- costanti/variabili (righe 3313-3316): `_KV_SECRET`, `_KV_USER`, `_PROTECT_HDR`
- `emit_text(rep, text, form=False)` (righe 3319-3337) Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
- costanti/variabili (righe 3340-3340): `_SECRET_HDR`
- `_short(s, n)` (righe 3343-3345)
- `_link_names(links)` (righe 3348-3351)
- costanti/variabili (righe 3354-3356): `COV_LABELS`
- `_cov(cfg, key, shown, total)` (righe 3359-3363) Registra quanto di una sezione e' finito nel report (shown) rispetto a quanto c'era (total).
- costanti/variabili (righe 3366-3368): `COV_LABELS_EN`
- `coverage_lines(cov, en=False)` (righe 3371-3375) [(etichetta, mostrati, totali, percentuale)] nell'ordine di COV_LABELS.
- `coverage_state(cov)` (righe 3378-3381) ('completa'|'parziale', [sezioni incomplete]): l'elenco pacchetti e' sempre un campione e non conta.
- `coverage_short(cov)` (righe 3384-3388)
- `_cap_note(rep, shown, total, what, key=None)` (righe 3391-3394)
- `render_report(an, cfg, path, ts=None)` (righe 3397-3813) Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale).

### `anonymizer/pcap_tshark.py` — PCAP: integrazione opzionale con tshark (Wireshark)

~85 righe · dipende da: `pcap_defs`, `textio` · usato da: `app_main`, `gui_batch`, `gui_pcap`, `pcap_run`

- `find_tshark(custom='')` (righe 3818-3828)
- `_tshark_cmd(exe, path, *args)` (righe 3831-3832)
- `_popen(cmd)` (righe 3835-3839)
- `_tshark_text(exe, path, args, cancel, timeout=600)` (righe 3842-3856) Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento.
- `run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 3859-3910) Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),

### `anonymizer/pcap_run.py` — PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

~99 righe · dipende da: `constants`, `pcap_analyzer`, `pcap_defs`, `pcap_reader`, `pcap_report`, `pcap_tshark`, `textio` · usato da: `app_main`, `batch`, `gui_pcap`

- costanti/variabili (righe 3915-3915): `PcapResult`
- `pcap_analyze(path, cfg, cancel=None, progress=None)` (righe 3918-3942)
- `pcap_engine_opts(cfg, profile_opts)` (righe 3945-3955) Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
- costanti/variabili (righe 3958-3958): `PcapLoaded`
- `pcap_key(path, cfg, tshark)` (righe 3961-3970) Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
- `pcap_load(path, cfg, cancel=None, progress=None, tshark=None)` (righe 3973-3985) Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola.
- `pcap_render(engine, loaded, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None)` (righe 3988-4019) Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
- `pcap_to_text(engine, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None, tsha…)` (righe 4022-4027) Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma).

### `anonymizer/batch.py` — Elaborazione di un'intera cartella: scansione, anonimizzazione file per file, stima dei tempi

~172 righe · dipende da: `constants`, `pcap_defs`, `pcap_report`, `pcap_run`, `textio` · usato da: `gui_batch`, `gui_pcap`

- costanti/variabili (righe 4029-4031): `BATCH_SUMMARY`, `BatchItem`, `PCAP_EXTS`
- `fmt_dur(sec)` (righe 4034-4039) Secondi -> 'm:ss' oppure 'h:mm:ss'.
- `fmt_size(n)` (righe 4042-4046)
- `_looks_binary(path)` (righe 4049-4057)
- `batch_scan(src, dst, recursive=True, exts='', include_pcap=True, cancel=None)` (righe 4060-4090) Elenca i file da elaborare. exts: estensioni separate da spazi/virgole (vuoto = tutti i file di testo).
- `batch_dest(item, dst)` (righe 4093-4095)
- **class `EtaMeter`** (righe 4098-4116) Velocita' media sugli ultimi secondi -> tempo residuo stimato.
  - metodi: __init__, update, snapshot
- `batch_run(engine, items, dst, opts, custom='', ignore='', reset=False, pcap_cfg=None, tshark=None…)` (righe 4119-4188) Anonimizza i file in dst mantenendo la struttura delle cartelle (mappatura condivisa tra tutti i file).
- `_rm(path)` (righe 4191-4195)
- `batch_summary_text(results, skipped_binary, elapsed, src, dst)` (righe 4198-4218) Riepilogo SENZA dati originali: solo nomi di file e conteggi per categoria.

### `anonymizer/gui_theme.py` — GUI: tema, stile ttk, barra a gradiente

~108 righe · dipende da: `compat`, `constants` · usato da: `gui_app`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`

- costanti/variabili (righe 4360-4360): `tkfont`
- `apply_theme(root)` (righe 4362-4449) Stile unico per tutta l'applicazione (ttk 'clam' ritoccato).
- `gradient_strip(parent, height=4, c1=None, c2=None)` (righe 4451-4469) Sottile barra sfumata indaco -> turchese.

### `anonymizer/gui_review.py` — GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

~324 righe · dipende da: `compat`, `constants`, `gui_theme`, `textio` · usato da: `gui_app`

- **class `ReviewWindow`** (righe 4473-4796) Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
  - metodi: __init__, _build, _pane, _yview, _xview, _wheel, load, _fill, _click, _popup, _add, _visible, select, _candidates, step, goto, find

### `anonymizer/gui_dialogs.py` — GUI: dialoghi di verifica finale e di import elenchi

~200 righe · dipende da: `compat`, `constants`, `gui_theme`, `terms` · usato da: `gui_app`

- **class `VerifyDialog`** (righe 4800-4892) Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun.
  - metodi: __init__, _sel, _add, _rerun, _proceed
- **class `ImportListDialog`** (righe 4895-5001) Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo.
  - metodi: __init__, _refill, _column, _terms, _update, _ok

### `anonymizer/gui_pcap.py` — GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

~570 righe · dipende da: `batch`, `compat`, `config`, `constants`, `gui_theme`, `pcap_defs`, `pcap_report`, `pcap_run`, `pcap_tshark`, `terms`, `textio` · usato da: `gui_app`

- **class `PcapWindow`** (righe 5005-5574) Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato.
  - metodi: __init__, _prof_data, _pcfg, _store, _params, _on_profile, refresh_profiles, _load_profile, _build_rules, _build_lists, _focus_sync, _set_list, _list_edited, _schedule, _show_cov, _yview, _wheel, _word_at, _popup, _add, _click, _cfg, _push, _auto, _small, _ts_changed, browse_ts, detect_ts, open_pcap, regenerate, _done_task, _done, _highlight, _text, copy, save, verify

### `anonymizer/gui_batch.py` — GUI: finestra «Cartella» (anonimizza tutti i file di una directory con barra e stima dei tempi)

~525 righe · dipende da: `batch`, `compat`, `config`, `constants`, `gui_theme`, `pcap_defs`, `pcap_tshark`, `textio` · usato da: `gui_app`

- **class `BatchWindow`** (righe 5576-6100) 
  - metodi: __init__, _pdata, _store, _on_profile, _build_rules_tab, _opt_changed, _build_words_tab, _list_key, _list_edited, _build_pcap_tab, _open_pcap_win, _pcap_changed, _load_profile, pick_src, pick_dst, _focus_sync, _rescan_later, _scan, _params, start, cancel, _poll, _show_detail, nfiles, _finish, open_out, _close

### `anonymizer/gui_app.py` — GUI: finestra principale (classe App)

~1,327 righe · dipende da: `compat`, `config`, `constants`, `engine`, `gui_batch`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `patterns`, `pcap_defs`, `session`, `terms`, `textio` · usato da: `app_main`

- **class `App`** (righe 6105-7431) 
  - metodi: __init__, _mono, _text, _build, _build_number_options, _int, num_opts, apply_num_config, _item_at, _ctx_value, _show_ctx, _popup, _popup_out, _ctx_add, add_to_list, _commit_lists, import_list, _tag_offsets, mark, unmark, _set_all, _defaults, current_settings, load_settings, config_dict, _write_config, _init_profiles, _refresh_profiles, _is_dirty, _update_dirty_label, _poll_dirty, _confirm_leave, _activate, on_profile_selected, save_profile, _ask_name, new_profile, rename_profile, delete_profile, discard_changes …

### `anonymizer/app_main.py` — Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

~83 righe · dipende da: `compat`, `config`, `engine`, `gui_app`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `textio` · usato da: —

- `main()` (righe 7435-7515)

---

## Note di progetto

(PROJECT_NOTES.md non trovato)
