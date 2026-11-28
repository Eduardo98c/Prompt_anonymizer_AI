# Prompt Anonymizer — struttura del progetto

> README **generato automaticamente** da `split_project.py` — non modificarlo a mano.
> Sorgente: `prompt_anonymizer.py` (6,670 righe, sha256 `737f3d903028`) · generato il 2026-11-28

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
│   ├── gui_theme.py
│   ├── gui_review.py
│   ├── gui_dialogs.py
│   ├── gui_pcap.py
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
- **Livello 5**: `gui_pcap`
- **Livello 6**: `gui_app`
- **Livello 7**: `app_main`

## Moduli

### `anonymizer/compat.py` — Import opzionali (Tkinter) con fallback: senza Tk il motore resta usabile da riga di comando

~6 righe · dipende da: — · usato da: `app_main`, `gui_app`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`

- costanti/variabili (righe 59-64): `ScrolledText`, `filedialog`, `messagebox`, `simpledialog`, `tk`, `ttk`

### `anonymizer/data_names.py` — Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

~70 righe · dipende da: — · usato da: `engine`, `faker`, `pcap_analyzer`, `terms`

- costanti/variabili (righe 70-145): `CODE_ALLOW`, `FAKE_CITIES`, `FAKE_FIRST`, `FAKE_LAST`, `FAKE_STREETS`, `FIRST_NAMES`, `LAST_NAMES`, `PARTICLES`, `SAFE_HOSTS`, `SAFE_USERS`, `STOP`, `TOKEN_PREFIXES`, `_FIRST`, `_LAST`, `_STOP`

### `anonymizer/checks.py` — Validatori matematici: Luhn, IBAN, codice fiscale, entropia di Shannon

~36 righe · dipende da: — · usato da: `engine`, `faker`

- `shannon(s)` (righe 152-154)
- `luhn_ok(digits)` (righe 157-166)
- `luhn_check_digit(payload)` (righe 169-178)
- `_iban_num(s)` (righe 181-182)
- `iban_ok(s)` (righe 185-187)
- costanti/variabili (righe 190-191): `_CF_ODD`
- `cf_check(s15)` (righe 194-199)

### `anonymizer/constants.py` — Costanti condivise: gruppi/colori, tema GUI, elenco opzioni, priorita', tuple di risultato, DEFAULT_OPTS

~64 righe · dipende da: — · usato da: `config`, `engine`, `gui_app`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `pcap_defs`, `pcap_run`, `textio`

- costanti/variabili (righe 206-2092): `DATE_NUM_KEYS`, `DEFAULT_OPTS`, `Finding`, `GROUP`, `GROUP_COLOR`, `GROUP_LABEL`, `Item`, `Match`, `OPTIONS`, `P`, `Result`, `THEME`

### `anonymizer/patterns.py` — Espressioni regolari dei rilevatori (email, IP, MAC, date, token, SQL, numeri...)

~139 righe · dipende da: — · usato da: `config`, `engine`, `faker`, `gui_app`, `terms`

- costanti/variabili (righe 282-435): `DEFAULT_NUM`, `MONTHS`, `MONTH_LOOKUP`, `NUM_DECIMALS`, `NUM_MODES`, `RE_ADDRESS`, `RE_BEARER`, `RE_CAPSEQ`, `RE_CARD`, `RE_CF`, `RE_CLI`, `RE_CODE1`, `RE_CODE2`, `RE_CONN`, `RE_D_COMPACT`, `RE_D_DMY`, `RE_D_EPOCH`, `RE_D_ISO`, `RE_D_TEXT`, `RE_EMAIL`, `RE_ENTROPY`, `RE_HASH`, `RE_HOST`, `RE_IBAN`, `RE_IKV`, `RE_INSERT`, `RE_IPMASK`, `RE_IPV4`, `RE_IPV6`, `RE_LKV` …

### `anonymizer/faker.py` — Generatore coerente di dati falsi/segnaposto (classe Faker) e categorie di chiavi sensibili

~585 righe · dipende da: `checks`, `data_names`, `patterns`, `textio` · usato da: `engine`

- costanti/variabili (righe 438-467): `KEY_CATS`, `NON_PERSON`, `PLACEHOLDER`
- `key_category(key)` (righe 471-485)
- `person_shape(v)` (righe 488-490)
- costanti/variabili (righe 496-506): `LOWER_KEY`, `PH_LABEL`
- **class `Faker`** (righe 509-1037) 
  - metodi: __init__, set_text, _unique, _rand_like, fake_like, _ph, _name_token, _tokens, fake, export_state, import_state, restore, _fake_num, _shift_year, _fake_time, _fake_numdate, _fake_textdate, _fake_date, _fake_ip_parts, _pick_octet, _gen

### `anonymizer/textio.py` — Lettura/scrittura testo a blocchi per file grandi, indici delle modifiche, limiti di dimensione

~236 righe · dipende da: `constants` · usato da: `app_main`, `engine`, `faker`, `gui_app`, `gui_pcap`, `gui_review`, `pcap_run`, `pcap_tshark`, `terms`

- costanti/variabili (righe 1047-1052): `CHUNK_CHARS`, `LARGE_TEXT`, `LIGHT_TEXT`, `MAP_VIEW_MAX`, `MAX_CHUNK_CHARS`, `PREVIEW_CHARS`
- **class `Cancelled`** (righe 1055-1056) 
- `text_blocks(text, size=CHUNK_CHARS)` (righe 1153-1156)
- `open_text_source(path, size=CHUNK_CHARS)` (righe 1159-1190) Apre un file di testo e restituisce (blocchi, codifica, bom, errori).
- `chunk_stream(blocks, size=CHUNK_CHARS)` (righe 1193-1219) Ricompone i blocchi in pezzi che finiscono a fine riga (meglio a fine istruzione SQL
- costanti/variabili (righe 1221-1221): `GROUP_KEYS`
- `line_starts(s)` (righe 1224-1231) Offset di inizio di ogni riga (righe separate da \n).
- **class `ChangeIndex`** (righe 1234-1314) Indice compatto di tutte le sostituzioni fatte in un'elaborazione a blocchi:
  - metodi: __init__, __len__, add_chunk, out_line_for, in_line_for, range_in, range_out, _find, find_in, find_out
- **class `TextLines`** (righe 1317-1327) Righe di un testo in memoria (stessa interfaccia di FileLines).
  - metodi: __init__, lines
- **class `FileLines`** (righe 1330-1377) Lettura a pagine di un file UTF-8 con indice sparso (un offset ogni STEP righe).
  - metodi: __init__, lines
- `find_line(src, needle, start, stop=None, step=2000, tick=None)` (righe 1380-1394) Cerca needle (senza distinzione maiuscole) a partire dalla riga start. -> (riga, col) | None
- costanti/variabili (righe 1397-1397): `_TERM_CACHE`

### `anonymizer/session.py` — Salvataggio/caricamento (con password opzionale) della mappatura originale->falso

~75 righe · dipende da: — · usato da: `gui_app`

- costanti/variabili (righe 1063-1064): `KDF_ITER`, `SESSION_FORMAT`
- **class `SessionError`** (righe 1067-1068) 
- `_keystream_xor(key, nonce, data)` (righe 1071-1078) Cifratura a flusso: keystream = HMAC-SHA256(chiave, nonce || contatore).
- `_derive(password, salt, iters)` (righe 1081-1083)
- `session_dumps(state, password=None)` (righe 1086-1102) Stato del Faker -> testo JSON (cifrato se password non vuota).
- `session_is_encrypted(text)` (righe 1105-1110)
- `session_loads(text, password=None)` (righe 1113-1149) Testo JSON -> stato del Faker. Accetta anche la vecchia esportazione [{tipo,originale,falso}].

### `anonymizer/terms.py` — Termini personalizzati (word:/name:/regex:), import da CSV/TXT, unione di liste

~102 righe · dipende da: `data_names`, `patterns`, `textio` · usato da: `engine`, `gui_app`, `gui_dialogs`, `gui_pcap`

- `term_patterns(terms, whole=False, batch=500)` (righe 1401-1422) Regex compilate (in gruppi) per una lista di termini letterali, senza distinzione
- `read_text_guess(path, limit=64000000)` (righe 1428-1439) Legge un file di testo indovinando la codifica (UTF-8/UTF-16 con BOM, altrimenti cp1252).
- `parse_table(text)` (righe 1442-1462) Testo CSV/TSV/TXT -> lista di righe (liste di celle). Separatore indovinato;
- costanti/variabili (righe 1465-1466): `NAME_COLUMN_HINTS`
- `guess_header(rows)` (righe 1469-1473) True se la prima riga sembra un'intestazione (celle testuali, nessuna cifra).
- `guess_column(rows, header)` (righe 1476-1481)
- `extract_terms(rows, column=None, header=False, split_words=False, min_len=3)` (righe 1484-1498) column=None -> tutte le colonne. Restituisce i termini unici (ordine di apparizione).
- `format_terms(terms, mode='word')` (righe 1501-1504) mode: 'word' (parola intera), 'name' (come nome di persona), 'plain' (testo semplice).
- `merge_lines(existing, new_lines)` (righe 1507-1521) Aggiunge new_lines al testo di una lista (una voce per riga) senza duplicati.

### `anonymizer/engine.py` — Motore di anonimizzazione (classe Anonymizer): rilevamento, sostituzione, ripristino, verifica

~564 righe · dipende da: `checks`, `constants`, `data_names`, `faker`, `patterns`, `terms`, `textio` · usato da: `app_main`, `gui_app`

- **class `Anonymizer`** (righe 1525-2088) 
  - metodi: __init__, reset, load_state, _load_spacy, _detect, _detect_dates, _detect_numbers, _detect_kv, _detect_inserts, _detect_names, run, restore, process, _is_known_fake, verify

### `anonymizer/config.py` — Configurazione persistente e profili di regole (config_path, load/save, normalizzazione)

~133 righe · dipende da: `constants`, `patterns`, `pcap_defs` · usato da: `app_main`, `gui_app`, `gui_pcap`

- `config_path()` (righe 2099-2112) File di configurazione nella stessa cartella del programma.
- `save_config(data, path=None)` (righe 2115-2119)
- costanti/variabili (righe 2124-2125): `DEFAULT_PROFILE_NAME`, `MAX_PROFILE_NAME`
- `make_profile(enabled=None, num=None, custom='', ignore='')` (righe 3951-3955) enabled=None -> spunte di default; altrimenti sono attive solo le chiavi elencate.
- costanti/variabili (righe 3959-3969): `PRESET_PROFILES`
- `clean_name(name)` (righe 3972-3973)
- `unique_name(base, existing)` (righe 3976-3983)
- `sanitize_profile(d)` (righe 3986-4017) Profilo completo e valido a partire da un dict qualsiasi (chiavi mancanti -> default).
- `normalize_config(d)` (righe 4020-4049) Porta qualsiasi formato al v2 (con profili): file piatto delle versioni precedenti,
- `default_config()` (righe 4052-4055)
- `get_profile(cfg, name=None)` (righe 4058-4070) Profilo per nome (senza badare alle maiuscole) o quello attivo; None se non esiste.
- `load_config(path=None)` (righe 4073-4079) Configurazione in formato v2, oppure {} se il file manca o non e' valido.

### `anonymizer/pcap_defs.py` — PCAP: errori, impostazioni di default, scelte e livelli di dettaglio, sanificazione

~59 righe · dipende da: `constants` · usato da: `app_main`, `config`, `gui_app`, `gui_pcap`, `pcap_analyzer`, `pcap_reader`, `pcap_run`, `pcap_tshark`

- **class `PcapError`** (righe 2132-2133) 
- costanti/variabili (righe 2136-2173): `PCAP_AUTO_PKTS`, `PCAP_CHOICES`, `PCAP_COVERED`, `PCAP_DEFAULTS`, `PCAP_DETAIL`, `PCAP_FIELD_LABELS`, `PCAP_RISKY`
- `sanitize_pcap(d)` (righe 2176-2191)
- `pcap_rules(cfg, profile_opts)` (righe 2194-2198) Valore effettivo di tutte le regole del testo per il report: scelta PCAP > profilo (le «rischiose» spente).

### `anonymizer/pcap_reader.py` — PCAP: lettore in streaming di pcap e pcapng

~78 righe · dipende da: `pcap_defs` · usato da: `pcap_run`

- `iter_pcap(path)` (righe 2203-2237) Legge pcap e pcapng in streaming. Restituisce (ts, linktype, dati, lunghezza_originale, posizione_file).
- `_iter_pcapng(f)` (righe 2240-2282)

### `anonymizer/pcap_dissect.py` — PCAP: dissezione L2-L4 (Ethernet, VLAN, IPv4/6, TCP, UDP, ICMP), entropia, stringhe leggibili

~166 righe · dipende da: — · usato da: `pcap_analyzer`, `pcap_protocols`, `pcap_report`

- costanti/variabili (righe 2287-2299): `IP_PROTOS`, `PORT_NAMES`, `TCP_FLAG_NAMES`, `TEXT_PORTS`
- `_ip4(b)` (righe 2302-2303)
- `_ip6(b)` (righe 2306-2307)
- `tcp_flags_text(fl)` (righe 2310-2311)
- `dissect(link, data)` (righe 2314-2380) Decodifica L2-L4. Restituisce un dict (chiavi: len, proto, src, dst, sport, dport, flags, seq, ack,
- `_dissect_ipv4(pk, data, off, n)` (righe 2383-2397)
- `_dissect_ipv6(pk, data, off, n)` (righe 2400-2424)
- `_dissect_l4(pk, proto, l4)` (righe 2427-2440)
- `printable_ratio(b)` (righe 2444-2448)
- `entropy(b)` (righe 2451-2457)
- costanti/variabili (righe 2460-2461): `_RE_ASCII_RUN`, `_RE_U16_RUN`
- `ascii_runs(b, limit=160)` (righe 2464-2475) Sequenze di caratteri leggibili (ASCII e UTF-16LE) in un blocco binario.

### `anonymizer/pcap_protocols.py` — PCAP: parser applicativi (DNS, HTTP, TLS, DHCP, SNMP, NBNS, ICMP)

~309 righe · dipende da: `pcap_dissect` · usato da: `pcap_analyzer`, `pcap_report`

- costanti/variabili (righe 2480-2482): `DNS_RCODES`, `DNS_TYPES`
- `_dns_name(d, pos)` (righe 2485-2504)
- `parse_dns(d)` (righe 2507-2545) -> dict(id, qr, rcode, qd=[(nome, tipo)], an=[(nome, tipo, kind, valore)]) oppure None.
- `_txt_idx(rd)` (righe 2548-2553)
- `arpa_to_ip(name)` (righe 2556-2571) 4.3.2.1.in-addr.arpa -> 1.2.3.4 ; ...ip6.arpa -> IPv6. None se non e' un nome inverso.
- costanti/variabili (righe 2575-2575): `HTTP_METHODS`
- `parse_http(p)` (righe 2578-2597) -> dict(kind, line=(a,b,c), hdrs=[(nome,valore)], body=bytes) oppure None.
- costanti/variabili (righe 2601-2616): `TLS_ALERTS`, `TLS_CIPHERS`, `TLS_VERSIONS`
- `looks_like_tls(p)` (righe 2619-2622)
- `_is_grease(v)` (righe 2625-2626)
- `_der_strings(der, oid)` (righe 2629-2640) Valori stringa che seguono un OID (es. CN = 55 04 03) in un certificato DER, in ordine.
- `_der_san(der)` (righe 2643-2658)
- `parse_tls(p, tls)` (righe 2661-2678) Aggiorna il dict tls con quanto si riesce a leggere dai record in p. Restituisce True se ha trovato TLS.
- `_tls_handshake(rec, tls)` (righe 2681-2739)
- costanti/variabili (righe 2743-2743): `DHCP_TYPES`
- `parse_dhcp(p)` (righe 2746-2781)
- costanti/variabili (righe 2784-2785): `SNMP_PDUS`
- `parse_snmp(p)` (righe 2788-2804)
- `parse_nbns(p)` (righe 2807-2816) Nome NetBIOS del primo quesito (codifica 'first level').
- costanti/variabili (righe 2819-2825): `ICMP6_NAMES`, `ICMP_NAMES`
- `icmp_name(proto, t, c)` (righe 2828-2831)

### `anonymizer/pcap_analyzer.py` — PCAP: tracciamento dei flussi, eventi applicativi e anomalie (PcapAnalyzer)

~331 righe · dipende da: `data_names`, `pcap_defs`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_report`, `pcap_run`

- costanti/variabili (righe 2835-2840): `_TEXT_SECRETS`
- **class `PcapFlow`** (righe 2844-2853) 
  - metodi: __init__
- costanti/variabili (righe 2856-2856): `SPECIAL_IPS`
- `is_special_ip(v)` (righe 2859-2866)
- `is_special_mac(v)` (righe 2869-2871)
- `is_safe_host(v)` (righe 2874-2876)
- **class `PcapAnalyzer`** (righe 2879-3178) Legge i pacchetti uno alla volta e accumula flussi, eventi applicativi e anomalie
  - metodi: __init__, _anom, _flow, feed, _arp, _icmp, _tcp, _tcp_payload, _other, _unknown, _udp, _dns, finish

### `anonymizer/pcap_report.py` — PCAP: costruzione del report testuale con span tipizzati (Rep, render_report)

~535 righe · dipende da: `pcap_analyzer`, `pcap_dissect`, `pcap_protocols` · usato da: `pcap_run`

- costanti/variabili (righe 3183-3189): `SPECIAL_IGNORE`, `_CAT_FLAG`
- **class `Rep`** (righe 3192-3258) Costruisce un pezzo di report registrando dove stanno i valori sensibili (e di che tipo):
  - metodi: __init__, t, nl, v, keep, ep, marks, text
- `_hb(n)` (righe 3261-3265)
- `_ts(t)` (righe 3268-3269)
- `emit_url(rep, url)` (righe 3272-3282)
- `emit_uri(rep, uri)` (righe 3285-3303)
- costanti/variabili (righe 3306-3309): `_KV_SECRET`, `_KV_USER`, `_PROTECT_HDR`
- `emit_text(rep, text, form=False)` (righe 3312-3330) Testo libero (corpo HTTP, payload leggibili): i valori di password/token/utente sono marcati con
- costanti/variabili (righe 3333-3333): `_SECRET_HDR`
- `_short(s, n)` (righe 3336-3338)
- `_link_names(links)` (righe 3341-3344)
- `_cap_note(rep, shown, total, what)` (righe 3347-3349)
- `render_report(an, cfg, path, ts=None)` (righe 3352-3741) Elenco di Rep (una per sezione). ts: risultati di tshark (opzionale).

### `anonymizer/pcap_tshark.py` — PCAP: integrazione opzionale con tshark (Wireshark)

~85 righe · dipende da: `pcap_defs`, `textio` · usato da: `app_main`, `gui_pcap`, `pcap_run`

- `find_tshark(custom='')` (righe 3746-3756)
- `_tshark_cmd(exe, path, *args)` (righe 3759-3760)
- `_popen(cmd)` (righe 3763-3767)
- `_tshark_text(exe, path, args, cancel, timeout=600)` (righe 3770-3784) Esegue tshark e restituisce lo stdout (testo); rispetta l'annullamento.
- `run_tshark(exe, path, total, cfg, cancel=None, progress=None, notes=None)` (righe 3787-3838) Righe dei pacchetti scelte con le colonne di Wireshark (Protocol/Info di QUALSIASI dissettore),

### `anonymizer/pcap_run.py` — PCAP: orchestrazione (lettura, cache, rendering + anonimizzazione del report)

~91 righe · dipende da: `constants`, `pcap_analyzer`, `pcap_defs`, `pcap_reader`, `pcap_report`, `pcap_tshark`, `textio` · usato da: `app_main`, `gui_pcap`

- costanti/variabili (righe 3843-3843): `PcapResult`
- `pcap_analyze(path, cfg, cancel=None, progress=None)` (righe 3846-3862)
- `pcap_engine_opts(cfg, profile_opts)` (righe 3865-3875) Opzioni del motore per il testo del report: regole del profilo + scelte della scheda «Regole»;
- costanti/variabili (righe 3878-3878): `PcapLoaded`
- `pcap_key(path, cfg, tshark)` (righe 3881-3890) Cosa, della lettura del file, dipende dalle impostazioni: cambiandole serve rileggere il pcap;
- `pcap_load(path, cfg, cancel=None, progress=None, tshark=None)` (righe 3893-3905) Legge il pcap (e, se c'e', interroga tshark): fase lenta, da fare una volta sola.
- `pcap_render(engine, loaded, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None)` (righe 3908-3939) Dati gia' letti -> report originale + anonimizzato (veloce). Le sostituzioni hanno posizioni
- `pcap_to_text(engine, path, cfg, profile_opts, custom='', ignore='', cancel=None, progress=None, tsha…)` (righe 3942-3947) Pcap/pcapng -> report testuale gia' anonimizzato (mappatura condivisa con il resto del programma).

### `anonymizer/gui_theme.py` — GUI: tema, stile ttk, barra a gradiente

~108 righe · dipende da: `compat`, `constants` · usato da: `gui_app`, `gui_dialogs`, `gui_pcap`, `gui_review`

- costanti/variabili (righe 4087-4087): `tkfont`
- `apply_theme(root)` (righe 4089-4176) Stile unico per tutta l'applicazione (ttk 'clam' ritoccato).
- `gradient_strip(parent, height=4, c1=None, c2=None)` (righe 4178-4196) Sottile barra sfumata indaco -> turchese.

### `anonymizer/gui_review.py` — GUI: finestra di revisione prima/dopo per file grandi (ReviewWindow)

~324 righe · dipende da: `compat`, `constants`, `gui_theme`, `textio` · usato da: `gui_app`

- **class `ReviewWindow`** (righe 4200-4523) Revisione prima/dopo a pagine: originale e anonimizzato affiancati, con tutte le
  - metodi: __init__, _build, _pane, _yview, _xview, _wheel, load, _fill, _click, _popup, _add, _visible, select, _candidates, step, goto, find

### `anonymizer/gui_dialogs.py` — GUI: dialoghi di verifica finale e di import elenchi

~200 righe · dipende da: `compat`, `constants`, `gui_theme`, `terms` · usato da: `gui_app`

- **class `VerifyDialog`** (righe 4527-4619) Elenco dei dati sospetti rimasti nel risultato. result: proceed | cancel | rerun.
  - metodi: __init__, _sel, _add, _rerun, _proceed
- **class `ImportListDialog`** (righe 4622-4728) Anteprima e opzioni per importare un elenco (CSV/TXT) nei termini del profilo.
  - metodi: __init__, _refill, _column, _terms, _update, _ok

### `anonymizer/gui_pcap.py` — GUI: finestra PCAP (originale/anonimizzato affiancati, profilo, regole, liste)

~533 righe · dipende da: `compat`, `config`, `constants`, `gui_theme`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `terms`, `textio` · usato da: `gui_app`

- **class `PcapWindow`** (righe 4732-5264) Sezione PCAP: campi propri; il risultato e' un report testuale gia' anonimizzato.
  - metodi: __init__, _prof_data, _pcfg, _store, _params, _on_profile, refresh_profiles, _load_profile, _build_rules, _build_lists, _focus_sync, _set_list, _list_edited, _schedule, _yview, _wheel, _word_at, _popup, _add, _click, _cfg, _push, _auto, _small, _ts_changed, browse_ts, detect_ts, open_pcap, regenerate, _done_task, _done, _highlight, _text, copy, save, verify

### `anonymizer/gui_app.py` — GUI: finestra principale (classe App)

~1,314 righe · dipende da: `compat`, `config`, `constants`, `engine`, `gui_dialogs`, `gui_pcap`, `gui_review`, `gui_theme`, `patterns`, `pcap_defs`, `session`, `terms`, `textio` · usato da: `app_main`

- **class `App`** (righe 5268-6581) 
  - metodi: __init__, _mono, _text, _build, _build_number_options, _int, num_opts, apply_num_config, _item_at, _ctx_value, _show_ctx, _popup, _popup_out, _ctx_add, add_to_list, _commit_lists, import_list, _tag_offsets, mark, unmark, _set_all, _defaults, current_settings, load_settings, config_dict, _write_config, _init_profiles, _refresh_profiles, _is_dirty, _update_dirty_label, _poll_dirty, _confirm_leave, _activate, on_profile_selected, save_profile, _ask_name, new_profile, rename_profile, delete_profile, discard_changes …

### `anonymizer/app_main.py` — Punto d'ingresso: riga di comando (--cli, --pcap) e avvio della GUI

~83 righe · dipende da: `compat`, `config`, `engine`, `gui_app`, `pcap_defs`, `pcap_run`, `pcap_tshark`, `textio` · usato da: —

- `main()` (righe 6585-6665)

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
