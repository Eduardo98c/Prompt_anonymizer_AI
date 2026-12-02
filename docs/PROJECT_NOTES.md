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
