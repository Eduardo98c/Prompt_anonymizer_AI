# Banco di prova PCAP (audit)

Serve a misurare **quanto il report PCAP anonimizza davvero** e **quante informazioni utili all'IA conserva**,
usando tshark come riferimento indipendente. Va rilanciato dopo ogni modifica al codice PCAP.

## Uso rapido

```bash
python tools/corpus_gen.py tests_data/corpus            # (ri)genera il corpus sintetico + planted.json
python tools/pcap_audit.py tests_data/corpus/*.pcap \
       --planted tests_data/corpus/planted.json \
       --details compact,normal,full,max --engines internal,tshark --fail-on-leak
python tools/pcap_audit.py tuo.pcap --show              # una tua cattura; scrive /tmp/audit_<file>_<motore>_<livello>.txt
```
Richiede `scapy` solo per `corpus_gen.py` (`pip install scapy`) e `tshark` per l'audit.
`--module percorso/prompt_anonymizer.py` per scegliere il sorgente (di default usa `tools/prompt_anonymizer.py`).
`--fail-on-leak` esce con codice 1 se resta anche un solo dato sensibile (utile come test di regressione).

## Cosa misura

| Metrica | Significato |
|---|---|
| **LEAK** | valori sensibili presenti nel report anonimizzato: indirizzi, nomi host, credenziali, contenuti (da tshark sulla cattura ORIGINALE) + quelli "piantati" nel corpus (`planted.json`). Deve essere 0. |
| **info tecniche conservate** | percentuale di valori tecnici (porte, metodi/codici HTTP, query type e rcode DNS, versioni/cifrari TLS, flag, ICMP, DHCP...) ancora leggibili nel report. |
| **sostituzioni inattese** | valori sostituiti che non erano né sensibili né attesi: candidati a *perdita di informazione* (sovra-anonimizzazione). |
| **problemi (expert tshark)** | avvisi `tshark -z expert` (retransmission, RST, zero window, dup-ACK...) che il report menziona. |
| **sottoreti /24 /16** | coppie di IP originali nella stessa sottorete che restano nella stessa sottorete dopo la sostituzione. |
| **privato→privato** | un IP privato resta privato (e uno pubblico resta pubblico). |
| **iniettiva** | due originali diversi non diventano mai lo stesso falso. |
| **protocolli non nominati** | protocolli visti da tshark e mai citati nel report. |

## Il corpus (`tools/corpus_gen.py`)
Catture sintetiche (scapy) con segreti noti: `web` (HTTP/DNS/cookie/Basic/Bearer/form/JSON), `mail` (SMTP/POP3/IMAP),
`ftp_telnet_ssh`, `datagrams` (DHCP, ARP, ICMP, SNMP, NTP, syslog, NetBIOS, mDNS, LLMNR, SSDP, SIP, IPv6, VLAN),
`tls` (ClientHello con SNI), `problems` (retransmission, dup-ACK, zero window, RST, port scan, NXDOMAIN, TLS alert),
`enterprise` (LDAP, MQTT, Redis, PostgreSQL, MySQL: protocolli che il lettore interno non decodifica), `mixed_small`, `all`.

## Risultati con il corpus completo (media sui file)

| motore | dettaglio | info tecniche conservate | leak |
|---|---|---|---|
| internal | compact / normal / full / max | 89% / 95% / 100% / 100% | 0 |
| tshark (Wireshark + interno) | compact / normal / full / max | 94% / 97% / 97% / 98% | 0 |

Il motore `tshark` aggiunge le righe di QUALSIASI dissettore (LDAP, MQTT, MySQL...) e il riepilogo *expert*; il motore
interno è autonomo e aggiunge flussi, statistiche e dettagli TLS/HTTP che anche tshark non riassume.

## Difetti trovati e corretti con questo banco di prova
- Password/utenti in POP3, IMAP (credenziali tra virgolette), FTP, Telnet (prompt `login:`/`Password:`), syslog, SIP,
  SMTP `EHLO`: ora marcati; ogni host/utente/segreto/IP riconosciuto viene sostituito **ovunque** compaia (`learned_pass`).
- Righe tshark: indirizzi IPv6/MAC non marcati; campi sensibili di altri dissettori (Kerberos, NTLM, LDAP, MQTT, MySQL...)
  ora estratti e nascosti; `AUTH/PASS <x>` (es. Redis) nascosto.
- Anteprime di contenuti sconosciuti: ora le stringhe non note sono nascoste (restano le parole "di protocollo").
- Sovra-anonimizzazione: `User-Agent` letto come "utente", `WWW-Authenticate: Basic` storpiato, numeri di sequenza TCP
  letti come telefoni, `Via: SIP/2.0/UDP`, risposta FTP `230 Login ok`, parametri URL tecnici (`lang=it`, `next=/home`).
- Nomi in file/percorsi (`fattura_Mario_Rossi.pdf`, `mario.rossi`) riconosciuti dal motore.
- Mancava il rilevamento di *duplicate ACK*, *zero window*, *host sweep*, *port scan con porte chiuse*.
- TLS: elenco cifrari offerti e JA3 (da livello full), nomi dei cifrari.
- La lista «Valori da NON toccare MAI» ora vale anche per i valori marcati dal report PCAP.

## Limiti noti
- L'audit misura valori noti (campi tshark + corpus): non può provare l'assenza di dati sensibili in payload cifrati/ignoti.
- I falsi IP sono scelti a caso: raramente un falso può coincidere con un IP reale della stessa cattura (innocuo, ma l'audit lo segnala).
- Il corpus è sintetico: conviene lanciare l'audit anche su catture reali (`--show` per leggere i report).
