# -*- coding: utf-8 -*-
"""Dizionari statici: nomi/cognomi, liste di valori sicuri, dati per generare i falsi

AUTO-GENERATO da split_project.py a partire da prompt_anonymizer.py: NON modificare qui.
Modifica il file unico e rigenera con:  python split_project.py"""


# ----------------------------------------------------------------------------
# Dizionari
# ----------------------------------------------------------------------------
_FIRST = """Marco Mario Luca Giuseppe Giovanni Antonio Francesco Andrea Alessandro Luigi Paolo
Stefano Roberto Davide Matteo Simone Federico Lorenzo Riccardo Fabio Massimo Claudio Daniele
Michele Salvatore Vincenzo Angelo Carlo Enrico Gabriele Giorgio Pietro Alberto Fabrizio
Emanuele Nicola Franco Sergio Mauro Marcello Gianluca Domenico Tommaso Edoardo Giacomo
Filippo Leonardo Manuel Diego Valerio Cristian Christian Maurizio Raffaele Gianni Renato
Bruno Ugo Dario Samuele Alessio Mattia Nicolò Pasquale Rocco Silvio Walter Giulio Cesare
Marta Maria Anna Giulia Francesca Chiara Sara Laura Valentina Elena Martina Alessia
Federica Silvia Paola Roberta Elisa Simona Barbara Monica Daniela Cristina Claudia Stefania
Michela Serena Alessandra Giorgia Elisabetta Veronica Ilaria Eleonora Angela Lucia
Giovanna Teresa Patrizia Antonella Raffaella Manuela Cinzia Irene Beatrice Sofia
Alice Ginevra Greta Emma Giada Noemi Caterina Carla Katia Debora Tiziana Sabrina
Loredana Nadia Rita Gabriella Luisa Margherita Gianna Lorena Ornella
John James Robert Michael William David Richard Joseph Thomas Charles Daniel Matthew
Anthony Mark Paul Steven Andrew Kevin Brian George Edward Peter Jack Mary Patricia
Jennifer Linda Elizabeth Susan Jessica Sarah Karen Emily Hannah Olivia Sophie Pierre
Jean Hans Carlos Juan Jose Miguel Pedro Ana Anne Marie Jacques Michel Klaus Stefan""".split()


_LAST = """Rossi Russo Ferrari Esposito Bianchi Romano Colombo Ricci Marino Greco Bruno Gallo
Conti Mancini Giordano Rizzo Lombardi Moretti Barbieri Fontana Santoro Mariani Rinaldi
Caruso Ferrara Galli Martini Leone Longo Gentile Martinelli Vitale Lombardo Serra Coppola
D'Angelo Marchetti Parisi Ferraro Ferri Fabbri Bianco Marini Grasso Valentini Messina
Sala Gatti Pellegrini Palumbo Sanna Farina Rizzi Monti Cattaneo Morelli Amato Silvestri
Mazza Testa Grassi Pellegrino Carbone Giuliani Benedetti Barone Rossetti Caputo Montanari
Guerra Palmieri Bernardi Martino Maggi Rota Basile Piras Deluca Desantis Deangelis
Smith Johnson Williams Brown Jones Garcia Miller Davis Müller Schmidt Schneider Dubois
Martin Bernard Lopez Gonzalez Fernandez Taylor Anderson Wilson Moore Clark Walker""".split()


FIRST_NAMES = {n.title() for n in _FIRST}


LAST_NAMES = {n.title() for n in _LAST}


PARTICLES = {"de", "di", "del", "della", "dei", "degli", "dell", "da", "dal", "van", "von",
             "la", "lo", "le", "d"}


_STOP = """gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre
dicembre lunedì martedì mercoledì giovedì venerdì sabato domenica january february march
april may june july august september october november december monday tuesday wednesday
thursday friday saturday sunday via viale piazza piazzale corso largo vicolo strada hotel
srl spa sas snc ltd inc gmbh llc select insert update delete from where table create alter
drop order group values into join left right inner outer having limit offset true false none
null string int integer class def import return public private static void name user admin
test data the and for not per con che come dove quando il gli un una nel nella sul sulla
ciao grazie buongiorno salve cordiali saluti please hello dear hi si no ok sql python java
json xml html http https mysql postgres oracle windows linux ubuntu docker error warning
info debug cliente utente nome cognome email password telefono indirizzo codice fiscale
database server host port token key secret id""".split()


STOP = {w.title() for w in _STOP}


FAKE_FIRST = """Elio Nora Ruben Alma Ivo Dora Livio Mirella Teodoro Lidia Orazio Bianca Gaspare
Fiamma Osvaldo Delia Ettore Vera Corrado Ornella Tullio Selene Amedeo Gilda Ignazio Perla
Aldo Ines Romeo Clelia Ottavio Berta Fausto Rina Lando Egle Nestore Marzia Ilario Sabina
Amos Elsa Nilo Tea Vito Lara Oreste Dalia Ciro Fedora""".split()


FAKE_LAST = """Verdelli Tarantola Ghiberti Sorrentini Bellandi Corvetto Pagliaro Mazzantini
Fornaciari Lucarelli Scarpellini Ventresca Occhipinti Tamburini Quadrelli Vercesi Folegatti
Gualandi Pettinari Rovelli Sbarbati Tonelli Ubaldini Vannucci Zampieri Baldelli Cesarini
Dallari Fabrizi Galimberti Landini Marchesini Nardelli Orlandini Pasquini Ridolfi Salvadori
Tedeschi Bonvicini Cavalieri Dragoni Filippini Gambacorta Iacobelli Lazzarini Maffei""".split()


FAKE_STREETS = ["dei Tigli", "dei Mandorli", "Aldo Pescatori", "dei Glicini", "Monte Verde",
                "delle Orchidee", "Carlo Emery", "San Benigno", "dei Cedri", "della Fornace",
                "Ugo Tiranti", "dei Mille Fiori", "Giuseppe Lanza", "delle Magnolie"]


FAKE_CITIES = ["Valmora", "Castelnero", "Rivalta Sesia", "Montebruno", "Pontedoro",
               "San Liberio", "Cervaro Alto", "Fontanile", "Borgoverde", "Alzano Piano"]


SAFE_USERS = {"root", "admin", "administrator", "postgres", "sa", "user", "guest", "default",
              "public", "test", "runner", "ubuntu", "all users", "shared", "mysql", "ec2-user"}


SAFE_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "google.com", "python.org",
              "pypi.org", "npmjs.com", "stackoverflow.com", "microsoft.com", "w3.org",
              "wikipedia.org", "docker.com", "mozilla.org", "apache.org", "oracle.com",
              "mysql.com", "postgresql.org", "openai.com", "anthropic.com", "example.com",
              "example.org", "example.net", "localhost")


CODE_ALLOW = {"SHA1", "SHA256", "SHA512", "SHA384", "UTF8", "UTF16", "UTF32", "IPV4", "IPV6",
              "HTTP2", "TLS12", "TLS13", "BASE64", "OAUTH2", "OPENID", "MD5SUM", "ISO8601",
              "VARCHAR2", "NVARCHAR2", "INT64", "INT32", "UINT64", "UINT32", "FLOAT64",
              "FLOAT32", "SHA224", "SHA3"}


TOKEN_PREFIXES = ("sk-ant-", "sk-proj-", "sk_live_", "sk_test_", "pk_live_", "pk_test_",
                  "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-",
                  "xoxa-", "xoxr-", "xoxs-", "AKIA", "ASIA", "AIza", "sk-", "eyJ")
