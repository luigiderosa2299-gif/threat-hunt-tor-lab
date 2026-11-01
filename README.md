# Threat Hunt Report: Unauthorized TOR Usage

> ⚠️ **Contesto**: laboratorio interamente contenuto nel mio ambiente Azure personale (resource group isolato `rg-threat-hunt-tor`). Scenario simulato: nessun dipendente reale coinvolto, l'attività TOR è stata generata da me stesso sulla VM di laboratorio per esercitarmi nella metodologia di threat hunting.

Progetto basato sullo scenario ufficiale "Threat Hunting Scenario: TOR" di [The Cyber Range](https://github.com/joshmadakor0/threat-hunting-scenario-tor), adattato al mio ambiente Azure personale.

## 📌 Scenario

Il management sospetta che alcuni dipendenti possano usare browser TOR per aggirare i controlli di sicurezza di rete, a seguito di pattern di traffico cifrato anomalo osservati nei log. L'obiettivo è confermare o smentire l'uso di TOR tramite un'investigazione proattiva (threat hunting) nei log di telemetria endpoint, senza aspettare un alert automatico.

## 🛠 Piattaforma e Strumenti

- VM Windows 11 (Microsoft Azure)
- EDR: Microsoft Defender for Endpoint (onboardato tramite script di onboarding locale, non tramite licenza M365 E5)
- Kusto Query Language (KQL) in Rilevazione Avanzata (Advanced Hunting)
- TOR Browser

## 🧭 Piano investigativo

- Controllare `DeviceFileEvents` per file relativi a `tor`/`firefox`
- Controllare `DeviceProcessEvents` per segni di installazione/esecuzione
- Controllare `DeviceNetworkEvents` per connessioni in uscita sulle porte TOR note

## ⚙️ Passaggi dell'indagine

Dettaglio completo con query ed evidenza in [`docs/hunt-evidence.md`](docs/hunt-evidence.md).

### 1. DeviceFileEvents
Trovati eventi di file con "tor" nel nome: creazione di `tor-shopping-list.lnk` (collegamento ai file recenti di Windows), due modifiche al file `tor-shopping-list.txt` sul Desktop, e la ridenominazione del file di configurazione interno di TOR `torrc` — segno che l'installazione del browser ha toccato il filesystem.

### 2. DeviceProcessEvents
24 eventi di processo trovati, con numerose istanze di `firefox.exe` (il motore su cui è basato TOR Browser) e `tor.exe` — conferma dell'esecuzione effettiva del browser, non solo del download.

### 3. DeviceNetworkEvents
Rilevate connessioni di rete riconducibili a TOR: connessione locale sulla porta **9150** (proxy SOCKS interno di TOR Browser), e due connessioni esterne su porta **443** verso indirizzi IP pubblici (`95.216.33.58`, `194.55.13.207`) — coerente con il comportamento di TOR di mascherare il proprio traffico come HTTPS standard per evitare blocchi dei firewall aziendali.

## 🕒 Timeline cronologica

| Orario | Evento |
|---|---|
| 16:32:13 | Creato shortcut `tor-shopping-list.lnk` (file recente Windows) |
| 16:32:45 | Modificato `tor-shopping-list.txt` sul Desktop |
| 16:32:48 | Seconda modifica a `tor-shopping-list.txt` |
| 16:33:27 | File di configurazione `torrc` creato/rinominato — TOR Browser installato |
| 16:33:28 | Connessione di rete verso `95.216.33.58:443` |
| 16:33:28 | Connessione di rete verso `194.55.13.207:443` |
| 16:33:31 | Connessione al proxy SOCKS locale `127.0.0.1:9150` |

Attività concentrata in una finestra di circa **1 minuto e 20 secondi**, dalla creazione del primo file alla connessione di rete confermata — coerente con un utente che scarica, installa e avvia immediatamente TOR Browser in un'unica sessione.

## 📊 Conclusione per il management

L'indagine conferma con certezza l'uso del browser TOR sulla macchina `threat-hunt-lab`: file di installazione e configurazione presenti sul filesystem, processo del browser in esecuzione, e connessioni di rete in uscita coerenti con il traffico TOR (incluso il tentativo di mascheramento su porta 443). Si raccomanda di verificare la policy aziendale sull'uso di strumenti di anonimizzazione e, se non autorizzato, procedere con un colloquio con l'utente coinvolto secondo le procedure HR/IT standard.

## 🧱 Osservazioni e differenze rispetto al modello originale

- Non è stata isolata una query specifica sul `ProcessCommandLine` dell'installer (passaggio presente nel modello originale) — l'esecuzione del browser è stata comunque confermata tramite la ricerca sui nomi processo
- Il modello originale individua una connessione diretta su porta **9001** (porta classica di relay TOR) verso un nodo esterno; in questa sessione è stata osservata solo la porta 9150 (locale) e connessioni 443 — possibile variazione dovuta alla negoziazione dei relay TOR in tempo reale, diversa a ogni sessione
- Onboarding del dispositivo su Microsoft Defender completato tramite script di onboarding locale (non licenza M365 E5, non disponibile in questo ambiente) — un ostacolo tecnico superato con un percorso alternativo valido
