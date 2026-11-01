# Evidenza tecnica — Threat Hunt TOR

## 1. DeviceFileEvents

```kql
DeviceFileEvents
| where DeviceName == "threat-hunt-lab"
| where FileName contains "tor"
| order by Timestamp desc
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```

**Risultati (4 righe):**
| Timestamp | ActionType | FileName |
|---|---|---|
| 31 ott 2026, 16:33:27 | FileRenamed | torrc |
| 31 ott 2026, 16:32:48 | FileModified | tor-shopping-list.txt |
| 31 ott 2026, 16:32:45 | FileModified | tor-shopping-list.txt |
| 31 ott 2026, 16:32:13 | FileCreated | tor-shopping-list.lnk |

## 2. DeviceProcessEvents

```kql
DeviceProcessEvents
| where DeviceName == "threat-hunt-lab"
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
| order by Timestamp desc
```

**Risultato:** 24 eventi di processo, prevalentemente `firefox.exe` (il motore del browser TOR, basato su Firefox ESR) con alcune istanze di `tor.exe` (il demone che gestisce il circuito di anonimizzazione).

## 3. DeviceNetworkEvents

```kql
DeviceNetworkEvents
| where DeviceName == "threat-hunt-lab"
| where InitiatingProcessAccountName != "system"
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "80", "443")
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Timestamp desc
```

**Risultati (3 righe):**
| Timestamp | RemoteIP | RemotePort | Note |
|---|---|---|---|
| 31 ott 2026, 16:33:31 | 127.0.0.1 | 9150 | Proxy SOCKS locale di TOR Browser |
| 31 ott 2026, 16:33:28 | 95.216.33.58 | 443 | Connessione esterna, porta mascherata da TOR come HTTPS |
| 31 ott 2026, 16:33:28 | 194.55.13.207 | 443 | Connessione esterna, porta mascherata da TOR come HTTPS |

## Note sul processo di onboarding del dispositivo

Il dispositivo `threat-hunt-lab` non era inizialmente onboardato correttamente su Microsoft Defender — il meccanismo di distribuzione automatica tramite Microsoft Defender for Cloud (basato su Azure Policy) non ha completato l'installazione dell'agente nonostante il piano "Server" risultasse attivo. Risolto scaricando ed eseguendo manualmente lo script di onboarding locale (`WindowsDefenderATPLocalOnboardingScript.cmd`) direttamente sulla VM, seguito da un test di rilevamento ufficiale per validare il flusso end-to-end prima di procedere con la caccia vera e propria.
