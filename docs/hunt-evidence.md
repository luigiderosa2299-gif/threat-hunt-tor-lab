# Technical Evidence — TOR Threat Hunt

## 1. DeviceFileEvents

```kql
DeviceFileEvents
| where DeviceName == "threat-hunt-lab"
| where FileName contains "tor"
| order by Timestamp desc
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```

**Results (4 rows):**
| Timestamp | ActionType | FileName |
|---|---|---|
| 31 Oct 2026, 16:33:27 | FileRenamed | torrc |
| 31 Oct 2026, 16:32:48 | FileModified | tor-shopping-list.txt |
| 31 Oct 2026, 16:32:45 | FileModified | tor-shopping-list.txt |
| 31 Oct 2026, 16:32:13 | FileCreated | tor-shopping-list.lnk |

## 2. DeviceProcessEvents

```kql
DeviceProcessEvents
| where DeviceName == "threat-hunt-lab"
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
| order by Timestamp desc
```

**Result:** 24 process events, mostly `firefox.exe` (the TOR browser engine, based on Firefox ESR) with a few instances of `tor.exe` (the daemon that manages the anonymization circuit).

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

**Results (3 rows):**
| Timestamp | RemoteIP | RemotePort | Notes |
|---|---|---|---|
| 31 Oct 2026, 16:33:31 | 127.0.0.1 | 9150 | Local SOCKS proxy of TOR Browser |
| 31 Oct 2026, 16:33:28 | 95.216.33.58 | 443 | External connection, port disguised by TOR as HTTPS |
| 31 Oct 2026, 16:33:28 | 194.55.13.207 | 443 | External connection, port disguised by TOR as HTTPS |

## Notes on the Device Onboarding Process

The `threat-hunt-lab` device was initially not correctly onboarded to Microsoft Defender — the automatic deployment mechanism via Microsoft Defender for Cloud (based on Azure Policy) did not complete the agent installation even though the "Server" plan showed as active. I resolved it by manually downloading and running the local onboarding script (`WindowsDefenderATPLocalOnboardingScript.cmd`) directly on the VM, followed by an official detection test to validate the end-to-end flow before proceeding with the actual hunt.
