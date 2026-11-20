# Threat Hunt Report: Unauthorized TOR Usage

> ⚠️ **Context**: lab fully contained within my personal Azure environment (isolated resource group `rg-threat-hunt-tor`). Simulated scenario: no real employees involved; I generated the TOR activity myself on the lab VM to practice threat hunting methodology.

Project based on the official "Threat Hunting Scenario: TOR" from [The Cyber Range](https://github.com/joshmadakor0/threat-hunting-scenario-tor), adapted to my personal Azure environment.

## 📌 Scenario

Management suspects that some employees may be using the TOR browser to bypass network security controls, following anomalous encrypted traffic patterns observed in the logs. The objective is to confirm or rule out TOR usage through a proactive investigation (threat hunting) in the endpoint telemetry logs, without waiting for an automated alert.

## 🛠 Platform and Tools

- VM Windows 11 (Microsoft Azure)
- EDR: Microsoft Defender for Endpoint (onboarded via local onboarding script, not via an M365 E5 license)
- Kusto Query Language (KQL) in Advanced Hunting
- TOR Browser

## 🧭 Investigation Plan

- Check `DeviceFileEvents` for files related to `tor`/`firefox`
- Check `DeviceProcessEvents` for signs of installation/execution
- Check `DeviceNetworkEvents` for outbound connections on known TOR ports

## ⚙️ Investigation Steps

Full detail with queries and evidence in [`docs/hunt-evidence.md`](docs/hunt-evidence.md).

### 1. DeviceFileEvents
Found file events with "tor" in the name: creation of `tor-shopping-list.lnk` (a Windows recent-files shortcut), two modifications to the file `tor-shopping-list.txt` on the Desktop, and the renaming of TOR's internal configuration file `torrc` — a sign that the browser installation touched the filesystem.

### 2. DeviceProcessEvents
Found 24 process events, with numerous instances of `firefox.exe` (the engine TOR Browser is based on) and `tor.exe` — confirming the browser was actually executed, not just downloaded.

### 3. DeviceNetworkEvents
Detected network connections attributable to TOR: a local connection on port **9150** (TOR Browser's internal SOCKS proxy), and two external connections on port **443** to public IP addresses (`95.216.33.58`, `194.55.13.207`) — consistent with TOR's behavior of disguising its traffic as standard HTTPS to avoid corporate firewall blocks.

## 🕒 Chronological Timeline

| Time | Event |
|---|---|
| 16:32:13 | Created shortcut `tor-shopping-list.lnk` (Windows recent file) |
| 16:32:45 | Modified `tor-shopping-list.txt` on the Desktop |
| 16:32:48 | Second modification to `tor-shopping-list.txt` |
| 16:33:27 | Configuration file `torrc` created/renamed — TOR Browser installed |
| 16:33:28 | Network connection to `95.216.33.58:443` |
| 16:33:28 | Network connection to `194.55.13.207:443` |
| 16:33:31 | Connection to local SOCKS proxy `127.0.0.1:9150` |

Activity concentrated in a window of about **1 minute and 20 seconds**, from the creation of the first file to the confirmed network connection — consistent with a user who downloads, installs and immediately launches TOR Browser in a single session.

## 📊 Conclusion for Management

The investigation confirms with certainty the use of the TOR browser on the machine `threat-hunt-lab`: installation and configuration files present on the filesystem, the browser process running, and outbound network connections consistent with TOR traffic (including the masking attempt on port 443). It is recommended to check the company policy on the use of anonymization tools and, if unauthorized, to hold a conversation with the user involved following standard HR/IT procedures.

## 🧱 Observations and Differences from the Original Template

- A specific query on the installer's `ProcessCommandLine` (a step present in the original template) was not isolated — browser execution was nonetheless confirmed through the search on process names
- The original template identifies a direct connection on port **9001** (the classic TOR relay port) to an external node; in this session only port 9150 (local) and 443 connections were observed — a possible variation due to real-time TOR relay negotiation, which differs in every session
- Device onboarding to Microsoft Defender completed via local onboarding script (not an M365 E5 license, which is not available in this environment) — a technical obstacle overcome with a valid alternative path
