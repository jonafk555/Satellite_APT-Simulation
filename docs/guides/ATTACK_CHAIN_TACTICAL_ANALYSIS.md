# 攻擊鏈戰術分析 — 三框架交叉對照
## Attack Chain Tactical Analysis: SPARTA × ESA SPACE-SHIELD × MITRE ATT&CK

**版本**: 1.0
**日期**: 2026-05-15
**範圍**: POC-01 ~ POC-30 + CHAIN-02-03-05
**框架**: SPARTA v3.1 · ESA SPACE-SHIELD · MITRE ATT&CK v15

---

## 一、三大框架概述

### 1.1 框架定位與覆蓋範圍

| 框架 | 開發單位 | 主要覆蓋段 | 戰術數量 | 特點 |
|------|---------|-----------|:--------:|------|
| **SPARTA** | The Aerospace Corporation | Space + Link + Ground | 9 | 太空系統專用，含反太空武器 |
| **ESA SPACE-SHIELD** | 歐洲太空總署 (ESA) | Space + Link | 14 | 歐洲太空資產專用，含物理反制 |
| **MITRE ATT&CK** | MITRE Corporation | Ground (Enterprise IT) | 14 | 通用企業 IT，最成熟的 TTP 知識庫 |

### 1.2 分層防護模型

```
┌─────────────────────────────────────────────────────┐
│                  SPACE SEGMENT                       │
│          ESA SPACE-SHIELD + SPARTA                   │
│  ┌─────────────────────────────────────────────┐     │
│  │  cFS Flight Software (POC 03,18-30)         │     │
│  │  CI_LAB · TO_LAB · SCH_LAB · EVS · MM · ES │     │
│  │  CDS · CS · CF/CFDP                         │     │
│  └─────────────────────────────────────────────┘     │
├─────────────────────────────────────────────────────┤
│               LINK SEGMENT (CCSDS)                   │
│          ESA SPACE-SHIELD + SPARTA                   │
│  ┌─────────────────────────────────────────────┐     │
│  │  UDP 1234 (CI_LAB) · UDP 2234 (TO_LAB)     │     │
│  │  CCSDS Packet Protocol (No Auth/No Encrypt) │     │
│  └─────────────────────────────────────────────┘     │
├─────────────────────────────────────────────────────┤
│              GROUND SEGMENT                          │
│          MITRE ATT&CK + SPARTA                       │
│  ┌─────────────────────────────────────────────┐     │
│  │  OpenC3 COSMOS (POC 01-17, 24)              │     │
│  │  Redis · Traefik · ScriptRunner · Minio     │     │
│  │  QuestDB · Docker · Plugin System           │     │
│  └─────────────────────────────────────────────┘     │
└─────────────────────────────────────────────────────┘
```

---

## 二、戰術對照矩陣 (Tactic Cross-Reference)

| # | 攻擊階段 | SPARTA | SPACE-SHIELD | MITRE ATT&CK | POC 數量 |
|---|---------|--------|-------------|--------------|:--------:|
| 1 | 偵察 | ST0001 REC | Reconnaissance | TA0043 | 6 |
| 2 | 資源開發 | ST0002 RD | Resource Development | TA0042 | 2 |
| 3 | 初始存取 | ST0003 IA | Initial Access | TA0001 | 5 |
| 4 | 執行 | ST0004 EX | Execution | TA0002 | 16 |
| 5 | 持久化 | ST0005 PER | Persistence | TA0003 | 10 |
| 6 | 防禦規避 | ST0006 DE | Defense Evasion | TA0005 | 3 |
| 7 | 橫向移動 | ST0007 LM | Lateral Movement | TA0008 | 2 |
| 8 | 資料外洩 | ST0008 EXF | Exfiltration | TA0010 | 5 |
| 9 | 衝擊 | ST0009 IMP | Impact | TA0040 | 11 |
| 10 | — | — | Privilege Escalation | TA0004 | 3 |
| 11 | — | — | Credential Access | TA0006 | 4 |
| 12 | — | — | Collection | TA0009 | 3 |

---

## 三、五條攻擊鏈分析

### Attack Chain 1: Ground-to-Space APT Kill Chain
**路徑**: Ground → Link → Space
**複合 POC**: POC-05 → POC-02 → POC-03

```
Phase 1: Reconnaissance + Credential Access (Ground)
  POC-05 Credential Harvest
  ├── SPARTA:  REC-0003 (Gather Ground Segment Info)
  ├── SHIELD:  Reconnaissance / Credential Access
  ├── ATT&CK:  T1552 (Unsecured Credentials), T1003 (Credential Dumping)
  └── Action:  .env parsing + Redis ACL LIST + CONFIG GET + KEYS *

        │
        ▼

Phase 2: Persistence + Initial Access (Ground)
  POC-02 Redis ACL Backdoor
  ├── SPARTA:  IA-0007.02 (Compromise Ground System), PER-0005 (Credentialed Persistence)
  ├── SHIELD:  Initial Access / Persistence
  ├── ATT&CK:  T1136 (Create Account), T1098 (Account Manipulation)
  └── Action:  ACL SETUSER svc_monitor on >pwd ~* +@all → ACL SAVE

        │
        ▼

Phase 3: Execution + Impact (Link → Space)
  POC-03 cFS Command Injection
  ├── SPARTA:  EX-0001.01 (Code Execution via Spoofed Command), IMP-0002 (Inject Commands)
  ├── SHIELD:  Execution / Command Injection via Uplink
  ├── ATT&CK:  T1059 (Command & Scripting), T1071 (Application Layer Protocol)
  └── Action:  CCSDS packet injection → CFE_ES_NOOP / CFE_TIME_SET_MET
```

**偵測窗口**: 5 分鐘內完成三階段 → APT 攻擊鏈確認

---

### Attack Chain 2: Stealth Modification Chain
**路徑**: Space Segment Internal
**複合 POC**: POC-25 → POC-29 → POC-26 → POC-27

```
Phase 1: Defense Evasion — 關閉監控
  POC-25 EVS Silent Mode
  ├── SPARTA:  DE-0009 (Exploit Reduced Protections), DE-0010 (Disable Fault Mgmt)
  ├── SHIELD:  Defense Evasion / Disable Monitoring
  ├── ATT&CK:  T1562.001 (Impair Defenses: Disable/Modify Tools), T1070 (Indicator Removal)
  └── Action:  DISABLE_APP_EVENT_TYPE + ADD_EVENT_FILTER mask=0xFFFF + CLEAR_LOG

        │
        ▼

Phase 2: Defense Evasion — 繞過完整性檢查
  POC-29 CS Checksum Bypass
  ├── SPARTA:  DE-0005 (Disable Integrity Monitoring)
  ├── SHIELD:  Defense Evasion / Integrity Bypass
  ├── ATT&CK:  T1562.001 (Impair Defenses), T1036 (Masquerading)
  └── Action:  CS_DISABLE → target modification → CS_RECOMPUTE → CS_ENABLE

        │
        ▼

Phase 3: Execution — 任意記憶體讀寫
  POC-26 MM Arbitrary R/W
  ├── SPARTA:  EX-0001.01 (Code Execution Spoofed Cmd), EXF-0008 (OOB Exfil)
  ├── SHIELD:  Execution / Memory Manipulation
  ├── ATT&CK:  T1059 (Command Execution), T1565.001 (Data Manipulation)
  └── Action:  MM_PEEK (read) + MM_POKE (write) + DUMP_IN_EVENT (covert exfil)

        │
        ▼

Phase 4: Persistence — 跨重啟植入
  POC-27 CDS Persistent Implant
  ├── SPARTA:  PER-0001 (Persistent Implant Non-Volatile), EX-0003 (Abuse Trusted Func)
  ├── SHIELD:  Persistence / Non-Volatile Storage Implant
  ├── ATT&CK:  T1542.003 (Pre-OS Boot: Bootloader), T1565 (Data Manipulation)
  └── Action:  CDS_REGISTER → inject payload → survives Processor Reset
```

**危險等級**: 🔴 Critical — 攻擊者可無痕修改飛行軟體並跨重啟存活

---

### Attack Chain 3: CFDP Full-Spectrum Backdoor
**路徑**: Ground → Link → Space → Exfil
**複合 POC**: POC-12 → POC-03 → POC-28 → POC-30

```
Phase 1: Reconnaissance — 網路嗅探
  POC-12 TLS Plaintext Sniff
  ├── SPARTA:  REC-0001 (Gather Design Info), EXF-0006 (Exfil via Ground Network)
  ├── SHIELD:  Reconnaissance / Passive Eavesdropping
  ├── ATT&CK:  T1040 (Network Sniffing), T1557 (Adversary-in-the-Middle)
  └── Action:  Sniff Redis AUTH + HTTP Bearer token + telemetry plaintext

        │
        ▼

Phase 2: Initial Access — 指令通道建立
  POC-03 cFS Command Injection
  ├── SPARTA:  EX-0001.01 (Code Execution via Spoofed Command)
  ├── SHIELD:  Execution / Uplink Command Injection
  ├── ATT&CK:  T1059 (Command Execution)
  └── Action:  CCSDS packet → CI_LAB UDP 1234 (no auth)

        │
        ▼

Phase 3: Execution + Lateral Movement — 任意程式載入
  POC-28 ES Arbitrary Code Execution
  ├── SPARTA:  EX-0002 (Exploit App Logic), LM-0002 (Lateral Movement)
  ├── SHIELD:  Execution / Arbitrary Code Load, Lateral Movement
  ├── ATT&CK:  T1059.004 (Unix Shell), T1055 (Process Injection)
  └── Action:  ES_START_APP (.so load) + ES_SHELL_CMD + App masquerading

        │
        ▼

Phase 4: Exfiltration + Persistence — 雙向後門
  POC-30 CFDP Bidirectional Backdoor
  ├── SPARTA:  EXF-0008 (Exfil via CFDP/CCSDS), LM-0002 (Lateral Movement)
  ├── SHIELD:  Exfiltration / Protocol Channel, Persistence / Backdoor
  ├── ATT&CK:  T1041 (Exfil Over C2 Channel), T1105 (Ingress Tool Transfer)
  └── Action:  CF_TX_FILE (exfil) + CFDP PDU upload (.so) + ES_START_APP
```

**危險等級**: 🔴 Critical — 建立完整雙向 C2 通道，流量偽裝為正常 CFDP

---

### Attack Chain 4: Ground Infrastructure Takeover
**路徑**: Ground Segment Internal
**複合 POC**: POC-17 → POC-10 → POC-06 → POC-08 → POC-24

```
Phase 1: Reconnaissance
  POC-17 Demo Plugin Enumeration
  ├── SPARTA:  REC-0003 (Gather Ground Segment Info), REC-0006 (Enumerate Targets)
  ├── ATT&CK:  T1595.001 (Active Scanning)
  └── Action:  GET /openc3-api/plugins (attack surface enumeration)

        │
        ▼

Phase 2: Credential Access
  POC-10 Secret Key Forgery
  ├── SPARTA:  IA-0007 (Compromise Supply Chain)
  ├── ATT&CK:  T1528 (Steal Application Access Token)
  └── Action:  SECRET_KEY_BASE leak → forge Rails session + API token

        │
        ▼

Phase 3: Lateral Movement
  POC-06 Traefik Route Hijack
  ├── SPARTA:  EX-0001.01 (Code Execution via Spoofed Command)
  ├── ATT&CK:  T1574 (Hijack Execution Flow)
  └── Action:  Router enumeration → route injection → traffic redirect

        │
        ▼

Phase 4: Execution + Persistence
  POC-08 Malicious Plugin Install
  ├── SPARTA:  EX-0012.01 (Modify Software Plugin), PER-0002.01 (Microservice Persist)
  ├── ATT&CK:  T1195.002 (Supply Chain: Software)
  └── Action:  Upload malicious .gem → spawn unauthorized microservice

        │
        ▼

Phase 5: Persistent Backdoor
  POC-24 Route Backdoor Activate
  ├── SPARTA:  PER-0001 (Persistent Implant)
  ├── ATT&CK:  T1195.002, T1090 (Proxy)
  └── Action:  TCP 2950 Redis proxy + /system-status Traefik route
```

---

### Attack Chain 5: Telemetry Manipulation Chain
**路徑**: Ground + Link
**複合 POC**: POC-05 → POC-01 → POC-04 → POC-19 → POC-11

```
Phase 1: Credential Harvest → Phase 2: Anti-Forensics
  POC-05 → POC-01
  ├── SPARTA:  REC-0003 → PER (Config Tampering)
  ├── ATT&CK:  T1552, T1003 → T1547, T1562.001
  └── Action:  Harvest creds → CONFIG SET loglevel debug, save '', slowlog-max-len 0

        │
        ▼

Phase 3: Telemetry Forgery (Ground)
  POC-04 Telemetry Forgery via XADD
  ├── SPARTA:  IMP-0004 (Manipulate Mission Data)
  ├── SHIELD:  Impact / Data Integrity Attack
  ├── ATT&CK:  T1565.002 (Transmitted Data Manipulation)
  └── Action:  XADD DEFAULT__DECOM__CFS__HEALTH_TLM (fake telemetry)

        │
        ▼

Phase 4: Telemetry Hijack (Link)
  POC-19 TO_LAB Telemetry Hijack
  ├── SPARTA:  EXF-0003.02 (Redirected Telemetry), IMP-0003 (Disrupt Mission)
  ├── SHIELD:  Exfiltration / Downlink Redirect
  ├── ATT&CK:  T1040, T1565.002
  └── Action:  TO_LAB ENABLE_OUTPUT → redirect to attacker IP

        │
        ▼

Phase 5: Evidence Destruction
  POC-11 S3 Bucket Takeover
  ├── SPARTA:  IMP-0001 (Deny Mission Data)
  ├── ATT&CK:  T1530 (Data from Cloud Storage)
  └── Action:  DeleteObject logs bucket + PutObject tools bucket (XSS)
```

---

## 四、完整 POC 三框架對照表

| POC | 名稱 | SPARTA | SPACE-SHIELD Segment | ATT&CK TID | 攻擊鏈角色 |
|-----|------|--------|---------------------|------------|-----------|
| 01 | Redis CONFIG Write | PER | Ground | T1547, T1562 | Chain5-Ph2 |
| 02 | Redis ACL Backdoor | IA, PER | Ground | T1136, T1098 | Chain1-Ph2 |
| 03 | cFS Command Injection | EX, IMP | Link→Space | T1059, T1071 | Chain1-Ph3, Chain3-Ph2 |
| 04 | Telemetry Forgery | IMP | Ground | T1565.002 | Chain5-Ph3 |
| 05 | Credential Harvest | REC | Ground | T1552, T1003 | Chain1-Ph1, Chain5-Ph1 |
| 06 | Traefik Route Hijack | EX | Ground | T1574 | Chain4-Ph3 |
| 07 | ScriptRunner RCE | EX | Ground | T1059.004 | Standalone |
| 08 | Malicious Plugin | EX, PER | Ground | T1195.002 | Chain4-Ph4 |
| 09 | Volume Backdoor | PER, IMP | Ground | T1543 | Standalone |
| 10 | Secret Key Forgery | REC, IA, EX | Ground | T1528 | Chain4-Ph2 |
| 11 | S3 Bucket Takeover | IMP | Ground | T1530 | Chain5-Ph5 |
| 12 | TLS Plaintext Sniff | REC, IA, EXF | Ground/Link | T1040, T1557 | Chain3-Ph1 |
| 13 | QuestDB Exploit | REC, IMP | Ground | T1190 | Standalone |
| 14 | Redis Token Tamper | IA, PER | Ground | T1565.001 | Standalone |
| 15 | Container Restart | PER, IMP | Ground | T1543 | Standalone |
| 16 | ACL Overreach | IA, EX | Ground | T1078 | Standalone |
| 17 | Plugin Enumeration | REC, EX | Ground | T1595.001 | Chain4-Ph1 |
| 18 | CCSDS Replay | EX, IMP | Link→Space | T1040, T1557 | Standalone |
| 19 | TO_LAB Hijack | EXF, IMP | Link→Space | T1040, T1565 | Chain5-Ph4 |
| 20 | CI_LAB Malformed | EX, IMP | Link→Space | T1499.002 | Standalone |
| 21 | SCH_LAB Replace | PER, IMP | Space | T1565, T1053 | Standalone |
| 22 | Multi-CPU Scan | REC, IMP | Link→Space | T1046, T1210 | Standalone |
| 23 | Build Hardening | EX | Ground/Space | T1203, T1068 | Standalone |
| 24 | Route Backdoor | EX, PER | Ground | T1195, T1090 | Chain4-Ph5 |
| 25 | EVS Silent Mode | DE | Space | T1562, T1070 | Chain2-Ph1 |
| 26 | MM Arbitrary R/W | EX, EXF | Space | T1059, T1565 | Chain2-Ph3 |
| 27 | CDS Implant | PER, EX | Space | T1542, T1565 | Chain2-Ph4 |
| 28 | ES RCE | EX, LM | Space | T1059, T1055 | Chain3-Ph3 |
| 29 | CS Bypass | DE, EX | Space | T1562, T1036 | Chain2-Ph2 |
| 30 | CFDP Backdoor | EXF, EX, LM | Space/Link | T1041, T1105 | Chain3-Ph4 |
| Chain | APT Kill Chain | REC→IA→EX→IMP | Ground→Link→Space | Multi-TID | Chain1 |

---

## 五、SPACE-SHIELD 段落風險矩陣

| 段落 | 涉及 POC | 最高風險技術 | 風險等級 |
|------|----------|------------|:--------:|
| **Space Segment** | 21, 25-30 | CDS Implant (跨重啟存活) | 🔴 Critical |
| **Link Segment** | 03, 18-20, 22, 30 | CCSDS 無認證注入 | 🔴 Critical |
| **Ground Segment** | 01-02, 04-17, 24 | Redis 完全控制 | 🟠 High |
| **跨段攻擊** | Chain, 19, 28, 30 | Ground→Space APT | 🔴 Critical |

---

## 六、SPARTA 技術覆蓋熱力圖

```
EX  Execution           ████████████████████ 16 POCs  ← 最密集
IMP Impact              ██████████████       11 POCs
PER Persistence         ████████████         10 POCs
REC Reconnaissance      ████████              6 POCs
IA  Initial Access      ██████                5 POCs
EXF Exfiltration        ██████                5 POCs
DE  Defense Evasion     ████                  3 POCs
LM  Lateral Movement    ███                   2 POCs
RD  Resource Dev        ██                    2 POCs

覆蓋率: 9/9 SPARTA 戰術 = 100%
```

---

## 七、關鍵發現與建議

### 7.1 攻擊鏈關鍵路徑

> [!CAUTION]
> **最危險攻擊鏈: Chain 2 (Stealth Modification)**
> EVS Silent → CS Bypass → MM Write → CDS Implant
> 攻擊者可完全無痕地修改飛行軟體並植入跨重啟後門，現有 cFS 防護機制全部被繞過。

> [!WARNING]
> **最隱蔽攻擊鏈: Chain 3 (CFDP Full-Spectrum)**
> 利用 CFDP 協定建立雙向 C2 通道，流量完全偽裝為正常檔案傳輸，極難偵測。

### 7.2 防禦優先矩陣

| 優先序 | 防禦措施 | 對應攻擊鏈 | SPARTA | SHIELD | ATT&CK |
|:------:|---------|:----------:|--------|--------|--------|
| 🥇 1 | CCSDS 指令認證 (HMAC/簽章) | Chain 1-3 | EX-0001 | Uplink Auth | T1059 |
| 🥈 2 | EVS/CS 監控不可竄改 | Chain 2 | DE-0009/0010 | Integrity Mon | T1562 |
| 🥉 3 | Redis ACL 最小權限 + TLS | Chain 1,5 | IA-0007 | Ground Hardening | T1136 |
| 4 | CFDP 白名單 + 流量分析 | Chain 3 | EXF-0008 | Link Protection | T1041 |
| 5 | Plugin 簽章驗證 | Chain 4 | EX-0012 | Supply Chain | T1195 |
| 6 | CDS/MM 存取控制 + 審計 | Chain 2 | PER-0001 | NV Memory Protect | T1542 |

---

*本分析與 `POC_HANDBOOK.md` 配套使用。框架參考: [SPARTA](https://sparta.aerospace.org) · [ESA SPACE-SHIELD](https://www.esa.int) · [MITRE ATT&CK](https://attack.mitre.org)*
