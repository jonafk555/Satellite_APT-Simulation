# OpenC3 COSMOS + NASA cFS APT 安全研究框架
# OpenC3 COSMOS + NASA cFS APT Security Research Framework

**版本 / Version**: 2.0  
**更新 / Updated**: 2026-05-04  
**狀態 / Status**: Production-Ready  
**分類 / Classification**: Security Research

---

## 概述 / Overview

本專案為 OpenC3 COSMOS 與 NASA cFS（Core Flight System）整合部署的全方位安全研究框架。包含 **30 個攻擊驗證（POC）**、對應的**威脅獵捕/鑑識腳本**、**Sigma 偵測規則**、**IOC 指標庫**，以及完整的**威脅模型**與**鑑識指南**。

This project provides a comprehensive security research framework for OpenC3 COSMOS deployments integrated with NASA cFS. It includes **30 Proof-of-Concept exploits**, corresponding **threat hunting/forensic scripts**, **Sigma detection rules**, **IOC indicators**, and complete **threat modeling** and **forensics guides**.

---

## 目錄結構 / Directory Structure

```
apt_research/
│
├── integrated/                          ← 核心：POC + 獵捕 + 文件 整合目錄
│   ├── POC-01_redis_config_write/       ← 每個 POC 獨立資料夾
│   │   ├── poc_01_redis_config_write.py    POC 攻擊腳本
│   │   ├── poc_01_cleanup.py               清理腳本
│   │   ├── hunt_poc01_redis_config.py      專屬獵捕/鑑識腳本
│   │   └── POC-01_DOCUMENT.md              技術文件
│   ├── POC-02_redis_acl_backdoor/
│   ├── ...（POC-03 ~ POC-30）
│   ├── CHAIN_02_03_05/                  ← 攻擊鏈整合
│   └── _shared/                         ← 共用資源
│       ├── hunt_all.sh                     一鍵威脅獵捕
│       ├── hunt_master.sh                  獵捕總控
│       ├── baseline_snapshot.sh            基線快照 v1
│       ├── baseline_v2.sh                  基線快照 v2
│       ├── emergency_collect.sh            緊急蒐證
│       ├── forensic_collection.sh          鑑識收集（9 段）
│       ├── ioc_indicators.json             IOC 指標庫（6 大類）
│       ├── realtime_redis_detector.py      Redis 即時偵測
│       ├── cfs_packet_analyzer.py          cFS 封包分析
│       ├── sigma_rules/                    Sigma 偵測規則
│       │   ├── sigma_openc3_redis_abuse.yaml      6 條規則
│       │   ├── sigma_cfs_command_injection.yaml    8 條規則
│       │   ├── sigma_container_persistence.yaml    8 條規則
│       │   ├── sigma_openc3_web_abuse.yaml         7 條規則
│       │   └── sigma_rules_supplementary.yaml      補充規則
│       └── log_samples/                   日誌樣本
│           ├── docker_events.log
│           ├── redis_abuse.log
│           └── traefik_attack.log
│
├── poc/                                 ← 原始 POC 腳本（保留供參照）
├── threat_hunting/                      ← 原始獵捕腳本（已整合至 integrated/）
├── detection_rules/                     ← 原始 Sigma 規則（已整合至 integrated/_shared/）
├── forensic_artifacts/                  ← 原始鑑識資源（已整合至 integrated/_shared/）
│
├── CFS_APT_THREAT_MODEL.md             ← NASA cFS APT 威脅模型（100+ 威脅項目）
├── LOG_FORENSICS_GUIDE.md              ← Log 鑑識與威脅狩獵手冊
└── README.md                           ← 本檔案
```

---

## POC 總覽 / POC Overview

### OpenC3 COSMOS 攻擊面（POC-01 ~ POC-17）

| POC | 名稱 | 目標元件 | MITRE ATT&CK | 嚴重性 |
|-----|------|---------|--------------|--------|
| POC-01 | Redis CONFIG 竄改 | Redis 6379 | T1547, T1562.001 | 🔴 Critical |
| POC-02 | Redis ACL 後門 | Redis ACL | T1136, T1098 | 🔴 Critical |
| POC-03 | cFS 命令注入 | CI_LAB UDP 1234 | T1059, T1071 | 🔴 Critical |
| POC-04 | 遙測偽造 | Redis XADD | T1565.002 | 🟠 High |
| POC-05 | 憑證收割 | .env / Redis | T1552, T1003 | 🟠 High |
| POC-06 | Traefik 路由劫持 | Traefik API | T1574 | 🟠 High |
| POC-07 | Script Runner RCE | Script Runner API | T1059.004 | 🔴 Critical |
| POC-08 | 惡意 Plugin 安裝 | Plugin System | T1195.002 | 🔴 Critical |
| POC-09 | Volume 後門 | Docker Volume | T1543 | 🟠 High |
| POC-10 | Secret Key 偽造 | SECRET_KEY_BASE | T1528 | 🟠 High |
| POC-11 | S3 Bucket 接管 | Minio/Versitygw | T1530 | 🟠 High |
| POC-12 | TLS 明文嗅探 | Network | T1040, T1557 | 🟡 Medium |
| POC-13 | QuestDB 利用 | QuestDB TSDB | T1190 | 🟠 High |
| POC-14 | Redis Token 竄改 | OPENC3__TOKEN | T1565.001 | 🔴 Critical |
| POC-15 | 容器重啟復活 | Docker restart | T1543 | 🟡 Medium |
| POC-16 | ScriptRunner ACL 越權 | Redis ACL | T1078 | 🟠 High |
| POC-17 | Demo Plugin 列舉 | Plugin API | T1595.001 | 🟡 Medium |

### NASA cFS 攻擊面（POC-18 ~ POC-30）

| POC | 名稱 | 目標元件 | MITRE ATT&CK | 嚴重性 |
|-----|------|---------|--------------|--------|
| POC-18 | CCSDS 重放偽冒 | CI_LAB UDP | T1040, T1557 | 🟠 High |
| POC-19 | TO_LAB 遙測劫持 | TO_LAB | T1040, T1565.002 | 🔴 Critical |
| POC-20 | CI_LAB 畸形封包 | CI_LAB | T1499.002 | 🟠 High |
| POC-21 | SCH_LAB 排程表替換 | SCH_LAB TBL | T1565.001, T1053 | 🔴 Critical |
| POC-22 | 多 CPU 掃描注入 | CI_LAB multi-port | T1046, T1210 | 🟠 High |
| POC-23 | 建構加固稽核 | CMakeLists.txt | T1203, T1068 | 🟡 Medium |
| POC-24 | 路由後門 Plugin | OpenC3 Plugin | T1195.002, T1090 | 🔴 Critical |
| POC-25 | EVS 隱形模式 | cFE EVS | T1562.001, T1070 | 🔴 Critical |
| POC-26 | MM 任意讀寫 | cFS MM App | T1059, T1565.001 | 🔴 Critical |
| POC-27 | CDS 持久植入 | cFE CDS | T1542.003, T1565 | 🔴 Critical |
| POC-28 | ES 任意執行 | cFE ES | T1059.004, T1055 | 🔴 Critical |
| POC-29 | CS 校驗和繞過 | cFS CS App | T1562.001, T1036 | 🔴 Critical |
| POC-30 | CFDP 雙向後門 | cFS CF/CFDP | T1041, T1105 | 🔴 Critical |

### 攻擊鏈 / Attack Chain

| Chain | 組合 | 場景 |
|-------|------|------|
| CHAIN_02_03_05 | POC-05→POC-02→POC-03 | 憑證收割→ACL 後門→cFS 注入 |

---

## 快速開始 / Quick Start

### 1. 執行 POC

```bash
cd integrated/POC-01_redis_config_write/
python3 poc_01_redis_config_write.py --target 127.0.0.1
```

### 2. 執行威脅獵捕

```bash
# 個別 POC 獵捕
cd integrated/POC-01_redis_config_write/
python3 hunt_poc01_redis_config.py --redis-host 127.0.0.1

# 一鍵全面獵捕
cd integrated/_shared/
./hunt_all.sh ./baseline
```

### 3. 緊急蒐證

```bash
cd integrated/_shared/
./emergency_collect.sh
./forensic_collection.sh /output/path
```

### 4. 部署 Sigma 偵測規則

```bash
# 轉換至 Splunk
sigma convert -t splunk integrated/_shared/sigma_rules/*.yaml

# 轉換至 Elastic
sigma convert -t elastic integrated/_shared/sigma_rules/*.yaml
```

---

## Sigma 偵測規則 / Detection Rules

共 **29 條** Sigma 規則，涵蓋四大類：

| 規則檔 | 類別 | 規則數 |
|--------|------|--------|
| `sigma_openc3_redis_abuse.yaml` | Redis 濫用 | 6 |
| `sigma_cfs_command_injection.yaml` | cFS 命令注入 | 8 |
| `sigma_container_persistence.yaml` | 容器持久化 | 8 |
| `sigma_openc3_web_abuse.yaml` | Web/API 濫用 | 7 |

支援平台：Splunk、Elastic/ELK、OpenSearch、Suricata、Zeek、OSSEC

---

## IOC 指標庫 / IOC Indicators

`integrated/_shared/ioc_indicators.json` 包含 6 大類指標：

- **File Hashes** — 惡意 plugin 與 payload 的 MD5/SHA1/SHA256
- **Redis IOCs** — 可疑 key pattern、危險命令、ACL 異常
- **Network IOCs** — C2 IP、異常端口、網路簽章
- **Process IOCs** — 可疑程序、危險參數、憑證存取
- **Configuration IOCs** — ACL 修改、密碼變更、防火牆規則
- **Behavioral IOCs** — 時序模式、資料外洩序列、注入叢集
- **cFS IOCs** — 異常 APID、未授權命令、遙測重導向
- **Docker IOCs** — Host network 容器、volume 逃逸、惡意映像

---

## 威脅模型 / Threat Model

詳見 [CFS_APT_THREAT_MODEL.md](./CFS_APT_THREAT_MODEL.md)：

- **100+ 威脅項目**（T-001 ~ T-100）
- **STRIDE × MITRE ATT&CK for Space × Kill Chain** 三層交叉分析
- **5 級威脅行為者剖析**（Tier 1~5）
- **完整 cFS App 攻擊面分析**（MM、MD、SC、FM、HS、CS、CFDP）
- **cFE Core Services 詳細威脅面**（ES、EVS、SB、TBL、TIME、FS）

---

## 鑑識指南 / Forensics Guide

詳見 [LOG_FORENSICS_GUIDE.md](./LOG_FORENSICS_GUIDE.md)：

- **Log 來源清冊** — P0~P4 優先序分級
- **五層偵測模型** — L1 網路層 ~ L5 業務影響層
- **按 POC 偵測重點** — 每個 POC 的核心 IoC 與偵測查詢
- **跨來源關聯規則** — R1~R4 攻擊鏈偵測
- **事件回應劇本** — TO_LAB 劫持、ACL 後門、排程表替換等場景

---

## 環境需求 / Environment Requirements

- OpenC3 COSMOS 5.0.0+
- Docker 20.10+ with docker-compose
- Redis 7.0+
- Traefik 2.9+
- NASA cFS（cFE Draco + CI_LAB, TO_LAB, SCH_LAB, MM, ES, CS, HS, CF）
- Python 3.8+（部分 POC 需 `redis`, `boto3`, `scapy`, `requests`, `pyyaml`）

---

## 參考資料 / References

- [OpenC3 Documentation](https://docs.openc3.io)
- [NASA cFS](https://nasa.github.io/cfs/)
- [SPARTA — Space Attack Research & Tactic Analysis](https://sparta.aerospace.org/)
- [Sigma Rules](https://github.com/SigmaHQ/sigma)
- [CCSDS Standards](https://public.ccsds.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Docker Security](https://docs.docker.com/engine/security/)
- [Redis Security](https://redis.io/docs/management/security/)
