# NASA cFS APT 威脅模型
## Comprehensive Threat Model for Advanced Persistent Threat against cFS

**版本**: 1.0  
**對象**: NASA core Flight System (cFE Draco + 標準 Apps)  
**目的**: 系統化盤點 cFS 攻擊面，為 PoC 研究與緩解策略提供決策依據  
**方法**: STRIDE × MITRE ATT&CK for Space × Lockheed Martin Kill Chain  

---

## 目錄

1. [執行摘要](#1-執行摘要)
2. [範圍與方法論](#2-範圍與方法論)
3. [威脅行為者剖析](#3-威脅行為者剖析)
4. [cFS 架構分層與信任邊界](#4-cfs-架構分層與信任邊界)
5. [STRIDE 跨層分析](#5-stride-跨層分析)
6. [完整威脅目錄](#6-完整威脅目錄)
7. [MITRE ATT&CK for Space 對應](#7-mitre-attck-for-space-對應)
8. [APT Kill Chain 攻擊劇本](#8-apt-kill-chain-攻擊劇本)
9. [現有 PoC 覆蓋分析](#9-現有-poc-覆蓋分析)
10. [PoC 優先序決策矩陣](#10-poc-優先序決策矩陣)
11. [緩解架構建議](#11-緩解架構建議)
12. [研究路線圖](#12-研究路線圖)

---

## 1. 執行摘要

### 1.1 核心命題

**業界對 cFS 安全的研究嚴重偏向「協定層」（CCSDS auth、SDLS、PUS-C），忽略了真正讓 APT 喜歡的「應用層合法功能濫用」。**

cFS 內建 **MM**, **MD**, **SC**, **FM**, **HS**, **CS** 等 App，**設計目的就是讓地面站對衛星做以下操作**：

| App | 「合法」能力 | APT 視角 |
|-----|------------|---------|
| MM | 任意位址 RAM 讀/寫 | 直接 = root memory access |
| MD | 訂閱任意記憶體區，週期遙測 | 內建 exfil 通道 |
| SC | 預排未來時間執行指令序列 | 完美時間炸彈 |
| FM | 任意檔案操作（copy/del/dir） | 完整檔案系統存取 |
| HS | 看門狗 / CPU hog 監控 | 可被 disable → 攻擊者程序永生 |
| CS | 程式碼完整性檢查 | 可被 disable → patch 不被偵測 |

**這些 App「沒有 vulnerability」**——它們完全按設計運作。問題在於：

1. **無 per-App ACL** — 任何能注入指令的攻擊者即可呼叫
2. **無指令簽章** — CCSDS 命令次標頭僅 1-byte XOR checksum
3. **無使用者上下文** — cFS 不知道指令是誰下的
4. **預設啟用** — Mission Bundle 多數預載

### 1.2 關鍵發現

```
┌──────────────────────────────────────────────────────────┐
│  發現 1：cFS App 層是 APT 的最佳棲息地                    │
│   - 「合法工具」不會被 EVS 標為異常                        │
│   - MM/MD/SC/FM 提供完整 R/W/Time-bomb 能力                │
│   - 防禦者通常專注於通訊協定層，忽略 App 命令稽核          │
│                                                            │
│  發現 2：CDS（Critical Data Store）是被忽略的持久化機制   │
│   - 跨 reset 保留                                          │
│   - 無內容驗證                                             │
│   - 無外部列舉接口（地面看不到）                           │
│                                                            │
│  發現 3：EVS Filter 可以「自我隱形」                       │
│   - 攻擊者第一條指令屏蔽自己後續事件                       │
│   - 既有 hunt 規則（CFS-001~005）失效                      │
│                                                            │
│  發現 4：HS + CS App 中和 = 完美隱身                       │
│   - HS 不再殺爆量程序                                      │
│   - CS 不再偵測程式碼竄改                                  │
│   - cFS 看似一切正常                                       │
│                                                            │
│  發現 5：CFDP 是合法的 exfil 通道                          │
│   - 設計就是雙向檔案傳輸                                   │
│   - 無認證、無加密                                         │
│   - 流量與正常任務無法區分                                 │
└──────────────────────────────────────────────────────────┘
```

### 1.3 戰略結論

> **「修補單一 PoC（如 POC-19 TO_LAB hijack）只是治標。真正的問題是 cFS 的『信任模型』假設指令來源是可信的地面站；當這個假設破裂，整個 App 生態都是後門。」**

緩解必須在**架構層**進行（指令簽章、per-App ACL、CS App 不可被 disable、CDS 白名單），而非單點補丁。

---

## 2. 範圍與方法論

### 2.1 範圍

**研究範圍 IN**：
- NASA cFE Draco（2023）+ standard cFS Apps
- LAB 系列 Apps（CI_LAB, TO_LAB, SCH_LAB）
- 標準 Mission Apps（MM, MD, FM, SC, DS, HS, CS, LC, CFDP/CF）
- PSP / OSAL（影響攻擊面深度）
- cFS 與 OpenC3 COSMOS 的整合介面
- Filesystem (`/cf/`, `/ram/`)、CDS、Tables

**範圍 OUT**：
- 衛星硬體（FPGA、SEU、TID）— 雖會於邊界研究略提
- RF 物理層攻擊（Doppler、Jamming）
- 純 OpenC3 攻擊（已於 C-01~C-18 涵蓋）
- 純 PUS-C 協定（單獨評估報告處理）

### 2.2 方法論

採用 **STRIDE × MITRE ATT&CK for Space × Lockheed Kill Chain** 三層交叉：

```
                  ┌─────────────────────────────────────────┐
                  │          Lockheed Kill Chain             │
                  │  Recon→Weapon→Deliver→Exploit→Install   │
                  │  →C2→Actions                             │
                  └────────────────┬────────────────────────┘
                                   ↓
                  ┌─────────────────────────────────────────┐
                  │       MITRE ATT&CK for Space (TID)       │
                  │  EX-/REC-/IMP- 類別                      │
                  └────────────────┬────────────────────────┘
                                   ↓
                  ┌─────────────────────────────────────────┐
                  │         STRIDE per Component             │
                  │  S/T/R/I/D/E × 各層元件                  │
                  └────────────────┬────────────────────────┘
                                   ↓
                              Threat Catalog
                              (T-001 ~ T-100+)
```

### 2.3 威脅資產（Asset Inventory）

按價值排序：

| 等級 | 資產 | cFS 內位置 | 失陷影響 |
|------|------|----------|---------|
| **Crown Jewels** | 任務指令權威 | CI_LAB / SB | 衛星行為被攻擊者完全控制 |
| **Crown Jewels** | 加密金鑰（若存在）| RAM / NVRAM | SDLS 失效 |
| **Crown Jewels** | 任務軌道資料 | TIME service / CDS | 軌道誤算可能 LOM |
| Critical | 遙測完整性 | TO_LAB / SB | 假資料矇騙地面 |
| Critical | 排程表 | SCH_LAB.tbl | 任務節奏控制 |
| Critical | 持久狀態 | CDS / `/cf/` | 重啟後行為 |
| Important | EVS 事件流 | EVS log | 鑑識追溯能力 |
| Important | 程式段完整性 | RAM .text | RCE 起點 |
| Standard | HK 計數器 | HK App | 任務統計 |

---

## 3. 威脅行為者剖析

### 3.1 APT 能力分級

| Tier | 能力 | 取得方式 | APT 範例 |
|------|------|---------|---------|
| **T1** | 網路可達性 | 同 Docker bridge / 同 LAN | 一般 actor |
| **T2** | 命令注入能力 | T1 + CCSDS 知識 | 中等 actor |
| **T3** | cFS App 層讀寫 | T2 + 知道 MID 表 | nation-state APT |
| **T4** | cFE Core 層竄改 | T3 + MM_POKE / .so 載入 | top-tier APT |
| **T5** | PSP/OSAL/Kernel | T4 + 容器逃逸 / kernel exploit | 國家級 |

> 本威脅模型主要在 **T2~T4** 範圍。T1 已由 OpenC3 攻擊面研究涵蓋；T5 屬於通用容器/kernel 安全研究。

### 3.2 動機矩陣

| APT 類型 | 主要目標 | 常見手法 | 對應威脅優先 |
|---------|---------|---------|------------|
| 國家情報 | 長期監聽 / 軌道偵察 | 隱形 implant + 持續 exfil | T-Stealth, T-Exfil |
| 國家戰略 | 任務破壞 / 拒止 | 戰時觸發時間炸彈 | T-Persist, T-Impact |
| 商業競爭 | 任務時程干擾 | 排程錯位、HK 偽造 | T-Impact-Subtle |
| 駭客主義 | 戲劇化展示 | 公開遙測竄改、訊息洩漏 | T-Impact-Loud |
| 供應鏈介入 | 預植入後門 | 上游 commit / Bundle | T-SupplyChain |

### 3.3 預設假設

威脅模型基於以下假設：
1. **無 SDLS** — 多數 cFS LAB 部署未啟用 SDLS（CCSDS 355.0-B）
2. **MM/MD/SC/FM 等 App 啟用** — Mission Bundle 預設載入
3. **無命令層 ACL** — cFS 標準分發無 per-command ACL App
4. **`/cf/` 可寫** — 容器化部署多以 volume 掛載
5. **Docker 網路內可達** — 攻擊者已透過 OpenC3 攻擊面取得 Tier 1
6. **EVS 紀錄保留** — 但可被 SET_FILTER 屏蔽

---

## 4. cFS 架構分層與信任邊界

### 4.1 分層概觀

```
┌─────────────────────────────────────────────────────────────────┐
│                       Mission Apps                              │
│   (custom apps, instrument controllers, ADCS, FSW logic)        │
├─────────────────────────────────────────────────────────────────┤
│   cFE Standard Apps:                                            │
│   CI_LAB │ TO_LAB │ SCH_LAB │ MM │ MD │ FM │ SC │ DS │ HS │ CS  │
│   LC │ CF (CFDP) │ SBN │ TIME-clients                           │
├─────────────────────────────────────────────────────────────────┤
│              cFE Core Services (6 services)                     │
│   ES (Executive) │ EVS (Event) │ FS (File) │ SB (Software Bus)  │
│   TBL (Table) │ TIME (Time)                                     │
├─────────────────────────────────────────────────────────────────┤
│                        OSAL                                     │
│   (file, socket, semaphore, mutex, queue, task abstractions)    │
├─────────────────────────────────────────────────────────────────┤
│                         PSP                                     │
│   (memory map, watchdog, reset, exception, eeprom)              │
├─────────────────────────────────────────────────────────────────┤
│                    RTOS / Linux Kernel                          │
└─────────────────────────────────────────────────────────────────┘
```

### 4.2 信任邊界（Trust Boundaries）

```
                    Trust Boundary 圖
            ┌──────────────────────────────────────┐
            │    External (Untrusted)              │
            │  - 任意 IP 可送 UDP 1234             │
            │  - 任意 client 可呼叫 OpenC3 API     │
            └──────────────┬───────────────────────┘
                           │  TB-1: Network ingress
                           ▼
            ┌──────────────────────────────────────┐
            │    OpenC3 (Limited Trust)            │
            │  - 透過 plugin 驗證 + Bearer token   │
            │  - 但 plugin 系統本身無簽章          │
            └──────────────┬───────────────────────┘
                           │  TB-2: OpenC3 → cFS UDP
                           ▼
            ┌──────────────────────────────────────┐
            │    cFS Network Layer                 │
            │  - CI_LAB 接受任何 UDP，無來源驗證   │
            └──────────────┬───────────────────────┘
                           │  TB-3: CI_LAB → SB（無 ACL）
                           ▼
            ┌──────────────────────────────────────┐
            │    cFE SB (Implicit Full Trust)      │
            │  - 所有 App 平等，可訂閱/發佈任何 MID │
            └──────────────┬───────────────────────┘
                           │  TB-4: SB → App handler
                           ▼
            ┌──────────────────────────────────────┐
            │    cFS Apps (Full Trust)             │
            │  - MM/MD/SC/FM 直接呼叫 OSAL          │
            └──────────────┬───────────────────────┘
                           │  TB-5: App → OSAL
                           ▼
            ┌──────────────────────────────────────┐
            │    OSAL / PSP (Hardware Access)      │
            └──────────────────────────────────────┘
```

**關鍵觀察**：
- TB-1 ~ TB-2 有部分驗證（Bearer token、plugin 上傳）
- **TB-3, TB-4 完全沒有驗證** — 攻擊者跨過 TB-3 即取得 Tier 3
- TB-5 仰賴 OS 隔離（容器內為唯一邊界）

### 4.3 cFE Core Services 詳細威脅面

#### 4.3.1 ES (Executive Services)

**設計職責**：App 生命週期、CDS、ER log、Reset 管理、Performance monitor

**指令面（部分）**：
| Command | CC | 攻擊用途 |
|---------|----|---------| 
| `CFE_ES_NOOP_CC` | 0 | 連通性測試 |
| `CFE_ES_RESET_COUNTERS_CC` | 1 | 清理計數器（隱藏蹤跡）|
| `CFE_ES_RESTART_CC` | 2 | **強制 reset**（DoS / 觸發 implant 啟動）|
| `CFE_ES_START_APP_CC` | 4 | **載入任意 .so/.elf** |
| `CFE_ES_STOP_APP_CC` | 5 | **停止安全 App**（如 CS、HS）|
| `CFE_ES_RESTART_APP_CC` | 6 | 重啟特定 App |
| `CFE_ES_RELOAD_APP_CC` | 7 | **熱替換 App 檔案**|
| `CFE_ES_QUERY_ALL_CC` | 9 | 列舉所有 App（recon）|
| `CFE_ES_QUERY_ALL_TASKS_CC` | 14 | 列舉所有 task |
| `CFE_ES_DUMP_CDS_REGISTRY_CC` | 17 | **列舉 CDS**（recon）|
| `CFE_ES_DELETE_CDS_CC` | 19 | **刪除 CDS**（破壞）|
| `CFE_ES_DUMP_PERF_DATA_CC` | 26 | 取得 perf 資料（covert ch）|

**STRIDE 高風險**：
- **S (Spoofing)**: 任意 App 可註冊任意 cFE entity name
- **T (Tampering)**: START_APP 載入 .so → 程式碼竄改
- **E (Elevation)**: START_APP 後 attacker code 與 cFE 同 trust level

#### 4.3.2 EVS (Event Services)

**設計職責**：事件記錄、過濾、輸出至遙測

**指令面**：
| Command | CC | 攻擊用途 |
|---------|----|---------|
| `CFE_EVS_NOOP_CC` | 0 | 連通性 |
| `CFE_EVS_RESET_COUNTERS_CC` | 1 | 清計數 |
| `CFE_EVS_ENABLE_EVENT_TYPE_CC` / `DISABLE_EVENT_TYPE_CC` | 2/3 | **全域屏蔽特定等級事件** |
| `CFE_EVS_SET_EVENT_FORMAT_MODE_CC` | 4 | 改變輸出格式 |
| `CFE_EVS_ENABLE_APP_EVENT_TYPE_CC` / `DISABLE_APP_EVENT_TYPE_CC` | 5/6 | **屏蔽特定 App 的事件**|
| `CFE_EVS_ADD_EVENT_FILTER_CC` | 11 | **新增 event ID 過濾**（精準屏蔽）|
| `CFE_EVS_DELETE_EVENT_FILTER_CC` | 12 | 移除過濾 |
| `CFE_EVS_RESET_FILTER_CC` | 13 | 重設過濾計數 |
| `CFE_EVS_CLEAR_LOG_CC` | 19 | **清空本地 EVS log**（毀證）|
| `CFE_EVS_SET_LOG_MODE_CC` | 20 | 切換 log 模式 |

**STRIDE 高風險**：
- **R (Repudiation)**: ADD_EVENT_FILTER + CLEAR_LOG = 完美匿蹤
- **I (Info Disclosure)**: 事件訊息可編碼 secret（covert channel）

#### 4.3.3 SB (Software Bus)

**設計職責**：App 間訊息匯流排、訂閱/發佈

**API 面**：
- `CFE_SB_Subscribe(MsgId, Pipe)` — 任何 App 可訂閱任何 MID
- `CFE_SB_TransmitBuffer()` — 任何 App 可發佈任何 MID
- `CFE_SB_GetPipeName()` — 列舉 pipe
- `CFE_SB_GetCurrentRouteList` — 列舉路由表

**威脅關鍵**：
- **無 capability table** — 沒有 "App X 只能訂閱 [MID 集合 A]" 的限制
- **路由表在 RAM** — MM_POKE 可竄改

#### 4.3.4 TBL (Table Services)

**設計職責**：表格載入、雙緩衝、驗證、活化

**載入流程**：
```
CFE_TBL_LoadCmd
    │
    ├── CFE_FS_ParseInputFileName  ← 路徑解析（symlink 風險）
    ├── CFE_FS_ReadHeader          ← 驗證 ContentType=0x63464531, SubType=0x08
    ├── CFE_TBL_ReadHeaders        ← 驗證 TableName 匹配
    ├── CFE_TBL_LoadFromFile       ← 讀入 inactive buffer
    └── (可選) Validate Function    ← App 自訂驗證（多數無實作）
        Activate                   ← 切換 active/inactive
```

**威脅關鍵**：
- **無 HMAC 欄位**（已驗證於 POC-21）
- **驗證函式可選** — 多數 mission App 略過
- **檔案路徑採信** — symlink 攻擊待研究
- **雙緩衝期間競態** — 攻擊者可在 validate 後、activate 前竄改

#### 4.3.5 TIME (Time Services)

**設計職責**：MET / TAI / UTC 時間、1Hz tick、leap second

**指令面**（部分）：
- `CFE_TIME_SET_MET_CC` — 設定 MET（POC-03 已測）
- `CFE_TIME_SET_STCF_CC` — 設定 STCF（時間偏移）
- `CFE_TIME_SET_LEAPS_CC` — 設定 leap second
- `CFE_TIME_ADD_DELAY_CC` / `SUB_DELAY_CC` — 微調

**APT 用途**：
1. **觸發 SC 時間炸彈**（先預排，再跳時間至觸發點）
2. **TAI/UTC drift covert channel**（編碼資料於時間微調）
3. **繞過時間 ACL**（若有任何時間相關策略）

#### 4.3.6 FS (File Services)

**設計職責**：cFE file header、background dump、file 共用工具

**威脅關鍵**：
- File header 驗證僅 ContentType + SubType
- **`CFE_FS_BackgroundFileDump`** 機制 — 任何 App 可請求背景 dump 任意檔案 → 寫至指定路徑
- 路徑可控

### 4.4 cFE Standard Apps 攻擊面

#### 4.4.1 高價值 Apps（必須深入研究）

##### **MM (Memory Manager)** — APT 等級 ★★★★★

**指令清單**：
| Command | CC | 能力 |
|---------|----|----|
| `MM_PEEK_CC` | 2 | 讀任意位址（max 1024 bytes/cmd） |
| `MM_POKE_CC` | 3 | 寫任意位址 |
| `MM_LOAD_MEM_FROM_FILE_CC` | 4 | **從檔案載入至任意 RAM** |
| `MM_DUMP_MEM_TO_FILE_CC` | 5 | **dump RAM 至檔案** |
| `MM_LOAD_MEM_WID_INTERRUPTS_DISABLED_CC` | 6 | atomic 寫入 |
| `MM_DUMP_IN_EVENT_CC` | 7 | **dump 至 EVS event**（covert！）|
| `MM_FILL_MEM_CC` | 8 | 清零記憶體 |

**攻擊原語**：
1. PEEK 全 RAM → exfil 整個 cFE 記憶體
2. POKE 至 cFE/CS App 程式碼段 → 程式碼竄改
3. POKE 至 SB Routing Table → 訊息劫持
4. LOAD_MEM_FROM_FILE → 從 `/cf/` 檔案載入 shellcode
5. DUMP_IN_EVENT → 把秘密 byte 編碼進 EVS 事件文字（covert channel）

##### **MD (Memory Dwell)** — APT 等級 ★★★★★

**設計**：4 張 Dwell Table，每張 ~25 entries（位址、length、delay）

**指令**：
- `MD_START_DWELL_TABLE_CC` — 啟動 dwell（開始週期讀記憶體 → 遙測）
- `MD_LOAD_TBL_CC` — 替換 dwell table
- `MD_JAM_DWELL_CC` — 動態插入 dwell entry

**攻擊原語**：
1. JAM dwell 指向 cryptographic key 區域
2. dwell rate 1Hz × 25 entries × 4 tables = 高頻 RAM exfil
3. 遙測串流看似正常 HK，無 EVS 異常事件

##### **SC (Stored Commands)** — APT 等級 ★★★★★

**設計**：
- ATS (Absolute Time Sequence) — 絕對 MET 觸發
- RTS (Relative Time Sequence) — 相對時間 / event 觸發
- 每張 table 可儲存數百筆指令

**攻擊原語**：
1. **時間炸彈**：MET=2027-01-01 → 執行任意 cFS 指令
2. **條件觸發**：HK 計數達 X → RTS 啟動
3. **自我清除**：執行後刪除自己 ATS entry
4. **跨 Reset**：ATS table 在 `/cf/` → 持久

##### **FM (File Manager)** — APT 等級 ★★★★

**指令**：
- `FM_COPY_CC` / `FM_MOVE_CC` / `FM_DELETE_CC`
- `FM_CREATE_DIR_CC` / `FM_DELETE_DIR_CC`
- `FM_OPEN_DIR_CC` (列舉)
- `FM_GET_FILE_INFO_CC` (stat)
- `FM_DECOMPRESS_CC`

**攻擊原語**：
1. 列舉 `/cf/` 找出敏感檔案
2. 上傳 .so → COPY 至執行路徑
3. DELETE 證據（CFE EVS log、CDS dump 殘留）
4. DECOMPRESS gzip-bomb DoS

##### **HS (Health & Safety)** — APT 等級 ★★★★

**設計**：watchdog、CPU hog 監控、aliveness check

**指令**：
- `HS_DISABLE_APP_MON_CC` — 停用 App 存活監控
- `HS_DISABLE_EVENT_MON_CC` — 停用 event 監控
- `HS_DISABLE_CPU_HOG_CC` — 停用 CPU 占用監控
- `HS_RESET_RESETS_PERFORMED_CC` — 重置 reset 計數

**攻擊原語**：
1. 啟動高 CPU 攻擊者 task → 不再被殺
2. 攻擊者 App 不需 check-in → 不會 restart
3. 重置 reset 計數 → 隱藏觸發過的重啟

##### **CS (Checksum)** — APT 等級 ★★★★

**設計**：週期計算 cFE/App/Memory pool checksum，與 baseline 比對

**指令**：
- `CS_DISABLE_*_CC` 系列（可細分至 CFE Core、App、tables、user-defined）
- `CS_RECOMPUTE_BASELINE_CC` — **重新計算 baseline 為當前值**
- `CS_REPORT_BASELINE_CC` — 查詢 baseline

**攻擊原語**（5 步攻擊鏈）：
```
1. CS_DISABLE_CFE_CORE_CHECKSUM_CC
2. MM_POKE 寫入惡意 patch 至 cFE .text
3. CS_RECOMPUTE_BASELINE_CC ← baseline 變成已竄改值
4. CS_ENABLE_CFE_CORE_CHECKSUM_CC ← CS 看似正常
5. 之後永遠不會偵測這個 patch
```

##### **CFDP/CF (CCSDS File Delivery Protocol)** — APT 等級 ★★★★

**設計**：標準 CCSDS 檔案傳輸（Class 1/2）

**APT 用途**：
1. **上傳**：CFDP PUT → 自動寫入 `/cf/incoming/` → ES_START_APP 載入
2. **下載**：CFDP GET → 任意檔案外傳
3. **無認證**（除非 SDLS 啟用）
4. **流量看似正常檔案傳輸** — 防禦者難以區分

#### 4.4.2 中價值 Apps

##### **DS (Data Storage)** — 資料寫檔

可訂閱任意 MID 寫入檔案 — APT 用途：
- 訂閱機密遙測 → 寫至 `/cf/` 檔案 → CFDP exfil

##### **LC (Limit Checker)** — 警報抑制

可禁用特定 limit check — APT 用途：
- 禁用「燃料剩餘 < 5%」警報 → 任務失敗時操作員不知

##### **SCH_LAB / SCH** — 排程

POC-21 已涵蓋。額外角度：
- 不僅可清空，還可以**精細調速**（covert timing channel）

#### 4.4.3 LAB Apps（CI_LAB / TO_LAB）

POC-03/18/19/20 已大量涵蓋。剩餘研究方向：
- TO_LAB subscription table 動態替換（攻擊者選擇要外傳哪些 MID）
- CI_LAB 多 socket 模式（若 mission 自訂多埠）

### 4.5 OSAL / PSP 攻擊面

#### OSAL：
- `OS_open` 路徑驗證（symlink 攻擊）
- `OS_TaskCreate` 優先序設定（搶佔 cFS task）
- `OS_QueueCreate` 數量限制（queue exhaustion DoS）

#### PSP：
- 可重設 reason 偽造（隱藏觸發 reset 的真因）
- EEPROM 寫入（持久化於硬體 NVRAM）
- Watchdog 軟停用

### 4.6 Filesystem 與 CDS

#### `/cf/` 持久 ramdisk
- 多數任務以 EEPROM/Flash 為後端
- 容器化測試以 Docker volume 模擬
- 通常含 startup script、tables、bundle 檔案

#### CDS (Critical Data Store)
**最被忽略的持久化機制**：
- 跨 Processor Reset 保留（PSP backend 可選 EEPROM）
- 任何 App 可呼叫 `CFE_ES_RegisterCDS()` 申請空間
- 無內容驗證
- 無外部完整列舉（僅 `CFE_ES_DUMP_CDS_REGISTRY_CC` 名稱列表）

### 4.7 Inter-CPU / Inter-Spacecraft (SBN)

SBN (Software Bus Network) 將 cFS SB 擴充至跨 CPU / 跨 spacecraft：
- 預設無認證
- 信任所有 SBN peer
- 攻陷一個 SB = 攻陷整個 SBN 網路

---

## 5. STRIDE 跨層分析

### 5.1 STRIDE × cFE 元件矩陣

| 元件 | S（Spoof）| T（Tamper）| R（Repudiate）| I（Info Disc）| D（DoS）| E（Elevate）|
|------|---------|---------|------------|------------|--------|----------|
| CCSDS Uplink | **★★★** | **★★** | ★ | ★ | ★★ | ★ |
| CI_LAB | **★★★** | ★ | ★ | ★ | ★★★ | ★ |
| TO_LAB | **★★★** | **★★★** | ★ | ★★★ | ★★ | ★ |
| SB | ★ | **★★★**(via MM) | ★ | **★★★** | ★★ | **★★★** |
| ES | ★★ | **★★★**(START_APP) | ★ | ★★ | ★★★ | **★★★** |
| EVS | ★ | **★★★**(filter) | **★★★**(CLEAR_LOG) | ★★ | ★ | ★ |
| TBL | ★ | **★★★**(POC-21) | ★ | ★★ | ★ | ★ |
| TIME | ★ | **★★** | ★ | ★ | ★ | ★ |
| MM | ★ | **★★★** | ★ | **★★★** | ★ | **★★★** |
| MD | ★ | ★ | ★ | **★★★** | ★ | ★ |
| SC | ★★ | **★★★** | ★★ | ★ | ★★ | ★ |
| FM | ★★ | **★★★** | ★★ | **★★★** | ★ | **★★** |
| HS | ★ | **★★★** | ★★ | ★ | ★★ | ★ |
| CS | ★ | **★★★** | **★★★** | ★ | ★ | ★ |
| CDS | ★ | **★★★** | **★★** | ★★★ | ★ | ★★ |
| `/cf/` | ★ | **★★★** | ★★ | ★★★ | ★ | **★★** |
| CFDP | ★★ | ★★ | ★ | **★★★** | ★ | ★ |
| SBN | **★★★** | ★★ | ★ | ★★ | ★ | **★★** |

★ = 低，★★ = 中，★★★ = 高 風險。

### 5.2 STRIDE 主軸觀察

#### **S (Spoofing) 集中在外部介面**
所有外部 / 半信任介面皆無強認證 → CCSDS、CI_LAB、SBN

#### **T (Tampering) 是 cFS 最大缺陷**
- TBL 系統無 HMAC（POC-21）
- MM 提供合法的記憶體竄改（CS-08 待研究）
- HS/CS App 自身可被 disable（CS-17/18）
- CDS 無內容驗證（CS-15）

#### **R (Repudiation) 由 EVS 缺陷主導**
- EVS filter 可自我屏蔽（CS-16）
- CLEAR_LOG 清除本地 EVS log
- HS reset 計數可重置

#### **I (Info Disclosure) 集中在 MM/MD/CFDP**
- MM PEEK 任意 RAM
- MD dwell 任意位址週期外傳
- CFDP 任意檔案下載
- TO_LAB ENABLE_OUTPUT 重導向

#### **D (DoS) 較少 — cFS 設計上就有 watchdog 保護**
- 主要攻擊面：CI_LAB queue 滿（POC-20）、ES_RESTART 觸發 reset
- 但 HS App 可被 disable（CS-17）後 DoS 風險上升

#### **E (Elevation) 集中在 ES_START_APP**
- 一旦取得 FM 寫檔 + ES_START_APP → 等同 RCE

---

## 6. 完整威脅目錄

威脅 ID 編號：`T-XXX`

### 6.1 滲透類威脅（T-001 ~ T-029）

| ID | 威脅 | 元件 | 嚴重性 | 既有 PoC |
|----|------|------|------|---------|
| T-001 | CI_LAB 任意來源 UDP 封包接受 | CI_LAB | 緊急 | POC-03/18 |
| T-002 | CCSDS 無 HMAC，可重放 | CCSDS | 緊急 | POC-18 |
| T-003 | CI_LAB DataLength 自報長度信任 | CI_LAB | 高 | POC-20 |
| T-004 | CI_LAB queue 溢位 DoS | CI_LAB | 高 | POC-20 |
| T-005 | 多 CPU 端口可預測公式 | CI_LAB | 中 | POC-22 |
| T-006 | TO_LAB ENABLE_OUTPUT 任意 IP | TO_LAB | 緊急 | POC-19 |
| T-007 | SP_AUTH App 不存在 | 架構 | 緊急 | POC-22 |
| T-008 | SB 無 per-App ACL | SB | 緊急 | POC-22 |
| T-009 | **MM_PEEK 任意 RAM 讀取** | **MM** | **緊急** | **未實作** |
| T-010 | **MM_POKE 任意 RAM 寫入** | **MM** | **緊急** | **未實作** |
| T-011 | **MM_LOAD_FROM_FILE 載入 shellcode** | **MM** | **緊急** | **未實作** |
| T-012 | **ES_START_APP 載入任意 .so** | **ES** | **緊急** | **未實作** |
| T-013 | **ES_RELOAD_APP 熱替換 App** | **ES** | **緊急** | **未實作** |
| T-014 | ES_RESTART_CC 強制 reset DoS | ES | 高 | 未實作 |
| T-015 | **FM 任意檔案複製/刪除** | **FM** | **高** | **未實作** |
| T-016 | FM_DECOMPRESS gzip bomb | FM | 中 | 未實作 |
| T-017 | TBL_LOAD 路徑 symlink 攻擊 | TBL/OSAL | 中 | 未實作 |
| T-018 | TBL 雙緩衝 validate-activate 競態 | TBL | 中 | 未實作 |
| T-019 | TIME_SET_MET 時間竄改 | TIME | 高 | POC-03 |
| T-020 | TIME drift 觸發 SC 時間炸彈 | TIME+SC | 高 | 未實作 |
| T-021 | SBN peer 偽冒（無認證）| SBN | 高 | 未實作 |
| T-022 | CFDP 上傳任意檔案 | CFDP | 高 | 未實作 |
| T-023 | CFDP PDU 偽冒（無認證）| CFDP | 高 | 未實作 |
| T-024 | OSAL queue 耗盡 | OSAL | 中 | 未實作 |
| T-025 | OSAL 檔案描述子耗盡 | OSAL | 低 | 未實作 |
| T-026 | TBL_LOAD 無 HMAC（POC-21） | TBL | 緊急 | POC-21 |
| T-027 | OpenC3 plugin → cFS 介面竄改 | 整合 | 高 | POC-09 |
| T-028 | CCSDS 來源偽造（src port 變化） | CI_LAB | 高 | POC-18 |
| T-029 | OS_TaskCreate 優先序搶佔 cFS task | OSAL | 中 | 未實作 |

### 6.2 持久化類威脅（T-030 ~ T-049）

| ID | 威脅 | 元件 | 嚴重性 | 既有 PoC |
|----|------|------|------|---------|
| T-030 | **CDS implant 跨 Reset 持久** | **CDS/ES** | **緊急** | **未實作** |
| T-031 | **CDS 無內容驗證** | **CDS** | **緊急** | **未實作** |
| T-032 | **EVS_ADD_EVENT_FILTER 自我屏蔽** | **EVS** | **緊急** | **未實作** |
| T-033 | EVS_DISABLE_APP_EVENT_TYPE 全 App 屏蔽 | EVS | 高 | 未實作 |
| T-034 | EVS_CLEAR_LOG 證據毀滅 | EVS | 高 | 未實作 |
| T-035 | **HS_DISABLE_*_MON 中和看門狗** | **HS** | **緊急** | **未實作** |
| T-036 | **CS_DISABLE + MM_POKE + RECOMPUTE_BASELINE 鏈** | **CS+MM** | **緊急** | **未實作** |
| T-037 | **SC ATS 時間炸彈** | **SC** | **緊急** | **未實作** |
| T-038 | SC RTS 條件觸發 implant | SC | 高 | 未實作 |
| T-039 | `/cf/cfe_es_startup.scr` 竄改 | FS | 高 | 未實作 |
| T-040 | `/cf/` shared library 替換 | FS | 高 | 未實作 |
| T-041 | EEPROM/NVRAM 寫入持久化（PSP）| PSP | 高 | 未實作 |
| T-042 | PSP reset reason 偽造 | PSP | 中 | 未實作 |
| T-043 | OpenC3 plugin 後門（POC-08/24）| OpenC3 | 緊急 | POC-08/24 |
| T-044 | Operator volume backdoor（POC-09）| OpenC3 | 高 | POC-09 |
| T-045 | Container restart 持久（C-11）| Docker | 中 | POC-15 |
| T-046 | LC_DISABLE 警報抑制 | LC | 中 | 未實作 |
| T-047 | Mission Bundle supply chain | 建構 | 高 | 未實作 |
| T-048 | cFS shared library `LD_PRELOAD` | OSAL | 高 | 未實作 |
| T-049 | DS subscription 持久外洩 | DS | 高 | 未實作 |

### 6.3 偷資料類威脅（T-050 ~ T-069）

| ID | 威脅 | 元件 | 嚴重性 | 既有 PoC |
|----|------|------|------|---------|
| T-050 | **MM_PEEK 整個 cFE RAM exfil** | **MM** | **緊急** | **未實作** |
| T-051 | **MD dwell 動態建立 → RAM 流式 exfil** | **MD** | **緊急** | **未實作** |
| T-052 | **CFDP GET 任意檔案下載** | **CFDP** | **緊急** | **未實作** |
| T-053 | TO_LAB 訂閱表竄改 → 改變外傳 MID | TO_LAB | 高 | 未實作 |
| T-054 | **EVS event 文字 covert channel** | **EVS** | **高** | **未實作** |
| T-055 | **MM_DUMP_IN_EVENT covert channel** | **MM+EVS** | **高** | **未實作** |
| T-056 | **SCH period timing covert channel** | **SCH** | **中** | **未實作** |
| T-057 | TIME drift covert channel | TIME | 中 | 未實作 |
| T-058 | Performance counter covert channel | ES | 中 | 未實作 |
| T-059 | DS 訂閱機密 MID → 寫檔 → CFDP exfil | DS+CFDP | 高 | 未實作 |
| T-060 | TO_LAB 重導向遙測（POC-19）| TO_LAB | 緊急 | POC-19 |
| T-061 | CFE_ES_QUERY_ALL 列舉 App / Task（recon）| ES | 中 | 未實作 |
| T-062 | CFE_ES_DUMP_CDS_REGISTRY 列舉 CDS（recon）| ES | 中 | 未實作 |
| T-063 | CFE_TBL 列舉所有表格（recon）| TBL | 中 | 未實作 |
| T-064 | OpenC3 Redis XADD 偽造遙測（POC-04）| Redis | 高 | POC-04 |
| T-065 | QuestDB 歷史查詢外洩（POC-13）| QuestDB | 高 | POC-13 |
| T-066 | S3 logs bucket 外傳（POC-11）| S3 | 高 | POC-11 |
| T-067 | TLS 明文嗅探（POC-12）| 網路 | 中 | POC-12 |
| T-068 | OpenC3 SECRET_KEY 外洩（POC-10）| OpenC3 | 高 | POC-10 |
| T-069 | 憑證從 .env 收割（POC-05）| OpenC3 | 高 | POC-05 |

### 6.4 影響類威脅（T-070 ~ T-089）

| ID | 威脅 | 元件 | 嚴重性 |
|----|------|------|------|
| T-070 | TO_LAB 遙測完全停止（POC-19）| TO_LAB | 緊急 |
| T-071 | SCH_LAB 排程清空（POC-21）| SCH | 緊急 |
| T-072 | SCH_LAB 100Hz flood（POC-21 alt）| SCH | 高 |
| T-073 | TIME_SET_MET 任務時序錯亂 | TIME | 緊急 |
| T-074 | LC_DISABLE 安全警報抑制 | LC | 高 |
| T-075 | MM_POKE 至 ADCS 控制變數 → 姿態異常 | MM+Mission | 緊急 |
| T-076 | ES_RESTART 強制重啟 | ES | 高 |
| T-077 | ES_STOP_APP 停止關鍵 App | ES | 高 |
| T-078 | SC ATS 時間炸彈（任意未來指令）| SC | 緊急 |
| T-079 | FM_DELETE 刪除任務檔案 | FM | 高 |
| T-080 | TBL_VALIDATE 拒絕合法表 → 任務失敗 | TBL | 中 |
| T-081 | HS 中和 + 攻擊者 task 占用 CPU | HS | 高 |
| T-082 | CDS 損毀 → 任務狀態遺失 | CDS | 中 |
| T-083 | SBN 跨衛星橫向攻擊 | SBN | 緊急 |
| T-084 | EEPROM 寫入限制次數消耗 | PSP | 中 |
| T-085 | CFDP 大檔上傳填滿 `/cf/` | CFDP+FS | 中 |
| T-086 | OS_QueueCreate 耗盡 → 後續 App 啟動失敗 | OSAL | 中 |
| T-087 | MM_FILL 清零關鍵記憶體 | MM | 高 |
| T-088 | TIME leap second 錯誤 → 計算錯誤 | TIME | 中 |
| T-089 | Mission App 自訂指令 fuzzing | Mission | 中 |

### 6.5 整體系統 / 架構威脅（T-090 ~ T-100）

| ID | 威脅 | 嚴重性 |
|----|------|------|
| T-090 | 信任模型基於「可信地面站」假設 | 緊急 |
| T-091 | App 載入無簽章驗證 | 緊急 |
| T-092 | 配置檔（startup script）無 HMAC | 高 |
| T-093 | 編譯期無加固（POC-23）| 中 |
| T-094 | Mission Bundle 上游 commit 信任 | 高 |
| T-095 | 多 mission 共用 cFE codebase（單漏洞影響大）| 高 |
| T-096 | OSAL 抽象層降低錯誤偵測能力 | 中 |
| T-097 | PSP 因平台多樣，安全性實作不一致 | 高 |
| T-098 | 容器化部署放大攻擊面（host network）| 中 |
| T-099 | 未來 PUS-C 遷移期 mixed-mode 風險 | 中 |
| T-100 | SDLS 部署率低（多數 LAB 未啟用）| 緊急 |

---

## 7. MITRE ATT&CK for Space 對應

NASA / Aerospace Corp 的 [SPARTA](https://sparta.aerospace.org/) 框架對應：

| MITRE ATT&CK | SPARTA TTPs | cFS 威脅 |
|-------------|------------|---------|
| Reconnaissance | REC-0001~0008 | T-061~T-063（cFS App/CDS/TBL 列舉）|
| Resource Development | RD-0001~0004 | T-091（無簽章 App 載入）|
| Initial Access | IA-0001~0011 | T-001, T-002, T-021（CI_LAB / SBN 入口）|
| Execution | EX-0001~0014 | T-009~T-013（MM, ES_START_APP）|
| Persistence | PER-0001~0006 | T-030~T-040（CDS, SC, FM, EVS filter）|
| Defense Evasion | DE-0001~0011 | T-032~T-036（EVS filter, HS/CS disable）|
| Lateral Movement | LM-0001~0007 | T-021, T-083（SBN 橫向）|
| Exfiltration | EXF-0001~0006 | T-050~T-052, T-054~T-056（MM/MD/CFDP/covert）|
| Impact | IMP-0001~0007 | T-070~T-080（mission disruption）|

### 7.1 ATT&CK Sub-technique 對應細節

```
T1190 Exploit Public-Facing App
  → cFS CI_LAB 等同公開介面（無認證 UDP）
  → T-001, T-003, T-026

T1059 Command and Scripting Interpreter
  → cFS 指令注入 = 「衛星的 shell」
  → T-009, T-019

T1218 Signed Binary Proxy Execution
  → ES_START_APP 載入「合法」.so（無簽章驗證）
  → T-012

T1027 Obfuscated Files or Information
  → CDS 中藏 implant config
  → T-030

T1562 Impair Defenses
  → EVS filter, HS_DISABLE, CS_DISABLE
  → T-032, T-035, T-036

T1485 Data Destruction
  → FM_DELETE, TBL_LOAD（覆蓋）, CDS_DELETE
  → T-079, T-082

T1486 Data Encrypted for Impact
  → 衛星 ransomware：MM_POKE 加密金鑰，要求贖金否則不解
  → 假設性，但理論可行

T1041 Exfiltration Over C2 Channel
  → CFDP, TO_LAB redirect
  → T-052, T-053, T-060

T1095 Non-Application Layer Protocol
  → CCSDS / SBN
  → T-021

T1071.001 Application Layer Protocol: Web
  → OpenC3 HTTP API（已涵蓋）

T1011 Exfiltration Over Other Network Medium
  → RF downlink covert channels
  → T-054~T-058
```

### 7.2 Lockheed Kill Chain 對應

```
1. Reconnaissance
   T-061 ES_QUERY_ALL → 列舉所有 App
   T-062 DUMP_CDS_REGISTRY → 列舉 CDS
   T-063 CFE_TBL 列舉
   POC-22 多 CPU 端口掃描

2. Weaponization
   構造 CCSDS 封包（POC 已實作）
   構造 cFE Table 二進位（POC-21 實作）
   構造 .so / .elf for ES_START_APP（待研究 T-012）
   構造 SC ATS table（待研究 T-037）

3. Delivery
   T-001 CI_LAB UDP 注入
   T-022 CFDP 上傳
   T-027 OpenC3 plugin 通道
   T-021 SBN

4. Exploitation
   T-002 CCSDS 重放
   T-003 畸形封包
   命令處理器接受指令

5. Installation
   T-030 CDS implant
   T-040 .so 替換
   T-012 ES_START_APP 載入
   T-037 SC ATS 時間炸彈

6. Command & Control
   TO_LAB redirect（T-060）
   CFDP 雙向通道（T-052）
   EVS covert channel（T-054）
   SCH timing channel（T-056）

7. Actions on Objectives
   Stealth: 監聽（T-051）
   Disrupt: 排程破壞（T-071）
   Destroy: 資料毀滅（T-079）
   Hijack: 任務重定向（T-060）
```

---

## 8. APT Kill Chain 攻擊劇本

### 8.1 Scenario A — Stealth Long Dwell（潛伏監聽）

**目標**：6 個月內持續取得衛星 RAM 內機密資料，地面操作員無感知。

```
Day 0  | Initial Access
       | T-001: 透過 OpenC3 plugin 取得 Tier 1 → CI_LAB 注入

Day 0  | Setup Stealth
       | T-032: ADD_EVENT_FILTER 屏蔽 CI_LAB EID 9, TO_LAB EID 3
       | T-033: DISABLE_APP_EVENT_TYPE for "ATTACKER_APP"
       | T-035: HS_DISABLE_APP_MON_CC, HS_DISABLE_CPU_HOG_CC

Day 1  | Recon
       | T-061: ES_QUERY_ALL → 列舉 App
       | T-063: TBL list → 找出 mission key 表
       | T-062: DUMP_CDS_REGISTRY

Day 1  | Locate Targets in RAM
       | T-009: MM_PEEK 大塊 RAM 找出敏感字串模式
       | （或使用 mission App 符號表預先研究）

Day 2  | Setup Exfil Channel
       | T-051: MD JAM dwell 指向 mission key、軌道資料
       | dwell rate = 0.1Hz（極低速避免異常）

Day 2  | Setup Persistence
       | T-030: 註冊 attacker CDS（名稱混入 "MM.MEM_HEALTH_CDS"）
       | T-037: SC ATS 安插「每月 1 號重新激活 dwell」

Day 3+ | Continuous Operation
       | TO_LAB 持續送出含 dwell HK 的「正常」遙測
       | EVS 看似一切正常（事件被過濾）
       | HS 不偵測異常（已 disable）
       | CS 不偵測 MM patch（已 disable）

Day 90 | If Detected
       | SC ATS 預先安排：偵測到清查指令 → 自我清除（FM_DELETE + CDS_DELETE）
```

**對應威脅**：T-001, T-032, T-033, T-035, T-061, T-063, T-009, T-051, T-030, T-037

**偵測難度**：★★★★★（極難 — 所有事件被屏蔽，HS/CS 被中和）

**緩解難點**：要偵測就必須在 SET_FILTER / HS_DISABLE / CS_DISABLE 觸發 alert，但這些指令在合法維運也會用到。

---

### 8.2 Scenario B — Kinetic Mission Disruption（戰時破壞）

**目標**：在指定戰略時間點（T+30天）完全癱瘓衛星任務，無法被立即還原。

```
Phase 1 (T-30) | Stealth Implant
              | 同 Scenario A 步驟（取得隱形 implant）

Phase 2 (T-30) | Pre-stage Destructive Payload
              | T-037: SC ATS 安插 T+0 觸發以下序列：
              |   1. CS_DISABLE_ALL
              |   2. MM_FILL 0x00 整段 cFE Code Segment
              |   3. EVS_CLEAR_LOG
              |   4. ES_RESTART (強制 reset)

Phase 3 (T-30) | Pre-stage Replacement Bundle
              | T-040: FM_COPY evil_startup.scr → /cf/cfe_es_startup.scr
              | 重啟後加載攻擊者控制的 App 集

Phase 4 (T-30) | Lock Recovery
              | T-046: LC_DISABLE 所有 mission alarms
              | T-079: FM_DELETE 備份 tables (sch_lab.tbl.bak 等)
              | T-082: CDS_DELETE 所有 mission CDS

Phase 5 (T+0) | Trigger
              | SC ATS 觸發 → 執行 Phase 2 的破壞鏈
              | 衛星 reset → 載入攻擊者 startup → 完全失控

Phase 6 (T+0) | Lateral
              | T-083: SBN 透過 ISL 傳遞至 constellation 其他衛星
              | 重複 Phase 1-5
```

**對應威脅**：T-037, T-040, T-079, T-046, T-082, T-076, T-083

**MITRE Tactics**：TA0040 Impact + TA0008 Lateral Movement

**任務影響**：完全 Loss of Mission（LOM）

---

### 8.3 Scenario C — Constellation Lateral Movement（星座橫向）

**前提**：mission 有 2+ 衛星 + SBN over ISL

```
Step 1 | 攻陷 Sat-A 透過 OpenC3 → CI_LAB 路徑

Step 2 | T-021: 透過 SBN 直接呼叫 Sat-B 的 SB
       | 因為 SBN 預設無認證，Sat-B 的 SB 直接接受

Step 3 | 對 Sat-B 重複 T-009 (MM_PEEK) → exfil
       | 對 Sat-B 重複 T-030 (CDS implant) → 持久

Step 4 | 對 Sat-C, Sat-D 重複（直到整個 constellation 失陷）

Step 5 | 退出 Sat-A（看似一切正常）
       | implant 留在 Sat-B/C/D 上

關鍵：Sat-A 重啟 / 換新即清除，但 Sat-B/C/D 已被攻陷
       即使 Sat-A 被偵測，攻擊者仍保有 N-1 個 footholds
```

**對應威脅**：T-021, T-083, T-009, T-030

**研究方向**：SBN 的具體實作（PVfreigeben/SBN GitHub repo）、ISL 物理層相依

---

### 8.4 Scenario D — Supply Chain Implant（供應鏈介入）

```
Phase 0 | Compromise Upstream
       | 取得 cFE 或某個 community App 的 GitHub maintainer 帳號
       | 或 mission bundle 的某個 third-party submodule

Phase 1 | Plant Backdoor
       | 在某 App 的 _Init() 加入：
       |   if (env_var "CFE_DEBUG" set) → register attacker CDS
       |   if (specific MET) → enable MM POKE for specific addr
       | code review 看不出（看似 debug feature）

Phase 2 | Wait for Mission Build
       | mission team 拉新版 → 編譯進 mission bundle
       | flight image 含後門

Phase 3 | Activate
       | 攻擊者透過正常通訊發送觸發條件
       | T-009 取得 RAM access
       | （後續同 Scenario A）

關鍵特徵：
- 即使 mission team 完全合規，後門仍存在
- code review 與 SBOM 都不容易發現（後門可偽裝為 debug feature）
```

**對應威脅**：T-094, T-047, T-091

**緩解**：reproducible builds, vendoring, 第三方 App 安全審查

---

## 9. 現有 PoC 覆蓋分析

### 9.1 覆蓋率矩陣

```
威脅類別          總威脅數   已覆蓋   覆蓋率
─────────────────────────────────────────
滲透 (Penetration)   29       12      41%
持久 (Persistence)   20        4      20%
偷資料 (Exfil)       20        7      35%
影響 (Impact)        20        4      20%
架構 (Architecture)  11        2      18%
─────────────────────────────────────────
總計                100       29      29%
```

### 9.2 覆蓋熱圖

```
                  Penetration    Persistence    Exfil    Impact
CI_LAB                ●●●●           ○            ●        ●●
TO_LAB                ●●             ○            ●●●     ●●●
SCH_LAB               ●              ●            ○        ●●
SB                    ●              ○            ○        ○
ES                    ○              ○            ○        ○
EVS                   ○              ○            ○        ○
TBL                   ●              ●            ○        ●●
TIME                  ●              ○            ○        ●
MM                    ○              ○            ○        ○      ← 完全空白
MD                    ○              ○            ○        ○      ← 完全空白
SC                    ○              ○            ○        ○      ← 完全空白
FM                    ○              ○            ○        ○      ← 完全空白
HS                    ○              ○            ○        ○      ← 完全空白
CS                    ○              ○            ○        ○      ← 完全空白
CFDP                  ○              ○            ○        ○      ← 完全空白
CDS                   ○              ○            ○        ○      ← 完全空白
SBN                   ○              ○            ○        ○      ← 完全空白
PSP                   ○              ○            ○        ○      ← 完全空白

●●● = 高覆蓋  ●● = 中  ● = 低  ○ = 無
```

### 9.3 結論

**研究空白集中在「cFE Standard Apps + CDS + SBN + PSP」**——
這正是 APT 真正喜歡的層次。

---

## 10. PoC 優先序決策矩陣

### 10.1 評分標準

每個候選 PoC 從以下維度評分（1-5）：

| 維度 | 說明 | 權重 |
|------|------|------|
| **APT 價值** | 是否符合 APT 三大目標（潛伏/持久/偷資料）| ★★★ |
| **實作難度** | 從工程角度（含環境準備）| ★★ |
| **偵測韌性挑戰** | 是否能驗證或破解現有 hunt 規則 | ★★ |
| **學術新穎性** | 是否有研究發表/分享價值 | ★ |
| **獨立性** | 不依賴其他 PoC 即可執行 | ★ |
| **環境可用性** | 標準 cFS Bundle 是否預載相關 App | ★★ |

### 10.2 候選 PoC 評分

#### Tier 1 候選（最優先）

| PoC | 威脅 | APT | 難度 | 韌性 | 新穎 | 獨立 | 可用 | **總分** |
|-----|------|----|------|-----|-----|------|------|--------|
| **CS-08 MM 任意 R/W** | T-009/T-010 | 5 | 3 | 4 | 4 | 5 | 4 | **84** |
| **CS-15 CDS 持久化** | T-030/T-031 | 5 | 4 | 5 | 5 | 4 | 3 | **88** |
| **CS-16 EVS 隱形** | T-032 | 5 | 2 | 5 | 5 | 5 | 5 | **94** |
| **CS-17 HS 中和** | T-035 | 4 | 2 | 4 | 3 | 5 | 4 | **78** |
| **CS-18 CS 繞過 5 步鏈** | T-036 | 5 | 4 | 5 | 5 | 3 | 4 | **86** |
| **CS-21 CFDP 雙向後門** | T-022/T-052 | 5 | 4 | 4 | 4 | 4 | 3 | **82** |

> 加權總分 = APT×3 + (其餘總和)×權重

#### Tier 2 候選

| PoC | 威脅 | 總分 |
|-----|------|------|
| CS-09 MD-based exfil | T-051 | 76 |
| CS-10 SC time bomb | T-037 | 74 |
| CS-11 FM 任意檔案 | T-015 | 70 |
| CS-13 ES_START_APP | T-012 | 80 |
| CS-14 SB Routing 汙染 | T-008+T-010 | 78 |
| CS-19 SC ATS 完整時間炸彈 | T-037/T-038 | 76 |
| CS-22 EVS covert channel | T-054 | 68 |
| CS-23 SCH timing covert | T-056 | 66 |
| CS-25 SBN lateral | T-021/T-083 | 75 |

#### Tier 3 候選

| PoC | 威脅 | 總分 |
|-----|------|------|
| CS-12 DS 訂閱外洩 | T-049/T-059 | 60 |
| CS-20 MD-based RAM dump | T-051 | 70 |
| CS-24 Mission Bundle 供應鏈 | T-094 | 65 |
| CS-26 OSAL symlink | T-017 | 55 |
| CS-27 TIME drift covert | T-057 | 50 |
| CS-28 Performance counter | T-058 | 45 |
| CS-29 LC alarm 抑制 | T-046/T-074 | 60 |
| CS-30 PSP reset reason 偽造 | T-042 | 55 |

### 10.3 決策建議

#### 建議 Tier 1 — 必做 6 個 PoC

```
1. CS-16 EVS 隱形             ★ (94 分)
   │  最高價值：直接挑戰我們所有 hunt 規則
   │  最低成本：1~2 天即可完成
   │  最強迫性：若不做，所有後續 PoC 都假設 hunt 有效
   ▼
2. CS-15 CDS 持久化           ★ (88 分)
   │  唯一真正跨 reset 的持久化機制
   │  研究空白完全沒人做
   ▼
3. CS-18 CS 繞過 5 步鏈       (86 分)
   │  最完整的 stealth chain
   │  涉及 MM + CS 兩個 App 整合
   ▼
4. CS-08 MM 任意 R/W          (84 分)
   │  其他 PoC 多依賴此能力
   │  最基礎的 RCE primitive
   ▼
5. CS-21 CFDP 雙向後門        (82 分)
   │  上傳 + 下載完整管道
   │  CFDP 完全未被研究
   ▼
6. CS-13 ES_START_APP         (80 分)
   │  與 CS-08 結合 = 完整 RCE persistence
   │  研究價值高
```

> **建議實作順序**：CS-16 → CS-08 → CS-15 → CS-13 → CS-18 → CS-21
> 
> 此順序確保每個 PoC 提供下一個的 building block：
> - CS-16 先做 → 證實 stealth 可行
> - CS-08 提供任意 R/W 能力
> - CS-15 用 CS-08 寫 CDS
> - CS-13 用 CS-08 + CS-15 載入持久 App
> - CS-18 整合 CS-08 + CS-13 完成 5 步繞過
> - CS-21 提供獨立 exfil 通道

#### 對應交付物

```
apt_research/poc/
├── poc_25_evs_silent_mode.py        CS-16
├── poc_26_mm_arbitrary_rw.py        CS-08
├── poc_27_cds_implant.py            CS-15
├── poc_28_es_start_app_rce.py       CS-13
├── poc_29_cs_bypass_chain.py        CS-18
└── poc_30_cfdp_backdoor.py          CS-21

apt_research/threat_hunting/
├── hunt_cfs_internal_apps.py        偵測 MM/MD/SC/FM/HS/CS 異常使用
├── hunt_evs_filter_changes.py       偵測 SET_FILTER（破解 CS-16）
├── hunt_cds_implant.py              CDS 完整性
└── sigma_rules_v2.yaml              新規則 CFS-007~CFS-030
```

---

## 11. 緩解架構建議

### 11.1 短期（部署期）

| 對策 | 對應威脅 | 實作成本 |
|------|---------|---------|
| 拒絕 SET_FILTER 從非 maintenance window 來 | T-032 | 低 |
| 在 EVS 加 alert：FILTER 變更必觸發 critical event | T-032 | 中 |
| HS_DISABLE 觸發 critical event 並回叫 ground | T-035 | 中 |
| CS_DISABLE 觸發 critical event | T-036 | 中 |
| `/cf/` 設為 read-only mount（除非 maintenance window） | T-039, T-040 | 低 |
| 容器 read-only filesystem | T-098 | 低 |
| Docker `--cap-drop ALL --security-opt no-new-privileges` | T-098 | 低 |
| 移除生產環境的 CI_LAB / TO_LAB（改用 production CFDP-S） | T-001~005 | 高 |

### 11.2 中期（cFS 配置層）

| 對策 | 對應威脅 |
|------|---------|
| 部署「Command Authorization」wrapper App，集中執行 ACL | T-008, 全部 |
| MM/MD/FM/SC 改為「離線簽章指令模式」 | T-009~T-015 |
| CDS 註冊白名單（編譯期決定）| T-030 |
| TBL_LOAD 檔案路徑限制（禁止 symlink）| T-017 |
| SBN 部署 SDLS 認證 | T-021 |

### 11.3 長期（架構層）

| 對策 | 對應威脅 |
|------|---------|
| 完整 SDLS 部署（CCSDS 355.0-B）| T-002 |
| 所有 cFE 指令需 HMAC 簽章 | T-001~T-099 多項 |
| Per-App SB capability table（編譯期靜態決定）| T-008 |
| App 載入需簽章驗證（類似 secure boot）| T-012, T-091 |
| Mission Bundle reproducible builds | T-094 |
| Hardened cFS build（POC-23 補強）| T-093 |
| PUS-C 遷移時整合 PUS-C Authentication Service | T-099, T-100 |

### 11.4 偵測補強建議

對應現有 hunt 規則的擴充：

```
新增 Sigma 規則：
  CFS-007 EVS SET_FILTER 觸發
  CFS-008 HS_DISABLE_*_MON 觸發
  CFS-009 CS_DISABLE_* 觸發
  CFS-010 CS_RECOMPUTE_BASELINE 觸發
  CFS-011 ES_START_APP 觸發
  CFS-012 ES_RELOAD_APP 觸發
  CFS-013 MM_POKE / MM_LOAD_FROM_FILE 觸發
  CFS-014 MD_LOAD_TBL 載入新 dwell（非 baseline）
  CFS-015 SC_LOAD_ATS 載入 ATS 表
  CFS-016 FM_DELETE 觸發
  CFS-017 CDS 註冊新名稱
  CFS-018 CDS_DELETE
  CFS-019 LC_DISABLE
  CFS-020 CFDP PUT/GET 至/從 unknown destination
  CFS-021 SBN peer 加入/離開
  CFS-022 EVS_CLEAR_LOG
  CFS-023 RESET_COUNTERS 大量呼叫
  CFS-024 TIME 大幅跳躍
  CFS-025 ES_QUERY_ALL 在非 baseline 視窗
```

新增 hunt 腳本：
```
hunt_cfs_internal_apps.py    # 監控 MM/MD/SC/FM/HS/CS 指令使用
hunt_evs_meta.py             # 監控 EVS 自身的指令（SET_FILTER, CLEAR_LOG）
hunt_cds_integrity.py        # CDS registry 比對 baseline
hunt_es_lifecycle.py         # ES_START/STOP/RELOAD App 變化
hunt_cfdp_transfer.py        # CFDP PDU 監控
hunt_sbn_peers.py            # SBN peer 表比對
```

---

## 12. 研究路線圖

### 12.1 6 個月計劃

```
Month 1 (Tier 1 PoCs 第一批)
  Week 1-2  CS-16 EVS Silent Mode
  Week 2-3  CS-08 MM 任意 R/W
  Week 3-4  CS-15 CDS Implant

Month 2 (Tier 1 PoCs 第二批)
  Week 5-6  CS-13 ES_START_APP RCE
  Week 7-8  CS-18 CS Bypass Chain

Month 3 (Tier 1 完成 + Threat Hunting v2)
  Week 9-10 CS-21 CFDP Backdoor
  Week 11-12 hunt_cfs_internal_apps.py + sigma_rules_v2.yaml

Month 4 (Tier 2 PoCs)
  Week 13-14 CS-09 MD exfil + CS-10 SC time bomb
  Week 15-16 CS-19 SC ATS + CS-25 SBN lateral

Month 5 (深度研究)
  Week 17-18 完整 APT Kill Chain Scenario A 演練
  Week 19-20 Mitigation Architecture 落地（command auth wrapper App）

Month 6 (整合與發表)
  Week 21-22 Scenario B/C/D 演練
  Week 23-24 學術論文 / 技術白皮書整理
```

### 12.2 學術發表方向

可從本研究衍生的論文題目：

1. **"Legal Backdoors: Attack Surface Analysis of NASA cFS Standard Apps"**
   - 重點：MM/MD/SC/FM 即合法後門的論述
   - 場域：USENIX Security、SpaceSec workshop

2. **"CDS Implants: A Forgotten Persistence Mechanism in NASA cFS"**
   - 重點：CDS 跨 reset 持久化深入研究
   - 場域：ACSAC、IEEE S&P workshop

3. **"Silent Spacecraft: Evading EVS-based Detection in cFS Missions"**
   - 重點：EVS filter 自我隱形 + hunt 韌性挑戰
   - 場域：DEF CON Aerospace Village

4. **"Threat Hunting in Mission Control: A Practical Framework for cFS + OpenC3"**
   - 重點：本研究產出的 hunt + sigma 規則套件
   - 場域：FIRST Conference、SANS

### 12.3 與業界協作

建議聯絡：
- **NASA Goddard cFS team** — 漏洞揭露 + 改進建議
- **Aerospace Corporation** — 整合至 SPARTA framework
- **OpenC3 Inc** — plugin 系統強化
- **CCSDS Working Group** — SDLS 推廣

---

## 附錄 A：參考文獻與資料來源

```
1. NASA cFS GitHub: https://github.com/nasa/cFS
2. cFE User's Guide: https://github.com/nasa/cFE/tree/main/docs
3. SPARTA Framework: https://sparta.aerospace.org/
4. CCSDS 355.0-B (SDLS): https://public.ccsds.org/
5. MITRE ATT&CK: https://attack.mitre.org/
6. OpenC3 COSMOS Docs: https://docs.openc3.com/
7. cFS Security Research Paper (Pavur et al., DEF CON 28): "Whispers Among the Stars"
8. NASA-STD-1006A: Spacecraft Cybersecurity (current revision)
```

---

## 附錄 B：威脅 ID 索引

完整 100 個威脅 ID 的快速索引：

| ID 範圍 | 類別 | 數量 |
|---------|------|------|
| T-001 ~ T-029 | 滲透 | 29 |
| T-030 ~ T-049 | 持久化 | 20 |
| T-050 ~ T-069 | 偷資料 | 20 |
| T-070 ~ T-089 | 影響 | 20 |
| T-090 ~ T-100 | 架構 | 11 |

---

## 附錄 C：相關 cFS 原始碼路徑速查

```
cFS/cfe/modules/es/                     # ES 服務
cFS/cfe/modules/evs/                    # EVS 服務
cFS/cfe/modules/sb/                     # SB 服務
cFS/cfe/modules/tbl/                    # TBL 服務
cFS/cfe/modules/time/                   # TIME 服務
cFS/cfe/modules/fs/                     # FS 服務

cFS/apps/ci_lab/                        # CI_LAB
cFS/apps/to_lab/                        # TO_LAB
cFS/apps/sch_lab/                       # SCH_LAB
cFS/apps/mm/                            # Memory Manager（若安裝）
cFS/apps/md/                            # Memory Dwell
cFS/apps/fm/                            # File Manager
cFS/apps/sc/                            # Stored Commands
cFS/apps/ds/                            # Data Storage
cFS/apps/hs/                            # Health & Safety
cFS/apps/cs/                            # Checksum
cFS/apps/lc/                            # Limit Checker
cFS/apps/cf/                            # CFDP

cFS/osal/                               # OSAL
cFS/psp/                                # PSP
```

---

*本威脅模型版本 1.0。隨研究進展與新 PoC 結果，將更新威脅目錄與優先序。*

*下一版預計納入：CS-08~CS-21 PoC 實作後的實證資料、hunt 韌性測試結果、完整 APT Kill Chain 攻擊演練 ToT。*
