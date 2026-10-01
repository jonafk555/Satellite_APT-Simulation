# Satellite APT Simulation

OpenC3 COSMOS 與 NASA cFS 整合環境的 APT 安全研究、攻擊面驗證、威脅獵捕與鑑識資料庫。

本專案的核心目標，是在**獲得明確授權的隔離實驗環境**中，將衛星地面系統與飛行軟體可能遭遇的攻擊面轉化為可重現的研究案例，並同時保留藍隊可以使用的獵捕腳本、鑑識指南及模擬結果。

## 專案定位

這是一個以檔案與實驗產物為主的研究 repository，包含：

- 30 個 POC，涵蓋 OpenC3 COSMOS、Redis、Traefik、Plugin、S3、QuestDB、Docker 與 NASA cFS。
- 24 個目前已實作的 `hunt_poc_*.py` 威脅獵捕／鑑識腳本。
- POC-02、POC-03、POC-05 的整合攻擊鏈。
- 威脅模型、鑑識指南、POC 操作手冊與攻擊鏈分析文件。
- 實驗執行產生的 JSON 結果、封包／HTTP 擷取、外洩檔案與測試結果。

目前 repository **不包含**完整的 OpenC3/cFS 部署檔、Docker Compose、Python 依賴鎖定檔或一鍵建置環境。因此，靶場服務需由外部環境另行準備；本專案中的參數預設值只代表常見的本機研究配置，不代表任何實際部署。

## 目錄結構

```text
.
├── poc/                         # 主要 POC 與攻擊鏈腳本（POC-01～30）
│   └── run_all_poc.sh           # 依序執行 POC 的輔助腳本
├── scripts/
│   └── hunt_scripts/             # 威脅獵捕與鑑識腳本
├── apt_research/                # 研究封裝、副本與 POC 執行結果
│   ├── poc/                     # POC 的研究副本
│   ├── hunt_scripts/             # 獵捕腳本副本
│   ├── poc/poc_results/          # 已保存的 POC JSON、擷取與 payload 產物
│   ├── CFS_APT_THREAT_MODEL.md  # cFS APT 威脅模型
│   ├── LOG_FORENSICS_GUIDE.md   # Log 鑑識與威脅狩獵指南
│   └── POC_HANDBOOK.md          # POC 操作手冊
├── simulation/
│   ├── poc_results/              # 模擬執行結果（142 個 JSON 結果）
│   └── poc_test_results/         # 測試／驗證執行結果（94 個 JSON 結果）
├── docs/
│   ├── guides/                   # 攻擊鏈、威脅模型、鑑識與操作指南
│   ├── notes/                    # 研究筆記
│   └── ppt/                      # 衛星安全研究簡報 PDF
├── template/                    # 研究筆記模板
├── CONTRIBUTE.md                # 分支、Commit 與 PR 規範
└── README.md                    # 本文件
```

`apt_research/` 與 `docs/guides/` 內有部分較早期的整理版本；若路徑或內容互相矛盾，請以目前實際存在的檔案、腳本 `--help` 輸出及本 README 為準。舊文件中提到的 `integrated/`、Sigma 規則目錄與 IOC JSON 在目前工作樹中並不存在。

## POC 總覽

### OpenC3／COSMOS 與周邊服務：POC-01～17

| 編號 | 主題 | 主要目標 |
|---|---|---|
| POC-01 | Redis CONFIG 竄改 | Redis 設定與持久化行為 |
| POC-02 | Redis ACL 後門 | ACL 使用者與權限 |
| POC-03 | cFS 命令注入 | CI_LAB UDP 入口 |
| POC-04 | 遙測偽造 | Redis Stream 遙測資料 |
| POC-05 | 憑證收割 | `.env`、Redis 與服務憑證 |
| POC-06 | Traefik 路由劫持 | Traefik API／路由設定 |
| POC-07 | Script Runner RCE | OpenC3 Script Runner API |
| POC-08 | 惡意 Plugin 安裝 | OpenC3 Plugin 系統 |
| POC-09 | Operator Volume 後門 | Docker volume／Plugin 檔案 |
| POC-10 | Secret Key 偽造 | `SECRET_KEY_BASE` 與簽章資料 |
| POC-11 | S3 Bucket 接管 | Minio／Versitygw 及匯出資料 |
| POC-12 | TLS 明文嗅探 | HTTP、WebSocket 與封包擷取 |
| POC-13 | QuestDB 利用 | QuestDB HTTP／SQL 介面 |
| POC-14 | Redis Token 竄改 | OpenC3 Token 相關資料 |
| POC-15 | 容器重啟復活 | Docker restart policy 與 volume 持久化 |
| POC-16 | ScriptRunner ACL 越權 | Redis ACL 與可達 key |
| POC-17 | Demo Plugin 列舉 | Plugin、API、UDP 與 Redis 資訊暴露 |

### NASA cFS 與 CCSDS：POC-18～30

| 編號 | 主題 | 主要目標 |
|---|---|---|
| POC-18 | CCSDS 重放／偽冒 | CI_LAB 封包與來源驗證 |
| POC-19 | TO_LAB 遙測劫持 | 遙測輸出目的地與收集 |
| POC-20 | CI_LAB 畸形封包 | 封包長度、解析與洪水行為 |
| POC-21 | SCH_LAB 表格替換 | 排程表檔案與容器內部署 |
| POC-22 | cFS 多 CPU 掃描 | 多 CPU UDP 端口與注入面 |
| POC-23 | 建置安全稽核 | CMake、編譯選項與容器設定 |
| POC-24 | 路由後門啟用 | Plugin gem 與路由／後門內容 |
| POC-25 | EVS 隱形模式 | 事件抑制、過濾與日誌可見性 |
| POC-26 | MM 任意讀寫 | Memory Manager 命令與記憶體操作 |
| POC-27 | CDS 持久植入 | Critical Data Store 與重啟持久性 |
| POC-28 | ES 任意執行 | Executive Services 應用程式控制 |
| POC-29 | CS 校驗和繞過 | Checksum 設定與完整性檢查 |
| POC-30 | CFDP 雙向後門 | CF／CFDP 傳輸、檔案與命令鏈 |

### 整合攻擊鏈

`poc/poc_chain_02_03_05.py` 將三個階段串起來：

```text
POC-05 憑證收割 → POC-02 Redis ACL 後門 → POC-03 cFS 命令注入
```

這是用於研究攻擊序列與跨元件證據關聯的實驗腳本；它不是通用的自動化部署工具。

## 環境與依賴

腳本沒有集中式依賴檔，實際 import 會依 POC 而不同。常見需求包括：

- Python 3.8+，建議使用 Python 虛擬環境。
- `redis`：Redis 相關 POC 與獵捕腳本。
- `requests`：OpenC3、Traefik、QuestDB、S3 API 等 HTTP 介面。
- `boto3`：S3／Minio／Versitygw 相關 POC。
- `scapy`：部分封包處理或擷取流程。
- `pyyaml`：若外部研究流程需要 YAML 規則或設定解析。
- Docker CLI：POC-09、POC-15、POC-21、POC-23、POC-25～30 等部分流程會呼叫 Docker。
- OpenC3 COSMOS 與 NASA cFS／cFE 靶場，以及對應的 Redis、Traefik、S3、QuestDB 服務。

請依你的靶場和選定 POC 安裝最小必要套件，不要把靶場密碼、API key 或 `.env` 提交到 repository。由於本專案沒有鎖定依賴版本，執行前應自行記錄 Python、套件、OpenC3、cFS 與 Docker 版本。

## 快速開始

### 1. 建立隔離環境

先準備只允許研究者存取的 OpenC3/cFS 測試環境，確認 Redis、CI_LAB、TO_LAB、Traefik、Plugin、S3 與 QuestDB 的位址、端口、帳號和復原方式。建立虛擬環境後，再安裝所選腳本需要的套件。

```bash
cd Satellite_APT-Simulation
python3 -m venv .venv
source .venv/bin/activate
python3 --version
```

### 2. 先查看腳本介面

不要直接執行主動式 POC；先確認參數與預設值：

```bash
python3 poc/poc_01_redis_config_write.py --help
python3 poc/poc_03_cfs_command_injection.py --help
python3 poc/poc_15_container_restart_revival.py --help
python3 scripts/hunt_scripts/hunt_poc_01_redis_config_write.py --help
```

### 3. 建立結果目錄並執行單一研究案例

POC 通常會接受 `--output-dir`，將證據與摘要輸出至指定目錄。以下只展示介面形式；請先替換為你已授權的靶場參數，並確認該 POC 的清理流程：

```bash
mkdir -p ./artifacts/local-poc-01
python3 poc/poc_01_redis_config_write.py \
  --redis-host 127.0.0.1 \
  --redis-port 6379 \
  --output-dir ./artifacts/local-poc-01
```

POC-01 與 POC-02 提供對應清理腳本：

```bash
python3 poc/poc_01_cleanup.py --help
python3 poc/poc_02_cleanup.py --help
```

### 4. 執行獵捕與鑑識

獵捕腳本主要以唯讀檢查、日誌分析、端口／封包監看和檔案完整性比對為主，但仍須逐一查看 `--help` 及原始碼，確認指定模式是否會建立網路連線或執行 Docker 命令。

```bash
python3 scripts/hunt_scripts/hunt_poc_01_redis_config_write.py \
  --redis-host 127.0.0.1 \
  --redis-port 6379 \
  --output-json ./artifacts/hunt-poc-01.json

python3 scripts/hunt_scripts/hunt_poc_03_cfs_command_injection.py \
  --cfs-host 127.0.0.1 \
  --ci-port 1234 \
  --evs-log /path/to/cfe_evs.log \
  --output-json ./artifacts/hunt-poc-03.json
```

### 5. 批次腳本

`poc/run_all_poc.sh` 會批次呼叫多個 POC。它不會替你建立安全靶場，也不代表所有 POC 都是唯讀或可安全連續執行；執行前請閱讀腳本內容、確認目標與快照／還原方案。

```bash
sed -n '1,240p' poc/run_all_poc.sh
./poc/run_all_poc.sh --help  # 若目前版本提供 help
```

## 研究文件導覽

| 文件 | 內容 |
|---|---|
| [POC 操作手冊](apt_research/POC_HANDBOOK.md) | POC-01～30 的研究目的、參數、痕跡與調查方向 |
| [cFS APT 威脅模型](apt_research/CFS_APT_THREAT_MODEL.md) | 資產、信任邊界、cFE/cFS 攻擊面、STRIDE、ATT&CK 與緩解方向 |
| [Log 鑑識指南](apt_research/LOG_FORENSICS_GUIDE.md) | Log 來源、偵測模型、跨來源關聯與事件回應劇本 |
| [攻擊鏈戰術分析](docs/guides/ATTACK_CHAIN_TACTICAL_ANALYSIS.md) | POC-02／03／05 攻擊鏈的技術分析 |
| [攻擊鏈 walkthrough](docs/guides/ATTACK_CHAIN_WALKTHROUGH.md) | 攻擊鏈的步驟與觀察重點 |
| [研究筆記模板](template/research_note.template.md) | 新增研究紀錄時使用的格式 |
| [貢獻規範](CONTRIBUTE.md) | 分支、Commit 與 Pull Request 規則 |
| [研究簡報](docs/ppt/satellite_security_slide.pdf) | 衛星安全研究簡報 |

## 結果與產物

`simulation/` 保存既有實驗產物，主要分為：

- `simulation/poc_results/`：較早的 POC 執行結果，共 142 個 JSON 結果，另含 POC-11 外洩檔案、POC-12 擷取資料、C/C++ 測試來源與測試 Plugin gem。
- `simulation/poc_test_results/`：另一批測試／驗證結果，共 94 個 JSON 結果，結構與 `poc_results/` 類似。
- `apt_research/poc/poc_results/`：研究封裝目錄內的結果副本與相關產物。

結果檔可能含有測試環境中的 token、HTTP header、封包、檔案內容或服務設定。分享前應先檢查並遮蔽敏感資料；不要把這些產物視為通用 IOC 或生產環境證據。

## 驗證與限制

目前工作樹未提供正式的測試套件或 CI 設定；README 也不宣稱 POC 在任何特定 OpenC3/cFS 版本上必然成功。建議每次研究記錄：

1. 目標靶場版本、容器狀態、網路拓撲和快照時間。
2. 執行的確切命令、參數、環境變數和操作者。
3. POC 的成功／失敗／部分成功狀態，以及服務是否受到影響。
4. 清理與還原結果，包含設定、ACL、檔案、volume、路由、遙測目的地與容器狀態。
5. 獵捕腳本的輸入來源、觀察期間、告警與誤報限制。

靜態閱讀、`--help` 或語法檢查不能證明靶場可連線、漏洞存在、攻擊結果成立，亦不能替代人工復原檢查。

## 研究安全基線

- 僅使用隔離靶場與測試帳號；不要重用生產憑證。
- 對會修改狀態的 POC，先建立 Redis、Docker volume、Plugin、cFS 檔案與表格的可復原快照。
- 優先在 dry-run、audit、唯讀或離線分析模式驗證假設。
- 限制測試來源 IP、UDP 端口和執行時間，避免把洪水／畸形封包案例擴散到非目標網段。
- 每個改變狀態的 POC 都要先確認對應的 cleanup 或人工還原步驟。
- 結果和研究筆記不得包含未遮蔽的密碼、token、私鑰或第三方資料。

## 參考資料

- [OpenC3 COSMOS Documentation](https://docs.openc3.io/)
- [NASA Core Flight System](https://nasa.github.io/cFS/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [CCSDS](https://public.ccsds.org/)
- [Redis Security](https://redis.io/docs/management/security/)
- [Docker Security](https://docs.docker.com/engine/security/)
- [Sigma](https://sigmahq.io/)

## 貢獻

請先閱讀 [CONTRIBUTE.md](CONTRIBUTE.md)。新增 POC、獵捕腳本或研究筆記時，應附上研究範圍、授權／靶場條件、依賴、執行參數、證據格式、清理方法與已知限制；不要提交真實秘密或未經整理的生產資料。
