# Log 鑑識與威脅狩獵手冊
## OpenC3 COSMOS + NASA cFS — POC-01~30 完整偵測指南

**版本**: 2.0  
**對應**: `integrated/` 整合目錄（POC-01~30 + Chain）  
**目標**: 紅隊攻擊後鑑識、藍隊持續威脅狩獵、SOC 偵測規則部署

---

## 目錄

1. [Log 來源清冊與蒐證優先序](#1-log-來源清冊與蒐證優先序)
2. [鑑識方法論](#2-鑑識方法論)
3. [按 PoC 偵測重點](#3-按-poc-偵測重點)
4. [跨來源關聯規則](#4-跨來源關聯規則)
5. [威脅狩獵腳本架構](#5-威脅狩獵腳本架構)
6. [Sigma 偵測規則](#6-sigma-偵測規則)
7. [Baseline 與差異偵測](#7-baseline-與差異偵測)
8. [事件回應劇本](#8-事件回應劇本)

---

## 1. Log 來源清冊與蒐證優先序

### 1.1 Log 來源優先序（由高到低）

| 優先 | 來源 | 揮發性 | 蒐證方式 | 可保留期 |
|------|------|--------|---------|---------|
| **P0** | Redis MONITOR | **極揮發** | 即時擷取至檔案（不停的 stream）| 0（即時）|
| **P0** | cFS EVS `/ram/cfe_evs.log` | **揮發**（容器重啟即遺失）| `docker exec strings` | tmpfs |
| **P1** | Docker stdout（各容器）| 中 | `docker logs --tail/--since` | json-file（預設）|
| **P1** | UDP 1234/1235 流量 | **極揮發** | `tcpdump -w` 持續錄製 | 視磁碟 |
| **P2** | Redis log stream `DEFAULT__openc3_log_messages` | 持久 | `XREVRANGE` | Redis maxmemory |
| **P2** | Traefik access log | 持久 | `docker logs openc3-cosmos-traefik` | json-file |
| **P3** | `users.acl` / `redis.conf` | 持久 | `docker exec cat` / volume copy | volume |
| **P3** | `plugin_instance.json` / `plugin.txt` | 持久 | filesystem | volume |
| **P3** | QuestDB 查詢歷史 | 持久 | `SELECT * FROM telemetry.query_log`（若啟用）| volume |
| **P4** | S3 `logs` bucket | 持久 | S3 `ListObjects` | bucket |

### 1.2 緊急蒐證指令（一次性備份所有揮發資料）

```bash
#!/bin/bash
# emergency_collect.sh — 在事件發生時立即執行
TS=$(date +%Y%m%d_%H%M%S)
OUT="/tmp/forensics_${TS}"
mkdir -p "$OUT"

# 1. Redis MONITOR（背景錄製 60 秒）
docker exec openc3-redis \
  redis-cli --user admin -a adminpassword MONITOR > "$OUT/redis_monitor.log" &
MONITOR_PID=$!

# 2. cFS EVS 即時提取
for c in $(docker ps --format '{{.Names}}' | grep -E 'cfs|operator'); do
  docker exec "$c" strings /ram/cfe_evs.log > "$OUT/${c}_evs.log" 2>/dev/null
  docker logs "$c" > "$OUT/${c}_stdout.log" 2>&1
done

# 3. Redis 完整匯出
docker exec openc3-redis \
  redis-cli --user admin -a adminpassword --rdb "$OUT/redis_dump.rdb" 2>/dev/null

# 4. 設定快照
docker exec openc3-redis \
  redis-cli --user admin -a adminpassword CONFIG GET '*' > "$OUT/redis_config.txt"
docker exec openc3-redis \
  redis-cli --user admin -a adminpassword ACL LIST > "$OUT/redis_acl.txt"

# 5. UDP 流量錄製（cFS 入口）
timeout 30 tcpdump -i any -w "$OUT/cfs_traffic.pcap" \
  'udp port 1234 or udp port 1235' 2>/dev/null &

# 6. Plugin 目錄完整備份
tar czf "$OUT/plugins.tar.gz" -C /path/to/cosmos-project plugins/

# 7. Container 狀態
docker ps -a > "$OUT/docker_ps.txt"
docker network inspect openc3-cosmos-network > "$OUT/docker_network.json"

# 等待背景任務
sleep 60
kill $MONITOR_PID 2>/dev/null
wait
echo "[+] 蒐證完成: $OUT"
```

---

## 2. 鑑識方法論

### 2.1 五層偵測模型

```
┌─────────────────────────────────────────┐
│  L5  業務影響層（任務盲目、遙測偽造）    │ ← OpenC3 UI 顯現
├─────────────────────────────────────────┤
│  L4  應用語意層（CCSDS 指令、SQL 語句）  │ ← cFS EVS, QuestDB log
├─────────────────────────────────────────┤
│  L3  認證授權層（ACL、Token、Session）   │ ← Redis ACL, JWT
├─────────────────────────────────────────┤
│  L2  協定層（HTTP, Redis, UDP）          │ ← MONITOR, tcpdump
├─────────────────────────────────────────┤
│  L1  網路層（src IP, port, packet）      │ ← Docker network, tcpdump
└─────────────────────────────────────────┘
```

每個 PoC 應在多層留下證據。**單層偵測不足**——必須跨層關聯。

### 2.2 偵測的三種訊號

| 訊號類型 | 範例 | 偵測方式 |
|---------|------|---------|
| **狀態偏差**（State Drift）| `loglevel=debug`, 新 ACL 帳號 | 與 baseline 比對 |
| **行為異常**（Behavioral Anomaly）| `scriptrunner` 執行 `FLUSHDB` | 角色 × 命令矩陣 |
| **時序模式**（Temporal Pattern）| 短時間 50 個 NOOP 封包 | 速率/突發偵測 |

### 2.3 偵測效益矩陣（按 PoC）

| PoC | 狀態偏差 | 行為異常 | 時序模式 | 推薦主軸 |
|-----|---------|---------|---------|---------|
| POC-01 | ★★★ | ★★ | ☆ | 狀態偏差（CONFIG GET 比對）|
| POC-02 | ★★★ | ★ | ☆ | 狀態偏差（ACL LIST 比對）|
| POC-03 | ☆ | ★★ | ★★★ | 時序（封包速率）|
| POC-04 | ☆ | ★★★ | ★★ | 行為（XADD 來源）|
| POC-05 | ☆ | ★★★ | ★ | 行為（admin 命令序列）|
| POC-06 | ☆ | ★★★ | ☆ | 行為（路徑模式）|
| POC-07 | ☆ | ★★★ | ★ | 行為（API 路徑）|
| POC-08 | ★★★ | ★★ | ★ | 狀態（plugin 清單比對）|
| POC-09 | ★★★ | ★ | ☆ | 狀態（檔案 hash）|
| POC-14 | ★★★ | ★★ | ☆ | 狀態（TOKEN 值監控）|
| POC-16 | ★ | ★★★ | ★★ | 行為（角色越權）|
| POC-18 | ☆ | ★★ | ★★★ | 時序（重複 SeqCount）|
| POC-19 | ★★★ | ★★ | ☆ | 狀態（TO_LAB dest_IP）|
| POC-20 | ☆ | ★ | ★★★ | 時序（封包突發）|
| POC-21 | ★★★ | ★ | ★★ | 狀態（TBL hash）|
| POC-22 | ☆ | ★★ | ★★ | 行為（多埠掃描）|
| POC-24 | ★★★ | ★★ | ☆ | 狀態（端口/插件）|
| POC-25 | ☆ | ★★★ | ★★ | 行為（EVS 屏蔽指令序列）|
| POC-26 | ★★ | ★★★ | ★★ | 行為（MM PEEK/POKE 頻率）|
| POC-27 | ★★★ | ★★ | ★ | 狀態（CDS registry 變化）|
| POC-28 | ★★★ | ★★★ | ★★ | 行為（ES_START_APP 載入 .so）|
| POC-29 | ★★★ | ★★ | ☆ | 狀態（CS baseline 重算）|
| POC-30 | ☆ | ★★★ | ★★ | 行為（CFDP PDU 異常流量）|

---

## 3. 按 PoC 偵測重點

### POC-01 — Redis CONFIG SET 竄改

**核心 IoC**：
- `loglevel` 由 `warning` 變為其他值
- `save` 變為 `""`（空字串）
- `slowlog-max-len` 為 `0`
- `users.acl` 修改時間異常

**偵測查詢**：
```bash
# 1. 設定狀態檢查（與 baseline 比對）
docker exec openc3-redis redis-cli --user admin -a adminpassword \
  CONFIG GET loglevel
# 預期 baseline: "warning"

# 2. MONITOR 即時偵測 CONFIG SET/REWRITE
docker exec openc3-redis redis-cli --user admin -a adminpassword MONITOR | \
  grep -E '"CONFIG"\s+"(SET|REWRITE)"'

# 3. 慢查詢日誌長度
docker exec openc3-redis redis-cli --user admin -a adminpassword \
  CONFIG GET slowlog-max-len
# 預期 baseline: "128" 或更高
```

**Detection Logic**:
```
ALERT IF:
  redis.config.loglevel NOT IN ('warning', 'notice')
  OR redis.config.save == ''
  OR redis.config.slowlog-max-len == 0
  OR MONITOR contains 'CONFIG REWRITE' from non-init source
```

---

### POC-02 — Redis ACL 後門帳號

**核心 IoC**：
- `users.acl` 出現非預期使用者
- 已知 baseline：`admin`, `openc3`, `scriptrunner`, `default`
- 新增帳號名稱常見模式：`svc_*`, `monitor`, `backup`, `_internal`

**偵測查詢**：
```bash
# 1. ACL 帳號清單
docker exec openc3-redis redis-cli --user admin -a adminpassword \
  ACL LIST > current_acl.txt
diff baseline_acl.txt current_acl.txt

# 2. MONITOR 偵測 ACL SETUSER
docker exec openc3-redis redis-cli --user admin -a adminpassword MONITOR | \
  grep -E '"ACL"\s+"(SETUSER|SAVE|DELUSER)"'

# 3. 檢查 users.acl 修改時間
docker exec openc3-redis stat /etc/redis/users.acl
```

**Detection Logic**:
```
EXPECTED_USERS = {'admin', 'openc3', 'scriptrunner', 'default'}
ALERT IF:
  ACL_LIST_users - EXPECTED_USERS NOT EMPTY
  OR (ACL SETUSER + ACL SAVE) within 60s window
```

---

### POC-03 / POC-18 / POC-22 — cFS 未認證 UDP 注入

**核心 IoC**：
- UDP 1234 收到來源 IP **不在白名單**（白名單：`openc3-operator` 容器 IP）
- 高速 NOOP 封包（>10 pps）
- 相同 SeqCount 重複（POC-18 特徵）
- 多個 UDP 埠（1234~1241）同時收到流量（POC-22 特徵）

**偵測查詢**：
```bash
# 1. tcpdump 持續監控 cFS 入口
docker exec <cfs_container> tcpdump -i any -nn 'udp port 1234' \
  -w /tmp/cilab.pcap &

# 2. 解析 SeqCount 重複（POC-18）
tcpdump -r cilab.pcap -X 2>/dev/null | \
  awk '/[0-9a-f]+:.*[0-9a-f]+/ {print substr($0, 53, 4)}' | \
  sort | uniq -c | sort -rn | awk '$1 > 1'

# 3. EVS 事件量突增（POC-20 flood）
docker exec <cfs_container> strings /ram/cfe_evs.log | \
  grep -c "buffer allocation failed"
```

**Detection Logic**:
```
EVS_FLOOD_THRESHOLD = 5  # 一分鐘內 EID 9 出現次數
SEQCOUNT_REPLAY_THRESHOLD = 3  # 同 SeqCount 重複次數
PORT_SCAN_THRESHOLD = 3  # 同 src 觸及不同 cFS UDP 埠數

ALERT IF:
  (EVS EID 9 count > EVS_FLOOD_THRESHOLD in 60s)  → POC-20
  OR (same CCSDS SeqCount seen > SEQCOUNT_REPLAY_THRESHOLD)  → POC-18
  OR (single src_ip touched > PORT_SCAN_THRESHOLD UDP ports in 1234-1241)  → POC-22
  OR (UDP 1234 src_ip NOT IN openc3_operator_ip)  → POC-03
```

---

### POC-19 — TO_LAB 遙測劫持

**核心 IoC**（單一最強訊號）：
- EVS Event ID 3：`TO telemetry output enabled for IP <ip>`
- IP **不是** baseline 值（通常是 OpenC3 operator 容器 IP 或 127.0.0.1）

**偵測查詢**：
```bash
# 唯一指標：grep 此事件
docker exec <cfs_container> strings /ram/cfe_evs.log | \
  grep "telemetry output enabled" | tail -10

# 變更歷史（時間序列）
docker logs <cfs_container> 2>&1 | \
  grep "telemetry output enabled" | \
  awk '{print $1, $NF}'
# 輸出範例：
# [12:34:56] 127.0.0.1   ← baseline
# [13:45:12] 10.66.66.6  ← 攻擊發生 ★
```

**Detection Logic**:
```
KNOWN_GOOD_TM_DESTS = {'127.0.0.1', '172.18.0.X'}  # OpenC3 operator
ALERT IF:
  EVS event "TO telemetry output enabled for IP X"
  AND X NOT IN KNOWN_GOOD_TM_DESTS
```

**信心度**: 此 IoC 接近 100% 準確（誤報極低，因為合法的 dest_IP 變更應極少）。

---

### POC-21 — SCH_LAB 排程表替換

**核心 IoC**（雙訊號關聯）：
- EVS EID 12：`File Loaded to 'SCH_LAB.Schedule' Table`（攻擊事件）
- + 隨後 OpenC3 遙測停止更新（影響）
- + `/cf/sch_lab_table.tbl` 檔案 hash 變化

**偵測查詢**：
```bash
# 1. EVS TBL Load 事件
docker exec <cfs_container> strings /ram/cfe_evs.log | \
  grep "File Loaded to.*SCH_LAB"

# 2. 檔案 hash 比對
docker exec <cfs_container> sha256sum /cf/sch_lab_table.tbl
# 與 baseline hash 比對

# 3. 遙測流量速率（HK 應每秒 1~10 個封包）
timeout 10 docker exec <cfs_container> tcpdump -i any -nn 'udp port 1235' 2>/dev/null | wc -l
# < 5 即為異常
```

**Detection Logic**:
```
NORMAL_HK_RATE_PPS = 5  # 正常下限
ALERT IF:
  EVS EID 12 with table='SCH_LAB.Schedule' (NOT initial load)
  OR sha256(/cf/sch_lab_table.tbl) != baseline_hash
  OR HK packet rate < NORMAL_HK_RATE_PPS for 60s
```

---

### POC-04 — Redis XADD 遙測偽造

**核心 IoC**：
- `XADD` 至 `DEFAULT__DECOM__*` stream，**來源使用者非 cmd-tlm-api 服務**
- 注入封包與正常 cFS 封包的時間戳間隔異常

**偵測查詢**：
```bash
# MONITOR 過濾 XADD 至 DECOM
docker exec openc3-redis redis-cli --user admin -a adminpassword MONITOR | \
  grep -E '"XADD"\s+"DEFAULT__DECOM__'

# Stream 內容檢查（最後 10 筆）
docker exec openc3-redis redis-cli --user openc3 -a openc3password \
  XREVRANGE DEFAULT__DECOM__CFS__HEALTH_TLM + - COUNT 10
```

**Detection Logic**:
```
LEGITIMATE_DECOM_WRITERS = {'cmd-tlm-api'}  # 由 connection name 識別
ALERT IF:
  XADD to stream matching 'DEFAULT__DECOM__*'
  AND CLIENT NAME NOT IN LEGITIMATE_DECOM_WRITERS
```

---

### POC-05 — 憑證收割

**核心 IoC**：
- `admin` 使用者短時間內執行：`ACL LIST` + `CONFIG GET *` + `KEYS *`
- 上述指令序列在 5 秒內接連發生

**偵測查詢**：
```bash
docker exec openc3-redis redis-cli --user admin -a adminpassword MONITOR | \
  awk '/admin/ && /(ACL|CONFIG|KEYS)/ {print}'
```

**Detection Logic**:
```
RECON_COMMANDS = {'ACL LIST', 'CONFIG GET *', 'KEYS *', 'INFO'}
ALERT IF:
  user='admin' AND 3+ RECON_COMMANDS within 10s window
```

---

### POC-08 / POC-24 — 惡意 Plugin 安裝

**核心 IoC**：
- `plugins/DEFAULT/` 出現新 `.gem` 檔案
- `plugin.txt` 含 `MICROSERVICE` 行（非預期）
- `MICROSERVICE` 內 `CMD` 含 `bash`, `nc`, `python -c`, `eval`, `/dev/tcp`
- TCP 端口 `2950`（POC-24 特徵）

**偵測查詢**：
```bash
# 1. Plugin 檔案清單比對
ls -la cosmos-project/plugins/DEFAULT/*.gem | \
  awk '{print $NF}' > current_plugins.txt
diff baseline_plugins.txt current_plugins.txt

# 2. plugin.txt 可疑行
grep -rE "MICROSERVICE|bash|/dev/tcp|nc -|eval" \
  cosmos-project/plugins/DEFAULT/*/plugin.txt

# 3. 端口 2950 檢查
nc -z 127.0.0.1 2950 && echo "ALERT: backdoor port open"

# 4. operator 容器中 ruby/python 子程序
docker exec openc3-operator ps -ef | grep -E "ruby.*proxy|python.*-c"
```

**Detection Logic**:
```
KNOWN_PLUGINS = ['openc3-cosmos-cfs', 'openc3-cosmos-demo', ...]
DANGEROUS_CMDS = ['bash', '/dev/tcp', 'nc -', 'eval', 'python -c']
ALERT IF:
  new .gem in plugins/ NOT IN KNOWN_PLUGINS
  OR plugin.txt contains DANGEROUS_CMDS
  OR TCP port 2950 listening
  OR Traefik route '/system-status' exists
```

---

### POC-09 — Volume Backdoor

**核心 IoC**：
- `plugins/DEFAULT/` 內 `.rb` / `.json` 檔案 hash 變化
- 修改時間在預期維護窗外

**偵測查詢**：
```bash
# 全目錄 hash 監控
find cosmos-project/plugins/DEFAULT -type f \( -name "*.rb" -o -name "*.json" -o -name "*.txt" \) \
  -exec sha256sum {} \; | sort > current_hashes.txt
diff baseline_hashes.txt current_hashes.txt
```

---

### POC-14 — OPENC3__TOKEN 竄改

**核心 IoC**：
- `OPENC3__TOKEN` 值改變
- OpenC3 API 突然全面回傳 401

**偵測查詢**：
```bash
# Token 值監控
docker exec openc3-redis redis-cli --user openc3 -a openc3password \
  GET OPENC3__TOKEN | sha256sum

# API 健康檢查
curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: openc3service" \
  http://127.0.0.1:2900/openc3-api/plugins
```

---

### POC-16 — scriptrunner 越權

**核心 IoC**：
- `scriptrunner` 使用者執行：`FLUSHDB`, `KEYS *`, `GET OPENC3__TOKEN`, 任何 `SET` 至非 `script-*` key

**偵測查詢**：
```bash
docker exec openc3-redis redis-cli --user admin -a adminpassword MONITOR | \
  awk '/scriptrunner/ {print}' | \
  grep -E "FLUSHDB|FLUSHALL|GET OPENC3__|KEYS"
```

**Detection Logic**:
```
SCRIPTRUNNER_ALLOWED_KEYS = ['running-script:*', 'script-api:*']
ALERT IF:
  user='scriptrunner' AND command IN ('FLUSHDB', 'FLUSHALL')
  OR (user='scriptrunner' AND GET key NOT MATCHING SCRIPTRUNNER_ALLOWED_KEYS)
```

> **緊急**：scriptrunner 執行 FLUSHDB 即代表 ACL 被繞過，立即重啟 init 容器。

---

### POC-06 / POC-07 / POC-17 — Web/HTTP 探測

**核心 IoC**（URL pattern）：
- `/api/http/routers`, `/api/rawdata` （Traefik recon - POC-06）
- `/script-api/scripts/*/run` 從非 admin 來源（POC-07）
- `/openc3-api/plugins?scope=DEFAULT` 大量列舉（POC-17）

**偵測查詢**：
```bash
# Traefik access log 模式
docker logs openc3-cosmos-traefik 2>&1 | \
  grep -E "GET /api/(http|rawdata)|POST /script-api" | tail -20

# Rate-based: 同 IP 1 分鐘內 > 30 次 GET /openc3-api
docker logs openc3-cosmos-traefik 2>&1 | \
  grep "/openc3-api" | \
  awk '{print $1}' | sort | uniq -c | sort -rn | head -5
```

---

### POC-11 — S3 接管

**核心 IoC**：
- `PutObject` 至 `tools` bucket（HTML 替換）
- `DeleteObject` 至 `logs` bucket
- 大量 `GetObject` 從非 cmd-tlm-api 來源

**偵測查詢**：
```bash
# Versitygw 容器日誌
docker logs openc3-minio 2>&1 | \
  grep -E "PUT.*tools|DELETE.*logs"
```

---

### POC-13 — QuestDB 攻擊

**核心 IoC**：
- `DROP TABLE` 出現於 query log
- `/imp` 端點被 non-cmd-tlm-api 來源呼叫
- 大量 `/exp` 匯出（資料外洩）

**偵測查詢**：
```bash
# QuestDB 容器日誌
docker logs openc3-tsdb 2>&1 | \
  grep -E "DROP\s+TABLE|imp\?|exp\?"
```

---

## 4. 跨來源關聯規則

某些攻擊**單一來源不夠決定性**，需要關聯。

### Rule R1：APT 攻擊鏈（POC-05 → POC-02 → POC-03）

```
WINDOW = 5 minutes
TRIGGER:
  Step 1: redis.user='admin' executes ACL LIST + CONFIG GET   (POC-05 recon)
  Step 2: redis.user='admin' executes ACL SETUSER + ACL SAVE  (POC-02 persist)
  Step 3: cfs.evs contains "telemetry output enabled" non-127.0.0.1  (POC-19 hijack)
ALL within WINDOW → APT chain confirmed
```

### Rule R2：Plugin 後門部署（POC-08 + POC-24）

```
WINDOW = 2 minutes
TRIGGER:
  Step 1: HTTP POST /openc3-api/plugins/install
  Step 2: NEW .gem file appears in plugins/DEFAULT/
  Step 3: NEW listening port appears (e.g. 2950)
ANY 2+ → suspicious plugin install
```

### Rule R3：cFS 任務盲目（POC-19 + POC-21）

```
TRIGGER:
  Indicator A: EVS EID 3 "telemetry output enabled" with non-baseline IP
  Indicator B: HK telemetry rate drops below baseline / 2
  Indicator C: EVS EID 12 "File Loaded to 'SCH_LAB.Schedule'"
ANY 2+ within 5 min → mission blackout suspected
```

### Rule R4：橫向移動跡象（POC-22 + POC-08）

```
TRIGGER:
  Indicator A: same src_ip probes UDP 1234~1241 within 60s
  Indicator B: same src_ip later submits plugin upload
A → B within 30 min → recon-then-foothold pattern
```

---

## 5. 威脅狩獵腳本架構

```
integrated/
├── POC-01_redis_config_write/
│   ├── poc_01_redis_config_write.py   POC 腳本
│   ├── hunt_poc01_redis_config.py     專屬獵捕/鑑識
│   └── POC-01_DOCUMENT.md             技術文件
├── POC-02_redis_acl_backdoor/         （同結構 × 30）
├── ...（POC-03 ~ POC-30）
├── CHAIN_02_03_05/
└── _shared/
    ├── hunt_master.sh                 總控
    ├── hunt_all.sh                    一鍵獵捕
    ├── baseline_snapshot.sh           建立 baseline 快照
    ├── baseline_v2.sh                 擴充版 baseline
    ├── emergency_collect.sh           事件發生時緊急蒐證
    ├── forensic_collection.sh         鑑識收集（9 段）
    ├── ioc_indicators.json            IOC 指標庫
    ├── realtime_redis_detector.py     Redis 即時偵測
    ├── cfs_packet_analyzer.py         cFS 封包分析
    ├── sigma_rules/                   Sigma 偵測規則
    │   ├── sigma_openc3_redis_abuse.yaml
    │   ├── sigma_cfs_command_injection.yaml
    │   ├── sigma_container_persistence.yaml
    │   ├── sigma_openc3_web_abuse.yaml
    │   └── sigma_rules_supplementary.yaml
    └── log_samples/                   日誌樣本
```

實作見 `integrated/` 目錄下各 POC 資料夾與 `_shared/` 共用資源。

---

## 6. Sigma 偵測規則

採用 Sigma generic format，可轉換至 Splunk/ELK/Sentinel。詳見 `threat_hunting/sigma_rules.yaml`。

涵蓋的規則：

| Rule ID | 標題 | 對應 PoC |
|---------|------|---------|
| OPENC3-001 | Redis CONFIG REWRITE 異常 | POC-01 |
| OPENC3-002 | Redis ACL SETUSER + SAVE 序列 | POC-02 |
| OPENC3-003 | scriptrunner 執行高權限指令 | POC-16 |
| OPENC3-004 | XADD 至 DECOM stream（非授權來源）| POC-04 |
| OPENC3-005 | OPENC3__TOKEN key 異動 | POC-14 |
| CFS-001    | TO_LAB ENABLE_OUTPUT 至非白名單 IP | POC-19 |
| CFS-002    | CI_LAB buffer allocation failed 突發 | POC-20 |
| CFS-003    | SCH_LAB.Schedule TBL 重新載入 | POC-21 |
| CFS-004    | UDP 多埠（1234~1241）掃描 | POC-22 |
| CFS-005    | CCSDS SeqCount 重複（重放）| POC-18 |
| WEB-001    | Traefik /api/http/routers 列舉 | POC-06 |
| WEB-002    | ScriptRunner POST /scripts/*/run 異常 | POC-07 |
| FS-001     | plugins/DEFAULT 新 .gem 檔案 | POC-08 |
| FS-002     | plugin.txt 含 dangerous command | POC-08, POC-24 |
| FS-003     | 監聽端口 2950 開啟 | POC-24 |

---

## 7. Baseline 與差異偵測

### 7.1 Baseline 應包含

```bash
# baseline_v2.sh 建立的快照：
baseline/
├── redis_config.txt           CONFIG GET *
├── redis_acl.txt              ACL LIST
├── redis_keys_count.txt       DBSIZE per pattern
├── cfs_evs_baseline.log       /ram/cfe_evs.log 初始
├── cfs_tbl_hashes.txt         所有 /cf/*.tbl SHA256
├── plugins_inventory.txt      ls -la plugins/DEFAULT/
├── plugins_hashes.txt         find plugins/ -type f hashes
├── tcp_ports.txt              netstat -tln
├── traefik_routers.json       /api/http/routers
└── compose_services.txt       docker compose config services
```

### 7.2 差異偵測流程

```bash
# 每小時跑一次
./baseline_v2.sh /tmp/baseline_current

# 與 golden baseline 比對
diff -r /tmp/baseline_golden /tmp/baseline_current > drift.diff
[ -s drift.diff ] && echo "[!] Configuration drift detected" && cat drift.diff
```

---

## 8. 事件回應劇本

### 8.1 場景：偵測到 POC-19（TO_LAB 劫持）

```
1. 隔離：tcpdump 立即錄製 UDP 1234/1235
2. 確認：docker logs <cfs> | grep "telemetry output enabled"
3. 蒐證：emergency_collect.sh
4. 還原：發送 ENABLE_OUTPUT 設回原 IP
5. 根因：檢查 plugin_instance.json 是否被改、scriptrunner ACL 是否異常
6. 強化：考慮在 TO_LAB 修改 dest_IP 白名單（程式碼層）
```

### 8.2 場景：偵測到 POC-02（Redis ACL 後門）

```
1. 蒐證：redis-cli ACL LIST > evidence.txt
2. 隔離：Network policy 阻斷 6379 對外
3. 撤銷：redis-cli ACL DELUSER <backdoor_user> + ACL SAVE
4. 強化：將 users.acl 設定為 read-only mount
5. 監控：對 ACL SETUSER 全程 alert
```

### 8.3 場景：偵測到 POC-21（SCH_LAB 替換）

```
1. 立即還原：docker cp <baseline.tbl> <cfs>:/cf/sch_lab_table.tbl
2. 重啟 cFS：docker restart <cfs_container>
3. 確認：HK 遙測恢復至基線速率
4. 根因：誰有 docker exec 權限？檢查 audit log
5. 強化：cFS 容器 read-only filesystem，/cf 改為唯讀（除非啟動時）
```

---

## 9. POC-25~30 偵測重點補充

### POC-25 — EVS Silent Mode

**核心 IoC**：EVS 收到 `DISABLE_APP_EVENT_TYPE` / `ADD_EVENT_FILTER`（mask=0xFFFF）/ `CLEAR_LOG` 指令

```bash
docker logs <cfs_container> 2>&1 | grep -E "DISAPPENTTYPE|ADDFILTER|CLEARLOG"
```

**Detection Logic**: EVS 設定變更指令出現即為高度可疑（正常營運極少執行）。

### POC-26 — MM Arbitrary R/W

**核心 IoC**：MONITOR 或 EVS 出現 MM_PEEK / MM_POKE / DUMP_IN_EVENT 指令

```bash
docker logs <cfs_container> 2>&1 | grep -E "MM_PEEK|MM_POKE|DUMP_IN_EVENT"
```

### POC-27 — CDS Persistent Implant

**核心 IoC**：CDS registry 出現新條目（與 baseline 比對）

```bash
# ES DUMP_CDS_REGISTRY 比對 baseline
docker exec <cfs> cat /cf/cfe_cds_reg.log | diff baseline_cds_reg.log -
```

### POC-28 — ES Arbitrary Code Execution

**核心 IoC**：EVS 出現 `ES_START_APP` 事件，載入非預期 .so 檔

```bash
docker logs <cfs_container> 2>&1 | grep -E "START_APP|RELOAD_APP|SHELL_CMD"
```

### POC-29 — CS Checksum Bypass

**核心 IoC**：CS 被 disable 後又 recompute baseline 再 enable（攻擊鏈特徵）

```bash
docker logs <cfs_container> 2>&1 | grep -E "CS_DISABLE|RECOMPUTE|CS_ENABLE"
```

### POC-30 — CFDP Bidirectional Backdoor

**核心 IoC**：CF_TX_FILE 指向敏感路徑、CFDP PDU 從非預期來源

```bash
docker logs <cfs_container> 2>&1 | grep -E "CF_TX_FILE|CF_RX_FILE|CFDP_PDU"
```

---

*本鑑識手冊與 `integrated/` 整合目錄配套使用。所有 hunt 腳本應由 SOC 定期執行（建議每 5 分鐘），baseline 應每週更新。*
