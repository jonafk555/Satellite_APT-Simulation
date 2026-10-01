# POC 教學手冊 — 使用指令與攻擊痕跡調查
## OpenC3 COSMOS + NASA cFS Security Research Handbook

**版本**: 1.0  
**更新**: 2026-05-04  
**範圍**: POC-01 ~ POC-30（30 個攻擊驗證 + 1 個攻擊鏈）  
**用途**: 紅隊操作手冊、藍隊鑑識調查參考、SOC 事件回應

---

## 目錄

| 分類 | POC 編號 |
|------|---------|
| **Redis 攻擊** | POC-01, 02, 04, 05, 14, 16 |
| **Web/API 攻擊** | POC-06, 07, 08, 09, 10, 11, 13, 17, 24 |
| **網路/協定攻擊** | POC-12, 15 |
| **cFS 命令注入** | POC-03, 18, 19, 20, 21, 22, 23 |
| **cFS 深層攻擊** | POC-25, 26, 27, 28, 29, 30 |
| **攻擊鏈** | CHAIN-02-03-05 |

## 環境變數快速設定

```bash
export REDIS_HOST=127.0.0.1
export REDIS_PORT=6379
export CFS_HOST=127.0.0.1
export CI_PORT=1234
export COSMOS_URL=http://127.0.0.1:2900
export CFS_CONTAINER=openc3-operator
```

---

## POC-01: Redis CONFIG 竄改 / Redis CONFIG Tampering

**目標**: `Redis 6379`  
**MITRE ATT&CK**: T1547, T1562.001  
**位置**: `integrated/POC-01_*/`

### 執行指令

```bash
cd integrated/POC-01_*/
python3 poc_01_redis_config_write.py --redis-host 172.18.0.3
```

### 清理/還原

```bash
python3 poc_01_cleanup.py --redis-host 172.18.0.3
```

### 攻擊痕跡調查

```bash
# redis-cli CONFIG GET loglevel  # 預期 warning
# redis-cli CONFIG GET save  # 預期非空
# redis-cli CONFIG GET slowlog-max-len  # 預期 ≥128
```

### 攻擊指標（IoC）

- CONFIG SET loglevel debug（反鑑識）
- CONFIG SET save ''（停用 RDB 持久化）
- CONFIG SET slowlog-max-len 0（清除慢查詢）
- CONFIG REWRITE（寫入磁碟持久化）

---

## POC-02: Redis ACL 後門 / Redis ACL Backdoor

**目標**: `Redis ACL`  
**MITRE ATT&CK**: T1136, T1098  
**位置**: `integrated/POC-02_*/`

### 執行指令

```bash
cd integrated/POC-02_*/
python3 poc_02_redis_acl_backdoor.py --redis-host 172.18.0.3
```

### 清理/還原

```bash
python3 poc_02_cleanup.py --redis-host 172.18.0.3
```

### 攻擊痕跡調查

```bash
# redis-cli ACL LIST  # 比對 baseline 帳號清單
# redis-cli ACL GETUSER svc_monitor  # 檢查後門帳號
# stat /etc/redis/users.acl  # 檢查修改時間
```

### 攻擊指標（IoC）

- ACL SETUSER svc_monitor on >password ~* +@all
- ACL SAVE（持久化至 users.acl）
- 後門帳號名稱：svc_monitor / backup / _internal

---

## POC-03: cFS 命令注入 / cFS Command Injection

**目標**: `CI_LAB UDP 1234`  
**MITRE ATT&CK**: T1059, T1071  
**位置**: `integrated/POC-03_*/`

### 執行指令

```bash
cd integrated/POC-03_*/
python3 poc_03_cfs_command_injection.py --cfs-host 127.0.0.1 --ci-port 1234
```

### 攻擊痕跡調查

```bash
# tcpdump -i any 'udp port 1234' -w cilab.pcap
# docker logs <cfs> | grep -E 'NOOP|TIME'
# strings /ram/cfe_evs.log | grep -i 'command'
```

### 攻擊指標（IoC）

- CCSDS 封包注入至 UDP 1234（無認證）
- CFE_ES_NOOP / CFE_TIME_SET_MET 指令
- TO_LAB 遙測重定向

---

## POC-04: 遙測偽造 / Telemetry Forgery via XADD

**目標**: `Redis Streams`  
**MITRE ATT&CK**: T1565.002  
**位置**: `integrated/POC-04_*/`

### 執行指令

```bash
cd integrated/POC-04_*/
python3 poc_04_telemetry_forgery.py --redis-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# redis-cli MONITOR | grep XADD
# redis-cli XREVRANGE DEFAULT__DECOM__CFS__HEALTH_TLM + - COUNT 10
```

### 攻擊指標（IoC）

- XADD DEFAULT__DECOM__* 偽造遙測資料
- 異常時間戳（過去/未來）
- 非 cmd-tlm-api 來源的 XADD

---

## POC-05: 憑證收割 / Credential Harvesting

**目標**: `.env / Redis`  
**MITRE ATT&CK**: T1552, T1003  
**位置**: `integrated/POC-05_*/`

### 執行指令

```bash
cd integrated/POC-05_*/
python3 poc_05_credential_harvest.py --redis-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# redis-cli MONITOR | grep -E 'ACL LIST|CONFIG GET|KEYS'
# 檢查 admin 帳號短時間偵察序列
```

### 攻擊指標（IoC）

- .env 檔案解析取得密碼
- Redis ACL LIST + CONFIG GET * + KEYS *（偵察三連）
- 敏感 key 搜尋（*password*, *token*, *secret*）

---

## POC-06: Traefik 路由劫持 / Traefik Route Hijacking

**目標**: `Traefik API`  
**MITRE ATT&CK**: T1574  
**位置**: `integrated/POC-06_*/`

### 執行指令

```bash
cd integrated/POC-06_*/
python3 poc_06_traefik_route_hijack.py --target http://127.0.0.1:2900
```

### 攻擊痕跡調查

```bash
# docker logs openc3-cosmos-traefik | grep '/api/http/routers'
# curl -s http://localhost:2900/api/http/routers | python3 -m json.tool
```

### 攻擊指標（IoC）

- GET /api/http/routers（路由列舉）
- GET /api/rawdata（敏感資料探測）
- PUT /api/providers/file（路由注入）

---

## POC-07: Script Runner RCE / Script Runner RCE

**目標**: `Script Runner API`  
**MITRE ATT&CK**: T1059.004  
**位置**: `integrated/POC-07_*/`

### 執行指令

```bash
cd integrated/POC-07_*/
python3 poc_07_scriptrunner_rce.py --target http://127.0.0.1:2900
```

### 攻擊痕跡調查

```bash
# docker logs openc3-cosmos-traefik | grep 'POST /script-api/scripts'
# 檢查 ScriptRunner API 非預期 POST 請求
```

### 攻擊指標（IoC）

- POST /script-api/scripts/*/run（程式碼執行）
- payload 含 system() / eval() / backticks
- 執行時間異常長（>2s）

---

## POC-08: 惡意 Plugin 安裝 / Malicious Plugin Install

**目標**: `Plugin System`  
**MITRE ATT&CK**: T1195.002  
**位置**: `integrated/POC-08_*/`

### 執行指令

```bash
cd integrated/POC-08_*/
python3 poc_08_plugin_malicious_install.py --mode api --target http://127.0.0.1:2900
```

### 清理/還原

```bash
python3 poc_08_plugin_malicious_install.py --mode cleanup --plugins-dir <path>
```

### 攻擊痕跡調查

```bash
# ls plugins/DEFAULT/*.gem  # 比對 baseline
# grep -rE 'MICROSERVICE|bash|/dev/tcp' plugins/*/plugin.txt
```

### 攻擊指標（IoC）

- 新增非預期 .gem 檔案
- plugin.txt 含 MICROSERVICE + 危險命令
- POST /openc3-api/plugins/install

---

## POC-09: Volume 後門 / Volume Mount Backdoor

**目標**: `Docker Volume`  
**MITRE ATT&CK**: T1543  
**位置**: `integrated/POC-09_*/`

### 執行指令

```bash
cd integrated/POC-09_*/
python3 poc_09_operator_volume_backdoor.py --plugins-dir <path>
```

### 攻擊痕跡調查

```bash
# find plugins/ -type f -exec sha256sum {} \; | diff baseline -
# docker inspect openc3-operator | jq '.[].Mounts'
```

### 攻擊指標（IoC）

- plugins/ 目錄內 .rb/.json 檔案被修改
- 修改時間在維護窗外
- volume mount 異常（rw 模式）

---

## POC-10: Secret Key 偽造 / Secret Key Forgery

**目標**: `SECRET_KEY_BASE`  
**MITRE ATT&CK**: T1528  
**位置**: `integrated/POC-10_*/`

### 執行指令

```bash
cd integrated/POC-10_*/
python3 poc_10_secret_key_forgery.py --target http://127.0.0.1:2900
```

### 攻擊痕跡調查

```bash
# docker logs openc3-cosmos-traefik | grep -E '401.*200'（多次失敗後成功）
# 檢查 .env 中 SECRET_KEY_BASE 是否外洩
```

### 攻擊指標（IoC）

- SECRET_KEY_BASE 從 .env 洩漏
- 偽造 Rails session cookie
- 偽造 API Bearer token

---

## POC-11: S3 Bucket 接管 / S3 Bucket Takeover

**目標**: `Minio/Versitygw`  
**MITRE ATT&CK**: T1530  
**位置**: `integrated/POC-11_*/`

### 執行指令

```bash
cd integrated/POC-11_*/
python3 poc_11_s3_bucket_takeover.py --endpoint http://127.0.0.1:9000
```

### 攻擊痕跡調查

```bash
# docker logs openc3-minio | grep -E 'PUT.*tools|DELETE.*logs'
```

### 攻擊指標（IoC）

- PutObject 至 tools bucket（HTML 替換/XSS）
- DeleteObject 至 logs bucket（證據毀滅）
- WORM/Object Lock 未啟用

---

## POC-12: TLS 明文嗅探 / TLS Plaintext Sniff

**目標**: `Network`  
**MITRE ATT&CK**: T1040, T1557  
**位置**: `integrated/POC-12_*/`

### 執行指令

```bash
cd integrated/POC-12_*/
python3 poc_12_tls_plaintext_sniff.py --interface eth0
```

### 攻擊痕跡調查

```bash
# tcpdump -i any -A 'tcp port 6379 or tcp port 2900' | grep -i password
```

### 攻擊指標（IoC）

- Redis AUTH 密碼明文傳輸
- HTTP Bearer token 明文傳輸
- 遙測資料明文傳輸

---

## POC-13: QuestDB 利用 / QuestDB Exploit

**目標**: `QuestDB TSDB`  
**MITRE ATT&CK**: T1190  
**位置**: `integrated/POC-13_*/`

### 執行指令

```bash
cd integrated/POC-13_*/
python3 poc_13_questdb_exploit.py --questdb-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# docker logs openc3-tsdb | grep -E 'DROP TABLE|/exp'
```

### 攻擊指標（IoC）

- DROP TABLE（資料銷毀）
- /imp 端點 CSV 注入
- /exp 端點大量資料匯出（外洩）

---

## POC-14: Redis Token 竄改 / Redis Token Tampering

**目標**: `OPENC3__TOKEN`  
**MITRE ATT&CK**: T1565.001  
**位置**: `integrated/POC-14_*/`

### 執行指令

```bash
cd integrated/POC-14_*/
python3 poc_14_redis_token_tampering.py --redis-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# redis-cli GET OPENC3__TOKEN | sha256sum  # 與 baseline 比對
# curl -s http://127.0.0.1:2900/openc3-api/plugins（401 = token 已變）
```

### 攻擊指標（IoC）

- SET OPENC3__TOKEN <new_value>
- 所有 OpenC3 API 回傳 401
- 合法使用者被鎖定

---

## POC-15: 容器重啟復活 / Container Restart Revival

**目標**: `Docker restart`  
**MITRE ATT&CK**: T1543  
**位置**: `integrated/POC-15_*/`

### 執行指令

```bash
cd integrated/POC-15_*/
python3 poc_15_container_restart_revival.py
```

### 攻擊痕跡調查

```bash
# docker ps -a | grep -v 'openc3'  # 找非預期容器
# docker inspect <c> --format '{{.HostConfig.RestartPolicy}}'
```

### 攻擊指標（IoC）

- restart:unless-stopped 策略
- 惡意容器自動復活
- docker events 出現非預期 container start

---

## POC-16: ScriptRunner ACL 越權 / ScriptRunner ACL Overreach

**目標**: `Redis ACL`  
**MITRE ATT&CK**: T1078  
**位置**: `integrated/POC-16_*/`

### 執行指令

```bash
cd integrated/POC-16_*/
python3 poc_16_scriptrunner_acl_overreach.py --redis-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# redis-cli MONITOR | awk '/scriptrunner/ && /(FLUSHDB|KEYS|OPENC3__)/'
```

### 攻擊指標（IoC）

- scriptrunner 執行 FLUSHDB/FLUSHALL
- scriptrunner 讀取 OPENC3__TOKEN
- scriptrunner 存取非 script-* key

---

## POC-17: Demo Plugin 列舉 / Demo Plugin Enumeration

**目標**: `Plugin API`  
**MITRE ATT&CK**: T1595.001  
**位置**: `integrated/POC-17_*/`

### 執行指令

```bash
cd integrated/POC-17_*/
python3 poc_17_demo_plugin_enumeration.py --target http://127.0.0.1:2900
```

### 攻擊痕跡調查

```bash
# docker logs openc3-cosmos-traefik | grep '/openc3-api/plugins' | wc -l
```

### 攻擊指標（IoC）

- 大量 GET /openc3-api/plugins（偵察）
- openc3-cosmos-demo plugin 未移除
- 攻擊面暴露

---

## POC-18: CCSDS 重放偽冒 / CCSDS Replay Attack

**目標**: `CI_LAB UDP`  
**MITRE ATT&CK**: T1040, T1557  
**位置**: `integrated/POC-18_*/`

### 執行指令

```bash
cd integrated/POC-18_*/
python3 poc_18_ccsds_replay_spoof.py --cfs-host 127.0.0.1 --ci-port 1234
```

### 攻擊痕跡調查

```bash
# tshark -r cilab.pcap -Y 'udp.dstport==1234' -T fields -e ip.src -e data.data  # 檢查重複 SeqCount
```

### 攻擊指標（IoC）

- 相同 SeqCount 重複出現 >3 次
- 來源 IP 偽造（非白名單）
- 多封包在短時間內發送

---

## POC-19: TO_LAB 遙測劫持 / TO_LAB Telemetry Hijack

**目標**: `TO_LAB UDP 2234`  
**MITRE ATT&CK**: T1040, T1565.002  
**位置**: `integrated/POC-19_*/`

### 執行指令

```bash
cd integrated/POC-19_*/
python3 poc_19_tolab_telemetry_hijack.py --cfs-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep 'telemetry output enabled'  # 最強單一訊號
# strings /ram/cfe_evs.log | grep 'telemetry output'
```

### 攻擊指標（IoC）

- TO_LAB ENABLE_OUTPUT dest_IP 變更為攻擊者 IP
- 遙測被重導向至非白名單地址
- 合法地面站遙測中斷

---

## POC-20: CI_LAB 畸形封包 / CI_LAB Malformed Packet

**目標**: `CI_LAB UDP 1234`  
**MITRE ATT&CK**: T1499.002  
**位置**: `integrated/POC-20_*/`

### 執行指令

```bash
cd integrated/POC-20_*/
python3 poc_20_cilab_malformed_packet.py --cfs-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -c 'buffer allocation failed'  # >5 即異常
```

### 攻擊指標（IoC）

- CCSDS DataLength 欄位設為極大/極小值
- buffer allocation failed 大量出現
- CI_LAB queue 溢位 DoS

---

## POC-21: SCH_LAB 排程表替換 / SCH_LAB Table Replace

**目標**: `SCH_LAB TBL`  
**MITRE ATT&CK**: T1565.001, T1053  
**位置**: `integrated/POC-21_*/`

### 執行指令

```bash
cd integrated/POC-21_*/
python3 poc_21_schlab_table_replace.py --cfs-host 127.0.0.1 --cfs-container <c>
```

### 攻擊痕跡調查

```bash
# docker exec <cfs> sha256sum /cf/sch_lab_table.tbl  # 與 baseline 比對
# docker logs <cfs> | grep 'File Loaded.*SCH_LAB'
```

### 攻擊指標（IoC）

- /cf/sch_lab_table.tbl 被替換（hash 變化）
- EVS EID 12: File Loaded to SCH_LAB.Schedule
- HK 遙測速率下降或停止

---

## POC-22: 多 CPU 掃描注入 / Multi-CPU Port Scan

**目標**: `CI_LAB multi-port`  
**MITRE ATT&CK**: T1046, T1210  
**位置**: `integrated/POC-22_*/`

### 執行指令

```bash
cd integrated/POC-22_*/
python3 poc_22_cfs_multicpu_scan.py --cfs-host 127.0.0.1
```

### 攻擊痕跡調查

```bash
# ss -tulpn | grep -E '123[4-9]|124[0-1]'  # 多埠暴露檢查
```

### 攻擊指標（IoC）

- UDP 1234~1241 多埠掃描（port = 1234 + CPU_ID - 1）
- 同 src 觸及 >3 個 cFS UDP 埠
- 每個 CPU 獨立注入

---

## POC-23: 建構加固稽核 / Build Hardening Audit

**目標**: `CMakeLists.txt`  
**MITRE ATT&CK**: T1203, T1068  
**位置**: `integrated/POC-23_*/`

### 執行指令

```bash
cd integrated/POC-23_*/
python3 poc_23_build_hardening_audit.py --source-dir /path/to/cfs
```

### 攻擊痕跡調查

```bash
# readelf -l <binary> | grep -i stack  # 檢查 NX bit
# checksec --file=<binary>  # 全面加固檢查
```

### 攻擊指標（IoC）

- 缺少 -fstack-protector-strong
- 缺少 -D_FORTIFY_SOURCE=2
- 缺少 -Wl,-z,relro,-z,now（Full RELRO）
- ASLR/PIE 未啟用

---

## POC-24: 路由後門 Plugin / Route Backdoor Plugin

**目標**: `OpenC3 Plugin`  
**MITRE ATT&CK**: T1195.002, T1090  
**位置**: `integrated/POC-24_*/`

### 執行指令

```bash
cd integrated/POC-24_*/
python3 poc_24_route_backdoor_activate.py --target http://127.0.0.1:2900
```

### 攻擊痕跡調查

```bash
# nc -z 127.0.0.1 2950 && echo 'BACKDOOR OPEN'  # TCP 2950 檢查
# curl -s http://localhost:2900/api/http/routers | grep system-status
```

### 攻擊指標（IoC）

- TCP 2950 端口開啟（Redis TCP proxy）
- Traefik 出現 /system-status 路由
- plugin.txt 含 MICROSERVICE 後門宣告

---

## POC-25: EVS 隱形模式 / EVS Silent Mode

**目標**: `cFE EVS`  
**MITRE ATT&CK**: T1562.001, T1070  
**位置**: `integrated/POC-25_*/`

### 執行指令

```bash
cd integrated/POC-25_*/
python3 poc_25_evs_silent_mode.py --cfs-host 127.0.0.1 --ci-port 1234 --cfs-container <c>
```

### 清理/還原

```bash
python3 poc_25_evs_silent_mode.py --restore
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -E 'DISAPPENTTYPE|ADDFILTER|CLEARLOG'
```

### 攻擊指標（IoC）

- DISABLE_APP_EVENT_TYPE（全 App 事件屏蔽）
- ADD_EVENT_FILTER mask=0xFFFF（精準屏蔽）
- CLEAR_LOG（EVS 日誌清除）
- SET_LOG_MODE=DISCARD

---

## POC-26: MM 任意讀寫 / MM Arbitrary R/W

**目標**: `cFS MM App`  
**MITRE ATT&CK**: T1059, T1565.001  
**位置**: `integrated/POC-26_*/`

### 執行指令

```bash
cd integrated/POC-26_*/
python3 poc_26_mm_arbitrary_rw.py --cfs-host 127.0.0.1 --ci-port 1234 --cfs-container <c>
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -E 'MM_PEEK|MM_POKE|DUMP_IN_EVENT'
```

### 攻擊指標（IoC）

- MM_PEEK_CC=2（任意位址 RAM 讀取）
- MM_POKE_CC=3（任意位址 RAM 寫入）
- DUMP_IN_EVENT_CC=7（covert channel exfil）
- LOOKUP_SYM_CC=9（符號表偵察）

---

## POC-27: CDS 持久植入 / CDS Persistent Implant

**目標**: `cFE CDS`  
**MITRE ATT&CK**: T1542.003, T1565  
**位置**: `integrated/POC-27_*/`

### 執行指令

```bash
cd integrated/POC-27_*/
python3 poc_27_cds_implant.py --cfs-host 127.0.0.1 --ci-port 1234
```

### 攻擊痕跡調查

```bash
# docker exec <cfs> cat /cf/cfe_cds_reg.log | diff baseline -
# strings /cf/cfe_cds.dat | grep -i implant
```

### 攻擊指標（IoC）

- CDS_REGISTER 注入惡意持久資料
- /cf/cfe_cds.dat backing file 直接竄改
- 跨 Processor Reset 持久（reboot 存活）

---

## POC-28: ES 任意執行 / ES Arbitrary Code Execution

**目標**: `cFE ES`  
**MITRE ATT&CK**: T1059.004, T1055  
**位置**: `integrated/POC-28_*/`

### 執行指令

```bash
cd integrated/POC-28_*/
python3 poc_28_es_rce.py --cfs-host 127.0.0.1 --ci-port 1234 --cfs-container <c>
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -E 'START_APP|RELOAD_APP|SHELL_CMD'
```

### 攻擊指標（IoC）

- ES_START_APP 載入任意 .so（RCE）
- ES_RELOAD_APP 熱替換 App 檔案
- ES_SHELL_CMD 執行 shell 命令
- App 名稱偽裝（T1036.005）

---

## POC-29: CS 校驗和繞過 / CS Checksum Bypass

**目標**: `cFS CS App`  
**MITRE ATT&CK**: T1562.001, T1036  
**位置**: `integrated/POC-29_*/`

### 執行指令

```bash
cd integrated/POC-29_*/
python3 poc_29_cs_bypass.py --cfs-host 127.0.0.1 --ci-port 1234
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -E 'CS_DISABLE|RECOMPUTE|CS_ENABLE'
```

### 攻擊指標（IoC）

- CS_DISABLE_ALL → MM_POKE → CS_RECOMPUTE → CS_ENABLE
- 攻擊鏈：先關閉→竄改→重算 baseline→重開
- 竄改後 CS 永遠不會報警

---

## POC-30: CFDP 雙向後門 / CFDP Bidirectional Backdoor

**目標**: `cFS CF/CFDP`  
**MITRE ATT&CK**: T1041, T1105  
**位置**: `integrated/POC-30_*/`

### 執行指令

```bash
cd integrated/POC-30_*/
python3 poc_30_cfdp_backdoor.py --cfs-host 127.0.0.1 --ci-port 1234
```

### 攻擊痕跡調查

```bash
# docker logs <cfs> | grep -E 'CF_TX_FILE|CF_RX_FILE|CFDP'
```

### 攻擊指標（IoC）

- CF_TX_FILE exfil（任意檔案外傳）
- CFDP PDU upload（.so 上傳至 /cf/）
- ES_START_APP 載入上傳的 .so（RCE）
- 流量看似正常 CFDP 檔案傳輸

---

## CHAIN-02-03-05: 攻擊鏈整合

**組合**: POC-05（憑證收割）→ POC-02（ACL 後門）→ POC-03（cFS 注入）

### 執行指令

```bash
cd integrated/CHAIN_02_03_05/
python3 poc_chain_02_03_05.py --redis-host 127.0.0.1 --cfs-host 127.0.0.1
```

### 攻擊鏈三階段調查

```bash
# Phase 1 — 憑證收割痕跡
redis-cli MONITOR | grep -E 'ACL LIST|CONFIG GET|KEYS'

# Phase 2 — ACL 後門痕跡
redis-cli ACL LIST | diff baseline_acl.txt -

# Phase 3 — cFS 注入痕跡
docker logs $CFS_CONTAINER | grep -E 'NOOP|TIME_SET|telemetry'
```

### 關聯規則

```
WINDOW = 5 minutes
ALERT IF:
  Step 1: admin 執行 ACL LIST + CONFIG GET（POC-05 偵察）
  Step 2: ACL SETUSER + ACL SAVE（POC-02 持久化）
  Step 3: cFS EVS 出現 telemetry output enabled 非白名單 IP
ALL within WINDOW → APT 攻擊鏈確認
```

---

## 附錄 A：一鍵鑑識蒐證

```bash
cd integrated/_shared/
./emergency_collect.sh        # 緊急蒐證（揮發性優先）
./forensic_collection.sh /out  # 完整鑑識收集（9 段）
./hunt_all.sh ./baseline       # 一鍵威脅獵捕（10 項檢查）
```

## 附錄 B：Sigma 偵測規則部署

```bash
cd integrated/_shared/sigma_rules/
sigma convert -t splunk *.yaml > /splunk/rules/  # Splunk
sigma convert -t elastic *.yaml                   # Elastic
```

## 附錄 C：Baseline 建立

```bash
cd integrated/_shared/
./baseline_v2.sh /path/to/baseline  # 建立完整 baseline
# 包含：Redis CONFIG/ACL、cFS TBL hash、Plugin 清單、TCP 端口、Traefik 路由
```

---

*本手冊與 `integrated/` 整合目錄配套使用。詳細威脅模型見 `CFS_APT_THREAT_MODEL.md`，鑑識方法論見 `LOG_FORENSICS_GUIDE.md`。*
