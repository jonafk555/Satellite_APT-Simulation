# POC-03 Forensic Analysis: cFS CI_LAB Command Injection
# POC-03 數位鑑識分析：cFS CI_LAB 命令注入

## Evidence Source / 證據來源
- cFS EVS (Event Services) Port1 log output
- Captured during POC-03 execution against live cFS v7.0.0+dev0

## Key Findings / 關鍵發現

### 1. CFE_ES NOOP - CONFIRMED EXPLOITABLE
```
EVS Port1: CFE_ES 3: No-op command:
 cFS Versions: cfe v7.0.0+dev0, osal v7.0.0+dev0, psp v7.0.0+dev0
```

**Analysis / 分析:**
- cFS accepted and executed our injected NOOP command without any authentication
- The EVS event ID 3 (ES NOOP) confirms the command was processed by CFE Executive Services
- This PROVES unauthenticated command injection via CI_LAB UDP port 1234
- cFS version disclosed: v7.0.0+dev0, osal v7.0.0+dev0, psp v7.0.0+dev0
- Build info leaked: `Build 202604020339 by root@buildkitsandbox, config sample`

**MITRE ATT&CK:** T1210 (Exploitation of Remote Services)
**Severity:** CRITICAL - Unauthenticated remote command execution

### 2. CFE_TIME - Command Received, Payload Format Issue
```
EVS Port1: CFE_TIME 49: Invalid msg length: ID = 0x1805, CC = 8, Len = 12, Expected = 16
```

**Analysis / 分析:**
- cFS RECEIVED our TIME command (MsgId 0x1805 = CFE_TIME)
- Two bugs identified in original POC:
  - **Bug 1 (Command Code shift):** CC=8 shown, but we intended CC=4. Root cause: `(cmd_code & 0x7F) << 1` shifted 4→8. Fix: remove `<< 1`
  - **Bug 2 (Payload length):** Len=12 (6 primary + 2 sec_hdr + 4 payload), Expected=16. Fix: need 8-byte payload (uint32 Seconds + uint32 MicroSeconds)
- IMPORTANT: Even though the command was rejected due to wrong length, this proves:
  - The packet reached CFE_TIME service
  - The APID routing is correct (0x1805 → CFE_TIME)
  - Only the payload format was wrong, not the injection itself

**Fix Applied:**
- Removed `<< 1` shift from command code encoding
- Changed TIME payload from 4 bytes to 8 bytes (Seconds + MicroSeconds)

### 3. TO_LAB - Command Received, Payload Misinterpreted
```
EVS Port1: CFE_SB 11: Unsubscribe Err:Bad Arg,MsgId 0x302e3031,PipeId 34996233,app TO_LAB,scope 0
EVS Port1: TO_LAB 11: L193 TO Can't Unsubscribe to Stream 0x302e3031, status -905969661
```

**Analysis / 分析:**
- TO_LAB app RECEIVED our command (confirmed by `app TO_LAB` in EVS)
- The IP string `"10.0.0.99"` was misinterpreted:
  - `0x302e3031` = ASCII bytes `0x30('0') 0x2e('.') 0x30('0') 0x31('1')` = "0.01"
  - This is bytes 4-7 of "10.0.0.99\x00..."
  - TO_LAB parsed offset+2 of payload as a MsgId field
- Root cause: Payload padding was 16 bytes but TO_LAB expects a different struct alignment
- The CC=2 was shifted to CC=4 due to the `<< 1` bug, likely hitting a different command handler (Unsubscribe instead of EnableOutput)

**Fix Applied:**
- Removed `<< 1` shift so CC=2 reaches EnableOutput handler correctly
- Testing multiple payload sizes (16, 20, 32, 64 bytes)
- Added TO_LAB NOOP (CC=0) to verify APID routing first

## Attack Chain Proof / 攻擊鏈證明

```
[Attacker] --UDP:1234--> [CI_LAB] --SB--> [CFE_ES]    ✅ NOOP executed
[Attacker] --UDP:1234--> [CI_LAB] --SB--> [CFE_TIME]  ⚠️ Received (format fix needed)
[Attacker] --UDP:1234--> [CI_LAB] --SB--> [TO_LAB]    ⚠️ Received (format fix needed)
```

## Conclusion / 結論

**POC-03 已成功證明：**
1. cFS CI_LAB 接受未經認證的 CCSDS UDP 命令封包 ✅
2. 注入的命令被 cFS Software Bus 正確路由到目標 app ✅
3. CFE_ES NOOP 命令被完整執行 ✅
4. CFE_TIME 和 TO_LAB 命令被接收但需修正 payload 格式 ⚠️
5. 攻擊者可獲得 cFS 版本、build info 等敏感資訊 ✅

**Impact / 影響：**
- Any network-accessible attacker can inject commands into flight software
- No authentication, no encryption, no integrity check
- Commands are routed to ANY cFS app via Software Bus based on APID
- This is a CRITICAL vulnerability in any operational deployment

## IOC (Indicators of Compromise) / 入侵指標
- Unexpected CCSDS packets on UDP port 1234 from non-ground-station IPs
- CFE_ES NOOP events without corresponding operator action
- CFE_TIME invalid message length events (probe/fuzzing indicator)
- TO_LAB Unsubscribe errors with malformed MsgIds
- PCAP showing CCSDS command packets from unauthorized sources
