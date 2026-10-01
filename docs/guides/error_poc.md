# 三個 POC 跑不起來的具體原因
## POC-07: Script Runner RCE — 端口錯誤

腳本去連 127.0.0.1:2902（ScriptRunner 直接端口），但該端口沒有 publish 到 host。ScriptRunner API 要透過 Traefik (port 2900) 存取才行。

看日誌：
2902 直連 → Connection refused
2900 透過 Traefik → 404（路由不對）和 401（需認證）
結果是 success: False 因為 injection_success: false — 但這其實是 正確行為：API 有認證保護（401），證明漏洞需要 token 才能利用。腳本已記錄 "3 個端點需要認證 (401)"。

這不是 argument 問題，是 POC 設計上的限制 — 需要提供 service password/token 才能真正 inject。

## POC-11: S3 Bucket 接管 — 端口未暴露
[!] cannot reach S3 endpoint: Could not connect to the endpoint URL: "http://127.0.0.1:9000/"
S3 (Versitygw) port 9000 在 compose.yaml 中被註解掉，未 publish 到 host。你上一輪用 --s3-endpoint 指定了嗎？如果沒指定，它會 fallback 到 http://127.0.0.1:9000。

需要用 Docker 內部 IP：

bash
docker inspect openc3-buckets -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
然後
python3 test_all_poc.py --s3-endpoint http://<IP>:9000 --only 11

## POC-14: Redis Token 竄改 — SCAN 找不到 key
腳本本身連 Redis 成功了（沒有 Connection refused），但 found_keys: [] — 用 SCAN 搜尋 OPENC3__TOKEN* 等 pattern 什麼都沒找到。

原因：OPENC3__TOKEN 存在 Redis DB 的不同 database 或用不同 key 名稱。openc3 用戶的 ACL 可能限制了 SCAN 的可見範圍（allkeys 包含 key 存取但 SCAN 可能受 namespace 限制）。
