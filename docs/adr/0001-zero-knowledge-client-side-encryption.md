# 所有加解密只在 CLI 端進行，OpenBao 只存密文

OpenBao 外掛只保存不透明的 **Envelope**，永遠拿不到任何金鑰或明文。我們放棄伺服器端搜尋、預覽與重設密碼，換取即使 OpenBao 被完全攻破，攻擊者也無法讀出資料。

## Considered Options

- **用 OpenBao Transit 或 KV 在伺服器端加密**：實作較簡單，但伺服器能看到明文，無法對齊 1Password 的安全模型。

## Consequences

- 標題、tag 等 metadata 全部加密，列表與搜尋都在 **CLI** 解密後進行。
- 外掛的 API 不提供任何需要明文的端點。
- 寫入使用 `expected_version` 樂觀鎖，伺服器無法 merge，衝突交給 **CLI** 處理。
