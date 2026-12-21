# 指紋、Share Code 與本機釘選

Status: open
Blocked by: 01

Rust：指紋計算與顯示格式、Share Code 編碼與校驗碼（輸入錯誤被擋下）、`osv account share-code`。本機釘選存放在 Seen-state 旁，記錄 entity ID 與已核對的公鑰；公鑰變動時警告並要求重新核對。接收方一律重新計算指紋。

驗收：往返與損毀輸入的單元測試；指紋向量放進共用測試向量；釘選的公鑰被掉包時會被偵測；新裝置沒有釘選（有測試固定這個行為）。
