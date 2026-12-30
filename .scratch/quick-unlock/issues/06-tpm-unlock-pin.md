# 06: 原生 Linux：TPM 加 Unlock PIN

**What to build:** 原生 Linux 上，使用者 enable 時設定 **Unlock PIN**（兩次、至少 6 個字元、提醒不要與 **Master Password** 或登入密碼相同），之後 unlock 只需輸入 **Unlock PIN**。TPM 後端：每次從 owner hierarchy 以固定範本重建 primary key，其下建立 sealed data object，授權值由 **Unlock PIN** 導出，受字典攻擊保護、不綁定 PCR；封存檔保存物件的 public 與 private 部分。PIN 錯誤與 TPM 鎖定對應到 04 的失敗類別；沒有權限使用 TPM 時提示加入 `tss` 群組。

**Blocked by:** 03, 04

**From 02's review:**
- TPM 2.0 的 sealed data object 最多 128 bytes，封存內容是 62 bytes 加上 profile（`address|mount`），profile 長一點就放不下。做法：TPM 只封存一把隨機的包裝金鑰，內容在 TPM 外以 AEAD 加密；或縮短內容（例如改放 profile 的雜湊）。
- `Sealer` 沒有可用性檢查的方法，可用性在 `select` 判斷；沒有 `tss` 群組權限的提示要放在那裡（現在不論有沒有權限都回報「尚未支援」）。只有 `/dev/tpm0`、沒有 `/dev/tpmrm0` 的機器目前會被說成「沒有硬體」。

**Status:** ready-for-agent

- [ ] 對 swtpm 的整合測試：封存後能解封、**Unlock PIN** 錯誤被拒、連續錯誤進入鎖定並回報被鎖住、換一個 swtpm 實例就解不開
- [ ] 沒有 swtpm 時測試跳過並印出原因；CI 安裝 swtpm 並必跑
- [ ] **Unlock PIN** 規則有單元測試；PIN 不儲存
- [ ] 使用者桌機（加入 `tss` 群組後）手動走過 enable → lock → unlock → 讀取 **Item**，結果記在本 ticket
- [ ] README 與威脅模型補上 TPM 的段落（猜錯限制、整顆晶片共用鎖定、擋不住什麼）
