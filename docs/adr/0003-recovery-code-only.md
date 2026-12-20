# 復原只靠使用者自行保管的 Recovery Code，伺服器無法復原

註冊時用隨機 Recovery Key 另外包裝 **Account Key Pair** 的私鑰，存在 OpenBao；**Recovery Code** 由使用者保管，伺服器不存。沒有它就完全無法復原。復原會換掉 **Secret Key** 與 **Master Password**。管理者代為復原等到多人共享階段再做。

## Considered Options

- **完全不提供復原**：最簡單，但使用者遺失 **Secret Key** 就永久失去資料。
- **伺服器端託管 Recovery Key**：違反 ADR-0001。

## Consequences

- 這條 key wrap 必須在註冊時就存在，日後補做要遷移所有既有 **Account**。
- **Recovery Code** 單獨就能取回帳號金鑰，所以不與 **Emergency Kit** 放在同一份檔案，也不提供寫下 **Master Password** 的欄位（安全審查 F8）。
