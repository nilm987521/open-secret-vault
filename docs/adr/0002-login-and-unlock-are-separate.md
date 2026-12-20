# Login 與 Unlock 分離：Google SSO 只取得 token，解鎖靠 Master Password 加 Secret Key

使用者透過 OpenBao 的 OIDC auth method（Google）完成 **Login**，但 SSO 不提供任何金鑰材料。解鎖資料一律由 **CLI** 用 **Master Password** 與 **Secret Key** 在本地完成，外掛不實作 auth。

## Considered Options

- **用 SSO 身分導出加密金鑰**：使用者體驗較好，但 Google 或 OpenBao 管理者就有能力取得金鑰，違反 ADR-0001。

## Consequences

- 自動化測試以 userpass 或 JWT 取代 Google，外掛不關心 token 來源。
