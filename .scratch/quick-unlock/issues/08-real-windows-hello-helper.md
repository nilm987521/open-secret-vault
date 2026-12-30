# 08: WSL：換上真正的 Windows Hello helper

**What to build:** 以官方 `windows` crate 呼叫 `KeyCredentialManager` 的 Windows helper：用 osv 專用的 Windows Hello 金鑰（名稱與 `dsec` 不同）對標準輸入的 challenge 簽章，第一次使用時建立金鑰，從不接觸 **Account Unlock Key**；結束碼符合 07 的協定。本機與 CI 從 Linux 交叉編譯 x86_64 與 aarch64，release 版 osv 內嵌它；沒有內嵌時在 WSL 回報「不可用：這個 osv 沒有內嵌 Windows Hello helper」。

**Blocked by:** 07

**Status:** ready-for-agent

- [ ] CI 交叉編譯兩個架構成功，release workflow 產出內嵌 helper 的 osv
- [ ] helper 不呼叫 Windows Hello 的部分（參數、結束碼）有單元測試
- [ ] 使用者在 Windows 上手動執行一次：同一 challenge 兩次得到相同簽章，結果記在本 ticket
- [ ] README 的建置說明列出交叉編譯需求；README 與威脅模型補上 Windows Hello 的段落（Windows Hello PIN、人臉、指紋都能解鎖）
