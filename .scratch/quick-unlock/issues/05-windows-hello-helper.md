# Windows Hello helper（Windows 端）與交叉編譯

Status: ready-for-agent
Blocked by: 無

獨立的 Rust 程式，編譯給 Windows（x86_64 與 aarch64），以官方 `windows` crate 呼叫 `KeyCredentialManager`。只做一件事：用 osv 專用的 Windows Hello 金鑰（名稱與 `dsec` 不同）對標準輸入傳來的 challenge 簽章，簽章寫到標準輸出；第一次使用時建立金鑰。它從不接觸 **Account Unlock Key**。結束碼：成功、無法解開（金鑰不見或被重設）、其他失敗（取消、未設定 Windows Hello、遠端桌面），錯誤訊息寫到標準錯誤。參考 `~/Work/surportplatform/opvault/helpers/hello/main.go`（同一套 API，但那邊自己數 COM vtable，這裡用 crate 的型別）。

建置：本機與 CI 能從 Linux 交叉編譯（Windows 的 Rust target 與 mingw，或 cargo-xwin，擇一並寫進 README 的建置說明）；Release workflow 產生兩個架構的 helper，供 06 內嵌。

驗收：CI 交叉編譯兩個架構成功；helper 的參數與結束碼有單元測試（不呼叫 Windows Hello 的部分）；在使用者的 Windows 上手動執行一次，同一個 challenge 兩次得到相同簽章（RSA PKCS#1 v1.5 確定性），結果記在本 issue。
