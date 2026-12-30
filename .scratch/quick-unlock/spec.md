# Quick Unlock

Status: ready-for-agent

延伸 `/docs/adr/0006-quick-unlock-sealed-on-device.md`。詞彙見 `/GLOSSARY.md`（Unlock、Quick Unlock、Sealed Unlock Key、Unlock PIN、Account Unlock Key）。

## Problem Statement

agent 閒置 30 分鐘就清掉金鑰，之後每次 **Unlock** 都要再打一次又長又複雜的 **Master Password**。一天下來要打很多次，使用者因此傾向設定較短的密碼或拉長閒置時間，兩者都降低安全性。1Password 用 Touch ID、Windows Hello 解決這個問題，osv 沒有對應的功能。

## Solution

使用者在一台有「硬體會驗證本人」的裝置上啟用 **Quick Unlock** 之後，第一次輸入 **Master Password** 時，osv 把 **Account Unlock Key** 封存成 **Sealed Unlock Key**，之後的 **Unlock** 改成：WSL 上跳出 Windows Hello（人臉、指紋或 PIN），原生 Linux 上輸入 **Unlock PIN**（由 TPM 檢查並限制猜錯次數）。**Master Password** 仍然是根本：啟用時、過了期限（預設 14 天）、換密碼／**Rotation**／復原之後，以及任何驗證失敗時，都回到輸入 **Master Password**。沒有這種硬體的裝置不提供 **Quick Unlock**，行為與現在相同。

## User Stories

1. 作為 WSL 上的使用者，我想用 Windows Hello 解鎖 osv，好讓我不必每 30 分鐘就打一次 **Master Password**。
2. 作為原生 Linux 上的使用者，我想用一組短的 **Unlock PIN** 解鎖，好讓沒有指紋機的桌機也能快速解鎖。
3. 作為使用者，我想自己決定每台裝置要不要啟用 **Quick Unlock**，好讓預設行為維持最嚴格。
4. 作為使用者，我想用 `osv quick-unlock enable` 啟用，過程中輸入一次 **Master Password**，好讓封存的一定是正確的 **Account Unlock Key**。
5. 作為原生 Linux 上的使用者，我想在啟用時設定 **Unlock PIN** 並輸入兩次確認，好讓我不會設錯。
6. 作為使用者，我想在 **Unlock PIN** 少於 6 個字元時被拒絕，好讓它不至於太容易被試出來。
7. 作為使用者，我想在設定 **Unlock PIN** 時被提醒不要與 **Master Password** 或登入密碼相同，好讓一個洩漏不會牽連另一個。
8. 作為 WSL 上的使用者，我想在啟用時就通過一次 Windows Hello，好讓我確認這台電腦的 Windows Hello 能用。
9. 作為使用者，我想在裝置不支援時（沒有 TPM、沒有權限使用 TPM、Windows Hello 沒設定）看到明確的原因與下一步，好讓我知道該怎麼修。
10. 作為原生 Linux 上的使用者，我想在沒有權限使用 TPM 時被告知要加入 `tss` 群組，好讓我能自己解決。
11. 作為使用者，我想用 `osv quick-unlock disable` 刪除這台裝置的 **Sealed Unlock Key**，好讓我隨時能回到只用 **Master Password**。
12. 作為使用者，我想在 `osv quick-unlock status` 與 `osv status` 看到是否啟用、用哪種驗證、何時到期，好讓我知道下次解鎖會發生什麼。
13. 作為使用者，我想在啟用後的 `osv unlock` 只被要求 Windows Hello 或 **Unlock PIN**，不再被問 **Master Password** 與 **Secret Key**，好讓解鎖只需一個動作。
14. 作為使用者，我想讓需要解鎖的其他指令（例如 `osv read`、`osv item get` 觸發的解鎖）也走 **Quick Unlock**，好讓體驗一致。
15. 作為使用者，我想在距離上次輸入 **Master Password** 超過期限（預設 14 天）後被要求再輸入一次，好讓封存的金鑰不會無限期取代 **Master Password**。
16. 作為使用者，我想在設定檔調整期限天數，好讓我依自己的風險取捨。
17. 作為使用者，我想在過期後輸入 **Master Password** 時，osv 立刻重新封存並更新期限（需要再通過一次驗證），好讓我不必另外重新啟用。
18. 作為使用者，我想在重新封存時若取消驗證，**Quick Unlock** 就保持停用並告訴我怎麼重新啟用，好讓狀態清楚。
19. 作為使用者，我想在執行 `osv passwd`、`osv rotate`、`osv recover` 之後，舊的 **Sealed Unlock Key** 自動不再被使用，好讓舊的金鑰不會留著。
20. 作為使用者，我想在取消 Windows Hello 或輸入錯 **Unlock PIN** 時，osv 改問 **Master Password**，好讓我還是能解鎖。
21. 作為使用者，我想在退回 **Master Password** 時看到一行原因（已取消、無法使用、被鎖住、解不開），好讓我知道發生了什麼。
22. 作為使用者，我想在 TPM 因為猜錯太多次被鎖住時，看到被鎖住的說明與大約要等多久，好讓我不會一直嘗試。
23. 作為使用者，我想在 **Sealed Unlock Key** 解不開（Windows Hello 被重設、TPM 被清除、資料損毀、**Account Unlock Key** 已改變）時，osv 自動刪掉它並告訴我，好讓下一次不會又失敗一次。
24. 作為透過遠端桌面連到 Windows 的使用者，我想在 Windows Hello 無法使用時直接退回 **Master Password**，好讓我不會卡住。
25. 作為使用者，我想讓 `osv lock` 只清掉記憶體、不刪除 **Sealed Unlock Key**，好讓我鎖上之後還能快速解鎖。
26. 作為使用者，我想讓 agent 的閒置逾時維持 30 分鐘並照舊清除金鑰，好讓 **Quick Unlock** 不會讓金鑰在記憶體裡留得更久。
27. 作為使用者，我想用一個旗標強制這一次輸入 **Master Password**，好讓我在懷疑裝置時不使用封存的金鑰。
28. 作為寫腳本的使用者，我想讓 `--password-stdin` 永遠不觸發 **Quick Unlock**，好讓非互動的流程不會跳出驗證視窗或卡住。
29. 作為使用者，我想讓 **Sealed Unlock Key** 只在這台裝置上有用，複製到別台裝置或別的 TPM 都解不開，好讓偷走檔案沒有意義。
30. 作為使用者，我想讓每個 **OpenBao** 位址與 **Mount**（profile）各自有自己的 **Sealed Unlock Key**，好讓不同帳號互不影響。
31. 作為使用者，我想讓偷改封存檔案裡的時間戳無法延長期限，好讓期限確實有效。
32. 作為使用者，我想讓 **OpenBao** 完全不知道我有沒有啟用 **Quick Unlock**，好讓零知識的設計不變。
33. 作為 WSL 上的使用者，我想讓 osv 自己帶著 Windows 端需要的程式並自動安裝，好讓我只需要安裝一個 `osv`。
34. 作為 WSL 上的使用者，我想讓 osv 每次執行 Windows 端程式之前都核對它沒被換掉，好讓 Windows 上的其他程式無法藉此偷到解鎖用的祕密。
35. 作為 WSL 上的使用者，我想讓升級 osv 之後 Windows 端程式自動換成新版，好讓兩邊不會不一致。
36. 作為使用者，我想在 README 與威脅模型讀到 **Quick Unlock** 擋得住什麼、擋不住什麼（同 uid 惡意程式、你自己在惡意程式要求時通過驗證、root、Windows 上 PIN 也能解鎖），好讓我做出知情的選擇。
37. 作為管理者，我想在部署手冊看到 **Quick Unlock** 只在使用者端、伺服器不需任何設定，好讓我不必改 OpenBao。
38. 作為之後要做 macOS 的開發者，我想讓 **Quick Unlock** 的封存介面與平台無關，好讓 Touch ID 只需新增一個實作。
39. 作為開發者，我想在 CI 用軟體模擬的 TPM 測試 TPM 實作，好讓 TPM 的程式碼不只在我的桌機上測過。
40. 作為開發者，我想用一個只在測試建置中存在的假封存後端，在端到端測試裡跑完所有 **Quick Unlock** 規則，好讓規則不依賴硬體也能被驗證。

## Implementation Decisions

**封存介面（唯一的新 seam）**
- 新增一個與平台無關的封存介面，三個動作：封存（傳入 **Account Unlock Key** 與要一併保護的中繼資料，回傳不透明的封存資料，需要時會提示本人驗證）、解封（傳入封存資料，提示本人驗證，回傳 **Account Unlock Key** 與中繼資料）、可用性檢查（回傳「可用」或「不可用與原因」）。
- 解封的失敗分成三類，呼叫端依此決定行為：使用者取消或暫時無法驗證（保留封存資料）、被鎖住（保留封存資料，附可等待的時間若有）、無法解開（刪除封存資料）。
- 實作：TPM（原生 Linux）、Windows Hello（WSL）、測試用假後端；之後的 Touch ID 實作同一介面。
- 後端自動選擇：在 WSL 中用 Windows Hello；原生 Linux 有 TPM 時用 TPM；否則不可用。不提供使用者選擇後端的設定。
- 測試用假後端只編進一個預設關閉的 cargo feature，以環境變數選用；它用一個環境變數模擬「本人驗證」（通過、取消、鎖住、無法解開）。正式 release 不開這個 feature。

**封存的內容與檔案**
- 封存的是 **Account Unlock Key**，不是 **Master Password**（ADR-0006）。
- 一併受保護的中繼資料：格式版本、profile、上次輸入 **Master Password** 的時間。中繼資料放在封存範圍內，竄改會導致解不開，所以改時間戳無法延長期限。後端種類寫在檔案裡、封存範圍外：被改掉只會讓 osv 拒絕嘗試解封（與資料損毀相同）。不放 entity id：**Account Unlock Key** 是否屬於這個 Account，已由解開私鑰時的 AAD（綁兩把公鑰）與 Envelope 簽章驗證保證。（實作 issue 02 時修訂。）
- 每個 profile 一個檔案，放在資料目錄，權限與現有 Secret Key 備援檔相同（目錄 0700、檔案 0600、原子寫入、讀取時拒絕過寬的權限）。
- **Account Unlock Key** 是否仍有效，以「能否解開伺服器上的 Account 私鑰」判斷：解不開即視為無法解開，刪除封存資料並退回 **Master Password**。`passwd`、`rotate`、`recover` 因此不需要額外處理；成功執行後仍主動刪除這台裝置的封存資料，免得留著無用的檔案。

**解鎖流程**
- `osv unlock`（以及任何會自動解鎖的指令）：若已啟用、未過期、後端可用、且不是 `--password-stdin`，就先走解封；成功後跳過 KDF，直接用取回的 **Account Unlock Key** 解開 Account 私鑰，後續與現在相同（交給 agent）。
- 解封失敗依類別處理：取消或無法使用、被鎖住 → 印出原因，改問 **Master Password**（照舊流程，含 **Secret Key**）；無法解開 → 刪除封存資料、印出原因、改問 **Master Password**。
- 已過期 → 印出「已過期」，改問 **Master Password**；成功後立刻重新封存（會再提示一次本人驗證），更新期限。使用者取消這次驗證則刪除封存資料，並提示用 `enable` 重新啟用。
- 新旗標可強制本次使用 **Master Password**，不讀封存資料。
- agent 的閒置逾時、`osv lock` 的行為不變；`lock` 不刪封存資料。

**指令與設定**
- `osv quick-unlock enable`：檢查後端可用性（不可用就說明原因，例如要加入 `tss` 群組），要求輸入 **Master Password**（照一般 **Unlock** 驗證正確），TPM 後端再要求設定 **Unlock PIN**（兩次、至少 6 個字元、提醒不要與 **Master Password** 或登入密碼相同，osv 無法也不嘗試檢查），完成封存。
- `osv quick-unlock disable`：刪除這個 profile 的封存資料；不需要解鎖。
- `osv quick-unlock status`，以及 `osv status` 多一行：未啟用／已啟用（後端、到期時間）／不可用（原因）。
- 設定檔新增期限天數，預設 14，必須為正整數。

**TPM 後端**
- 用 TPM 2.0 的 sealed data object：每次從 owner hierarchy 以固定範本重建 primary key（不使用持久 handle），在其下建立封存物件，物件的授權值由 **Unlock PIN** 導出。物件受 TPM 的字典攻擊保護（不設 noDA），不綁定 PCR。
- 封存資料保存物件的 public 與 private 部分；換一顆 TPM 或 TPM 被清除就解不開。
- **Unlock PIN** 只在封存與解封時於終端機輸入，不儲存。
- 鎖定是整顆 TPM 共用；錯誤訊息要說明被鎖住，並在可得時顯示等待時間。
- 透過 TPM resource manager 裝置存取；沒有權限時的錯誤要指出 `tss` 群組。

**Windows Hello 後端（WSL）**
- Windows 端 helper 是一個獨立的 Rust 程式，以 Windows 官方 `windows` crate 呼叫 `KeyCredentialManager`。helper 只做一件事：用 osv 專用的 Windows Hello 金鑰（名稱與 `dsec` 的不同）對傳入的 challenge 簽章並回傳簽章；第一次使用時建立金鑰。RSA PKCS#1 v1.5 簽章是確定性的，所以同一個 challenge 每次得到同一個簽章。
- 金鑰導出與加解密都在 Linux 端的 osv 用既有的 crypto 函式庫完成（簽章經 HKDF 導出金鑰，AEAD 加密 **Account Unlock Key** 與中繼資料）。helper 從不接觸 **Account Unlock Key**。
- helper 與 osv 之間的協定：標準輸入傳 challenge，標準輸出回簽章；結束碼區分成功、無法解開（金鑰不見或被重設）、其他失敗（取消、未設定 Windows Hello、遠端桌面）。
- helper 內嵌在 Linux 版 osv 中，第一次需要時安裝到 Windows 的使用者本機應用程式資料目錄，檔名含內容雜湊；**每次執行前驗證整個檔案的雜湊**，不符就重寫（與 `dsec` 只比大小與時間不同）。找 Windows 目錄的方式比照 `dsec`（先 `wslvar`，再 `cmd.exe`），路徑用 `wslpath` 轉換。
- 建置：Release 與 CI 需交叉編譯 Windows helper（x86_64 與 aarch64），再內嵌進 Linux 版 osv；本機需要 Windows 的 Rust target 與 mingw。沒有內嵌 helper 的建置在 WSL 上回報「不可用：這個 osv 沒有內嵌 Windows Hello helper」。

**文件**
- README：新增 **Quick Unlock** 一節（啟用、各平台的驗證、期限、失敗時的行為、擋得住與擋不住什麼）。
- 威脅模型：新增 **Quick Unlock** 一節，分平台寫清楚強度（Windows 上 PIN 也能解鎖；TPM 的猜錯限制；同 uid 惡意程式、root、你在惡意程式要求時通過驗證都擋不住；**Sealed Unlock Key** 無法從伺服器撤銷）。
- 部署手冊：註明伺服器不需任何設定。

## Testing Decisions

- 好的測試只看外部行為：指令的輸出、結束碼、解鎖後能不能讀到 **Item**、封存檔案存不存在；不檢查內部結構或呼叫順序。
- **第一層（主要）：CLI 端到端**，在 `dev/e2e.sh` 新增一段，以開啟測試 feature 建置的 osv 對 dev OpenBao 執行，用假後端跑完：啟用與停用、以 **Quick Unlock** 解鎖並讀取 **Item**、`status` 顯示、期限到了退回 **Master Password** 並重新封存、`passwd`／`rotate`／`recover` 之後不再使用舊的封存資料、取消／鎖住時保留封存資料並退回、無法解開時刪除、`lock` 之後封存資料仍在、`--password-stdin` 與強制旗標不觸發解封、竄改中繼資料導致解不開、伺服器上看不到任何與 **Quick Unlock** 相關的資料。期限以設定檔設成很短（或可注入的時間）測試，不實際等待。前例：同一個腳本裡的「tab completion」「seen-state」段落（隔離 keyring 服務名稱、資料目錄、agent socket）。
- **第二層：TPM 後端整合測試**，對 swtpm 執行：封存後能解封、**Unlock PIN** 錯誤被拒、連續錯誤進入鎖定並回報「被鎖住」、換一個 swtpm 實例就解不開。沒有 swtpm 時跳過並印出原因；CI 安裝 swtpm 後必跑。前例：agent 測試中「記憶體鎖定額度不足就跳過」的做法。
- **第三層：Windows Hello 的 Linux 端**，用假的 helper 程式（一個依參數回應的腳本）測試：helper 安裝、雜湊驗證（被換掉的 helper 會被重寫、不會被執行）、結束碼對應到三種失敗類別、簽章導出的金鑰能來回封存與解封。真正的 Windows Hello 只在使用者的 WSL 電腦手動驗證，結果記在 issue 裡。
- 單元測試：封存中繼資料的編碼與版本檢查、期限計算、失敗類別到使用者訊息的對應、**Unlock PIN** 規則。前例：既有的 keystore 測試以假的 primary／fallback store 注入。

## Out of Scope

- macOS Touch ID（等 osv 完成 macOS 移植後另開一份 spec；決定已記在 ADR-0006：只接受指紋）。
- 原生 Windows 版 osv。
- 以 polkit（登入密碼或指紋）把關、金鑰留在 agent 記憶體的模式（ADR-0006 已捨棄）。
- TPM 綁定 PCR、TPM 不加 PIN、FIDO2 安全金鑰。
- 每個終端機分開授權（如 `op` CLI）。
- 每次以 **Master Password** 解鎖都重新封存以延長期限（只在過期或重新啟用時重新封存）。
- 從伺服器撤銷 **Sealed Unlock Key**、管理者政策。

## Further Notes

- 使用者的桌機要先 `sudo usermod -aG tss <使用者>` 並重新登入，osv 才能使用 TPM。
- 這台桌機的 LUKS 只有密碼槽，不使用 TPM，所以 TPM 鎖定不會影響開機；之後若讓 LUKS 也用 TPM，兩者共用同一個鎖定計數。
- 參考實作：`~/Work/surportplatform/opvault` 的 `dsec`（Go 版 Windows Hello helper 與 Swift 版 Touch ID）。與它的差異：helper 只簽章不碰祕密、每次驗證 helper 的完整雜湊、封存的是 **Account Unlock Key** 而非 token、有期限。
- `docs/agents/issue-tracker.md` 提到的 `triage-labels.md` 不存在，這份 spec 直接用 `Status: ready-for-agent`。
