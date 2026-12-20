# CLI：CSV 匯入

Status: resolved
Blocked by: 07

從 CSV 匯入 Item，在 CLI 端完成。匯出明文 JSON 時必須明確警告。

驗收：匯入後可用 `item get` 讀回。

## Answer

已完成：`import.rs` 與 `osv import csv`。單元測試（新增 9 項）、`cargo clippy --all-targets`、`dev/e2e.sh` 全過。

用法：`osv import csv <檔案> --vault <Vault> [--type T] [--tag T]... [--map 欄名=目標]... [--dry-run] [--allow-duplicates]`

欄位對應
- 依欄名自動辨識（不分大小寫，忽略空白、底線與連字號），涵蓋 1Password、Chrome、Bitwarden 常見欄名：title、url、username、password（concealed）、notes、otp、tags 或 folder。
- 認不得的欄位不會被猜測：預設略過並在摘要中列出欄名；用 `--map 欄名=[類型:]欄位名稱`（或 `title`、`tag`、`skip`）才會匯入。
- 兩欄對到同一目標、`--map` 指向不存在的欄、欄位標籤含 `/` 都直接拒絕。
- 沒有標題時以網址主機名稱補上，再不然用 `Untitled (line N)`。有帳號、密碼、網址或 OTP 的列判為 login，否則 secure-note，可用 `--type` 一律指定。
- 支援引號、欄內換行、BOM、CRLF；上限 20,000 列、64 MiB。

安全與一致性
- 全部列先在本地解析與驗證，任何一列有問題就整份不寫入（e2e 驗證）。錯誤訊息只含行號與欄名，不含值（有測試）。
- `--dry-run` 只顯示摘要與前 10 筆的標題，不寫入。
- 預設略過 Vault 中已有「標題（不分大小寫）、帳號、網址」都相同的 Item，所以重跑同一個檔案是冪等的；上傳中途失敗時，重跑同一指令即可從中斷處繼續。`--allow-duplicates` 可關閉。
- 檔案若其他使用者可讀會警告；完成後提醒刪除明文檔案。

限制
- 檔案中兩列自己重複時，第一次匯入會都匯入（可能是合法的兩個不同密碼）；第二次才會被視為重複。
- 沒有 `.1pux` 支援，也不處理附件或自訂欄位的 JSON 欄（例如 Bitwarden 的 `fields` 欄會被略過，除非用 `--map`）。
- 匯出明文 JSON 的指令不在這個 issue 內，仍未實作。
