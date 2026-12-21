# 邀請與接受

Status: open
Blocked by: 02, 03

`osv member add <vault> <share-code> --role ...`：顯示被邀請者指紋並要求確認，釘選後把 Vault Key 包裝給對方、簽新名單。`osv member list`。被邀請者 `osv invitations` 列出待接受的 Vault（顯示 owner 名稱與指紋，不解密）；`osv invitations accept <id>` 核對 owner 指紋後釘選 owner，之後才解密與顯示內容。

驗收：兩個使用者的端對端流程；伺服器塞入由假 owner 簽的 Vault 時，接受前就被指紋不符擋下；未接受前讀不到任何內容；新成員讀得到全部歷史。
