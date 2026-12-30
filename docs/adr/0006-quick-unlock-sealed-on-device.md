# Quick Unlock：只在硬體會驗證本人的裝置上封存 Account Unlock Key

每次都打 **Master Password** 太麻煩，所以允許裝置在使用者第一次輸入之後，把 **Account Unlock Key** 封存成 **Sealed Unlock Key**，之後以 **Quick Unlock** 取回。條件是：封存的金鑰鎖在硬體裡，而且每次取出都由硬體驗證本人（WSL 上的 Windows Hello、Linux 上的 TPM 加 **Unlock PIN**，之後的 macOS Touch ID）。沒有這種硬體的裝置不提供 **Quick Unlock**，照舊輸入 **Master Password**。這是在零知識的設計裡，刻意在裝置上多放一份能取代 **Master Password** 的東西：伺服器仍然什麼都看不到，但裝置加上本人驗證就能解鎖。

## Considered Options

- **只當關卡（1Password 在 Linux 的做法）**：金鑰留在 agent 記憶體，閒置後鎖住，以 polkit（登入密碼或指紋）放行。不靠硬體封存，但登入密碼可被離線暴力破解、通常較弱且到處都在打，金鑰也要在記憶體裡留更久（含休眠映像）。強度低一級，模型也與其他平台不同。
- **TPM 封存但不要求 PIN**：不需互動，但任何以使用者 uid 執行的程式都能直接解封，比手動輸入還弱。
- **封存 Master Password**：行為一樣，但萬一被取出，洩漏的是人記得、可能在別處重用的密碼。封存 **Account Unlock Key** 則只對這個 **Account** 有用，而且換密碼、**Rotation** 或復原後自動失效。

## Consequences

- 強度變成「這台裝置加上本人驗證」。Windows Hello 一律接受 PIN（應用程式無法排除），所以 Windows 上是「這台電腦加 Windows Hello PIN」；TPM 的猜錯次數限制讓短 PIN 可接受。macOS 只接受指紋，不接受系統密碼。
- 期限（預設 14 天）過後必須再輸入 **Master Password**；**Sealed Unlock Key** 不會在伺服器端過期，也無法從伺服器撤銷，只能在裝置上刪除。
- 擋不住同 uid 的惡意程式在你解鎖後向 agent 取金鑰（見 threat-model F15），也擋不住你在惡意程式要求時按了指紋或輸入 PIN。
- TPM 的猜錯鎖定是整顆晶片共用：之後若讓 LUKS 也用 TPM，會一起受影響。
