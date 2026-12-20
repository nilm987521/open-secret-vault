//! 輸出到終端機之前的過濾。伺服器、CSV 與 Item 內容裡的字串可能帶有 ANSI 跳脫序列
//! （改寫螢幕、偽造提示、藏起文字）或雙向文字控制字元；直接印出會讓攻擊者控制使用者看到的畫面。

use std::{borrow::Cow, io::IsTerminal};

fn dangerous(c: char) -> bool {
    match c {
        '\n' | '\t' => false,
        c if c.is_control() => true, // C0、DEL、C1（包含 ESC 與 CSI 0x9b）
        // 雙向文字的覆寫與隔離：可以讓文字顯示成與實際內容不同的順序
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}' => true,
        _ => false,
    }
}

/// 把控制字元換成 U+FFFD（保留換行與 tab）。
pub fn safe(s: &str) -> Cow<'_, str> {
    if !s.chars().any(dangerous) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(s.chars().map(|c| if dangerous(c) { '\u{fffd}' } else { c }).collect())
}

/// 給「可能被導入管線」的值（`item get --field`、`read`）：標準輸出是終端機時才過濾，
/// 導入檔案或其他程式時要保持原樣，否則會破壞二進位或含控制字元的合法機密。
pub fn value(s: &str) -> Cow<'_, str> {
    if std::io::stdout().is_terminal() { safe(s) } else { Cow::Borrowed(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_sequences_and_bidi_controls_are_neutralised() {
        let attack = "ok\x1b[2J\x1b[1;1Hfake prompt: \u{9b}31m\u{202e}txet\u{7}\x7f";
        let out = safe(attack);
        assert!(!out.contains('\x1b') && !out.contains('\u{9b}') && !out.contains('\u{202e}') && !out.contains('\x07') && !out.contains('\x7f'));
        assert!(out.starts_with("ok") && out.contains("fake prompt"), "the text itself is kept: {out}");
    }

    #[test]
    fn ordinary_text_is_untouched_and_not_copied() {
        for s in ["plain", "多行\n筆記\t含 tab", "emoji 🔐 and 日本語"] {
            assert!(matches!(safe(s), Cow::Borrowed(_)), "{s}");
        }
    }
}
