//! Tab 補全用的候選值：Vault 名稱、Item 標題與 Secret Reference。
//!
//! 只讀不寫：不啟動 agent、不提示輸入、不寫回 Seen-state。資料照一般讀取的方式驗證過簽章與雜湊鏈，
//! 所以補全看到的就是 `osv vault list`、`osv item list` 會看到的。任何錯誤都由呼叫端吞掉，
//! 補全只會「沒有候選」，不會在 shell 裡印出錯誤。

use crate::{reference::SCHEME, session::Session, term, vault};
use anyhow::Result;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub value: String,
    pub help: Option<String>,
}

/// 補全需要的 Item 摘要。不含任何欄位的值。
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: String,
    /// `(section, label)`
    pub fields: Vec<(Option<String>, String)>,
}

/// 候選值的來源。正式使用時是 [`Session`]；測試時用假的。
pub trait Source {
    /// `(id, name)`
    fn vaults(&self) -> Result<Vec<(String, String)>>;
    /// `vault` 是使用者打的 Vault 名稱或 ID。
    fn items(&self, vault: &str) -> Result<Vec<ItemSummary>>;
}

impl Source for Session {
    fn vaults(&self) -> Result<Vec<(String, String)>> {
        Ok(Session::vaults(self)?.into_iter().map(|v| (v.id, v.meta.name)).collect())
    }

    fn items(&self, vault: &str) -> Result<Vec<ItemSummary>> {
        let v = self.resolve_vault(vault)?;
        Ok(Session::items(self, &v)?
            .into_iter()
            .map(|i| ItemSummary {
                id: i.id,
                fields: i.item.fields.iter().map(|f| (f.section.clone(), f.label.clone())).collect(),
                title: i.item.title,
                kind: i.item.kind,
            })
            .collect())
    }
}

/// 名稱裡有控制字元的不提供：它們會弄亂 shell 的補全輸出（逐行的協定）或終端機。
fn displayable(s: &str) -> bool {
    !s.is_empty() && term::safe(s) == s && !s.contains(['\n', '\r', '\t'])
}

/// 名稱唯一的就用名稱；同名的改用 ID（`osv` 遇到同名本來就要求用 ID），並把名稱放在說明裡。
fn names_or_ids(entries: Vec<(String, String, Option<String>)>, prefix: &str) -> Vec<Candidate> {
    let mut count: HashMap<&str, usize> = HashMap::new();
    for (_, name, _) in &entries {
        *count.entry(name.as_str()).or_default() += 1;
    }
    let mut out = vec![];
    for (id, name, help) in &entries {
        if !displayable(name) || count[name.as_str()] > 1 {
            if vault::is_id(id) {
                let help = if displayable(name) { Some(help.as_ref().map_or(name.clone(), |h| format!("{name} ({h})"))) } else { help.clone() };
                out.push(Candidate { value: id.clone(), help });
            }
        } else {
            out.push(Candidate { value: name.clone(), help: help.clone() });
        }
    }
    out.retain(|c| c.value.starts_with(prefix));
    out
}

pub fn vaults(src: &dyn Source, prefix: &str) -> Result<Vec<Candidate>> {
    Ok(names_or_ids(src.vaults()?.into_iter().map(|(id, name)| (id, name, None)).collect(), prefix))
}

pub fn items(src: &dyn Source, vault: &str, prefix: &str) -> Result<Vec<Candidate>> {
    Ok(names_or_ids(src.items(vault)?.into_iter().map(|i| (i.id, i.title, Some(i.kind))).collect(), prefix))
}

/// Secret Reference 一段的編碼：`/`、`%` 一定要編碼，空白與 shell 的特殊字元也編碼，
/// 讓補全出來的字串不必加引號就能直接用。非 ASCII（例如中文）保持原樣。
pub fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() && !(c.is_ascii_alphanumeric() || "-_.~@+,".contains(c)) {
            out.push_str(&format!("%{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// 補全 `op://vault/item/field`：依目前打到第幾段，分別列出 Vault、Item 或欄位。
/// 已經打好的前面幾段原樣保留（使用者可能用了自己的編碼或 ID）。
pub fn reference(src: &dyn Source, current: &str) -> Result<Vec<Candidate>> {
    let Some(rest) = current.strip_prefix(SCHEME) else {
        return Ok(if SCHEME.starts_with(current) { vec![Candidate { value: SCHEME.into(), help: None }] } else { vec![] });
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let (&last, done) = parts.split_last().expect("split always yields at least one part");
    let base = format!("{SCHEME}{}", done.iter().map(|p| format!("{p}/")).collect::<String>());
    let decode = |p: &str| -> Result<String> {
        // 只為了查詢而解碼；完整的 op:// 解析器要三段以上，所以這裡借用它的規則補齊成合法的形式。
        let r: crate::reference::Reference = format!("{SCHEME}{p}/x/x").parse()?;
        Ok(r.vault)
    };
    match done {
        [] => {
            let vaults = src.vaults()?.into_iter().map(|(id, name)| (id, name, None)).collect();
            Ok(with_base(names_or_ids(vaults, ""), &base, last))
        }
        [vault] => {
            let items = src.items(&decode(vault)?)?.into_iter().map(|i| (i.id, i.title, Some(i.kind))).collect();
            Ok(with_base(names_or_ids(items, ""), &base, last))
        }
        [vault, item] => {
            let items = src.items(&decode(vault)?)?;
            let Some(i) = find_item(&items, &decode(item)?) else { return Ok(vec![]) };
            let mut fields: Vec<Candidate> = vec![];
            for (section, label) in &i.fields {
                if !displayable(label) || section.as_deref().is_some_and(|s| !displayable(s)) {
                    continue;
                }
                let value = match section {
                    Some(s) => format!("{base}{}/{}", encode_segment(s), encode_segment(label)),
                    None => format!("{base}{}", encode_segment(label)),
                };
                if value.starts_with(&format!("{base}{last}")) && !fields.iter().any(|f| f.value == value) {
                    fields.push(Candidate { value, help: None });
                }
            }
            Ok(fields)
        }
        _ => Ok(vec![]),
    }
}

/// 與 `osv read` 找 Item 的規則相同：ID，其次精確的標題，再其次不分大小寫；不唯一就不補全。
fn find_item<'a>(items: &'a [ItemSummary], reference: &str) -> Option<&'a ItemSummary> {
    let tiers: [&dyn Fn(&ItemSummary) -> bool; 3] = [&|i| i.id == reference, &|i| i.title == reference, &|i| i.title.eq_ignore_ascii_case(reference)];
    for matches in tiers {
        let hits: Vec<_> = items.iter().filter(|i| matches(i)).collect();
        match hits.as_slice() {
            [] => continue,
            [one] => return Some(one),
            _ => return None,
        }
    }
    None
}

/// 把一段的候選值接上前綴與 `/`，再以使用者已經打的部分過濾。
fn with_base(cands: Vec<Candidate>, base: &str, typed: &str) -> Vec<Candidate> {
    cands
        .into_iter()
        .map(|c| Candidate { value: format!("{base}{}/", encode_segment(&c.value)), help: c.help })
        .filter(|c| c.value.starts_with(&format!("{base}{typed}")))
        .collect()
}

/// bash 的補全協定有兩個問題，其他 shell 沒有：
/// 1. 依 `COMP_WORDBREAKS` 在 `:` 斷字，`op://v/i` 變成 `op`、`:`、`//v/i`，而且只替換游標所在的那一段；
/// 2. 候選值原樣插入，名稱裡的空白會變成兩個字，使用者打的反斜線、引號也原樣傳來。
pub mod bash {
    /// `osv completion bash` 在註冊腳本裡多傳的環境變數：游標所在那個字的原樣（`COMP_WORDS[COMP_CWORD]`）。
    /// clap 的腳本只傳 `$2`，而 `$2` 已經被 bash 去掉開頭的引號，游標停在 `:` 後面時還會是空字串。
    pub const RAW_WORD_ENV: &str = "_OSV_COMPLETE_RAW_WORD";

    /// 輸出候選值時要做的修正。
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Fix {
        /// 接回去的字裡，bash 不會替換的前段（例如 `op:`）：候選值要去掉它。
        pub strip: String,
        /// 使用者以這個引號開頭；bash 只替換引號之後的部分。
        pub quote: Option<char>,
    }

    /// 依 bash 傳來的字（第一個是 `osv`）、游標位置與游標所在那個字的原樣，
    /// 把被 `:` 拆開的 `op://…` 接回一個字。回傳新的字、游標的新位置與輸出時的修正。
    pub fn prepare(words: &[String], index: usize, raw: Option<&str>) -> (Vec<String>, usize, Fix) {
        let mut words = words.to_vec();
        let mut index = index.min(words.len());
        // 游標停在 `op:` 的冒號後面：bash 把游標所在的字當成冒號之後的空字串。把冒號補回來。
        if raw == Some(":") && words.get(index).is_none_or(|w| w.is_empty()) {
            words.insert(index, ":".into());
            index += 1;
            if words.len() == index {
                words.push(String::new());
            }
        }
        let quote = raw.and_then(|r| r.chars().next()).filter(|c| matches!(c, '"' | '\''));
        let (mut out, mut new_index, mut strip) = (Vec::with_capacity(words.len()), index, String::new());
        let mut i = 0;
        while i < words.len() {
            if words[i] != "op" || words.get(i + 1).is_none_or(|w| w != ":") {
                out.push(words[i].clone());
                i += 1;
                continue;
            }
            let mut end = i + 2;
            if words.get(i + 2).is_some_and(|w| w.starts_with('/') || (i + 2 == index && w.is_empty())) {
                end = i + 3;
            }
            if (i..end).contains(&index) {
                new_index = out.len();
                strip = words[i..index].concat();
            } else if index >= end {
                new_index -= end - i - 1;
            }
            out.push(words[i..end].concat());
            i = end;
        }
        (out, new_index, Fix { strip, quote })
    }

    impl Fix {
        /// 使用者已經打的部分還原成真正的名稱：去掉反斜線跳脫（單引號裡沒有跳脫）。
        pub fn typed(&self, typed: &str) -> String {
            if self.quote == Some('\'') {
                return typed.to_string();
            }
            let mut out = String::with_capacity(typed.len());
            let mut chars = typed.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => out.extend(chars.next()),
                    c => out.push(c),
                }
            }
            out
        }

        /// 候選值轉成 bash 要插入的字串。
        pub fn output(&self, value: &str) -> String {
            let v = value.strip_prefix(self.strip.as_str()).unwrap_or(value);
            let mut out = String::with_capacity(v.len() + 2);
            match self.quote {
                // 開頭的引號已經在指令列上；補上名稱與收尾的引號。
                Some('\'') => {
                    out.push_str(&v.replace('\'', r"'\''"));
                    out.push('\'');
                }
                Some(q) => {
                    for c in v.chars() {
                        if matches!(c, '"' | '\\' | '$' | '`') {
                            out.push('\\');
                        }
                        out.push(c);
                    }
                    out.push(q);
                }
                None => {
                    for c in v.chars() {
                        if c.is_ascii() && !(c.is_ascii_alphanumeric() || "-_./%@+,:=".contains(c)) {
                            out.push('\\');
                        }
                        out.push(c);
                    }
                }
            }
            out
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn w(s: &[&str]) -> Vec<String> {
            s.iter().map(|s| s.to_string()).collect()
        }

        #[test]
        fn rejoins_a_reference_split_at_the_colon() {
            let (words, index, fix) = prepare(&w(&["osv", "read", "op", ":", "//personal/"]), 4, Some("//personal/"));
            assert_eq!(words, w(&["osv", "read", "op://personal/"]));
            assert_eq!((index, fix.strip.as_str()), (2, "op:"));
            assert_eq!(fix.output("op://personal/DB%20Prod/"), "//personal/DB%20Prod/");
            // 游標停在冒號後面：bash 傳來空字串，原樣是冒號
            let (words, index, fix) = prepare(&w(&["osv", "read", "op", ""]), 3, Some(":"));
            assert_eq!((words, index, fix.strip.as_str()), (w(&["osv", "read", "op:"]), 2, "op:"));
            assert_eq!(fix.output("op://"), "//");
            // `op ` 後面接空白：不是冒號，不能接起來
            let (words, _, _) = prepare(&w(&["osv", "read", "op", ""]), 3, Some(""));
            assert_eq!(words.len(), 4);
            // 游標在接回的字之後：位置跟著往前移
            let (words, index, _) = prepare(&w(&["osv", "run", "--env-file", "op", ":", "//a/b/c", "x", ""]), 7, Some(""));
            assert_eq!((words.len(), index), (6, 5));
            // 沒有 op: 的指令列不變
            let plain = w(&["osv", "item", "get", "personal", ""]);
            assert_eq!(prepare(&plain, 4, Some("")), (plain.clone(), 4, Fix::default()));
        }

        #[test]
        fn names_with_spaces_round_trip() {
            let (_, _, fix) = prepare(&w(&["osv", "item", "get", "personal", "DB P"]), 4, Some(r"DB\ P"));
            assert_eq!(fix.typed(r"DB\ P"), "DB P");
            assert_eq!(fix.output("DB Prod"), r"DB\ Prod");
            assert_eq!(fix.output("it's $x"), r"it\'s\ \$x");
            assert_eq!(fix.output("資料 庫"), r"資料\ 庫");
            // 以引號開頭：bash 已經去掉引號，我們補上名稱與收尾的引號
            let (_, _, fix) = prepare(&w(&["osv", "item", "get", "personal", "DB P"]), 4, Some("\"DB P"));
            assert_eq!(fix.output("DB Prod"), "DB Prod\"");
            assert_eq!(fix.output("a\"b$"), "a\\\"b\\$\"");
            let (_, _, fix) = prepare(&w(&["osv", "item", "get", "personal", "it"]), 4, Some("'it"));
            assert_eq!(fix.output("it's"), r"it'\''s'");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    const ID1: &str = "11111111111111111111111111111111";
    const ID2: &str = "22222222222222222222222222222222";
    const ID3: &str = "33333333333333333333333333333333";

    impl Source for Fake {
        fn vaults(&self) -> Result<Vec<(String, String)>> {
            Ok(vec![(ID1.into(), "personal".into()), (ID2.into(), "team".into())])
        }
        fn items(&self, vault: &str) -> Result<Vec<ItemSummary>> {
            if vault != "personal" && vault != ID1 {
                anyhow::bail!("no vault named {vault:?}");
            }
            let item = |id: &str, title: &str, fields: Vec<(Option<&str>, &str)>| ItemSummary {
                id: id.into(),
                title: title.into(),
                kind: "login".into(),
                fields: fields.into_iter().map(|(s, l)| (s.map(Into::into), l.into())).collect(),
            };
            Ok(vec![
                item(ID1, "DB Prod", vec![(None, "username"), (None, "password"), (Some("admin"), "token")]),
                item(ID2, "dup", vec![]),
                item(ID3, "dup", vec![]),
            ])
        }
    }

    fn values(c: Vec<Candidate>) -> Vec<String> {
        c.into_iter().map(|c| c.value).collect()
    }

    #[test]
    fn vault_names_filtered_by_prefix() {
        assert_eq!(values(vaults(&Fake, "").unwrap()), ["personal", "team"]);
        assert_eq!(values(vaults(&Fake, "t").unwrap()), ["team"]);
    }

    #[test]
    fn duplicate_titles_fall_back_to_ids() {
        let c = items(&Fake, "personal", "").unwrap();
        assert_eq!(values(c.clone()), ["DB Prod", ID2, ID3]);
        assert_eq!(c[1].help.as_deref(), Some("dup (login)"));
        // 用 ID 指定 Vault 也行
        assert_eq!(items(&Fake, ID1, "DB").unwrap().len(), 1);
    }

    #[test]
    fn control_characters_are_never_offered() {
        let c = names_or_ids(vec![(ID1.into(), "evil\n--rm".into(), None), ("x".into(), "ok".into(), None)], "");
        // 名稱不能顯示時改提供 ID；ID 不合格式就整筆略過
        assert_eq!(values(c), [ID1, "ok"]);
    }

    #[test]
    fn reference_walks_vault_item_field() {
        assert_eq!(values(reference(&Fake, "o").unwrap()), ["op://"]);
        assert_eq!(values(reference(&Fake, "op://").unwrap()), ["op://personal/", "op://team/"]);
        assert_eq!(values(reference(&Fake, "op://p").unwrap()), ["op://personal/"]);
        assert_eq!(values(reference(&Fake, "op://personal/D").unwrap()), ["op://personal/DB%20Prod/"]);
        assert_eq!(
            values(reference(&Fake, "op://personal/DB%20Prod/").unwrap()),
            ["op://personal/DB%20Prod/username", "op://personal/DB%20Prod/password", "op://personal/DB%20Prod/admin/token"]
        );
        assert_eq!(values(reference(&Fake, "op://personal/DB%20Prod/p").unwrap()), ["op://personal/DB%20Prod/password"]);
        // 與 `osv read` 一樣不分大小寫；同名的不唯一，不補全
        assert_eq!(reference(&Fake, "op://personal/db%20prod/").unwrap().len(), 3);
        assert!(reference(&Fake, "op://personal/dup/").unwrap().is_empty());
        // 同名的 Item 以 ID 出現，之後用 ID 也能繼續補全欄位
        assert!(values(reference(&Fake, "op://personal/").unwrap()).contains(&format!("op://personal/{ID2}/")));
        assert_eq!(reference(&Fake, &format!("op://personal/{ID1}/")).unwrap().len(), 3);
        assert!(reference(&Fake, "op://nope/").unwrap_or_default().is_empty());
        assert!(reference(&Fake, "x").unwrap().is_empty());
    }

    #[test]
    fn completed_references_parse_back() {
        for c in reference(&Fake, "op://personal/DB%20Prod/").unwrap() {
            let r: crate::reference::Reference = c.value.parse().unwrap();
            assert_eq!((r.vault.as_str(), r.item.as_str()), ("personal", "DB Prod"));
        }
        assert_eq!(encode_segment("a b/c%d"), "a%20b%2Fc%25d");
        assert_eq!(encode_segment("資料庫"), "資料庫");
    }
}
