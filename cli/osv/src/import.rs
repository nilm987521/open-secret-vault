//! CSV 匯入：把一般密碼管理工具匯出的 CSV 轉成 Item。純文字處理，不碰網路；
//! 全部資料先驗證完才會開始上傳。錯誤訊息只含行號與欄名，不含任何值。

use crate::item::{Field, FieldType, Item};
use anyhow::{Context, Result, bail};
use std::collections::HashSet;

pub const MAX_ROWS: usize = 20_000;
pub const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Title,
    Tag,
    Field { label: String, kind: FieldType },
    Skip,
}

/// 認得的欄名（不分大小寫、忽略空白與底線）。涵蓋 1Password、Chrome、Bitwarden 等常見匯出格式。
fn builtin(header: &str) -> Option<Target> {
    let h: String = header.trim().to_lowercase().chars().filter(|c| !c.is_whitespace() && *c != '_' && *c != '-').collect();
    let field = |label: &str, kind| Some(Target::Field { label: label.into(), kind });
    match h.as_str() {
        "title" | "name" | "itemname" => Some(Target::Title),
        "tags" | "tag" | "folder" | "grouping" | "group" => Some(Target::Tag),
        "url" | "website" | "loginuri" | "uri" | "site" | "loginurl" => field("url", FieldType::Url),
        "username" | "user" | "loginusername" | "login" | "email" => field("username", FieldType::Text),
        "password" | "loginpassword" | "pass" => field("password", FieldType::Concealed),
        "notes" | "note" | "notesplain" | "extra" | "comments" => field("notes", FieldType::Text),
        "otp" | "totp" | "logintotp" | "otpauth" | "onetimepassword" => field("otp", FieldType::Otp),
        _ => None,
    }
}

/// 解析 `--map` 的目標：`title`、`tag`、`skip`，或 `[類型:]欄位名稱`。
pub fn parse_target(s: &str) -> Result<Target> {
    Ok(match s {
        "title" => Target::Title,
        "tag" => Target::Tag,
        "skip" => Target::Skip,
        _ => match s.split_once(':') {
            Some((k, l)) if matches!(k, "text" | "concealed" | "url" | "otp") => Target::Field { label: l.into(), kind: k.parse()? },
            _ => Target::Field { label: s.into(), kind: FieldType::Text },
        },
    })
}

pub struct Mapping {
    pub columns: Vec<Target>,
    /// 沒有對應、因此被略過的欄名。
    pub skipped: Vec<String>,
}

pub fn build_mapping(headers: &[String], overrides: &[(String, Target)]) -> Result<Mapping> {
    for (col, _) in overrides {
        if !headers.iter().any(|h| h == col) {
            bail!("--map refers to a column that is not in the file: {col:?}");
        }
    }
    let mut columns = vec![];
    let mut skipped = vec![];
    for h in headers {
        let t = match overrides.iter().find(|(c, _)| c == h) {
            Some((_, t)) => t.clone(),
            None => builtin(h).unwrap_or(Target::Skip),
        };
        if t == Target::Skip && overrides.iter().all(|(c, _)| c != h) {
            skipped.push(h.clone());
        }
        columns.push(t);
    }
    // 兩欄對到同一個目標會讓其中一欄悄悄被丟掉，所以直接拒絕。
    let mut seen = HashSet::new();
    for (h, t) in headers.iter().zip(&columns) {
        let key = match t {
            Target::Title => "title".to_string(),
            Target::Field { label, .. } => format!("field:{label}"),
            _ => continue,
        };
        if !seen.insert(key.clone()) {
            bail!("column {h:?} maps to {key:?}, which another column already maps to; use --map to disambiguate");
        }
    }
    Ok(Mapping { columns, skipped })
}

#[derive(Debug)]
pub struct Row {
    /// 檔案中的行號（含標題列），供錯誤訊息使用。
    pub line: u64,
    pub item: Item,
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.trim_start_matches("www.").to_string())
}

#[derive(Debug)]
pub struct Parsed {
    pub rows: Vec<Row>,
    pub skipped_columns: Vec<String>,
    /// 完全是空白的列（已略過）的數量。
    pub blank_rows: usize,
}

pub fn parse(data: &[u8], overrides: &[(String, Target)], extra_tags: &[String], kind: Option<&str>) -> Result<Parsed> {
    if data.len() > MAX_BYTES {
        bail!("file is larger than {} MiB", MAX_BYTES >> 20);
    }
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let mut rdr = csv::ReaderBuilder::new().flexible(false).trim(csv::Trim::None).from_reader(data);
    let headers: Vec<String> = rdr.headers().context("cannot read the CSV header row")?.iter().map(|h| h.trim().to_string()).collect();
    if headers.is_empty() || headers.iter().all(String::is_empty) {
        bail!("the CSV has no header row");
    }
    let mapping = build_mapping(&headers, overrides)?;

    let mut rows = vec![];
    let mut blank = 0;
    for rec in rdr.records() {
        let rec = rec.context("malformed CSV (check quoting and that every row has the same number of columns)")?;
        let line = rec.position().map(|p| p.line()).unwrap_or(0);
        if rows.len() >= MAX_ROWS {
            bail!("more than {MAX_ROWS} rows; split the file");
        }
        if rec.iter().all(|c| c.trim().is_empty()) {
            blank += 1;
            continue;
        }
        let mut title = String::new();
        let mut tags: Vec<String> = extra_tags.to_vec();
        let mut fields: Vec<Field> = vec![];
        for (t, value) in mapping.columns.iter().zip(rec.iter()) {
            let v = value.trim_end_matches(['\r', '\n']);
            if v.trim().is_empty() {
                continue;
            }
            match t {
                Target::Title => title = v.trim().to_string(),
                Target::Tag => tags.extend(v.split([',', ';']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
                Target::Field { label, kind } => fields.push(Field { label: label.clone(), kind: *kind, value: v.to_string(), section: None }),
                Target::Skip => {}
            }
        }
        if title.is_empty() {
            title = fields.iter().find(|f| f.label == "url").and_then(|f| host_of(&f.value)).unwrap_or_else(|| format!("Untitled (line {line})"));
        }
        let auto = if fields.iter().any(|f| matches!(f.label.as_str(), "username" | "password" | "url" | "otp")) { "login" } else { "secure-note" };
        let mut item = Item::new(&title, kind.unwrap_or(auto)).with_context(|| format!("line {line}"))?;
        tags.sort();
        tags.dedup();
        item.tags = tags;
        item.fields = fields;
        item.validate().with_context(|| format!("line {line}"))?;
        rows.push(Row { line, item });
    }
    Ok(Parsed { rows, skipped_columns: mapping.skipped, blank_rows: blank })
}

/// 判斷是否為已存在的重複項目：標題、帳號、網址都相同。
pub fn dup_key(it: &Item) -> (String, String, String) {
    let get = |l: &str| it.field(l).map(|f| f.value.clone()).unwrap_or_default();
    (it.title.to_lowercase(), get("username"), get("url"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(csv: &str) -> Parsed {
        parse(csv.as_bytes(), &[], &[], None).unwrap()
    }
    fn val<'a>(r: &'a Row, l: &str) -> &'a str {
        &r.item.field(l).unwrap().value
    }

    #[test]
    fn chrome_format() {
        let r = p("name,url,username,password,note\nGitHub,https://github.com,alice,pw1,hello\n");
        let it = &r.rows[0].item;
        assert_eq!((it.title.as_str(), it.kind.as_str()), ("GitHub", "login"));
        assert_eq!((val(&r.rows[0], "username"), val(&r.rows[0], "url"), val(&r.rows[0], "notes")), ("alice", "https://github.com", "hello"));
        assert_eq!(it.field("password").unwrap().kind, FieldType::Concealed);
        assert_eq!(it.field("url").unwrap().kind, FieldType::Url);
        assert_eq!(r.rows[0].line, 2);
    }

    #[test]
    fn bitwarden_and_1password_headers() {
        let r = p("folder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp\nWork,1,login,Jira,n,https://j.example,bob,s3,otpauth://totp/x?secret=A\n");
        let row = &r.rows[0];
        assert_eq!(row.item.tags, vec!["Work"]);
        assert_eq!(row.item.field("otp").unwrap().kind, FieldType::Otp);
        assert_eq!(r.skipped_columns, vec!["favorite", "type"], "unrecognised columns are reported, not guessed");
        let r = p("Title,Url,Username,Password,Notes,Type\nAmazon,https://amazon.com,c,pw,,Login\n");
        assert_eq!(r.rows[0].item.title, "Amazon");
        assert_eq!(r.skipped_columns, vec!["Type"]);
    }

    #[test]
    fn quoting_multiline_bom_and_crlf() {
        let r = parse("\u{feff}name,username,password,notes\r\n\"A, B\",u,\"pa\"\"ss\",\"line1\nline2\"\r\n".as_bytes(), &[], &[], None).unwrap();
        let row = &r.rows[0];
        assert_eq!(row.item.title, "A, B");
        assert_eq!(val(row, "password"), "pa\"ss");
        assert_eq!(val(row, "notes"), "line1\nline2");
    }

    #[test]
    fn type_inference_title_fallback_blank_rows() {
        let r = p("name,notes,url,username\nJust a note,hi,,\n,,https://www.example.com/path,u\n,,,\n,only note,,\n");
        assert_eq!(r.rows.len(), 3);
        assert_eq!((r.rows[0].item.kind.as_str(), r.rows[1].item.kind.as_str()), ("secure-note", "login"));
        assert_eq!(r.rows[1].item.title, "example.com", "title falls back to the host");
        assert!(r.rows[2].item.title.starts_with("Untitled (line"));
        assert_eq!(r.blank_rows, 1);
    }

    #[test]
    fn explicit_type_tags_and_mapping() {
        let o = vec![("Account".to_string(), parse_target("username").unwrap()), ("PIN".to_string(), parse_target("concealed:PIN").unwrap()), ("Label".to_string(), parse_target("tag").unwrap())];
        let r = parse(b"name,Account,PIN,Label\nBank,me,1234,\"a;b\"\n", &o, &["imported".into()], Some("api-credential")).unwrap();
        let it = &r.rows[0].item;
        assert_eq!(it.kind, "api-credential");
        assert_eq!(it.tags, vec!["a", "b", "imported"]);
        assert_eq!(it.field("PIN").unwrap().kind, FieldType::Concealed);
        assert_eq!(val(&r.rows[0], "username"), "me");
        assert!(r.skipped_columns.is_empty());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(b"", &[], &[], None).is_err());
        assert!(parse(b"name,password\nA,1\nB\n", &[], &[], None).is_err(), "ragged rows");
        assert!(parse(b"name,name\nA,B\n", &[], &[], None).is_err(), "two title columns");
        assert!(parse(b"url,website\nA,B\n", &[], &[], None).is_err(), "two url columns");
        assert!(parse(b"name\nA\n", &[("Nope".into(), Target::Tag)], &[], None).is_err(), "--map for a missing column");
        assert!(parse(b"name\nA\n", &[], &[], Some("bogus")).is_err());
        assert!(parse(b"name,x/y\nA,1\n", &[("x/y".into(), parse_target("x/y").unwrap())], &[], None).is_err(), "labels with / are refused");
    }

    #[test]
    fn errors_name_the_line_never_the_value() {
        let big = "S".repeat(70_000);
        let csv = format!("name,password\nok,fine\nbad,SECRETVALUE{big}\n");
        let e = format!("{:#}", parse(csv.as_bytes(), &[], &[], None).unwrap_err());
        assert!(e.contains("line 3"), "{e}");
        assert!(!e.contains("SECRETVALUE"));
    }

    #[test]
    fn dup_key_ignores_case_in_title_only() {
        let a = &p("name,username,url\nGitHub,alice,https://g\n").rows[0].item;
        let b = &p("name,username,url\ngithub,alice,https://g\n").rows[0].item;
        let c = &p("name,username,url\ngithub,Alice,https://g\n").rows[0].item;
        assert_eq!(dup_key(a), dup_key(b));
        assert_ne!(dup_key(a), dup_key(c));
    }

    #[test]
    fn row_limit() {
        let mut s = String::from("name\n");
        for i in 0..=MAX_ROWS { s.push_str(&format!("n{i}\n")); }
        assert!(parse(s.as_bytes(), &[], &[], None).is_err());
    }
}
