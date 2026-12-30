use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand, ValueHint};
use anyhow::{Context, bail};
use crypto::kdf::KdfParams;
use osv::{keys::AccountKeys, token, session, seen::{self, SeenState}, reference::{self, Reference}, resolve::Resolver, item::{Field, FieldType, Item}, session::Session, account, quick_unlock, agent::{self, client::Client, server}, api::{Api, Settled}, config::{self, Config}, keystore::{self, Location}, kit};
use std::io::{BufRead, IsTerminal};
use zeroize::Zeroizing;
use std::{path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(name = "osv", version, about = "Open Secret Vault")]
struct Cli {
    /// OpenBao 位址
    #[arg(long, env = "OSV_ADDR", global = true)]
    address: Option<String>,
    /// secrets engine 的 Mount 路徑
    #[arg(long, env = "OSV_MOUNT", global = true)]
    mount: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum StateCmd {
    /// 清除本機的 Seen-state。只在你確定伺服器被合法還原（例如從備份）之後使用：
    /// 清除後，下一次讀取會重新信任伺服器。
    Reset {
        /// 只清除這個 Vault（以 ID 指定）；省略則全部清除
        #[arg(long)]
        vault: Option<String>,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// 印出自己的 Share Code 與 Fingerprint。把 Share Code 交給 Vault 的 owner；
    /// 另外用電話、當面等「不經過這台伺服器」的管道，把 Fingerprint 唸給對方核對
    ShareCode,
}

#[derive(Subcommand)]
enum MemberCmd {
    /// 邀請成員。先印出對方的 Fingerprint，要求你輸入「對方在伺服器以外的管道告訴你的」Fingerprint
    Add {
        /// Vault 名稱或 ID
        #[arg(add = vault_completer())]
        vault: String,
        /// 對方用 `osv account share-code` 給你的 Share Code
        share_code: String,
        /// writer 可讀寫；reader 只能讀
        #[arg(long, value_parser = ["writer", "reader"])]
        role: String,
        /// 對方告訴你的 Fingerprint；省略則提示輸入
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// 列出成員、角色與各自的 Fingerprint
    List {
        #[arg(add = vault_completer())]
        vault: String,
    },
    /// 重新認可一位輪替過帳號金鑰（`osv rotate`）的成員：核對他「新」的 Fingerprint，換掉名單裡的公鑰
    Rekey {
        #[arg(add = vault_completer())]
        vault: String,
        /// 對方輪替之後印出的新 Share Code
        share_code: String,
        /// 對方告訴你的新 Fingerprint；省略則提示輸入
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// 移除成員（只有 owner）。對方立刻讀不到這個 Vault，但他手上的 Vault Key 仍然有效，
    /// 所以之後請執行 `osv vault rotate-key`
    Remove {
        #[arg(add = vault_completer())]
        vault: String,
        /// 成員的 entity ID（見 `osv member list`）
        entity: String,
    },
}

#[derive(Subcommand)]
enum InvitationsCmd {
    /// 接受邀請。要求你輸入「owner 在伺服器以外的管道告訴你的」Fingerprint；符合才信任這個 Vault
    Accept {
        /// 邀請列表中的 Vault ID
        vault_id: String,
        /// owner 告訴你的 Fingerprint；省略則提示輸入
        #[arg(long)]
        fingerprint: Option<String>,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// 註冊 Account：產生 Secret Key 與 Recovery Code，並輸出 Emergency Kit
    Register {
        /// Emergency Kit 的輸出路徑（不可覆蓋既有檔案）
        #[arg(long, default_value = "osv-emergency-kit.txt", value_hint = ValueHint::FilePath)]
        kit_path: PathBuf,
        /// Recovery Code 的輸出路徑。刻意與 Emergency Kit 分開成另一個檔案，請分開保管
        #[arg(long, default_value = "osv-recovery-code.txt", value_hint = ValueHint::FilePath)]
        recovery_path: PathBuf,
        /// 從標準輸入讀取 Master Password（單行），不做互動提示
        #[arg(long)]
        password_stdin: bool,
    },
    /// 忘記 Master Password 或遺失 Secret Key 時，用 Recovery Code 復原並重新設定
    Recover {
        /// 新 Emergency Kit 的輸出路徑（不可覆蓋既有檔案）
        #[arg(long, default_value = "osv-emergency-kit.txt", value_hint = ValueHint::FilePath)]
        kit_path: PathBuf,
        /// Recovery Code 的輸出路徑。刻意與 Emergency Kit 分開成另一個檔案，請分開保管
        #[arg(long, default_value = "osv-recovery-code.txt", value_hint = ValueHint::FilePath)]
        recovery_path: PathBuf,
        /// 從標準輸入讀取：第一行 Recovery Code，第二行新的 Master Password
        #[arg(long)]
        stdin: bool,
    },
    /// 解鎖：把解開的金鑰交給本地 agent
    Unlock {
        /// 從標準輸入讀取 Master Password；本機沒有 Secret Key 時再讀第二行作為 Secret Key
        #[arg(long)]
        password_stdin: bool,
        /// 即使本機已存有 Secret Key 也重新輸入（在別的裝置復原過帳號、Secret Key 已更換時使用）
        #[arg(long)]
        ask_secret_key: bool,
    },
    /// 輪替金鑰：換新的帳號金鑰、Vault Key、Secret Key 與 Recovery Code，並把所有 Item 重新加密。
    /// 懷疑 Recovery Code、Secret Key 或金鑰外洩時使用。舊的歷史版本仍可讀。
    Rotate {
        /// 新 Emergency Kit 的輸出路徑（不可覆蓋既有檔案）
        #[arg(long, default_value = "osv-emergency-kit.txt", value_hint = ValueHint::FilePath)]
        kit_path: PathBuf,
        /// 新 Recovery Code 的輸出路徑
        #[arg(long, default_value = "osv-recovery-code.txt", value_hint = ValueHint::FilePath)]
        recovery_path: PathBuf,
        /// 接續上一次中斷的輪替（會要求輸入新的 Recovery Code）
        #[arg(long)]
        resume: bool,
        /// 從標準輸入讀取：Master Password；本機沒有 Secret Key 時讀第二行；--resume 時再讀 Recovery Code
        #[arg(long)]
        password_stdin: bool,
    },
    /// 更換 Master Password。Secret Key 與 Recovery Code 不變，其他裝置只需輸入新密碼
    Passwd {
        /// 從標準輸入讀取：舊密碼、新密碼（兩行）；本機沒有 Secret Key 時再讀第三行
        #[arg(long)]
        password_stdin: bool,
    },
    /// 以 OIDC（例如 Google）登入 OpenBao；印出網址，可在任何瀏覽器完成
    Login,
    /// 登出 OpenBao（只移除 token，不鎖定金鑰）
    Logout,
    /// 顯示設定、Secret Key 與 agent 狀態
    Status,
    /// 清除記憶體中的金鑰並停止 agent
    Lock,
    /// 驗證 Vault 內每個 Item、每個版本的簽章與雜湊鏈，並更新本機的 Seen-state
    Verify {
        /// Vault 名稱或 ID；省略則驗證所有 Vault
        #[arg(add = vault_completer())]
        vault: Option<String>,
    },
    /// 管理本機記錄的「見過的版本」（用來發現伺服器回滾或隱藏資料）
    State {
        #[command(subcommand)]
        cmd: StateCmd,
    },
    /// 讀取 Secret Reference（op://vault/item/field）指向的值
    Read {
        #[arg(add = reference_completer())]
        reference: String,
        /// 不在輸出結尾加換行
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// 執行指令，並把環境變數中的 Secret Reference 換成實際的值
    Run {
        /// 額外從檔案載入環境變數（NAME=值，值可為 Secret Reference）
        #[arg(long = "env-file", value_hint = ValueHint::FilePath)]
        env_files: Vec<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true, num_args = 1.., value_hint = ValueHint::CommandWithArguments)]
        command: Vec<String>,
    },
    /// 從其他密碼管理工具匯入
    Import {
        #[command(subcommand)]
        cmd: ImportCmd,
    },
    /// 管理 Vault 的成員
    Member {
        #[command(subcommand)]
        cmd: MemberCmd,
    },
    /// 列出別人邀請你加入、尚未接受的 Vault（不解密、不顯示內容）
    Invitations {
        #[command(subcommand)]
        cmd: Option<InvitationsCmd>,
    },
    /// 帳號的共享資訊
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
    /// 管理 Vault
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// 管理 Item
    Item {
        #[command(subcommand)]
        cmd: ItemCmd,
    },
    /// Quick Unlock：在硬體會驗證本人的裝置上，以硬體驗證取代輸入 Master Password
    QuickUnlock {
        #[command(subcommand)]
        cmd: QuickUnlockCmd,
    },
    /// 本地 agent
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// 輸出 shell 的 tab 補全腳本（bash、zsh、fish、elvish、powershell）
    ///
    /// 例：`osv completion bash > ~/.local/share/bash-completion/completions/osv`
    Completion {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum QuickUnlockCmd {
    /// 在這台裝置啟用：輸入一次 Master Password，把 Account Unlock Key 封存在這台裝置的硬體裡
    Enable {
        /// 從標準輸入讀取 Master Password；本機沒有 Secret Key 時再讀第二行作為 Secret Key
        #[arg(long)]
        password_stdin: bool,
    },
    /// 停用：刪除這台裝置的 Sealed Unlock Key，之後解鎖要輸入 Master Password
    Disable,
}

#[derive(Subcommand)]
enum ImportCmd {
    /// 匯入 CSV（認得 1Password、Chrome、Bitwarden 等常見欄名）
    Csv {
        #[arg(value_hint = ValueHint::FilePath)]
        file: PathBuf,
        /// 匯入到哪個 Vault（名稱或 ID）
        #[arg(long, add = vault_completer())]
        vault: String,
        /// 所有 Item 的類型；省略時依內容判斷（有帳號、密碼、網址或 OTP 為 login，否則 secure-note）
        #[arg(long = "type")]
        kind: Option<String>,
        /// 替每個 Item 加上標籤
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// 指定欄位對應：欄名=title、tag、skip，或 [類型:]欄位名稱
        #[arg(long = "map")]
        maps: Vec<String>,
        /// 只檢查與預覽，不寫入
        #[arg(long)]
        dry_run: bool,
        /// 即使 Vault 中已有標題、帳號、網址都相同的 Item 也照樣匯入
        #[arg(long)]
        allow_duplicates: bool,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// 列出 Vault
    List,
    /// 建立 Vault
    Create { name: String },
    /// 輪替單一 Vault 的 Vault Key（只有 owner）：重新包裝給目前的成員、重新加密每個 Item，並清除「尚未輪替」的提醒。
    /// 移除成員之後執行，被移除的人手上的舊 Vault Key 就解不開之後的內容。中斷後重跑同一個指令即可接續
    RotateKey {
        #[arg(add = vault_completer())]
        vault: String,
    },
}

#[derive(Subcommand)]
enum ItemCmd {
    /// 列出 Vault 中的 Item
    List {
        #[arg(add = vault_completer())]
        vault: String,
    },
    /// 顯示 Item（機密欄位預設遮蔽）
    Get {
        #[arg(add = vault_completer())]
        vault: String,
        #[arg(add = item_completer())]
        item: String,
        /// 讀取指定的歷史版本
        #[arg(long)]
        version: Option<u64>,
        /// 只輸出這個欄位的值（原始值，供腳本使用）
        #[arg(long)]
        field: Option<String>,
        /// 顯示機密欄位
        #[arg(long)]
        reveal: bool,
    },
    /// 建立 Item
    Create {
        #[arg(add = vault_completer())]
        vault: String,
        #[arg(long)]
        title: String,
        #[arg(long = "type", default_value = "login")]
        kind: String,
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// [類型:]名稱=值；類型為 text、concealed、url、otp。concealed 省略 =值 時以隱藏輸入詢問
        #[arg(long = "field")]
        fields: Vec<String>,
    },
    /// 修改 Item；有人同時修改時會自動合併不重疊的欄位
    Edit {
        #[arg(add = vault_completer())]
        vault: String,
        #[arg(add = item_completer())]
        item: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long = "type")]
        kind: Option<String>,
        /// 指定時取代所有標籤
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// 新增或取代欄位，格式同 create
        #[arg(long = "field")]
        fields: Vec<String>,
        /// 移除欄位
        #[arg(long = "remove")]
        remove: Vec<String>,
    },
    /// 刪除 Item（歷史版本保留）
    Delete {
        #[arg(add = vault_completer())]
        vault: String,
        #[arg(add = item_completer())]
        item: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// 在前景執行 agent（通常由 osv 自動啟動）
    Run {
        #[arg(long, value_hint = ValueHint::FilePath)]
        socket: Option<PathBuf>,
        #[arg(long)]
        idle_secs: Option<u64>,
    },
}

fn main() -> Result<()> {
    // 金鑰與密碼會出現在這個行程的記憶體中：不允許 core dump，也不允許同使用者的行程 ptrace 它。
    // 補全也會解密標題，所以在處理補全請求之前就要做。
    server::harden_process();
    completion::handle();
    let cli = Cli::parse();
    // Rust 預設忽略 SIGPIPE，`osv status | head` 這類管線會讓 println! panic。一般指令恢復預設行為；
    // agent 不能這樣做，否則客戶端中途斷線就會讓它被訊號殺死。
    if !matches!(cli.cmd, Cmd::Agent { .. }) {
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    // 註冊腳本不需要設定檔、伺服器或 agent：設定檔壞掉時也要能產生。
    if let Cmd::Completion { shell } = cli.cmd {
        return completion::write_registration(shell, &mut std::io::stdout());
    }
    let cfg = Config::load(&config::config_file(), cli.address, cli.mount)?;
    let socket = agent::default_socket_path();

    match cli.cmd {
        Cmd::Completion { .. } => unreachable!("handled before loading the config"),
        Cmd::Agent { cmd: AgentCmd::Run { socket: s, idle_secs } } => {
            server::run(server::AgentConfig {
                socket: s.unwrap_or(socket),
                idle: idle_secs.map(Duration::from_secs).unwrap_or(cfg.agent_idle),
            })
        }
        Cmd::Login => {
            token::login(&cfg, &socket)?;
            println!("logged in; the token is kept in the agent's memory only and is dropped when the agent exits or on `osv lock`");
            Ok(())
        }
        Cmd::Logout => {
            println!("{}", if token::logout(&socket)? { "logged out" } else { "no token in the agent" });
            Ok(())
        }
        Cmd::Register { kit_path, recovery_path, password_stdin } => register(&cfg, &socket, &Sheets { kit: &kit_path, recovery: &recovery_path }, password_stdin),
        Cmd::Recover { kit_path, recovery_path, stdin } => recover(&cfg, &socket, &Sheets { kit: &kit_path, recovery: &recovery_path }, stdin),
        Cmd::Rotate { kit_path, recovery_path, resume, password_stdin } => rotate(&cfg, &socket, &Sheets { kit: &kit_path, recovery: &recovery_path }, resume, password_stdin),
        Cmd::Passwd { password_stdin } => passwd(&cfg, &socket, password_stdin),
        Cmd::Unlock { password_stdin, ask_secret_key } => unlock(&cfg, &socket, password_stdin, ask_secret_key),
        Cmd::QuickUnlock { cmd: QuickUnlockCmd::Enable { password_stdin } } => quick_unlock_enable(&cfg, &socket, password_stdin),
        Cmd::QuickUnlock { cmd: QuickUnlockCmd::Disable } => {
            let removed = quick_unlock::remove(&quick_unlock::store(&config::data_dir()), &cfg.profile())?;
            println!("{}", if removed { "Quick Unlock disabled on this device; unlocking asks for the Master Password again" } else { "Quick Unlock was not enabled on this device" });
            Ok(())
        }
        Cmd::Read { reference, no_newline } => {
            let r: Reference = reference.parse()?;
            let s = open_session(&cfg, &socket)?;
            let v = Resolver::new(&s).resolve(&r)?;
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            out.write_all(osv::term::value(&v).as_bytes())?;
            if !no_newline {
                out.write_all(b"\n")?;
            }
            Ok(())
        }
        Cmd::Run { env_files, command } => run_cmd(&cfg, &socket, &env_files, &command),
        Cmd::Import { cmd: ImportCmd::Csv { file, vault, kind, tags, maps, dry_run, allow_duplicates } } => {
            import_csv(&cfg, &socket, &file, &vault, kind.as_deref(), &tags, &maps, dry_run, allow_duplicates)
        }
        Cmd::Vault { cmd } => vault_cmd(&cfg, &socket, cmd),
        Cmd::Member { cmd } => member_cmd(&cfg, &socket, cmd),
        Cmd::Invitations { cmd } => invitations_cmd(&cfg, &socket, cmd),
        Cmd::Account { cmd: AccountCmd::ShareCode } => {
            let sc = open_session(&cfg, &socket)?.share_code()?;
            println!("Share Code:");
            println!("  {}", sc.encode());
            println!("Fingerprint:");
            println!("  {}", crypto::identity::format_fingerprint(&sc.fingerprint()));
            println!();
            println!("Send the Share Code to the owner of the vault. Then read the Fingerprint to them over a different channel");
            println!("(in person or by phone, not through the same server) so they can confirm the Share Code is really yours.");
            Ok(())
        }
        Cmd::Verify { vault } => {
            let s = open_session(&cfg, &socket)?;
            let vaults = match vault {
                Some(v) => vec![s.resolve_vault(&v)?],
                None => s.vaults()?,
            };
            for v in &vaults {
                let (items, versions) = s.verify_vault(v)?;
                println!("{}  {}: {items} item(s), {versions} version(s), all signatures and hash chains valid", v.id, osv::term::safe(&v.meta.name));
            }
            Ok(())
        }
        Cmd::State { cmd: StateCmd::Reset { vault } } => {
            if let Some(v) = &vault
                && !osv::vault::is_id(v)
            {
                bail!("--vault takes a vault ID (a hidden vault cannot be looked up by name)");
            }
            let mut st = seen_state(&cfg)?;
            st.reset(vault.as_deref());
            st.save()?;
            println!("{}", match vault { Some(v) => format!("forgot what was seen about vault {v}"), None => "forgot everything seen so far".to_string() });
            println!("The next read will trust whatever the server returns.");
            Ok(())
        }
        Cmd::Item { cmd } => item_cmd(&cfg, &socket, cmd),
        Cmd::Lock => {
            let c = Client::new(socket);
            if c.is_running() {
                c.stop()?;
                println!("locked");
            } else {
                println!("already locked");
            }
            Ok(())
        }
        Cmd::Status => {
            println!("address: {}\nmount:   {}", cfg.address, cfg.mount);
            match keystore::default_store().get(&cfg.profile()) {
                Ok(Some((_, loc))) => println!("secret key: stored ({loc:?})"),
                Ok(None) => println!("secret key: not stored"),
                Err(e) => println!("secret key: error: {e}"),
            }
            match token::current(&socket) {
                Ok(Some((_, token::Source::Env))) => println!("openbao token: from the environment"),
                Ok(Some((_, token::Source::Agent { expires_in: Some(s) }))) => println!("openbao token: in the agent, expires in {}m", s / 60),
                Ok(Some((_, token::Source::Agent { expires_in: None }))) => println!("openbao token: in the agent"),
                Ok(None) => println!("openbao token: none (run `osv login`)"),
                Err(e) => println!("openbao token: error: {e}"),
            }
            match Client::new(socket.clone()).status() {
                Ok((n, left)) => println!("agent: running, {n} key(s), locks in {left}s of inactivity"),
                Err(_) => println!("agent: not running (locked)"),
            }
            // 輪替過金鑰、等 owner 重新認可的共享 Vault（要已解鎖並登入才查得到；查不到就不顯示）
            if let Ok(s) = open_session(&cfg, &socket)
                && let Ok(waiting) = s.awaiting_approval()
                && !waiting.is_empty()
            {
                println!("waiting for an owner to approve your new keys (`osv member rekey`); read-only until then:");
                for v in waiting {
                    println!("  {}  {}  (owner: {})", v.id, osv::term::safe(&v.meta.name), v.owner());
                }
            }
            Ok(())
        }
    }
}

/// 終端機上以隱藏輸入讀取；標準輸入被導向時（管線、測試）改讀一行。
fn read_secret() -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        Ok(Zeroizing::new(rpassword::read_password()?))
    } else {
        read_line_stdin()
    }
}

fn read_line_stdin() -> Result<Zeroizing<String>> {
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string()))
}

fn prompt_password(prompt: &str, from_stdin: bool) -> Result<Zeroizing<String>> {
    if from_stdin {
        return read_line_stdin();
    }
    eprint!("{prompt}");
    read_secret()
}

fn warn_if_file(loc: Location) {
    if loc == Location::File {
        eprintln!("warning: no OS keyring available; the Secret Key was saved to a file (mode 0600) instead");
    }
}

/// Emergency Kit 與 Recovery Code 各一個檔案。兩者必須先寫好，伺服器才會被要求接受變更。
struct Sheets<'a> {
    kit: &'a std::path::Path,
    recovery: &'a std::path::Path,
}

impl Sheets<'_> {
    fn write(&self, cfg: &Config, secs: u64, reg: &account::Registration) -> Result<()> {
        if self.kit == self.recovery {
            bail!("--kit-path and --recovery-path must be different files: the Recovery Code must not share a sheet with the Secret Key");
        }
        let date = kit::utc_date(secs);
        kit::write(self.kit, &kit::render(&cfg.address, &cfg.mount, &date, &reg.secret_key))?;
        if let Err(e) = kit::write(self.recovery, &kit::render_recovery(&cfg.address, &cfg.mount, &date, &reg.recovery_code)) {
            let _ = std::fs::remove_file(self.kit);
            return Err(e);
        }
        Ok(())
    }

    fn remove(&self) {
        let _ = std::fs::remove_file(self.kit);
        let _ = std::fs::remove_file(self.recovery);
    }
}

/// 無法確定伺服器有沒有接受時，保留檔案並說清楚怎麼判斷。
fn unknown_outcome(e: anyhow::Error, sheets: &Sheets, what: &str) -> anyhow::Error {
    e.context(format!(
        "{what}: the connection failed and OSV cannot tell whether the server accepted the change. \
         The new credentials may already be live, so the sheets were KEPT: {} and {}. \
         When the server is reachable again, try `osv unlock` with the credentials in those sheets; \
         if that fails, your previous credentials still work and you can delete the sheets.",
        sheets.kit.display(),
        sheets.recovery.display()
    ))
}

fn seen_state(cfg: &Config) -> Result<SeenState> {
    SeenState::load(seen::path_for(&config::data_dir(), &cfg.profile()))
}

fn open_session(cfg: &Config, socket: &std::path::Path) -> Result<Session> {
    Session::open(&cfg.address, &cfg.mount, socket, seen_state(cfg)?)
}

/// 記下剛寫入或讀到的 Account 版本；之後伺服器回報較舊的版本就會被發現。
fn remember_account(cfg: &Config, version: u64, e: &account::AccountEnvelope) -> Result<()> {
    let hash = crypto::sign::sha256(&account::message(e, version)?);
    let mut st = seen_state(cfg)?;
    st.observe_account(version, &hash)?;
    st.save()
}

fn register(cfg: &Config, socket: &std::path::Path, sheets: &Sheets, password_stdin: bool) -> Result<()> {
    let api = Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string());
    if api.get_account()?.is_some() {
        bail!("this identity already has an Account on {}; use `osv unlock`", cfg.address);
    }

    let pw = prompt_password("Master Password: ", password_stdin)?;
    account::check_password(&pw)?;
    if !password_stdin {
        let again = prompt_password("Repeat Master Password: ", false)?;
        if *pw != *again {
            bail!("passwords do not match");
        }
    }

    let reg = account::register(&pw, KdfParams::default())?;
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    sheets.write(cfg, secs, &reg)?;

    // 先寫 Emergency Kit 再上傳：上傳成功後才失去重來的機會，所以保管用的檔案必須先存在。
    match api.put_account_settled(&reg.envelope, None) {
        Settled::Accepted => {}
        Settled::NotApplied(e) => {
            sheets.remove();
            return Err(e.context("registration failed; no Account was created"));
        }
        Settled::Unknown(e) => return Err(unknown_outcome(e, sheets, "registration")),
    }
    let loc = keystore::default_store().set(&cfg.profile(), &reg.secret_key).context("Account created, but the Secret Key could not be stored locally; it is in the Emergency Kit")?;
    remember_account(cfg, 1, &reg.envelope)?;

    println!("Account created on {} ({}/).", cfg.address, cfg.mount);
    println!("Emergency Kit (Secret Key) written to {}", sheets.kit.display());
    println!("Recovery Code written to {}", sheets.recovery.display());
    println!("Print both or move them offline, then delete the files. Keep them in DIFFERENT places: anyone holding the Recovery Code can unlock your account without your Master Password.");
    warn_if_file(loc);
    Ok(())
}

fn rotate(cfg: &Config, socket: &std::path::Path, sheets: &Sheets, resume: bool, from_stdin: bool) -> Result<()> {
    let api = Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string());
    let Some(stored) = api.get_account()? else {
        bail!("no Account on {}; run `osv register` first", cfg.address);
    };
    let store = keystore::default_store();
    let pw = prompt_password("Master Password: ", from_stdin)?;
    let secret_key = match store.get(&cfg.profile())? {
        Some((k, _)) => k,
        None => prompt_password("Secret Key (not stored on this device): ", from_stdin)?,
    };
    let keys = account::unlock(&stored.envelope, stored.version, &pw, secret_key.trim())?;
    remember_account(cfg, stored.version, &stored.envelope)?;

    // 目前的 Account 狀態：(Envelope, 版本, 金鑰, Secret Key, Recovery Code)
    let (envelope, version, keys, secret_key, recovery_code) = if resume {
        if !keys.rotation_pending() {
            bail!("there is no unfinished rotation to resume");
        }
        let rc = prompt_password("Recovery Code (the new one from the last rotation): ", from_stdin)?;
        (stored.envelope, stored.version, keys, secret_key, rc)
    } else {
        if keys.rotation_pending() {
            bail!("a previous rotation did not finish; run `osv rotate --resume` first");
        }
        let new_keys = keys.rotate()?;
        let reg = account::rotate(&keys, new_keys, &pw, KdfParams::default(), stored.version + 1)?;
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        // 先把新的 Secret Key 與 Recovery Code 寫成檔案，再讓伺服器接受（與復原相同的理由）。
        sheets.write(cfg, secs, &reg)?;
        match api.put_account_settled(&reg.envelope, Some(stored.version)) {
            Settled::Accepted => {}
            Settled::NotApplied(e) => {
                sheets.remove();
                return Err(e.context("rotation failed; nothing was changed"));
            }
            Settled::Unknown(e) => return Err(unknown_outcome(e, sheets, "rotation")),
        }
        // 從這一刻起舊的金鑰、Secret Key 與 Recovery Code 都已失效。
        warn_if_file(store.set(&cfg.profile(), &reg.secret_key).context("the new Secret Key could not be stored locally; it is in the new Emergency Kit")?);
        let client = Client::new(socket.to_path_buf());
        client.ensure_running(&std::env::current_exe()?, cfg.agent_idle)?;
        client.set(session::AGENT_KEY, &reg.keys.to_bundle())?;
        remember_account(cfg, stored.version + 1, &reg.envelope)?;
        println!("New keys are in effect. The old Secret Key and Recovery Code no longer work.");
        println!("New Emergency Kit (Secret Key) written to {}", sheets.kit.display());
        println!("New Recovery Code written to {}", sheets.recovery.display());
        println!("Print both or move them offline, then delete the files, and keep them in different places.");
        let (reg_keys, sk, rc) = (reg.keys, reg.secret_key, reg.recovery_code);
        (reg.envelope, stored.version + 1, reg_keys, Zeroizing::new(sk.to_string()), Zeroizing::new(rc.to_string()))
    };

    // 搬移：每個 Vault 換新的 Vault Key，每個存活的 Item 用它重新加密。
    let session_keys = AccountKeys::from_bundle(&keys.to_bundle())?;
    let moved = Session::with(Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string()), session_keys, seen_state(cfg)?)
        .and_then(|s| {
            let n = s.rotate_all()?;
            let waiting = s.awaiting_approval()?;
            let shared = s.vaults()?.iter().any(|v| v.is_owner() && v.record.members.len() > 1);
            let sc = s.share_code()?;
            Ok((n, waiting.into_iter().map(|v| (v.id, v.meta.name, v.record.signer)).collect::<Vec<_>>(), shared, sc))
        });
    let ((vaults, items), waiting, shared_owner, share_code) = match moved {
        Ok(n) => n,
        Err(e) => return Err(e.context("the keys were rotated, but moving your data did not finish. Nothing is lost: run `osv rotate --resume` to continue")),
    };
    // 別人擁有的共享 Vault：owner 核對我的新指紋並執行 `osv member rekey` 之前，我還需要舊的私鑰才讀得到它。
    if !waiting.is_empty() {
        println!("Your data is moved, except for vaults owned by other people. Their owners must approve your new keys first;");
        println!("until then your old private key is kept (so you can still read them) and you cannot write to them:");
        for (id, name, owner) in &waiting {
            println!("  {id}  {}  (owner: {owner})", osv::term::safe(name));
        }
        println!("Give each owner your new Share Code, and read your new Fingerprint to them in person or by phone:");
        println!("  Share Code:  {}", share_code.encode());
        println!("  Fingerprint: {}", fp(&share_code.fingerprint()));
        println!("They run `osv member rekey <vault> <share-code>`. When they have, run `osv rotate --resume` to finish.");
        return Ok(());
    }

    // 收尾：丟掉舊的加密私鑰。
    let (done, clean) = account::finish_rotation(&envelope, version, &pw, secret_key.trim(), recovery_code.trim())?;
    match api.put_account_settled(&done, Some(version)) {
        Settled::Accepted => {}
        Settled::NotApplied(e) => return Err(e.context("your data was moved, but the final step failed. Run `osv rotate --resume` to finish")),
        Settled::Unknown(e) => return Err(e.context("your data was moved, but the final step's outcome is unknown. Run `osv lock`, `osv unlock`, then `osv rotate --resume` if it reports an unfinished rotation")),
    }
    let client = Client::new(socket.to_path_buf());
    client.ensure_running(&std::env::current_exe()?, cfg.agent_idle)?;
    client.set(session::AGENT_KEY, &clean.to_bundle())?;
    remember_account(cfg, version + 1, &done)?;
    println!("Rotation complete: {vaults} vault(s) moved to new keys, {items} item(s) re-encrypted. Older versions stay readable.");
    if shared_owner {
        println!("You own shared vaults: your members now see your new keys as a change. Read your new Fingerprint to each of them");
        println!("(in person or by phone); they confirm it with `osv invitations accept <vault-id>`:  {}", fp(&share_code.fingerprint()));
    }
    println!("Other devices: run `osv lock`, then `osv unlock --ask-secret-key` with the new Secret Key.");
    Ok(())
}

fn passwd(cfg: &Config, socket: &std::path::Path, from_stdin: bool) -> Result<()> {
    let api = Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string());
    let Some(stored) = api.get_account()? else {
        bail!("no Account on {}; run `osv register` first", cfg.address);
    };
    let store = keystore::default_store();
    let old = prompt_password("Current Master Password: ", from_stdin)?;
    let secret_key = match store.get(&cfg.profile())? {
        Some((k, _)) => k,
        None => prompt_password("Secret Key (not stored on this device): ", from_stdin)?,
    };
    // 先用舊密碼解開：證明你知道它，也取得要重新加密的金鑰。
    let keys = account::unlock(&stored.envelope, stored.version, &old, secret_key.trim())?;
    remember_account(cfg, stored.version, &stored.envelope)?;

    let new = prompt_password("New Master Password: ", from_stdin)?;
    account::check_password(&new)?;
    if !from_stdin {
        let again = prompt_password("Repeat New Master Password: ", false)?;
        if *new != *again {
            bail!("passwords do not match");
        }
    }
    let envelope = account::change_password(&stored.envelope, &keys, secret_key.trim(), &new, KdfParams::default(), stored.version + 1)?;
    match api.put_account_settled(&envelope, Some(stored.version)) {
        Settled::Accepted => {}
        Settled::NotApplied(e) => return Err(e.context("the password was not changed")),
        Settled::Unknown(e) => {
            return Err(e.context("the connection failed and OSV cannot tell whether the password was changed. Try unlocking with the new password first, then the old one"));
        }
    }
    remember_account(cfg, stored.version + 1, &envelope)?;
    println!("Master Password changed. Your Secret Key and Recovery Code are unchanged; other devices only need the new password.");
    Ok(())
}

/// 取得自己的 Account；還沒註冊就說明下一步。
fn fetch_account(cfg: &Config, socket: &std::path::Path) -> Result<osv::api::StoredAccount> {
    let api = Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string());
    match api.get_account()? {
        Some(stored) => Ok(stored),
        None => bail!("no Account on {}; run `osv register` first", cfg.address),
    }
}

fn unlock(cfg: &Config, socket: &std::path::Path, password_stdin: bool, ask_secret_key: bool) -> Result<()> {
    let stored = fetch_account(cfg, socket)?;
    // 腳本（--password-stdin）與重新輸入 Secret Key 時不碰 Quick Unlock：不跳出驗證，也不卡住。
    let quick = if password_stdin || ask_secret_key { None } else { try_quick_unlock(cfg, &stored) };
    let used_quick = quick.is_some();
    let keys = match quick {
        Some(keys) => {
            remember_account(cfg, stored.version, &stored.envelope)?; // 版本倒退（回滾）會在這裡被發現
            keys
        }
        None => unlock_with_password(cfg, &stored, password_stdin, ask_secret_key)?.0,
    };

    let client = Client::new(socket.to_path_buf());
    client.ensure_running(&std::env::current_exe()?, cfg.agent_idle)?;
    client.set(session::AGENT_KEY, &keys.to_bundle())?;
    println!("{}", if used_quick { "unlocked with Quick Unlock" } else { "unlocked" });
    Ok(())
}

/// 以 Master Password 與 Secret Key 解開金鑰，並交出 Account Unlock Key（Quick Unlock 封存用）。
/// 本機沒有 Secret Key（或 `ask_secret_key`）時會詢問；通過回滾檢查之後才存起來。
fn unlock_with_password(cfg: &Config, stored: &osv::api::StoredAccount, password_stdin: bool, ask_secret_key: bool) -> Result<(AccountKeys, account::AccountUnlockKey)> {
    let store = keystore::default_store();
    let (secret_key, known) = match store.get(&cfg.profile())? {
        Some((k, _)) if !ask_secret_key => (k, true),
        _ => (Zeroizing::new(String::new()), false),
    };
    let pw = prompt_password("Master Password: ", password_stdin)?;
    let secret_key = if known {
        secret_key
    } else {
        prompt_password("Secret Key (not stored on this device): ", password_stdin)?
    };

    let e = &stored.envelope;
    if (e.kdf_memory_kib, e.kdf_iterations, e.kdf_parallelism) != (64 * 1024, 3, 4) {
        eprintln!("note: this account uses non-default key-derivation settings ({} MiB, {} iterations, {} lanes); unlocking may take a moment", e.kdf_memory_kib / 1024, e.kdf_iterations, e.kdf_parallelism);
    }
    let unlocked = account::unlock_returning_key(&stored.envelope, stored.version, &pw, secret_key.trim())?;
    remember_account(cfg, stored.version, &stored.envelope)?; // 版本倒退（回滾）會在這裡被發現
    if !known {
        warn_if_file(store.set(&cfg.profile(), secret_key.trim())?);
    }
    Ok(unlocked)
}

/// 有 Sealed Unlock Key 時以硬體驗證取回 Account Unlock Key 並解開金鑰。任何一步不成功都印出原因、回傳 `None`，
/// 呼叫端改問 Master Password。
fn try_quick_unlock(cfg: &Config, stored: &osv::api::StoredAccount) -> Option<AccountKeys> {
    let fallback = |why: &dyn std::fmt::Display| {
        eprintln!("Quick Unlock: {why}; asking for the Master Password instead");
        None
    };
    let data = config::data_dir();
    let file = match quick_unlock::read(&quick_unlock::store(&data), &cfg.profile()) {
        Ok(Some(f)) => f,
        Ok(None) => return None,
        Err(e) => return fallback(&format!("{e:#}")),
    };
    let sealer = match quick_unlock::backend(&data) {
        Ok(s) => s,
        Err(why) => return fallback(&format!("not available on this device ({why})")),
    };
    let contents = match quick_unlock::open(&file, &*sealer, &cfg.profile()) {
        Ok(c) => c,
        Err(e) => return fallback(&e),
    };
    match account::unlock_with_key(&stored.envelope, stored.version, &contents.unlock_key) {
        Ok(keys) => Some(keys),
        Err(e) => fallback(&format!("{e:#}")),
    }
}

fn quick_unlock_enable(cfg: &Config, socket: &std::path::Path, password_stdin: bool) -> Result<()> {
    let data = config::data_dir();
    let sealer = quick_unlock::backend(&data).map_err(|why| anyhow::anyhow!("Quick Unlock is not available on this device: {why}"))?;
    let stored = fetch_account(cfg, socket)?;
    let (_, unlock_key) = unlock_with_password(cfg, &stored, password_stdin, false)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let contents = quick_unlock::Contents { profile: cfg.profile(), master_password_at: now, unlock_key };
    quick_unlock::save(&quick_unlock::store(&data), &*sealer, &contents)?;
    println!("Quick Unlock enabled on this device with {}. `osv unlock` now asks for that instead of the Master Password.", sealer.description());
    Ok(())
}

fn vault_cmd(cfg: &Config, socket: &std::path::Path, cmd: VaultCmd) -> Result<()> {
    let s = open_session(cfg, socket)?;
    match cmd {
        VaultCmd::List => {
            let (vaults, pending) = s.scan()?;
            for v in vaults {
                let role = if v.is_owner() { String::new() } else { format!("  [{}]", v.role) };
                let pending = if v.record.rotation_pending { "  (vault key rotation pending)" } else { "" };
                println!("{}  {}{role}{pending}", v.id, osv::term::safe(&v.meta.name));
            }
            if !pending.is_empty() {
                eprintln!("{} pending invitation(s); run `osv invitations`", pending.len());
            }
        }
        VaultCmd::Create { name } => println!("{}", s.create_vault(&name)?),
        VaultCmd::RotateKey { vault } => {
            let v = s.resolve_vault(&vault)?;
            let moved = s.rotate_vault_key(&v)?;
            println!("The Vault Key of {:?} was rotated: {moved} item(s) re-encrypted for the current members. Older versions stay readable.", osv::term::safe(&v.meta.name));
        }
    }
    Ok(())
}

/// 讀一個指紋：給了 `--fingerprint` 就用它，否則提示並從標準輸入讀一行。
/// 刻意不是「是／否」：要求使用者輸入對方告訴他的指紋，而不是對螢幕上的指紋按確定。
fn ask_fingerprint(given: Option<String>, prompt: &str) -> Result<String> {
    match given {
        Some(f) => Ok(f),
        None => {
            eprint!("{prompt}");
            Ok(read_line_stdin()?.to_string())
        }
    }
}

/// 有成員被移除、還沒輪替 Vault Key：每次寫入都提醒，但不阻擋。
fn remind_rotation(v: &osv::session::VaultInfo) {
    if v.record.rotation_pending {
        eprintln!("note: a member was removed from this vault and its key has not been rotated yet; the removed person can still decrypt what you write now.");
        if v.is_owner() {
            eprintln!("      Run `osv vault rotate-key {}`.", v.id);
        } else {
            eprintln!("      Ask the owner to run `osv vault rotate-key {}`.", v.id);
        }
    }
}

fn fp(f: &[u8; 20]) -> String {
    crypto::identity::format_fingerprint(f)
}

fn member_cmd(cfg: &Config, socket: &std::path::Path, cmd: MemberCmd) -> Result<()> {
    let s = open_session(cfg, socket)?;
    match cmd {
        MemberCmd::Add { vault, share_code, role, fingerprint } => {
            let v = s.resolve_vault(&vault)?;
            let sc = crypto::identity::ShareCode::parse(&share_code).context("that is not a valid Share Code (was it copied completely?)")?;
            println!("Inviting {} as {role} to {:?}.", sc.entity, osv::term::safe(&v.meta.name));
            println!("Ask them to read their Fingerprint to you in person or by phone (they get it from `osv account share-code`), not through this server.");
            let typed = ask_fingerprint(fingerprint, "Fingerprint they told you: ")?;
            let version = s.add_member(&v, &share_code, &typed, &role)?;
            println!("Added {} as {role}; the vault is now at version {version}.", sc.entity);
            println!("Tell them to run `osv invitations`. They will be asked to check YOUR fingerprint: {}", fp(&s.share_code()?.fingerprint()));
        }
        MemberCmd::Rekey { vault, share_code, fingerprint } => {
            let v = s.resolve_vault(&vault)?;
            let sc = crypto::identity::ShareCode::parse(&share_code).context("that is not a valid Share Code (was it copied completely?)")?;
            println!("{} says they rotated their keys. Their new keys are NOT the ones you verified before:", sc.entity);
            match s.pinned_fingerprint(&sc.entity) {
                Some(old) => println!("  you verified:  {}", fp(&old)),
                None => println!("  (you have not verified this person on this device before)"),
            }
            println!("Ask them to read their NEW fingerprint to you in person or by phone, not through this server.");
            let typed = ask_fingerprint(fingerprint, "Their new fingerprint: ")?;
            let version = s.rekey_member(&v, &share_code, &typed)?;
            println!("Approved {}'s new keys for {:?}; the vault is now at version {version}.", sc.entity, osv::term::safe(&v.meta.name));
        }
        MemberCmd::Remove { vault, entity } => {
            let v = s.resolve_vault(&vault)?;
            let version = s.remove_member(&v, &entity)?;
            println!("Removed {entity}; the vault is now at version {version}. They can no longer read it.");
            println!("They still hold the old Vault Key, so anything they could already see is still theirs, and a malicious server could help them forge new-looking versions.");
            println!("Run `osv vault rotate-key {}` to cut them off from everything written from now on.", v.id);
        }
        MemberCmd::List { vault } => {
            let v = s.resolve_vault(&vault)?;
            for m in s.members(&v) {
                println!("{}  {:<6}  {}{}", m.entity, m.role, fp(&m.fingerprint), if m.is_me { "  (you)" } else { "" });
            }
        }
    }
    Ok(())
}

fn invitations_cmd(cfg: &Config, socket: &std::path::Path, cmd: Option<InvitationsCmd>) -> Result<()> {
    let s = open_session(cfg, socket)?;
    match cmd {
        None => {
            let list = s.invitations()?;
            if list.is_empty() {
                println!("no pending invitations");
            }
            for i in &list {
                println!("{}  invited as {}  by {}", i.vault_id, i.role, i.owner);
                println!("    owner's Fingerprint: {}", fp(&i.fingerprint()));
                if let Some(old) = &i.previously_pinned {
                    println!("    WARNING: you verified this owner before, but their keys are different now (you had verified {}).", fp(&crypto::identity::fingerprint(&old.public_key, &old.signing_public_key)));
                    println!("    This could be the owner rotating their keys, or someone impersonating them. Verify again before accepting.");
                }
                println!("    Check it with the owner in person or by phone, then: osv invitations accept {}", i.vault_id);
            }
        }
        Some(InvitationsCmd::Accept { vault_id, fingerprint }) => {
            let inv = s.invitations()?.into_iter().find(|i| i.vault_id == vault_id).with_context(|| format!("no pending invitation for vault {vault_id}"))?;
            println!("Vault {} owned by {}, you were invited as {}.", inv.vault_id, inv.owner, inv.role);
            if inv.previously_pinned.is_some() {
                println!("WARNING: this owner's keys changed since you last verified them. Only continue if they confirm it.");
            }
            println!("Ask the owner to read their Fingerprint to you (`osv member list`, or `osv account share-code` on their side), not through this server.");
            let typed = ask_fingerprint(fingerprint, "Owner's Fingerprint: ")?;
            let v = s.accept_invitation(&vault_id, &typed)?;
            println!("Accepted. You are a {} of {:?}.", v.role, osv::term::safe(&v.meta.name));
        }
    }
    Ok(())
}

/// 解析 `[類型:]名稱[=值]`。沒有 `=值` 時只允許 concealed，並以隱藏輸入詢問。
fn parse_field(spec: &str) -> Result<Field> {
    let (head, value) = match spec.split_once('=') {
        Some((h, v)) => (h, Some(v.to_string())),
        None => (spec, None),
    };
    let (kind, label) = match head.split_once(':') {
        Some((k, l)) if matches!(k, "text" | "concealed" | "url" | "otp") => (k.parse::<FieldType>()?, l),
        _ => (FieldType::Text, head),
    };
    let value = match value {
        Some(v) => {
            if kind == FieldType::Concealed {
                eprintln!("warning: a secret given on the command line ends up in your shell history; omit `=value` to be prompted instead");
            }
            v
        }
        None if kind == FieldType::Concealed => {
            eprint!("{label}: ");
            read_secret()?.to_string()
        }
        None => bail!("field {spec:?} needs a value (label=value); only concealed fields can be prompted"),
    };
    Ok(Field { label: label.to_string(), kind, value, section: None })
}

fn item_cmd(cfg: &Config, socket: &std::path::Path, cmd: ItemCmd) -> Result<()> {
    let s = open_session(cfg, socket)?;
    match cmd {
        ItemCmd::List { vault } => {
            let v = s.resolve_vault(&vault)?;
            for i in s.items(&v)? {
                println!("{}  v{:<3} {:<15} {}", i.id, i.version, osv::term::safe(&i.item.kind), osv::term::safe(&i.item.title));
            }
        }
        ItemCmd::Get { vault, item, version, field, reveal } => {
            let v = s.resolve_vault(&vault)?;
            let info = match version {
                None => s.resolve_item(&v, &item)?,
                Some(n) => {
                    let id = s.resolve_item(&v, &item).map(|i| i.id).or_else(|e| if osv::vault::is_id(&item) { Ok(item.clone()) } else { Err(e) })?;
                    s.item_version(&v, &id, n)?.with_context(|| format!("version {n} not found or was a deletion"))?
                }
            };
            if let Some(label) = field {
                let f = info.item.field(&label).with_context(|| format!("no field {label:?}"))?;
                println!("{}", osv::term::value(&f.value));
            } else {
                println!("{}  ({})", osv::term::safe(&info.item.title), osv::term::safe(&info.item.kind));
                println!("id: {}  version: {}", info.id, info.version);
                if !info.item.tags.is_empty() {
                    println!("tags: {}", osv::term::safe(&info.item.tags.join(", ")));
                }
                for f in &info.item.fields {
                    // otpauth:// 內含長期有效的 2FA 種子，與密碼一樣要遮蔽。
                    let secret = matches!(f.kind, FieldType::Concealed | FieldType::Otp);
                    let shown = if secret && !reveal { "********".to_string() } else { f.value.clone() };
                    println!("  {}: {}", osv::term::safe(&f.label), osv::term::safe(&shown));
                }
            }
        }
        ItemCmd::Create { vault, title, kind, tags, fields } => {
            let v = s.resolve_vault(&vault)?;
            remind_rotation(&v);
            let mut it = Item::new(&title, &kind)?;
            it.tags = tags;
            for spec in &fields {
                it.set_field(parse_field(spec)?);
            }
            println!("{}", s.create_item(&v, &it)?);
        }
        ItemCmd::Edit { vault, item, title, kind, tags, fields, remove } => {
            let v = s.resolve_vault(&vault)?;
            remind_rotation(&v);
            let base = s.resolve_item(&v, &item)?;
            let mut it = base.item.clone();
            if let Some(t) = title { it.title = t.trim().to_string(); }
            if let Some(k) = kind { it.kind = k; }
            if !tags.is_empty() { it.tags = tags; }
            for spec in &fields {
                it.set_field(parse_field(spec)?);
            }
            for label in &remove {
                if !it.remove_field(label) {
                    bail!("no field {label:?} to remove");
                }
            }
            it.validate()?;
            if it == base.item {
                println!("nothing to change");
                return Ok(());
            }
            let n = s.update_item(&v, &base.id, &base, it)?;
            println!("saved (version {n})");
        }
        ItemCmd::Delete { vault, item, yes } => {
            if !yes {
                bail!("refusing to delete without --yes");
            }
            let v = s.resolve_vault(&vault)?;
            remind_rotation(&v);
            let info = s.resolve_item(&v, &item)?;
            s.delete_item(&v, &info)?;
            println!("deleted (history is kept on the server as encrypted versions)");
        }
    }
    Ok(())
}

/// 解析環境中的 Secret Reference 後以 exec 取代本行程，讓訊號與結束碼完全交給子行程。
fn run_cmd(cfg: &Config, socket: &std::path::Path, env_files: &[PathBuf], command: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;

    // 環境檔的變數會覆蓋繼承的環境；全部值都會設進子行程，其中的 Secret Reference 另外解析。
    let mut vars: Vec<(String, String)> = vec![];
    let mut from_file: Vec<(String, String)> = vec![];
    for path in env_files {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        from_file.extend(reference::parse_env_file(&text).with_context(|| path.display().to_string())?);
    }
    for (k, v) in std::env::vars_os() {
        if let (Some(k), Some(v)) = (k.to_str(), v.to_str())
            && reference::is_reference(v)
            && !from_file.iter().any(|(n, _)| n == k)
        {
            vars.push((k.to_string(), v.to_string()));
        }
    }
    vars.extend(from_file);

    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..]);
    // 子行程不需要、也不該拿到 OpenBao 的 token。
    cmd.env_remove("OSV_TOKEN").env_remove("BAO_TOKEN");

    let needs_secrets = vars.iter().any(|(_, v)| reference::is_reference(v));
    let session = if needs_secrets { Some(open_session(cfg, socket)?) } else { None };
    let mut resolver = session.as_ref().map(Resolver::new);
    for (name, value) in &vars {
        if reference::is_reference(value) {
            let r: Reference = value.parse().with_context(|| format!("{name}: invalid secret reference"))?;
            let secret = resolver.as_mut().unwrap().resolve(&r).with_context(|| format!("{name}: cannot resolve {value}"))?;
            cmd.env(name, &*secret);
        } else {
            cmd.env(name, value);
        }
    }
    // 任何一個失敗都會在這之前就中止，不會執行指令。exec 不會跑 Drop，所以先把 Seen-state 寫回。
    if let Some(s) = &session {
        s.save_state()?;
    }
    let err = cmd.exec();
    bail!("cannot run {:?}: {err}", command[0])
}

fn recover(cfg: &Config, socket: &std::path::Path, sheets: &Sheets, from_stdin: bool) -> Result<()> {
    let api = Api::new(&cfg.address, &cfg.mount, token::obtain(cfg, socket, true)?.to_string());
    let Some(stored) = api.get_account()? else {
        bail!("no Account on {}; run `osv register` first", cfg.address);
    };

    let code = prompt_password("Recovery Code: ", from_stdin)?;
    // 先在本地驗證 Recovery Code；錯誤時不會對伺服器做任何寫入。
    let keys = account::unlock_with_recovery(&stored.envelope, stored.version, code.trim())?;
    remember_account(cfg, stored.version, &stored.envelope)?;

    let pw = prompt_password("New Master Password: ", from_stdin)?;
    account::check_password(&pw)?;
    if !from_stdin {
        let again = prompt_password("Repeat New Master Password: ", false)?;
        if *pw != *again {
            bail!("passwords do not match");
        }
    }

    let reg = account::rekey(keys, &pw, KdfParams::default(), stored.version + 1)?;
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    sheets.write(cfg, secs, &reg)?;

    // 與註冊相同：新的 Secret Key 與 Recovery Code 必須在伺服器接受變更之前就已寫入 Emergency Kit。
    match api.put_account_settled(&reg.envelope, Some(stored.version)) {
        Settled::Accepted => {}
        Settled::NotApplied(e) => {
            sheets.remove();
            return Err(e.context("recovery failed; nothing was changed"));
        }
        Settled::Unknown(e) => return Err(unknown_outcome(e, sheets, "recovery")),
    }
    let loc = keystore::default_store()
        .set(&cfg.profile(), &reg.secret_key)
        .context("Account recovered, but the new Secret Key could not be stored locally; it is in the new Emergency Kit")?;

    let client = Client::new(socket.to_path_buf());
    client.ensure_running(&std::env::current_exe()?, cfg.agent_idle)?;
    client.set(session::AGENT_KEY, &reg.keys.to_bundle())?;
    remember_account(cfg, stored.version + 1, &reg.envelope)?;

    println!("Account recovered. Your Master Password, Secret Key and Recovery Code were all replaced; the old ones no longer work.");
    println!("New Emergency Kit (Secret Key) written to {}", sheets.kit.display());
    println!("New Recovery Code written to {}", sheets.recovery.display());
    println!("Print both or move them offline, then delete the files, and keep them in different places. Update the Secret Key on your other devices.");
    warn_if_file(loc);
    println!("unlocked");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn import_csv(cfg: &Config, socket: &std::path::Path, file: &std::path::Path, vault: &str, kind: Option<&str>, tags: &[String], maps: &[String], dry_run: bool, allow_duplicates: bool) -> Result<()> {
    use osv::import;
    use std::os::unix::fs::PermissionsExt;

    let mut overrides = vec![];
    for m in maps {
        let (col, target) = m.split_once('=').with_context(|| format!("--map {m:?}: expected COLUMN=TARGET"))?;
        overrides.push((col.to_string(), import::parse_target(target)?));
    }
    let meta = std::fs::metadata(file).with_context(|| format!("cannot read {}", file.display()))?;
    if meta.len() > import::MAX_BYTES as u64 {
        bail!("file is larger than {} MiB", import::MAX_BYTES >> 20);
    }
    if meta.permissions().mode() & 0o077 != 0 {
        eprintln!("warning: {} is readable by other users; it contains your passwords in plain text", file.display());
    }
    let data = std::fs::read(file)?;
    // 全部先在本地解析與驗證，任何一列有問題都不會寫入任何東西。
    let parsed = import::parse(&data, &overrides, tags, kind).with_context(|| format!("{}", file.display()))?;
    drop(data);

    let s = open_session(cfg, socket)?;
    let v = s.resolve_vault(vault)?;
    remind_rotation(&v);
    let existing: std::collections::HashSet<_> = if allow_duplicates { Default::default() } else { s.items(&v)?.iter().map(|i| import::dup_key(&i.item)).collect() };
    let (todo, dups): (Vec<_>, Vec<_>) = parsed.rows.iter().partition(|r| !existing.contains(&import::dup_key(&r.item)));

    if !parsed.skipped_columns.is_empty() {
        println!("skipped columns (no matching field; use --map to import them): {}", parsed.skipped_columns.join(", "));
    }
    println!("{} item(s) to import, {} duplicate(s) skipped, {} blank row(s) ignored", todo.len(), dups.len(), parsed.blank_rows);
    if dry_run {
        for r in todo.iter().take(10) {
            println!("  line {:<5} {:<15} {}", r.line, r.item.kind, r.item.title);
        }
        if todo.len() > 10 {
            println!("  ... and {} more", todo.len() - 10);
        }
        println!("dry run: nothing was written");
        return Ok(());
    }

    let mut done = 0;
    for r in &todo {
        if let Err(e) = s.create_item(&v, &r.item) {
            bail!("stopped at line {} after importing {done} of {} item(s): {e:#}\nRun the same command again to continue; items already imported are skipped.", r.line, todo.len());
        }
        done += 1;
        if done % 50 == 0 {
            eprintln!("  {done}/{}", todo.len());
        }
    }
    println!("imported {done} item(s) into {:?}", v.meta.name);
    println!("{} still holds your passwords in plain text; delete it securely once you have checked the import.", file.display());
    Ok(())
}

use completion::{item_completer, reference_completer, vault_completer};

/// Tab 補全：子指令與選項由 clap 依指令定義回答；Vault、Item 與 Secret Reference 向 agent 與 OpenBao 查詢。
mod completion {
    use super::*;
    use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
    use std::{ffi::{OsStr, OsString}, sync::mpsc};

    /// 補全最多等這麼久。伺服器很慢或連不上時，寧可沒有候選，也不要卡住 shell。
    const DEADLINE: Duration = Duration::from_secs(5);

    pub fn write_registration(shell: clap_complete::Shell, out: &mut dyn std::io::Write) -> Result<()> {
        let name = shell.to_string();
        let shells = clap_complete::env::Shells::builtins();
        let sh = shells.completer(&name).with_context(|| format!("no completion support for {name}"))?;
        // 回呼用目前這個執行檔的絕對路徑：`./osv` 或不在 PATH 裡的時候也能用。
        let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "osv".into());
        let mut script = Vec::new();
        sh.write_registration("COMPLETE", "osv", "osv", &exe, &mut script)?;
        let mut script = String::from_utf8(script).context("registration script is not UTF-8")?;
        if shell == clap_complete::Shell::Bash {
            // 多傳游標所在那個字的原樣：clap 的腳本只傳 `$2`，看不到開頭的引號，也看不到剛打的冒號。
            let anchor = "        COMPLETE=\"bash\" \\\n";
            if !script.contains(anchor) {
                bail!("unexpected bash registration script from clap_complete; cannot add {}", osv::complete::bash::RAW_WORD_ENV);
            }
            script = script.replacen(anchor, &format!("        {}=\"${{COMP_WORDS[COMP_CWORD]}}\" \\\n{anchor}", osv::complete::bash::RAW_WORD_ENV), 1);
        }
        out.write_all(script.as_bytes())?;
        Ok(())
    }

    /// 這次補全請求的指令列：`osv` 之後的每個字、游標在第幾個字，以及 bash 才需要的修正。
    struct Request {
        words: Vec<OsString>,
        index: usize,
        bash: Option<osv::complete::bash::Fix>,
    }
    static REQUEST: std::sync::OnceLock<Request> = std::sync::OnceLock::new();

    /// shell 按 Tab 時以 `COMPLETE=<shell> osv -- <指令列>` 呼叫我們：回答候選值後直接結束；
    /// 不是補全請求就返回，照一般指令執行。
    pub fn handle() {
        let Some(shell) = std::env::var_os("COMPLETE").filter(|v| !v.is_empty() && v != "0") else { return };
        let mut args: Vec<OsString> = std::env::args_os().collect();
        let Some(dash) = args.iter().position(|a| a == "--") else { return };
        let words: Vec<String> = args[dash + 1..].iter().map(|a| a.to_string_lossy().into_owned()).collect();
        // bash、zsh、elvish 告訴我們游標在第幾個字；fish、PowerShell 只傳到游標為止。
        let mut index = std::env::var("_CLAP_COMPLETE_INDEX").ok().and_then(|s| s.parse().ok()).unwrap_or(words.len().saturating_sub(1));
        let mut bash = None;
        if shell == "bash" {
            // bash 在 `:` 斷字，`op://v/i` 會變成 `op`、`:`、`//v/i` 三個字；接回去，clap 才知道在補哪個參數。
            let raw = std::env::var(osv::complete::bash::RAW_WORD_ENV).ok();
            let (joined, i, fix) = osv::complete::bash::prepare(&words, index, raw.as_deref());
            if joined != words {
                args.truncate(dash + 1);
                args.extend(joined.into_iter().map(OsString::from));
            }
            if i != index {
                index = i;
                // SAFETY: 還在初始化階段，沒有其他執行緒。
                unsafe { std::env::set_var("_CLAP_COMPLETE_INDEX", index.to_string()) };
            }
            bash = Some(fix);
        }
        let words = args[dash + 1..].to_vec();
        let _ = REQUEST.set(Request { words, index, bash });
        let cwd = std::env::current_dir().ok();
        match clap_complete::CompleteEnv::with_factory(Cli::command).try_complete(args, cwd.as_deref()) {
            Ok(true) => std::process::exit(0),
            Ok(false) => {}
            Err(e) => e.exit(),
        }
    }

    /// 解析游標之前的部分，找出最深一層子指令的參數（例如 `item get` 的 vault）以及位址、Mount。
    fn context() -> Option<clap::ArgMatches> {
        let r = REQUEST.get()?;
        let before = &r.words[..r.index.min(r.words.len())];
        let mut m = Cli::command().ignore_errors(true).try_get_matches_from(before).ok()?;
        while let Some((_, sub)) = m.subcommand() {
            m = sub.clone();
        }
        Some(m)
    }

    fn arg(m: &clap::ArgMatches, id: &str) -> Option<String> {
        m.try_get_one::<String>(id).ok().flatten().cloned()
    }

    /// 在另一條執行緒裡開 Session 並產生候選值，超過 [`DEADLINE`] 就放棄。
    /// 不啟動 agent、不提示輸入、不寫回 Seen-state；鎖定、沒登入或出錯時就是沒有候選。
    fn ask(current: &OsStr, f: fn(&Session, &clap::ArgMatches, &str) -> Result<Vec<osv::complete::Candidate>>) -> Vec<CompletionCandidate> {
        let Some(current) = current.to_str() else { return vec![] };
        let bash = REQUEST.get().and_then(|r| r.bash.clone());
        // bash 把使用者打的原樣（含反斜線跳脫）交給我們；比對前先還原成真正的名稱。
        let current = match &bash {
            Some(fix) => fix.typed(current),
            None => current.to_owned(),
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let run = || -> Result<Vec<osv::complete::Candidate>> {
                let m = context().context("cannot parse the command line")?;
                let cfg = Config::load(&config::config_file(), arg(&m, "address"), arg(&m, "mount"))?;
                let session = open_session(&cfg, &agent::default_socket_path())?;
                f(&session, &m, &current)
            };
            let _ = tx.send(run().unwrap_or_default());
        });
        rx.recv_timeout(DEADLINE)
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                let value = match &bash {
                    Some(fix) => fix.output(&c.value),
                    None => c.value,
                };
                CompletionCandidate::new(value).help(c.help.map(Into::into))
            })
            .collect()
    }

    pub fn vault_completer() -> ArgValueCompleter {
        ArgValueCompleter::new(|current: &OsStr| ask(current, |s, _, cur| osv::complete::vaults(s, cur)))
    }

    pub fn item_completer() -> ArgValueCompleter {
        ArgValueCompleter::new(|current: &OsStr| {
            ask(current, |s, m, cur| match arg(m, "vault") {
                Some(v) => osv::complete::items(s, &v, cur),
                None => Ok(vec![]),
            })
        })
    }

    pub fn reference_completer() -> ArgValueCompleter {
        ArgValueCompleter::new(|current: &OsStr| ask(current, |s, _, cur| osv::complete::reference(s, cur)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_shell_gets_a_registration_script() {
        use clap::ValueEnum;
        for shell in clap_complete::Shell::value_variants() {
            let mut out = Vec::new();
            completion::write_registration(*shell, &mut out).unwrap();
            let script = String::from_utf8(out).unwrap();
            assert!(script.contains("COMPLETE"), "{shell} script does not call back into osv");
            if *shell == clap_complete::Shell::Bash {
                assert!(script.contains(osv::complete::bash::RAW_WORD_ENV), "bash script lost the raw-word variable");
            }
        }
    }

    #[test]
    fn completion_takes_a_shell_name() {
        let cli = Cli::try_parse_from(["osv", "completion", "fish"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Completion { shell: clap_complete::Shell::Fish }));
    }
}
