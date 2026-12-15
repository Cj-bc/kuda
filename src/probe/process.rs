//! kind = "process": 動いているプロセスの列挙。判定や学習はここでは行わない。

use anyhow::Result;

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    /// 正規化前の実行ファイルのパス。保護プロセスなどで取れないときは None
    pub path: Option<String>,
    pub user: Option<String>,
    /// 起動時刻を、OS が持つ単位のまま表したもの。同じプロセスか（PID の再利用でないか）と、
    /// 親が子より先に起動したかを比べるためだけに使う。Linux は起動からの clock tick、
    /// Windows は FILETIME（100ns 単位）。壁時計から作ると、時刻の補正（NTP のステップなど）で
    /// 全プロセスの値がずれ、同じプロセスと分からなくなる。Windows を秒に丸めると、
    /// 同じ 1 秒のうちに再利用された PID を区別できない
    pub started: Option<i64>,
    /// 起動時刻（Unix 秒）。表示のためだけに使い、比べない
    pub started_at: Option<i64>,
    /// Linux のカーネルスレッド（stat の flags に PF_KTHREAD）。Windows では常に false
    pub kernel_thread: bool,
    /// Linux で、実行ファイルが削除済み（置き換えられた古い版など）。`path` からは
    /// ` (deleted)` を除いてある。Windows では常に false
    pub deleted: bool,
}

/// 全プロセスを列挙する。個々のプロセスの詳細が取れなくても列挙は続ける
pub fn enumerate() -> Result<Vec<ProcessInfo>> {
    imp::enumerate()
}

/// 別々の列挙で見た起動時刻（`ProcessInfo::started`）が、同じプロセスのものか。
/// どちらの OS でもカーネルが持つ値そのもので、列挙をまたいでもずれないので、ぴったり比べる
pub fn same_start(recorded: i64, seen: Option<i64>) -> bool {
    seen == Some(recorded)
}

#[cfg(windows)]
mod imp {
    use super::ProcessInfo;
    use anyhow::{Context, Result};
    use std::collections::HashMap;
    use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_FILES, FILETIME, HANDLE};
    use windows::Win32::Security::{
        GetLengthSid, GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows::core::{PCWSTR, PWSTR};

    /// SID（のバイト列）から引いたアカウント名。ドメインのアカウントは問い合わせに時間が
    /// かかりうる（ドメインコントローラに届かないときは秒単位）。1 回の check の中で列挙は
    /// 何度も行われ（分類、collector の前後、証拠の前後）、間が空くと前後の照合が崩れるので、
    /// プロセスの間ずっと覚えておく。アカウント名が実行中に変わることは考えない
    type Accounts = HashMap<Vec<u8>, Option<String>>;

    static ACCOUNTS: std::sync::Mutex<Option<Accounts>> = std::sync::Mutex::new(None);

    /// FILETIME（1601-01-01 からの 100ns 単位）と Unix エポックの差
    const FILETIME_UNIX_OFFSET_SECS: i64 = 11_644_473_600;

    /// 閉じ忘れを防ぐ
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // 閉じられなくても出来ることがない
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub fn enumerate() -> Result<Vec<ProcessInfo>> {
        // スナップショットより後に作られたプロセスは、スナップショットに載ったものではない
        // （後で開いたときに PID が再利用されていた）。比べられるよう、先に時刻を取る
        let taken = now_filetime();
        let snapshot = Handle(
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
                .context("CreateToolhelp32Snapshot failed")?,
        );
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        unsafe { Process32FirstW(snapshot.0, &mut entry) }.context("Process32FirstW failed")?;

        let mut processes = Vec::new();
        // 他のスレッドが引いている途中で panic しても、覚えた名前は使える
        let mut accounts = ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner());
        let accounts = accounts.get_or_insert_with(Accounts::new);
        loop {
            processes.extend(describe(&entry, taken, accounts));
            match unsafe { Process32NextW(snapshot.0, &mut entry) } {
                Ok(()) => {}
                Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
                // 途中までの一覧を返すと、続きにいたプロセスが missing や消えたように見える
                Err(error) => return Err(error).context("Process32NextW failed"),
            }
        }
        Ok(processes)
    }

    /// 今の時刻を FILETIME（1601-01-01 からの 100ns 単位）で
    fn now_filetime() -> Option<i64> {
        let since_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        let ticks = i64::try_from(since_unix.as_nanos() / 100).ok()?;
        ticks.checked_add(FILETIME_UNIX_OFFSET_SECS * 10_000_000)
    }

    /// 1 件のプロセスを詳しく調べる。スナップショットの後に終わって PID が再利用されていたら
    /// None（列挙の途中で終わったプロセスと同じ扱い）
    fn describe(
        entry: &PROCESSENTRY32W,
        taken: Option<i64>,
        accounts: &mut Accounts,
    ) -> Option<ProcessInfo> {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let pid = entry.th32ProcessID;
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        // 開けないプロセス（保護プロセスなど）は path / user / started を諦める
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .ok()
            .map(Handle);
        // 名前と親はスナップショットから、パスなどは後で開いたハンドルから取る。間に PID が
        // 再利用されると 2 つのプロセスが混ざり、名前とパスの食い違いが偽装に見える。
        // 開いたプロセスがスナップショットより後に作られていれば、別のプロセス。
        // 名前とパスの食い違いでは決めない。実行ファイルの名前を変えたプロセスが、
        // それだけで列挙から消えてしまう
        let created = handle.as_ref().and_then(|h| creation_time(h.0));
        if let (Some(created), Some(taken)) = (created, taken)
            && created > taken
        {
            return None;
        }
        let path = handle.as_ref().and_then(|h| image_path(h.0));
        Some(ProcessInfo {
            pid,
            // PID 0（System Idle）は親を持たない
            ppid: (pid != 0).then_some(entry.th32ParentProcessID),
            name,
            path,
            user: handle.as_ref().and_then(|h| user(h.0, accounts)),
            started: created,
            started_at: created.map(|ticks| ticks / 10_000_000 - FILETIME_UNIX_OFFSET_SECS),
            kernel_thread: false,
            deleted: false,
        })
    }

    fn image_path(process: HANDLE) -> Option<String> {
        // 拡張パスは 32767 文字まで。MAX_PATH では足りないことがある
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// プロセスのトークンのユーザーを `DOMAIN\name` で返す。他のユーザーのプロセスでは、
    /// 管理者でないとトークンを開けないことが多い。開けなければ None
    fn user(process: HANDLE, accounts: &mut Accounts) -> Option<String> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        let token = Handle(token);
        let mut needed = 0u32;
        // 1 回目は必要な大きさを知るため。ERROR_INSUFFICIENT_BUFFER で失敗するのが正常
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            return None;
        }
        // TOKEN_USER の中のポインタを正しく読めるよう、u64 で並べて確保する
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }
        .ok()?;
        let sid = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() }.User.Sid;
        let len = unsafe { GetLengthSid(sid) } as usize;
        let key = unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), len) }.to_vec();
        accounts
            .entry(key)
            .or_insert_with(|| account_name(sid))
            .clone()
    }

    fn account_name(sid: PSID) -> Option<String> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut kind = SID_NAME_USE::default();
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                sid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut kind,
            )
        }
        .ok()?;
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
        Some(if domain.is_empty() {
            name
        } else {
            format!(r"{domain}\{name}")
        })
    }

    /// 作成時刻の FILETIME（1601-01-01 からの 100ns 単位）。丸めずに返す
    fn creation_time(process: HANDLE) -> Option<i64> {
        let mut created = FILETIME::default();
        let mut unused = [FILETIME::default(); 3];
        let [exited, kernel, user] = &mut unused;
        unsafe { GetProcessTimes(process, &mut created, exited, kernel, user) }.ok()?;
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        i64::try_from(ticks).ok()
    }
}

/// Linux のパス（任意のバイト列）を文字列にする。パスは識別キーになるので、別のパスが
/// 同じ文字列にならないようにする。置き換え文字で崩すと、UTF-8 でないファイル名どうしが
/// 1 つの識別キーにまとまり、新しい実行ファイルが既知のものとして扱われうる。
/// そこで、UTF-8 として読めないバイトは `\xNN` に、`\` は `\\` にする
#[cfg(any(unix, test))]
fn path_text(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(&chunk.valid().replace('\\', "\\\\"));
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

/// `/proc/<pid>/exe` の読み先から、削除済みの印 ` (deleted)` を分ける。
/// 名前が本当に ` (deleted)` で終わる、削除されていないファイルもありうるので、
/// `literal_is_exe`（読み先をそのままのパスで開くと、動いている実行ファイルと同じものか）が
/// 分かればそれに従い、分からないときだけ印で判断する。
/// リンク数では決められない。別のハードリンクが残っていれば、実行したパスが消えていても
/// リンク数は 0 にならない
#[cfg(any(unix, test))]
fn split_deleted(target: &[u8], literal_is_exe: Option<bool>) -> (String, bool) {
    const MARK: &[u8] = b" (deleted)";
    match target.strip_suffix(MARK) {
        Some(rest) if literal_is_exe != Some(true) => (path_text(rest), true),
        _ => (path_text(target), false),
    }
}

#[cfg(unix)]
mod imp {
    use super::{ProcessInfo, path_text, split_deleted};
    use anyhow::{Context, Result};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    pub fn enumerate() -> Result<Vec<ProcessInfo>> {
        // 表示用の起動時刻にだけ使う。読めなくても比較には困らない
        let boot_time = boot_time();
        let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let users = read_users();

        let mut processes = Vec::new();
        for entry in fs::read_dir("/proc").context("cannot read /proc")? {
            let Ok(entry) = entry else { continue };
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            // 列挙の途中で終わったプロセスは読めない。黙って飛ばす
            if let Some(info) = describe(pid, boot_time, ticks_per_sec, &users) {
                processes.push(info);
            }
        }
        Ok(processes)
    }

    fn describe(
        pid: u32,
        boot_time: Option<i64>,
        ticks_per_sec: u64,
        users: &[(u32, String)],
    ) -> Option<ProcessInfo> {
        let stat = parse_stat_bytes(&fs::read(format!("/proc/{pid}/stat")).ok()?)?;
        // ゾンビ（Z）と終わりかけ（X）は、もう何も実行していない。実行ファイルのリンクも
        // 読めないので、名前だけの識別キーになり、既知のプログラムの子でも未知に見えてしまう
        if stat.exited {
            return None;
        }
        // 他ユーザーのプロセスやカーネルスレッドでは読めない
        let exe = format!("/proc/{pid}/exe");
        let (path, deleted) = match fs::read_link(&exe) {
            Ok(target) => {
                // 読み先のパスが、動いている実行ファイルと同じ inode なら削除されていない。
                // 動いている実行ファイルを調べられなければ、末尾の印だけで判断する
                let literal_is_exe = fs::metadata(&exe).ok().map(|running| {
                    fs::metadata(&target).is_ok_and(|literal| {
                        literal.dev() == running.dev() && literal.ino() == running.ino()
                    })
                });
                let (path, deleted) = split_deleted(target.as_os_str().as_bytes(), literal_is_exe);
                (Some(path), deleted)
            }
            Err(_) => (None, false),
        };
        // 名前の行は UTF-8 とは限らない。Uid の行だけ読めればよいので、崩して読む
        let user = fs::read(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| parse_uid(&String::from_utf8_lossy(&status)))
            .map(|uid| match users.iter().find(|(id, _)| *id == uid) {
                Some((_, name)) => name.clone(),
                None => uid.to_string(),
            });
        // stat を読んだ後に終わって PID が再利用されると、上で読んだ実行ファイルやユーザーは
        // 別のプロセスのものになる。読み終えてから起動時刻を読み直し、変わっていたら捨てる
        // （列挙の途中で終わったプロセスと同じ扱い）
        let again = parse_stat_bytes(&fs::read(format!("/proc/{pid}/stat")).ok()?)?;
        if again.start_ticks != stat.start_ticks || again.exited {
            return None;
        }
        Some(ProcessInfo {
            pid,
            ppid: Some(stat.ppid),
            name: stat.name,
            path,
            user,
            started: i64::try_from(stat.start_ticks).ok(),
            // btime は壁時計から計算されるので、時刻の補正でずれる。表示にしか使わない
            started_at: boot_time.map(|boot| boot + (stat.start_ticks / ticks_per_sec) as i64),
            kernel_thread: stat.kernel_thread,
            deleted,
        })
    }

    struct Stat {
        name: String,
        ppid: u32,
        start_ticks: u64,
        kernel_thread: bool,
        /// state が Z（ゾンビ）か X（終わりかけ）
        exited: bool,
    }

    /// include/linux/sched.h の PF_KTHREAD。PID の名前空間の中でも正しく判定できる
    /// （名前空間の中では kthreadd が PID 2 とは限らず、PID 2 が普通のサービスでありうる）
    const PF_KTHREAD: u64 = 0x0020_0000;

    /// `pid (comm) state ppid ...`。comm は空白や括弧を含みうるので、最後の `)` で区切る。
    /// comm は UTF-8 とは限らない（プロセスが自由に付けられる）。パスが読めないプロセスでは
    /// 名前が識別キーになるので、置き換え文字で崩さず、パスと同じく元に戻せる形にする
    fn parse_stat_bytes(stat: &[u8]) -> Option<Stat> {
        let open = stat.iter().position(|&b| b == b'(')?;
        let close = stat.iter().rposition(|&b| b == b')')?;
        let name = path_text(stat.get(open + 1..close)?);
        let rest = String::from_utf8_lossy(stat.get(close + 1..)?);
        let rest: Vec<&str> = rest.split_whitespace().collect();
        // rest[0] = state, rest[1] = ppid, rest[6] = flags（stat の 9 番目）、
        // rest[19] = starttime（stat の 22 番目）
        let flags: u64 = rest.get(6)?.parse().ok()?;
        Some(Stat {
            name,
            ppid: rest.get(1)?.parse().ok()?,
            start_ticks: rest.get(19)?.parse().ok()?,
            kernel_thread: flags & PF_KTHREAD != 0,
            exited: matches!(*rest.first()?, "Z" | "X" | "x"),
        })
    }

    fn parse_uid(status: &str) -> Option<u32> {
        let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
        line.split_whitespace().next()?.parse().ok()
    }

    fn boot_time() -> Option<i64> {
        fs::read_to_string("/proc/stat")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()
    }

    /// /etc/passwd から uid と名前の対応を読む。読めなければ uid を数字のまま出す
    fn read_users() -> Vec<(u32, String)> {
        let Ok(passwd) = fs::read_to_string("/etc/passwd") else {
            return Vec::new();
        };
        passwd
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                let uid = fields.nth(1)?.parse().ok()?;
                Some((uid, name.to_string()))
            })
            .collect()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn stat_with_spaces_and_parens_in_the_name() {
            let line =
                "42 (a) b (c) S 7 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10 0";
            let stat = parse_stat_bytes(line.as_bytes()).unwrap();
            assert_eq!(stat.name, "a) b (c");
            assert_eq!(stat.ppid, 7);
            assert_eq!(stat.start_ticks, 12345);
            assert!(!stat.kernel_thread);
        }

        #[test]
        fn kernel_threads_are_told_by_their_flags() {
            // kworker の実例。flags 0x4208060 に PF_KTHREAD（0x200000）が立っている
            let line = "88 (kworker/0:1H) I 2 0 0 0 -1 69238880 0 0 0 0 0 0 0 0 0 -20 1 0 77 0 0";
            assert!(parse_stat_bytes(line.as_bytes()).unwrap().kernel_thread);
        }

        #[test]
        fn zombies_are_told_by_their_state() {
            let zombie = "42 (sh) Z 7 42 42 0 -1 4194572 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0";
            assert!(parse_stat_bytes(zombie.as_bytes()).unwrap().exited);
            let sleeping = "42 (sh) S 7 42 42 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0";
            assert!(!parse_stat_bytes(sleeping.as_bytes()).unwrap().exited);
        }

        #[test]
        fn a_name_that_is_not_utf8_keeps_the_process() {
            let line = b"42 (x\xff\xfey) S 7 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10 0";
            let stat = parse_stat_bytes(line).unwrap();
            // 置き換え文字に崩すと、別の名前と同じ識別キー（name:）になる
            assert_eq!(stat.name, r"x\xff\xfey");
            assert_eq!(stat.ppid, 7);
            assert_eq!(stat.start_ticks, 12345);
        }

        #[test]
        fn uid_is_the_real_uid() {
            assert_eq!(
                parse_uid("Name:\tx\nUid:\t1000\t1001\t1000\t1000\n"),
                Some(1000)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec;

    #[test]
    fn lists_itself_with_path_and_start_time() {
        let processes = enumerate().unwrap();
        let me = processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("own pid is listed");
        let exe = std::env::current_exe().unwrap();
        let path = me.path.as_deref().expect("own path is readable");
        // Windows は大文字小文字や 8.3 短縮名が異なりうるので、ファイル名で比べる
        assert_eq!(
            std::path::Path::new(path)
                .file_name()
                .unwrap()
                .to_ascii_lowercase(),
            exe.file_name().unwrap().to_ascii_lowercase()
        );

        let now = chrono::Utc::now().timestamp();
        assert!(me.started.is_some());
        // 環境変数のユーザー名とは比べない。サンドボックスなどでは、トークンのユーザーと
        // 引き継いだ USERNAME が違いうる
        assert!(
            me.user.as_deref().is_some_and(|u| !u.is_empty()),
            "{:?}",
            me.user
        );
        let started = me.started_at.expect("own start time is readable");
        assert!(started <= now + 1 && started > now - 24 * 3600, "{started}");
        assert!(me.ppid.is_some_and(|ppid| ppid != 0));
    }

    #[test]
    fn child_reports_this_process_as_its_parent() {
        #[cfg(windows)]
        let mut command = exec::command("ping");
        #[cfg(windows)]
        command.args(["-n", "10", "127.0.0.1"]);
        #[cfg(unix)]
        let mut command = exec::command("sleep");
        #[cfg(unix)]
        command.arg("10");

        let mut child = command.spawn().unwrap();
        let processes = enumerate().unwrap();
        let _ = child.kill();
        let _ = child.wait();

        let found = processes.iter().find(|p| p.pid == child.id()).unwrap();
        assert_eq!(found.ppid, Some(std::process::id()));
    }

    #[test]
    fn start_times_are_compared_exactly() {
        assert!(same_start(100, Some(100)));
        assert!(!same_start(100, Some(101)));
        assert!(!same_start(100, None));
    }

    /// 2 回の列挙で、同じプロセスの起動時刻は変わらない
    #[test]
    fn start_times_are_stable_across_enumerations() {
        let me = |list: Vec<ProcessInfo>| {
            list.into_iter()
                .find(|p| p.pid == std::process::id())
                .unwrap()
                .started
                .unwrap()
        };
        let first = me(enumerate().unwrap());
        assert!(same_start(first, Some(me(enumerate().unwrap()))));
    }

    #[test]
    fn deleted_is_told_by_whether_the_literal_path_is_the_executable() {
        // 読み先をそのまま開くと別物か無い: 削除済み（別のハードリンクが残っていても）
        assert_eq!(
            split_deleted(b"/usr/bin/x (deleted)", Some(false)),
            ("/usr/bin/x".to_string(), true)
        );
        // そのまま開くと同じ実行ファイル: 名前が本当に ` (deleted)` で終わるだけのファイル
        assert_eq!(
            split_deleted(b"/tmp/x (deleted)", Some(true)),
            ("/tmp/x (deleted)".to_string(), false)
        );
        // 分からなければ印で判断する
        assert_eq!(
            split_deleted(b"/usr/bin/x (deleted)", None),
            ("/usr/bin/x".to_string(), true)
        );
        assert_eq!(
            split_deleted(b"/usr/bin/x", Some(false)),
            ("/usr/bin/x".to_string(), false)
        );
    }

    /// 別のパスは別の文字列になる。UTF-8 のパスで `\` を含まないものは、そのまま
    #[test]
    fn paths_stay_distinct_when_they_are_not_utf8() {
        assert_eq!(path_text(b"/usr/bin/tool"), "/usr/bin/tool");
        assert_eq!(path_text(b"/tmp/a\xff"), r"/tmp/a\xff");
        assert_ne!(path_text(b"/tmp/a\xff"), path_text(b"/tmp/a\xfe"));
        // 文字どおり `\xff` という名前のファイルとも区別する
        assert_eq!(path_text(br"/tmp/a\xff"), r"/tmp/a\\xff");
    }
}
