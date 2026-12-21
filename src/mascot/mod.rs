//! 管狐は別プロセスで描画する。窓を閉じても診断は続き、親が消えたら EOF で窓も閉じる。
use crate::process;
use std::io::Write;
use std::process::{ChildStdin, Stdio};

const FOX: &str = include_str!("fox.json");

pub struct Window(ChildStdin);

pub fn show(enabled: bool, watch: &str) -> Option<Window> {
    if !enabled {
        return None;
    }
    #[cfg(unix)]
    let mut command = {
        if std::env::var("DISPLAY").unwrap_or_default().is_empty() {
            return None;
        }
        let mut command = process::command("python3");
        command.args(["-I", "-c", include_str!("window.py")]);
        command
    };
    #[cfg(windows)]
    let mut command = {
        let mut command = process::command("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-Command",
            include_str!("window.ps1"),
        ]);
        command
    };
    let mut child = command
        .env("KUDA_WATCH", watch)
        .env("KUDA_FOX", FOX)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .inspect_err(|err| log::warn!("cannot start diagnosis window: {err}"))
        .ok()?;
    let input = child.stdin.take()?;
    // 先に閉じられた窓を回収する。診断終了時には描画や自動クローズを待たない。
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(status) = child.wait()
                && !status.success()
            {
                log::warn!("diagnosis window exited with {status}");
            }
        })
        .ok()?;
    Some(Window(input))
}

impl Window {
    pub fn finish(mut self, success: bool) {
        // 手動で閉じた場合の BrokenPipe は無視する。
        let _ = self.0.write_all(if success { b"1" } else { b"0" });
    }
}
