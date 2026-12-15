//! 実行中の調査（`kuda diagnose`）の記録。
//!
//! 調査プロセスは detach されるので、check からは親子関係でたどれない。
//! そこで調査の間だけ、状態ディレクトリに (PID, 起動時刻) を置き、
//! プロセスの監視が kuda 自身の仲間として除外できるようにする。

use crate::known_set;
use crate::os::Os;
use crate::paths::Paths;
use crate::probe::{self, ProcessInfo};
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::time::Duration;

const PREFIX: &str = "investigating-";

/// 記録を、Drop で消す。異常終了で残っても、`running` が生きていないものとして無視する
pub struct Registration(PathBuf);

impl Drop for Registration {
    fn drop(&mut self) {
        // 消せなくても出来ることがない。残っても `running` が無視し、古くなれば消す
        let _ = std::fs::remove_file(&self.0);
    }
}

/// 自プロセスを調査プロセスとして記録する。
/// `processes` は今の列挙結果で、自分の起動時刻を引くのに使う。引けなければ記録しない
pub fn register(
    paths: &Paths,
    watch: &str,
    processes: &[ProcessInfo],
) -> Result<Option<Registration>> {
    let Some((pid, started)) = known_set::own_root(processes) else {
        return Ok(None);
    };
    // 同じ watch の調査が重なっても（ロックを取る前の短い間など）、互いの記録を
    // 上書きしたり、Drop で消したりしないよう、PID ごとに分ける
    let path = paths.data_dir.join(format!("{PREFIX}{watch}-{pid}"));
    std::fs::write(&path, format!("{pid} {started}"))
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(Some(Registration(path)))
}

/// 生きている調査プロセスの (PID, 起動時刻)。
/// 一致するプロセスがいない記録は、すぐには消さない。check の列挙の直後に始まった調査の
/// 記録も列挙結果には一致しないので、消すと生きている調査を巻き込む。
/// 異常終了した調査の記録は、`STALE_AFTER` を過ぎたら消す（毎回読み直すことになるため）
pub fn running(paths: &Paths, processes: &[ProcessInfo]) -> Vec<(u32, i64)> {
    let Ok(entries) = std::fs::read_dir(&paths.data_dir) else {
        return Vec::new();
    };
    // 記録はどのプロセスでも書けるので、記録の PID が kuda でなければ信じない。
    // 信じると、記録を書くだけで自分のプロセスツリーを監視から隠せる
    let own_path = processes
        .iter()
        .find(|p| p.pid == std::process::id())
        .and_then(|p| p.path.as_deref());
    let mut roots = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(PREFIX) {
            continue;
        }
        let Some(root) = std::fs::read_to_string(entry.path())
            .ok()
            .and_then(|text| parse(&text))
        else {
            // 書き込み途中かもしれないので、新しいものは触らない。古いものは、書き込みの途中で
            // 異常終了した調査の残り
            if is_stale(&entry) {
                let _ = std::fs::remove_file(entry.path());
            }
            continue;
        };
        let alive = processes
            .iter()
            .find(|p| p.pid == root.0 && probe::same_start(root.1, p.started));
        let trusted = alive.is_some_and(|process| is_kuda(own_path, process.path.as_deref()));
        if trusted {
            roots.push(root);
        } else if alive.is_some() && !is_stale(&entry) {
            // 自分のパスが読めないときは確かめられないだけで、偽の記録とは限らない
            let reason = if own_path.is_some() {
                format!("PID {} is not kuda", root.0)
            } else {
                "cannot read the path of this kuda process to verify it".to_string()
            };
            log::warn!(
                "ignoring investigation record {}: {reason}",
                entry.path().display()
            );
        } else if is_stale(&entry) {
            // 消せなくても、次の回にまた試す
            let _ = std::fs::remove_file(entry.path());
        }
    }
    roots
}

/// `path` が、自分と同じディレクトリの kuda か kudaw か。調査は check と同じ実行ファイルで
/// 起動されるが、手で `kuda diagnose` を走らせることもあるので、同じ場所の 2 つを認める。
/// どちらかのパスが分からなければ確かめられないので、認めない
fn is_kuda(own_path: Option<&str>, path: Option<&str>) -> bool {
    let (Some(own), Some(path)) = (own_path, path) else {
        return false;
    };
    let (own, path) = (std::path::Path::new(own), std::path::Path::new(path));
    // 拡張子まで含めて比べる。`kuda.sh` や `kuda.scr` を kuda とみなすと、同じ場所に
    // 置いたそれらのプロセスツリーが監視から消える
    let file = path.file_name().map(|s| s.to_string_lossy());
    match Os::current() {
        // Windows のパスは大文字小文字を区別しない
        Os::Windows => {
            let lower =
                |p: &std::path::Path| p.parent().map(|d| d.to_string_lossy().to_lowercase());
            let file = file.map(|s| s.to_lowercase());
            lower(own) == lower(path) && matches!(file.as_deref(), Some("kuda.exe" | "kudaw.exe"))
        }
        // Linux は区別する。`KUDA` は別のファイル
        Os::Linux => {
            own.parent() == path.parent() && matches!(file.as_deref(), Some("kuda" | "kudaw"))
        }
    }
}

/// 調査は長くても数十分で終わる（バックエンドの制限時間）。それより十分古い記録は、
/// 異常終了した調査の残りとみなす
const STALE_AFTER: Duration = Duration::from_secs(24 * 3600);

fn is_stale(entry: &std::fs::DirEntry) -> bool {
    entry
        .metadata()
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > STALE_AFTER)
}

/// プロセスの監視から除く根: kuda 自身、実行中の調査プロセス、それに自分と同じ場所の
/// kuda / kudaw で動いている他のプロセス（check と並行する `kuda snapshot` など）。
/// 分類とスナップショットで同じ根を使わないと、事件の差分と分類が食い違う
pub fn excluded_roots(paths: &Paths, processes: &[ProcessInfo]) -> Vec<(u32, i64)> {
    let mut roots: Vec<_> = known_set::own_root(processes).into_iter().collect();
    roots.extend(running(paths, processes));
    let own_path = processes
        .iter()
        .find(|p| p.pid == std::process::id())
        .and_then(|p| p.path.as_deref());
    roots.extend(
        processes
            .iter()
            .filter(|p| is_kuda(own_path, p.path.as_deref()))
            .filter_map(|p| Some((p.pid, p.started?))),
    );
    roots.sort_unstable();
    roots.dedup();
    roots
}

fn parse(text: &str) -> Option<(u32, i64)> {
    let (pid, started) = text.trim().split_once(' ')?;
    Some((pid.parse().ok()?, started.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    /// kuda の実行ファイルのパス。Windows では拡張子まで含めて比べるので .exe を付ける
    fn bin(name: &str) -> String {
        let ext = if Os::current() == Os::Windows {
            ".exe"
        } else {
            ""
        };
        format!("/opt/kuda/{name}{ext}")
    }

    /// 記録ファイルは data_dir に置かれるので、そこだけ用意する。
    /// 一時ディレクトリは Paths より長く生かす（返り値を `_dir` に受ける）
    fn paths(name: &str) -> (TempDir, Paths) {
        let dir = TempDir::new(&format!("inv-{name}"));
        let paths = dir.paths();
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        (dir, paths)
    }

    fn me(started: i64) -> ProcessInfo {
        ProcessInfo {
            pid: std::process::id(),
            ppid: None,
            name: "kuda".to_string(),
            path: Some(bin("kuda")),
            user: None,
            started: Some(started),
            started_at: None,
            kernel_thread: false,
            deleted: false,
        }
    }

    #[test]
    fn registration_is_visible_while_alive_and_removed_on_drop() {
        let (_dir, paths) = paths("live");
        let processes = [me(42)];
        let registration = register(&paths, "w", &processes).unwrap().unwrap();
        assert_eq!(running(&paths, &processes), [(std::process::id(), 42)]);
        drop(registration);
        assert!(running(&paths, &processes).is_empty());
    }

    #[test]
    fn stale_records_are_ignored_but_kept() {
        let (_dir, paths) = paths("stale");
        let registration = register(&paths, "w", &[me(42)]).unwrap().unwrap();
        // 同じ PID でも起動時刻が違えば、別のプロセスが PID を再利用している
        assert!(running(&paths, &[me(500)]).is_empty());
        // 消さない。列挙の直後に始まった調査の記録かもしれない
        assert!(registration.0.exists());
        assert_eq!(running(&paths, &[me(42)]).len(), 1);
        assert!(running(&paths, &[me(43)]).is_empty());
        std::mem::forget(registration);
    }

    #[test]
    fn excluded_roots_cover_this_process_and_running_investigations() {
        let (_dir, paths) = paths("excluded");
        let investigator = ProcessInfo {
            pid: 7,
            started: Some(99),
            ..me(0)
        };
        std::fs::write(paths.data_dir.join(format!("{PREFIX}w")), "7 99").unwrap();
        let roots = excluded_roots(&paths, &[me(42), investigator]);
        let mut expected = vec![(std::process::id(), 42), (7, 99)];
        expected.sort_unstable();
        assert_eq!(roots, expected);
    }

    /// 記録の無い kuda のプロセス（並行する `kuda snapshot` など）も根になる。
    /// 別の場所の kuda や、別の名前のプロセスはならない
    #[test]
    fn other_kuda_processes_are_excluded_roots() {
        let (_dir, paths) = paths("siblings");
        let other = |pid, path: &str| ProcessInfo {
            pid,
            started: Some(7),
            path: Some(path.to_string()),
            ..me(0)
        };
        let roots = excluded_roots(
            &paths,
            &[
                me(42),
                other(8, &bin("kuda")),
                other(9, "/tmp/kuda"),
                other(10, "/opt/kuda/tool"),
            ],
        );
        assert!(roots.contains(&(8, 7)), "{roots:?}");
        assert!(
            !roots.iter().any(|&(pid, _)| pid == 9 || pid == 10),
            "{roots:?}"
        );
    }

    /// 異常終了した調査の古い記録は消す。新しいものは、始まったばかりの調査かもしれないので残す
    #[test]
    fn stale_records_of_dead_investigations_are_removed() {
        let (_dir, paths) = paths("crashed");
        let old = paths.data_dir.join(format!("{PREFIX}w-7"));
        let fresh = paths.data_dir.join(format!("{PREFIX}w-8"));
        std::fs::write(&old, "7 99").unwrap();
        std::fs::write(&fresh, "8 99").unwrap();
        let two_days_ago = std::time::SystemTime::now() - Duration::from_secs(2 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(two_days_ago)
            .unwrap();

        assert!(running(&paths, &[me(42)]).is_empty());
        assert!(!old.exists());
        assert!(fresh.exists());
    }

    /// 同じ watch の別の調査（別の PID）の記録は、自分の Drop で消えない
    #[test]
    fn records_are_kept_per_process() {
        let (_dir, paths) = paths("per-pid");
        let other = paths.data_dir.join(format!("{PREFIX}w-7"));
        std::fs::write(&other, "7 99").unwrap();
        let investigator = ProcessInfo {
            pid: 7,
            started: Some(99),
            ..me(0)
        };
        let registration = register(&paths, "w", &[me(42)]).unwrap().unwrap();
        drop(registration);
        assert!(other.exists());
        assert_eq!(running(&paths, &[me(42), investigator]), [(7, 99)]);
    }

    /// 記録は誰でも書けるので、kuda でないプロセスの記録は信じない（監視から隠せてしまう）
    #[test]
    fn records_of_processes_other_than_kuda_are_ignored() {
        let (_dir, paths) = paths("forged");
        std::fs::write(paths.data_dir.join(format!("{PREFIX}w-7")), "7 99").unwrap();
        let process = |path: &str| ProcessInfo {
            pid: 7,
            started: Some(99),
            path: Some(path.to_string()),
            ..me(0)
        };
        let check = |path: &str| running(&paths, &[me(42), process(path)]);
        assert_eq!(check(&bin("kudaw")), [(7, 99)]);
        assert!(check("/tmp/evil").is_empty());
        assert!(check("/tmp/kuda").is_empty());
        // 自分のパスが分からなければ確かめられない
        let mut unknown = me(42);
        unknown.path = None;
        assert!(running(&paths, &[unknown, process(&bin("kuda"))]).is_empty());

        // 古くなれば、生きていても kuda でないプロセスの記録は消す（毎回の警告を止める）
        let record = paths.data_dir.join(format!("{PREFIX}w-7"));
        let two_days_ago = std::time::SystemTime::now() - Duration::from_secs(2 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&record)
            .unwrap()
            .set_modified(two_days_ago)
            .unwrap();
        assert!(check("/tmp/evil").is_empty());
        assert!(!record.exists());
    }

    #[test]
    fn kuda_binaries_are_told_by_directory_and_name() {
        let own = Some(r"C:\Program Files\Kuda\kudaw.exe");
        assert_eq!(
            is_kuda(own, Some(r"c:\program files\kuda\KUDA.EXE")),
            Os::current() == Os::Windows
        );
        assert!(!is_kuda(own, Some(r"C:\Program Files\Kuda\other.exe")));
        // 拡張子が違えば kuda ではない
        assert!(!is_kuda(own, Some(r"C:\Program Files\Kuda\kuda.scr")));
        assert!(!is_kuda(Some(&bin("kuda")), Some("/opt/kuda/kuda.sh")));
        assert!(!is_kuda(own, None));
        assert!(is_kuda(Some(&bin("kuda")), Some(&bin("kudaw"))));
        // Linux では大文字小文字を区別する
        assert_eq!(
            is_kuda(Some(&bin("kuda")), Some(&bin("KUDA"))),
            Os::current() == Os::Windows
        );
    }

    #[test]
    fn nothing_is_recorded_without_a_start_time() {
        let (_dir, paths) = paths("nostart");
        let mut unknown = me(1);
        unknown.started = None;
        assert!(register(&paths, "w", &[unknown]).unwrap().is_none());
    }

    /// 読めない記録は、書き込み途中かもしれないので新しいうちは残し、古くなったら消す
    #[test]
    fn unreadable_records_are_removed_only_when_stale() {
        let (_dir, paths) = paths("garbage");
        let file = paths.data_dir.join(format!("{PREFIX}w"));
        std::fs::write(&file, "12").unwrap();
        assert!(running(&paths, &[me(1)]).is_empty());
        assert!(file.exists());

        let two_days_ago = std::time::SystemTime::now() - Duration::from_secs(2 * 24 * 3600);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(two_days_ago)
            .unwrap();
        assert!(running(&paths, &[me(1)]).is_empty());
        assert!(!file.exists());
    }
}
