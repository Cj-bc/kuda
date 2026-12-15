//! スナップショットの比較。collector ごとの JSON を平坦化して、変更・追加・削除を並べる。

use crate::collector::{self, CollectorResult, KnownGood, Snapshot};
use crate::time::format_time;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// 比較基準の取得時刻。collector ごとに異なりうるので、異なれば範囲で示す
fn baseline_time(last_good: &KnownGood) -> String {
    let times: Vec<i64> = last_good
        .collectors
        .values()
        .map(|entry| entry.taken_at)
        .collect();
    match (times.iter().min(), times.iter().max()) {
        (Some(first), Some(last)) if first == last => format_time(*first),
        (Some(first), Some(last)) => format!(
            "{} 〜 {}（collector ごとに最後に成功した時点）",
            format_time(*first),
            format_time(*last)
        ),
        _ => "?".to_string(),
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "*".to_string(),
        other => other.to_string(),
    }
}

fn identity(item: &Value) -> Option<String> {
    let parts: Vec<String> = collector::identity_keys()
        .filter_map(|key| item.get(key).filter(|v| !v.is_null()).map(scalar))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// 平坦化した 1 つの値。比べるのは元の JSON で、表示の文字列では比べない。
/// 表示では配列を ` → ` でつなぐので、`["/x/a", "/x/b"]` と `["/x/a → /x/b"]` が
/// 同じ文字列になり、表示で比べると変化を見落とす
struct Flat {
    compared: String,
    shown: String,
}

/// JSON をパスと値の組へ平坦化する
fn flatten(path: &str, value: &Value, out: &mut BTreeMap<String, Flat>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if !collector::is_volatile_key(key) {
                    flatten(&format!("{path}.{key}"), value, out);
                }
            }
        }
        Value::Array(items) if items.iter().all(Value::is_object) && !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                let id = identity(item).unwrap_or_else(|| index.to_string());
                flatten(&format!("{path}[{id}]"), item, out);
            }
        }
        // アドレス一覧や traceroute のホップは 1 つの値として並びごと比べる
        Value::Array(items) => {
            let joined: Vec<String> = items.iter().map(scalar).collect();
            let flat = Flat {
                compared: value.to_string(),
                shown: joined.join(" → "),
            };
            out.insert(path.to_string(), flat);
        }
        other => {
            let flat = Flat {
                compared: other.to_string(),
                shown: scalar(other),
            };
            out.insert(path.to_string(), flat);
        }
    }
}

/// 差分の 1 行に載せる文字列。プロセス名やパスは攻撃者が決められるので、改行で見出しや
/// 偽の項目を作られないよう、制御文字と向きを変える書式文字を `\u{..}` の形で見せる。
/// 生の値は current.json と last_known_good.json に残る
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if needs_escape(c) {
                format!("\\u{{{:x}}}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn needs_escape(c: char) -> bool {
    c.is_control() || super::unknown::is_bidi_control(c)
}

/// 識別キーの表示に使わない文字。制御文字などに加え、Markdown の表とインラインコードを
/// 崩す `|` と `` ` `` も逃がす。こうすると、summary.md の表でもコードとしてそのまま置けて、
/// 生の Markdown とレンダリング後の見た目が同じになる（どちらを写しても同じ識別キーになる）
fn identity_needs_escape(c: char) -> bool {
    needs_escape(c) || c == '|' || c == '`'
}

/// 端末や summary.md に出す識別キー。制御文字などを `\u{..}` にするが、出力から元の
/// 識別キーに戻せる（`unescape_identity`）ようにする。そのために、`\u{..}` と読める位置
/// （`u{` か逃がした文字の直前）に続く `\` だけを 2 倍にする。それ以外の `\`（Windows の
/// パスの区切りなど）はそのままなので、普通のパスは見たままの文字列で指定できる
pub fn escape_identity(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut backslashes = 0;
    for (i, &c) in chars.iter().enumerate() {
        if c == '\\' {
            backslashes += 1;
            continue;
        }
        let escaped = identity_needs_escape(c);
        let starts_escape = escaped || (c == 'u' && chars.get(i + 1) == Some(&'{'));
        let run = if starts_escape {
            backslashes * 2
        } else {
            backslashes
        };
        out.extend(std::iter::repeat_n('\\', run));
        backslashes = 0;
        if escaped {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes));
    out
}

/// `escape_identity` の出力を元の識別キーに戻す
pub fn unescape_identity(text: &str) -> anyhow::Result<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while chars.get(i) == Some(&'\\') {
            i += 1;
        }
        let run = i - start;
        let before_escape = chars.get(i) == Some(&'u') && chars.get(i + 1) == Some(&'{');
        if !before_escape {
            out.extend(std::iter::repeat_n('\\', run));
            continue;
        }
        out.extend(std::iter::repeat_n('\\', run / 2));
        if run % 2 == 1 {
            let close = chars[i..]
                .iter()
                .position(|&c| c == '}')
                .map(|offset| i + offset)
                .ok_or_else(|| anyhow::anyhow!("unterminated \\u{{..}} in {text:?}"))?;
            let hex: String = chars[i + 2..close].iter().collect();
            let c = u32::from_str_radix(&hex, 16)
                .ok()
                .and_then(char::from_u32)
                .ok_or_else(|| anyhow::anyhow!("invalid \\u{{{hex}}} in {text:?}"))?;
            out.push(c);
            i = close + 1;
        }
    }
    Ok(out)
}

/// summary.md の表に置く識別キー。インラインコードの中は Markdown の逃がしが効かないので、
/// 生の Markdown でもレンダリング後でも、`kuda baseline accept` に渡せる形のまま見える
pub fn identity_code(text: &str) -> String {
    format!("`{}`", escape_identity(text))
}

/// コードの外に置く値。制御文字を見える形にし、リンクや画像になる記号を逃がす
fn literal(text: &str) -> String {
    super::cell(&printable(text))
}

/// インラインコードにする。中のバッククォートより長い区切りで囲み、途中で閉じさせない
fn code(text: &str) -> String {
    let text = printable(text);
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    // 区切りに接するバッククォートは、空白を挟まないと区切りの一部と読まれる
    if longest > 0 {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}

fn flat_data(name: &str, data: &Value) -> BTreeMap<String, Flat> {
    let mut flat = BTreeMap::new();
    flatten(name, data, &mut flat);
    flat
}

pub(super) fn render_diff(last_good: Option<&KnownGood>, current: &Snapshot) -> String {
    let mut text = "# 正常時との差分\n\n".to_string();
    let Some(last_good) = last_good else {
        text.push_str("比較できる正常時のスナップショットがありません。\n");
        return text;
    };
    let _ = writeln!(
        text,
        "基準: {} / 現在: {}\n",
        baseline_time(last_good),
        format_time(current.taken_at),
    );

    let names: BTreeSet<&String> = last_good
        .collectors
        .keys()
        .chain(current.collectors.keys())
        .collect();

    let (mut changed, mut added, mut removed, mut failed) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for name in names {
        let baseline = last_good.collectors.get(name).map(|entry| &entry.data);
        let now = match current.collectors.get(name) {
            Some(CollectorResult::Ok(data)) => Some(data),
            _ => None,
        };
        let (Some(old), Some(new)) = (baseline, now) else {
            // 片方で取得できていないと全項目が差分に見えるので、1 行にまとめる
            let error = match current.collectors.get(name) {
                Some(CollectorResult::Failed(error)) => error.as_str(),
                None => "現在のスナップショットに含まれていません",
                Some(CollectorResult::Ok(_)) => "正常時に取得に成功したことがありません",
            };
            failed.push(format!("- {}: {}", code(name), literal(error)));
            continue;
        };
        let (old, new) = (flat_data(name, old), flat_data(name, new));
        for (path, value) in &new {
            match old.get(path) {
                None => added.push(format!("- {}: {}", code(path), literal(&value.shown))),
                Some(previous) if previous.compared != value.compared => {
                    // 表示が同じになるときは、違いが見えるよう JSON のまま出す
                    let (before, after) = if previous.shown == value.shown {
                        (&previous.compared, &value.compared)
                    } else {
                        (&previous.shown, &value.shown)
                    };
                    changed.push(format!(
                        "- {}: {} ⇒ {}",
                        code(path),
                        literal(before),
                        literal(after)
                    ));
                }
                Some(_) => {}
            }
        }
        for (path, value) in &old {
            if !new.contains_key(path) {
                removed.push(format!("- {}: {}", code(path), literal(&value.shown)));
            }
        }
    }

    if changed.is_empty() && added.is_empty() && removed.is_empty() && failed.is_empty() {
        text.push_str("差分はありません。\n");
    }
    for (heading, lines) in [
        ("変更", changed),
        ("追加", added),
        ("削除", removed),
        ("比較できなかった項目", failed),
    ] {
        if !lines.is_empty() {
            let _ = writeln!(text, "## {heading}\n\n{}\n", lines.join("\n"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 表示が同じになる配列どうしでも、中身が違えば違うものとして比べる
    #[test]
    fn arrays_are_compared_by_their_items() {
        let split = flat_data("p", &serde_json::json!({ "owners": ["/x/a", "/x/b"] }));
        let joined = flat_data("p", &serde_json::json!({ "owners": ["/x/a → /x/b"] }));
        let (split, joined) = (&split["p.owners"], &joined["p.owners"]);
        assert_eq!(split.shown, joined.shown);
        assert_ne!(split.compared, joined.compared);
        // null と文字列の "*" も、表示は同じだが別のもの
        let null = flat_data("p", &serde_json::json!({ "v": null }));
        let star = flat_data("p", &serde_json::json!({ "v": "*" }));
        assert_ne!(null["p.v"].compared, star["p.v"].compared);
    }

    /// 表示が同じになる変化は、違いが見えるよう JSON のまま出す
    #[test]
    fn changes_with_the_same_display_show_json() {
        let last = known_good(&snapshot(serde_json::json!({ "v": null })));
        let diff = render_diff(Some(&last), &snapshot(serde_json::json!({ "v": "*" })));
        assert!(diff.contains(r#"`routes.v`: null ⇒ "*""#), "{diff}");
    }

    /// 端末に出した識別キーから、元の識別キーに戻せる。普通のパスは変わらない
    #[test]
    fn listed_identities_round_trip() {
        for text in [
            r"c:\windows\system32\svchost.exe",
            "/usr/bin/tool",
            "name:evil\u{1b}[2J\nfake",
            "\t",
            r"a\u{9}",
            r"a\\u{9}",
            "a\\\u{9}",
            "a\\\\\u{202e}b",
            r"tail\",
            r"\u{",
            "u{x}",
            "/tmp/a|b`c`",
        ] {
            let shown = escape_identity(text);
            assert!(!shown.chars().any(identity_needs_escape), "{shown:?}");
            assert_eq!(unescape_identity(&shown).unwrap(), text, "{shown:?}");
        }
        assert_eq!(
            escape_identity(r"c:\windows\system32\svchost.exe"),
            r"c:\windows\system32\svchost.exe"
        );
        // タブと、文字どおり `\u{9}` と書かれた名前は、見た目でも区別できる
        assert_ne!(escape_identity("a\t"), escape_identity(r"a\u{9}"));
        assert!(unescape_identity(r"\u{zz}").is_err());
        assert!(unescape_identity(r"\u{9").is_err());
    }
    use serde_json::json;

    fn snapshot(routes: Value) -> Snapshot {
        serde_json::from_value(json!({ "taken_at": 100, "collectors": {
            "routes": { "ok": true, "data": routes },
        }}))
        .unwrap()
    }

    /// 成功した collector だけを、全部この時刻に取れた比較基準として使う
    fn known_good(snapshot: &Snapshot) -> KnownGood {
        let collectors = snapshot
            .collectors
            .iter()
            .filter_map(|(name, result)| match result {
                CollectorResult::Ok(data) => Some((
                    name.clone(),
                    collector::KnownGoodEntry {
                        taken_at: snapshot.taken_at,
                        data: data.clone(),
                    },
                )),
                CollectorResult::Failed(_) => None,
            })
            .collect();
        KnownGood { collectors }
    }

    fn route(destination: &str, next_hop: &str, metric: u32) -> Value {
        json!({ "destination": destination, "next_hop": next_hop, "metric": metric })
    }

    #[test]
    fn identical_snapshots_have_no_diff() {
        let data = snapshot(json!([route("0.0.0.0/0", "192.168.1.1", 10)]));
        assert!(render_diff(Some(&known_good(&data)), &data).contains("差分はありません"));
    }

    #[test]
    fn inserted_route_does_not_shift_the_others() {
        let old = snapshot(json!([route("10.0.0.0/8", "10.0.0.1", 1)]));
        let new = snapshot(json!([
            route("0.0.0.0/0", "192.168.1.1", 10),
            route("10.0.0.0/8", "10.0.0.1", 1)
        ]));
        let diff = render_diff(Some(&known_good(&old)), &new);
        assert!(diff.contains("## 追加"));
        assert!(!diff.contains("## 変更"));
        assert!(!diff.contains("## 削除"));
    }

    #[test]
    fn changed_value_shows_both_sides() {
        let old = snapshot(json!([route("0.0.0.0/0", "192.168.1.1", 10)]));
        let new = snapshot(json!([route("0.0.0.0/0", "192.168.1.1", 50)]));
        let diff = render_diff(Some(&known_good(&old)), &new);
        assert!(diff.contains("10 ⇒ 50"), "{diff}");
    }

    #[test]
    fn removed_gateway_is_reported() {
        let old = snapshot(json!([route("0.0.0.0/0", "192.168.1.1", 10)]));
        let diff = render_diff(Some(&known_good(&old)), &snapshot(json!([])));
        assert!(diff.contains("## 削除"), "{diff}");
    }

    #[test]
    fn hop_changes_compare_as_a_path_and_ignore_raw_text() {
        let trace = |hops: Value, raw: &str| -> Snapshot {
            serde_json::from_value(json!({ "taken_at": 1, "collectors": {
                "traceroute:x": { "ok": true, "data": { "hops": hops, "raw": raw } },
            }}))
            .unwrap()
        };
        let old = trace(json!(["10.0.0.1", null]), "1 ms");
        assert!(
            render_diff(
                Some(&known_good(&old)),
                &trace(json!(["10.0.0.1", null]), "9 ms")
            )
            .contains("差分はありません")
        );
        let diff = render_diff(
            Some(&known_good(&old)),
            &trace(json!(["10.0.0.2", null]), "1 ms"),
        );
        assert!(diff.contains("10.0.0.1 → * ⇒ 10.0.0.2 → *"), "{diff}");
    }

    #[test]
    fn failed_collector_is_one_line_not_a_mass_removal() {
        let old = snapshot(json!([route("0.0.0.0/0", "192.168.1.1", 10)]));
        let new: Snapshot = serde_json::from_value(json!({ "taken_at": 2, "collectors": {
            "routes": { "ok": false, "error": "ip not found" },
        }}))
        .unwrap();
        let diff = render_diff(Some(&known_good(&old)), &new);
        assert!(diff.contains("ip not found"));
        assert!(!diff.contains("## 削除"));
    }

    #[test]
    fn missing_baseline_snapshot_is_stated() {
        assert!(render_diff(None, &snapshot(json!([]))).contains("ありません"));
    }

    /// プロセスが決められる名前に改行やバッククォートがあっても、見出しや項目を作れない
    #[test]
    fn hostile_names_cannot_forge_lines() {
        let processes = |data: Value| -> Snapshot {
            serde_json::from_value(json!({ "taken_at": 100, "collectors": {
                "processes": { "ok": true, "data": data },
            }}))
            .unwrap()
        };
        let before = processes(json!({}));
        let hostile = "/tmp/x\n## 変更\n- `ok`: \u{202e}fake`";
        let after = processes(json!({ hostile: { "name": "x\r\n# 見出し" } }));
        let diff = render_diff(Some(&known_good(&before)), &after);
        assert!(!diff.lines().any(|l| l.starts_with("# 見出し")), "{diff}");
        assert!(!diff.lines().any(|l| l.starts_with("## 変更")), "{diff}");
        assert!(!diff.contains('\u{202e}'), "{diff}");
        assert!(diff.contains("\\u{a}## 変更"), "{diff}");
        // 項目は 1 行で、パスはバッククォートを含んでも閉じない区切りで囲まれている
        let line = diff.lines().find(|l| l.contains("/tmp/x")).unwrap();
        assert!(line.starts_with("- `` processes./tmp/x"), "{line}");
    }

    /// 値に画像やリンクの記法があっても、文字どおりに見える（開いただけで外部を読まない）
    #[test]
    fn values_cannot_load_images_or_links() {
        let processes = |name: &str| -> Snapshot {
            serde_json::from_value(json!({ "taken_at": 100, "collectors": {
                "processes": { "ok": true, "data": { "/x": { "name": name } } },
            }}))
            .unwrap()
        };
        let diff = render_diff(
            Some(&known_good(&processes("x"))),
            &processes("![a](https://evil.invalid/p.png)"),
        );
        assert!(
            diff.contains(r"x ⇒ \!\[a\](https://evil.invalid/p.png)"),
            "{diff}"
        );
    }

    #[test]
    fn code_spans_outlast_the_backticks_inside() {
        assert_eq!(code("plain"), "`plain`");
        assert_eq!(code("a`b"), "`` a`b ``");
        assert_eq!(code("a``b"), "``` a``b ```");
    }
}
