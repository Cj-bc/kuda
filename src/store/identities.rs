//! プロセスの既知の集合（process_identities）と学習期間の起点。

use super::Store;
use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use std::collections::HashMap;

/// プロセスの識別キーの扱い
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityStatus {
    /// 既知。数えない
    Known,
    /// 未知。まだ報告していない
    Pending,
    /// 事件に載せて報告済み。`kuda baseline accept` まで既知にならず、数えない
    Reported,
}

impl IdentityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Pending => "pending",
            Self::Reported => "reported",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "known" => Ok(Self::Known),
            "pending" => Ok(Self::Pending),
            "reported" => Ok(Self::Reported),
            other => bail!("unknown identity status: {other}"),
        }
    }
}

/// `kuda baseline list` の 1 行
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityRow {
    pub identity: String,
    pub status: IdentityStatus,
    pub first_seen: i64,
    pub last_seen: i64,
    pub seen_count: i64,
}

impl Store {
    /// 学習期間の起点（最初に分類した時刻）。まだ無ければ None
    pub fn learning_started(&self, watch: &str) -> Result<Option<i64>> {
        let started = self
            .conn
            .query_row(
                "SELECT learning_started FROM watch_state WHERE watch = ?1",
                params![watch],
                |row| row.get(0),
            )
            .optional()?;
        Ok(started.flatten())
    }

    /// 学習期間の起点を記録する。既にあれば変えない。
    /// `save_probe_state` と同じ行を触るが、列が別なので互いを巻き戻さない
    pub fn start_learning(&self, watch: &str, ts: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO watch_state (watch, streak, active, learning_started)
             VALUES (?1, 0, 0, ?2)
             ON CONFLICT (watch) DO UPDATE SET
                 learning_started = coalesce(learning_started, excluded.learning_started)",
            params![watch, ts],
        )?;
        Ok(())
    }

    /// watch の識別キーと status を全件返す
    pub fn identity_statuses(&self, watch: &str) -> Result<HashMap<String, IdentityStatus>> {
        let mut statement = self
            .conn
            .prepare("SELECT identity, status FROM process_identities WHERE watch = ?1")?;
        let rows = statement.query_map(params![watch], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut statuses = HashMap::new();
        for row in rows {
            let (identity, status) = row?;
            statuses.insert(identity, IdentityStatus::parse(&status)?);
        }
        Ok(statuses)
    }

    /// 今回見た識別キーを記録する。新しいものは `status` で登録し、
    /// 既にあるものは `last_seen` と `seen_count` だけを更新して status は変えない
    pub fn observe_identities(
        &mut self,
        watch: &str,
        ts: i64,
        seen: &[(String, IdentityStatus)],
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        for (identity, status) in seen {
            tx.execute(
                "INSERT INTO process_identities
                     (watch, identity, status, first_seen, last_seen, seen_count)
                 VALUES (?1, ?2, ?3, ?4, ?4, 1)
                 ON CONFLICT (watch, identity) DO UPDATE SET
                     last_seen = excluded.last_seen,
                     seen_count = seen_count + 1",
                params![watch, identity, status.as_str(), ts],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 指定した識別キーのうち pending のものを reported にする。
    /// 報告を始めた後に accept された known を巻き戻さないよう、pending だけを対象にする
    pub fn mark_reported(&mut self, watch: &str, identities: &[String]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for identity in identities {
            tx.execute(
                "UPDATE process_identities SET status = 'reported'
                 WHERE watch = ?1 AND identity = ?2 AND status = 'pending'",
                params![watch, identity],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// watch の識別キーを、識別キーの昇順で返す。`status` を渡せば、その status のものだけ
    pub fn list_identities(
        &self,
        watch: &str,
        status: Option<IdentityStatus>,
    ) -> Result<Vec<IdentityRow>> {
        let mut statement = self.conn.prepare(
            "SELECT identity, status, first_seen, last_seen, seen_count
             FROM process_identities
             WHERE watch = ?1 AND (?2 IS NULL OR status = ?2)
             ORDER BY identity",
        )?;
        let rows =
            statement.query_map(params![watch, status.map(IdentityStatus::as_str)], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?;
        let mut list = Vec::new();
        for row in rows {
            let (identity, status, first_seen, last_seen, seen_count) = row?;
            list.push(IdentityRow {
                identity,
                status: IdentityStatus::parse(&status)?,
                first_seen,
                last_seen,
                seen_count,
            });
        }
        Ok(list)
    }

    /// 指定した識別キーを known にし、status が変わったものを返す。1 つでも記録に無いものが
    /// あれば、どれも変えずに失敗する（打ち間違いを、受け入れたつもりのまま見逃さないため）。
    /// 既に known のものはそのままで、返さない
    pub fn accept_identities<'a>(
        &mut self,
        watch: &str,
        identities: &'a [String],
    ) -> Result<Vec<&'a str>> {
        // 読んでから書くので、最初から書き込みのロックを取る。読むだけで始めると、その間に
        // check が書き込んだとき、書き込みへ上げられずに失敗する（待ち合わせも効かない）
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut missing = Vec::new();
        let mut changed = Vec::new();
        for identity in identities {
            let recorded = tx
                .query_row(
                    "SELECT 1 FROM process_identities WHERE watch = ?1 AND identity = ?2",
                    params![watch, identity],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !recorded {
                missing.push(identity.as_str());
                continue;
            }
            let updated = tx.execute(
                "UPDATE process_identities SET status = 'known'
                 WHERE watch = ?1 AND identity = ?2 AND status != 'known'",
                params![watch, identity],
            )?;
            if updated > 0 {
                changed.push(identity.as_str());
            }
        }
        if !missing.is_empty() {
            // tx は commit せずに捨てるので、変更は戻る
            // 制御文字を含みうるので、そのまま出さない。`baseline list` と同じ形にして、
            // 写して直せるようにする
            let missing: Vec<String> = missing
                .iter()
                .map(|m| crate::incident::escape_identity(m))
                .collect();
            bail!("not recorded for watch {watch}: {}", missing.join(", "));
        }
        tx.commit()?;
        Ok(changed)
    }

    /// reported をすべて known にし、変えた識別キーを返す（何を受け入れたかをログに残すため）
    pub fn accept_all_reported(&mut self, watch: &str) -> Result<Vec<String>> {
        let mut statement = self.conn.prepare(
            "UPDATE process_identities SET status = 'known'
             WHERE watch = ?1 AND status = 'reported'
             RETURNING identity",
        )?;
        let rows = statement.query_map(params![watch], |row| row.get(0))?;
        let mut accepted = rows.collect::<rusqlite::Result<Vec<String>>>()?;
        accepted.sort();
        Ok(accepted)
    }
}
