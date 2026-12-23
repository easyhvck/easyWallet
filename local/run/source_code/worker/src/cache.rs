//! Worker 本地 Turso WAL 离线缓存（local_cache.db）：
//! 命中结果与任务结果优先落盘，网络异常时自动通过后台重传循环补偿上报，保证零丢失。

use chrono::Utc;
use easywallet_local_shared::{WorkerHitItem, WorkerTaskResultReq};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;
use turso::{params, Builder, Connection, Database, Row, Rows};

#[derive(Clone)]
pub struct LocalCacheDb {
    _db: Database,
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct PendingHitRow {
    pub id: i64,
    pub task_id: String,
    pub poc_id: String,
    pub item: WorkerHitItem,
}

fn s_col(row: &Row, idx: usize) -> String {
    row.get::<String>(idx).unwrap_or_default()
}

fn i_col(row: &Row, idx: usize) -> i64 {
    row.get::<i64>(idx).unwrap_or(0)
}

async fn next_one_and_drain(mut rows: Rows) -> Result<Option<Row>, String> {
    let first = rows.next().await.map_err(|e| e.to_string())?;
    if first.is_some() {
        while let Ok(Some(_)) = rows.next().await {}
    }
    Ok(first)
}

async fn drain_rows(mut rows: Rows) -> Result<(), String> {
    while rows.next().await.map_err(|e| e.to_string())?.is_some() {}
    Ok(())
}

impl LocalCacheDb {
    pub async fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("创建本地缓存目录失败: {e}"))?;
        }
        let db = Builder::new_local(&path.to_string_lossy())
            .build()
            .await
            .map_err(|e| format!("打开 local_cache.db 失败: {e}"))?;
        let conn = db
            .connect()
            .map_err(|e| format!("连接 local_cache.db 失败: {e}"))?;

        for pragma in [
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 5000;",
        ] {
            if let Ok(rows) = conn.query(pragma, ()).await {
                let _ = drain_rows(rows).await;
            }
        }

        conn.execute(
            "CREATE TABLE IF NOT EXISTS hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                poc_id TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                address TEXT NOT NULL,
                discovered_at INTEGER NOT NULL,
                reported INTEGER NOT NULL DEFAULT 0
            )",
            (),
        )
        .await
        .map_err(|e| format!("初始化 hits 缓存表失败: {e}"))?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS task_results (
                task_id TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                poc_id TEXT NOT NULL DEFAULT '',
                scanned_count INTEGER NOT NULL,
                hits_json TEXT NOT NULL DEFAULT '[]',
                completed_at INTEGER NOT NULL,
                reported INTEGER NOT NULL DEFAULT 0
            )",
            (),
        )
        .await
        .map_err(|e| format!("初始化 task_results 缓存表失败: {e}"))?;

        // 启动时清理历史已上报任务结果，防止缓存表无限增长
        let _ = conn
            .execute("DELETE FROM task_results WHERE reported = 1", ())
            .await;

        Ok(Self {
            _db: db,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub async fn save_hit(
        &self,
        task_id: &str,
        poc_id: &str,
        item: &WorkerHitItem,
    ) -> Result<i64, String> {
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO hits (task_id, poc_id, source, address, discovered_at, reported)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                task_id,
                poc_id,
                item.source.as_str(),
                item.address.as_str(),
                item.discovered_at
            ],
        )
        .await
        .map_err(|e| format!("缓存命中记录失败: {e}"))?;
        let rows = conn
            .query("SELECT last_insert_rowid()", ())
            .await
            .map_err(|e| format!("读取命中缓存 ID 失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取命中缓存 ID 失败: {e}"))?
        {
            return Ok(i_col(&r, 0));
        }
        Ok(0)
    }

    pub async fn mark_hits_reported(&self, ids: &[i64]) {
        if ids.is_empty() {
            return;
        }
        let conn = self.conn.lock().await;
        for id in ids {
            let _ = conn
                .execute("UPDATE hits SET reported = 1 WHERE id = ?1", params![*id])
                .await;
        }
    }

    pub async fn list_unreported_hits(&self, limit: i64) -> Result<Vec<PendingHitRow>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, task_id, poc_id, source, address, discovered_at
                 FROM hits WHERE reported = 0 ORDER BY id ASC LIMIT ?1",
                params![limit.clamp(1, 200)],
            )
            .await
            .map_err(|e| format!("查询未上报命中失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next().await {
            out.push(PendingHitRow {
                id: i_col(&r, 0),
                task_id: s_col(&r, 1),
                poc_id: s_col(&r, 2),
                item: WorkerHitItem {
                    source: s_col(&r, 3),
                    address: s_col(&r, 4),
                    discovered_at: i_col(&r, 5),
                },
            });
        }
        Ok(out)
    }

    pub async fn save_task_results_batch(&self, reqs: &[WorkerTaskResultReq]) -> Result<(), String> {
        if reqs.is_empty() {
            return Ok(());
        }
        let ts = Utc::now().timestamp();
        let conn = self.conn.lock().await;
        for req in reqs {
            let hits_json = serde_json::to_string(&req.hits).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO task_results (task_id, node_id, poc_id, scanned_count, hits_json, completed_at, reported)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
                 ON CONFLICT(task_id) DO UPDATE SET scanned_count=?4, hits_json=?5, completed_at=?6",
                params![
                    req.task_id.as_str(),
                    req.node_id.as_str(),
                    req.poc_id.as_str(),
                    req.scanned_count,
                    hits_json,
                    ts
                ],
            )
            .await
            .map_err(|e| format!("缓存任务结果失败: {e}"))?;
        }
        Ok(())
    }

    pub async fn mark_task_results_reported(&self, task_ids: &[String]) {
        if task_ids.is_empty() {
            return;
        }
        let conn = self.conn.lock().await;
        for tid in task_ids {
            let _ = conn
                .execute(
                    "DELETE FROM task_results WHERE task_id = ?1",
                    params![tid.as_str()],
                )
                .await;
        }
    }

    pub async fn list_unreported_results(
        &self,
        limit: i64,
    ) -> Result<Vec<WorkerTaskResultReq>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT task_id, node_id, poc_id, scanned_count, hits_json
                 FROM task_results WHERE reported = 0 ORDER BY completed_at ASC LIMIT ?1",
                params![limit.clamp(1, 50)],
            )
            .await
            .map_err(|e| format!("查询未上报任务结果失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next().await {
            let hits_raw = s_col(&r, 4);
            let hits: Vec<WorkerHitItem> = serde_json::from_str(&hits_raw).unwrap_or_default();
            out.push(WorkerTaskResultReq {
                task_id: s_col(&r, 0),
                node_id: s_col(&r, 1),
                poc_id: s_col(&r, 2),
                scanned_count: i_col(&r, 3),
                hits,
            });
        }
        Ok(out)
    }

    pub async fn checkpoint_passive(&self) {
        let conn = self.conn.lock().await;
        if let Ok(rows) = conn.query("PRAGMA wal_checkpoint(PASSIVE);", ()).await {
            let _ = drain_rows(rows).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_cache_survives_concurrent_rw_and_checkpoint() {
        let path = std::env::temp_dir().join(format!(
            "easywallet_worker_cache_test_{}.db",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let db = LocalCacheDb::open(&path).await.expect("open cache");

        let mut handles = Vec::new();
        for w in 0..4 {
            let db_c = db.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..30 {
                    let tid = format!("task-{w}-{i}");
                    let req = WorkerTaskResultReq {
                        task_id: tid.clone(),
                        node_id: "node1".into(),
                        poc_id: "chosen_one".into(),
                        scanned_count: 10_000,
                        hits: Vec::new(),
                    };
                    db_c.save_task_results_batch(&[req])
                        .await
                        .expect("save result");
                    let _ = db_c.list_unreported_results(20).await.expect("list res");
                    let _ = db_c.list_unreported_hits(20).await.expect("list hits");
                    if i % 10 == 0 {
                        let hit_id = db_c
                            .save_hit(
                                &tid,
                                "chosen_one",
                                &WorkerHitItem {
                                    source: "test".into(),
                                    address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT".into(),
                                    discovered_at: 1,
                                },
                            )
                            .await
                            .expect("save hit");
                        db_c.mark_hits_reported(&[hit_id]).await;
                        db_c.checkpoint_passive().await;
                    }
                    db_c.mark_task_results_reported(&[tid]).await;
                }
            }));
        }
        for h in handles {
            h.await.expect("join");
        }
        let leftover = db.list_unreported_results(50).await.expect("leftover");
        assert!(leftover.is_empty());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}
