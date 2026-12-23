//! HostDb 扫描集群扩展方法（POC 进度与日志、任务完成日志、目录统计与导出上传配置）

use crate::db::{next_one_and_drain, HostDb, PocProgressRow};
use chrono::Utc;
use easywallet_local_shared::{DirStatsResp, NodeDirStat, PocDirStat, UploadConfigView};
use std::collections::HashMap;
use turso::{params, Row};

fn now_ts() -> i64 {
    Utc::now().timestamp()
}

fn s_col(row: &Row, idx: usize) -> String {
    row.get::<String>(idx).unwrap_or_default()
}

fn i_col(row: &Row, idx: usize) -> i64 {
    row.get::<i64>(idx).unwrap_or(0)
}

impl HostDb {
    pub async fn get_scanner_state(&self) -> Result<(bool, i64, i64), String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT dispatch_enabled, queue_limit, node_limit FROM scanner_state WHERE id = 1",
                (),
            )
            .await
            .map_err(|e| format!("查询扫描器状态失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取扫描器状态失败: {e}"))?
        {
            return Ok((i_col(&r, 0) != 0, i_col(&r, 1), i_col(&r, 2)));
        }
        Ok((false, 200, 64))
    }

    pub async fn set_queue_limit(&self, limit: i64) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_state SET queue_limit = ?1 WHERE id = 1",
                params![limit.max(0)],
            )
            .await
            .map_err(|e| format!("更新队列上限失败: {e}"))?;
        Ok(())
    }

    pub async fn set_default_node_limit(&self, limit: i64) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_state SET node_limit = ?1 WHERE id = 1",
                params![limit.max(0)],
            )
            .await
            .map_err(|e| format!("更新默认节点并发上限失败: {e}"))?;
        Ok(())
    }

    pub async fn update_hit_enc_source(&self, id: i64, enc_source: &str) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "UPDATE hit_records SET enc_source = ?1 WHERE id = ?2",
                params![enc_source, id],
            )
            .await
            .map_err(|e| format!("升级命中密文失败: {e}"))?;
        Ok(())
    }

    pub async fn is_node_enabled(&self, node_id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT enabled FROM scanner_nodes WHERE node_id = ?1",
                params![node_id],
            )
            .await
            .map_err(|e| format!("查询节点状态失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取节点状态失败: {e}"))?
        {
            return Ok(i_col(&r, 0) != 0);
        }
        Ok(false)
    }

    pub async fn update_node_telemetry(
        &self,
        node_id: &str,
        speed: f64,
        total_scanned: i64,
        total_hits: i64,
        compute_mode: &str,
    ) -> Result<(), String> {
        let mode = if compute_mode.eq_ignore_ascii_case("gpu") {
            "gpu"
        } else {
            "cpu"
        };
        self.conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_nodes
                 SET speed = ?1, total_scanned = MAX(total_scanned, ?2), total_hits = MAX(total_hits, ?3), compute_mode = ?4, status = 'online', updated_at = ?5
                 WHERE node_id = ?6",
                params![
                    speed.max(0.0),
                    total_scanned.max(0),
                    total_hits.max(0),
                    mode,
                    now_ts(),
                    node_id
                ],
            )
            .await
            .map_err(|e| format!("更新节点心跳遥测失败: {e}"))?;
        Ok(())
    }

    pub async fn list_poc_progress_map(&self) -> Result<HashMap<String, PocProgressRow>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT poc_id, current_index, batch_num, total_generated, total_space, updated_at FROM poc_progress_v2",
                (),
            )
            .await
            .map_err(|e| format!("查询 POC 进度失败: {e}"))?;
        let mut map = HashMap::new();
        while let Ok(Some(r)) = rows.next().await {
            map.insert(
                s_col(&r, 0),
                PocProgressRow {
                    current_index: i_col(&r, 1),
                    batch_num: i_col(&r, 2),
                    total_generated: i_col(&r, 3),
                    total_space: i_col(&r, 4),
                    updated_at: i_col(&r, 5),
                },
            );
        }
        Ok(map)
    }

    pub async fn get_poc_progress(&self, poc_id: &str) -> Result<PocProgressRow, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT current_index, batch_num, total_generated, total_space, updated_at FROM poc_progress_v2 WHERE poc_id = ?1",
                params![poc_id],
            )
            .await
            .map_err(|e| format!("查询单个 POC 进度失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取单个 POC 进度失败: {e}"))?
        {
            return Ok(PocProgressRow {
                current_index: i_col(&r, 0),
                batch_num: i_col(&r, 1),
                total_generated: i_col(&r, 2),
                total_space: i_col(&r, 3),
                updated_at: i_col(&r, 4),
            });
        }
        Ok(PocProgressRow::default())
    }

    pub async fn upsert_poc_progress(
        &self,
        poc_id: &str,
        current_index: i64,
        batch_num: i64,
        total_generated: i64,
        total_space: i64,
        progress_pct: f64,
    ) -> Result<(), String> {
        let ts = now_ts();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO poc_progress_v2 (poc_id, current_index, batch_num, total_generated, total_space, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(poc_id) DO UPDATE SET current_index=?2, batch_num=?3, total_generated=?4, total_space=?5, updated_at=?6",
            params![
                poc_id,
                current_index.max(0),
                batch_num.max(0),
                total_generated.max(0),
                total_space.max(0),
                ts
            ],
        )
        .await
        .map_err(|e| format!("保存 POC 进度失败: {e}"))?;
        let _ = conn
            .execute(
                "UPDATE pocs SET progress_pct = ?1, generated_count = ?2 WHERE id = ?3",
                params![progress_pct.clamp(0.0, 100.0), total_generated.max(0), poc_id],
            )
            .await;
        Ok(())
    }

    pub async fn append_poc_log(&self, poc_id: &str, line: &str) -> Result<(), String> {
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO poc_logs (poc_id, line, created_at) VALUES (?1, ?2, ?3)",
            params![poc_id, line, now_ts()],
        )
        .await
        .map_err(|e| format!("写入 POC 日志失败: {e}"))?;
        let _ = conn
            .execute(
                "DELETE FROM poc_logs WHERE poc_id = ?1 AND id NOT IN (SELECT id FROM poc_logs WHERE poc_id = ?1 ORDER BY id DESC LIMIT 200)",
                params![poc_id],
            )
            .await;
        Ok(())
    }

    pub async fn list_poc_logs(&self, poc_id: &str, limit: i64) -> Result<Vec<String>, String> {
        let lim = limit.clamp(1, 200);
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT line FROM poc_logs WHERE poc_id = ?1 ORDER BY id DESC LIMIT ?2",
                params![poc_id, lim],
            )
            .await
            .map_err(|e| format!("查询 POC 日志失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next().await {
            out.push(s_col(&r, 0));
        }
        out.reverse();
        Ok(out)
    }

    pub async fn record_task_log(
        &self,
        task_id: &str,
        poc_id: &str,
        node_id: &str,
        task_type: &str,
        scanned_count: i64,
        hit_count: i64,
    ) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "INSERT OR REPLACE INTO task_log (task_id, poc_id, node_id, task_type, scanned_count, hit_count, completed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    task_id,
                    poc_id,
                    node_id,
                    task_type,
                    scanned_count.max(0),
                    hit_count.max(0),
                    now_ts()
                ],
            )
            .await
            .map_err(|e| format!("写入任务完成日志失败: {e}"))?;
        Ok(())
    }

    pub async fn count_completed_tasks(&self) -> Result<i64, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query("SELECT COUNT(*) FROM task_log", ())
            .await
            .map_err(|e| format!("统计完成任务数失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取完成任务数失败: {e}"))?
        {
            return Ok(i_col(&r, 0));
        }
        Ok(0)
    }

    pub async fn dir_stats(&self) -> Result<DirStatsResp, String> {
        let (by_poc, by_node) = {
            let conn = self.conn.lock().await;
            let mut p_rows = conn
                .query(
                    "SELECT poc_id,
                            COUNT(*) AS tasks_done,
                            SUM(CASE WHEN task_type = 'mnemonic' THEN scanned_count ELSE 0 END) AS m_cnt,
                            SUM(CASE WHEN task_type = 'privkey' THEN scanned_count ELSE 0 END) AS p_cnt,
                            SUM(hit_count) AS hits,
                            MAX(completed_at) AS last_ts
                     FROM task_log
                     GROUP BY poc_id
                     ORDER BY last_ts DESC",
                    (),
                )
                .await
                .map_err(|e| format!("查询按 POC 统计失败: {e}"))?;
            let mut by_poc = Vec::new();
            while let Ok(Some(r)) = p_rows.next().await {
                by_poc.push(PocDirStat {
                    poc_id: s_col(&r, 0),
                    tasks_done: i_col(&r, 1),
                    mnemonic_scanned: i_col(&r, 2),
                    privkey_scanned: i_col(&r, 3),
                    hits: i_col(&r, 4),
                    last_updated: i_col(&r, 5),
                });
            }
            drop(p_rows);

            let mut n_rows = conn
                .query(
                    "SELECT node_id, poc_id, COUNT(*), SUM(scanned_count), SUM(hit_count), MAX(completed_at)
                     FROM task_log
                     GROUP BY node_id, poc_id
                     ORDER BY MAX(completed_at) DESC",
                    (),
                )
                .await
                .map_err(|e| format!("查询按节点统计失败: {e}"))?;
            let mut by_node = Vec::new();
            while let Ok(Some(r)) = n_rows.next().await {
                by_node.push(NodeDirStat {
                    node_id: s_col(&r, 0),
                    poc_id: s_col(&r, 1),
                    tasks_done: i_col(&r, 2),
                    scanned: i_col(&r, 3),
                    hits: i_col(&r, 4),
                    last_activity: i_col(&r, 5),
                });
            }
            (by_poc, by_node)
        };

        let unique_total_hits = self.list_hits().await?.len();
        Ok(DirStatsResp {
            by_poc,
            by_node,
            unique_total_hits,
        })
    }

    pub async fn list_upload_config_views(&self) -> Result<Vec<UploadConfigView>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT file_key, enabled, target_url, token, interval_secs FROM upload_configs WHERE file_key = 'tuomin_all.json' ORDER BY file_key DESC",
                (),
            )
            .await
            .map_err(|e| format!("查询上传配置失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next().await {
            let tok = s_col(&r, 3);
            let secs = u64::try_from(i_col(&r, 4).max(10)).unwrap_or(300);
            out.push(UploadConfigView {
                file_key: s_col(&r, 0),
                enabled: i_col(&r, 1) != 0,
                target_url: s_col(&r, 2),
                has_token: !tok.trim().is_empty(),
                interval_secs: secs,
            });
        }
        Ok(out)
    }

    pub async fn upsert_upload_config(
        &self,
        file_key: &str,
        enabled: bool,
        target_url: &str,
        token: &str,
        keep_old_token: bool,
        interval_secs: u64,
    ) -> Result<(), String> {
        let secs = i64::try_from(interval_secs).unwrap_or(300);
        let conn = self.conn.lock().await;
        if keep_old_token {
            conn.execute(
                "UPDATE upload_configs SET enabled = ?1, target_url = ?2, interval_secs = ?3, updated_at = ?4 WHERE file_key = ?5",
                params![i64::from(enabled), target_url, secs, now_ts(), file_key],
            )
            .await
            .map_err(|e| format!("保存上传配置失败: {e}"))?;
        } else {
            conn.execute(
                "INSERT INTO upload_configs (file_key, enabled, target_url, token, interval_secs, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(file_key) DO UPDATE SET enabled=?2, target_url=?3, token=?4, interval_secs=?5, updated_at=?6",
                params![file_key, i64::from(enabled), target_url, token, secs, now_ts()],
            )
            .await
            .map_err(|e| format!("保存上传配置失败: {e}"))?;
        }
        Ok(())
    }

    pub async fn get_upload_target(&self, file_key: &str) -> Result<Option<(String, String)>, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT target_url, token FROM upload_configs WHERE file_key = ?1",
                params![file_key],
            )
            .await
            .map_err(|e| format!("查询上传目标失败: {e}"))?;
        if let Some(r) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取上传目标失败: {e}"))?
        {
            return Ok(Some((s_col(&r, 0), s_col(&r, 1))));
        }
        Ok(None)
    }

    pub async fn list_enabled_upload_schedules(&self) -> Result<Vec<(String, String, u64)>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT file_key, target_url, interval_secs FROM upload_configs WHERE enabled = 1 AND target_url != '' AND file_key = 'tuomin_all.json'",
                (),
            )
            .await
            .map_err(|e| format!("查询定时上传任务失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(r)) = rows.next().await {
            let secs = u64::try_from(i_col(&r, 2).max(10)).unwrap_or(300);
            out.push((s_col(&r, 0), s_col(&r, 1), secs));
        }
        Ok(out)
    }
}
