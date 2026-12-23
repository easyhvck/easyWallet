//! 真实 POC 目录解析与 Python 生成器进程调度器（完整迁移原版 master.rs POC 调度）：
//! - 读取 `pocinfo.json`（若不存在则回退至公开示例 `pocinfo_example.json`）
//! - 扫描 targets/<vendor>/<id>/generator.py 检测可执行性
//! - 通过 tokio::process 调度 python3 main.py --poc <id> --output <state_dir/waittocheck/<id>>
//! - 实时解析 ##PROGRESS## 与 ##LOG## 协议行写入 Turso 数据库与内存环形日志

use crate::db::HostDb;
use chrono::Utc;
use easywallet_local_shared::{
    PocCatalogResp, PocItem, PocLogsResp, PocSettingsReq, UpdatePocProgressReq,
};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const MAX_MEM_LOG_LINES: usize = 200;

#[derive(Debug, Clone)]
pub struct PocMeta {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub product: String,
    pub output_type: String,
    pub public: bool,
    pub is_fixed: bool,
    pub severity: String,
    pub cve: String,
    pub effective_entropy: String,
    pub speed_hint: String,
    pub coverage_range: String,
    pub affected_versions: String,
    pub description: String,
    pub note: String,
    pub root_cause: String,
    pub input_space: String,
    pub source_reference: String,
    pub disclosure_status: String,
    pub has_generator: bool,
}

#[derive(Debug, Clone, Default)]
struct LivePocMetric {
    started_at: i64,
    start_generated: i64,
    speed: f64,
}

struct RunningPoc {
    child: Child,
}

struct PocRunnerState {
    pocs_dir: Option<PathBuf>,
    catalog: Vec<PocMeta>,
    max_concurrent: usize,
    maxfile: usize,
    last_reload_time: String,
    reload_reason: String,
    mem_logs: HashMap<String, VecDeque<String>>,
    live_metrics: HashMap<String, LivePocMetric>,
}

#[derive(Clone)]
pub struct PocRunner {
    project_root: PathBuf,
    secrets_dir: PathBuf,
    waittocheck_dir: PathBuf,
    db: HostDb,
    state: Arc<Mutex<PocRunnerState>>,
    running: Arc<tokio::sync::Mutex<HashMap<String, RunningPoc>>>,
}

impl PocRunner {
    pub fn new(project_root: &Path, secrets_dir: &Path, state_dir: &Path, db: HostDb) -> Self {
        let pocs_dir = discover_pocs_dir(project_root, secrets_dir);
        let waittocheck_dir = state_dir.join("scanner").join("waittocheck");
        let _ = std::fs::create_dir_all(&waittocheck_dir);

        let catalog = pocs_dir
            .as_deref()
            .map(load_pocinfo_catalog)
            .unwrap_or_default();

        Self {
            project_root: project_root.to_path_buf(),
            secrets_dir: secrets_dir.to_path_buf(),
            waittocheck_dir,
            db,
            state: Arc::new(Mutex::new(PocRunnerState {
                pocs_dir,
                catalog,
                max_concurrent: 4,
                maxfile: 200,
                last_reload_time: Utc::now().to_rfc3339(),
                reload_reason: "startup".into(),
                mem_logs: HashMap::new(),
                live_metrics: HashMap::new(),
            })),
            running: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    pub fn waittocheck_dir(&self) -> &Path {
        &self.waittocheck_dir
    }

    pub fn output_type_for(&self, poc_id: &str) -> String {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.catalog
            .iter()
            .find(|m| m.id == poc_id)
            .map(|m| m.output_type.clone())
            .unwrap_or_else(|| "mnemonic".into())
    }

    /// 清理已经退出的子进程句柄并返回当前运行中的 POC ID 集合
    async fn reap_and_running_ids(&self) -> Vec<String> {
        let mut map = self.running.lock().await;
        let mut finished = Vec::new();
        for (id, rp) in map.iter_mut() {
            if let Ok(Some(_)) = rp.child.try_wait() {
                finished.push(id.clone());
            }
        }
        for id in finished {
            map.remove(&id);
            {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.live_metrics.remove(&id);
            }
            let _ = self.db.toggle_poc(&id, false).await;
        }
        map.keys().cloned().collect()
    }

    pub async fn catalog_snapshot(&self) -> Result<PocCatalogResp, String> {
        let running_ids = self.reap_and_running_ids().await;
        let db_progress = self.db.list_poc_progress_map().await.unwrap_or_default();
        let db_pocs = self.db.list_pocs().await.unwrap_or_default();

        let (pocs_dir, catalog, max_concurrent, maxfile, last_reload_time, reload_reason, live_metrics) = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                st.pocs_dir.clone(),
                st.catalog.clone(),
                st.max_concurrent,
                st.maxfile,
                st.last_reload_time.clone(),
                st.reload_reason.clone(),
                st.live_metrics.clone(),
            )
        };

        let mut items = Vec::new();
        if catalog.is_empty() {
            for mut p in db_pocs {
                p.running = running_ids.iter().any(|r| r == &p.id);
                if let Some(m) = live_metrics.get(&p.id) {
                    p.started_at = m.started_at;
                    p.speed = m.speed;
                }
                items.push(p);
            }
        } else {
            for meta in catalog {
                let is_run = running_ids.iter().any(|r| r == &meta.id);
                let prog = db_progress.get(&meta.id);
                let db_row = db_pocs.iter().find(|d| d.id == meta.id);
                let (cur_idx, batch_num, generated, total_space) = if let Some(pr) = prog {
                    (pr.current_index, pr.batch_num, pr.total_generated, pr.total_space)
                } else if let Some(d) = db_row {
                    (d.current_index, d.batch_num, d.generated_count, d.total_space)
                } else {
                    (0, 0, 0, 0)
                };
                let pct = if total_space > 0 {
                    ((cur_idx as f64) / (total_space as f64) * 100.0).clamp(0.0, 100.0)
                } else if let Some(d) = db_row {
                    d.progress_pct
                } else {
                    0.0
                };
                let metric = live_metrics.get(&meta.id);
                items.push(PocItem {
                    id: meta.id,
                    name: meta.name,
                    vendor: meta.vendor,
                    product: meta.product,
                    output_type: meta.output_type,
                    public: meta.public,
                    is_fixed: meta.is_fixed,
                    severity: meta.severity,
                    cve: meta.cve,
                    effective_entropy: meta.effective_entropy,
                    speed_hint: meta.speed_hint,
                    coverage_range: meta.coverage_range,
                    affected_versions: meta.affected_versions,
                    description: meta.description,
                    note: meta.note,
                    root_cause: meta.root_cause,
                    input_space: meta.input_space,
                    source_reference: meta.source_reference,
                    disclosure_status: meta.disclosure_status,
                    has_generator: meta.has_generator,
                    running: is_run,
                    started_at: if is_run {
                        metric.map(|m| m.started_at).unwrap_or(0)
                    } else {
                        0
                    },
                    speed: if is_run {
                        metric.map(|m| m.speed).unwrap_or(0.0)
                    } else {
                        0.0
                    },
                    current_index: cur_idx,
                    batch_num,
                    total_space,
                    progress_pct: pct,
                    generated_count: generated,
                });
            }
        }

        // 公开 POC 优先排在前面，与原版 PocsView.vue 排序一致
        items.sort_by(|a, b| b.public.cmp(&a.public).then_with(|| a.id.cmp(&b.id)));

        Ok(PocCatalogResp {
            running_count: running_ids.len(),
            pocs: items,
            max_concurrent,
            maxfile,
            last_reload_time,
            reload_reason,
            pocs_dir: pocs_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            output_dir: self.waittocheck_dir.display().to_string(),
        })
    }

    pub async fn reload_catalog(&self) -> Result<PocCatalogResp, String> {
        let running_ids = self.reap_and_running_ids().await;
        if !running_ids.is_empty() {
            return Err("请先停止所有运行中的 POC 生成器后再执行 Reload".into());
        }
        let discovered = discover_pocs_dir(&self.project_root, &self.secrets_dir);
        let reloaded = discovered
            .as_deref()
            .map(load_pocinfo_catalog)
            .unwrap_or_default();
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.pocs_dir = discovered;
            st.catalog = reloaded;
            st.last_reload_time = Utc::now().to_rfc3339();
            st.reload_reason = "manual".into();
        }
        self.db.record_audit("POC_RELOAD", "manual reload pocinfo.json").await;
        self.catalog_snapshot().await
    }

    pub async fn update_settings(&self, req: &PocSettingsReq) -> Result<(), String> {
        if !(1..=50).contains(&req.max_concurrent) {
            return Err("max_concurrent 范围必须为 1..=50".into());
        }
        if !(10..=100_000).contains(&req.maxfile) {
            return Err("maxfile 范围必须为 10..=100000".into());
        }
        let running_ids = self.reap_and_running_ids().await;
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !running_ids.is_empty() && st.maxfile != req.maxfile {
            return Err("存在运行中的 POC 时禁止修改 maxfile，请先停止所有运行中的 POC".into());
        }
        st.max_concurrent = req.max_concurrent;
        st.maxfile = req.maxfile;
        Ok(())
    }

    pub async fn start_poc(&self, poc_id: &str) -> Result<(), String> {
        let running_ids = self.reap_and_running_ids().await;
        if running_ids.iter().any(|r| r == poc_id) {
            return Ok(());
        }

        let (pocs_dir_opt, meta, max_concurrent, maxfile) = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let m = st.catalog.iter().find(|c| c.id == poc_id).cloned();
            (st.pocs_dir.clone(), m, st.max_concurrent, st.maxfile)
        };

        if running_ids.len() >= max_concurrent {
            return Err(format!(
                "已达到最大并发 POC 数量上限 ({max_concurrent})，请先停止其它 POC 或调高并发上限"
            ));
        }

        let pocs_dir = pocs_dir_opt
            .or_else(|| discover_pocs_dir(&self.project_root, &self.secrets_dir))
            .ok_or_else(|| "未找到 pocs 目录（缺少 pocinfo.json 与生成器脚本）".to_string())?;
        let runner_script = pocs_dir.join("main.py");
        if !runner_script.is_file() {
            return Err(format!("缺少 POC 调度入口脚本: {}", runner_script.display()));
        }
        if let Some(ref m) = meta {
            if !m.has_generator {
                return Err(format!("POC {poc_id} 尚未提供 generator.py 生成器实现"));
            }
        }

        let out_dir = self.waittocheck_dir.join(poc_id);
        tokio::fs::create_dir_all(&out_dir)
            .await
            .map_err(|e| format!("创建 POC 输出目录失败: {e}"))?;

        let (start_idx, start_batch, start_gen) = self
            .db
            .get_poc_progress(poc_id)
            .await
            .map(|p| {
                (
                    p.current_index.max(0),
                    p.batch_num.max(0),
                    p.total_generated.max(0),
                )
            })
            .unwrap_or((0, 0, 0));

        let py_bin = if cfg!(windows) { "python" } else { "python3" };
        let mut cmd = Command::new(py_bin);
        cmd.arg(&runner_script)
            .arg("--poc")
            .arg(poc_id)
            .arg("--output")
            .arg(&out_dir)
            .arg("--maxfile")
            .arg(maxfile.to_string())
            .arg("--start-index")
            .arg(start_idx.to_string())
            .arg("--start-batch")
            .arg(start_batch.to_string())
            .current_dir(&pocs_dir)
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUNBUFFERED", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动 Python POC 生成器 ({poc_id}) 失败: {e}"))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        {
            let mut map = self.running.lock().await;
            map.insert(poc_id.to_string(), RunningPoc { child });
        }
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.live_metrics.insert(
                poc_id.to_string(),
                LivePocMetric {
                    started_at: Utc::now().timestamp(),
                    start_generated: start_gen,
                    speed: 0.0,
                },
            );
        }
        let _ = self.db.toggle_poc(poc_id, true).await;
        self.push_log(
            poc_id,
            format!(
                "[host] 启动生成器 poc={poc_id} start_index={start_idx} start_batch={start_batch} maxfile={maxfile}"
            ),
        )
        .await;

        if let Some(out) = stdout {
            let runner = self.clone();
            let pid = poc_id.to_string();
            tokio::spawn(async move {
                let mut reader = BufReader::new(out).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let trimmed = line.trim();
                    if let Some(json_part) = trimmed.strip_prefix("##PROGRESS##") {
                        if let Ok(v) = serde_json::from_str::<Value>(json_part.trim()) {
                            let idx = v["index"].as_i64().unwrap_or(0);
                            let batch = v["batch_num"].as_i64().unwrap_or(0);
                            let generated = v["total_generated"].as_i64().unwrap_or(0);
                            let space = v["total_space"].as_i64().unwrap_or(0);
                            let pct = if space > 0 {
                                ((idx as f64) / (space as f64) * 100.0).clamp(0.0, 100.0)
                            } else {
                                0.0
                            };
                            {
                                let mut st = runner
                                    .state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(m) = st.live_metrics.get_mut(&pid) {
                                    let elapsed = (Utc::now().timestamp() - m.started_at).max(1);
                                    let delta = (generated - m.start_generated).max(0);
                                    m.speed = (delta as f64) / (elapsed as f64);
                                }
                            }
                            let _ = runner
                                .db
                                .upsert_poc_progress(&pid, idx, batch, generated, space, pct)
                                .await;
                        }
                    } else if let Some(msg) = trimmed.strip_prefix("##LOG##") {
                        runner.push_log(&pid, msg.trim().to_string()).await;
                    } else if !trimmed.is_empty() {
                        runner.push_log(&pid, trimmed.to_string()).await;
                    }
                }
            });
        }

        if let Some(err) = stderr {
            let runner = self.clone();
            let pid = poc_id.to_string();
            tokio::spawn(async move {
                let mut reader = BufReader::new(err).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        runner.push_log(&pid, format!("[stderr] {trimmed}")).await;
                    }
                }
            });
        }

        self.db
            .record_audit("POC_START", &format!("poc_id={poc_id}"))
            .await;
        Ok(())
    }

    pub async fn stop_poc(&self, poc_id: &str) -> Result<(), String> {
        let removed = {
            let mut map = self.running.lock().await;
            map.remove(poc_id)
        };
        if let Some(mut rp) = removed {
            let _ = rp.child.kill().await;
            let _ = rp.child.wait().await;
            self.push_log(poc_id, "[host] 已停止 POC 生成器".into())
                .await;
        }
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.live_metrics.remove(poc_id);
        }
        let _ = self.db.toggle_poc(poc_id, false).await;
        self.db
            .record_audit("POC_STOP", &format!("poc_id={poc_id}"))
            .await;
        Ok(())
    }

    pub async fn edit_progress(
        &self,
        poc_id: &str,
        req: &UpdatePocProgressReq,
    ) -> Result<(), String> {
        let pct = if req.total_space > 0 {
            ((req.current_index as f64) / (req.total_space as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            req.progress_pct.clamp(0.0, 100.0)
        };
        self.db
            .upsert_poc_progress(
                poc_id,
                req.current_index.max(0),
                req.batch_num.max(0),
                req.generated_count.max(0),
                req.total_space.max(0),
                pct,
            )
            .await?;
        self.db
            .record_audit(
                "POC_PROGRESS_EDIT",
                &format!(
                    "poc_id={poc_id} idx={} batch={} gen={}",
                    req.current_index, req.batch_num, req.generated_count
                ),
            )
            .await;
        Ok(())
    }

    pub async fn get_logs(&self, poc_id: &str) -> PocLogsResp {
        let running_ids = self.reap_and_running_ids().await;
        let is_running = running_ids.iter().any(|r| r == poc_id);
        let mem = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.mem_logs
                .get(poc_id)
                .map(|q| q.iter().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let lines = if !mem.is_empty() {
            mem
        } else {
            self.db.list_poc_logs(poc_id, 100).await.unwrap_or_default()
        };
        PocLogsResp {
            poc_id: poc_id.to_string(),
            is_running,
            lines,
        }
    }

    async fn push_log(&self, poc_id: &str, line: String) {
        let ts_line = format!("[{}] {line}", Utc::now().format("%H:%M:%S"));
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let q = st.mem_logs.entry(poc_id.to_string()).or_default();
            if q.len() >= MAX_MEM_LOG_LINES {
                q.pop_front();
            }
            q.push_back(ts_line.clone());
        }
        let _ = self.db.append_poc_log(poc_id, &ts_line).await;
    }
}

pub fn discover_pocs_dir(project_root: &Path, secrets_dir: &Path) -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("EASYWALLET_POCS_DIR") {
        let p = PathBuf::from(env_dir.trim());
        if p.join("pocinfo.json").is_file() || p.join("pocinfo_example.json").is_file() {
            return Some(p);
        }
    }
    let mut candidates = vec![
        project_root.join("pocs"),
        project_root.join("local/run/pocs"),
        project_root.join("humanaction/pocs"),
        project_root.join("backup/legacy_code/humanaction/pocs"),
        secrets_dir.join("pocs"),
    ];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("pocs"));
            if let Some(parent) = exe_dir.parent() {
                candidates.push(parent.join("pocs"));
            }
        }
    }
    if let Some(found) = candidates.iter().find(|p| p.join("pocinfo.json").is_file()) {
        return Some(found.clone());
    }
    candidates
        .into_iter()
        .find(|p| p.join("pocinfo_example.json").is_file())
}

fn value_as_text(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(arr) = v.as_array() {
        return arr
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
    }
    String::new()
}

pub fn load_pocinfo_catalog(pocs_dir: &Path) -> Vec<PocMeta> {
    let primary = pocs_dir.join("pocinfo.json");
    let path = if primary.is_file() {
        primary
    } else {
        pocs_dir.join("pocinfo_example.json")
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };

    let targets_dir = pocs_dir.join("targets");
    let mut out = Vec::new();

    for (vendor_key, v_obj) in root {
        let vendor = v_obj["vendor"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(&vendor_key)
            .to_string();
        let product = v_obj["product"].as_str().unwrap_or(&vendor).to_string();
        let Some(pocs_arr) = v_obj["pocs"].as_array() else {
            continue;
        };
        for p in pocs_arr {
            let Some(id) = p["id"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            let name = p["name"]
                .as_str()
                .or_else(|| p["title"].as_str())
                .unwrap_or(id)
                .to_string();
            let output_type = p["output_type"].as_str().unwrap_or("mnemonic").to_string();
            let public = p["public"].as_bool().unwrap_or(false);
            let is_fixed = p["is_fixed"].as_bool().unwrap_or(false);
            let severity = p["severity"]
                .as_str()
                .or_else(|| p["risk_level"].as_str())
                .unwrap_or("unknown")
                .to_string();
            let cve = value_as_text(&p["cve"]);
            let effective_entropy = p["effective_entropy"]
                .as_str()
                .or_else(|| p["mathpoc"]["effective_entropy"].as_str())
                .unwrap_or("-")
                .to_string();
            let speed_hint = p["generation_speed"].as_str().unwrap_or("-").to_string();
            let coverage_range = p["coverage_time_range"].as_str().unwrap_or("-").to_string();
            let affected_versions = value_as_text(&p["affected_versions"]);
            let description = p["description"].as_str().unwrap_or("").to_string();
            let note = p["note"].as_str().unwrap_or("").to_string();
            let root_cause = p["root_cause"]
                .as_str()
                .or_else(|| p["vulnerability"]["root_cause"].as_str())
                .or_else(|| p["mathpoc"]["root_cause"].as_str())
                .or_else(|| p["description"].as_str())
                .unwrap_or("")
                .to_string();
            let input_space = p["input_space"]
                .as_str()
                .or_else(|| p["mathpoc"]["input_space"].as_str())
                .or_else(|| p["exploitation"]["search_space"].as_str())
                .unwrap_or("")
                .to_string();
            let source_reference = p["source_reference"]
                .as_str()
                .or_else(|| p["reference"].as_str())
                .unwrap_or("")
                .to_string();
            let disclosure_status = p["disclosure_status"].as_str().unwrap_or("").to_string();
            let has_generator = has_generator_script(&targets_dir, &vendor_key, id);

            out.push(PocMeta {
                id: id.to_string(),
                name,
                vendor: vendor.clone(),
                product: product.clone(),
                output_type,
                public,
                is_fixed,
                severity,
                cve,
                effective_entropy,
                speed_hint,
                coverage_range,
                affected_versions,
                description,
                note,
                root_cause,
                input_space,
                source_reference,
                disclosure_status,
                has_generator,
            });
        }
    }
    out
}

fn has_generator_script(targets_dir: &Path, vendor_key: &str, poc_id: &str) -> bool {
    if targets_dir
        .join(vendor_key)
        .join(poc_id)
        .join("generator.py")
        .is_file()
    {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(targets_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        if ent.path().join(poc_id).join("generator.py").is_file() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_pocs_dir_finds_deployed_pocs_subdir() {
        let base = std::env::temp_dir().join(format!("ew_pocs_test_{}", uuid::Uuid::new_v4()));
        let deploy_pocs = base.join("pocs");
        let secrets = base.join("secrets");
        std::fs::create_dir_all(&deploy_pocs).unwrap();
        std::fs::create_dir_all(&secrets).unwrap();
        std::fs::write(deploy_pocs.join("pocinfo.json"), "{}").unwrap();

        let found = discover_pocs_dir(&base, &secrets);
        assert_eq!(found.as_deref(), Some(deploy_pocs.as_path()));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn load_pocinfo_catalog_parses_vulnerability_root_cause_and_generators() {
        let base = std::env::temp_dir().join(format!("ew_poccat_test_{}", uuid::Uuid::new_v4()));
        let gen_dir = base.join("targets/coldcard/dice_no_floor");
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(gen_dir.join("generator.py"), "# stub\n").unwrap();
        std::fs::write(
            base.join("pocinfo.json"),
            r#"{
                "coldcard": {
                    "vendor": "Coinkite",
                    "product": "Coldcard Hardware Wallet",
                    "pocs": [{
                        "id": "dice_no_floor",
                        "public": true,
                        "name": "Dice path no entropy floor",
                        "output_type": "mnemonic",
                        "mathpoc": { "input_space": "6^N", "effective_entropy": "2.585N bit" },
                        "vulnerability": { "root_cause": "no floor check" }
                    }]
                },
                "example_vendor": {
                    "vendor": "ExampleVendor",
                    "product": "ExampleWallet",
                    "pocs": [{
                        "id": "example_private_poc",
                        "title": "example weak rng",
                        "output_type": "privkey",
                        "description": "fallback to weak rng",
                        "exploitation": { "search_space": "128 bit" }
                    }]
                }
            }"#,
        )
        .unwrap();

        let items = load_pocinfo_catalog(&base);
        assert_eq!(items.len(), 2);
        let dice = items.iter().find(|p| p.id == "dice_no_floor").unwrap();
        assert!(dice.has_generator);
        assert!(dice.public);
        assert_eq!(dice.root_cause, "no floor check");
        assert_eq!(dice.input_space, "6^N");

        let priv_poc = items
            .iter()
            .find(|p| p.id == "example_private_poc")
            .unwrap();
        assert!(!priv_poc.has_generator);
        assert!(!priv_poc.public);
        assert_eq!(priv_poc.root_cause, "fallback to weak rng");
        assert_eq!(priv_poc.input_space, "128 bit");

        let _ = std::fs::remove_dir_all(&base);
    }
}
