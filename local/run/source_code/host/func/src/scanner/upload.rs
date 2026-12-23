use crate::egress::validate_url_and_domain;
use crate::scanner::{ScannerEngine, MAX_UPLOAD_LOGS};
use chrono::Utc;
use easywallet_local_shared::{
    SaveUploadConfigsReq, UploadLogItem, UploadStatusResp, UploadTriggerResp, PASSWORD_MASK,
};
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashSet;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) const TUOMIN_UPLOAD_FILE: &str = "tuomin_all.json";

impl ScannerEngine {
    pub async fn upload_status(&self) -> Result<UploadStatusResp, String> {
        let configs = self.db.list_upload_config_views().await?;
        let logs = {
            let rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.upload_logs.iter().cloned().collect()
        };
        Ok(UploadStatusResp { configs, logs })
    }

    pub async fn save_upload_configs(&self, req: &SaveUploadConfigsReq) -> Result<(), String> {
        let extra = self.db.list_extra_egress_domains().await.unwrap_or_default();
        for cfg in &req.configs {
            let key = cfg.file_key.trim();
            if key != TUOMIN_UPLOAD_FILE {
                return Err(format!("仅支持上传脱敏文件 {TUOMIN_UPLOAD_FILE}，已拒绝: {key}"));
            }
            let url = cfg.target_url.trim();
            if !url.is_empty() {
                validate_url_and_domain(url, &extra)?;
            }
            let interval = cfg.interval_secs.clamp(10, 86_400);
            let keep_old = cfg.token.trim().is_empty() || cfg.token.trim() == PASSWORD_MASK;
            self.db
                .upsert_upload_config(key, cfg.enabled, url, cfg.token.trim(), keep_old, interval)
                .await?;
        }
        self.db
            .record_audit("UPLOAD_CONFIG_SAVE", "updated tuomin upload config")
            .await;
        Ok(())
    }

    pub async fn trigger_upload(&self, file_key: &str) -> Result<UploadTriggerResp, String> {
        if file_key != TUOMIN_UPLOAD_FILE {
            return Err(format!(
                "仅支持上传脱敏文件 {TUOMIN_UPLOAD_FILE}，已拒绝: {file_key}"
            ));
        }
        let (_export_resp, payload) = self.export_now_with_redacted().await?;
        let Some((target_url, token)) = self.db.get_upload_target(file_key).await? else {
            return Err(format!("尚未配置 {file_key} 的上传目标 URL"));
        };
        if target_url.trim().is_empty() {
            return Err(format!("{file_key} 的上传目标 URL 为空"));
        }
        let extra = self.db.list_extra_egress_domains().await.unwrap_or_default();
        let trimmed_tok = token.trim();
        let bearer = format!("Bearer {trimmed_tok}");
        let headers: Vec<(&str, &str)> = if trimmed_tok.is_empty() {
            Vec::new()
        } else {
            vec![
                ("Authorization", bearer.as_str()),
                ("X-Api-Key", trimmed_tok),
            ]
        };

        let res = self
            .egress
            .post_json(&target_url, &extra, &headers, payload)
            .await;
        let (ok, msg) = match res {
            Ok(r) if r.is_success() => (true, format!("HTTP {} 上传成功", r.status)),
            Ok(r) => {
                let snippet: String = r.body.trim().chars().take(120).collect();
                if snippet.is_empty() {
                    (false, format!("HTTP {} 远端返回异常", r.status))
                } else {
                    (false, format!("HTTP {} 远端返回异常: {snippet}", r.status))
                }
            }
            Err(e) => (false, e),
        };
        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if rt.upload_logs.len() >= MAX_UPLOAD_LOGS {
                rt.upload_logs.pop_back();
            }
            rt.upload_logs.push_front(UploadLogItem {
                timestamp: Utc::now().to_rfc3339(),
                file_key: file_key.to_string(),
                ok,
                message: msg.clone(),
            });
        }
        self.db
            .record_audit(
                "UPLOAD_TRIGGER",
                &format!("file={file_key} ok={ok} msg={msg}"),
            )
            .await;
        Ok(UploadTriggerResp { ok, message: msg })
    }
}

pub(super) fn recover_processing_files(proc_root: &Path, wait_root: &Path) {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let poc_id = ent.file_name();
            let dst_dir = wait_root.join(&poc_id);
            let _ = std::fs::create_dir_all(&dst_dir);
            if let Ok(sub) = std::fs::read_dir(&p) {
                for s in sub.flatten() {
                    let sp = s.path();
                    if sp.extension().and_then(|e| e.to_str()) == Some("txt") {
                        if let Some(fname) = sp.file_name() {
                            let _ = std::fs::rename(&sp, dst_dir.join(fname));
                        }
                    }
                }
            }
        } else if p.extension().and_then(|e| e.to_str()) == Some("txt") {
            if let Some(fname) = p.file_name() {
                let _ = std::fs::rename(&p, wait_root.join(fname));
            }
        }
    }
}

pub(super) fn load_or_create_cluster_token(secrets_dir: &Path) -> String {
    if let Ok(env_tok) = std::env::var("EASYWALLET_CLUSTER_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let path = secrets_dir.join("cluster_token");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let mut raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = hex::encode(raw);
    if std::fs::write(&path, format!("{token}\n")).is_ok() {
        #[cfg(unix)]
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    token
}

pub(super) fn load_or_create_spool_key(secrets_dir: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let path = secrets_dir.join("hit_spool.key");
    if let Ok(bytes) = std::fs::read(&path) {
        if bytes.len() == 32 {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    std::fs::write(&path, *key).map_err(|e| format!("写入 hit_spool.key 失败: {e}"))?;
    #[cfg(unix)]
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    Ok(key)
}

pub(super) fn collect_txt_files(root: &Path, limit: usize) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for ent in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = ent.path();
        if path.is_dir() {
            let poc_id = ent.file_name().to_string_lossy().to_string();
            if let Ok(sub) = std::fs::read_dir(&path) {
                for s in sub.flatten() {
                    if out.len() >= limit {
                        break;
                    }
                    let sp = s.path();
                    if sp.extension().and_then(|e| e.to_str()) == Some("txt") {
                        out.push((poc_id.clone(), sp));
                    }
                }
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("txt") {
            out.push(("manual_batch".into(), path));
        }
    }
    out
}

pub(super) fn mask_secret_brief(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    if chars.len() <= 8 {
        return "****".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

fn mask_str(s: &str, keep_start: usize, keep_end: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    if len <= keep_start + keep_end + 1 {
        return if len == 0 {
            String::new()
        } else {
            "****".to_string()
        };
    }
    let start: String = chars[..keep_start].iter().collect();
    let end: String = chars[len - keep_end..].iter().collect();
    format!("{start}****{end}")
}

fn mask_hostname(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    mask_str(trimmed, 2, 2)
}

fn mask_address(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    mask_str(trimmed, 4, 4)
}

fn mask_source(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().count() > 8 {
        mask_str(trimmed, 3, 3)
    } else {
        "****".to_string()
    }
}

fn mask_poc_id(s: &str) -> String {
    mask_str(s, 2, 2)
}

fn insert_unique_masked_key(map: &mut serde_json::Map<String, Value>, base_key: String, val: Value) {
    if !map.contains_key(&base_key) {
        map.insert(base_key, val);
        return;
    }
    let mut seq = 2usize;
    loop {
        let candidate = format!("{base_key}#{seq}");
        if !map.contains_key(&candidate) {
            map.insert(candidate, val);
            return;
        }
        seq += 1;
    }
}

pub(super) fn build_tuomin_dashboard_json(data: &Value) -> String {
    let mut d = data.clone();

    // 默认脱敏白名单：仅明确标记 public == true 的 POC 保留原 ID，其余（含私有或未收录的历史 POC）一律脱敏
    let public_pocs: HashSet<String> = {
        let mut set = HashSet::new();
        if let Some(poc_list) = d.get("poc_list").and_then(Value::as_array) {
            for group in poc_list {
                if let Some(pocs) = group.get("pocs").and_then(Value::as_array) {
                    for poc in pocs {
                        let is_public = poc.get("public").and_then(Value::as_bool).unwrap_or(false);
                        if is_public {
                            if let Some(id) = poc.get("id").and_then(Value::as_str) {
                                set.insert(id.to_string());
                            }
                        }
                    }
                }
            }
        }
        set
    };

    if let Some(sysinfo) = d.get_mut("sysinfo").and_then(Value::as_object_mut) {
        if let Some(h) = sysinfo
            .get("hostname")
            .and_then(Value::as_str)
            .map(mask_hostname)
        {
            sysinfo.insert("hostname".to_string(), json!(h));
        }
    }

    if let Some(nodes) = d.get_mut("nodes").and_then(Value::as_array_mut) {
        for node in nodes.iter_mut() {
            if let Some(obj) = node.as_object_mut() {
                if let Some(h) = obj
                    .get("hostname")
                    .and_then(Value::as_str)
                    .map(mask_hostname)
                {
                    obj.insert("hostname".to_string(), json!(h));
                }
            }
        }
    }

    if let Some(hits) = d.get_mut("recent_hits").and_then(Value::as_array_mut) {
        for hit in hits.iter_mut() {
            if let Some(obj) = hit.as_object_mut() {
                if let Some(addr) = obj
                    .get("address")
                    .and_then(Value::as_str)
                    .map(mask_address)
                {
                    obj.insert("address".to_string(), json!(addr));
                }
                if let Some(src) = obj.get("source").and_then(Value::as_str).map(mask_source) {
                    obj.insert("source".to_string(), json!(src));
                }
                if let Some(pid) = obj.get("poc_id").and_then(Value::as_str) {
                    if !public_pocs.contains(pid) {
                        obj.insert("poc_id".to_string(), json!(mask_poc_id(pid)));
                    }
                }
            }
        }
    }

    if let Some(poc_list) = d.get_mut("poc_list").and_then(Value::as_array_mut) {
        for group in poc_list.iter_mut() {
            let has_private = group
                .get("pocs")
                .and_then(Value::as_array)
                .is_some_and(|pocs| {
                    pocs.iter()
                        .any(|p| !p.get("public").and_then(Value::as_bool).unwrap_or(false))
                });
            if has_private {
                if let Some(obj) = group.as_object_mut() {
                    if let Some(p) = obj
                        .get("product")
                        .and_then(Value::as_str)
                        .map(|s| mask_str(s, 2, 2))
                    {
                        obj.insert("product".to_string(), json!(p));
                    }
                }
            }
            if let Some(pocs) = group.get_mut("pocs").and_then(Value::as_array_mut) {
                for poc in pocs.iter_mut() {
                    if let Some(obj) = poc.as_object_mut() {
                        let is_public = obj.get("public").and_then(Value::as_bool).unwrap_or(false);
                        if !is_public {
                            if let Some(id) = obj.get("id").and_then(Value::as_str).map(mask_poc_id)
                            {
                                obj.insert("id".to_string(), json!(id));
                            }
                            if let Some(name) = obj
                                .get("name")
                                .and_then(Value::as_str)
                                .map(|s| mask_str(s, 2, 2))
                            {
                                obj.insert("name".to_string(), json!(name));
                            }
                            if let Some(v) = obj
                                .get("vendor")
                                .and_then(Value::as_str)
                                .map(|s| mask_str(s, 2, 2))
                            {
                                obj.insert("vendor".to_string(), json!(v));
                            }
                            if let Some(n) = obj
                                .get("note")
                                .and_then(Value::as_str)
                                .map(|s| mask_str(s, 2, 2))
                            {
                                obj.insert("note".to_string(), json!(n));
                            }
                            if let Some(av) = obj.get_mut("affected_versions") {
                                if let Some(arr) = av.as_array_mut() {
                                    for elem in arr.iter_mut() {
                                        if elem.as_str().is_some_and(|s| !s.trim().is_empty()) {
                                            *elem = json!("****");
                                        }
                                    }
                                } else if av.as_str().is_some_and(|s| !s.trim().is_empty()) {
                                    *av = json!("****");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(poc_running) = d.get_mut("poc_running").and_then(Value::as_array_mut) {
        for item in poc_running.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                if let Some(pid) = obj.get("poc_id").and_then(Value::as_str) {
                    if !public_pocs.contains(pid) {
                        let masked = mask_poc_id(pid);
                        obj.insert("poc_id".to_string(), json!(masked));
                        if let Some(name) = obj
                            .get("poc_name")
                            .and_then(Value::as_str)
                            .map(|s| mask_str(s, 2, 2))
                        {
                            obj.insert("poc_name".to_string(), json!(name));
                        }
                    }
                }
            }
        }
    }

    if let Some(stats) = d.get_mut("stats").and_then(Value::as_object_mut) {
        if let Some(by_poc) = stats.get_mut("by_poc").and_then(Value::as_object_mut) {
            let keys: Vec<String> = by_poc.keys().cloned().collect();
            for k in keys {
                if !public_pocs.contains(&k) {
                    if let Some(val) = by_poc.remove(&k) {
                        insert_unique_masked_key(by_poc, mask_poc_id(&k), val);
                    }
                }
            }
        }
        if let Some(by_node) = stats.get_mut("by_node").and_then(Value::as_array_mut) {
            for item in by_node.iter_mut() {
                if let Some(obj) = item.as_object_mut() {
                    if let Some(pid) = obj.get("poc_id").and_then(Value::as_str) {
                        if !public_pocs.contains(pid) {
                            obj.insert("poc_id".to_string(), json!(mask_poc_id(pid)));
                        }
                    }
                }
            }
        }
    }

    if let Some(poc_progress) = d.get_mut("poc_progress").and_then(Value::as_object_mut) {
        let keys: Vec<String> = poc_progress.keys().cloned().collect();
        for k in keys {
            if !public_pocs.contains(&k) {
                if let Some(val) = poc_progress.remove(&k) {
                    insert_unique_masked_key(poc_progress, mask_poc_id(&k), val);
                }
            }
        }
    }

    serde_json::to_string_pretty(&d).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuomin_dashboard_redacts_private_pocs_hostnames_and_hits() {
        let raw = json!({
            "generated_at": "2026-12-22T10:00:00Z",
            "refresh_interval": "2 minutes",
            "dispatching": true,
            "cluster": {
                "total_nodes": 1,
                "online_nodes": 1,
                "total_speed": 50000.0,
                "total_scanned": 1000,
                "total_hits": 2,
                "pending_tasks": 0,
                "assigned_tasks": 0,
                "completed_tasks": 5
            },
            "sysinfo": {
                "hostname": "my-secret-macbook",
                "cpu_usage": 12.5,
                "memory_used_mb": 4096,
                "memory_total_mb": 16384,
                "uptime_secs": 3600
            },
            "nodes": [{
                "node_id": "node-abc",
                "hostname": "gpu-worker-01",
                "status": "online"
            }],
            "recent_hits": [
                {
                    "address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                    "source": "word1 word2 word3",
                    "poc_id": "secret_wallet_bug",
                    "node_id": "node-abc",
                    "task_id": "",
                    "discovered_at": "2026-12-22T09:00:00Z",
                    "received_at": "2026-12-22T09:00:00Z"
                },
                {
                    "address": "1Short",
                    "source": "tiny",
                    "poc_id": "unlisted_legacy_poc",
                    "node_id": "node-abc",
                    "task_id": "",
                    "discovered_at": "2026-12-22T09:05:00Z",
                    "received_at": "2026-12-22T09:05:00Z"
                }
            ],
            "poc_list": [
                {
                    "product": "PublicWallet",
                    "pocs": [{
                        "id": "chosen_one",
                        "name": "Chosen One",
                        "vendor": "BIP-39",
                        "public": true,
                        "affected_versions": ["all"],
                        "note": "public note"
                    }]
                },
                {
                    "product": "HiddenVendorWallet",
                    "pocs": [{
                        "id": "secret_wallet_bug",
                        "name": "ZeroDay Weak RNG",
                        "vendor": "HiddenVendor",
                        "public": false,
                        "affected_versions": ["v1.0.0 - v2.3.4"],
                        "note": "confidential detail"
                    }]
                }
            ],
            "poc_progress": {
                "chosen_one": { "total_space": 100, "total_generated": 10 },
                "secret_wallet_bug": { "total_space": 100, "total_generated": 50 },
                "unlisted_legacy_poc": { "total_space": 100, "total_generated": 20 }
            },
            "poc_running": [{
                "poc_id": "secret_wallet_bug",
                "poc_name": "ZeroDay Weak RNG",
                "status": "running",
                "elapsed_secs": 42
            }],
            "stats": {
                "by_poc": {
                    "secret_wallet_bug": { "files_processed": 3, "mnemonics_scanned": 500, "hits": 1, "last_time": "" },
                    "unlisted_legacy_poc": { "files_processed": 1, "mnemonics_scanned": 100, "hits": 1, "last_time": "" }
                },
                "by_node": [{
                    "node_id": "node-abc",
                    "poc_id": "unlisted_legacy_poc",
                    "tasks": 3,
                    "scanned": 500,
                    "hits": 1,
                    "last_time": ""
                }]
            }
        });

        let redacted_str = build_tuomin_dashboard_json(&raw);
        let parsed: Value = serde_json::from_str(&redacted_str).unwrap();

        assert_eq!(parsed["sysinfo"]["hostname"], "my****ok");
        assert_eq!(parsed["nodes"][0]["hostname"], "gp****01");
        assert_eq!(parsed["recent_hits"][0]["address"], "1A1z****vfNa");
        assert_eq!(parsed["recent_hits"][0]["source"], "wor****rd3");
        assert_eq!(parsed["recent_hits"][0]["poc_id"], "se****ug");
        assert_eq!(parsed["recent_hits"][1]["address"], "****");
        assert_eq!(parsed["recent_hits"][1]["source"], "****");
        assert_eq!(parsed["recent_hits"][1]["poc_id"], "un****oc");

        assert_eq!(parsed["poc_list"][0]["product"], "PublicWallet");
        assert_eq!(parsed["poc_list"][0]["pocs"][0]["id"], "chosen_one");
        assert_eq!(parsed["poc_list"][0]["pocs"][0]["affected_versions"][0], "all");

        assert_eq!(parsed["poc_list"][1]["product"], "Hi****et");
        assert_eq!(parsed["poc_list"][1]["pocs"][0]["id"], "se****ug");
        assert_eq!(parsed["poc_list"][1]["pocs"][0]["name"], "Ze****NG");
        assert_eq!(parsed["poc_list"][1]["pocs"][0]["vendor"], "Hi****or");
        assert_eq!(parsed["poc_list"][1]["pocs"][0]["affected_versions"][0], "****");

        assert!(parsed["poc_progress"].get("chosen_one").is_some());
        assert!(parsed["poc_progress"].get("secret_wallet_bug").is_none());
        assert!(parsed["poc_progress"].get("unlisted_legacy_poc").is_none());
        assert!(parsed["poc_progress"].get("se****ug").is_some());
        assert!(parsed["poc_progress"].get("un****oc").is_some());

        assert_eq!(parsed["poc_running"][0]["poc_id"], "se****ug");
        assert_eq!(parsed["poc_running"][0]["poc_name"], "Ze****NG");

        assert!(parsed["stats"]["by_poc"].get("secret_wallet_bug").is_none());
        assert!(parsed["stats"]["by_poc"].get("unlisted_legacy_poc").is_none());
        assert!(parsed["stats"]["by_poc"].get("se****ug").is_some());
        assert!(parsed["stats"]["by_poc"].get("un****oc").is_some());
        assert_eq!(parsed["stats"]["by_node"][0]["poc_id"], "un****oc");
    }
}
