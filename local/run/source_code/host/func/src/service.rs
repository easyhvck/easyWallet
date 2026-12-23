use crate::db::HostDb;
use crate::deploy::DeployRuntime;
use crate::egress::{is_valid_custom_domain, EgressClient};
use crate::scanner::ScannerEngine;
use crate::vault::{decrypt_secret, encrypt_secret, KdfMeta, Vault, ARGON_M_KIB, ARGON_P, ARGON_T};
use easywallet_local_shared::{
    ActionOkResp, ApiEnvelope, DeletedResp, DispatchToggleResp, HostRpcReq, HostRpcResp,
    MessageOkResp, NodeModeResp, NodeRegisterResp, NodeToggleResp, PocToggleResp, RevealHitResp,
    UpdatedResp, VaultStatus, WorkerBatchResultsResp,
};
use serde::Serialize;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AppRuntime {
    db: HostDb,
    vault: Vault,
    scanner: Option<ScannerEngine>,
    deploy: DeployRuntime,
    local_console: bool,
}

fn ok_json<T: Serialize>(data: T) -> HostRpcResp {
    match serde_json::to_value(ApiEnvelope::ok(data)) {
        Ok(v) => HostRpcResp::Json { data: v },
        Err(e) => HostRpcResp::Err {
            code: 500,
            error: format!("响应序列化失败: {e}"),
        },
    }
}

fn err_resp(code: u16, msg: impl Into<String>) -> HostRpcResp {
    HostRpcResp::Err {
        code,
        error: msg.into(),
    }
}

fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "****".into();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "**** (AES-256-GCM 加密)".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail} (AES-256-GCM)")
}

impl AppRuntime {
    pub fn new(
        db: HostDb,
        secrets_dir: PathBuf,
        project_root: PathBuf,
        state_dir: PathBuf,
        cluster_listen: String,
        local_console: bool,
    ) -> Self {
        let vault = Vault::new();
        let scanner = if local_console {
            None
        } else {
            let egress = EgressClient::new();
            Some(ScannerEngine::new(
                &project_root,
                &secrets_dir,
                &state_dir,
                cluster_listen,
                db.clone(),
                vault.clone(),
                egress,
            ))
        };
        let deploy = DeployRuntime::new(secrets_dir, project_root, state_dir);
        Self {
            db,
            vault,
            scanner,
            deploy,
            local_console,
        }
    }

    pub fn deploy(&self) -> DeployRuntime {
        self.deploy.clone()
    }

    pub fn verify_cluster_token(&self, token: &str) -> bool {
        self.scanner
            .as_ref()
            .is_some_and(|s| s.verify_cluster_token(token))
    }

    pub async fn handle_rpc(&self, req: HostRpcReq) -> HostRpcResp {
        match req {
            HostRpcReq::DeployStatus => return ok_json(self.deploy.status().await),
            HostRpcReq::DeploySaveHosts { req } => {
                return match self.deploy.save_hosts(req).await {
                    Ok(st) => {
                        self.db
                            .record_audit("DEPLOY_SAVE_HOSTS", "updated deploy_config.json")
                            .await;
                        ok_json(st)
                    }
                    Err(e) => err_resp(400, e),
                };
            }
            HostRpcReq::DeployCheckEnv { host_id } => {
                return match self.deploy.start_check_env(host_id).await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            HostRpcReq::DeployInitEnv { host_id } => {
                return match self.deploy.start_init_env(host_id).await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            HostRpcReq::DeployBuild => {
                return match self.deploy.start_build().await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            HostRpcReq::DeployPush { host_id } => {
                return match self.deploy.start_push(host_id).await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            HostRpcReq::DeployRunAll { host_id } => {
                return match self.deploy.start_run_all(host_id).await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            HostRpcReq::DeployServiceAction { host_id, action } => {
                return match self.deploy.start_service_action(host_id, action).await {
                    Ok(st) => ok_json(st),
                    Err(e) => err_resp(409, e),
                };
            }
            _ => {}
        }

        let Some(scanner) = self.scanner.as_ref() else {
            let _ = self.local_console;
            return err_resp(
                503,
                "本地控制台仅提供线上部署与远端代理，主节点与执行节点运行在远端发布服务器",
            );
        };

        match req {
            HostRpcReq::VaultStatus => self.vault_status().await,
            HostRpcReq::VaultSetup { password } => self.vault_setup(&password).await,
            HostRpcReq::VaultUnlock { password } => self.vault_unlock(&password).await,
            HostRpcReq::VaultLock => self.vault_lock().await,
            HostRpcReq::VaultChangePassword {
                old_password,
                new_password,
            } => self.vault_change_password(&old_password, &new_password).await,

            HostRpcReq::ListPocs => match scanner.pocs.catalog_snapshot().await {
                Ok(cat) => ok_json(cat.pocs),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::PocCatalog => match scanner.pocs.catalog_snapshot().await {
                Ok(cat) => ok_json(cat),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::ReloadPocs => match scanner.pocs.reload_catalog().await {
                Ok(cat) => ok_json(cat),
                Err(e) => err_resp(409, e),
            },
            HostRpcReq::TogglePoc { id, enabled } => {
                let res = if enabled {
                    scanner.pocs.start_poc(&id).await
                } else {
                    scanner.pocs.stop_poc(&id).await
                };
                match res {
                    Ok(()) => ok_json(PocToggleResp {
                        id,
                        running: enabled,
                    }),
                    Err(e) => err_resp(400, e),
                }
            }
            HostRpcReq::PocLogs { id } => ok_json(scanner.pocs.get_logs(&id).await),
            HostRpcReq::UpdatePocProgress { id, req } => {
                match scanner.pocs.edit_progress(&id, &req).await {
                    Ok(()) => ok_json(UpdatedResp { updated: true }),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::UpdatePocSettings { req } => {
                match scanner.pocs.update_settings(&req).await {
                    Ok(()) => ok_json(UpdatedResp { updated: true }),
                    Err(e) => err_resp(400, e),
                }
            }

            HostRpcReq::SysInfo => ok_json(scanner.sysinfo_snapshot()),
            HostRpcReq::UtxoStatus => ok_json(scanner.utxo_status()),
            HostRpcReq::UtxoLoad { force } => match scanner.utxo_load(force) {
                Ok(message) => ok_json(MessageOkResp { ok: true, message }),
                Err(e) => err_resp(400, e),
            },
            HostRpcReq::ClusterOverview => match scanner.overview().await {
                Ok(ov) => ok_json(ov),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::ToggleDispatch { enabled } => match self.db.set_dispatch(enabled).await {
                Ok(()) => {
                    scanner.notify_dispatch_changed();
                    self.db
                        .record_audit("DISPATCH_TOGGLE", &format!("enabled={enabled}"))
                        .await;
                    ok_json(DispatchToggleResp {
                        dispatch_enabled: enabled,
                    })
                }
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::ToggleLocalWorker { enabled } => {
                let running = scanner.toggle_local_worker(enabled);
                self.db
                    .record_audit("LOCAL_WORKER_TOGGLE", &format!("running={running}"))
                    .await;
                ok_json(ActionOkResp { ok: running })
            }
            HostRpcReq::SetQueueLimit { limit } => match scanner.set_queue_limit(limit).await {
                Ok(()) => ok_json(UpdatedResp { updated: true }),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::SetNodeLimit { node_id, limit } => {
                match scanner.set_node_limit(&node_id, limit).await {
                    Ok(()) => ok_json(UpdatedResp { updated: true }),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::EnqueueManual { req } => match scanner.enqueue_manual(&req).await {
                Ok(resp) => ok_json(resp),
                Err(e) => err_resp(400, e),
            },
            HostRpcReq::RegisterNode { req } => {
                let nid = req.node_id.trim();
                if nid.is_empty()
                    || nid.len() > 64
                    || !nid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return err_resp(400, "node_id 仅允许 1-64 位字母、数字、-、_、.");
                }
                if scanner.is_node_currently_online(nid) {
                    return err_resp(409, format!("节点 {nid} 当前已在线，禁止重复注册"));
                }
                let mode = if req.compute_mode.eq_ignore_ascii_case("gpu") {
                    "gpu"
                } else {
                    "cpu"
                };
                match self
                    .db
                    .register_node(nid, req.hostname.trim(), req.gpu_name.trim(), mode, req.speed)
                    .await
                {
                    Ok(()) => {
                        scanner.register_node_telemetry(
                            nid,
                            req.cpu_name.trim(),
                            req.gpu_available,
                            req.speed,
                        );
                        self.db
                            .record_audit("NODE_REGISTER", &format!("node={nid}, mode={mode}"))
                            .await;
                        ok_json(NodeRegisterResp {
                            registered: true,
                            node_id: nid.to_string(),
                        })
                    }
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::ToggleNode { node_id, enabled } => {
                match self.db.toggle_node(&node_id, enabled).await {
                    Ok(true) => {
                        if enabled {
                            scanner.notify_dispatch_changed();
                        }
                        self.db
                            .record_audit("NODE_TOGGLE", &format!("node={node_id}, enabled={enabled}"))
                            .await;
                        ok_json(NodeToggleResp { node_id, enabled })
                    }
                    Ok(false) => err_resp(404, "扫描节点不存在"),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::SwitchNodeMode {
                node_id,
                compute_mode,
            } => {
                let mode = if compute_mode.eq_ignore_ascii_case("gpu") {
                    "gpu"
                } else {
                    "cpu"
                };
                if let Err(e) = scanner.validate_node_mode_switch(&node_id, mode) {
                    return err_resp(400, e);
                }
                match self.db.switch_node_mode(&node_id, mode).await {
                    Ok(true) => {
                        scanner.queue_node_mode_switch(&node_id, mode);
                        self.db
                            .record_audit("NODE_MODE", &format!("node={node_id}, mode={mode}"))
                            .await;
                        ok_json(NodeModeResp {
                            node_id,
                            compute_mode: mode.to_string(),
                        })
                    }
                    Ok(false) => err_resp(404, "扫描节点不存在"),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::DirStats => match scanner.dir_stats().await {
                Ok(s) => ok_json(s),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::ExportNow => match scanner.export_now().await {
                Ok(resp) => ok_json(resp),
                Err(e) => err_resp(500, e),
            },

            HostRpcReq::ClusterJoinInfo => ok_json(scanner.cluster_join_info()),
            HostRpcReq::WorkerHeartbeat { req } => {
                match scanner.worker_heartbeat(req).await {
                    Ok(r) => ok_json(r),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::WorkerTaskPull { req } => match scanner.worker_task_pull(req).await {
                Ok(r) => ok_json(r),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::WorkerTaskHits { req } => match scanner.worker_task_hits(req).await {
                Ok(saved) => ok_json(serde_json::json!({ "ok": true, "saved": saved })),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::WorkerTaskResult { req } => {
                match scanner.worker_task_result(req).await {
                    Ok(()) => ok_json(ActionOkResp { ok: true }),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::WorkerBatchResults { req } => {
                match scanner.worker_batch_results(req).await {
                    Ok(accepted) => ok_json(WorkerBatchResultsResp { accepted }),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::WorkerBenchResult { req } => {
                scanner.worker_bench_result(req);
                ok_json(ActionOkResp { ok: true })
            }

            HostRpcReq::ListHits => match self.db.list_hits().await {
                Ok(list) => ok_json(list),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::CreateHit { req } => self.create_hit(req).await,
            HostRpcReq::RevealHit { id } => self.reveal_hit(id).await,

            HostRpcReq::ListBenchmarks => match self.db.list_benchmarks().await {
                Ok(list) => ok_json(list),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::RunBenchmark { req } => match scanner.run_benchmark(&req).await {
                Ok(rec) => ok_json(rec),
                Err(e) => err_resp(400, e),
            },
            HostRpcReq::BenchLog => ok_json(scanner.bench_log()),
            HostRpcReq::ConvertSecret { req } => match scanner.convert_secret(&req) {
                Ok(res) => ok_json(res),
                Err(e) => err_resp(400, e),
            },

            HostRpcReq::UploadStatus => match scanner.upload_status().await {
                Ok(st) => ok_json(st),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::SaveUploadConfigs { req } => {
                match scanner.save_upload_configs(&req).await {
                    Ok(()) => ok_json(ActionOkResp { ok: true }),
                    Err(e) => err_resp(400, e),
                }
            }
            HostRpcReq::TriggerUpload { file_key } => {
                match scanner.trigger_upload(&file_key).await {
                    Ok(res) => ok_json(res),
                    Err(e) => err_resp(400, e),
                }
            }

            HostRpcReq::ListEgressDomains => match self.db.list_egress_domains().await {
                Ok(list) => ok_json(list),
                Err(e) => err_resp(500, e),
            },
            HostRpcReq::AddEgressDomain { domain, note } => {
                self.add_egress_domain(&domain, &note).await
            }
            HostRpcReq::DeleteEgressDomain { id } => {
                match self.db.delete_egress_domain(id).await {
                    Ok(true) => {
                        self.db
                            .record_audit("EGRESS_DOMAIN_DELETE", &format!("id={id}"))
                            .await;
                        ok_json(DeletedResp { deleted: true })
                    }
                    Ok(false) => err_resp(404, "白名单域名不存在"),
                    Err(e) => err_resp(500, e),
                }
            }
            HostRpcReq::DeployStatus
            | HostRpcReq::DeploySaveHosts { .. }
            | HostRpcReq::DeployCheckEnv { .. }
            | HostRpcReq::DeployInitEnv { .. }
            | HostRpcReq::DeployBuild
            | HostRpcReq::DeployPush { .. }
            | HostRpcReq::DeployRunAll { .. }
            | HostRpcReq::DeployServiceAction { .. } => err_resp(500, "内部路由状态异常"),
        }
    }

    async fn vault_status(&self) -> HostRpcResp {
        let initialized = match self.db.get_vault_meta().await {
            Ok(m) => m.is_some(),
            Err(e) => return err_resp(500, e),
        };
        let remaining_secs = self.vault.remaining().unwrap_or(0);
        let retry_after_secs = self.vault.retry_after().unwrap_or(0);
        ok_json(VaultStatus {
            initialized,
            unlocked: remaining_secs > 0,
            remaining_secs,
            retry_after_secs,
        })
    }

    async fn vault_setup(&self, password: &str) -> HostRpcResp {
        if password.len() < 8 {
            return err_resp(400, "主密码长度至少 8 位");
        }
        match self.db.get_vault_meta().await {
            Ok(Some(_)) => return err_resp(409, "保险库已初始化，请使用解锁或修改密码"),
            Ok(None) => {}
            Err(e) => return err_resp(500, e),
        }
        let vault = self.vault.clone();
        let pwd = Zeroizing::new(password.to_string());
        let (salt, wrapped) = match tokio::task::spawn_blocking(move || vault.setup(&pwd)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return err_resp(500, e),
            Err(e) => return err_resp(500, format!("密钥派生任务异常: {e}")),
        };
        if let Err(e) = self
            .db
            .save_vault_meta(&salt, ARGON_M_KIB, ARGON_T, ARGON_P, &wrapped)
            .await
        {
            return err_resp(500, e);
        }
        self.db
            .record_audit("VAULT_SETUP", "Argon2id+AES-256-GCM initialized")
            .await;
        self.vault_status().await
    }

    async fn vault_unlock(&self, password: &str) -> HostRpcResp {
        if let Some(secs) = self.vault.retry_after() {
            return err_resp(429, format!("密码重试过于频繁，请 {secs} 秒后再试"));
        }
        let Some(meta) = (match self.db.get_vault_meta().await {
            Ok(m) => m,
            Err(e) => return err_resp(500, e),
        }) else {
            return err_resp(400, "保险库尚未初始化");
        };
        let vault = self.vault.clone();
        let pwd = Zeroizing::new(password.to_string());
        let kdf_meta = KdfMeta {
            salt: meta.salt,
            m: meta.kdf_m,
            t: meta.kdf_t,
            p: meta.kdf_p,
            wrapped: meta.wrapped_dek,
        };
        match tokio::task::spawn_blocking(move || vault.unlock(&pwd, &kdf_meta)).await {
            Ok(Ok(true)) => {
                self.db
                    .record_audit("VAULT_UNLOCK", "30m session opened")
                    .await;
                self.vault_status().await
            }
            Ok(Ok(false)) => {
                self.db
                    .record_audit("VAULT_UNLOCK_FAIL", "invalid master password")
                    .await;
                err_resp(401, "主密码错误")
            }
            Ok(Err(e)) => err_resp(500, e),
            Err(e) => err_resp(500, format!("密钥派生任务异常: {e}")),
        }
    }

    async fn vault_lock(&self) -> HostRpcResp {
        let was_open = self.vault.lock();
        self.db
            .record_audit("VAULT_LOCK", &format!("zeroized={was_open}"))
            .await;
        self.vault_status().await
    }

    async fn vault_change_password(&self, old: &str, new: &str) -> HostRpcResp {
        if let Some(secs) = self.vault.retry_after() {
            return err_resp(429, format!("多次密码验证失败，请 {secs} 秒后重试"));
        }
        if new.len() < 8 {
            return err_resp(400, "新主密码长度至少 8 位");
        }
        let Some(meta) = (match self.db.get_vault_meta().await {
            Ok(m) => m,
            Err(e) => return err_resp(500, e),
        }) else {
            return err_resp(400, "保险库尚未初始化");
        };
        let vault = self.vault.clone();
        let old_pwd = Zeroizing::new(old.to_string());
        let new_pwd = Zeroizing::new(new.to_string());
        let kdf_meta = KdfMeta {
            salt: meta.salt,
            m: meta.kdf_m,
            t: meta.kdf_t,
            p: meta.kdf_p,
            wrapped: meta.wrapped_dek,
        };
        match tokio::task::spawn_blocking(move || vault.rewrap(&old_pwd, &new_pwd, &kdf_meta)).await
        {
            Ok(Ok(Some((new_salt, new_wrapped)))) => {
                if let Err(e) = self
                    .db
                    .save_vault_meta(&new_salt, ARGON_M_KIB, ARGON_T, ARGON_P, &new_wrapped)
                    .await
                {
                    return err_resp(500, e);
                }
                self.db
                    .record_audit("VAULT_REWRAP", "master password rotated")
                    .await;
                self.vault_status().await
            }
            Ok(Ok(None)) => {
                self.db
                    .record_audit("VAULT_REWRAP_FAIL", "wrong old master password")
                    .await;
                err_resp(401, "原主密码错误")
            }
            Ok(Err(e)) => err_resp(500, e),
            Err(e) => err_resp(500, format!("密钥派生任务异常: {e}")),
        }
    }

    async fn create_hit(&self, req: easywallet_local_shared::CreateHitReq) -> HostRpcResp {
        let addr = req.address.trim();
        let src = Zeroizing::new(req.source_secret.trim().to_string());
        if addr.is_empty() || src.is_empty() {
            return err_resp(400, "命中地址与来源凭据不能为空");
        }
        let tag = format!("hit:{}", uuid::Uuid::new_v4());
        let Some(enc_res) = self
            .vault
            .with_dek(|dek| encrypt_secret(dek, &tag, &src))
        else {
            return err_resp(403, "写入敏感命中记录前需先解锁保险库");
        };
        let enc_source = match enc_res {
            Ok(c) => format!("{tag}|{c}"),
            Err(e) => return err_resp(500, e),
        };
        let masked = mask_secret(&src);
        let chain = if req.chain.trim().is_empty() {
            "BTC".to_string()
        } else {
            req.chain.trim().to_ascii_uppercase()
        };
        match self
            .db
            .insert_hit(req.poc_id.trim(), &chain, addr, &enc_source, &masked)
            .await
        {
            Ok(item) => {
                self.db
                    .record_audit("HIT_RECORDED", &format!("id={}, poc={}", item.id, item.poc_id))
                    .await;
                ok_json(item)
            }
            Err(e) => err_resp(500, e),
        }
    }

    async fn reveal_hit(&self, id: i64) -> HostRpcResp {
        let Some(row) = (match self.db.get_hit_secret(id).await {
            Ok(r) => r,
            Err(e) => return err_resp(500, e),
        }) else {
            return err_resp(404, "命中记录不存在");
        };
        let (tag, cipher) = match row.enc_source.split_once('|') {
            Some(pair) => pair,
            None => return err_resp(500, "命中密文格式异常"),
        };
        if self.vault.remaining().is_none() {
            return err_resp(403, "保险库未解锁，禁止查看命中来源");
        }
        let plain_res = if tag.starts_with("spool:") {
            let Some(scanner) = self.scanner.as_ref() else {
                return err_resp(503, "本地控制台模式不支持本地解码");
            };
            let dec = scanner.decrypt_spooled_hit(tag, cipher);
            if let Ok(ref plain) = dec {
                let new_tag = format!("hit:{}", uuid::Uuid::new_v4());
                if let Some(Ok(re_enc)) = self
                    .vault
                    .with_dek(|dek| encrypt_secret(dek, &new_tag, plain))
                {
                    let _ = self
                        .db
                        .update_hit_enc_source(id, &format!("{new_tag}|{re_enc}"))
                        .await;
                }
            }
            dec
        } else {
            let Some(dec_res) = self
                .vault
                .with_dek(|dek| decrypt_secret(dek, tag, cipher))
            else {
                return err_resp(403, "保险库未解锁，禁止查看命中来源");
            };
            dec_res
        };
        match plain_res {
            Ok(plain) => {
                self.db
                    .record_audit("HIT_REVEAL", &format!("id={id}"))
                    .await;
                ok_json(RevealHitResp {
                    id,
                    poc_id: row.item.poc_id,
                    address: row.item.address,
                    decrypted_source: plain.to_string(),
                })
            }
            Err(e) => err_resp(500, e),
        }
    }

    async fn add_egress_domain(&self, domain: &str, note: &str) -> HostRpcResp {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_valid_custom_domain(&clean) {
            return err_resp(400, "域名格式无效（仅支持合法精确公网 FQDN，禁止通配符/本地/IP 地址）");
        }
        match self.db.add_egress_domain(&clean, note.trim()).await {
            Ok(item) => {
                self.db
                    .record_audit("EGRESS_DOMAIN_ADD", &format!("domain={clean}"))
                    .await;
                ok_json(item)
            }
            Err(e) => {
                if e.to_ascii_lowercase().contains("unique") {
                    err_resp(409, "该域名已在出站白名单中")
                } else {
                    err_resp(500, e)
                }
            }
        }
    }
}
