use crate::api::{api_get, api_post, tr, AppStore, Lang};
use crate::ui::ModalDialog;
use dioxus::prelude::*;
use easywallet_local_shared::{
    BuildHostUpdate, DeployActionReq, DeployHostUpdate, DeployStatusResp, DeployTaskStatus,
    HostEnvStatus, SaveDeployHostsReq,
};
use gloo_timers::future::TimeoutFuture;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeploySubTab {
    Release,
    Hosts,
}

#[derive(Clone, PartialEq)]
struct BuildForm {
    id: String,
    name: String,
    host: String,
    port: String,
    username: String,
    password: String,
    password_set: bool,
    private_key_path: String,
    os_type: String,
    remote_build_dir: String,
    cargo_bin: String,
    note: String,
}

impl Default for BuildForm {
    fn default() -> Self {
        Self {
            id: "build-1".into(),
            name: "远端编译机".into(),
            host: String::new(),
            port: "22".into(),
            username: "ubuntu".into(),
            password: String::new(),
            password_set: false,
            private_key_path: String::new(),
            os_type: "auto".into(),
            remote_build_dir: "D:\\easyWallet\\build".into(),
            cargo_bin: "cargo".into(),
            note: String::new(),
        }
    }
}

#[derive(Clone, PartialEq)]
struct DeployForm {
    id: String,
    name: String,
    host: String,
    port: String,
    username: String,
    password: String,
    password_set: bool,
    private_key_path: String,
    os_type: String,
    deploy_role: String,
    remote_deploy_dir: String,
    remote_secrets_dir: String,
    utxo_path: String,
    listen_addr: String,
    cluster_listen_addr: String,
    master_url: String,
    worker_mode: String,
    worker_threads: String,
    public_url: String,
    allowed_domains: String,
    note: String,
    enabled: bool,
}

impl DeployForm {
    fn new_blank(idx: usize) -> Self {
        Self {
            id: format!("deploy-{idx}"),
            name: format!("发布机 #{idx}"),
            host: String::new(),
            port: "22".into(),
            username: "ubuntu".into(),
            password: String::new(),
            password_set: false,
            private_key_path: String::new(),
            os_type: "auto".into(),
            deploy_role: "master_worker".into(),
            remote_deploy_dir: "D:\\easyWallet\\deploy".into(),
            remote_secrets_dir: String::new(),
            utxo_path: String::new(),
            listen_addr: "127.0.0.1:9021".into(),
            cluster_listen_addr: "0.0.0.0:9022".into(),
            master_url: "http://127.0.0.1:9022".into(),
            worker_mode: "auto".into(),
            worker_threads: "0".into(),
            public_url: String::new(),
            allowed_domains: String::new(),
            note: String::new(),
            enabled: true,
        }
    }
}

fn sync_forms_from_status(
    st: &DeployStatusResp,
    mut build_form: Signal<BuildForm>,
    mut deploy_forms: Signal<Vec<DeployForm>>,
) {
    let b = &st.build_host;
    build_form.set(BuildForm {
        id: b.id.clone(),
        name: b.name.clone(),
        host: b.host.clone(),
        port: b.port.to_string(),
        username: b.username.clone(),
        password: String::new(),
        password_set: b.password_set,
        private_key_path: b.private_key_path.clone(),
        os_type: b.os_type.clone(),
        remote_build_dir: b.remote_build_dir.clone(),
        cargo_bin: b.cargo_bin.clone(),
        note: b.note.clone(),
    });
    deploy_forms.set(
        st.deploy_hosts
            .iter()
            .map(|d| DeployForm {
                id: d.id.clone(),
                name: d.name.clone(),
                host: d.host.clone(),
                port: d.port.to_string(),
                username: d.username.clone(),
                password: String::new(),
                password_set: d.password_set,
                private_key_path: d.private_key_path.clone(),
                os_type: d.os_type.clone(),
                deploy_role: d.deploy_role.clone(),
                remote_deploy_dir: d.remote_deploy_dir.clone(),
                remote_secrets_dir: d.remote_secrets_dir.clone(),
                utxo_path: d.utxo_path.clone(),
                listen_addr: d.listen_addr.clone(),
                cluster_listen_addr: d.cluster_listen_addr.clone(),
                master_url: d.master_url.clone(),
                worker_mode: d.worker_mode.clone(),
                worker_threads: d.worker_threads.to_string(),
                public_url: d.public_url.clone(),
                allowed_domains: d.allowed_domains.clone(),
                note: d.note.clone(),
                enabled: d.enabled,
            })
            .collect(),
    );
}

#[component]
pub fn DeployView() -> Element {
    let mut store = use_context::<AppStore>();
    let lang = (store.lang)();

    let mut sub_tab = use_signal(|| DeploySubTab::Release);
    let mut status = use_signal(|| Option::<DeployStatusResp>::None);
    let mut build_form = use_signal(BuildForm::default);
    let mut deploy_forms = use_signal(Vec::<DeployForm>::new);
    let mut initialized = use_signal(|| false);
    let mut saving = use_signal(|| false);
    let mut confirm_deploy = use_signal(|| false);

    let fetch_status = move |sync_inputs: bool| {
        spawn(async move {
            if let Ok(st) = api_get::<DeployStatusResp>("/api/deploy/status").await {
                if sync_inputs || !initialized() {
                    sync_forms_from_status(&st, build_form, deploy_forms);
                    initialized.set(true);
                }
                status.set(Some(st));
            }
        });
    };

    use_effect(move || {
        fetch_status(true);
    });

    use_future(move || async move {
        loop {
            let delay_ms = match status() {
                Some(ref s) if s.task_status == DeployTaskStatus::Running => 1500,
                _ => 5000,
            };
            TimeoutFuture::new(delay_ms).await;
            if let Ok(st) = api_get::<DeployStatusResp>("/api/deploy/status").await {
                status.set(Some(st));
            }
        }
    });

    let trigger_task = move |url: &'static str, ok_zh: &'static str, ok_en: &'static str| {
        spawn(async move {
            let res = api_post::<_, DeployStatusResp>(
                url,
                &DeployActionReq {
                    host_id: None,
                    action: None,
                },
            )
            .await;
            match res {
                Ok(st) => {
                    status.set(Some(st));
                    store.show_ok(tr(lang, ok_zh, ok_en));
                }
                Err(e) => store.show_err(e),
            }
        });
    };

    let save_all = move |_| {
        let bf = build_form();
        let dfs = deploy_forms();
        saving.set(true);
        spawn(async move {
            let req = SaveDeployHostsReq {
                build_host: BuildHostUpdate {
                    id: bf.id,
                    name: bf.name,
                    host: bf.host,
                    port: bf.port.trim().parse().unwrap_or(22),
                    username: bf.username,
                    password: if bf.password.is_empty() {
                        None
                    } else {
                        Some(bf.password)
                    },
                    private_key_path: bf.private_key_path,
                    os_type: bf.os_type,
                    remote_build_dir: bf.remote_build_dir,
                    cargo_bin: bf.cargo_bin,
                    note: bf.note,
                },
                deploy_hosts: dfs
                    .into_iter()
                    .map(|d| DeployHostUpdate {
                        id: d.id,
                        name: d.name,
                        host: d.host,
                        port: d.port.trim().parse().unwrap_or(22),
                        username: d.username,
                        password: if d.password.is_empty() {
                            None
                        } else {
                            Some(d.password)
                        },
                        private_key_path: d.private_key_path,
                        os_type: d.os_type,
                        deploy_role: d.deploy_role,
                        remote_deploy_dir: d.remote_deploy_dir,
                        remote_secrets_dir: d.remote_secrets_dir,
                        utxo_path: d.utxo_path,
                        listen_addr: d.listen_addr,
                        cluster_listen_addr: d.cluster_listen_addr,
                        master_url: d.master_url,
                        worker_mode: d.worker_mode,
                        worker_threads: d.worker_threads.trim().parse().unwrap_or(0),
                        public_url: d.public_url,
                        allowed_domains: d.allowed_domains,
                        note: d.note,
                        enabled: d.enabled,
                    })
                    .collect(),
            };
            match api_post::<_, DeployStatusResp>("/api/deploy/hosts", &req).await {
                Ok(st) => {
                    sync_forms_from_status(&st, build_form, deploy_forms);
                    status.set(Some(st));
                    store.show_ok(tr(
                        lang,
                        "主机配置已保存到本地外置 deploy_config.json",
                        "Host configuration saved to external deploy_config.json",
                    ));
                }
                Err(e) => store.show_err(e),
            }
            saving.set(false);
        });
    };

    let st_opt = status();
    let is_running = st_opt
        .as_ref()
        .is_some_and(|s| s.task_status == DeployTaskStatus::Running);

    let (task_badge_cls, task_badge_txt) = match st_opt.as_ref().map(|s| s.task_status) {
        Some(DeployTaskStatus::Running) => ("badge badge-warn", tr(lang, "执行中", "Running")),
        Some(DeployTaskStatus::Success) => ("badge badge-ok", tr(lang, "已完成", "Success")),
        Some(DeployTaskStatus::Failed) => ("badge badge-error", tr(lang, "失败", "Failed")),
        _ => ("badge badge-idle", tr(lang, "空闲", "Idle")),
    };

    let build_summary = st_opt
        .as_ref()
        .map(|s| {
            if s.build_host.host.trim().is_empty() {
                tr(lang, "未配置编译机", "Build host not configured").to_string()
            } else {
                format!(
                    "{}:{} ({})",
                    s.build_host.host, s.build_host.port, s.build_host.remote_build_dir
                )
            }
        })
        .unwrap_or_else(|| tr(lang, "加载中...", "Loading...").to_string());

    let deploy_summary = st_opt
        .as_ref()
        .map(|s| {
            let active: Vec<String> = s
                .deploy_hosts
                .iter()
                .filter(|d| d.enabled && !d.host.trim().is_empty())
                .map(|d| format!("{} ({}:{} · {})", d.name, d.host, d.port, d.deploy_role))
                .collect();
            if active.is_empty() {
                tr(lang, "未配置启用的发布机", "No enabled deploy targets").to_string()
            } else {
                active.join(" / ")
            }
        })
        .unwrap_or_else(|| tr(lang, "加载中...", "Loading...").to_string());

    let artifact_summary = st_opt
        .as_ref()
        .map(|s| s.artifact_summary.clone())
        .unwrap_or_else(|| tr(lang, "加载中...", "Loading...").to_string());

    let env_items: Vec<HostEnvStatus> = st_opt
        .as_ref()
        .map(|s| {
            let mut list = Vec::new();
            if let Some(ref b) = s.build_env {
                list.push(b.clone());
            }
            list.extend(s.deploy_envs.iter().cloned());
            list
        })
        .unwrap_or_default();

    let bf = build_form();
    let dfs = deploy_forms();

    rsx! {
        div { class: "page-shell deploy-wrap",
            div { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(lang, \"线上部署\", \"Online Deploy\")}" }
                    p { class: "page-sub",
                        "{tr(lang, \"初始化远端发布环境后，点击「一键部署」自动完成编译、推送与服务验收。\", \"Initialize remote host environment, then click One-Click Deploy to build, push, and start.\")}"
                    }
                }
            }

            // 二级页签：编译与发布 / 主机配置
            div { class: "subtabs", role: "tablist",
                button {
                    r#type: "button",
                    role: "tab",
                    aria_selected: sub_tab() == DeploySubTab::Release,
                    class: if sub_tab() == DeploySubTab::Release { "subtab active" } else { "subtab" },
                    onclick: move |_| {
                        sub_tab.set(DeploySubTab::Release);
                        fetch_status(false);
                    },
                    "{tr(lang, \"初始化与部署\", \"Init & Deploy\")}"
                }
                button {
                    r#type: "button",
                    role: "tab",
                    aria_selected: sub_tab() == DeploySubTab::Hosts,
                    class: if sub_tab() == DeploySubTab::Hosts { "subtab active" } else { "subtab" },
                    onclick: move |_| {
                        sub_tab.set(DeploySubTab::Hosts);
                        fetch_status(false);
                    },
                    "{tr(lang, \"主机配置\", \"Host Config\")}"
                }
            }

            if confirm_deploy() {
                ModalDialog {
                    id: "deploy-confirm-dialog".to_string(),
                    labelled_by: "deploy-confirm-title".to_string(),
                    on_close: move |()| confirm_deploy.set(false),
                    h3 { id: "deploy-confirm-title",
                        "{tr(lang, \"确认执行：一键部署\", \"Confirm One-Click Deploy\")}"
                    }
                    p { class: "card-desc",
                        "{tr(lang, \"将在编译机编译最新 Release 产物，随后推送至已启用的发布机并幂等初始化、重启与健康检查（已有远端数据库与密钥绝不被覆盖）。\", \"This will compile Release binaries on the build host, push artifacts to enabled targets, and start services with health checks (existing remote DB & secrets are never overwritten).\")}"
                    }
                    div { class: "modal-info-box",
                        div { class: "modal-info-title",
                            "{tr(lang, \"本次部署摘要\", \"Deployment Summary\")}"
                        }
                        div { class: "text-sm mono break-all",
                            {tr(lang, "编译机：", "Build: ")}
                            "{build_summary}"
                        }
                        div { class: "text-sm mono break-all",
                            {tr(lang, "发布机：", "Targets: ")}
                            "{deploy_summary}"
                        }
                    }
                    div { class: "modal-actions",
                        button {
                            r#type: "button",
                            class: "btn btn-ghost",
                            onclick: move |_| confirm_deploy.set(false),
                            "{tr(lang, \"取消\", \"Cancel\")}"
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary",
                            onclick: move |_| {
                                confirm_deploy.set(false);
                                trigger_task(
                                    "/api/deploy/run-all",
                                    "已启动一键部署任务",
                                    "One-Click Deploy started",
                                );
                            },
                            "{tr(lang, \"确认部署\", \"Confirm Deploy\")}"
                        }
                    }
                }
            }

            if sub_tab() == DeploySubTab::Release {
                // 1. 初始化发布环节
                section { class: "card",
                    div { class: "deploy-head",
                        div {
                            h3 { "{tr(lang, \"1. 初始化发布环境\", \"1. Initialize Deploy Environment\")}" }
                            p { class: "card-desc",
                                "{tr(lang, \"检测编译机与发布机的 SSH 连通性、GPU 与工具链；一键安装必要系统软件、准备运行目录并执行系统优化（主/工作节点仅负责任务调度与计算，不部署远端 Web，Web 控制台仅在本地运行）。\", \"Probe SSH, GPU, and toolchains; install essential runtime packages, prepare directories, and apply host optimizations (master/worker nodes handle compute & dispatch only; Web runs locally).\")}"
                            }
                        }
                        div { class: "row-wrap",
                            button {
                                r#type: "button",
                                class: "btn btn-sm btn-ghost",
                                disabled: is_running,
                                onclick: move |_| {
                                    trigger_task(
                                        "/api/deploy/check-env",
                                        "已启动发布主机环境检测",
                                        "Host environment check started",
                                    );
                                },
                                "{tr(lang, \"检测发布机环境\", \"Check Host Env\")}"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-sm btn-primary",
                                disabled: is_running,
                                onclick: move |_| {
                                    trigger_task(
                                        "/api/deploy/init-env",
                                        "已启动远端发布环境初始化",
                                        "Host environment initialization started",
                                    );
                                },
                                "{tr(lang, \"一键初始化发布机\", \"Init Deploy Host\")}"
                            }
                        }
                    }

                    if env_items.is_empty() {
                        div { class: "empty",
                            "{tr(lang, \"点击「检测发布机环境」查看远端主机状态，或直接点击「一键初始化发布机」完成初始化准备。\", \"Click Check Host Env to inspect remote hosts, or click Init Deploy Host to prepare runtime directories and dependencies.\")}"
                        }
                    } else {
                        div { class: "deploy-env-grid",
                            for env in &env_items {
                                { render_env_card(lang, env) }
                            }
                        }
                    }
                }

                // 2. 一键部署
                section { class: "card",
                    div { class: "deploy-head",
                        div {
                            h3 { "{tr(lang, \"2. 一键部署上线\", \"2. One-Click Deploy\")}" }
                            p { class: "card-desc",
                                "{tr(lang, \"凭据仅保存在本地外置 deploy_config.json；远端编译 Release 制品后自动推送至发布机并完成启动验收。\", \"Credentials stay in local external deploy_config.json; compiles Release binaries, pushes artifacts, and verifies startup automatically.\")}"
                            }
                        }
                        div { class: "row-wrap",
                            span { class: "{task_badge_cls}", "{task_badge_txt}" }
                            if let Some(ref s) = st_opt {
                                if !s.task_name.is_empty() {
                                    span { class: "text-sm muted", "{s.task_name}" }
                                }
                            }
                        }
                    }

                    div { class: "deploy-flow",
                        div { class: "flow-box",
                            div { class: "flow-label", "{tr(lang, \"1. 远端编译机\", \"1. Build Host\")}" }
                            div { class: "flow-val mono break-all", "{build_summary}" }
                        }
                        div { class: "flow-box",
                            div { class: "flow-label", "{tr(lang, \"2. 本地发布制品\", \"2. Local Artifact\")}" }
                            div { class: "flow-val mono break-all", "{artifact_summary}" }
                            if let Some(ref s) = st_opt {
                                if let Some(ref built_at) = s.artifact_built_at {
                                    div { class: "flow-sub mono", "{built_at}" }
                                }
                            }
                        }
                        div { class: "flow-box",
                            div { class: "flow-label", "{tr(lang, \"3. 发布运行主机\", \"3. Deploy Targets\")}" }
                            div { class: "flow-val mono break-all", "{deploy_summary}" }
                        }
                    }

                    if let Some(ref s) = st_opt {
                        if let Some(ref err) = s.last_error {
                            div { class: "deploy-error-box", role: "alert", "{err}" }
                        }
                    }

                    div { class: "deploy-primary-action",
                        button {
                            r#type: "button",
                            class: "btn btn-primary",
                            disabled: is_running,
                            onclick: move |_| confirm_deploy.set(true),
                            if is_running {
                                "{tr(lang, \"部署执行中...\", \"Deploying...\")}"
                            } else {
                                "{tr(lang, \"一键部署\", \"One-Click Deploy\")}"
                            }
                        }
                    }
                }

                // 3. 实时部署日志
                section { class: "card",
                    div { class: "deploy-head",
                        div {
                            h3 { "{tr(lang, \"实时部署日志\", \"Live Deploy Logs\")}" }
                            if let Some(ref s) = st_opt {
                                if s.started_at.is_some() || s.finished_at.is_some() {
                                    div { class: "card-desc mono",
                                        if let Some(ref sa) = s.started_at {
                                            {tr(lang, "开始：", "Start: ")}
                                            "{sa}"
                                        }
                                        if let Some(ref fa) = s.finished_at {
                                            "  |  "
                                            {tr(lang, "结束：", "End: ")}
                                            "{fa}"
                                        }
                                    }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-sm btn-ghost",
                            onclick: move |_| fetch_status(false),
                            "{tr(lang, \"刷新状态\", \"Refresh\")}"
                        }
                    }
                    pre { class: "deploy-log",
                        if let Some(ref s) = st_opt {
                            if s.log_lines.is_empty() {
                                "{tr(lang, \"暂无部署日志。可先点击「检测发布机环境」或「一键初始化发布机」，准备就绪后点击「一键部署」。\", \"No deploy logs yet. Check or initialize host environment first, then click One-Click Deploy.\")}"
                            } else {
                                "{s.log_lines.join(\"\\n\")}"
                            }
                        } else {
                            "{tr(lang, \"加载部署状态中...\", \"Loading deploy status...\")}"
                        }
                    }
                }
            }

            if sub_tab() == DeploySubTab::Hosts {
                div { class: "host-cards-grid",
                    // 编译机配置卡片
                    section { class: "card host-card",
                        div { class: "host-card-head",
                            div { class: "host-card-title",
                                span { class: "badge badge-info", "{tr(lang, \"编译机\", \"Build\")}" }
                                h3 { "{tr(lang, \"远端编译服务器\", \"Remote Build Host\")}" }
                            }
                            div { class: "host-meta-pills",
                                if !bf.host.trim().is_empty() {
                                    span { class: "badge mono", "{bf.username}@{bf.host}:{bf.port}" }
                                } else {
                                    span { class: "badge badge-warn", "{tr(lang, \"未配置主机\", \"Unconfigured\")}" }
                                }
                                span {
                                    class: if !bf.private_key_path.trim().is_empty() || bf.password_set {
                                        "badge badge-ok"
                                    } else {
                                        "badge badge-idle"
                                    },
                                    if !bf.private_key_path.trim().is_empty() {
                                        "{tr(lang, \"SSH 密钥\", \"SSH Key\")}"
                                    } else if bf.password_set {
                                        "{tr(lang, \"已保存密码\", \"Password Saved\")}"
                                    } else {
                                        "{tr(lang, \"未设认证\", \"No Auth\")}"
                                    }
                                }
                            }
                        }
                        p { class: "card-desc",
                            "{tr(lang, \"负责拉取源码并编译目标平台 Release 二进制（支持 Windows & Linux，可与发布机共用同一台主机）。\", \"Compiles target-platform Release binaries (Windows & Linux; may share the same server as the deploy target).\")}"
                        }

                        div { class: "host-section",
                            div { class: "host-section-label", "{tr(lang, \"SSH 连接信息\", \"SSH Connection\")}" }
                            div { class: "deploy-form-grid",
                                label { class: "deploy-field",
                                    span { class: "field-label", "{tr(lang, \"主机 IP / 域名\", \"Host\")}" }
                                    input {
                                        r#type: "text",
                                        class: "mono",
                                        placeholder: "192.168.1.100",
                                        value: "{bf.host}",
                                        oninput: move |e| build_form.write().host = e.value(),
                                    }
                                }
                                div { class: "deploy-field",
                                    label { r#for: "build-port-input", "{tr(lang, \"SSH 端口 / 系统\", \"Port / OS\")}" }
                                    div { class: "inline-pair",
                                        input {
                                            id: "build-port-input",
                                            r#type: "number",
                                            min: "1",
                                            max: "65535",
                                            inputmode: "numeric",
                                            class: "inline-pair-narrow mono",
                                            value: "{bf.port}",
                                            oninput: move |e| build_form.write().port = e.value(),
                                        }
                                        select {
                                            class: "inline-pair-grow",
                                            aria_label: tr(lang, "编译机系统类型", "Build host OS type"),
                                            value: "{bf.os_type}",
                                            onchange: move |e| build_form.write().os_type = e.value(),
                                            option { value: "auto", "{tr(lang, \"自动识别\", \"Auto\")}" }
                                            option { value: "windows", "Windows" }
                                            option { value: "linux", "Linux" }
                                        }
                                    }
                                }
                                label { class: "deploy-field",
                                    span { class: "field-label", "{tr(lang, \"SSH 用户名\", \"Username\")}" }
                                    input {
                                        r#type: "text",
                                        class: "mono",
                                        autocomplete: "username",
                                        value: "{bf.username}",
                                        oninput: move |e| build_form.write().username = e.value(),
                                    }
                                }
                                label { class: "deploy-field",
                                    span { class: "field-label", "{tr(lang, \"SSH 密码\", \"SSH Password\")}" }
                                    input {
                                        r#type: "password",
                                        autocomplete: "off",
                                        placeholder: if bf.password_set {
                                            tr(lang, "已保存（留空不变）", "Saved (leave blank to keep)")
                                        } else {
                                            tr(lang, "留空则走 SSH 私钥", "Leave blank for SSH key")
                                        },
                                        value: "{bf.password}",
                                        oninput: move |e| build_form.write().password = e.value(),
                                    }
                                }
                                label { class: "deploy-field deploy-field-full",
                                    span { class: "field-label", "{tr(lang, \"SSH 私钥路径（相对 secrets/ 或绝对路径，可选）\", \"SSH Key Path (relative to secrets/ or absolute, optional)\")}" }
                                    input {
                                        r#type: "text",
                                        class: "mono",
                                        placeholder: "deploy_ssh.key",
                                        value: "{bf.private_key_path}",
                                        oninput: move |e| build_form.write().private_key_path = e.value(),
                                    }
                                }
                            }
                        }

                        div { class: "host-section",
                            div { class: "host-section-label", "{tr(lang, \"编译目录与标识\", \"Build Directory & Info\")}" }
                            div { class: "deploy-form-grid",
                                label { class: "deploy-field",
                                    span { class: "field-label", "{tr(lang, \"主机名称\", \"Name\")}" }
                                    input {
                                        r#type: "text",
                                        value: "{bf.name}",
                                        oninput: move |e| build_form.write().name = e.value(),
                                    }
                                }
                                label { class: "deploy-field",
                                    span { class: "field-label", "{tr(lang, \"远端编译目录\", \"Remote Build Dir\")}" }
                                    input {
                                        r#type: "text",
                                        class: "mono",
                                        placeholder: "D:\\easyWallet\\build",
                                        value: "{bf.remote_build_dir}",
                                        oninput: move |e| build_form.write().remote_build_dir = e.value(),
                                    }
                                }
                                label { class: "deploy-field deploy-field-full",
                                    span { class: "field-label", "{tr(lang, \"备注\", \"Note\")}" }
                                    input {
                                        r#type: "text",
                                        value: "{bf.note}",
                                        oninput: move |e| build_form.write().note = e.value(),
                                    }
                                }
                            }
                        }
                    }

                    // 发布机配置列
                    div { class: "deploy-targets-col",
                        div { class: "deploy-targets-head",
                            h3 { "{tr(lang, \"发布运行服务器\", \"Deploy Target Hosts\")}" }
                            button {
                                r#type: "button",
                                class: "btn btn-sm btn-ghost",
                                onclick: move |_| {
                                    let next_idx = deploy_forms.read().len() + 1;
                                    deploy_forms.write().push(DeployForm::new_blank(next_idx));
                                },
                                "+ {tr(lang, \"新增发布机\", \"Add Target\")}"
                            }
                        }

                        if dfs.is_empty() {
                            div { class: "card empty",
                                "{tr(lang, \"暂无发布机，点击右上角「+ 新增发布机」添加目标主机。\", \"No deploy targets configured. Click + Add Target to add one.\")}"
                            }
                        }

                        for (idx, dh) in dfs.iter().enumerate() {
                            {
                                let port_id = format!("deploy-port-{idx}");
                                let mode_id = format!("deploy-mode-{idx}");
                                rsx! {
                                    article { key: "{dh.id}-{idx}", class: "card host-card",
                                        div { class: "host-card-head",
                                            div { class: "host-card-title",
                                                label { class: "toggle-label",
                                                    input {
                                                        r#type: "checkbox",
                                                        checked: dh.enabled,
                                                        onchange: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.enabled = e.checked();
                                                            }
                                                        },
                                                    }
                                                    span { class: "badge badge-ok", "{tr(lang, \"发布机\", \"Target\")}" }
                                                    strong { "{dh.name}" }
                                                }
                                                span { class: "badge badge-info", "{dh.deploy_role}" }
                                            }
                                            div { class: "host-meta-pills",
                                                if !dh.host.trim().is_empty() {
                                                    span { class: "badge mono", "{dh.username}@{dh.host}:{dh.port}" }
                                                } else {
                                                    span { class: "badge badge-warn", "{tr(lang, \"未配置主机\", \"Unconfigured\")}" }
                                                }
                                                span {
                                                    class: if !dh.private_key_path.trim().is_empty() || dh.password_set {
                                                        "badge badge-ok"
                                                    } else {
                                                        "badge badge-idle"
                                                    },
                                                    if !dh.private_key_path.trim().is_empty() {
                                                        "{tr(lang, \"SSH 密钥\", \"SSH Key\")}"
                                                    } else if dh.password_set {
                                                        "{tr(lang, \"已保存密码\", \"Password Saved\")}"
                                                    } else {
                                                        "{tr(lang, \"未设认证\", \"No Auth\")}"
                                                    }
                                                }
                                                if dfs.len() > 1 {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-sm btn-danger",
                                                        onclick: move |_| {
                                                            deploy_forms.write().remove(idx);
                                                        },
                                                        "{tr(lang, \"删除\", \"Delete\")}"
                                                    }
                                                }
                                            }
                                        }

                                        div { class: "host-section",
                                            div { class: "host-section-label", "{tr(lang, \"SSH 连接信息\", \"SSH Connection\")}" }
                                            div { class: "deploy-form-grid",
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"主机 IP / 域名\", \"Host\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        value: "{dh.host}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.host = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                div { class: "deploy-field",
                                                    label { r#for: "{port_id}", "{tr(lang, \"SSH 端口 / 系统\", \"Port / OS\")}" }
                                                    div { class: "inline-pair",
                                                        input {
                                                            id: "{port_id}",
                                                            r#type: "number",
                                                            min: "1",
                                                            max: "65535",
                                                            inputmode: "numeric",
                                                            class: "inline-pair-narrow mono",
                                                            value: "{dh.port}",
                                                            oninput: move |e| {
                                                                if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                    item.port = e.value();
                                                                }
                                                            },
                                                        }
                                                        select {
                                                            class: "inline-pair-grow",
                                                            aria_label: tr(lang, "发布机系统类型", "Target OS type"),
                                                            value: "{dh.os_type}",
                                                            onchange: move |e| {
                                                                if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                    item.os_type = e.value();
                                                                }
                                                            },
                                                            option { value: "auto", "{tr(lang, \"自动\", \"Auto\")}" }
                                                            option { value: "windows", "Windows" }
                                                            option { value: "linux", "Linux" }
                                                        }
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"SSH 用户名\", \"Username\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        autocomplete: "username",
                                                        value: "{dh.username}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.username = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"SSH 密码\", \"SSH Password\")}" }
                                                    input {
                                                        r#type: "password",
                                                        autocomplete: "off",
                                                        placeholder: if dh.password_set {
                                                            tr(lang, "已保存（留空不变）", "Saved (leave blank to keep)")
                                                        } else {
                                                            tr(lang, "留空则走 SSH 私钥", "Leave blank for SSH key")
                                                        },
                                                        value: "{dh.password}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.password = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field deploy-field-full",
                                                    span { class: "field-label", "{tr(lang, \"SSH 私钥路径（可选）\", \"SSH Key Path (optional)\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        placeholder: "deploy_ssh.key",
                                                        value: "{dh.private_key_path}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.private_key_path = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                            }
                                        }

                                        div { class: "host-section",
                                            div { class: "host-section-label", "{tr(lang, \"运行与部署配置\", \"Runtime & Deploy Config\")}" }
                                            div { class: "deploy-form-grid",
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"节点名称\", \"Name\")}" }
                                                    input {
                                                        r#type: "text",
                                                        value: "{dh.name}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.name = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"部署角色\", \"Deploy Role\")}" }
                                                    select {
                                                        value: "{dh.deploy_role}",
                                                        onchange: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.deploy_role = e.value();
                                                            }
                                                        },
                                                        option { value: "master_worker", "{tr(lang, \"Master + Worker（全套）\", \"Master + Worker\")}" }
                                                        option { value: "worker_only", "{tr(lang, \"Worker Only（纯算力）\", \"Worker Only\")}" }
                                                        option { value: "master_only", "{tr(lang, \"Master Only（仅主控）\", \"Master Only\")}" }
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"远端部署目录\", \"Deploy Dir\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        value: "{dh.remote_deploy_dir}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.remote_deploy_dir = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"UTXO 数据路径（可选）\", \"UTXO Path (optional)\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        placeholder: "D:\\easyWallet\\code\\humanaction\\addr\\utxo_addresses.set",
                                                        value: "{dh.utxo_path}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.utxo_path = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"主控 API 监听（仅本地隧道）\", \"Master API Listen (Loopback)\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        value: "{dh.listen_addr}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.listen_addr = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"集群监听地址\", \"Cluster Listen\")}" }
                                                    input {
                                                        r#type: "text",
                                                        class: "mono",
                                                        value: "{dh.cluster_listen_addr}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.cluster_listen_addr = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                                div { class: "deploy-field",
                                                    label { r#for: "{mode_id}", "{tr(lang, \"算力模式 / 线程（0=自动）\", \"Worker Mode / Threads\")}" }
                                                    div { class: "inline-pair",
                                                        select {
                                                            id: "{mode_id}",
                                                            class: "inline-pair-grow",
                                                            value: "{dh.worker_mode}",
                                                            onchange: move |e| {
                                                                if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                    item.worker_mode = e.value();
                                                                }
                                                            },
                                                            option { value: "auto", "{tr(lang, \"自动（GPU 优先）\", \"Auto (GPU First)\")}" }
                                                            option { value: "gpu", "GPU" }
                                                            option { value: "cpu", "CPU" }
                                                        }
                                                        input {
                                                            r#type: "number",
                                                            min: "0",
                                                            inputmode: "numeric",
                                                            aria_label: tr(lang, "算力线程数", "Worker threads"),
                                                            class: "inline-pair-narrow mono",
                                                            value: "{dh.worker_threads}",
                                                            oninput: move |e| {
                                                                if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                    item.worker_threads = e.value();
                                                                }
                                                            },
                                                        }
                                                    }
                                                }
                                                label { class: "deploy-field",
                                                    span { class: "field-label", "{tr(lang, \"Master URL（Worker 回连地址）\", \"Master URL\")}" }
                                                    input {
                                                        r#type: "url",
                                                        class: "mono",
                                                        value: "{dh.master_url}",
                                                        oninput: move |e| {
                                                            if let Some(item) = deploy_forms.write().get_mut(idx) {
                                                                item.master_url = e.value();
                                                            }
                                                        },
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "card host-actions-bar",
                    div { class: "host-actions-hint",
                        "{tr(lang, \"凭据仅保存在本地外置 deploy_config.json（权限 0600），密码留空保存则保留现有密码。\", \"Credentials are saved in local external deploy_config.json (0600); leaving password blank keeps existing password.\")}"
                    }
                    div { class: "row-wrap",
                        button {
                            r#type: "button",
                            class: "btn btn-ghost",
                            onclick: move |_| {
                                let b = build_form();
                                let mut list = deploy_forms.write();
                                if let Some(first) = list.first_mut() {
                                    first.host = b.host;
                                    first.port = b.port;
                                    first.username = b.username;
                                    if !b.password.is_empty() {
                                        first.password = b.password;
                                    }
                                    first.private_key_path = b.private_key_path;
                                    first.os_type = b.os_type;
                                    store.show_ok(tr(
                                        lang,
                                        "已将编译机 SSH 参数复制到首个发布机（请点保存生效）",
                                        "Copied build host SSH settings to first deploy target (click Save)",
                                    ));
                                }
                            },
                            "{tr(lang, \"复用编译机 SSH 参数\", \"Reuse Build SSH\")}"
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary",
                            disabled: saving(),
                            onclick: save_all,
                            if saving() {
                                "{tr(lang, \"保存中...\", \"Saving...\")}"
                            } else {
                                "{tr(lang, \"保存主机配置\", \"Save Config\")}"
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render_env_card(lang: Lang, env: &HostEnvStatus) -> Element {
    let badge_cls = if env.reachable && env.ready {
        "badge badge-ok"
    } else if env.reachable {
        "badge badge-warn"
    } else {
        "badge badge-error"
    };
    let status_txt = if env.reachable && env.ready {
        tr(lang, "就绪", "Ready")
    } else if env.reachable {
        tr(lang, "待处理", "Pending")
    } else {
        tr(lang, "不可达", "Offline")
    };
    let role_label = if env.role == "build" {
        tr(lang, "编译机", "Build")
    } else {
        tr(lang, "发布机", "Target")
    };

    rsx! {
        div { class: "deploy-env-card", key: "{env.host_id}-{env.role}",
            div { class: "deploy-env-head",
                div { class: "row-wrap",
                    span { class: "badge badge-info", "{role_label}" }
                    strong { "{env.host_name}" }
                }
                span { class: "{badge_cls}", "{status_txt}" }
            }
            div { class: "text-sm", "{env.summary}" }
            if env.reachable {
                div { class: "deploy-env-meta mono",
                    if !env.os_info.is_empty() {
                        span { "OS: {env.os_info} ({env.cpu_arch})" }
                    }
                    span { "GPU: {env.gpu_info}" }
                    if !env.disk_free.is_empty() {
                        span { "{tr(lang, \"磁盘\", \"Disk\")}: {env.disk_free}" }
                    }
                    if !env.cargo_version.is_empty() {
                        span { "{env.cargo_version}" }
                    }
                    if env.role.starts_with("deploy") {
                        span {
                            "UTXO: ",
                            if env.utxo_exists {
                                "{tr(lang, \"已就绪\", \"Found\")}"
                            } else {
                                "{tr(lang, \"未检测到\", \"Missing\")}"
                            }
                        }
                        span { "{tr(lang, \"服务\", \"Service\")}: {env.service_status}" }
                    }
                }
            }
        }
    }
}
