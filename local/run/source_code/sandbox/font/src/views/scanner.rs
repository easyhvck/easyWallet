use crate::api::{
    api_get, api_post, api_post_empty, fmt_ago, fmt_compact, fmt_uptime, short_id, tr, AppStore,
};
use dioxus::prelude::*;
use easywallet_local_shared::{
    ClusterOverview, DispatchToggleResp, ExportNowResp, NodeModeResp, NodeToggleResp,
    SwitchModeReq, SysInfoResp, ToggleFlagReq,
};
use gloo_timers::future::TimeoutFuture;
use std::collections::HashSet;

fn meter_class(pct: f64) -> &'static str {
    if pct > 85.0 {
        "meter-fill fill-danger"
    } else if pct > 60.0 {
        "meter-fill fill-warn"
    } else {
        "meter-fill fill-ok"
    }
}

#[component]
pub fn ScannerView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut sysinfo = use_signal(SysInfoResp::default);
    let mut overview = use_signal(ClusterOverview::default);
    let mut mode_switching = use_signal(HashSet::<String>::new);
    let mut master_err = use_signal(|| Option::<String>::None);

    let refresh = move || {
        spawn(async move {
            match api_get::<SysInfoResp>("/api/sysinfo").await {
                Ok(si) => {
                    sysinfo.set(si);
                    master_err.set(None);
                }
                Err(e) => {
                    sysinfo.set(SysInfoResp::default());
                    master_err.set(Some(e));
                }
            }
            match api_get::<ClusterOverview>("/api/scanner/overview").await {
                Ok(ov) => overview.set(ov),
                Err(_) => overview.set(ClusterOverview::default()),
            }
        });
    };

    use_effect(move || {
        refresh();
        spawn(async move {
            loop {
                TimeoutFuture::new(3000).await;
                match api_get::<SysInfoResp>("/api/sysinfo").await {
                    Ok(si) => {
                        sysinfo.set(si);
                        master_err.set(None);
                    }
                    Err(e) => {
                        sysinfo.set(SysInfoResp::default());
                        master_err.set(Some(e));
                    }
                }
                match api_get::<ClusterOverview>("/api/scanner/overview").await {
                    Ok(ov) => overview.set(ov),
                    Err(_) => overview.set(ClusterOverview::default()),
                }
            }
        });
    });

    let si = sysinfo();
    let ov = overview();
    let switching_now = mode_switching();
    let master_err_now = master_err();

    let cpu_pct_val = f64::from(si.cpu_usage.clamp(0.0, 100.0));
    let cpu_pct = format!("{cpu_pct_val:.0}");
    let cpu_ratio = format!("{:.4}", (cpu_pct_val / 100.0).clamp(0.0, 1.0));
    let mem_pct = if si.total_memory_mb > 0 {
        si.used_memory_mb
            .saturating_mul(100)
            .saturating_div(si.total_memory_mb)
            .min(100)
    } else {
        0
    };
    let mem_pct_f = f64::from(u32::try_from(mem_pct).unwrap_or(100));
    let mem_ratio = format!("{:.4}", (mem_pct_f / 100.0).clamp(0.0, 1.0));
    let online_count = ov.nodes.iter().filter(|n| n.status == "online").count();
    let dispatching = ov.dispatch_enabled;
    let speed_str = if ov.total_speed >= 0.5 {
        format!("{:.0}", ov.total_speed)
    } else {
        "0".to_string()
    };

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"扫描集群控制台\", \"Scanner Cluster Console\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"实时监控主控资源、分发状态及各算力节点的扫描进度与健康度。\", \"Monitor master host telemetry, task dispatch state, and worker node throughput in real time.\")}"
                    }
                }
            }

            if let Some(ref err_msg) = master_err_now {
                div { class: "deploy-err-banner", role: "alert",
                    "{err_msg}"
                }
            }

            // System Bar
            section {
                class: "sys-bar",
                aria_label: tr(cur_lang, "主服务器运行指标", "Master server telemetry"),
                span { class: "sys-item",
                    span { class: "sys-label", "{tr(cur_lang, \"主服务器\", \"Master\")}:" }
                    span { class: "sys-val",
                        if si.hostname.is_empty() { "-" } else { "{si.hostname}" }
                    }
                }
                span { class: "sys-item",
                    span { class: "sys-label", "CPU:" }
                    span { class: "sys-val",
                        if si.cpu_name.is_empty() { "-" } else { "{si.cpu_name}" }
                    }
                }
                span { class: "sys-item",
                    span { class: "sys-val", "{cpu_pct}%" }
                    span {
                        class: "meter",
                        role: "progressbar",
                        aria_label: tr(cur_lang, "CPU 使用率", "CPU utilization"),
                        aria_valuemin: "0",
                        aria_valuemax: "100",
                        aria_valuenow: "{cpu_pct}",
                        span {
                            class: "{meter_class(cpu_pct_val)}",
                            style: "--pct: {cpu_ratio}",
                        }
                    }
                }
                span { class: "sys-item",
                    span { class: "sys-label", "{tr(cur_lang, \"内存\", \"RAM\")}:" }
                    span { class: "sys-val", "{si.used_memory_mb}/{si.total_memory_mb} MB" }
                    span {
                        class: "meter",
                        role: "progressbar",
                        aria_label: tr(cur_lang, "内存使用率", "RAM utilization"),
                        aria_valuemin: "0",
                        aria_valuemax: "100",
                        aria_valuenow: "{mem_pct}",
                        span {
                            class: "{meter_class(mem_pct_f)}",
                            style: "--pct: {mem_ratio}",
                        }
                    }
                }
                span { class: "sys-item",
                    span { class: "sys-label", "{tr(cur_lang, \"运行时间\", \"Uptime\")}:" }
                    span { class: "sys-val", "{fmt_uptime(si.uptime_secs)}" }
                }
            }

            // Toolbar
            div { class: "toolbar",
                button {
                    r#type: "button",
                    class: "btn btn-success",
                    disabled: dispatching,
                    onclick: move |_| {
                        spawn(async move {
                            match api_post::<_, DispatchToggleResp>(
                                "/api/scanner/dispatch",
                                &ToggleFlagReq { enabled: true },
                            )
                            .await
                            {
                                Ok(_) => refresh(),
                                Err(e) => store.show_err(e),
                            }
                        });
                    },
                    "{tr(cur_lang, \"开始分发\", \"Start Dispatch\")}"
                }
                button {
                    r#type: "button",
                    class: "btn btn-danger",
                    disabled: !dispatching,
                    onclick: move |_| {
                        spawn(async move {
                            match api_post::<_, DispatchToggleResp>(
                                "/api/scanner/dispatch",
                                &ToggleFlagReq { enabled: false },
                            )
                            .await
                            {
                                Ok(_) => refresh(),
                                Err(e) => store.show_err(e),
                            }
                        });
                    },
                    "{tr(cur_lang, \"停止分发\", \"Stop Dispatch\")}"
                }
                button {
                    r#type: "button",
                    class: "btn btn-primary",
                    onclick: move |_| {
                        let ok_msg = tr(cur_lang, "all.json 导出成功", "all.json exported successfully");
                        let fail_prefix = tr(cur_lang, "导出失败", "Export failed");
                        spawn(async move {
                            match api_post_empty::<ExportNowResp>("/api/export/now").await {
                                Ok(_) => store.show_ok(ok_msg),
                                Err(e) => store.show_err(format!("{fail_prefix}: {e}")),
                            }
                        });
                    },
                    "{tr(cur_lang, \"导出 all.json\", \"Export all.json\")}"
                }
                span {
                    class: if dispatching { "status-pill status-running" } else { "status-pill status-idle" },
                    span {
                        class: if dispatching { "dot dot-run" } else { "dot dot-idle" },
                        aria_hidden: "true",
                    }
                    if dispatching {
                        "{tr(cur_lang, \"任务分发中\", \"Dispatching\")}"
                    } else {
                        "{tr(cur_lang, \"空闲\", \"Idle\")}"
                    }
                }
            }

            // Stat Cards
            div { class: "stat-grid",
                div { class: "card stat-card",
                    div { class: "val", "{speed_str}" }
                    div { class: "lbl", "{tr(cur_lang, \"速度 (条/秒)\", \"Speed (m/s)\")}" }
                }
                div { class: "card stat-card",
                    div { class: "val", "{fmt_compact(ov.total_scanned)}" }
                    div { class: "lbl", "{tr(cur_lang, \"已扫描\", \"Scanned\")}" }
                }
                div { class: "card stat-card",
                    div { class: "val", "{ov.total_hits}" }
                    div { class: "lbl", "{tr(cur_lang, \"命中数\", \"Hits\")}" }
                }
                div { class: "card stat-card",
                    div { class: "val", "{online_count}" }
                    div { class: "lbl", "{tr(cur_lang, \"在线节点\", \"Nodes Online\")}" }
                }
                div { class: "card stat-card",
                    div { class: "val", "{ov.pending_tasks}" }
                    div { class: "lbl", "{tr(cur_lang, \"等待任务\", \"Pending Tasks\")}" }
                }
                div { class: "card stat-card",
                    div { class: "val", "{fmt_compact(ov.completed_tasks)}" }
                    div { class: "lbl", "{tr(cur_lang, \"已完成任务\", \"Completed Tasks\")}" }
                }
            }

            // Nodes Table
            h3 { class: "section-title", "{tr(cur_lang, \"算力节点列表\", \"Worker Nodes\")}" }
            div {
                class: "table-wrap",
                tabindex: "0",
                role: "region",
                aria_label: tr(cur_lang, "算力节点状态表", "Worker nodes status table"),
                table {
                    thead {
                        tr {
                            th { scope: "col", "{tr(cur_lang, \"节点 ID\", \"Node\")}" }
                            th { scope: "col", "{tr(cur_lang, \"主机名\", \"Hostname\")}" }
                            th { scope: "col", "CPU" }
                            th { scope: "col", "GPU" }
                            th { scope: "col", "GPU%" }
                            th { scope: "col", "{tr(cur_lang, \"显存\", \"VRAM\")}" }
                            th { scope: "col", "{tr(cur_lang, \"温度\", \"Temp\")}" }
                            th { scope: "col", "{tr(cur_lang, \"速度\", \"Speed\")}" }
                            th { scope: "col", "{tr(cur_lang, \"已扫描\", \"Scanned\")}" }
                            th { scope: "col", "{tr(cur_lang, \"命中\", \"Hits\")}" }
                            th { scope: "col", "CPU%" }
                            th { scope: "col", "{tr(cur_lang, \"内存\", \"RAM\")}" }
                            th { scope: "col", "{tr(cur_lang, \"状态\", \"Status\")}" }
                            th { scope: "col", "{tr(cur_lang, \"操作\", \"Actions\")}" }
                        }
                    }
                    tbody {
                        if ov.nodes.is_empty() {
                            tr {
                                td { colspan: "14", class: "empty",
                                    "{tr(cur_lang, \"等待节点连接...\", \"Waiting for nodes to connect...\")}"
                                }
                            }
                        } else {
                            for n in ov.nodes {
                                {
                                    let nid = n.node_id.clone();
                                    let nid_toggle = nid.clone();
                                    let nid_switch = nid.clone();
                                    let is_switching = switching_now.contains(&nid);
                                    let is_gpu_mode = n.compute_mode.eq_ignore_ascii_case("gpu");
                                    let target_mode = if is_gpu_mode { "cpu" } else { "gpu" };
                                    let next_enabled = !n.enabled;
                                    let gpu_pct_str = if n.gpu_available {
                                        format!("{:.0}%", n.gpu_utilization)
                                    } else {
                                        "-".to_string()
                                    };
                                    let vram_str = if n.gpu_memory_total_mb > 0 {
                                        format!("{}/{}MB", n.gpu_memory_used_mb, n.gpu_memory_total_mb)
                                    } else {
                                        "-".to_string()
                                    };
                                    let temp_str = if n.gpu_temp_c > 0 {
                                        format!("{}°C", n.gpu_temp_c)
                                    } else {
                                        "-".to_string()
                                    };
                                    let node_speed = if n.speed > 0.0 {
                                        format!("{:.0}", n.speed)
                                    } else {
                                        "-".to_string()
                                    };
                                    let cpu_u = format!("{:.0}%", n.cpu_usage);
                                    let mem_u = format!("{:.0}%", n.memory_usage);
                                    let is_online = n.status == "online";
                                    let status_cls = if is_online { "st-on" } else { "st-off" };
                                    let status_word = if is_online {
                                        tr(cur_lang, "在线", "Online")
                                    } else {
                                        tr(cur_lang, "离线", "Offline")
                                    };
                                    let mode_btn_cls = if n.enabled {
                                        "btn btn-sm btn-ghost"
                                    } else if is_gpu_mode {
                                        "btn btn-sm btn-cpu"
                                    } else {
                                        "btn btn-sm btn-gpu"
                                    };
                                    rsx! {
                                        tr { key: "{nid}",
                                            td { class: "mono text-sm", title: "{nid}", "{short_id(&nid, 8)}" }
                                            td {
                                                if n.hostname.is_empty() { "-" } else { "{n.hostname}" }
                                            }
                                            td { class: "text-sm",
                                                if n.cpu_name.is_empty() { "-" } else { "{n.cpu_name}" }
                                            }
                                            td { class: "text-sm",
                                                if n.gpu_name.is_empty() { "-" } else { "{n.gpu_name}" }
                                            }
                                            td { class: "num", "{gpu_pct_str}" }
                                            td { class: "text-sm num", "{vram_str}" }
                                            td { class: "num", "{temp_str}" }
                                            td { class: "num", "{node_speed}" }
                                            td { class: "num", "{fmt_compact(n.total_scanned)}" }
                                            td { class: "num", "{n.total_hits}" }
                                            td { class: "num", "{cpu_u}" }
                                            td { class: "num", "{mem_u}" }
                                            td { class: "{status_cls} nowrap",
                                                "{status_word} · {fmt_ago(n.last_heartbeat_age_secs)}"
                                            }
                                            td {
                                                div { class: "actions-cell",
                                                    button {
                                                        r#type: "button",
                                                        class: if n.enabled { "btn btn-sm btn-danger" } else { "btn btn-sm btn-success" },
                                                        onclick: move |_| {
                                                            let id_c = nid_toggle.clone();
                                                            spawn(async move {
                                                                let url = format!("/api/scanner/nodes/{id_c}/toggle");
                                                                match api_post::<_, NodeToggleResp>(
                                                                    &url,
                                                                    &ToggleFlagReq { enabled: next_enabled },
                                                                )
                                                                .await
                                                                {
                                                                    Ok(_) => refresh(),
                                                                    Err(e) => store.show_err(e),
                                                                }
                                                            });
                                                        },
                                                        if n.enabled {
                                                            "{tr(cur_lang, \"暂停\", \"Pause\")}"
                                                        } else {
                                                            "{tr(cur_lang, \"启动\", \"Start\")}"
                                                        }
                                                    }
                                                    if is_switching {
                                                        button {
                                                            r#type: "button",
                                                            class: "btn btn-sm btn-ghost",
                                                            disabled: true,
                                                            "{tr(cur_lang, \"切换中...\", \"Switching...\")}"
                                                        }
                                                    } else if n.gpu_available {
                                                        button {
                                                            r#type: "button",
                                                            class: "{mode_btn_cls}",
                                                            disabled: n.enabled,
                                                            title: if n.enabled { tr(cur_lang, "请先暂停节点", "Pause node first") } else { "" },
                                                            onclick: move |_| {
                                                                let id_c = nid_switch.clone();
                                                                mode_switching.write().insert(id_c.clone());
                                                                spawn(async move {
                                                                    let url = format!("/api/scanner/nodes/{id_c}/mode");
                                                                    match api_post::<_, NodeModeResp>(
                                                                        &url,
                                                                        &SwitchModeReq {
                                                                            compute_mode: target_mode.to_string(),
                                                                        },
                                                                    )
                                                                    .await
                                                                    {
                                                                        Ok(_) => {
                                                                            TimeoutFuture::new(5000).await;
                                                                            mode_switching.write().remove(&id_c);
                                                                            refresh();
                                                                        }
                                                                        Err(e) => {
                                                                            mode_switching.write().remove(&id_c);
                                                                            store.show_err(e);
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                            if is_gpu_mode {
                                                                "{tr(cur_lang, \"切换到 CPU\", \"Switch to CPU\")}"
                                                            } else {
                                                                "{tr(cur_lang, \"切换到 GPU\", \"Switch to GPU\")}"
                                                            }
                                                        }
                                                    } else {
                                                        button {
                                                            r#type: "button",
                                                            class: "btn btn-sm btn-ghost",
                                                            disabled: true,
                                                            title: tr(cur_lang, "该节点无可用 GPU", "No GPU available"),
                                                            "{tr(cur_lang, \"仅 CPU\", \"CPU only\")}"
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
                }
            }
        }
    }
}
