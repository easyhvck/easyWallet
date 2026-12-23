use crate::api::{api_get, api_post, api_post_empty, fmt_commas, fmt_elapsed, tr, AppStore};
use crate::ui::ModalDialog;
use dioxus::prelude::*;
use easywallet_local_shared::{
    PocCatalogResp, PocItem, PocLogsResp, PocToggleResp, ToggleFlagReq, UpdatePocProgressReq,
    UpdatedResp,
};
use gloo_timers::future::TimeoutFuture;
use std::collections::BTreeMap;

#[component]
pub fn PocsView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut catalog = use_signal(PocCatalogResp::default);
    let mut load_error = use_signal(|| false);

    let mut detail_poc = use_signal(|| Option::<PocItem>::None);
    let mut detail_logs = use_signal(|| Option::<PocLogsResp>::None);

    let mut edit_poc = use_signal(|| Option::<PocItem>::None);
    let mut ep_index = use_signal(String::new);
    let mut ep_batch = use_signal(String::new);
    let mut ep_generated = use_signal(String::new);
    let mut ep_space = use_signal(String::new);
    let mut ime_composing = use_signal(|| false);

    let mut restart_poc = use_signal(|| Option::<PocItem>::None);

    let refresh_catalog = move || {
        spawn(async move {
            match api_get::<PocCatalogResp>("/api/pocs/catalog").await {
                Ok(c) => {
                    catalog.set(c);
                    load_error.set(false);
                }
                Err(_) => load_error.set(true),
            }
        });
    };

    use_effect(move || {
        refresh_catalog();
        spawn(async move {
            loop {
                TimeoutFuture::new(3000).await;
                if let Ok(c) = api_get::<PocCatalogResp>("/api/pocs/catalog").await {
                    catalog.set(c);
                    load_error.set(false);
                }
            }
        });
    });

    let cat = catalog();
    let run_count = cat.running_count;
    let max_conc = if cat.max_concurrent == 0 {
        10
    } else {
        cat.max_concurrent
    };
    let maxfile = if cat.maxfile == 0 { 200 } else { cat.maxfile };

    let mut grouped: BTreeMap<String, Vec<PocItem>> = BTreeMap::new();
    for poc in cat.pocs.clone() {
        let key = if !poc.product.is_empty() {
            poc.product.clone()
        } else if !poc.vendor.is_empty() {
            poc.vendor.clone()
        } else {
            tr(cur_lang, "其他", "Other").to_string()
        };
        grouped.entry(key).or_default().push(poc);
    }
    let mut groups: Vec<(String, Vec<PocItem>)> = grouped
        .into_iter()
        .map(|(k, mut list)| {
            list.sort_by(|a, b| b.public.cmp(&a.public).then_with(|| a.id.cmp(&b.id)));
            (k, list)
        })
        .collect();
    groups.sort_by(|a, b| {
        let ap = a.1.iter().any(|p| p.public);
        let bp = b.1.iter().any(|p| p.public);
        bp.cmp(&ap).then_with(|| a.0.cmp(&b.0))
    });

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"POC 生成器控制台\", \"POC Generator Console\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"管理弱熵钱包漏洞 POC 生成任务、并发槽位、进度断点与实时运行日志。\", \"Manage weak-entropy wallet POC generators, concurrency slots, checkpoints, and live logs.\")}"
                    }
                }
            }

            // Control Panel
            section { class: "card poc-ctrl-card",
                div { class: "poc-ctrl-head",
                    div { class: "row-wrap",
                        button {
                            r#type: "button",
                            class: "btn btn-ghost",
                            disabled: run_count > 0,
                            onclick: move |_| {
                                let ok_msg = tr(cur_lang, "POC 列表已重载", "POC list reloaded");
                                spawn(async move {
                                    match api_post_empty::<PocCatalogResp>("/api/pocs/reload").await {
                                        Ok(c) => {
                                            catalog.set(c);
                                            store.show_ok(ok_msg);
                                        }
                                        Err(e) => store.show_err(e),
                                    }
                                });
                            },
                            "{tr(cur_lang, \"重载 POC 列表\", \"Reload POC List\")}"
                        }
                        if run_count > 0 {
                            span { class: "text-sm muted",
                                "{tr(cur_lang, \"存在运行中任务时不可重载\", \"Stop running POCs before reloading\")}"
                            }
                        }
                    }
                    div { class: "poc-counters",
                        div { class: "poc-counter",
                            div { class: "poc-counter-val", "{run_count}" }
                            div { class: "poc-counter-lbl", "{tr(cur_lang, \"运行中\", \"Running\")}" }
                        }
                        div { class: "poc-counter",
                            div { class: "poc-counter-val", "{max_conc}" }
                            div { class: "poc-counter-lbl", "{tr(cur_lang, \"最大并发\", \"Max Slots\")}" }
                        }
                    }
                }
                div { class: "poc-output-hint",
                    {tr(cur_lang, "输出目录：", "Output → ")}
                    code { "files/waittocheck/{{poc_id}}/" }
                    " · "
                    {tr(cur_lang, "单 POC 最大缓存文件数：", "Max files per POC: ")}
                    strong { "{maxfile}" }
                }
                if !cat.last_reload_time.is_empty() {
                    div { class: "poc-reload-banner",
                        {tr(cur_lang, "最近重载：", "Last reload: ")}
                        "{cat.last_reload_time}"
                        if !cat.reload_reason.is_empty() {
                            " — {cat.reload_reason}"
                        }
                    }
                }
            }

            // POC List
            if groups.is_empty() {
                div { class: "card empty",
                    if load_error() {
                        "{tr(cur_lang, \"加载 POC 列表失败\", \"Failed to load POC list\")}"
                    } else {
                        "{tr(cur_lang, \"未找到 POC 定义，请在 POC 目录下放置 pocinfo.json。\", \"No POC definitions found. Place pocinfo.json in the POC directory.\")}"
                    }
                }
            } else {
                div { class: "poc-list",
                    for (group_name, poc_list) in groups {
                        h3 { key: "grp-{group_name}", class: "group-header", "{group_name}" }
                        for poc in poc_list {
                            {
                                let pid = poc.id.clone();
                                let poc_for_start = poc.clone();
                                let pid_stop = pid.clone();
                                let poc_for_edit = poc.clone();
                                let poc_for_detail = poc.clone();

                                let is_running = poc.running;
                                let is_finished = !is_running
                                    && poc.total_space > 0
                                    && poc.generated_count >= poc.total_space;
                                let status_cls = if is_running {
                                    "badge badge-running"
                                } else if is_finished {
                                    "badge badge-finished"
                                } else {
                                    "badge badge-idle"
                                };
                                let status_txt = if is_running {
                                    tr(cur_lang, "运行中", "Running")
                                } else if is_finished {
                                    tr(cur_lang, "已完成", "Finished")
                                } else {
                                    tr(cur_lang, "空闲", "Idle")
                                };
                                let ot_cls = if poc.output_type == "mnemonic" {
                                    "badge badge-mnemonic"
                                } else {
                                    "badge badge-privkey"
                                };
                                let pct = if poc.total_space > 0 {
                                    ((poc.generated_count as f64 / poc.total_space as f64) * 100.0)
                                        .clamp(0.0, 100.0)
                                } else {
                                    poc.progress_pct.clamp(0.0, 100.0)
                                };
                                let pct_str = format!("{pct:.4}");
                                let pct_ratio = format!("{:.6}", (pct / 100.0).clamp(0.0, 1.0));
                                let speed_txt = if poc.speed > 0.0 {
                                    format!("{:.0}/s", poc.speed)
                                } else {
                                    "—".to_string()
                                };
                                rsx! {
                                    article { key: "{pid}", class: "poc-card",
                                        div { class: "poc-top",
                                            div { class: "poc-main",
                                                h3 { "{poc.name}" }
                                                div { class: "poc-badges",
                                                    span { class: "{status_cls}", "{status_txt}" }
                                                    if !poc.output_type.is_empty() {
                                                        span { class: "{ot_cls}", "{poc.output_type}" }
                                                    }
                                                    span {
                                                        class: if poc.public { "badge badge-info" } else { "badge badge-idle" },
                                                        if poc.public {
                                                            "{tr(cur_lang, \"公开\", \"Public\")}"
                                                        } else {
                                                            "{tr(cur_lang, \"私有\", \"Private\")}"
                                                        }
                                                    }
                                                }
                                                dl { class: "poc-meta-dl",
                                                    dt { "{tr(cur_lang, \"编号\", \"ID\")}" }
                                                    dd { class: "mono", "{poc.id}" }
                                                    if !poc.speed_hint.is_empty() {
                                                        dt { "{tr(cur_lang, \"参考速率\", \"Speed\")}" }
                                                        dd { "{poc.speed_hint}" }
                                                    }
                                                    dt { "{tr(cur_lang, \"严重级别\", \"Severity\")}" }
                                                    dd {
                                                        if poc.severity.is_empty() { "—" } else { "{poc.severity}" }
                                                    }
                                                    if !poc.coverage_range.is_empty() {
                                                        dt { "{tr(cur_lang, \"覆盖范围\", \"Coverage\")}" }
                                                        dd { "{poc.coverage_range}" }
                                                    }
                                                    dt { "{tr(cur_lang, \"影响版本\", \"Versions\")}" }
                                                    dd {
                                                        if poc.affected_versions.is_empty() { "—" } else { "{poc.affected_versions}" }
                                                    }
                                                    dt { "{tr(cur_lang, \"厂商 / 产品\", \"Vendor\")}" }
                                                    dd {
                                                        if poc.vendor.is_empty() { "—" } else { "{poc.vendor}" }
                                                    }
                                                    if !poc.note.is_empty() {
                                                        dt { "{tr(cur_lang, \"说明\", \"Note\")}" }
                                                        dd { "{poc.note}" }
                                                    }
                                                }
                                            }
                                            div { class: "poc-actions",
                                                if !poc.has_generator {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-sm btn-ghost",
                                                        disabled: true,
                                                        "{tr(cur_lang, \"无生成器\", \"No Generator\")}"
                                                    }
                                                } else if is_running {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-sm btn-danger",
                                                        onclick: move |_| {
                                                            let id_c = pid_stop.clone();
                                                            spawn(async move {
                                                                let url = format!("/api/pocs/{id_c}/toggle");
                                                                match api_post::<_, PocToggleResp>(
                                                                    &url,
                                                                    &ToggleFlagReq { enabled: false },
                                                                )
                                                                .await
                                                                {
                                                                    Ok(_) => refresh_catalog(),
                                                                    Err(e) => store.show_err(e),
                                                                }
                                                            });
                                                        },
                                                        "{tr(cur_lang, \"停止\", \"Stop\")}"
                                                    }
                                                } else {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-sm btn-success",
                                                        onclick: move |_| {
                                                            if run_count >= max_conc {
                                                                let msg = tr(
                                                                    cur_lang,
                                                                    "已达并发上限",
                                                                    "Concurrent limit reached",
                                                                );
                                                                store.show_err(format!("{msg} ({max_conc})"));
                                                                return;
                                                            }
                                                            if is_finished {
                                                                restart_poc.set(Some(poc_for_start.clone()));
                                                                return;
                                                            }
                                                            let id_c = poc_for_start.id.clone();
                                                            spawn(async move {
                                                                let url = format!("/api/pocs/{id_c}/toggle");
                                                                match api_post::<_, PocToggleResp>(
                                                                    &url,
                                                                    &ToggleFlagReq { enabled: true },
                                                                )
                                                                .await
                                                                {
                                                                    Ok(_) => refresh_catalog(),
                                                                    Err(e) => store.show_err(e),
                                                                }
                                                            });
                                                        },
                                                        "{tr(cur_lang, \"启动\", \"Start\")}"
                                                    }
                                                }
                                                if !is_running {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-sm btn-ghost",
                                                        onclick: move |_| {
                                                            ep_index.set(poc_for_edit.current_index.to_string());
                                                            ep_batch.set(poc_for_edit.batch_num.to_string());
                                                            ep_generated.set(poc_for_edit.generated_count.to_string());
                                                            ep_space.set(poc_for_edit.total_space.to_string());
                                                            edit_poc.set(Some(poc_for_edit.clone()));
                                                        },
                                                        "{tr(cur_lang, \"编辑\", \"Edit\")}"
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-sm btn-ghost",
                                                    onclick: move |_| {
                                                        let id_c = poc_for_detail.id.clone();
                                                        detail_poc.set(Some(poc_for_detail.clone()));
                                                        detail_logs.set(None);
                                                        spawn(async move {
                                                            let url = format!("/api/pocs/{id_c}/logs");
                                                            if let Ok(lg) = api_get::<PocLogsResp>(&url).await {
                                                                detail_logs.set(Some(lg));
                                                            }
                                                        });
                                                    },
                                                    "{tr(cur_lang, \"详情\", \"Details\")}"
                                                }
                                            }
                                        }

                                        if poc.total_space > 0 {
                                            div { class: "poc-progress-wrap",
                                                div {
                                                    class: "progress-track",
                                                    role: "progressbar",
                                                    aria_label: tr(cur_lang, "生成进度", "Generation progress"),
                                                    aria_valuemin: "0",
                                                    aria_valuemax: "100",
                                                    aria_valuenow: "{pct_str}",
                                                    div {
                                                        class: "progress-fill",
                                                        style: "--pct: {pct_ratio}",
                                                    }
                                                }
                                                div { class: "poc-progress-meta",
                                                    span {
                                                        "{pct_str}% — {fmt_commas(poc.generated_count)} / {fmt_commas(poc.total_space)}"
                                                    }
                                                    span { "{speed_txt}" }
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

        // Detail Modal (Native top-layer <dialog>)
        if let Some(p) = detail_poc() {
            {
                let pid_refresh = p.id.clone();
                let logs_opt = detail_logs();
                let is_live = logs_opt.as_ref().is_some_and(|l| l.is_running) || p.running;
                let pct_txt = if p.total_space > 0 {
                    format!(
                        "{:.4}%",
                        ((p.generated_count as f64 / p.total_space as f64) * 100.0).clamp(0.0, 100.0)
                    )
                } else {
                    "N/A".to_string()
                };
                let log_body = match logs_opt {
                    Some(ref lg) if !lg.lines.is_empty() => lg.lines.join("\n"),
                    Some(_) => tr(cur_lang, "（暂无日志输出）", "(No log output yet)").to_string(),
                    None => tr(cur_lang, "加载中...", "Loading...").to_string(),
                };
                let ot_cls = if p.output_type == "mnemonic" {
                    "badge badge-mnemonic"
                } else {
                    "badge badge-privkey"
                };
                rsx! {
                    ModalDialog {
                        id: "poc-detail-dialog".to_string(),
                        labelled_by: "poc-detail-title".to_string(),
                        on_close: move |_| detail_poc.set(None),
                        h2 { id: "poc-detail-title", "{p.name}" }
                        div { class: "modal-info-box",
                            div { class: "modal-info-title",
                                "{tr(cur_lang, \"POC 详情信息\", \"POC Information\")}"
                            }
                            div { class: "modal-info-grid",
                                div {
                                    strong { "{tr(cur_lang, \"输出类型\", \"Output\")}: " }
                                    span { class: "{ot_cls}", "{p.output_type}" }
                                }
                                div {
                                    strong { "{tr(cur_lang, \"厂商\", \"Vendor\")}: " }
                                    if p.vendor.is_empty() { "—" } else { "{p.vendor}" }
                                }
                                div {
                                    strong { "{tr(cur_lang, \"有效熵\", \"Entropy\")}: " }
                                    if p.effective_entropy.is_empty() { "—" } else { "{p.effective_entropy}" }
                                }
                                div {
                                    strong { "{tr(cur_lang, \"输入空间\", \"Input Space\")}: " }
                                    if p.input_space.is_empty() { "—" } else { "{p.input_space}" }
                                }
                                div {
                                    strong { "{tr(cur_lang, \"参考速率\", \"Gen Speed\")}: " }
                                    if p.speed_hint.is_empty() { "—" } else { "{p.speed_hint}" }
                                }
                                div {
                                    strong { "{tr(cur_lang, \"是否已修复\", \"Fixed\")}: " }
                                    if p.is_fixed {
                                        span { class: "text-ok num", "{tr(cur_lang, \"是\", \"Yes\")}" }
                                    } else {
                                        span { class: "text-err num", "{tr(cur_lang, \"否\", \"No\")}" }
                                    }
                                }
                            }
                            if !p.root_cause.is_empty() {
                                div {
                                    strong { "{tr(cur_lang, \"成因分析\", \"Root Cause\")}: " }
                                    "{p.root_cause}"
                                }
                            }
                            if !p.source_reference.is_empty() {
                                div {
                                    strong { "{tr(cur_lang, \"参考来源\", \"Reference\")}: " }
                                    a {
                                        href: "{p.source_reference}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "accent break-all",
                                        "{p.source_reference}"
                                    }
                                }
                            }
                        }

                        div { class: "modal-stats-grid",
                            div {
                                strong { "{tr(cur_lang, \"POC 编号\", \"POC ID\")}: " }
                                span { class: "mono", "{p.id}" }
                            }
                            div {
                                strong { "{tr(cur_lang, \"状态\", \"Status\")}: " }
                                if is_live {
                                    "{tr(cur_lang, \"运行中\", \"Running\")}"
                                } else {
                                    "{tr(cur_lang, \"空闲\", \"Idle\")}"
                                }
                            }
                            div { strong { "{tr(cur_lang, \"进度\", \"Progress\")}: " } "{pct_txt}" }
                            div { strong { "{tr(cur_lang, \"已生成\", \"Generated\")}: " } "{fmt_commas(p.generated_count)}" }
                            div {
                                strong { "{tr(cur_lang, \"总空间\", \"Total Space\")}: " }
                                if p.total_space > 0 { "{fmt_commas(p.total_space)}" } else { "N/A" }
                            }
                            div { strong { "{tr(cur_lang, \"批次号\", \"Batch\")}: " } "{p.batch_num}" }
                            div {
                                strong { "{tr(cur_lang, \"运行时长\", \"Runtime\")}: " }
                                if is_live && p.started_at > 0 { "{fmt_elapsed(1)}" } else { "-" }
                            }
                            div { strong { "{tr(cur_lang, \"当前索引\", \"Index\")}: " } "{fmt_commas(p.current_index)}" }
                        }

                        div { class: "row-wrap",
                            h3 { "{tr(cur_lang, \"日志输出\", \"Log Output\")}" }
                            if is_live {
                                span { class: "badge badge-running", "{tr(cur_lang, \"实时\", \"Live\")}" }
                            }
                        }
                        pre { class: "modal-log-pre", "{log_body}" }
                        div { class: "modal-actions",
                            button {
                                r#type: "button",
                                class: "btn btn-ghost",
                                onclick: move |_| {
                                    let id_c = pid_refresh.clone();
                                    spawn(async move {
                                        let url = format!("/api/pocs/{id_c}/logs");
                                        if let Ok(lg) = api_get::<PocLogsResp>(&url).await {
                                            detail_logs.set(Some(lg));
                                        }
                                    });
                                },
                                "{tr(cur_lang, \"刷新日志\", \"Refresh Logs\")}"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                onclick: move |_| detail_poc.set(None),
                                "{tr(cur_lang, \"关闭\", \"Close\")}"
                            }
                        }
                    }
                }
            }
        }

        // Edit Progress Modal
        if let Some(p) = edit_poc() {
            {
                let pid_save = p.id.clone();
                rsx! {
                    ModalDialog {
                        id: "poc-edit-dialog".to_string(),
                        labelled_by: "poc-edit-title".to_string(),
                        on_close: move |_| edit_poc.set(None),
                        h2 { id: "poc-edit-title",
                            "{tr(cur_lang, \"编辑进度\", \"Edit Progress\")} · {p.name}"
                        }
                        p { class: "text-sm muted",
                            "{tr(cur_lang, \"修改后的进度断点将在下次启动该 POC 时生效。\", \"Updated checkpoint values take effect on the next start.\")}"
                        }
                        form {
                            class: "stack-md",
                            onsubmit: move |evt| {
                                evt.prevent_default();
                                if ime_composing() {
                                    return;
                                }
                                let idx = ep_index().trim().parse::<i64>().unwrap_or(0);
                                let batch = ep_batch().trim().parse::<i64>().unwrap_or(0);
                                let gen_cnt = ep_generated().trim().parse::<i64>().unwrap_or(0);
                                let space = ep_space().trim().parse::<i64>().unwrap_or(0);
                                let pct = if space > 0 {
                                    ((gen_cnt as f64 / space as f64) * 100.0).clamp(0.0, 100.0)
                                } else {
                                    0.0
                                };
                                let req = UpdatePocProgressReq {
                                    current_index: idx,
                                    batch_num: batch,
                                    progress_pct: pct,
                                    generated_count: gen_cnt,
                                    total_space: space,
                                };
                                let id_c = pid_save.clone();
                                let ok_msg = tr(cur_lang, "进度已更新", "Progress updated");
                                spawn(async move {
                                    let url = format!("/api/pocs/{id_c}/progress");
                                    match api_post::<_, UpdatedResp>(&url, &req).await {
                                        Ok(_) => {
                                            edit_poc.set(None);
                                            store.show_ok(ok_msg);
                                            refresh_catalog();
                                        }
                                        Err(e) => store.show_err(e),
                                    }
                                });
                            },
                            div { class: "stack-sm",
                                label { class: "field",
                                    span { class: "field-label", "{tr(cur_lang, \"当前索引\", \"Current Index\")}" }
                                    input {
                                        r#type: "number",
                                        min: "0",
                                        inputmode: "numeric",
                                        value: "{ep_index}",
                                        oncompositionstart: move |_| ime_composing.set(true),
                                        oncompositionend: move |_| ime_composing.set(false),
                                        oninput: move |e| ep_index.set(e.value()),
                                    }
                                }
                                label { class: "field",
                                    span { class: "field-label", "{tr(cur_lang, \"批次号\", \"Batch Number\")}" }
                                    input {
                                        r#type: "number",
                                        min: "0",
                                        inputmode: "numeric",
                                        value: "{ep_batch}",
                                        oncompositionstart: move |_| ime_composing.set(true),
                                        oncompositionend: move |_| ime_composing.set(false),
                                        oninput: move |e| ep_batch.set(e.value()),
                                    }
                                }
                                label { class: "field",
                                    span { class: "field-label", "{tr(cur_lang, \"已生成总数\", \"Total Generated\")}" }
                                    input {
                                        r#type: "number",
                                        min: "0",
                                        inputmode: "numeric",
                                        value: "{ep_generated}",
                                        oncompositionstart: move |_| ime_composing.set(true),
                                        oncompositionend: move |_| ime_composing.set(false),
                                        oninput: move |e| ep_generated.set(e.value()),
                                    }
                                }
                                label { class: "field",
                                    span { class: "field-label", "{tr(cur_lang, \"总空间\", \"Total Space\")}" }
                                    input {
                                        r#type: "number",
                                        min: "0",
                                        inputmode: "numeric",
                                        value: "{ep_space}",
                                        oncompositionstart: move |_| ime_composing.set(true),
                                        oncompositionend: move |_| ime_composing.set(false),
                                        oninput: move |e| ep_space.set(e.value()),
                                    }
                                }
                            }
                            div { class: "modal-actions",
                                button {
                                    r#type: "button",
                                    class: "btn btn-ghost",
                                    onclick: move |_| edit_poc.set(None),
                                    "{tr(cur_lang, \"取消\", \"Cancel\")}"
                                }
                                button {
                                    r#type: "submit",
                                    class: "btn btn-success",
                                    "{tr(cur_lang, \"保存\", \"Save\")}"
                                }
                            }
                        }
                    }
                }
            }
        }

        // Restart 100% Completed POC Confirmation Modal (autofocus safe Cancel button)
        if let Some(p) = restart_poc() {
            {
                let pid_restart = p.id.clone();
                let space_keep = p.total_space;
                rsx! {
                    ModalDialog {
                        id: "poc-restart-dialog".to_string(),
                        labelled_by: "poc-restart-title".to_string(),
                        on_close: move |_| restart_poc.set(None),
                        h2 { id: "poc-restart-title",
                            "{tr(cur_lang, \"确认重置并重新开始\", \"Confirm Reset & Restart\")}: {p.name}"
                        }
                        p { class: "muted",
                            "{tr(cur_lang, \"此 POC 已完成 100%，重新开始将会把当前进度归零并从头生成，确认继续吗？\", \"This POC has reached 100%. Restarting will reset progress to zero and begin from the start. Continue?\")}"
                        }
                        div { class: "modal-actions",
                            button {
                                r#type: "button",
                                class: "btn btn-ghost",
                                autofocus: true,
                                onclick: move |_| restart_poc.set(None),
                                "{tr(cur_lang, \"取消\", \"Cancel\")}"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-danger",
                                onclick: move |_| {
                                    let id_c = pid_restart.clone();
                                    spawn(async move {
                                        let reset_req = UpdatePocProgressReq {
                                            current_index: 0,
                                            batch_num: 0,
                                            progress_pct: 0.0,
                                            generated_count: 0,
                                            total_space: space_keep,
                                        };
                                        let reset_url = format!("/api/pocs/{id_c}/progress");
                                        if let Err(e) = api_post::<_, UpdatedResp>(&reset_url, &reset_req).await {
                                            store.show_err(e);
                                            return;
                                        }
                                        let start_url = format!("/api/pocs/{id_c}/toggle");
                                        match api_post::<_, PocToggleResp>(
                                            &start_url,
                                            &ToggleFlagReq { enabled: true },
                                        )
                                        .await
                                        {
                                            Ok(_) => {
                                                restart_poc.set(None);
                                                refresh_catalog();
                                            }
                                            Err(e) => store.show_err(e),
                                        }
                                    });
                                },
                                "{tr(cur_lang, \"重置并启动\", \"Reset & Start\")}"
                            }
                        }
                    }
                }
            }
        }
    }
}
