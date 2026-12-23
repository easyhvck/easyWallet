use crate::api::{api_delete, api_get, api_post, tr, AppStore};
use dioxus::prelude::*;
use easywallet_local_shared::{
    ActionOkResp, AddEgressDomainReq, DeletedResp, EgressDomainItem, SaveUploadConfigsReq,
    TriggerUploadReq, UploadConfigUpdate, UploadLogItem, UploadStatusResp, UploadTriggerResp,
    PASSWORD_MASK,
};
use gloo_timers::future::TimeoutFuture;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Default)]
struct UploadFormRow {
    file_key: String,
    enabled: bool,
    target_url: String,
    token: String,
    interval_secs: u64,
}

#[component]
pub fn UploadView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut rows = use_signal(|| {
        vec![UploadFormRow {
            file_key: "tuomin_all.json".to_string(),
            enabled: false,
            target_url: String::new(),
            token: String::new(),
            interval_secs: 120,
        }]
    });
    let mut logs = use_signal(Vec::<UploadLogItem>::new);
    let mut saving = use_signal(|| false);
    let mut save_msg = use_signal(String::new);
    let mut triggering = use_signal(HashSet::<String>::new);
    let mut last_result = use_signal(HashMap::<String, (bool, String)>::new);

    let mut domains = use_signal(Vec::<EgressDomainItem>::new);
    let mut new_domain = use_signal(String::new);
    let mut ime_composing = use_signal(|| false);

    let refresh_domains = move || {
        spawn(async move {
            if let Ok(list) = api_get::<Vec<EgressDomainItem>>("/api/egress/domains").await {
                domains.set(list);
            }
        });
    };

    use_effect(move || {
        spawn(async move {
            if let Ok(st) = api_get::<UploadStatusResp>("/api/upload/status").await {
                let mapped: Vec<UploadFormRow> = st
                    .configs
                    .into_iter()
                    .filter(|c| c.file_key == "tuomin_all.json")
                    .map(|c| UploadFormRow {
                        file_key: c.file_key,
                        enabled: c.enabled,
                        target_url: c.target_url,
                        token: if c.has_token {
                            PASSWORD_MASK.to_string()
                        } else {
                            String::new()
                        },
                        interval_secs: c.interval_secs.max(10),
                    })
                    .collect();
                if !mapped.is_empty() {
                    rows.set(mapped);
                }
                logs.set(st.logs);
            }
            if let Ok(list) = api_get::<Vec<EgressDomainItem>>("/api/egress/domains").await {
                domains.set(list);
            }
            loop {
                TimeoutFuture::new(5000).await;
                if let Ok(st) = api_get::<UploadStatusResp>("/api/upload/status").await {
                    logs.set(st.logs);
                }
            }
        });
    });

    let build_save_req = move || -> SaveUploadConfigsReq {
        SaveUploadConfigsReq {
            configs: rows()
                .into_iter()
                .map(|r| UploadConfigUpdate {
                    file_key: r.file_key,
                    enabled: r.enabled,
                    target_url: r.target_url,
                    token: r.token,
                    interval_secs: r.interval_secs.clamp(10, 86_400),
                })
                .collect(),
        }
    };

    let current_rows = rows();
    let triggering_now = triggering();
    let results_now = last_result();
    let current_logs = logs();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"数据上传配置\", \"Data Upload Configuration\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"配置脱敏数据 tuomin_all.json 自动同步至远程 HTTPS 接收接口（如 easyHvck 看板）。支持 Bearer / X-Api-Key 鉴权与定时轮询。\", \"Configure automatic HTTPS sync of redacted tuomin_all.json telemetry (e.g. easyHvck dashboard) with Bearer / X-Api-Key auth and polling interval.\")}"
                    }
                }
            }

            // Config cards
            div { class: "config-grid",
                for (idx, cfg) in current_rows.into_iter().enumerate() {
                    {
                        let fk = cfg.file_key.clone();
                        let fk_trigger = fk.clone();
                        let is_trig = triggering_now.contains(&fk);
                        let res_opt = results_now.get(&fk).cloned();
                        rsx! {
                            section { key: "{fk}", class: "card config-card",
                                div { class: "config-header",
                                    span { class: "file-badge", "{fk}" }
                                    label { class: "toggle-label",
                                        input {
                                            r#type: "checkbox",
                                            checked: cfg.enabled,
                                            onchange: move |e| {
                                                let checked = e.checked();
                                                if let Some(item) = rows.write().get_mut(idx) {
                                                    item.enabled = checked;
                                                }
                                            },
                                        }
                                        span { "{tr(cur_lang, \"启用定时上传\", \"Enabled\")}" }
                                    }
                                }
                                div { class: "config-fields",
                                    label { class: "field",
                                        span { class: "field-label", "{tr(cur_lang, \"上传 URL (HTTPS)\", \"Upload URL (HTTPS)\")}" }
                                        input {
                                            r#type: "url",
                                            inputmode: "url",
                                            placeholder: "https://example.com/api/update",
                                            value: "{cfg.target_url}",
                                            oncompositionstart: move |_| ime_composing.set(true),
                                            oncompositionend: move |_| ime_composing.set(false),
                                            oninput: move |e| {
                                                let v = e.value();
                                                if let Some(item) = rows.write().get_mut(idx) {
                                                    item.target_url = v;
                                                }
                                            },
                                        }
                                    }
                                    label { class: "field",
                                        span { class: "field-label", "{tr(cur_lang, \"Bearer 令牌\", \"Bearer Token\")}" }
                                        input {
                                            r#type: "password",
                                            autocomplete: "off",
                                            placeholder: tr(cur_lang, "输入目标服务端校验令牌", "your-secret-token"),
                                            value: "{cfg.token}",
                                            oninput: move |e| {
                                                let v = e.value();
                                                if let Some(item) = rows.write().get_mut(idx) {
                                                    item.token = v;
                                                }
                                            },
                                        }
                                    }
                                    label { class: "field field-short",
                                        span { class: "field-label", "{tr(cur_lang, \"轮询间隔 (秒)\", \"Interval (sec)\")}" }
                                        input {
                                            r#type: "number",
                                            min: "10",
                                            max: "86400",
                                            inputmode: "numeric",
                                            value: "{cfg.interval_secs}",
                                            oninput: move |e| {
                                                if let Ok(v) = e.value().trim().parse::<u64>() {
                                                    if let Some(item) = rows.write().get_mut(idx) {
                                                        item.interval_secs = v;
                                                    }
                                                }
                                            },
                                        }
                                    }
                                }
                                div { class: "row-wrap",
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary btn-sm",
                                        disabled: is_trig,
                                        onclick: move |_| {
                                            let key_c = fk_trigger.clone();
                                            let save_req = build_save_req();
                                            let ok_lbl = tr(cur_lang, "上传成功", "Upload successful");
                                            let fail_lbl = tr(cur_lang, "上传失败", "Upload failed");
                                            triggering.write().insert(key_c.clone());
                                            last_result.write().remove(&key_c);
                                            spawn(async move {
                                                if let Err(e) = api_post::<_, ActionOkResp>("/api/upload/config", &save_req).await {
                                                    last_result.write().insert(key_c.clone(), (false, e));
                                                    triggering.write().remove(&key_c);
                                                    return;
                                                }
                                                match api_post::<_, UploadTriggerResp>(
                                                    "/api/upload/trigger",
                                                    &TriggerUploadReq { file_key: key_c.clone() },
                                                )
                                                .await
                                                {
                                                    Ok(resp) => {
                                                        let msg = if resp.ok {
                                                            ok_lbl.to_string()
                                                        } else if !resp.message.is_empty() {
                                                            resp.message
                                                        } else {
                                                            fail_lbl.to_string()
                                                        };
                                                        last_result.write().insert(key_c.clone(), (resp.ok, msg));
                                                        if let Ok(st) = api_get::<UploadStatusResp>("/api/upload/status").await {
                                                            logs.set(st.logs);
                                                        }
                                                    }
                                                    Err(e) => {
                                                        last_result.write().insert(key_c.clone(), (false, e));
                                                    }
                                                }
                                                triggering.write().remove(&key_c);
                                            });
                                        },
                                        if is_trig {
                                            "{tr(cur_lang, \"上传中...\", \"Uploading...\")}"
                                        } else {
                                            "{tr(cur_lang, \"立即上传\", \"Upload Now\")}"
                                        }
                                    }
                                    if let Some((ok_f, msg)) = res_opt {
                                        span {
                                            class: if ok_f { "text-sm text-ok" } else { "text-sm text-err" },
                                            "{msg}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Save Button
            div { class: "row-wrap",
                button {
                    r#type: "button",
                    class: "btn btn-success",
                    disabled: saving(),
                    onclick: move |_| {
                        let req = build_save_req();
                        let saved_lbl = tr(cur_lang, "配置已保存", "Configuration saved");
                        saving.set(true);
                        save_msg.set(String::new());
                        spawn(async move {
                            match api_post::<_, ActionOkResp>("/api/upload/config", &req).await {
                                Ok(_) => {
                                    save_msg.set(saved_lbl.to_string());
                                    saving.set(false);
                                    TimeoutFuture::new(3000).await;
                                    save_msg.set(String::new());
                                }
                                Err(e) => {
                                    saving.set(false);
                                    store.show_err(e);
                                }
                            }
                        });
                    },
                    "{tr(cur_lang, \"保存配置\", \"Save Configuration\")}"
                }
                if !save_msg().is_empty() {
                    span { class: "text-sm text-ok", role: "status", "{save_msg}" }
                }
            }

            // Logs
            h3 { class: "section-title", "{tr(cur_lang, \"最近上传日志\", \"Recent Upload Logs\")}" }
            div {
                class: "table-wrap",
                tabindex: "0",
                role: "region",
                aria_label: tr(cur_lang, "最近上传日志表", "Recent upload logs table"),
                table {
                    thead {
                        tr {
                            th { scope: "col", "{tr(cur_lang, \"时间\", \"Time\")}" }
                            th { scope: "col", "{tr(cur_lang, \"文件\", \"File\")}" }
                            th { scope: "col", "{tr(cur_lang, \"结果\", \"Result\")}" }
                            th { scope: "col", "{tr(cur_lang, \"消息\", \"Message\")}" }
                        }
                    }
                    tbody {
                        if current_logs.is_empty() {
                            tr {
                                td { colspan: "4", class: "empty",
                                    "{tr(cur_lang, \"暂无上传日志\", \"No upload logs yet\")}"
                                }
                            }
                        } else {
                            for (idx, lg) in current_logs.into_iter().enumerate() {
                                tr { key: "{idx}",
                                    td { class: "text-sm muted nowrap", "{lg.timestamp}" }
                                    td {
                                        span { class: "file-badge file-badge-sm", "{lg.file_key}" }
                                    }
                                    td {
                                        span {
                                            class: if lg.ok { "badge badge-running" } else { "badge badge-error" },
                                            if lg.ok {
                                                "{tr(cur_lang, \"成功\", \"OK\")}"
                                            } else {
                                                "{tr(cur_lang, \"失败\", \"FAIL\")}"
                                            }
                                        }
                                    }
                                    td { class: "text-sm muted break-all cell-wide",
                                        "{lg.message}"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Collapsible HTTPS Upload Domain Allowlist (P0-5 controlled egress)
            details { class: "allowlist-details",
                summary {
                    "{tr(cur_lang, \"HTTPS 上传目标域名白名单（如遇受控出站拦截可在此添加域名）\", \"HTTPS Upload Domain Allowlist (Add custom upload hostnames here)\")}"
                }
                form {
                    class: "allowlist-form",
                    onsubmit: move |evt| {
                        evt.prevent_default();
                        if ime_composing() {
                            return;
                        }
                        let dom = new_domain().trim().to_string();
                        if dom.is_empty() {
                            return;
                        }
                        let ok_msg = tr(cur_lang, "已添加到白名单", "Domain allowlisted");
                        spawn(async move {
                            match api_post::<_, EgressDomainItem>(
                                "/api/egress/domains",
                                &AddEgressDomainReq {
                                    domain: dom,
                                    note: "upload target".to_string(),
                                },
                            )
                            .await
                            {
                                Ok(_) => {
                                    new_domain.set(String::new());
                                    store.show_ok(ok_msg);
                                    refresh_domains();
                                }
                                Err(e) => store.show_err(e),
                            }
                        });
                    },
                    input {
                        r#type: "text",
                        class: "input-inline",
                        aria_label: tr(cur_lang, "新增允许出站域名", "New allowlisted domain"),
                        placeholder: "example.com",
                        value: "{new_domain}",
                        oncompositionstart: move |_| ime_composing.set(true),
                        oncompositionend: move |_| ime_composing.set(false),
                        oninput: move |e| new_domain.set(e.value()),
                    }
                    button { r#type: "submit", class: "btn btn-primary btn-sm",
                        "{tr(cur_lang, \"添加域名\", \"Add Domain\")}"
                    }
                }
                div { class: "domain-chip-list",
                    for d in domains() {
                        {
                            let did = d.id;
                            let dom_label = d.domain.clone();
                            rsx! {
                                span { key: "{did}", class: "domain-chip",
                                    span { class: "mono", "{d.domain}" }
                                    if !d.builtin {
                                        button {
                                            r#type: "button",
                                            class: "domain-chip-del",
                                            aria_label: format!(
                                                "{} {dom_label}",
                                                tr(cur_lang, "移除域名", "Remove domain")
                                            ),
                                            onclick: move |_| {
                                                spawn(async move {
                                                    let url = format!("/api/egress/domains/{did}");
                                                    match api_delete::<DeletedResp>(&url).await {
                                                        Ok(_) => refresh_domains(),
                                                        Err(e) => store.show_err(e),
                                                    }
                                                });
                                            },
                                            "×"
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
