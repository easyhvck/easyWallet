use crate::api::{api_get, api_post, api_post_empty, fmt_unix_ts, short_id, tr, AppStore};
use crate::ui::ModalDialog;
use dioxus::prelude::*;
use easywallet_local_shared::{HitRecordItem, RevealHitResp, VaultPasswordReq, VaultStatus};
use gloo_timers::future::TimeoutFuture;
use std::collections::HashMap;

#[component]
pub fn ResultsView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut results = use_signal(Vec::<HitRecordItem>::new);
    let mut loading = use_signal(|| true);
    let mut load_error = use_signal(|| false);
    let mut revealed_map = use_signal(HashMap::<i64, String>::new);

    let mut unlock_target_id = use_signal(|| Option::<i64>::None);
    let mut vault_initialized = use_signal(|| true);
    let mut vault_password = use_signal(String::new);
    let mut pw_touched = use_signal(|| false);
    let mut pw_err = use_signal(String::new);
    let mut ime_composing = use_signal(|| false);

    use_effect(move || {
        spawn(async move {
            loop {
                match api_get::<Vec<HitRecordItem>>("/api/hits").await {
                    Ok(list) => {
                        results.set(list);
                        load_error.set(false);
                    }
                    Err(_) => load_error.set(true),
                }
                loading.set(false);
                TimeoutFuture::new(5000).await;
            }
        });
    });

    let rows = results();
    let hit_count = rows.len();
    let rev_now = revealed_map();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"命中记录\", \"Hit Records\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"所有命中均按原样记录（不去重）；敏感来源经宿主机保险库加密保存，需解锁后在当前会话查看。\", \"All hits are recorded without deduplication. Sensitive sources stay encrypted on the host until unlocked.\")}"
                    }
                }
            }

            div { class: "hit-summary-bar",
                div { class: "card hit-count-card",
                    span { class: "hit-count-num", "{hit_count}" }
                    span { class: "muted", "{tr(cur_lang, \"条命中记录\", \"hit records\")}" }
                }
            }

            div {
                class: "table-wrap",
                tabindex: "0",
                role: "region",
                aria_label: tr(cur_lang, "命中记录表", "Hit records table"),
                table {
                    thead {
                        tr {
                            th { scope: "col", "{tr(cur_lang, \"地址\", \"Address\")}" }
                            th { scope: "col", "{tr(cur_lang, \"来源（助记词 / 私钥）\", \"Source (Mnemonic / Key)\")}" }
                            th { scope: "col", "POC" }
                            th { scope: "col", "{tr(cur_lang, \"节点\", \"Node\")}" }
                            th { scope: "col", "{tr(cur_lang, \"发现时间\", \"Discovered At\")}" }
                        }
                    }
                    tbody {
                        if loading() {
                            tr {
                                td { colspan: "5", class: "empty",
                                    "{tr(cur_lang, \"加载中...\", \"Loading...\")}"
                                }
                            }
                        } else if rows.is_empty() {
                            tr {
                                td { colspan: "5", class: "empty",
                                    if load_error() {
                                        "{tr(cur_lang, \"加载失败，请检查主控服务状态\", \"Load failed, check host service status\")}"
                                    } else {
                                        "{tr(cur_lang, \"暂无命中记录\", \"No hit records yet\")}"
                                    }
                                }
                            }
                        } else {
                            for r in rows {
                                {
                                    let rid = r.id;
                                    let plain_opt = rev_now.get(&rid).cloned();
                                    rsx! {
                                        tr { key: "{rid}",
                                            td { class: "mono accent break-all text-sm",
                                                if r.address.is_empty() { "-" } else { "{r.address}" }
                                            }
                                            td { class: "mono text-sm muted break-all cell-wide",
                                                if let Some(plain) = plain_opt {
                                                    span { class: "num", "{plain}" }
                                                } else {
                                                    div { class: "row-wrap",
                                                        span { "{r.masked_source}" }
                                                        button {
                                                            r#type: "button",
                                                            class: "btn btn-sm btn-ghost",
                                                            onclick: move |_| {
                                                                spawn(async move {
                                                                    let url = format!("/api/hits/{rid}/reveal");
                                                                    match api_post_empty::<RevealHitResp>(&url).await {
                                                                        Ok(resp) => {
                                                                            revealed_map.write().insert(rid, resp.decrypted_source);
                                                                        }
                                                                        Err(_) => {
                                                                            if let Ok(vs) = api_get::<VaultStatus>("/api/vault/status").await {
                                                                                vault_initialized.set(vs.initialized);
                                                                            }
                                                                            vault_password.set(String::new());
                                                                            pw_touched.set(false);
                                                                            pw_err.set(String::new());
                                                                            unlock_target_id.set(Some(rid));
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                            "{tr(cur_lang, \"解密\", \"Reveal\")}"
                                                        }
                                                    }
                                                }
                                            }
                                            td {
                                                if r.poc_id.is_empty() { "-" } else { "{r.poc_id}" }
                                            }
                                            td { class: "mono text-sm",
                                                if r.node_id.is_empty() { "-" } else { "{short_id(&r.node_id, 12)}" }
                                            }
                                            td { class: "text-sm muted nowrap",
                                                "{fmt_unix_ts(r.discovered_at)}"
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

        if let Some(target_id) = unlock_target_id() {
            {
                let cur_pw_err = pw_err();
                let show_invalid = pw_touched() && !cur_pw_err.is_empty();
                rsx! {
                    ModalDialog {
                        id: "hit-unlock-dialog".to_string(),
                        labelled_by: "hit-unlock-title".to_string(),
                        on_close: move |_| unlock_target_id.set(None),
                        h2 { id: "hit-unlock-title",
                            if vault_initialized() {
                                "{tr(cur_lang, \"输入主密码以解密命中来源\", \"Enter Master Password to Reveal Source\")}"
                            } else {
                                "{tr(cur_lang, \"首次设置本地加密口令以解密命中来源\", \"Set Local Encryption Password to Reveal Source\")}"
                            }
                        }
                        p { class: "text-sm muted",
                            "{tr(cur_lang, \"命中来源在宿主机本地加密保存，验证主密码后仅在当前页面会话展示明文。\", \"Hit sources are encrypted at rest on the host. Unlock to decrypt for this session.\")}"
                        }
                        form {
                            class: "stack-md",
                            onsubmit: move |evt| {
                                evt.prevent_default();
                                if ime_composing() {
                                    return;
                                }
                                let pw = vault_password();
                                pw_touched.set(true);
                                if pw.len() < 8 {
                                    pw_err.set(
                                        tr(cur_lang, "主密码长度至少为 8 位", "Master password must be at least 8 characters")
                                            .to_string(),
                                    );
                                    return;
                                }
                                pw_err.set(String::new());
                                let endpoint = if vault_initialized() {
                                    "/api/vault/unlock"
                                } else {
                                    "/api/vault/setup"
                                };
                                spawn(async move {
                                    match api_post::<_, VaultStatus>(endpoint, &VaultPasswordReq { password: pw }).await {
                                        Ok(_) => {
                                            let url = format!("/api/hits/{target_id}/reveal");
                                            match api_post_empty::<RevealHitResp>(&url).await {
                                                Ok(resp) => {
                                                    revealed_map.write().insert(target_id, resp.decrypted_source);
                                                    vault_password.set(String::new());
                                                    unlock_target_id.set(None);
                                                }
                                                Err(e) => {
                                                    pw_err.set(e.clone());
                                                    store.show_err(e);
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            pw_err.set(e.clone());
                                            store.show_err(e);
                                        }
                                    }
                                });
                            },
                            label { class: "field",
                                span { class: "field-label", "{tr(cur_lang, \"主密码\", \"Master Password\")}" }
                                input {
                                    r#type: "password",
                                    required: true,
                                    minlength: "8",
                                    autocomplete: if vault_initialized() { "current-password" } else { "new-password" },
                                    aria_invalid: if show_invalid { "true" } else { "false" },
                                    aria_describedby: if show_invalid { Some("hit-unlock-err") } else { None },
                                    placeholder: tr(cur_lang, "请输入至少 8 位主密码", "Enter master password (8+ chars)"),
                                    value: "{vault_password}",
                                    oncompositionstart: move |_| ime_composing.set(true),
                                    oncompositionend: move |_| ime_composing.set(false),
                                    onblur: move |_| {
                                        pw_touched.set(true);
                                        if vault_password().len() < 8 {
                                            pw_err.set(
                                                tr(cur_lang, "主密码长度至少为 8 位", "Master password must be at least 8 characters")
                                                    .to_string(),
                                            );
                                        } else {
                                            pw_err.set(String::new());
                                        }
                                    },
                                    oninput: move |e| {
                                        let v = e.value();
                                        vault_password.set(v.clone());
                                        if pw_touched() && v.len() >= 8 {
                                            pw_err.set(String::new());
                                        }
                                    },
                                }
                                if show_invalid {
                                    span { id: "hit-unlock-err", class: "field-error", role: "alert",
                                        "{cur_pw_err}"
                                    }
                                }
                            }
                            div { class: "modal-actions",
                                button {
                                    r#type: "button",
                                    class: "btn btn-ghost",
                                    onclick: move |_| unlock_target_id.set(None),
                                    "{tr(cur_lang, \"取消\", \"Cancel\")}"
                                }
                                button {
                                    r#type: "submit",
                                    class: "btn btn-primary",
                                    "{tr(cur_lang, \"解密查看\", \"Reveal\")}"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
