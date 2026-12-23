use crate::api::{api_get, api_post, short_id, tr, AppStore};
use dioxus::prelude::*;
use easywallet_local_shared::{
    ClusterOverview, PocCatalogResp, PocSettingsReq, ScannerNodeItem, SetNodeLimitReq,
    SetQueueLimitReq, UpdatedResp,
};
use std::collections::HashMap;

#[component]
pub fn PerfView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut queue_limit = use_signal(|| "500".to_string());
    let mut nodes = use_signal(Vec::<ScannerNodeItem>::new);
    let mut node_limits = use_signal(HashMap::<String, String>::new);
    let mut max_conc = use_signal(|| "10".to_string());
    let mut maxfile = use_signal(|| "200".to_string());
    let mut poc_running = use_signal(|| 0usize);

    let load_all = move || {
        spawn(async move {
            if let Ok(ov) = api_get::<ClusterOverview>("/api/scanner/overview").await {
                queue_limit.set(ov.queue_limit.to_string());
                let mut map = HashMap::new();
                for n in &ov.nodes {
                    map.insert(n.node_id.clone(), n.task_limit.to_string());
                }
                node_limits.set(map);
                nodes.set(ov.nodes);
            }
            if let Ok(cat) = api_get::<PocCatalogResp>("/api/pocs/catalog").await {
                max_conc.set(cat.max_concurrent.max(1).to_string());
                maxfile.set(cat.maxfile.max(10).to_string());
                poc_running.set(cat.running_count);
            }
        });
    };

    use_effect(move || {
        load_all();
    });

    let nodes_now = nodes();
    let limits_now = node_limits();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"性能与并发配置\", \"Performance & Concurrency Settings\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"调整任务队列上限、单节点并发任务配额与 POC 生成器并发参数。\", \"Tune scan queue caps, per-node task limits, and POC generator concurrency settings.\")}"
                    }
                }
            }

            div { class: "perf-grid",
                // Scanner Queue Limit
                section { class: "card perf-card",
                    h3 { "{tr(cur_lang, \"扫描队列上限\", \"Scanner Queue Limit\")}" }
                    div { class: "perf-row",
                        label { class: "perf-lbl", r#for: "perf-queue-limit",
                            "{tr(cur_lang, \"队列上限\", \"Queue Limit\")}"
                        }
                        input {
                            id: "perf-queue-limit",
                            r#type: "number",
                            min: "0",
                            inputmode: "numeric",
                            class: "perf-num",
                            value: "{queue_limit}",
                            oninput: move |e| queue_limit.set(e.value()),
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary btn-sm",
                            onclick: move |_| {
                                let Ok(v) = queue_limit().trim().parse::<i64>() else {
                                    store.show_err(tr(cur_lang, "请输入有效非负整数", "Invalid value"));
                                    return;
                                };
                                if v < 0 {
                                    store.show_err(tr(cur_lang, "请输入有效非负整数", "Invalid value"));
                                    return;
                                }
                                let prefix = tr(cur_lang, "设置成功，队列上限：", "Saved, queue limit:");
                                spawn(async move {
                                    match api_post::<_, UpdatedResp>(
                                        "/api/scanner/queue-limit",
                                        &SetQueueLimitReq { limit: v },
                                    )
                                    .await
                                    {
                                        Ok(_) => store.show_ok(format!("{prefix} {v}")),
                                        Err(e) => store.show_err(e),
                                    }
                                });
                            },
                            "{tr(cur_lang, \"保存\", \"Apply\")}"
                        }
                    }
                    p { class: "text-sm muted",
                        "{tr(cur_lang, \"设为 0 表示无限制；设定正整数可限制排队任务数量，平衡内存与调度开销。\", \"Set to 0 for unlimited. Otherwise caps queued task count to balance memory and scheduling overhead.\")}"
                    }
                }

                // Per-Node Task Limit
                section { class: "card perf-card",
                    h3 { "{tr(cur_lang, \"单节点任务上限\", \"Per-Node Task Limit\")}" }
                    if nodes_now.is_empty() {
                        div { class: "empty",
                            "{tr(cur_lang, \"等待节点连接...\", \"Waiting for nodes to connect...\")}"
                        }
                    } else {
                        for n in nodes_now {
                            {
                                let nid = n.node_id.clone();
                                let nid_in = nid.clone();
                                let nid_save = nid.clone();
                                let val = limits_now.get(&nid).cloned().unwrap_or_else(|| "0".to_string());
                                let disp = if n.hostname.is_empty() {
                                    short_id(&nid, 8)
                                } else {
                                    n.hostname.clone()
                                };
                                let is_online = n.status == "online";
                                let st_cls = if is_online { "badge badge-ok" } else { "badge badge-error" };
                                let st_txt = if is_online {
                                    tr(cur_lang, "在线", "Online")
                                } else {
                                    tr(cur_lang, "离线", "Offline")
                                };
                                let input_id = format!("node-limit-{nid}");
                                rsx! {
                                    div { key: "{nid}", class: "perf-row",
                                        label { class: "perf-lbl mono", r#for: "{input_id}", title: "{nid}", "{disp}" }
                                        span { class: "{st_cls}", "{st_txt}" }
                                        input {
                                            id: "{input_id}",
                                            r#type: "number",
                                            min: "0",
                                            inputmode: "numeric",
                                            class: "perf-num",
                                            value: "{val}",
                                            oninput: move |e| {
                                                node_limits.write().insert(nid_in.clone(), e.value());
                                            },
                                        }
                                        button {
                                            r#type: "button",
                                            class: "btn btn-primary btn-sm",
                                            onclick: move |_| {
                                                let raw = node_limits().get(&nid_save).cloned().unwrap_or_default();
                                                let Ok(v) = raw.trim().parse::<i64>() else {
                                                    store.show_err(tr(cur_lang, "请输入有效非负整数", "Invalid value"));
                                                    return;
                                                };
                                                if v < 0 {
                                                    store.show_err(tr(cur_lang, "请输入有效非负整数", "Invalid value"));
                                                    return;
                                                }
                                                let id_c = nid_save.clone();
                                                let prefix = tr(cur_lang, "设置成功，节点上限：", "Saved, node limit:");
                                                spawn(async move {
                                                    match api_post::<_, UpdatedResp>(
                                                        "/api/scanner/node-limit",
                                                        &SetNodeLimitReq { node_id: id_c, limit: v },
                                                    )
                                                    .await
                                                    {
                                                        Ok(_) => store.show_ok(format!("{prefix} {v}")),
                                                        Err(e) => store.show_err(e),
                                                    }
                                                });
                                            },
                                            "{tr(cur_lang, \"保存\", \"Apply\")}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // POC Settings
                section { class: "card perf-card",
                    h3 { "{tr(cur_lang, \"POC 生成器参数\", \"POC Generator Settings\")}" }
                    div { class: "perf-row",
                        label { class: "perf-lbl", r#for: "perf-max-conc",
                            "{tr(cur_lang, \"最大并发数\", \"Concurrent Limit\")}"
                        }
                        input {
                            id: "perf-max-conc",
                            r#type: "number",
                            min: "1",
                            max: "50",
                            inputmode: "numeric",
                            class: "perf-num",
                            value: "{max_conc}",
                            oninput: move |e| max_conc.set(e.value()),
                        }
                    }
                    div { class: "perf-row",
                        label { class: "perf-lbl", r#for: "perf-max-file",
                            "{tr(cur_lang, \"最大文件数\", \"Max Files\")}"
                        }
                        input {
                            id: "perf-max-file",
                            r#type: "number",
                            min: "10",
                            max: "100000",
                            inputmode: "numeric",
                            class: "perf-num",
                            disabled: poc_running() > 0,
                            value: "{maxfile}",
                            oninput: move |e| maxfile.set(e.value()),
                        }
                    }
                    if poc_running() > 0 {
                        p { class: "text-sm muted",
                            "{tr(cur_lang, \"有 POC 正在运行，最大文件数暂不可修改。\", \"Max files is locked while POCs are running.\")}"
                        }
                    }
                    div { class: "row-wrap",
                        button {
                            r#type: "button",
                            class: "btn btn-primary btn-sm",
                            onclick: move |_| {
                                let Ok(mc) = max_conc().trim().parse::<usize>() else {
                                    store.show_err(tr(cur_lang, "请输入有效数值", "Invalid value"));
                                    return;
                                };
                                let Ok(mf) = maxfile().trim().parse::<usize>() else {
                                    store.show_err(tr(cur_lang, "请输入有效数值", "Invalid value"));
                                    return;
                                };
                                let ok_msg = tr(cur_lang, "设置已保存", "Settings saved");
                                spawn(async move {
                                    match api_post::<_, UpdatedResp>(
                                        "/api/pocs/settings",
                                        &PocSettingsReq {
                                            max_concurrent: mc.clamp(1, 50),
                                            maxfile: mf.clamp(10, 100_000),
                                        },
                                    )
                                    .await
                                    {
                                        Ok(_) => {
                                            store.show_ok(ok_msg);
                                            load_all();
                                        }
                                        Err(e) => store.show_err(e),
                                    }
                                });
                            },
                            "{tr(cur_lang, \"应用配置\", \"Apply Settings\")}"
                        }
                    }
                }
            }
        }
    }
}
