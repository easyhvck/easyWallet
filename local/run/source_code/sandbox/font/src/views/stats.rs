use crate::api::{api_get, fmt_commas, fmt_unix_ts, short_id, tr, AppStore};
use dioxus::prelude::*;
use easywallet_local_shared::DirStatsResp;
use gloo_timers::future::TimeoutFuture;

#[component]
pub fn StatsView() -> Element {
    let store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut stats = use_signal(DirStatsResp::default);

    use_effect(move || {
        spawn(async move {
            loop {
                if let Ok(d) = api_get::<DirStatsResp>("/api/stats/dirs").await {
                    stats.set(d);
                }
                TimeoutFuture::new(5000).await;
            }
        });
    });

    let mut st = stats();
    st.by_poc.sort_by(|a, b| {
        if a.poc_id == "." {
            std::cmp::Ordering::Less
        } else if b.poc_id == "." {
            std::cmp::Ordering::Greater
        } else {
            a.poc_id.cmp(&b.poc_id)
        }
    });

    let total_files: i64 = st.by_poc.iter().map(|p| p.tasks_done).sum();
    let total_mn: i64 = st.by_poc.iter().map(|p| p.mnemonic_scanned).sum();
    let total_pk: i64 = st.by_poc.iter().map(|p| p.privkey_scanned).sum();
    let total_hits: i64 = st.by_poc.iter().map(|p| p.hits).sum();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"扫描统计\", \"Scan Statistics\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"按 POC 目录与算力节点汇总已处理文件、助记词/私钥扫描量及命中贡献。\", \"Aggregated file throughput, scanned mnemonics/private keys, and hits by POC directory and worker node.\")}"
                    }
                }
            }

            h3 { class: "section-title", "{tr(cur_lang, \"按 POC 目录统计\", \"By POC Directory\")}" }
            div {
                class: "table-wrap",
                tabindex: "0",
                role: "region",
                aria_label: tr(cur_lang, "POC 目录统计表", "POC directory statistics table"),
                table {
                    thead {
                        tr {
                            th { scope: "col", "{tr(cur_lang, \"POC 目录\", \"POC Directory\")}" }
                            th { scope: "col", "{tr(cur_lang, \"已处理文件\", \"Files Processed\")}" }
                            th { scope: "col", "{tr(cur_lang, \"助记词扫描量\", \"Mnemonics Scanned\")}" }
                            th { scope: "col", "{tr(cur_lang, \"私钥扫描量\", \"PrivKeys Scanned\")}" }
                            th { scope: "col", "{tr(cur_lang, \"目录命中\", \"Hits\")}" }
                            th { scope: "col", "{tr(cur_lang, \"去重总命中\", \"Unique Total Hits\")}" }
                            th { scope: "col", "{tr(cur_lang, \"最后更新\", \"Last Update\")}" }
                        }
                    }
                    tbody {
                        if st.by_poc.is_empty() {
                            tr {
                                td { colspan: "7", class: "empty",
                                    "{tr(cur_lang, \"暂无统计数据\", \"No statistics yet\")}"
                                }
                            }
                        } else {
                            for p in st.by_poc.clone() {
                                tr { key: "{p.poc_id}",
                                    td {
                                        strong {
                                            if p.poc_id == "." {
                                                "{tr(cur_lang, \"（根目录）\", \"(root)\")}"
                                            } else {
                                                "{p.poc_id}"
                                            }
                                        }
                                    }
                                    td { class: "num", "{p.tasks_done}" }
                                    td { class: "num", "{fmt_commas(p.mnemonic_scanned)}" }
                                    td { class: "num", "{fmt_commas(p.privkey_scanned)}" }
                                    td { class: "num", "{p.hits}" }
                                    td { class: "num muted", "-" }
                                    td { class: "text-sm muted nowrap", "{fmt_unix_ts(p.last_updated)}" }
                                }
                            }
                            tr { class: "total-row",
                                td { "{tr(cur_lang, \"合计\", \"Total\")}" }
                                td { class: "num", "{total_files}" }
                                td { class: "num", "{fmt_commas(total_mn)}" }
                                td { class: "num", "{fmt_commas(total_pk)}" }
                                td { class: "num", "{total_hits}" }
                                td { class: "num text-ok", "{st.unique_total_hits}" }
                                td {}
                            }
                        }
                    }
                }
            }

            h3 { class: "section-title", "{tr(cur_lang, \"各节点贡献\", \"Per-Node Contribution\")}" }
            div {
                class: "table-wrap",
                tabindex: "0",
                role: "region",
                aria_label: tr(cur_lang, "各节点贡献统计表", "Per-node contribution table"),
                table {
                    thead {
                        tr {
                            th { scope: "col", "{tr(cur_lang, \"节点\", \"Node\")}" }
                            th { scope: "col", "POC" }
                            th { scope: "col", "{tr(cur_lang, \"完成任务数\", \"Tasks Done\")}" }
                            th { scope: "col", "{tr(cur_lang, \"已扫描量\", \"Scanned\")}" }
                            th { scope: "col", "{tr(cur_lang, \"命中数\", \"Hits\")}" }
                            th { scope: "col", "{tr(cur_lang, \"最后活跃\", \"Last Activity\")}" }
                        }
                    }
                    tbody {
                        if st.by_node.is_empty() {
                            tr {
                                td { colspan: "6", class: "empty",
                                    "{tr(cur_lang, \"暂无节点数据\", \"No node data yet\")}"
                                }
                            }
                        } else {
                            for (idx, n) in st.by_node.into_iter().enumerate() {
                                tr { key: "{idx}",
                                    td { class: "mono",
                                        strong { "{short_id(&n.node_id, 12)}" }
                                    }
                                    td { "{n.poc_id}" }
                                    td { class: "num", "{n.tasks_done}" }
                                    td { class: "num", "{fmt_commas(n.scanned)}" }
                                    td { class: "num", "{n.hits}" }
                                    td { class: "text-sm muted nowrap", "{fmt_unix_ts(n.last_activity)}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
