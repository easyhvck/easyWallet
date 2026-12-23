mod api;
mod ui;
mod views;

use api::{tr, AppStore, Lang, NavTab};
use dioxus::prelude::*;
use views::about::AboutView;
use views::bench::BenchView;
use views::deploy::DeployView;
use views::perf::PerfView;
use views::pocs::PocsView;
use views::results::ResultsView;
use views::scanner::ScannerView;
use views::stats::StatsView;
use views::upload::UploadView;
use views::utxo::UtxoView;

const STYLE_CSS: &str = include_str!("../assets/style.css");

fn main() {
    dioxus::launch(app);
}

fn app() -> Element {
    let mut tab = use_signal(|| NavTab::Scanner);
    let lang = use_signal(|| Lang::Zh);
    let toast = use_signal(|| Option::<(bool, String)>::None);
    let toast_seq = use_signal(|| 0u64);

    let mut store = use_context_provider(move || AppStore {
        lang,
        toast,
        toast_seq,
    });

    let cur_lang = (store.lang)();

    let nav_items: [(NavTab, &str, &str); 10] = [
        (NavTab::Scanner, "扫描器", "Scanner"),
        (NavTab::Bench, "基准测试", "Benchmark"),
        (NavTab::Hits, "命中记录", "Hits"),
        (NavTab::Stats, "统计", "Stats"),
        (NavTab::Pocs, "POC 测试", "POC Tests"),
        (NavTab::Utxo, "UTXO地址获取", "UTXO Addresses"),
        (NavTab::About, "必读", "Must Read"),
        (NavTab::Upload, "数据上传", "Upload"),
        (NavTab::Perf, "性能配置", "Performance"),
        (NavTab::Deploy, "线上部署", "Online Deploy"),
    ];

    rsx! {
        document::Link { rel: "icon", r#type: "image/svg+xml", href: "/favicon.svg" }
        document::Link { rel: "alternate icon", r#type: "image/x-icon", href: "/favicon.ico" }
        style { "{STYLE_CSS}" }
        a { class: "skip-link", href: "#main-content",
            "{tr(cur_lang, \"跳至主要内容\", \"Skip to main content\")}"
        }
        div { class: "layout layout-side",
            aside { class: "sidebar",
                div { class: "brand-block",
                    h1 { class: "logo", "easyWallet" }
                    span { class: "brand-sub",
                        "{tr(cur_lang, \"弱熵安全研究控制台\", \"Weak-Entropy Research Console\")}"
                    }
                }
                nav {
                    class: "nav-side",
                    aria_label: tr(cur_lang, "主导航", "Primary navigation"),
                    for (item_tab, zh_lbl, en_lbl) in nav_items {
                        button {
                            r#type: "button",
                            class: if tab() == item_tab { "nav-link active" } else { "nav-link" },
                            aria_current: if tab() == item_tab { Some("page") } else { None },
                            onclick: move |_| tab.set(item_tab),
                            "{tr(cur_lang, zh_lbl, en_lbl)}"
                        }
                    }
                }
                div { class: "header-actions",
                    button {
                        r#type: "button",
                        class: "lang-btn",
                        aria_label: tr(cur_lang, "切换界面语言为英文", "Switch UI language to Chinese"),
                        onclick: move |_| {
                            store.lang.set(if cur_lang == Lang::Zh {
                                Lang::En
                            } else {
                                Lang::Zh
                            });
                        },
                        "{tr(cur_lang, \"Switch to English\", \"切换为中文\")}"
                    }
                }
            }

            main { id: "main-content", class: "view-container",
                match tab() {
                    NavTab::Scanner => rsx! { ScannerView {} },
                    NavTab::Bench => rsx! { BenchView {} },
                    NavTab::Hits => rsx! { ResultsView {} },
                    NavTab::Stats => rsx! { StatsView {} },
                    NavTab::Pocs => rsx! { PocsView {} },
                    NavTab::Utxo => rsx! { UtxoView {} },
                    NavTab::About => rsx! { AboutView {} },
                    NavTab::Upload => rsx! { UploadView {} },
                    NavTab::Perf => rsx! { PerfView {} },
                    NavTab::Deploy => rsx! { DeployView {} },
                }
            }
        }

        if let Some((ok_flag, msg)) = (store.toast)() {
            div {
                class: if ok_flag { "toast toast-ok" } else { "toast toast-err" },
                role: "status",
                aria_live: "polite",
                span { "{msg}" }
                button {
                    r#type: "button",
                    class: "toast-close",
                    aria_label: tr(cur_lang, "关闭提示", "Dismiss"),
                    onclick: move |_| store.toast.set(None),
                    "×"
                }
            }
        }
    }
}
