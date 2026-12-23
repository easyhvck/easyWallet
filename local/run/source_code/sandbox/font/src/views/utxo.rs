use crate::api::{api_get, api_post_empty, fmt_commas, tr, AppStore, Lang};
use dioxus::prelude::*;
use easywallet_local_shared::UtxoStatusResp;
use gloo_timers::future::TimeoutFuture;

const DUMPADDR_INIT_SH: &str = include_str!("../../assets/dumpaddr/init.sh");
const DUMPADDR_MAIN_PY: &str = include_str!("../../assets/dumpaddr/main.py");
const DIRECT_UTXO_URL: &str =
    "https://mega.nz/file/T8BXBTyK#Vx2L3Qg1ue1ET5mgt5qvnNct2vgg_xy-tRUwTJh2p8o";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptTab {
    InitSh,
    MainPy,
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "-".to_string();
    }
    let b = bytes as f64;
    if b >= 1_073_741_824.0 {
        format!("{:.2} GB", b / 1_073_741_824.0)
    } else if b >= 1_048_576.0 {
        format!("{:.1} MB", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn status_badge_class(status: &str) -> &'static str {
    match status {
        "ready" => "badge badge-ok",
        "loading" => "badge badge-warn",
        "error" | "missing" => "badge badge-error",
        _ => "badge badge-idle",
    }
}

fn status_label(lang: Lang, status: &str) -> &'static str {
    match status {
        "ready" => tr(lang, "已加载就绪", "Ready"),
        "loading" => tr(lang, "加载中", "Loading"),
        "missing" => tr(lang, "未检测到文件", "File Missing"),
        "error" => tr(lang, "加载失败", "Load Error"),
        _ => tr(lang, "未加载", "Idle"),
    }
}

#[component]
pub fn UtxoView() -> Element {
    let store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut utxo = use_signal(UtxoStatusResp::default);
    let mut loading_status = use_signal(|| false);
    let mut reloading = use_signal(|| false);
    let mut script_tab = use_signal(|| ScriptTab::InitSh);

    let mut fetch_status = move || {
        loading_status.set(true);
        spawn(async move {
            if let Ok(st) = api_get::<UtxoStatusResp>("/api/utxo/status").await {
                utxo.set(st);
            }
            loading_status.set(false);
        });
    };

    use_effect(move || {
        fetch_status();
        spawn(async move {
            loop {
                TimeoutFuture::new(5000).await;
                if let Ok(st) = api_get::<UtxoStatusResp>("/api/utxo/status").await {
                    utxo.set(st);
                }
            }
        });
    });

    let st = utxo();
    let count_i64 = i64::try_from(st.loaded_count).unwrap_or(i64::MAX);
    let active_script = match script_tab() {
        ScriptTab::InitSh => DUMPADDR_INIT_SH,
        ScriptTab::MainPy => DUMPADDR_MAIN_PY,
    };
    let active_filename = match script_tab() {
        ScriptTab::InitSh => "dumpaddr/init.sh",
        ScriptTab::MainPy => "dumpaddr/main.py",
    };

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"UTXO地址获取\", \"UTXO Address Acquisition\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"获取全网有余额比特币 UTXO 地址集（utxo_addresses.set），下载自建节点导出工具包或使用预导出镜像。\", \"Obtain the active-balance Bitcoin UTXO address set (utxo_addresses.set) via the self-hosted export toolkit or pre-exported image.\")}"
                    }
                }
            }

            // Live UTXO Status Bar
            section {
                class: "card utxo-status-card",
                aria_label: tr(cur_lang, "当前 UTXO 地址集状态", "Current UTXO address set status"),
                div { class: "card-head",
                    div {
                        h3 { "{tr(cur_lang, \"当前主控 UTXO 地址集状态\", \"Current Master UTXO Set Status\")}" }
                        p { class: "card-desc",
                            "{tr(cur_lang, \"扫描节点需加载 utxo_addresses.set 构建 BinaryFuse8 过滤器以实现离线高速地址碰撞匹配。\", \"Worker nodes load utxo_addresses.set into a BinaryFuse8 filter for high-speed offline address matching.\")}"
                        }
                    }
                    div { class: "actions-cell",
                        span { class: status_badge_class(&st.status),
                            "{status_label(cur_lang, &st.status)}"
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-ghost btn-sm",
                            disabled: loading_status(),
                            onclick: move |_| fetch_status(),
                            "{tr(cur_lang, \"刷新状态\", \"Refresh\")}"
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary btn-sm",
                            disabled: reloading() || st.status == "loading",
                            onclick: move |_| {
                                reloading.set(true);
                                let mut s = store;
                                spawn(async move {
                                    match api_post_empty::<UtxoStatusResp>("/api/utxo/load?force=true").await {
                                        Ok(next) => {
                                            utxo.set(next);
                                            s.show_ok(tr(
                                                cur_lang,
                                                "已触发 UTXO 地址集重新加载",
                                                "Triggered UTXO address set reload",
                                            ));
                                        }
                                        Err(e) => s.show_err(e),
                                    }
                                    reloading.set(false);
                                });
                            },
                            if reloading() || st.status == "loading" {
                                "{tr(cur_lang, \"加载中…\", \"Loading…\")}"
                            } else {
                                "{tr(cur_lang, \"重新加载 UTXO\", \"Reload UTXO\")}"
                            }
                        }
                    }
                }

                div { class: "utxo-metrics",
                    div { class: "flow-box",
                        span { class: "flow-label", "{tr(cur_lang, \"已加载地址数\", \"Loaded Addresses\")}" }
                        strong { class: "utxo-metric-val",
                            if st.loaded_count > 0 {
                                "{fmt_commas(count_i64)}"
                            } else {
                                "-"
                            }
                        }
                    }
                    div { class: "flow-box",
                        span { class: "flow-label", "{tr(cur_lang, \"文件大小\", \"File Size\")}" }
                        strong { class: "utxo-metric-val", "{fmt_bytes(st.file_size_bytes)}" }
                    }
                    div { class: "flow-box",
                        span { class: "flow-label", "{tr(cur_lang, \"加载耗时\", \"Load Time\")}" }
                        strong { class: "utxo-metric-val",
                            if st.elapsed_ms > 0 {
                                "{st.elapsed_ms} ms"
                            } else {
                                "-"
                            }
                        }
                    }
                    div { class: "flow-box",
                        span { class: "flow-label", "{tr(cur_lang, \"当前检测路径\", \"Detected Path\")}" }
                        code { class: "mono text-sm utxo-path-val",
                            if st.path.is_empty() {
                                "{tr(cur_lang, \"尚未配置或文件不存在\", \"Not configured or missing\")}"
                            } else {
                                "{st.path}"
                            }
                        }
                    }
                }

                if let Some(ref err_msg) = st.error {
                    if !err_msg.is_empty() {
                        div { class: "deploy-err-banner", role: "alert", "{err_msg}" }
                    }
                }
            }

            // Two Acquisition Methods
            div { class: "about-wrap",
                // Method 1: Self-hosted Bitcoin Core + dumpaddr toolkit downloads
                section { class: "card about-card",
                    div { class: "utxo-card-title-row",
                        h2 { {tr(cur_lang, "方式一：自建 Bitcoin Core 节点导出", "Method 1: Export via Bitcoin Core Node")} }
                        span { class: "badge badge-info", "{tr(cur_lang, \"内置 dumpaddr 工具\", \"Built-in dumpaddr\")}" }
                    }
                    p {
                        "{tr(cur_lang, \"使用内置的 dumpaddr 导出工具包，在 Ubuntu 24 主机部署 Bitcoin Core 节点并调用 dumptxoutset 解析最新全网 UTXO 集合，生成无依赖纯文本地址集 utxo_addresses.set。\", \"Use the built-in dumpaddr toolkit on Ubuntu 24 to deploy Bitcoin Core, run dumptxoutset, and export all funded addresses into utxo_addresses.set.\")}"
                    }

                    div { class: "utxo-download-bar",
                        a {
                            class: "btn btn-primary",
                            href: "/api/tools/dumpaddr/bundle",
                            download: "dumpaddr.tar",
                            "{tr(cur_lang, \"下载完整工具包 (dumpaddr.tar)\", \"Download Full Toolkit (dumpaddr.tar)\")}"
                        }
                        a {
                            class: "btn btn-ghost",
                            href: "/api/tools/dumpaddr/init.sh",
                            download: "init.sh",
                            "{tr(cur_lang, \"单独下载 init.sh\", \"Download init.sh\")}"
                        }
                        a {
                            class: "btn btn-ghost",
                            href: "/api/tools/dumpaddr/main.py",
                            download: "main.py",
                            "{tr(cur_lang, \"单独下载 main.py\", \"Download main.py\")}"
                        }
                    }

                    h3 { "{tr(cur_lang, \"执行步骤（Ubuntu 24）\", \"Steps (Ubuntu 24)\")}" }
                    if cur_lang == Lang::Zh {
                        ol { class: "about-list",
                            li {
                                "下载并解压工具包："
                                code { "tar -xf dumpaddr.tar && cd dumpaddr" }
                            }
                            li {
                                "运行节点初始化脚本（snap 安装 Bitcoin Core，可选下载区块链快照加速同步至 "
                                code { "/data/bitcoin" }
                                "）："
                                code { "chmod +x init.sh && sudo ./init.sh" }
                            }
                            li {
                                "确认区块同步完成后，执行导出脚本（约耗时 5–15 分钟）："
                                code { "python3 main.py" }
                            }
                            li {
                                "脚本将在当前目录生成 "
                                code { "utxo_addresses.set" }
                                " 并自动清理临时快照文件 "
                                code { "utxo_snapshot.dat" }
                                "。"
                            }
                        }
                    } else {
                        ol { class: "about-list",
                            li {
                                "Download and extract the toolkit: "
                                code { "tar -xf dumpaddr.tar && cd dumpaddr" }
                            }
                            li {
                                "Run the node setup script (installs Bitcoin Core via snap and optionally fetches a fast-sync snapshot into "
                                code { "/data/bitcoin" }
                                "): "
                                code { "chmod +x init.sh && sudo ./init.sh" }
                            }
                            li {
                                "Once synced, export funded UTXO addresses (takes ~5–15 min): "
                                code { "python3 main.py" }
                            }
                            li {
                                "The script writes "
                                code { "utxo_addresses.set" }
                                " and removes the temporary "
                                code { "utxo_snapshot.dat" }
                                " file automatically."
                            }
                        }
                    }
                }

                // Method 2: Pre-exported direct download + placement instructions
                section { class: "card about-card",
                    div { class: "utxo-card-title-row",
                        h2 { {tr(cur_lang, "方式二：直接下载预导出地址集", "Method 2: Direct Pre-Exported Download")} }
                        span { class: "badge badge-ok", "{tr(cur_lang, \"推荐快速上手\", \"Recommended\")}" }
                    }
                    p {
                        "{tr(cur_lang, \"如果无需同步比特币全节点，可直接下载已导出的全网有余额地址快照文件（约 2.17 GB，约 5,600 万条地址），放置到目标路径后即可启动扫描。\", \"If you prefer not to sync a full Bitcoin node, download the pre-exported funded address snapshot (~2.17 GB, ~56M addresses) and place it in the configured path.\")}"
                    }

                    div { class: "utxo-download-bar",
                        a {
                            class: "btn btn-success",
                            href: "{DIRECT_UTXO_URL}",
                            target: "_blank",
                            rel: "noopener noreferrer",
                            "{tr(cur_lang, \"前往 MEGA 下载 utxo_addresses.set (~2.17 GB)\", \"Download utxo_addresses.set on MEGA (~2.17 GB)\")}"
                        }
                    }

                    h3 { "{tr(cur_lang, \"文件放置与节点配置\", \"Placement & Node Configuration\")}" }
                    if cur_lang == Lang::Zh {
                        ul { class: "about-list",
                            li {
                                strong { "远端集群部署：" }
                                "将 "
                                code { "utxo_addresses.set" }
                                " 放置到远端主机的 "
                                code { "data/utxo_addresses.set" }
                                "，并在左侧「线上部署」页面确认各主机的 UTXO 路径。"
                            }
                            li {
                                strong { "本地单机调试：" }
                                "放置到外置敏感数据目录下的 "
                                code { "utxo_addresses.set" }
                                "，随后点击本页上方「重新加载 UTXO」。"
                            }
                            li {
                                strong { "支持地址格式：" }
                                "纯文本每行一条地址，支持 "
                                code { "P2PKH (1...)" }
                                "、"
                                code { "P2SH (3...)" }
                                "、"
                                code { "Bech32 P2WPKH/P2WSH (bc1q...)" }
                                " 与 "
                                code { "Taproot P2TR (bc1p...)" }
                                "。"
                            }
                        }
                    } else {
                        ul { class: "about-list",
                            li {
                                strong { "Remote Cluster Deploy: " }
                                "Place "
                                code { "utxo_addresses.set" }
                                " at "
                                code { "data/utxo_addresses.set" }
                                " on each remote host and verify the UTXO path in the Online Deploy view."
                            }
                            li {
                                strong { "Local Standalone Mode: " }
                                "Place "
                                code { "utxo_addresses.set" }
                                " in the external data directory, then click Reload UTXO above."
                            }
                            li {
                                strong { "Supported Formats: " }
                                "One address per line — "
                                code { "P2PKH (1...)" }
                                ", "
                                code { "P2SH (3...)" }
                                ", "
                                code { "Bech32 P2WPKH/P2WSH (bc1q...)" }
                                ", and "
                                code { "Taproot P2TR (bc1p...)" }
                                "."
                            }
                        }
                    }
                }

                // Embedded script source viewer
                section { class: "card about-card about-card-full",
                    div { class: "card-head",
                        div {
                            h2 { "{tr(cur_lang, \"导出工具脚本源码预览\", \"Export Toolkit Script Preview\")}" }
                            p { class: "card-desc",
                                "{tr(cur_lang, \"可在下载执行前直接审查内置脚本的完整内容。\", \"Inspect the exact embedded scripts before downloading or executing them.\")}"
                            }
                        }
                        div { class: "subtabs", role: "tablist", aria_label: tr(cur_lang, "脚本切换", "Script selector"),
                            button {
                                r#type: "button",
                                role: "tab",
                                class: if script_tab() == ScriptTab::InitSh { "subtab active" } else { "subtab" },
                                aria_selected: if script_tab() == ScriptTab::InitSh { "true" } else { "false" },
                                onclick: move |_| script_tab.set(ScriptTab::InitSh),
                                "init.sh"
                            }
                            button {
                                r#type: "button",
                                role: "tab",
                                class: if script_tab() == ScriptTab::MainPy { "subtab active" } else { "subtab" },
                                aria_selected: if script_tab() == ScriptTab::MainPy { "true" } else { "false" },
                                onclick: move |_| script_tab.set(ScriptTab::MainPy),
                                "main.py"
                            }
                        }
                    }
                    div { class: "utxo-script-meta",
                        span { class: "mono text-sm muted", "{active_filename}" }
                        a {
                            class: "btn btn-ghost btn-sm",
                            href: if script_tab() == ScriptTab::InitSh {
                                "/api/tools/dumpaddr/init.sh"
                            } else {
                                "/api/tools/dumpaddr/main.py"
                            },
                            download: if script_tab() == ScriptTab::InitSh { "init.sh" } else { "main.py" },
                            "{tr(cur_lang, \"下载当前脚本\", \"Download This Script\")}"
                        }
                    }
                    pre { class: "log-pre utxo-code-pre", "{active_script}" }
                }
            }
        }
    }
}
