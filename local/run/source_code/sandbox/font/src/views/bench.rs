use crate::api::{api_get, api_post, short_id, tr, AppStore};
use dioxus::prelude::*;
use easywallet_local_shared::{
    BenchLogResp, BenchmarkRecord, BenchmarkReq, ClusterOverview, ConvertReq, ConvertResp,
    NodeModeResp, ScannerNodeItem, SwitchModeReq,
};
use gloo_timers::future::TimeoutFuture;

const LOCAL_NODE_ID: &str = "local-host-verifier";

fn log_line_class(line: &str) -> &'static str {
    if line.contains("HIT") {
        "hit"
    } else if line.starts_with("===") {
        "head"
    } else if line.contains("failed") || line.contains("timeout") {
        "warn"
    } else {
        ""
    }
}

#[component]
pub fn BenchView() -> Element {
    let mut store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    let mut nodes_data = use_signal(Vec::<ScannerNodeItem>::new);
    let mut selected_node_id = use_signal(String::new);
    let mut bench_mode = use_signal(|| "cpu".to_string());

    let mut input_type = use_signal(|| "mnemonic".to_string());
    let mut input_text = use_signal(String::new);
    let mut file_name = use_signal(String::new);
    let mut bench_running = use_signal(|| false);
    let mut log_lines = use_signal(Vec::<String>::new);

    let mut cvt_type = use_signal(|| "mnemonic".to_string());
    let mut cvt_input = use_signal(String::new);
    let mut cvt_loading = use_signal(|| false);
    let mut cvt_results = use_signal(|| Option::<ConvertResp>::None);

    let load_nodes = move || {
        spawn(async move {
            if let Ok(ov) = api_get::<ClusterOverview>("/api/scanner/overview").await {
                let cur_sel = selected_node_id();
                if let Some(found) = ov.nodes.iter().find(|n| n.node_id == cur_sel) {
                    bench_mode.set(found.compute_mode.clone());
                }
                nodes_data.set(ov.nodes);
            }
        });
    };

    use_effect(move || {
        load_nodes();
        spawn(async move {
            loop {
                TimeoutFuture::new(10000).await;
                if let Ok(ov) = api_get::<ClusterOverview>("/api/scanner/overview").await {
                    nodes_data.set(ov.nodes);
                }
            }
        });
    });

    let nodes_now = nodes_data();
    let sel_id = selected_node_id();
    let is_local = sel_id == LOCAL_NODE_ID;
    let selected_node = nodes_now.iter().find(|n| n.node_id == sel_id).cloned();

    let can_gpu = selected_node.as_ref().is_some_and(|n| n.gpu_available);
    let can_run = is_local || selected_node.as_ref().is_some_and(|n| !n.enabled);

    let (hint_text, hint_cls) = if is_local {
        (
            tr(
                cur_lang,
                "本地 CPU 校验器（无需远端 Worker）",
                "Local Host CPU verifier",
            )
            .to_string(),
            "text-sm muted",
        )
    } else if let Some(ref n) = selected_node {
        if n.enabled {
            (
                tr(
                    cur_lang,
                    "此节点正在运行任务，请先在扫描器页面暂停它。",
                    "This node is running tasks. Pause it on the Scanner page before benchmarking.",
                )
                .to_string(),
                "text-sm text-err",
            )
        } else if n.gpu_available {
            (format!("GPU: {}", n.gpu_name), "text-sm muted")
        } else {
            (
                tr(cur_lang, "仅 CPU", "CPU only").to_string(),
                "text-sm muted",
            )
        }
    } else {
        let has_online = nodes_now.iter().any(|x| x.status == "online");
        let has_paused = nodes_now.iter().any(|x| x.status == "online" && !x.enabled);
        let msg = if has_paused || !has_online {
            tr(
                cur_lang,
                "选择一个已暂停的节点或本地主控来运行基准测试",
                "Select a paused node or local host to run benchmark",
            )
        } else {
            tr(
                cur_lang,
                "所有节点正在运行任务，请先在扫描器页面暂停一个节点。",
                "All nodes are running tasks. Pause a node on the Scanner page first.",
            )
        };
        (msg.to_string(), "text-sm text-warn")
    };

    let dot_class = if bench_running() {
        "dot dot-run"
    } else if !log_lines().is_empty() {
        "dot dot-done"
    } else {
        "dot dot-idle"
    };
    let status_label = if bench_running() {
        tr(cur_lang, "运行中...", "Running...")
    } else if !log_lines().is_empty() {
        tr(cur_lang, "完成", "Done")
    } else {
        tr(cur_lang, "等待中", "Waiting")
    };

    let gpu_label = selected_node
        .as_ref()
        .filter(|n| !n.gpu_name.is_empty())
        .map(|n| format!("GPU: {}", n.gpu_name))
        .unwrap_or_default();

    let cur_bench_mode = bench_mode();
    let cur_input_type = input_type();
    let cur_cvt_type = cvt_type();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"基准测试与密钥推导\", \"Benchmark & Key Derivation\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"在本地校验器或已暂停的算力节点上测试推导链路，并支持助记词与私钥地址转换。\", \"Validate derivation pipelines on the local host verifier or a paused worker, and convert mnemonics or private keys.\")}"
                    }
                }
            }

            // Toolbar: Node selection + Mode switch
            div { class: "toolbar",
                div { class: "toolbar-grow",
                    label { class: "field-label nowrap", r#for: "bench-node-select",
                        "{tr(cur_lang, \"目标节点\", \"Target Node\")}"
                    }
                    select {
                        id: "bench-node-select",
                        class: "select-auto",
                        value: "{sel_id}",
                        onchange: move |evt| {
                            let val = evt.value();
                            selected_node_id.set(val.clone());
                            if val == LOCAL_NODE_ID {
                                bench_mode.set("cpu".to_string());
                            } else if let Some(n) = nodes_data().into_iter().find(|x| x.node_id == val) {
                                bench_mode.set(n.compute_mode);
                            }
                        },
                        option { value: "", "{tr(cur_lang, \"-- 选择节点 --\", \"-- Select a node --\")}" }
                        option { value: "{LOCAL_NODE_ID}",
                            "{tr(cur_lang, \"本地主控 (CPU 校验)\", \"Local Host (CPU Verifier)\")}"
                        }
                        for n in nodes_now {
                            {
                                let nid = n.node_id;
                                let gpu_txt = if n.gpu_name.is_empty() {
                                    tr(cur_lang, "仅 CPU", "CPU-only").to_string()
                                } else {
                                    n.gpu_name
                                };
                                let running_tag = if n.enabled {
                                    tr(cur_lang, " [运行中]", " [RUNNING]")
                                } else {
                                    ""
                                };
                                let label = format!(
                                    "{} ({}) - {}{}",
                                    if n.hostname.is_empty() { "-" } else { &n.hostname },
                                    short_id(&nid, 8),
                                    gpu_txt,
                                    running_tag
                                );
                                rsx! {
                                    option {
                                        key: "{nid}",
                                        value: "{nid}",
                                        disabled: n.enabled,
                                        "{label}"
                                    }
                                }
                            }
                        }
                    }
                    span { class: "{hint_cls}", "{hint_text}" }
                }

                div {
                    class: "mode-switch",
                    role: "group",
                    aria_label: tr(cur_lang, "计算模式切换", "Compute mode"),
                    button {
                        r#type: "button",
                        class: if cur_bench_mode.eq_ignore_ascii_case("gpu") { "active" } else { "" },
                        disabled: !can_gpu,
                        onclick: move |_| {
                            let nid = selected_node_id();
                            if nid.is_empty() || nid == LOCAL_NODE_ID {
                                return;
                            }
                            spawn(async move {
                                let url = format!("/api/scanner/nodes/{nid}/mode");
                                match api_post::<_, NodeModeResp>(
                                    &url,
                                    &SwitchModeReq { compute_mode: "gpu".to_string() },
                                )
                                .await
                                {
                                    Ok(_) => {
                                        bench_mode.set("gpu".to_string());
                                        load_nodes();
                                    }
                                    Err(e) => store.show_err(e),
                                }
                            });
                        },
                        "CUDA"
                    }
                    button {
                        r#type: "button",
                        class: if cur_bench_mode.eq_ignore_ascii_case("cpu") { "active" } else { "" },
                        disabled: selected_node.is_none() && !is_local,
                        onclick: move |_| {
                            let nid = selected_node_id();
                            if nid.is_empty() {
                                return;
                            }
                            if nid == LOCAL_NODE_ID {
                                bench_mode.set("cpu".to_string());
                                return;
                            }
                            spawn(async move {
                                let url = format!("/api/scanner/nodes/{nid}/mode");
                                match api_post::<_, NodeModeResp>(
                                    &url,
                                    &SwitchModeReq { compute_mode: "cpu".to_string() },
                                )
                                .await
                                {
                                    Ok(_) => {
                                        bench_mode.set("cpu".to_string());
                                        load_nodes();
                                    }
                                    Err(e) => store.show_err(e),
                                }
                            });
                        },
                        "CPU"
                    }
                }
                if !gpu_label.is_empty() {
                    span { class: "text-sm muted", "{gpu_label}" }
                }
            }

            // Benchmark Input
            section { class: "card stack-md",
                h3 { "{tr(cur_lang, \"基准测试输入\", \"Benchmark Input\")}" }
                div { class: "radio-group",
                    span { class: "field-label", "{tr(cur_lang, \"输入类型\", \"Input Type\")}:" }
                    for (tp, zh_l, en_l) in [
                        ("mnemonic", "助记词", "Mnemonic"),
                        ("address", "地址", "Address"),
                        ("privkey", "私钥", "PrivKey"),
                    ] {
                        label { class: "radio-option",
                            input {
                                r#type: "radio",
                                name: "bench_input_type",
                                value: "{tp}",
                                checked: cur_input_type == tp,
                                disabled: bench_running(),
                                onchange: move |_| input_type.set(tp.to_string()),
                            }
                            "{tr(cur_lang, zh_l, en_l)}"
                        }
                    }
                }
                label { class: "field",
                    span { class: "field-label", "{tr(cur_lang, \"测试样本（每行一条）\", \"Test Samples (one per line)\")}" }
                    textarea {
                        rows: "5",
                        placeholder: tr(
                            cur_lang,
                            "每行一个，根据所选类型输入：\n助记词：word1 word2 ... word12\n地址：1... / 3... / bc1q...\n私钥 (WIF/Hex)：<WIF 或 64 位 Hex 私钥>",
                            "One per line, based on selected type:\nMnemonic: word1 word2 ... word12\nAddress: 1... / 3... / bc1q...\nPrivKey (WIF/Hex): <WIF or 64-hex private key>",
                        ),
                        value: "{input_text}",
                        oninput: move |e| input_text.set(e.value()),
                    }
                }
                div { class: "row-wrap",
                    button {
                        r#type: "button",
                        class: "btn btn-primary",
                        disabled: !can_run || bench_running(),
                        onclick: move |_| {
                            let nid = selected_node_id();
                            if nid.is_empty() {
                                store.show_err(tr(cur_lang, "请先选择节点", "Select a node first"));
                                return;
                            }
                            let content = input_text().trim().to_string();
                            if content.is_empty() {
                                store.show_err(tr(cur_lang, "请输入内容", "Please enter content"));
                                return;
                            }
                            bench_running.set(true);
                            log_lines.set(Vec::new());
                            let req = BenchmarkReq {
                                node_id: nid,
                                input_type: input_type(),
                                sample_input: content,
                                depth: 3,
                            };
                            spawn(async move {
                                match api_post::<_, BenchmarkRecord>("/api/benchmarks", &req).await {
                                    Ok(_) => {
                                        for _ in 0..500u32 {
                                            if let Ok(bl) = api_get::<BenchLogResp>("/api/benchmarks/log").await {
                                                log_lines.set(bl.lines);
                                                if bl.done && !bl.running {
                                                    break;
                                                }
                                            }
                                            TimeoutFuture::new(250).await;
                                        }
                                        bench_running.set(false);
                                    }
                                    Err(e) => {
                                        bench_running.set(false);
                                        store.show_err(e);
                                    }
                                }
                            });
                        },
                        "{tr(cur_lang, \"运行测试\", \"Run Test\")}"
                    }
                    label { class: "btn btn-ghost",
                        "{tr(cur_lang, \"选择文件 (.txt)\", \"Choose File (.txt)\")}"
                        input {
                            r#type: "file",
                            accept: ".txt",
                            class: "sr-only-input",
                            onchange: move |evt| {
                                let files = evt.files();
                                if let Some(first) = files.into_iter().next() {
                                    let fname = first.name();
                                    file_name.set(fname);
                                    let fail_prefix = tr(cur_lang, "读取文件失败", "Failed to read file");
                                    spawn(async move {
                                        match first.read_string().await {
                                            Ok(txt) => input_text.set(txt),
                                            Err(e) => store.show_err(format!("{fail_prefix}: {e}")),
                                        }
                                    });
                                }
                            },
                        }
                    }
                    if !file_name().is_empty() {
                        span { class: "text-sm muted mono", "{file_name}" }
                    }
                }
            }

            // Run Log
            section { class: "card",
                div { class: "card-head",
                    h3 { "{tr(cur_lang, \"运行日志\", \"Run Log\")}" }
                    div { class: "row-wrap text-sm",
                        span { class: "{dot_class}", aria_hidden: "true" }
                        span { class: "muted", "{status_label}" }
                    }
                }
                div { class: "log-box",
                    if log_lines().is_empty() {
                        div { class: "empty",
                            "{tr(cur_lang, \"点击「运行测试」查看推导日志\", \"Click \\\"Run Test\\\" to see derivation log\")}"
                        }
                    } else {
                        for (idx, line) in log_lines().into_iter().enumerate() {
                            div { key: "{idx}", class: "{log_line_class(&line)}", "{line}" }
                        }
                    }
                }
            }

            // Converter
            section { class: "card stack-md",
                h3 { "{tr(cur_lang, \"私钥 / 助记词 转换器\", \"PrivKey / Mnemonic Converter\")}" }
                div { class: "radio-group",
                    span { class: "field-label", "{tr(cur_lang, \"转换方向\", \"Mode\")}:" }
                    label { class: "radio-option",
                        input {
                            r#type: "radio",
                            name: "cvt_type",
                            value: "mnemonic",
                            checked: cur_cvt_type == "mnemonic",
                            onchange: move |_| cvt_type.set("mnemonic".to_string()),
                        }
                        "{tr(cur_lang, \"助记词 → 私钥 + 地址\", \"Mnemonic → PrivKey + Address\")}"
                    }
                    label { class: "radio-option",
                        input {
                            r#type: "radio",
                            name: "cvt_type",
                            value: "privkey",
                            checked: cur_cvt_type == "privkey",
                            onchange: move |_| cvt_type.set("privkey".to_string()),
                        }
                        "{tr(cur_lang, \"私钥 → 地址\", \"PrivKey → Address\")}"
                    }
                }
                label { class: "field",
                    span { class: "field-label", "{tr(cur_lang, \"待转换内容\", \"Input Content\")}" }
                    textarea {
                        rows: "3",
                        placeholder: tr(
                            cur_lang,
                            "助记词：word1 word2 ... word12\n私钥 (Hex)：<64 位十六进制私钥>\n私钥 (WIF)：<WIF 格式私钥>",
                            "Mnemonic: word1 word2 ... word12\nPrivKey (Hex): <64-char hex private key>\nPrivKey (WIF): <WIF private key>",
                        ),
                        value: "{cvt_input}",
                        oninput: move |e| cvt_input.set(e.value()),
                    }
                }
                div { class: "row-wrap",
                    button {
                        r#type: "button",
                        class: "btn btn-primary",
                        disabled: cvt_loading(),
                        onclick: move |_| {
                            let content = cvt_input().trim().to_string();
                            if content.is_empty() {
                                store.show_err(tr(cur_lang, "请输入内容", "Please enter content"));
                                return;
                            }
                            cvt_loading.set(true);
                            let req = ConvertReq {
                                input_type: cvt_type(),
                                content,
                                depth: 3,
                            };
                            spawn(async move {
                                match api_post::<_, ConvertResp>("/api/convert", &req).await {
                                    Ok(res) => cvt_results.set(Some(res)),
                                    Err(e) => {
                                        cvt_results.set(None);
                                        store.show_err(e);
                                    }
                                }
                                cvt_loading.set(false);
                            });
                        },
                        "{tr(cur_lang, \"转换\", \"Convert\")}"
                    }
                    span { class: "text-sm muted",
                        "{tr(cur_lang, \"输入助记词或私钥以查看派生路径、WIF、Hex 与对应地址\", \"Enter a mnemonic or private key to inspect derivation paths, WIF, Hex, and addresses\")}"
                    }
                }
                if let Some(res) = cvt_results() {
                    div { class: "cvt-result-box",
                        if res.input_type == "mnemonic" {
                            div { class: "accent num",
                                "{tr(cur_lang, \"助记词 → 私钥 + 地址\", \"Mnemonic → PrivKey + Address\")}"
                            }
                            for (idx, k) in res.results.iter().enumerate() {
                                div { key: "{idx}", class: "cvt-row",
                                    div { class: "muted text-xs", "{k.path} [{k.addr_type}]" }
                                    div {
                                        span { class: "text-ok", "WIF: " }
                                        "{k.privkey_wif}"
                                    }
                                    div {
                                        span { class: "text-warn", "Hex: " }
                                        "{k.privkey_hex}"
                                    }
                                    div {
                                        span { class: "accent", "{tr(cur_lang, \"地址\", \"Addr\")}: " }
                                        "{k.address}"
                                    }
                                }
                            }
                        } else {
                            div { class: "accent num",
                                "{tr(cur_lang, \"私钥 → 地址\", \"PrivKey → Address\")}"
                            }
                            for (idx, k) in res.results.iter().enumerate() {
                                div { key: "{idx}", class: "cvt-row",
                                    div {
                                        span { class: "muted", "{k.path} [{k.addr_type}]: " }
                                        span { class: "accent", "{k.address}" }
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
