use crate::api::{tr, AppStore, Lang};
use dioxus::prelude::*;

#[component]
pub fn AboutView() -> Element {
    let store = use_context::<AppStore>();
    let cur_lang = (store.lang)();

    rsx! {
        div { class: "page-shell",
            header { class: "page-header",
                div { class: "page-header-copy",
                    h2 { "{tr(cur_lang, \"项目必读与安全研究说明\", \"Must Read & Research Background\")}" }
                    p { class: "page-sub",
                        "{tr(cur_lang, \"了解弱熵密钥漏洞背景、严重性评估标准与实验验证流程。\", \"Background on weak-entropy wallet vulnerabilities, severity ratings, and verification steps.\")}"
                    }
                }
            }

            div { class: "about-wrap",
                // Why This Work Matters
                section { class: "card about-card",
                    h2 { "{tr(cur_lang, \"为什么这项工作很重要\", \"Why This Work Matters\")}" }
                    if cur_lang == Lang::Zh {
                        p {
                            "比特币私钥本质上是一个 256 位随机数，理论空间高达 2"
                            sup { "256" }
                            "（约 1.16×10"
                            sup { "77" }
                            "），远超可观测宇宙的原子总数。如果密钥真正满足密码学随机性，暴力枚举在物理上绝无可能。"
                        }
                        p {
                            "然而现实中几乎没有人手工投掷 256 位随机比特，所有人都在依赖钱包软件生成密钥。真正的问题在于："
                            strong { "部分钱包产品在密钥生成环节采用了有缺陷的伪随机实现" }
                            "，将原本的 2"
                            sup { "256" }
                            " 安全空间骤降至 2"
                            sup { "32" }
                            " 甚至更小。"
                        }
                        p {
                            "只要枚举这些被严重坍缩的空间，攻击者就能重构受影响钱包的私钥并盗取资产。这并非纸面假设，多起公开安全事件已证实此类攻击切实可行："
                        }
                        ul { class: "about-list",
                            li { "Milk Sad (CVE-2023-39910) — libbitcoin bx seed，有效空间 2³²，造成超 90 万美元损失" }
                            li { "Coldcard Yasmarang — Mk3 TRNG 旁路缺陷，有效空间 2³²，约 594 BTC 被盗" }
                            li { "Trust Wallet (CVE-2023-31290) — WASM MT19937 种子缺陷，有效空间 2³²" }
                            li { "Randstorm (Unciphered 2023) — bitaddress.org IE 弱熵，有效空间 2³¹" }
                            li { "Ill Bloom (CVE-2026-71851) — CryptoJS MWC 缺陷，有效空间 2⁴⁰，损失超 500 万美元" }
                        }
                        p {
                            "早期研究者同时具备发现缺陷的洞察力与落地验证的执行力。本项目旨在"
                            strong { "让普通家用主机与分布式节点也能参与弱熵安全审计" }
                            "：借助 GPU 加速与并行调度，单张 RTX 4060 Ti 即可在 24 小时内完成 2"
                            sup { "32" }
                            " 空间的扫描验证。"
                        }
                    } else {
                        p {
                            "A Bitcoin private key is a 256-bit random number with 2"
                            sup { "256" }
                            " (≈1.16×10"
                            sup { "77" }
                            ") possible values — far exceeding the atoms in the observable universe. If keys were truly random, brute-force would be physically impossible."
                        }
                        p {
                            "In practice, nobody manually picks 256 random bits; users rely on wallet software to generate private keys. The core issue is that "
                            strong { "some wallet implementations used flawed PRNGs for key generation" }
                            ", collapsing the theoretical 2"
                            sup { "256" }
                            " space down to 2"
                            sup { "32" }
                            " or even smaller."
                        }
                        p {
                            "By enumerating these tiny spaces, an attacker can reconstruct every affected wallet's private key and drain funds. Multiple public incidents have proven these attacks in the wild:"
                        }
                        ul { class: "about-list",
                            li { "Milk Sad (CVE-2023-39910) — libbitcoin bx seed, 2³² keys, $900K+ stolen" }
                            li { "Coldcard Yasmarang — Mk3 TRNG bypass, 2³² keys, ~594 BTC stolen" }
                            li { "Trust Wallet (CVE-2023-31290) — WASM MT19937, 2³² keys" }
                            li { "Randstorm (Unciphered 2023) — bitaddress.org IE, 2³¹ keys" }
                            li { "Ill Bloom (CVE-2026-71851) — CryptoJS MWC, 2⁴⁰ keys, $5M+ stolen" }
                        }
                        p {
                            "Early researchers combined sharp vulnerability analysis with execution. The goal of this project is to "
                            strong { "bring weak-entropy auditing to home PCs and distributed workers" }
                            ": with GPU acceleration, a single RTX 4060 Ti can sweep a 2"
                            sup { "32" }
                            " key space in under 24 hours."
                        }
                    }
                }

                // Severity Rating
                section { class: "card about-card",
                    h2 { "{tr(cur_lang, \"POC 严重性评级方法\", \"POC Severity Rating Methodology\")}" }
                    div { class: "severity-grid",
                        div { class: "severity-col",
                            p {
                                strong { {tr(cur_lang, "评估标准：", "Criteria: ")} }
                                "{tr(cur_lang, \"依据生成密钥材料的有效熵值分级。BIP-39 标准要求至少具备 128 位密码学安全随机熵。\", \"Based on effective entropy of generated key material. BIP-39 requires at least 128-bit cryptographically secure random entropy.\")}"
                            }
                            h3 { "{tr(cur_lang, \"严重级别划分\", \"Severity Levels\")}" }
                            ul { class: "severity-list",
                                li { class: "severity-item",
                                    span { class: "badge badge-idle", "{tr(cur_lang, \"低危 (Low)\", \"Low\")}" }
                                    span { "≤ 80 bit" }
                                }
                                li { class: "severity-item",
                                    span { class: "badge badge-warn", "{tr(cur_lang, \"中危 (Medium)\", \"Medium\")}" }
                                    span { "≤ 50 bit" }
                                }
                                li { class: "severity-item",
                                    span { class: "badge badge-error", "{tr(cur_lang, \"高危 (High)\", \"High\")}" }
                                    span { "≤ 40 bit" }
                                }
                                li { class: "severity-item",
                                    span { class: "badge badge-error text-critical", "{tr(cur_lang, \"严重 (Critical)\", \"Critical\")}" }
                                    span { "≤ 30 bit" }
                                }
                            }
                        }
                        div { class: "severity-col",
                            h3 { "{tr(cur_lang, \"算力参考（穷举 2³² 密钥）\", \"Compute Reference (2³² keys)\")}" }
                            ul { class: "about-list",
                                li { "RTX 4060 Ti: ~23.9h (50K/s)" }
                                li { "RTX 2060 Super: ~58.2h (20.5K/s)" }
                                li { "B300 ×1: ~6.8h (175K/s)" }
                                li { "B300 ×8: ~51min (1.4M/s)" }
                                li { "B300 ×64: ~6.4min (11.2M/s)" }
                            }
                            h3 { "{tr(cur_lang, \"6 个月可覆盖攻击面\", \"6-Month Attack Surface\")}" }
                            ul { class: "about-list",
                                li { "{tr(cur_lang, \"B300 ×1 → ≤ 2⁴¹ 存在风险\", \"B300 ×1 → ≤ 2⁴¹ vulnerable\")}" }
                                li { "{tr(cur_lang, \"B300 ×8 → ≤ 2⁴⁴ 存在风险\", \"B300 ×8 → ≤ 2⁴⁴ vulnerable\")}" }
                                li { "{tr(cur_lang, \"B300 ×64 → ≤ 2⁴⁷ 存在风险\", \"B300 ×64 → ≤ 2⁴⁷ vulnerable\")}" }
                            }
                        }
                    }
                }

                // Donate
                section { class: "card about-card about-card-full",
                    div { class: "donate-head",
                        svg {
                            width: "24",
                            height: "24",
                            view_box: "0 0 32 32",
                            fill: "none",
                            "aria-hidden": "true",
                            circle { cx: "16", cy: "16", r: "16", fill: "#f7931a" }
                            path {
                                d: "M22.5 14.2c.3-2-1.2-3.1-3.3-3.8l.7-2.7-1.6-.4-.7 2.7c-.4-.1-.9-.2-1.3-.3l.7-2.7-1.6-.4-.7 2.7c-.3-.1-.7-.2-1-.2l-2.2-.6-.4 1.7s1.2.3 1.2.3c.6.2.8.6.7 1l-.7 2.9c0 0 .1 0 .1 0l-.1 0-1 4c-.1.2-.3.6-.8.4 0 0-1.2-.3-1.2-.3l-.8 1.8 2.1.5c.4.1.8.2 1.2.3l-.7 2.8 1.6.4.7-2.7c.4.1.9.2 1.3.3l-.7 2.7 1.6.4.7-2.8c2.9.6 5.1.3 6-2.3.7-2.1 0-3.3-1.5-4 1.1-.3 1.9-1 2.1-2.5zm-3.8 5.3c-.5 2.1-4 1-5.2.7l.9-3.7c1.1.3 4.8.8 4.3 3zm.5-5.4c-.5 1.9-3.4.9-4.3.7l.8-3.4c1 .2 4 .7 3.5 2.7z",
                                fill: "#fff",
                            }
                        }
                        h2 { "{tr(cur_lang, \"捐赠与验证示例\", \"Donate & Verification Example\")}" }
                    }
                    div { class: "donate-addr", "33Eow2BuYrqp9AaN23wsgau1uWWTrSrci5" }
                    p { class: "text-sm muted",
                        {tr(cur_lang, "此钱包地址由「天选之子」POC 示例生成，可按以下步骤自行复现验证：", "This wallet address was generated by the Chosen One POC. Follow these steps to verify:")}
                    }
                    if cur_lang == Lang::Zh {
                        ol { class: "about-list",
                            li { "启动 " strong { "天选之子" } " POC 生成器" }
                            li { "从 " code { "waittocheck/chosen_one/" } " 随机选取一条助记词" }
                            li { "在「基准测试」页面将助记词转换为私钥，找到 " code { "m/49'/0'/0'/0/0 [P2SH-P2WPKH]" } " 并复制 WIF 值" }
                            li { "安装 OKX Wallet 浏览器插件" }
                            li { "导入该 WIF 私钥" }
                            li { "选择 BTC 与 " strong { "Nested SegWit" } " 格式即可核对地址" }
                        }
                    } else {
                        ol { class: "about-list",
                            li { "Start the " strong { "Chosen One" } " POC generator" }
                            li { "Randomly pick one mnemonic from " code { "waittocheck/chosen_one/" } }
                            li { "On the Benchmark page, convert the mnemonic to a private key, locate " code { "m/49'/0'/0'/0/0 [P2SH-P2WPKH]" } ", and copy the WIF value" }
                            li { "Install the OKX Wallet browser extension" }
                            li { "Import the WIF private key" }
                            li { "Select BTC and " strong { "Nested SegWit" } " to inspect the address" }
                        }
                    }
                }
            }
        }
    }
}
