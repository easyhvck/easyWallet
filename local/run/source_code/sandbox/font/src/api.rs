use dioxus::prelude::*;
use easywallet_local_shared::ApiEnvelope;
use gloo_net::http::Request;
use gloo_timers::future::TimeoutFuture;
use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Scanner,
    Bench,
    Hits,
    Stats,
    Pocs,
    Utxo,
    About,
    Upload,
    Perf,
    Deploy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

pub fn tr(lang: Lang, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Zh => zh,
        Lang::En => en,
    }
}

#[derive(Clone, Copy)]
pub struct AppStore {
    pub lang: Signal<Lang>,
    pub toast: Signal<Option<(bool, String)>>,
    pub toast_seq: Signal<u64>,
}

impl AppStore {
    pub fn show_ok(&mut self, msg: impl Into<String>) {
        self.push_toast(true, msg.into());
    }

    pub fn show_err(&mut self, msg: impl Into<String>) {
        self.push_toast(false, msg.into());
    }

    fn push_toast(&mut self, ok: bool, msg: String) {
        let next = (self.toast_seq)().wrapping_add(1);
        self.toast_seq.set(next);
        self.toast.set(Some((ok, msg)));
        let mut toast = self.toast;
        let toast_seq = self.toast_seq;
        spawn(async move {
            TimeoutFuture::new(3000).await;
            if toast_seq() == next {
                toast.set(None);
            }
        });
    }
}

async fn decode_envelope<T: DeserializeOwned>(
    resp: gloo_net::http::Response,
) -> Result<T, String> {
    let env: ApiEnvelope<T> = resp
        .json()
        .await
        .map_err(|e| format!("解析响应失败: {e}"))?;
    if env.success {
        env.data.ok_or_else(|| "响应缺少数据".to_string())
    } else {
        Err(env.error.unwrap_or_else(|| "请求失败".to_string()))
    }
}

pub async fn api_get<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    let resp = Request::get(url)
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    decode_envelope(resp).await
}

pub async fn api_post<B: Serialize, T: DeserializeOwned>(url: &str, body: &B) -> Result<T, String> {
    let resp = Request::post(url)
        .json(body)
        .map_err(|e| format!("编码请求失败: {e}"))?
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    decode_envelope(resp).await
}

pub async fn api_post_empty<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    let resp = Request::post(url)
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    decode_envelope(resp).await
}

pub async fn api_delete<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    let resp = Request::delete(url)
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {e}"))?;
    decode_envelope(resp).await
}

pub fn fmt_compact(n: i64) -> String {
    let v = n.max(0);
    if v >= 1_000_000 {
        format!("{:.2}M", v as f64 / 1_000_000.0)
    } else if v >= 1_000 {
        format!("{:.1}K", v as f64 / 1_000.0)
    } else {
        v.to_string()
    }
}

pub fn fmt_commas(n: i64) -> String {
    let neg = n < 0;
    let s = n.unsigned_abs().to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3 + usize::from(neg));
    if neg {
        out.push('-');
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub fn fmt_ago(secs: i64) -> String {
    if secs < 0 {
        return "?".to_string();
    }
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}m", secs / 60)
    }
}

pub fn fmt_elapsed(secs: i64) -> String {
    if secs <= 0 {
        return "—".to_string();
    }
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

pub fn fmt_uptime(secs: u64) -> String {
    if secs == 0 {
        return "-".to_string();
    }
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    format!("{h}h {m}m")
}

pub fn short_id(id: &str, max_chars: usize) -> String {
    id.chars().take(max_chars).collect()
}

pub fn fmt_unix_ts(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    let days = ts.div_euclid(86_400);
    let rem = ts.rem_euclid(86_400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

fn civil_from_days(z_in: i64) -> (i64, i64, i64) {
    let z = z_in + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}
