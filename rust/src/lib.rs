// SPDX-License-Identifier: MIT
//! Zero-crate Rust SDK for Baccarat Live Platform B2B Operator Seamless Wallet API (v1.7.0).

pub mod crypto;
mod curl_ffi;
pub mod json;

pub use crate::json::Json;

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::Read as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SANDBOX_BASE_URL: &str = "https://api.lt.cniia.cloud";
pub const MAX_DETAIL_WINDOW_MS: i64 = 604_800_000;
pub const MAX_PAGE_SIZE: i64 = 20_000;
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1_048_576;
const LEDGER_SCALE: i128 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Sandbox,
    Production,
}

pub mod status_code {
    pub const SC_OK: &str = "SC_OK";
    pub const SC_INVALID_REQUEST: &str = "SC_INVALID_REQUEST";
    pub const SC_AUTHENTICATION_FAILED: &str = "SC_AUTHENTICATION_FAILED";
    pub const SC_INVALID_SIGNATURE: &str = "SC_INVALID_SIGNATURE";
    pub const SC_INVALID_TOKEN: &str = "SC_INVALID_TOKEN";
    pub const SC_INVALID_GAME: &str = "SC_INVALID_GAME";
    pub const SC_USER_NOT_EXISTS: &str = "SC_USER_NOT_EXISTS";
    pub const SC_USER_DISABLED: &str = "SC_USER_DISABLED";
    pub const SC_WRONG_CURRENCY: &str = "SC_WRONG_CURRENCY";
    pub const SC_CURRENCY_NOT_SUPPORTED: &str = "SC_CURRENCY_NOT_SUPPORTED";
    pub const SC_INSUFFICIENT_FUNDS: &str = "SC_INSUFFICIENT_FUNDS";
    pub const SC_TRANSACTION_DUPLICATED: &str = "SC_TRANSACTION_DUPLICATED";
    pub const SC_TRANSACTION_NOT_EXISTS: &str = "SC_TRANSACTION_NOT_EXISTS";
    pub const SC_TRANSACTION_STILL_PROCESSING: &str = "SC_TRANSACTION_STILL_PROCESSING";
    pub const SC_OPERATOR_TIMEOUT: &str = "SC_OPERATOR_TIMEOUT";
    pub const SC_UNDER_MAINTENANCE: &str = "SC_UNDER_MAINTENANCE";
    pub const SC_GAME_DISABLED: &str = "SC_GAME_DISABLED";
    pub const SC_RATE_LIMITED: &str = "SC_RATE_LIMITED";
}

pub fn is_retryable_status(status: &str) -> bool {
    matches!(
        status.trim(),
        status_code::SC_TRANSACTION_STILL_PROCESSING
            | status_code::SC_OPERATOR_TIMEOUT
            | status_code::SC_RATE_LIMITED
    )
}

fn is_valid_error_status_code(status: &str) -> bool {
    matches!(
        status,
        status_code::SC_INVALID_REQUEST
            | status_code::SC_AUTHENTICATION_FAILED
            | status_code::SC_INVALID_SIGNATURE
            | status_code::SC_INVALID_TOKEN
            | status_code::SC_INVALID_GAME
            | status_code::SC_USER_NOT_EXISTS
            | status_code::SC_USER_DISABLED
            | status_code::SC_WRONG_CURRENCY
            | status_code::SC_CURRENCY_NOT_SUPPORTED
            | status_code::SC_INSUFFICIENT_FUNDS
            | status_code::SC_TRANSACTION_DUPLICATED
            | status_code::SC_TRANSACTION_NOT_EXISTS
            | status_code::SC_TRANSACTION_STILL_PROCESSING
            | status_code::SC_OPERATOR_TIMEOUT
            | status_code::SC_UNDER_MAINTENANCE
            | status_code::SC_GAME_DISABLED
            | status_code::SC_RATE_LIMITED
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkError {
    Config(String),
    Argument(String),
    Money(String),
    Transport(String),
    Api {
        trace_id: String,
        status: String,
        message: String,
        validation: Option<HashMap<String, String>>,
        http_status: u16,
    },
}

impl SdkError {
    pub fn is_retryable(&self) -> bool {
        match self {
            SdkError::Transport(_) => true,
            SdkError::Api { status, .. } => is_retryable_status(status),
            _ => false,
        }
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SdkError::Config(m) | SdkError::Argument(m) | SdkError::Money(m) | SdkError::Transport(m) => {
                write!(f, "{}", m)
            }
            SdkError::Api { status, message, .. } => write!(f, "{}: {}", status, message),
        }
    }
}

impl std::error::Error for SdkError {}

// ── 1. Raw-Byte HMAC-SHA256 Signing & Timing-Safe Verification ──────────────

pub fn sign_body(raw_body: &[u8], hmac_secret: &str) -> Result<String, SdkError> {
    if hmac_secret.is_empty() {
        return Err(SdkError::Config("hmac_secret must be non-empty".into()));
    }
    // CRITICAL: Use raw UTF-8 bytes of hmac_secret directly — NEVER Base64-decode!
    let digest = crypto::hmac_sha256(hmac_secret.as_bytes(), raw_body);
    Ok(crypto::hex_encode(&digest))
}

pub fn verify_signature(raw_body: &[u8], signature_header: &str, hmac_secret: &str) -> bool {
    if hmac_secret.is_empty() {
        return false;
    }
    let trimmed = signature_header.trim();
    let Some(actual) = crypto::hex_decode_32(trimmed) else {
        return false;
    };
    let expected = crypto::hmac_sha256(hmac_secret.as_bytes(), raw_body);
    crypto::ct_eq(&actual, &expected)
}

pub fn verify_webhook_headers(
    api_key_header: &str,
    signature_header: &str,
    raw_body: &[u8],
    expected_api_key: &str,
    hmac_secret: &str,
) -> &'static str {
    let exp = expected_api_key.trim();
    let act = api_key_header.trim();
    if exp.is_empty() || act.is_empty() || !crypto::ct_eq(act.as_bytes(), exp.as_bytes()) {
        return status_code::SC_AUTHENTICATION_FAILED;
    }
    if !verify_signature(raw_body, signature_header, hmac_secret) {
        return status_code::SC_INVALID_SIGNATURE;
    }
    status_code::SC_OK
}

// ── 2. Exact Decimal <-> Ledger Units (i128, handles display_exponent 0..=18) ─

pub fn decimal_to_ledger_units(raw: &str, display_exponent: i32, allow_negative: bool) -> Result<i128, SdkError> {
    if !(0..=18).contains(&display_exponent) {
        return Err(SdkError::Money(format!("display_exponent out of range: {}", display_exponent)));
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(SdkError::Money("empty decimal amount".into()));
    }
    let (neg, rest) = if let Some(stripped) = s.strip_prefix('-') {
        (true, stripped)
    } else {
        (false, s)
    };
    let (whole_str, frac_str) = if let Some((w, f)) = rest.split_once('.') {
        if f.is_empty() {
            return Err(SdkError::Money("trailing dot in decimal".into()));
        }
        (w, f)
    } else {
        (rest, "")
    };
    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SdkError::Money(format!("malformed decimal amount: {}", raw)));
    }
    let scale_digits = (display_exponent as usize) + 3;
    let trimmed_frac = frac_str.trim_end_matches('0');
    if trimmed_frac.len() > scale_digits {
        return Err(SdkError::Money("decimal precision exceeded".into()));
    }
    let mut padded_frac = String::from(trimmed_frac);
    while padded_frac.len() < scale_digits {
        padded_frac.push('0');
    }
    let divisor = LEDGER_SCALE * 10_i128.pow(display_exponent as u32);
    let whole: i128 = whole_str.parse().map_err(|_| SdkError::Money("whole overflow".into()))?;
    let frac: i128 = if padded_frac.is_empty() {
        0
    } else {
        padded_frac.parse().map_err(|_| SdkError::Money("frac overflow".into()))?
    };
    let abs = whole
        .checked_mul(divisor)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| SdkError::Money("ledger units overflow".into()))?;
    if neg && abs > 0 {
        if !allow_negative {
            return Err(SdkError::Money("negative decimal forbidden".into()));
        }
        Ok(-abs)
    } else {
        Ok(abs)
    }
}

pub fn ledger_units_to_decimal(amount: i128, display_exponent: i32) -> Result<String, SdkError> {
    if !(0..=18).contains(&display_exponent) {
        return Err(SdkError::Money(format!("display_exponent out of range: {}", display_exponent)));
    }
    let neg = amount < 0;
    let abs = amount.unsigned_abs();
    let scale_digits = (display_exponent as usize) + 3;
    let divisor = 10_u128.pow(scale_digits as u32);
    let whole = abs / divisor;
    let frac = abs % divisor;
    let sign = if neg { "-" } else { "" };
    if display_exponent == 0 {
        if frac == 0 {
            return Ok(format!("{}{}", sign, whole));
        }
        let fs = format!("{:03}", frac);
        return Ok(format!("{}{}.{}", sign, whole, fs.trim_end_matches('0')));
    }
    let fs = format!("{:0width$}", frac, width = scale_digits);
    let exp = display_exponent as usize;
    let shown = &fs[..exp];
    let sub = fs[exp..].trim_end_matches('0');
    Ok(format!("{}{}.{}{}", sign, whole, shown, sub))
}

// ── 3. Canonical Idempotency Fingerprints ───────────────────────────────────

pub fn encode_tuple_fingerprint(domain: &str, fields: &[&str]) -> String {
    let mut canonical = format!("v1|{}", domain);
    for f in fields {
        canonical.push('|');
        canonical.push_str(&f.len().to_string());
        canonical.push(':');
        canonical.push_str(f);
    }
    crypto::hex_encode(&crypto::sha256(canonical.as_bytes()))
}

pub fn bet_fingerprint(p: &Json) -> String {
    let f0 = p.get("transactionId").to_scalar_string();
    let f1 = p.get("username").to_scalar_string();
    let f2 = p.get("betId").to_scalar_string();
    let f3 = p.get("externalTransactionId").to_scalar_string();
    let f4 = p.get("roundId").to_scalar_string();
    let f5 = p.get("currency").to_scalar_string();
    let f6 = p.get("gameCode").to_scalar_string();
    let f7 = p.get("amount").to_scalar_string();
    encode_tuple_fingerprint("wallet/bet", &[&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7])
}

pub fn bet_result_fingerprint(p: &Json) -> String {
    let vals = [
        p.get("transactionId").to_scalar_string(),
        p.get("username").to_scalar_string(),
        p.get("betId").to_scalar_string(),
        p.get("externalTransactionId").to_scalar_string(),
        p.get("roundId").to_scalar_string(),
        p.get("currency").to_scalar_string(),
        p.get("gameCode").to_scalar_string(),
        p.get("betAmount").to_scalar_string(),
        p.get("winAmount").to_scalar_string(),
        p.get("effectiveTurnover").to_scalar_string(),
        p.get("winLoss").to_scalar_string(),
        p.get("jackpotAmount").to_scalar_string(),
        p.get("resultType").to_scalar_string(),
        p.get("isFreespin").to_scalar_string(),
        p.get("isEndRound").to_scalar_string(),
        p.get("betTime").to_scalar_string(),
    ];
    let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
    encode_tuple_fingerprint("wallet/bet_result", &refs)
}

pub fn rollback_fingerprint(p: &Json) -> String {
    let f0 = p.get("transactionId").to_scalar_string();
    let f1 = p.get("username").to_scalar_string();
    let f2 = p.get("betId").to_scalar_string();
    let f3 = p.get("externalTransactionId").to_scalar_string();
    let f4 = p.get("roundId").to_scalar_string();
    let f5 = p.get("currency").to_scalar_string();
    let f6 = p.get("gameCode").to_scalar_string();
    let f7 = p.get("amount").to_scalar_string();
    encode_tuple_fingerprint("wallet/rollback", &[&f0, &f1, &f2, &f3, &f4, &f5, &f6, &f7])
}

pub fn adjustment_fingerprint(p: &Json) -> String {
    let vals = [
        p.get("transactionId").to_scalar_string(),
        p.get("username").to_scalar_string(),
        p.get("betId").to_scalar_string(),
        p.get("externalTransactionId").to_scalar_string(),
        p.get("roundId").to_scalar_string(),
        p.get("currency").to_scalar_string(),
        p.get("gameCode").to_scalar_string(),
        p.get("direction").to_scalar_string(),
        p.get("amount").to_scalar_string(),
        p.get("reasonCode").to_scalar_string(),
    ];
    let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
    encode_tuple_fingerprint("wallet/adjustment", &refs)
}

// ── 4. Config, Pluggable HttpTransport & S2S Client ─────────────────────────

pub trait HttpTransport: Send + Sync {
    fn post_json(
        &self,
        url: &str,
        api_key: &str,
        signature: &str,
        raw_body: &[u8],
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>), SdkError>;

    fn post_json_with_timestamp(
        &self,
        url: &str,
        api_key: &str,
        signature: &str,
        timestamp: Option<&str>,
        raw_body: &[u8],
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>), SdkError> {
        if timestamp.is_some() {
            return Err(SdkError::Config(
                "custom HttpTransport must implement post_json_with_timestamp when send_timestamp is enabled".into(),
            ));
        }
        self.post_json(url, api_key, signature, raw_body, timeout_ms)
    }
}

fn map_curl_err(err: curl_ffi::CurlError) -> SdkError {
    match err {
        curl_ffi::CurlError::Overflow(http_status) => SdkError::Api {
            trace_id: String::new(),
            status: status_code::SC_INVALID_REQUEST.into(),
            message: "Gateway response exceeded 16 MiB limit".into(),
            validation: None,
            http_status,
        },
        curl_ffi::CurlError::Transport(m) => SdkError::Transport(m),
    }
}

pub struct LibCurlTransport;

impl HttpTransport for LibCurlTransport {
    fn post_json(
        &self,
        url: &str,
        api_key: &str,
        signature: &str,
        raw_body: &[u8],
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>), SdkError> {
        curl_ffi::libcurl_post_json(url, api_key, signature, None, raw_body, timeout_ms).map_err(map_curl_err)
    }

    fn post_json_with_timestamp(
        &self,
        url: &str,
        api_key: &str,
        signature: &str,
        timestamp: Option<&str>,
        raw_body: &[u8],
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>), SdkError> {
        curl_ffi::libcurl_post_json(url, api_key, signature, timestamp, raw_body, timeout_ms).map_err(map_curl_err)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub api_key: String,
    pub hmac_secret: String,
    pub environment: Environment,
    pub base_url: Option<String>,
    pub timeout_ms: u64,
}

impl Config {
    pub fn resolved_base_url(&self) -> Result<String, SdkError> {
        if self.api_key.trim().is_empty() {
            return Err(SdkError::Config("api_key is required".into()));
        }
        if self.hmac_secret.is_empty() {
            return Err(SdkError::Config("hmac_secret is required".into()));
        }
        let raw = match self.base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => u,
            None if self.environment == Environment::Sandbox => SANDBOX_BASE_URL,
            None => return Err(SdkError::Config("base_url is required when environment is Production".into())),
        };
        let lower = raw.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return Err(SdkError::Config("base_url must start with http:// or https://".into()));
        }
        if self.timeout_ms == 0 {
            return Err(SdkError::Config("timeout_ms must be > 0".into()));
        }
        Ok(raw.trim_end_matches('/').to_string())
    }
}

fn os_random_seed() -> [u8; 16] {
    static SEED: OnceLock<[u8; 16]> = OnceLock::new();
    *SEED.get_or_init(|| {
        let mut buf = [0u8; 16];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
        let rs1 = RandomState::new();
        let rs2 = RandomState::new();
        let mut h1 = rs1.build_hasher();
        h1.write_u32(std::process::id());
        let mut h2 = rs2.build_hasher();
        h2.write_u64(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        );
        buf[..8].copy_from_slice(&h1.finish().to_le_bytes());
        buf[8..].copy_from_slice(&h2.finish().to_le_bytes());
        buf
    })
}

fn next_trace_uuid() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut material = Vec::with_capacity(48);
    material.extend_from_slice(&os_random_seed());
    material.extend_from_slice(&std::process::id().to_le_bytes());
    material.extend_from_slice(&nanos.to_le_bytes());
    material.extend_from_slice(&n.to_le_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&crypto::sha256(&material)[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn fallback_status_for_http(http_status: u16) -> &'static str {
    if http_status == 429 {
        status_code::SC_RATE_LIMITED
    } else if http_status >= 500 || http_status == 408 {
        status_code::SC_OPERATOR_TIMEOUT
    } else {
        status_code::SC_INVALID_REQUEST
    }
}

pub struct Client {
    api_key: String,
    hmac_secret: String,
    base_url: String,
    timeout_ms: u64,
    send_timestamp: bool,
    transport: Arc<dyn HttpTransport>,
}

impl Client {
    pub fn new(config: Config) -> Result<Self, SdkError> {
        Self::with_transport(config, Arc::new(LibCurlTransport))
    }

    pub fn with_transport(config: Config, transport: Arc<dyn HttpTransport>) -> Result<Self, SdkError> {
        let base_url = config.resolved_base_url()?;
        Ok(Self {
            api_key: config.api_key.trim().to_string(),
            hmac_secret: config.hmac_secret,
            base_url,
            timeout_ms: config.timeout_ms,
            send_timestamp: false,
            transport,
        })
    }

    pub fn with_send_timestamp(mut self, enabled: bool) -> Self {
        self.send_timestamp = enabled;
        self
    }

    pub fn post_signed(&self, route_path: &str, mut payload: Json) -> Result<Json, SdkError> {
        if !payload.is_object() {
            payload = Json::object();
        }
        let trace_id = payload
            .get("traceId")
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(next_trace_uuid);
        payload.set("traceId", Json::Str(trace_id.clone()));

        let raw_json = payload.dump();
        let raw_bytes = raw_json.as_bytes();
        let sig = sign_body(raw_bytes, &self.hmac_secret)?;
        let url = format!("{}{}", self.base_url, route_path);
        let ts_str = if self.send_timestamp {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            Some(ms.to_string())
        } else {
            None
        };

        let (http_status, resp_bytes) = self
            .transport
            .post_json_with_timestamp(
                &url,
                &self.api_key,
                &sig,
                ts_str.as_deref(),
                raw_bytes,
                self.timeout_ms,
            )
            .map_err(|err| match err {
                SdkError::Api {
                    trace_id: tid,
                    status,
                    message,
                    validation,
                    http_status,
                } if tid.is_empty() => SdkError::Api {
                    trace_id: trace_id.clone(),
                    status,
                    message,
                    validation,
                    http_status,
                },
                other => other,
            })?;

        let resp_str = String::from_utf8_lossy(&resp_bytes);
        let parsed = Json::parse(&resp_str)
            .ok()
            .filter(Json::is_object)
            .ok_or_else(|| SdkError::Api {
                trace_id: trace_id.clone(),
                status: fallback_status_for_http(http_status).into(),
                message: format!("Non-JSON-object HTTP {}", http_status),
                validation: None,
                http_status,
            })?;

        let raw_st = parsed.get("status").as_str().map(str::trim).unwrap_or("");
        let eff_trace = parsed
            .get("traceId")
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(&trace_id)
            .to_string();

        if http_status != 200 || raw_st != status_code::SC_OK {
            let st = if raw_st.is_empty() {
                fallback_status_for_http(http_status)
            } else {
                raw_st
            };
            let validation = parsed.get("validation").as_object_entries().map(|entries| {
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_scalar_string()))
                    .collect::<HashMap<String, String>>()
            });
            return Err(SdkError::Api {
                trace_id: eff_trace,
                status: st.to_string(),
                message: parsed.get("message").as_str().unwrap_or("API error").to_string(),
                validation,
                http_status,
            });
        }

        let mut out = Json::object();
        out.set("traceId", Json::Str(eff_trace));
        out.set("status", Json::Str(status_code::SC_OK.into()));
        out.set("data", parsed.get("data").clone());
        Ok(out)
    }

    pub fn ping(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/ping", params)
    }

    pub fn create_game_url(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/game/url", params)
    }

    pub fn list_tables(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/game/tables", params)
    }

    pub fn get_game_ccu(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/game/ccu", params)
    }

    pub fn terminate_sessions(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/game/terminate", params)
    }

    pub fn update_player_status(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/player/status", params)
    }

    pub fn update_player_limits(&self, params: Json) -> Result<Json, SdkError> {
        self.post_signed("/operator/v1/player/limits", params)
    }

    pub fn notify_player_balance(&self, params: Json) -> Result<Json, SdkError> {
        let username = params.get("username").as_str().unwrap_or("").trim();
        if username.is_empty() {
            return Err(SdkError::Argument("username is required".into()));
        }
        self.post_signed("/operator/v1/player/balance-notify", params)
    }

    pub fn list_transactions(&self, params: Json) -> Result<Json, SdkError> {
        let Some(from) = params.get("fromTime").as_i64() else {
            return Err(SdkError::Argument("fromTime integer is required".into()));
        };
        let Some(to) = params.get("toTime").as_i64() else {
            return Err(SdkError::Argument("toTime integer is required".into()));
        };
        if from < 0 || to < from {
            return Err(SdkError::Argument("invalid [fromTime, toTime]".into()));
        }
        self.post_signed("/operator/v1/transaction/list", params)
    }

    pub fn list_all_transactions(&self, from_time: i64, to_time: i64, page_size: i64) -> Result<Vec<Json>, SdkError> {
        self.list_all_transactions_with_options(from_time, to_time, page_size, Json::object(), 3, 1000)
    }

    pub fn list_all_transactions_with_options(
        &self,
        from_time: i64,
        to_time: i64,
        page_size: i64,
        filters: Json,
        rate_limit_max_retries: usize,
        rate_limit_backoff_ms: u64,
    ) -> Result<Vec<Json>, SdkError> {
        if !(1..=MAX_PAGE_SIZE).contains(&page_size) {
            return Err(SdkError::Argument(format!("page_size must be in 1..={}", MAX_PAGE_SIZE)));
        }
        let mut all = Vec::new();
        let mut page_no = 1_i64;
        loop {
            let mut p = if filters.is_object() { filters.clone() } else { Json::object() };
            p.remove("traceId");
            p.set("fromTime", Json::Int(from_time));
            p.set("toTime", Json::Int(to_time));
            p.set("pageNo", Json::Int(page_no));
            p.set("pageSize", Json::Int(page_size));
            let mut attempt = 0usize;
            let res = loop {
                match self.list_transactions(p.clone()) {
                    Ok(r) => break r,
                    Err(SdkError::Api { ref status, .. })
                        if status == status_code::SC_RATE_LIMITED && attempt < rate_limit_max_retries =>
                    {
                        attempt += 1;
                        let wait_ms = rate_limit_backoff_ms.saturating_mul(attempt as u64);
                        if wait_ms > 0 {
                            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                        }
                    }
                    Err(e) => return Err(e),
                }
            };
            let data = res.get("data");
            let batch = data.get("transactions").as_array().unwrap_or(&[]);
            all.extend_from_slice(batch);
            let total = data.get("total").as_i64().unwrap_or(all.len() as i64).max(0) as usize;
            if all.len() >= total || batch.is_empty() {
                break;
            }
            page_no += 1;
        }
        Ok(all)
    }

    pub fn get_transaction_detail(&self, params: Json) -> Result<Json, SdkError> {
        let bet_id = params.get("betId").as_str().unwrap_or("").trim();
        if bet_id.is_empty() {
            return Err(SdkError::Argument("betId is required".into()));
        }
        if params.contains("fromTime") || params.contains("toTime") {
            let Some(from) = params.get("fromTime").as_i64() else {
                return Err(SdkError::Argument("fromTime integer is required when specified".into()));
            };
            let Some(to) = params.get("toTime").as_i64() else {
                return Err(SdkError::Argument("toTime integer is required when specified".into()));
            };
            if from < 0 || to < from || (to - from) > MAX_DETAIL_WINDOW_MS {
                return Err(SdkError::Argument(
                    "detail window must satisfy 0 <= toTime - fromTime <= 604800000".into(),
                ));
            }
        }
        self.post_signed("/operator/v1/transaction/detail", params)
    }

    pub fn list_unsettled_transactions(&self, params: Json) -> Result<Json, SdkError> {
        if params.contains("fromTime") || params.contains("toTime") {
            let Some(from) = params.get("fromTime").as_i64() else {
                return Err(SdkError::Argument("fromTime integer is required when specified".into()));
            };
            let Some(to) = params.get("toTime").as_i64() else {
                return Err(SdkError::Argument("toTime integer is required when specified".into()));
            };
            if from < 0 || to < from || (to - from) > MAX_DETAIL_WINDOW_MS {
                return Err(SdkError::Argument(
                    "unsettled window must satisfy 0 <= toTime - fromTime <= 604800000".into(),
                ));
            }
        }
        self.post_signed("/operator/v1/transaction/unsettled", params)
    }

    pub fn get_wallet_transaction_status(&self, params: Json) -> Result<Json, SdkError> {
        let tx_id = params.get("transactionId").as_str().unwrap_or("").trim();
        let bet_id = params.get("betId").as_str().unwrap_or("").trim();
        let username = params.get("username").as_str().unwrap_or("").trim();
        if tx_id.is_empty() && bet_id.is_empty() && username.is_empty() {
            return Err(SdkError::Argument("transactionId, betId, or username is required".into()));
        }
        let user_only = !username.is_empty() && tx_id.is_empty() && bet_id.is_empty();
        let has_window = params.contains("fromTime") || params.contains("toTime");
        if user_only || has_window {
            let Some(from) = params.get("fromTime").as_i64() else {
                return Err(SdkError::Argument("fromTime integer is required".into()));
            };
            let Some(to) = params.get("toTime").as_i64() else {
                return Err(SdkError::Argument("toTime integer is required".into()));
            };
            if from < 0 || to < from || (user_only && (to - from) > 86_400_000) {
                return Err(SdkError::Argument(
                    if user_only {
                        "username query window must satisfy 0 <= toTime - fromTime <= 86400000"
                    } else {
                        "invalid [fromTime, toTime] window"
                    }
                    .into(),
                ));
            }
        }
        if params.contains("pageNo") && !params.get("pageNo").is_null() {
            let Some(page_no) = params.get("pageNo").as_i64() else {
                return Err(SdkError::Argument("pageNo must be an integer in 1..=1000000".into()));
            };
            if !(1..=1_000_000).contains(&page_no) {
                return Err(SdkError::Argument("pageNo must be in 1..=1000000".into()));
            }
        }
        if params.contains("pageSize") && !params.get("pageSize").is_null() {
            let Some(page_size) = params.get("pageSize").as_i64() else {
                return Err(SdkError::Argument("pageSize must be an integer in 1..=200".into()));
            };
            if !(1..=200).contains(&page_size) {
                return Err(SdkError::Argument("pageSize must be in 1..=200".into()));
            }
        }
        self.post_signed("/operator/v1/wallet/transaction-status", params)
    }
}

// ── 5. Seamless Wallet Pluggable WalletHandler, WebhookDispatcher & InMemoryWallet ─

pub const MAX_WALLET_BALANCES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletBalanceItem {
    pub currency: String,
    pub balance: String,
}

fn normalize_currency_code(raw: &str) -> Option<String> {
    let code = raw.trim().to_ascii_uppercase();
    if code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase()) {
        Some(code)
    } else {
        None
    }
}

fn is_valid_non_negative_decimal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut seen_dot = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            if seen_dot || i == 0 || i + 1 == bytes.len() {
                return false;
            }
            seen_dot = true;
        } else if !b.is_ascii_digit() {
            return false;
        }
    }
    true
}

/// Constructs a standard `SC_OK` wallet response envelope.
///
/// # Panics
/// Panics if `balance` is not a non-empty non-negative decimal string matching `^\d+(?:\.\d+)?$`,
/// allowing `WebhookDispatcher`'s `catch_unwind` to map programming bugs to retryable
/// `SC_OPERATOR_TIMEOUT` instead of emitting a malformed `SC_OK` that would park settlement in `HELD`.
pub fn wallet_ok(
    trace_id: &str,
    username: &str,
    currency: &str,
    balance: &str,
    timestamp_ms: Option<i64>,
) -> Json {
    wallet_ok_with_balances(trace_id, username, currency, balance, &[], timestamp_ms)
}

/// Constructs a `v1.7.0` `SC_OK` wallet response envelope with optional multi-currency `data.balances[]`.
/// When `balances` is empty, `data.balances` is omitted for full `v1.6.0` wire compatibility.
///
/// # Panics
/// Panics on invalid decimal balance, non-3-letter currency code, duplicate currency, or `> 64` entries.
pub fn wallet_ok_with_balances(
    trace_id: &str,
    username: &str,
    currency: &str,
    balance: &str,
    balances: &[WalletBalanceItem],
    timestamp_ms: Option<i64>,
) -> Json {
    assert!(
        is_valid_non_negative_decimal(balance),
        "wallet_ok balance must be a non-empty non-negative decimal string matching ^\\d+(?:\\.\\d+)?$"
    );
    assert!(
        balances.len() <= MAX_WALLET_BALANCES,
        "wallet_ok_with_balances balances exceeds max 64 items"
    );
    let ts = timestamp_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    });
    let mut data = Json::object();
    data.set("username", Json::Str(username.into()));
    data.set("currency", Json::Str(currency.into()));
    data.set("balance", Json::Str(balance.into()));
    data.set("timestamp", Json::Int(ts));
    if !balances.is_empty() {
        let mut seen = HashSet::with_capacity(balances.len());
        let mut arr = Vec::with_capacity(balances.len());
        for item in balances {
            let code = normalize_currency_code(&item.currency)
                .expect("wallet_ok_with_balances currency must match ^[A-Z]{3}$");
            assert!(
                seen.insert(code.clone()),
                "wallet_ok_with_balances duplicate currency: {}",
                code
            );
            assert!(
                is_valid_non_negative_decimal(&item.balance),
                "wallet_ok_with_balances item balance must be a non-empty non-negative decimal string"
            );
            let mut row = Json::object();
            row.set("currency", Json::Str(code));
            row.set("balance", Json::Str(item.balance.clone()));
            arr.push(row);
        }
        data.set("balances", Json::Arr(arr));
    }
    let mut r = Json::object();
    r.set("traceId", Json::Str(trace_id.into()));
    r.set("status", Json::Str(status_code::SC_OK.into()));
    r.set("data", data);
    r
}

/// Constructs a non-`SC_OK` wallet error response envelope.
/// Empty/whitespace, `SC_OK`, or unknown `status` codes are safely coerced to retryable
/// `SC_OPERATOR_TIMEOUT` with a sanitized fallback message so invalid responses never park settlement in `HELD`.
pub fn wallet_error(trace_id: &str, status: &str, message: &str) -> Json {
    let st = status.trim();
    let (eff_status, eff_msg) = if is_valid_error_status_code(st) {
        (st, message)
    } else {
        (status_code::SC_OPERATOR_TIMEOUT, "Temporary wallet handler error")
    };
    let mut r = Json::object();
    r.set("traceId", Json::Str(trace_id.into()));
    r.set("status", Json::Str(eff_status.into()));
    if !eff_msg.is_empty() {
        r.set("message", Json::Str(eff_msg.into()));
    }
    r
}

pub trait WalletHandler: Send + Sync {
    fn on_balance(&self, req: &Json) -> Json;
    fn on_bet(&self, req: &Json) -> Json;
    fn on_bet_result(&self, req: &Json) -> Json;
    fn on_rollback(&self, req: &Json) -> Json;
    fn on_adjustment(&self, req: &Json) -> Json {
        InMemoryWallet::err_env(
            req.get("traceId").as_str().unwrap_or(""),
            status_code::SC_INVALID_REQUEST,
            "on_adjustment not implemented",
        )
    }
}

struct SubAcct {
    currency: String,
    exponent: i32,
    units: i128,
}

struct Acct {
    order: Vec<String>,
    currencies: HashMap<String, SubAcct>,
    tokens: HashSet<String>,
    disabled: bool,
}

struct TxRec {
    kind: &'static str,
    fp: String,
    empty: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BetState {
    Deducted,
    Settled,
    RolledBack,
}

struct BetRec {
    username: String,
    currency: String,
    stake: i128,
    state: BetState,
}

struct WalletState {
    accounts: HashMap<String, Acct>,
    transactions: HashMap<String, TxRec>,
    deducted_bets: HashMap<String, BetRec>,
}

pub struct InMemoryWallet {
    inner: Mutex<WalletState>,
}

impl Default for InMemoryWallet {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryWallet {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(WalletState {
                accounts: HashMap::new(),
                transactions: HashMap::new(),
                deducted_bets: HashMap::new(),
            }),
        }
    }

    pub fn add_account(
        &self,
        username: &str,
        currency: &str,
        balance: &str,
        exponent: i32,
        tokens: &[&str],
    ) -> Result<(), SdkError> {
        let code = normalize_currency_code(currency)
            .ok_or_else(|| SdkError::Argument("currency must match ^[A-Z]{3}$".into()))?;
        let units = decimal_to_ledger_units(balance, exponent, false)?;
        let mut st = self.inner.lock().unwrap();
        let mut currencies = HashMap::new();
        currencies.insert(
            code.clone(),
            SubAcct {
                currency: code.clone(),
                exponent,
                units,
            },
        );
        st.accounts.insert(
            username.to_string(),
            Acct {
                order: vec![code],
                currencies,
                tokens: tokens.iter().map(|s| (*s).to_string()).collect(),
                disabled: false,
            },
        );
        Ok(())
    }

    pub fn add_currency(
        &self,
        username: &str,
        currency: &str,
        balance: &str,
        exponent: i32,
    ) -> Result<(), SdkError> {
        let code = normalize_currency_code(currency)
            .ok_or_else(|| SdkError::Argument("currency must match ^[A-Z]{3}$".into()))?;
        let units = decimal_to_ledger_units(balance, exponent, false)?;
        let mut st = self.inner.lock().unwrap();
        let Some(acct) = st.accounts.get_mut(username) else {
            return Err(SdkError::Argument(format!("Unknown account {}", username)));
        };
        if !acct.currencies.contains_key(&code) {
            acct.order.push(code.clone());
        }
        acct.currencies.insert(
            code.clone(),
            SubAcct {
                currency: code,
                exponent,
                units,
            },
        );
        Ok(())
    }

    pub fn set_disabled(&self, username: &str, disabled: bool) {
        let mut st = self.inner.lock().unwrap();
        if let Some(a) = st.accounts.get_mut(username) {
            a.disabled = disabled;
        }
    }

    fn err_env(trace_id: &str, status: &str, msg: &str) -> Json {
        let mut r = Json::object();
        r.set("traceId", Json::Str(trace_id.into()));
        r.set("status", Json::Str(status.into()));
        r.set("message", Json::Str(msg.into()));
        r
    }

    fn ok_env(trace_id: &str, username: &str, acct: &Acct, cur: &str, include_balances: bool) -> Json {
        let sub = acct.currencies.get(cur).unwrap();
        let bal = ledger_units_to_decimal(sub.units, sub.exponent).unwrap_or_else(|_| "0.00".into());
        if include_balances && acct.order.len() > 1 {
            let items: Vec<WalletBalanceItem> = acct
                .order
                .iter()
                .map(|c| {
                    let s = acct.currencies.get(c).unwrap();
                    WalletBalanceItem {
                        currency: s.currency.clone(),
                        balance: ledger_units_to_decimal(s.units, s.exponent).unwrap_or_else(|_| "0.00".into()),
                    }
                })
                .collect();
            return wallet_ok_with_balances(trace_id, username, &sub.currency, &bal, &items, None);
        }
        wallet_ok(trace_id, username, &sub.currency, &bal, None)
    }
}

impl WalletHandler for InMemoryWallet {
    fn on_balance(&self, req: &Json) -> Json {
        let st = self.inner.lock().unwrap();
        let tid = req.get("traceId").as_str().unwrap_or("");
        let u = req.get("username").as_str().unwrap_or("").trim();
        let cur = req.get("currency").as_str().unwrap_or("").trim().to_ascii_uppercase();
        if u.is_empty() || cur.is_empty() {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "username and currency required");
        }
        let Some(a) = st.accounts.get(u) else {
            return Self::err_env(tid, status_code::SC_USER_NOT_EXISTS, "User missing");
        };
        if !a.currencies.contains_key(&cur) {
            return Self::err_env(tid, status_code::SC_WRONG_CURRENCY, "Wrong currency");
        }
        if a.disabled {
            return Self::err_env(tid, status_code::SC_USER_DISABLED, "Disabled");
        }
        if !a.tokens.is_empty() && !a.tokens.contains(req.get("token").as_str().unwrap_or("")) {
            return Self::err_env(tid, status_code::SC_INVALID_TOKEN, "Invalid token");
        }
        Self::ok_env(tid, u, a, &cur, true)
    }

    fn on_bet(&self, req: &Json) -> Json {
        let mut st = self.inner.lock().unwrap();
        let tid = req.get("traceId").as_str().unwrap_or("");
        let tx_id = req.get("transactionId").as_str().unwrap_or("").trim().to_string();
        let bet_id = req.get("betId").as_str().unwrap_or("").trim().to_string();
        let u = req.get("username").as_str().unwrap_or("").trim();
        let cur = req.get("currency").as_str().unwrap_or("").trim().to_ascii_uppercase();
        let amt_str = req.get("amount").as_str().unwrap_or("");
        if tx_id.is_empty() || bet_id.is_empty() || u.is_empty() || cur.is_empty() || amt_str.is_empty() {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Missing required bet fields");
        }
        let fp = bet_fingerprint(req);

        let (exp, disabled, tok_ok, units_now) = match st.accounts.get(u) {
            None => return Self::err_env(tid, status_code::SC_USER_NOT_EXISTS, "User missing"),
            Some(a) => match a.currencies.get(&cur) {
                None => return Self::err_env(tid, status_code::SC_WRONG_CURRENCY, "Wrong currency"),
                Some(sub) => (
                    sub.exponent,
                    a.disabled,
                    a.tokens.is_empty() || a.tokens.contains(req.get("token").as_str().unwrap_or("")),
                    sub.units,
                ),
            },
        };
        if let Some(prior) = st.transactions.get(&tx_id) {
            if prior.kind != "BET" || prior.fp != fp {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "Conflict");
            }
            return Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false);
        }
        if st.deducted_bets.contains_key(&bet_id) {
            return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "Duplicate betId");
        }
        if disabled {
            return Self::err_env(tid, status_code::SC_USER_DISABLED, "Disabled");
        }
        if !tok_ok {
            return Self::err_env(tid, status_code::SC_INVALID_TOKEN, "Invalid token");
        }
        let Ok(stake) = decimal_to_ledger_units(amt_str, exp, false) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Bad amount");
        };
        if stake <= 0 {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Bet amount must be positive");
        }
        if units_now < stake {
            return Self::err_env(tid, status_code::SC_INSUFFICIENT_FUNDS, "Insufficient funds");
        }
        st.accounts.get_mut(u).unwrap().currencies.get_mut(&cur).unwrap().units -= stake;
        st.transactions.insert(
            tx_id,
            TxRec {
                kind: "BET",
                fp,
                empty: false,
            },
        );
        st.deducted_bets.insert(
            bet_id,
            BetRec {
                username: u.to_string(),
                currency: cur.clone(),
                stake,
                state: BetState::Deducted,
            },
        );
        Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false)
    }

    fn on_bet_result(&self, req: &Json) -> Json {
        let mut st = self.inner.lock().unwrap();
        let tid = req.get("traceId").as_str().unwrap_or("");
        let tx_id = req.get("transactionId").as_str().unwrap_or("").trim().to_string();
        let bet_id = req.get("betId").as_str().unwrap_or("").trim().to_string();
        let u = req.get("username").as_str().unwrap_or("").trim();
        let cur = req.get("currency").as_str().unwrap_or("").trim().to_ascii_uppercase();
        let win_str = req.get("winAmount").as_str().unwrap_or("");
        let bet_amt_str = req.get("betAmount").as_str().unwrap_or("");
        if tx_id.is_empty()
            || bet_id.is_empty()
            || u.is_empty()
            || cur.is_empty()
            || win_str.is_empty()
            || bet_amt_str.is_empty()
        {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Missing required bet_result fields");
        }
        let fp = bet_result_fingerprint(req);

        let exp = match st.accounts.get(u) {
            None => return Self::err_env(tid, status_code::SC_USER_NOT_EXISTS, "User missing"),
            Some(a) => match a.currencies.get(&cur) {
                None => return Self::err_env(tid, status_code::SC_WRONG_CURRENCY, "Wrong currency"),
                Some(sub) => sub.exponent,
            },
        };
        if let Some(prior) = st.transactions.get(&tx_id) {
            if prior.kind != "SETTLE" || prior.fp != fp {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "Conflict");
            }
            return Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false);
        }
        let (Ok(bet_units), Ok(win)) = (
            decimal_to_ledger_units(bet_amt_str, exp, false),
            decimal_to_ledger_units(win_str, exp, false),
        ) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Bad bet_result amount");
        };
        {
            let Some(orig) = st.deducted_bets.get(&bet_id) else {
                return Self::err_env(tid, status_code::SC_TRANSACTION_NOT_EXISTS, "Original betId missing");
            };
            if orig.username != u || orig.currency != cur || orig.stake != bet_units {
                return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "bet_result mismatch");
            }
            if orig.state != BetState::Deducted {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "betId already finalized");
            }
        }
        let Some(next_units) = st.accounts.get(u).unwrap().currencies.get(&cur).unwrap().units.checked_add(win) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Balance overflow");
        };
        st.accounts.get_mut(u).unwrap().currencies.get_mut(&cur).unwrap().units = next_units;
        st.deducted_bets.get_mut(&bet_id).unwrap().state = BetState::Settled;
        st.transactions.insert(
            tx_id,
            TxRec {
                kind: "SETTLE",
                fp,
                empty: false,
            },
        );
        Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false)
    }

    fn on_rollback(&self, req: &Json) -> Json {
        let mut st = self.inner.lock().unwrap();
        let tid = req.get("traceId").as_str().unwrap_or("");
        let tx_id = req.get("transactionId").as_str().unwrap_or("").trim().to_string();
        let bet_id = req.get("betId").as_str().unwrap_or("").trim().to_string();
        let u = req.get("username").as_str().unwrap_or("").trim();
        let cur = req.get("currency").as_str().unwrap_or("").trim().to_ascii_uppercase();
        let amt_str = req.get("amount").as_str().unwrap_or("");
        if tx_id.is_empty() || bet_id.is_empty() || u.is_empty() || cur.is_empty() || amt_str.is_empty() {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Missing required rollback fields");
        }
        let fp = rollback_fingerprint(req);

        let exp = match st.accounts.get(u) {
            None => return Self::err_env(tid, status_code::SC_USER_NOT_EXISTS, "User missing"),
            Some(a) => match a.currencies.get(&cur) {
                None => return Self::err_env(tid, status_code::SC_WRONG_CURRENCY, "Wrong currency"),
                Some(sub) => sub.exponent,
            },
        };
        if let Some(prior) = st.transactions.get(&tx_id) {
            if prior.kind != "ROLLBACK" || prior.fp != fp {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "Conflict");
            }
            if prior.empty {
                return Self::err_env(tid, status_code::SC_TRANSACTION_NOT_EXISTS, "Never deducted");
            }
            return Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false);
        }
        let Ok(refund) = decimal_to_ledger_units(amt_str, exp, false) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Bad amount");
        };
        if refund <= 0 {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Rollback amount must be positive");
        }
        {
            let Some(orig) = st.deducted_bets.get(&bet_id) else {
                st.transactions.insert(
                    tx_id,
                    TxRec {
                        kind: "ROLLBACK",
                        fp,
                        empty: true,
                    },
                );
                return Self::err_env(tid, status_code::SC_TRANSACTION_NOT_EXISTS, "Never deducted");
            };
            if orig.username != u || orig.currency != cur || orig.stake != refund {
                return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Rollback mismatch");
            }
            if orig.state != BetState::Deducted {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "betId already finalized");
            }
        }
        let Some(next_units) = st.accounts.get(u).unwrap().currencies.get(&cur).unwrap().units.checked_add(refund) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Balance overflow");
        };
        st.accounts.get_mut(u).unwrap().currencies.get_mut(&cur).unwrap().units = next_units;
        st.deducted_bets.get_mut(&bet_id).unwrap().state = BetState::RolledBack;
        st.transactions.insert(
            tx_id,
            TxRec {
                kind: "ROLLBACK",
                fp,
                empty: false,
            },
        );
        Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false)
    }

    fn on_adjustment(&self, req: &Json) -> Json {
        let mut st = self.inner.lock().unwrap();
        let tid = req.get("traceId").as_str().unwrap_or("");
        let tx_id = req.get("transactionId").as_str().unwrap_or("").trim().to_string();
        let bet_id = req.get("betId").as_str().unwrap_or("").trim().to_string();
        let u = req.get("username").as_str().unwrap_or("").trim();
        let cur = req.get("currency").as_str().unwrap_or("").trim().to_ascii_uppercase();
        let dir = req.get("direction").as_str().unwrap_or("").trim().to_ascii_uppercase();
        let reason = req.get("reasonCode").as_str().unwrap_or("").trim();
        let amt_str = req.get("amount").as_str().unwrap_or("");
        if tx_id.is_empty()
            || bet_id.is_empty()
            || u.is_empty()
            || cur.is_empty()
            || reason.is_empty()
            || amt_str.is_empty()
            || (dir != "CREDIT" && dir != "DEBIT")
        {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Missing or invalid adjustment fields");
        }
        let fp = adjustment_fingerprint(req);

        let exp = match st.accounts.get(u) {
            None => return Self::err_env(tid, status_code::SC_USER_NOT_EXISTS, "User missing"),
            Some(a) => match a.currencies.get(&cur) {
                None => return Self::err_env(tid, status_code::SC_WRONG_CURRENCY, "Wrong currency"),
                Some(sub) => sub.exponent,
            },
        };
        if let Some(prior) = st.transactions.get(&tx_id) {
            if prior.kind != "ADJUSTMENT" || prior.fp != fp {
                return Self::err_env(tid, status_code::SC_TRANSACTION_DUPLICATED, "Conflict");
            }
            return Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false);
        }
        let Ok(adj_units) = decimal_to_ledger_units(amt_str, exp, false) else {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Bad amount");
        };
        if adj_units <= 0 {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Adjustment amount must be positive");
        }
        let Some(orig) = st.deducted_bets.get(&bet_id) else {
            return Self::err_env(tid, status_code::SC_TRANSACTION_NOT_EXISTS, "Original betId missing");
        };
        if orig.username != u || orig.currency != cur {
            return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Adjustment mismatch");
        }
        let sub = st.accounts.get_mut(u).unwrap().currencies.get_mut(&cur).unwrap();
        if dir == "DEBIT" {
            if sub.units < adj_units {
                return Self::err_env(tid, status_code::SC_INSUFFICIENT_FUNDS, "Insufficient funds");
            }
            sub.units -= adj_units;
        } else {
            let Some(next_units) = sub.units.checked_add(adj_units) else {
                return Self::err_env(tid, status_code::SC_INVALID_REQUEST, "Balance overflow");
            };
            sub.units = next_units;
        }
        st.transactions.insert(
            tx_id,
            TxRec {
                kind: "ADJUSTMENT",
                fp,
                empty: false,
            },
        );
        Self::ok_env(tid, u, st.accounts.get(u).unwrap(), &cur, false)
    }
}

impl InMemoryWallet {
    pub fn on_balance(&self, req: &Json) -> Json {
        <Self as WalletHandler>::on_balance(self, req)
    }

    pub fn on_bet(&self, req: &Json) -> Json {
        <Self as WalletHandler>::on_bet(self, req)
    }

    pub fn on_bet_result(&self, req: &Json) -> Json {
        <Self as WalletHandler>::on_bet_result(self, req)
    }

    pub fn on_rollback(&self, req: &Json) -> Json {
        <Self as WalletHandler>::on_rollback(self, req)
    }

    pub fn on_adjustment(&self, req: &Json) -> Json {
        <Self as WalletHandler>::on_adjustment(self, req)
    }
}

fn extract_trace_hint(raw_body: &[u8]) -> String {
    let head = &raw_body[..raw_body.len().min(1024)];
    let s = String::from_utf8_lossy(head);
    let bytes = s.as_bytes();
    let is_json_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let mut search_from = 0usize;
    while search_from < s.len() {
        let Some(rel_idx) = s[search_from..].find("\"traceId\"") else {
            return String::new();
        };
        let mut pos = search_from + rel_idx + 9;
        search_from = pos;
        while pos < bytes.len() && is_json_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b':' {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && is_json_ws(bytes[pos]) {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'"' {
            continue;
        }
        let val_start = pos + 1;
        let Some(rel_end_q) = s[val_start..].find('"') else {
            continue;
        };
        let candidate = &s[val_start..val_start + rel_end_q];
        if !candidate.is_empty()
            && candidate.len() <= 128
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return candidate.to_string();
        }
    }
    String::new()
}

fn dispatch_webhook(
    api_key: &str,
    hmac_secret: &str,
    wallet: &dyn WalletHandler,
    route_path: &str,
    api_key_header: &str,
    signature_header: &str,
    raw_body: &[u8],
) -> Json {
    if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
        return InMemoryWallet::err_env("", status_code::SC_INVALID_REQUEST, "Request body exceeds 1 MiB limit");
    }

    // Verify X-API-Key & X-Signature over raw bytes BEFORE JSON parsing!
    let auth = verify_webhook_headers(api_key_header, signature_header, raw_body, api_key, hmac_secret);
    if auth != status_code::SC_OK {
        return InMemoryWallet::err_env(&extract_trace_hint(raw_body), auth, "Auth/signature failed");
    }

    let Some(body_obj) = std::str::from_utf8(raw_body)
        .ok()
        .and_then(|s| Json::parse(s).ok())
        .filter(Json::is_object)
    else {
        return InMemoryWallet::err_env("", status_code::SC_INVALID_REQUEST, "Invalid JSON object");
    };
    let trace_id: String = body_obj
        .get("traceId")
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .take(128)
        .collect();

    let clean = route_path.split('?').next().unwrap_or("").trim_end_matches('/');
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if clean.ends_with("/wallet/balance") {
            wallet.on_balance(&body_obj)
        } else if clean.ends_with("/wallet/bet") {
            wallet.on_bet(&body_obj)
        } else if clean.ends_with("/wallet/bet_result") {
            wallet.on_bet_result(&body_obj)
        } else if clean.ends_with("/wallet/rollback") {
            wallet.on_rollback(&body_obj)
        } else if clean.ends_with("/wallet/adjustment") {
            wallet.on_adjustment(&body_obj)
        } else {
            InMemoryWallet::err_env(&trace_id, status_code::SC_INVALID_REQUEST, "Unknown route")
        }
    }));
    match result {
        Ok(resp) => resp,
        Err(_) => wallet_error(
            &trace_id,
            status_code::SC_OPERATOR_TIMEOUT,
            "Temporary wallet handler error",
        ),
    }
}

pub struct WebhookDispatcher<'a> {
    api_key: String,
    hmac_secret: String,
    wallet: &'a dyn WalletHandler,
}

impl<'a> WebhookDispatcher<'a> {
    /// Note: does not validate empty credentials; prefer [`Self::try_new`] or [`Self::from_credentials`].
    pub fn new(config: &Config, wallet: &'a dyn WalletHandler) -> Self {
        Self {
            api_key: config.api_key.trim().to_string(),
            hmac_secret: config.hmac_secret.clone(),
            wallet,
        }
    }

    pub fn try_new(config: &Config, wallet: &'a dyn WalletHandler) -> Result<Self, SdkError> {
        Self::from_credentials(&config.api_key, &config.hmac_secret, wallet)
    }

    pub fn from_credentials(api_key: &str, hmac_secret: &str, wallet: &'a dyn WalletHandler) -> Result<Self, SdkError> {
        let key = api_key.trim();
        if key.is_empty() {
            return Err(SdkError::Config("api_key is required".into()));
        }
        if hmac_secret.is_empty() {
            return Err(SdkError::Config("hmac_secret is required".into()));
        }
        Ok(Self {
            api_key: key.to_string(),
            hmac_secret: hmac_secret.to_string(),
            wallet,
        })
    }

    pub fn handle(&self, route_path: &str, api_key_header: &str, signature_header: &str, raw_body: &[u8]) -> Json {
        dispatch_webhook(
            &self.api_key,
            &self.hmac_secret,
            self.wallet,
            route_path,
            api_key_header,
            signature_header,
            raw_body,
        )
    }
}

/// `'static + Send + Sync` webhook dispatcher holding an `Arc<dyn WalletHandler>` for async frameworks like Axum / Actix.
pub struct SharedWebhookDispatcher {
    api_key: String,
    hmac_secret: String,
    wallet: Arc<dyn WalletHandler>,
}

impl SharedWebhookDispatcher {
    pub fn try_new(api_key: &str, hmac_secret: &str, wallet: Arc<dyn WalletHandler>) -> Result<Self, SdkError> {
        let key = api_key.trim();
        if key.is_empty() {
            return Err(SdkError::Config("api_key is required".into()));
        }
        if hmac_secret.is_empty() {
            return Err(SdkError::Config("hmac_secret is required".into()));
        }
        Ok(Self {
            api_key: key.to_string(),
            hmac_secret: hmac_secret.to_string(),
            wallet,
        })
    }

    pub fn handle(&self, route_path: &str, api_key_header: &str, signature_header: &str, raw_body: &[u8]) -> Json {
        dispatch_webhook(
            &self.api_key,
            &self.hmac_secret,
            self.wallet.as_ref(),
            route_path,
            api_key_header,
            signature_header,
            raw_body,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    fn load_vectors() -> Json {
        let raw = std::fs::read_to_string("../test-vectors.json").expect("read ../test-vectors.json");
        Json::parse(&raw).expect("parse test-vectors.json")
    }

    #[test]
    fn cross_language_golden_vectors() {
        let doc = load_vectors();

        for v in doc.get("hmacVectors").as_array().unwrap() {
            let name = v.get("name").as_str().unwrap();
            let raw = v.get("rawBody").as_str().unwrap();
            let sec = v.get("secret").as_str().unwrap();
            let sig = v.get("signature").as_str().unwrap();
            assert_eq!(raw.len() as i64, v.get("utf8ByteLength").as_i64().unwrap(), "{}:len", name);
            assert_eq!(sign_body(raw.as_bytes(), sec).unwrap(), sig, "{}:sign", name);
            assert!(verify_signature(raw.as_bytes(), sig, sec), "{}:verify", name);
            if v.contains("wrongBase64DecodedSignature") {
                let wrong = v.get("wrongBase64DecodedSignature").as_str().unwrap();
                assert!(!verify_signature(raw.as_bytes(), wrong, sec), "{}:wrongB64", name);
            }
        }

        for h in doc.get("headerVerificationVectors").as_array().unwrap() {
            let got = verify_webhook_headers(
                h.get("apiKeyHeader").as_str().unwrap(),
                h.get("signatureHeader").as_str().unwrap(),
                h.get("rawBody").as_str().unwrap().as_bytes(),
                h.get("expectedApiKey").as_str().unwrap(),
                h.get("hmacSecret").as_str().unwrap(),
            );
            assert_eq!(got, h.get("expectedStatus").as_str().unwrap());
        }

        let idem = doc.get("idempotencyVectors");
        let bet = idem.get("bet");
        assert_eq!(bet_fingerprint(bet.get("initial")), bet.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(bet_fingerprint(bet.get("retrySameBusiness")), bet.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(bet_fingerprint(bet.get("conflictDifferentAmount")), bet.get("conflictFingerprint").as_str().unwrap());

        let stl = idem.get("betResult");
        assert_eq!(bet_result_fingerprint(stl.get("initial")), stl.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(bet_result_fingerprint(stl.get("retrySameBusiness")), stl.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(bet_result_fingerprint(stl.get("conflictDifferentWinAmount")), stl.get("conflictFingerprint").as_str().unwrap());

        let rb = idem.get("rollback");
        assert_eq!(rollback_fingerprint(rb.get("initial")), rb.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(rollback_fingerprint(rb.get("retrySameBusiness")), rb.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(rollback_fingerprint(rb.get("conflictDifferentAmount")), rb.get("conflictFingerprint").as_str().unwrap());

        let adj = idem.get("adjustment");
        assert_eq!(adjustment_fingerprint(adj.get("initial")), adj.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(adjustment_fingerprint(adj.get("retrySameBusiness")), adj.get("expectedFingerprint").as_str().unwrap());
        assert_eq!(adjustment_fingerprint(adj.get("conflictDifferentDirection")), adj.get("conflictFingerprint").as_str().unwrap());

        for m in doc.get("moneyVectors").get("valid").as_array().unwrap() {
            let exp = m.get("displayExponent").as_i64().unwrap() as i32;
            let units = decimal_to_ledger_units(
                m.get("raw").as_str().unwrap(),
                exp,
                m.get("allowNegative").as_bool().unwrap(),
            )
            .unwrap();
            assert_eq!(units.to_string(), m.get("expectedUnits").as_str().unwrap());
            assert_eq!(
                ledger_units_to_decimal(units, exp).unwrap(),
                m.get("expectedFormatted").as_str().unwrap()
            );
        }
        for inv in doc.get("moneyVectors").get("invalid").as_array().unwrap() {
            assert!(
                decimal_to_ledger_units(
                    inv.get("raw").as_str().unwrap(),
                    inv.get("displayExponent").as_i64().unwrap() as i32,
                    inv.get("allowNegative").as_bool().unwrap()
                )
                .is_err(),
                "expected {} to fail",
                inv.get("name").as_str().unwrap()
            );
        }
        for sc in doc.get("statusCodes").as_array().unwrap() {
            assert_eq!(
                is_retryable_status(sc.get("code").as_str().unwrap()),
                sc.get("retryable").as_bool().unwrap()
            );
        }
    }

    #[test]
    fn s2s_libcurl_loopback_and_webhook_lifecycle() {
        let doc = load_vectors();
        let api_key = "ak_0123456789abcdef0123456789abcdef";
        let secret = "dGVzdF9zZWNyZXRfNDBfY2hhcnNfYmFzZTY0dXJsX2s";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();

        let srv_handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut s) = stream else { break };
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(idx) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(idx);
                            let head_str = String::from_utf8_lossy(&req_buf[..idx]);
                            for line in head_str.lines() {
                                if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                    content_len = rest.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(idx) = header_end {
                        if req_buf.len() >= idx + 4 + content_len {
                            break;
                        }
                    }
                }
                let Some(idx) = header_end else { continue };
                let head_str = String::from_utf8_lossy(&req_buf[..idx]);
                let raw_body = &req_buf[idx + 4..idx + 4 + content_len];
                let mut lines = head_str.lines();
                let first_line = lines.next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let mut x_key = "";
                let mut x_sig = "";
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("x-api-key") {
                            x_key = v;
                        } else if k.eq_ignore_ascii_case("x-signature") {
                            x_sig = v;
                        }
                    }
                }

                let st = verify_webhook_headers(x_key, x_sig, raw_body, api_key, secret);
                let body = Json::parse(&String::from_utf8_lossy(raw_body)).unwrap();
                let mut resp = Json::object();
                resp.set("traceId", body.get("traceId").clone());
                let mut status_line = "200 OK";
                if st != status_code::SC_OK {
                    resp.set("status", Json::Str(st.into()));
                    resp.set("message", Json::Str("bad auth".into()));
                } else {
                    resp.set("status", Json::Str("SC_OK".into()));
                    match path {
                        "/operator/v1/game/tables" => {
                            let mut t = Json::object();
                            t.set("tableId", Json::Str("T-A2".into()));
                            t.set("currency", Json::Str("USD".into()));
                            let mut data = Json::object();
                            data.set("tables", Json::Arr(vec![t]));
                            data.set("pageNo", Json::Int(1));
                            data.set("pageSize", Json::Int(50));
                            data.set("total", Json::Int(1));
                            resp.set("data", data);
                        }
                        "/operator/v1/game/url" => {
                            if body.get("currency").as_str() != Some("USD") {
                                resp.set("status", Json::Str("SC_WRONG_CURRENCY".into()));
                                resp.set("message", Json::Str("USD required".into()));
                            } else {
                                let tok = format!("b2bt_{}", "a".repeat(48));
                                let mut data = Json::object();
                                data.set("gameUrl", Json::Str(format!("https://play.lt.cniia.cloud/?token={}", tok)));
                                data.set("token", Json::Str(tok));
                                resp.set("data", data);
                            }
                        }
                        "/operator/v1/game/terminate" => {
                            let mut data = Json::object();
                            data.set("username", body.get("username").clone());
                            data.set("terminatedSessions", Json::Int(1));
                            data.set("revokedLaunchTokens", Json::Int(0));
                            resp.set("data", data);
                        }
                        "/operator/v1/player/status" => {
                            if body.get("username").as_str() == Some("locked_user") {
                                status_line = "403 Forbidden";
                                resp.set("status", Json::Str("SC_USER_DISABLED".into()));
                                resp.set("message", Json::Str("PLATFORM_RISK_LOCKED".into()));
                            } else if body.get("username").as_str() == Some("capped_user")
                                && body.get("bettingEnabled").as_bool() == Some(true)
                                && body.get("resetPnlWindow").as_bool() != Some(true)
                            {
                                status_line = "409 Conflict";
                                resp.set("status", Json::Str("SC_INVALID_REQUEST".into()));
                                resp.set("message", Json::Str("PNL_CAP_BREACHED_RESET_REQUIRED".into()));
                            } else {
                                let mut data = Json::object();
                                data.set("username", body.get("username").clone());
                                data.set("status", Json::Str("ACTIVE".into()));
                                data.set("bettingEnabled", Json::Bool(true));
                                data.set("rgRestricted", Json::Bool(false));
                                data.set("revokedSessions", Json::Int(0));
                                data.set("revokedLaunchTokens", Json::Int(0));
                                resp.set("data", data);
                            }
                        }
                        "/operator/v1/wallet/transaction-status" => {
                            let mut row = Json::object();
                            row.set("transactionId", Json::Str("bet_rs_1".into()));
                            row.set("username", body.get("username").clone());
                            row.set("status", Json::Str("COMPLETED".into()));
                            let mut data = Json::object();
                            data.set("transactions", Json::Arr(vec![row]));
                            resp.set("data", data);
                        }
                        "/operator/v1/transaction/list" => {
                            let pno = body.get("pageNo").as_i64().unwrap_or(1);
                            let mut r1 = Json::object();
                            r1.set("betId", Json::Str("b2btkt1".into()));
                            let mut r2 = Json::object();
                            r2.set("betId", Json::Str("b2btkt2".into()));
                            let mut r3 = Json::object();
                            r3.set("betId", Json::Str("b2btkt3".into()));
                            let mut data = Json::object();
                            data.set("transactions", Json::Arr(if pno == 1 { vec![r1, r2] } else { vec![r3] }));
                            data.set("pageNo", Json::Int(pno));
                            data.set("pageSize", Json::Int(2));
                            data.set("total", Json::Int(3));
                            resp.set("data", data);
                        }
                        _ => {
                            let mut rr = Json::object();
                            rr.set("outcome", Json::Str("PLAYER".into()));
                            rr.set("playerPoints", Json::Int(9));
                            rr.set("bankerPoints", Json::Int(1));
                            let mut data = Json::object();
                            data.set("betId", body.get("betId").clone());
                            data.set("status", Json::Int(1));
                            data.set("roundResult", rr);
                            resp.set("data", data);
                        }
                    }
                }
                let out_str = resp.dump();
                let http_msg = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    status_line,
                    out_str.len(),
                    out_str
                );
                let _ = s.write_all(http_msg.as_bytes());
            }
        });

        let cfg = Config {
            api_key: api_key.into(),
            hmac_secret: secret.into(),
            environment: Environment::Production,
            base_url: Some(format!("http://127.0.0.1:{}", port)),
            timeout_ms: 5000,
        };
        let client = Client::new(cfg.clone()).unwrap();

        let mut tbl_p = Json::object();
        tbl_p.set("currency", Json::Str("USD".into()));
        let tbl = client.list_tables(tbl_p).unwrap();
        assert_eq!(
            tbl.get("data").get("tables").as_array().unwrap()[0].get("tableId").as_str(),
            Some("T-A2")
        );

        let mut url_p = Json::object();
        url_p.set("username", Json::Str("player_9527".into()));
        url_p.set("tableId", Json::Str("T-A2".into()));
        url_p.set("platform", Json::Str("H5".into()));
        url_p.set("currency", Json::Str("USD".into()));
        url_p.set("lobbyUrl", Json::Str("https://merchant.example.com/lobby".into()));
        url_p.set("ipAddress", Json::Str("203.0.113.42".into()));
        let launch = client.create_game_url(url_p.clone()).unwrap();
        assert!(launch.get("data").get("token").as_str().unwrap().starts_with("b2bt_"));

        url_p.set("currency", Json::Str("JPY".into()));
        let err = client.create_game_url(url_p).unwrap_err();
        assert!(matches!(err, SdkError::Api { ref status, .. } if status == "SC_WRONG_CURRENCY"));
        assert!(!err.is_retryable());

        assert_eq!(client.list_all_transactions(1000, 2000, 2).unwrap().len(), 3);

        let mut det_p = Json::object();
        det_p.set("betId", Json::Str("b2btkt1".into()));
        det_p.set("fromTime", Json::Int(1000));
        det_p.set("toTime", Json::Int(2000));
        let det = client.get_transaction_detail(det_p).unwrap();
        assert_eq!(det.get("data").get("roundResult").get("outcome").as_str(), Some("PLAYER"));

        let mut ps_ok_p = Json::object();
        ps_ok_p.set("username", Json::Str("capped_user".into()));
        ps_ok_p.set("action", Json::Str("SET".into()));
        ps_ok_p.set("bettingEnabled", Json::Bool(true));
        ps_ok_p.set("resetPnlWindow", Json::Bool(true));
        let ps_ok = client.update_player_status(ps_ok_p).unwrap();
        assert_eq!(ps_ok.get("data").get("bettingEnabled").as_bool(), Some(true));

        let mut ps_403 = Json::object();
        ps_403.set("username", Json::Str("locked_user".into()));
        ps_403.set("action", Json::Str("SET".into()));
        ps_403.set("status", Json::Str("ACTIVE".into()));
        let err_403 = client.update_player_status(ps_403).unwrap_err();
        assert!(matches!(err_403, SdkError::Api { http_status: 403, ref status, ref message, .. } if status == "SC_USER_DISABLED" && message == "PLATFORM_RISK_LOCKED"));
        assert!(!err_403.is_retryable());

        let mut ps_409 = Json::object();
        ps_409.set("username", Json::Str("capped_user".into()));
        ps_409.set("action", Json::Str("SET".into()));
        ps_409.set("bettingEnabled", Json::Bool(true));
        let err_409 = client.update_player_status(ps_409).unwrap_err();
        assert!(matches!(err_409, SdkError::Api { http_status: 409, ref status, ref message, .. } if status == "SC_INVALID_REQUEST" && message == "PNL_CAP_BREACHED_RESET_REQUIRED"));
        assert!(!err_409.is_retryable());

        let mut wts_p = Json::object();
        wts_p.set("username", Json::Str("player_9527".into()));
        wts_p.set("fromTime", Json::Int(0));
        wts_p.set("toTime", Json::Int(86_400_000));
        let wts = client.get_wallet_transaction_status(wts_p).unwrap();
        assert_eq!(wts.get("data").get("transactions").as_array().unwrap()[0].get("username").as_str(), Some("player_9527"));

        assert!(matches!(client.get_wallet_transaction_status(Json::object()), Err(SdkError::Argument(_))));
        let mut wts_user_no_win = Json::object();
        wts_user_no_win.set("username", Json::Str("player_9527".into()));
        assert!(matches!(client.get_wallet_transaction_status(wts_user_no_win), Err(SdkError::Argument(_))));
        let mut wts_over24 = Json::object();
        wts_over24.set("username", Json::Str("player_9527".into()));
        wts_over24.set("fromTime", Json::Int(0));
        wts_over24.set("toTime", Json::Int(86_400_001));
        assert!(matches!(client.get_wallet_transaction_status(wts_over24), Err(SdkError::Argument(_))));
        let mut wts_partial = Json::object();
        wts_partial.set("transactionId", Json::Str("bet_1".into()));
        wts_partial.set("fromTime", Json::Int(1000));
        assert!(matches!(client.get_wallet_transaction_status(wts_partial), Err(SdkError::Argument(_))));
        let mut wts_inv = Json::object();
        wts_inv.set("betId", Json::Str("b2btkt1".into()));
        wts_inv.set("fromTime", Json::Int(2000));
        wts_inv.set("toTime", Json::Int(1000));
        assert!(matches!(client.get_wallet_transaction_status(wts_inv), Err(SdkError::Argument(_))));
        let mut wts_null = Json::object();
        wts_null.set("transactionId", Json::Str("bet_1".into()));
        wts_null.set("fromTime", Json::Null);
        assert!(matches!(client.get_wallet_transaction_status(wts_null), Err(SdkError::Argument(_))));
        let mut un_null = Json::object();
        un_null.set("fromTime", Json::Null);
        assert!(matches!(client.list_unsettled_transactions(un_null), Err(SdkError::Argument(_))));

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = srv_handle.join();

        // WebhookDispatcher + InMemoryWallet lifecycle + CR-01..CR-10 adversarial checks
        let tok = "b2bt_9f81c204d7e641b8a5309c17e248f6b109d3a4c5e6f70819";
        let wallet = InMemoryWallet::new();
        wallet.add_account("player_9527", "USD", "1000.00", 2, &[tok]).unwrap();
        let disp = WebhookDispatcher::try_new(&cfg, &wallet).unwrap();
        let send = |route: &str, p: &Json| -> Json {
            let raw = p.dump();
            disp.handle(route, api_key, &sign_body(raw.as_bytes(), secret).unwrap(), raw.as_bytes())
        };

        let mut bal_p = Json::object();
        bal_p.set("traceId", Json::Str("t1".into()));
        bal_p.set("username", Json::Str("player_9527".into()));
        bal_p.set("currency", Json::Str("USD".into()));
        bal_p.set("token", Json::Str(tok.into()));
        assert_eq!(send("/wallet/balance", &bal_p).get("data").get("balance").as_str(), Some("1000.00"));

        let idem = doc.get("idempotencyVectors");
        assert_eq!(send("/wallet/bet", idem.get("bet").get("initial")).get("data").get("balance").as_str(), Some("900.00"));
        assert_eq!(send("/wallet/bet", idem.get("bet").get("retrySameBusiness")).get("data").get("balance").as_str(), Some("900.00"));
        assert_eq!(send("/wallet/bet", idem.get("bet").get("conflictDifferentAmount")).get("status").as_str(), Some("SC_TRANSACTION_DUPLICATED"));

        wallet.set_disabled("player_9527", true);
        assert_eq!(send("/wallet/bet_result", idem.get("betResult").get("initial")).get("data").get("balance").as_str(), Some("1100.00"));
        assert_eq!(send("/wallet/adjustment", idem.get("adjustment").get("initial")).get("data").get("balance").as_str(), Some("1120.00"));
        assert_eq!(send("/wallet/adjustment", idem.get("adjustment").get("retrySameBusiness")).get("data").get("balance").as_str(), Some("1120.00"));
        assert_eq!(send("/wallet/adjustment", idem.get("adjustment").get("conflictDifferentDirection")).get("status").as_str(), Some("SC_TRANSACTION_DUPLICATED"));
        let mut debit_adj = idem.get("adjustment").get("initial").clone();
        debit_adj.set("transactionId", Json::Str("adj_debit_rs".into()));
        debit_adj.set("direction", Json::Str("DEBIT".into()));
        assert_eq!(send("/wallet/adjustment", &debit_adj).get("data").get("balance").as_str(), Some("1100.00"));

        // CR-03: Rollback after already-settled betId rejected!
        assert_eq!(send("/wallet/rollback", idem.get("rollback").get("initial")).get("status").as_str(), Some("SC_TRANSACTION_DUPLICATED"));

        let mut unknown_rb = idem.get("rollback").get("initial").clone();
        unknown_rb.set("transactionId", Json::Str("rb_b2btkt000000000000000000000000".into()));
        unknown_rb.set("betId", Json::Str("b2btkt000000000000000000000000".into()));
        unknown_rb.set("externalTransactionId", Json::Str("b2btkt000000000000000000000000".into()));
        assert_eq!(send("/wallet/rollback", &unknown_rb).get("status").as_str(), Some("SC_TRANSACTION_NOT_EXISTS"));

        // CR-01 & CR-07: Pre-auth deep nesting rejected; signed >64 depth rejected; bad surrogate \uD83D\u0041 does NOT underflow/panic!
        assert_eq!(
            disp.handle("/wallet/bet", "bad", "bad", "[".repeat(50_000).as_bytes()).get("status").as_str(),
            Some("SC_AUTHENTICATION_FAILED")
        );
        let deep_signed = format!("{{\"a\":{}{}}}", "[".repeat(80), "]".repeat(80));
        assert_eq!(
            disp.handle("/wallet/bet", api_key, &sign_body(deep_signed.as_bytes(), secret).unwrap(), deep_signed.as_bytes())
                .get("status")
                .as_str(),
            Some("SC_INVALID_REQUEST")
        );
        assert!(Json::parse("{\"bad\":\"\\uD83D\\u0041\"}").is_err());
        assert_eq!(Json::parse("{\"ok\":\"\\uD83C\\uDFB2\"}").unwrap().get("ok").as_str(), Some("🎲"));
    }

    #[test]
    fn hardening_timestamp_ratelimit_overflow_and_json_regressions() {
        struct MockTransport {
            last_ts: Mutex<Option<String>>,
            list_traces: Mutex<Vec<String>>,
            p1_calls: AtomicU64,
        }
        impl HttpTransport for MockTransport {
            fn post_json(
                &self,
                _url: &str,
                _api_key: &str,
                _signature: &str,
                _raw_body: &[u8],
                _timeout_ms: u64,
            ) -> Result<(u16, Vec<u8>), SdkError> {
                Ok((500, b"unused".to_vec()))
            }

            fn post_json_with_timestamp(
                &self,
                url: &str,
                _api_key: &str,
                _signature: &str,
                timestamp: Option<&str>,
                raw_body: &[u8],
                _timeout_ms: u64,
            ) -> Result<(u16, Vec<u8>), SdkError> {
                *self.last_ts.lock().unwrap() = timestamp.map(String::from);
                let body = Json::parse(&String::from_utf8_lossy(raw_body)).unwrap();
                if url.ends_with("/operator/v1/ping") {
                    match body.get("traceId").as_str().unwrap_or("") {
                        "m1_json_429" => return Ok((429, br#"{"statusCode":429,"message":"Too Many Requests"}"#.to_vec())),
                        "m1_empty_429" => return Ok((429, br#"{"status":"","message":"Empty"}"#.to_vec())),
                        "m1_json_503" => return Ok((503, br#"{"error":"unavailable"}"#.to_vec())),
                        _ => return Ok((429, b"Too Many Requests".to_vec())),
                    }
                }
                self.list_traces
                    .lock()
                    .unwrap()
                    .push(body.get("traceId").as_str().unwrap_or("").to_string());
                let pno = body.get("pageNo").as_i64().unwrap_or(1);
                let mut resp = Json::object();
                resp.set("traceId", body.get("traceId").clone());
                if pno == 1 && self.p1_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    resp.set("status", Json::Str(status_code::SC_RATE_LIMITED.into()));
                    resp.set("message", Json::Str("slow down".into()));
                } else {
                    resp.set("status", Json::Str(status_code::SC_OK.into()));
                    let mut r1 = Json::object();
                    r1.set("betId", Json::Str("b1".into()));
                    let mut r2 = Json::object();
                    r2.set("betId", Json::Str("b2".into()));
                    let mut r3 = Json::object();
                    r3.set("betId", Json::Str("b3".into()));
                    let mut data = Json::object();
                    data.set("transactions", Json::Arr(if pno == 1 { vec![r1, r2] } else { vec![r3] }));
                    data.set("pageNo", Json::Int(pno));
                    data.set("pageSize", Json::Int(2));
                    data.set("total", Json::Int(3));
                    resp.set("data", data);
                }
                Ok((200, resp.dump().into_bytes()))
            }
        }

        let api_key = "ak_0123456789abcdef0123456789abcdef";
        let secret = "dGVzdF9zZWNyZXRfNDBfY2hhcnNfYmFzZTY0dXJsX2s";
        let transport = Arc::new(MockTransport {
            last_ts: Mutex::new(None),
            list_traces: Mutex::new(Vec::new()),
            p1_calls: AtomicU64::new(0),
        });
        let client = Client::with_transport(
            Config {
                api_key: api_key.into(),
                hmac_secret: secret.into(),
                environment: Environment::Sandbox,
                base_url: None,
                timeout_ms: 5000,
            },
            transport.clone(),
        )
        .unwrap()
        .with_send_timestamp(true);

        let err = client.ping(Json::object()).unwrap_err();
        assert!(matches!(err, SdkError::Api { http_status: 429, ref status, .. } if status == status_code::SC_RATE_LIMITED));
        assert!(err.is_retryable());
        let ts_val = transport.last_ts.lock().unwrap().clone().unwrap();
        assert!(ts_val.len() >= 13 && ts_val.bytes().all(|b| b.is_ascii_digit()));

        // M1: JSON 429 / 503 with missing or empty status
        for (tid, exp_http, exp_st) in [
            ("m1_json_429", 429u16, status_code::SC_RATE_LIMITED),
            ("m1_empty_429", 429u16, status_code::SC_RATE_LIMITED),
            ("m1_json_503", 503u16, status_code::SC_OPERATOR_TIMEOUT),
        ] {
            let mut p = Json::object();
            p.set("traceId", Json::Str(tid.into()));
            let e = client.ping(p).unwrap_err();
            assert!(matches!(e, SdkError::Api { http_status, ref status, .. } if http_status == exp_http && status == exp_st));
            assert!(e.is_retryable());
        }

        // M3: custom HttpTransport that omits post_json_with_timestamp returns SdkError::Config when send_timestamp=true
        struct LegacyOnlyTransport;
        impl HttpTransport for LegacyOnlyTransport {
            fn post_json(&self, _u: &str, _k: &str, _s: &str, _b: &[u8], _t: u64) -> Result<(u16, Vec<u8>), SdkError> {
                Ok((200, br#"{"traceId":"t","status":"SC_OK","data":{}}"#.to_vec()))
            }
        }
        let legacy_client = Client::with_transport(
            Config {
                api_key: api_key.into(),
                hmac_secret: secret.into(),
                environment: Environment::Sandbox,
                base_url: None,
                timeout_ms: 5000,
            },
            Arc::new(LegacyOnlyTransport),
        )
        .unwrap()
        .with_send_timestamp(true);
        let cfg_err = legacy_client.ping(Json::object()).unwrap_err();
        assert!(matches!(cfg_err, SdkError::Config(_)));
        assert!(!cfg_err.is_retryable());

        // m1: caller-supplied traceId in filters is stripped so every page & retry gets a distinct fresh UUID
        let mut filters = Json::object();
        filters.set("username", Json::Str("player_9527".into()));
        filters.set("traceId", Json::Str("caller-fixed-trace".into()));
        let rows = client
            .list_all_transactions_with_options(1000, 2000, 2, filters, 3, 0)
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(transport.p1_calls.load(Ordering::Relaxed), 2);
        {
            let traces = transport.list_traces.lock().unwrap();
            assert_eq!(traces.len(), 3);
            let uniq: HashSet<&String> = traces.iter().collect();
            assert_eq!(uniq.len(), 3);
            assert!(!uniq.contains(&"caller-fixed-trace".to_string()));
        }

        // m9: duplicate JSON object keys follow last-key-wins
        let dup = Json::parse(r#"{"k":"first","k":"second","nested":{"x":1,"x":2}}"#).unwrap();
        assert_eq!(dup.get("k").as_str(), Some("second"));
        assert_eq!(dup.get("nested").get("x").as_i64(), Some(2));

        // m2: libcurl >16 MiB response returns non-retryable SC_INVALID_REQUEST (not retryable Transport)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut tmp = [0u8; 4096];
                let _ = s.read(&mut tmp);
                let total_len: usize = 16 * 1024 * 1024 + 65536;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    total_len
                );
                if s.write_all(hdr.as_bytes()).is_ok() {
                    let chunk = vec![b'a'; 65536];
                    let mut sent = 0usize;
                    while sent < total_len {
                        let to_send = (total_len - sent).min(chunk.len());
                        if s.write_all(&chunk[..to_send]).is_err() {
                            break;
                        }
                        sent += to_send;
                    }
                }
            }
        });
        let ov_client = Client::new(Config {
            api_key: api_key.into(),
            hmac_secret: secret.into(),
            environment: Environment::Production,
            base_url: Some(format!("http://127.0.0.1:{}", port)),
            timeout_ms: 5000,
        })
        .unwrap();
        let mut ov_req = Json::object();
        ov_req.set("traceId", Json::Str("t_rs_overflow".into()));
        let ov_err = ov_client.ping(ov_req).unwrap_err();
        assert!(matches!(
            ov_err,
            SdkError::Api { ref trace_id, ref status, .. }
                if trace_id == "t_rs_overflow" && status == status_code::SC_INVALID_REQUEST
        ));
        assert!(!ov_err.is_retryable());
        let _ = srv.join();

        // Verify SharedWebhookDispatcher is 'static + Send + Sync without base_url
        fn assert_static_send_sync<T: 'static + Send + Sync>(_: &T) {}
        let wallet = Arc::new(InMemoryWallet::new());
        wallet.add_account("player_9527", "USD", "500.00", 2, &[]).unwrap();
        let shared = Arc::new(SharedWebhookDispatcher::try_new(api_key, secret, wallet).unwrap());
        assert_static_send_sync(&shared);
        let raw = r#"{"traceId":"t_s","username":"player_9527","currency":"USD","token":"b2bt_0000"}"#;
        let out = shared.handle(
            "/wallet/balance",
            api_key,
            &sign_body(raw.as_bytes(), secret).unwrap(),
            raw.as_bytes(),
        );
        assert_eq!(out.get("data").get("balance").as_str(), Some("500.00"));

        // v1.5.11 regressions: panic & wallet_ok isolation -> SC_OPERATOR_TIMEOUT, SdkError PartialEq/Eq, wallet_ok/wallet_error allowlist guards, strict JSON whitespace & UTF-8 lossy trace hint, atomic checked_add before state mutation
        assert!(decimal_to_ledger_units("0", 0, false) == Ok(0));
        assert!(decimal_to_ledger_units("0.00", 2, false) == Ok(0));
        assert_eq!(SdkError::Money("x".into()), SdkError::Money("x".into()));

        struct PanickingWallet;
        impl WalletHandler for PanickingWallet {
            fn on_balance(&self, req: &Json) -> Json {
                wallet_error(req.get("traceId").as_str().unwrap_or(""), status_code::SC_INSUFFICIENT_FUNDS, "explicit insufficient")
            }
            fn on_bet(&self, req: &Json) -> Json {
                let amt = req.get("amount").as_str().unwrap_or("bad_amt");
                match decimal_to_ledger_units(amt, 2, false) {
                    Ok(_) => wallet_ok(req.get("traceId").as_str().unwrap_or(""), "p1", "USD", "100.00", None),
                    Err(e) => wallet_error(req.get("traceId").as_str().unwrap_or(""), status_code::SC_INVALID_REQUEST, &e.to_string()),
                }
            }
            fn on_bet_result(&self, req: &Json) -> Json {
                match req.get("mode").as_str() {
                    Some("bad_balance") => wallet_ok(req.get("traceId").as_str().unwrap_or(""), "p1", "USD", "-1.00", None),
                    Some("nan_balance") => wallet_ok(req.get("traceId").as_str().unwrap_or(""), "p1", "USD", "NaN", None),
                    _ => panic!("ERROR: deadlock detected (40P01) on table wallets"),
                }
            }
            fn on_rollback(&self, req: &Json) -> Json {
                wallet_error(req.get("traceId").as_str().unwrap_or(""), status_code::SC_TRANSACTION_NOT_EXISTS, "missing")
            }
        }
        let pw = PanickingWallet;
        let pw_disp = WebhookDispatcher::from_credentials(api_key, secret, &pw).unwrap();
        let pw_raw = br#"{"traceId":"t_rs_panic","transactionId":"stl_1"}"#;
        let pw_res = pw_disp.handle("/wallet/bet_result", api_key, &sign_body(pw_raw, secret).unwrap(), pw_raw);
        assert_eq!(pw_res.get("traceId").as_str(), Some("t_rs_panic"));
        assert_eq!(pw_res.get("status").as_str(), Some(status_code::SC_OPERATOR_TIMEOUT));
        assert_eq!(pw_res.get("message").as_str(), Some("Temporary wallet handler error"));
        assert!(!pw_res.get("message").as_str().unwrap().contains("40P01"));

        for mode in ["bad_balance", "nan_balance"] {
            let bb_raw = format!(r#"{{"traceId":"t_rs_{}","mode":"{}"}}"#, mode, mode);
            let bb_res = pw_disp.handle("/wallet/bet_result", api_key, &sign_body(bb_raw.as_bytes(), secret).unwrap(), bb_raw.as_bytes());
            assert_eq!(bb_res.get("traceId").as_str(), Some(format!("t_rs_{}", mode).as_str()));
            assert_eq!(bb_res.get("status").as_str(), Some(status_code::SC_OPERATOR_TIMEOUT));
            assert_eq!(bb_res.get("message").as_str(), Some("Temporary wallet handler error"));
            assert!(!bb_res.get("message").as_str().unwrap().contains("wallet_ok"));
        }

        for bad_amt in ["not_a_number", "1.123456", "-5.00"] {
            let bd_raw = format!(r#"{{"traceId":"t_rs_bad_dec","amount":"{}"}}"#, bad_amt);
            let bd_res = pw_disp.handle("/wallet/bet", api_key, &sign_body(bd_raw.as_bytes(), secret).unwrap(), bd_raw.as_bytes());
            assert_eq!(bd_res.get("status").as_str(), Some(status_code::SC_INVALID_REQUEST));
        }
        let bal_raw = br#"{"traceId":"t_rs_insuff"}"#;
        let bal_res = pw_disp.handle("/wallet/balance", api_key, &sign_body(bal_raw, secret).unwrap(), bal_raw);
        assert_eq!(bal_res.get("status").as_str(), Some(status_code::SC_INSUFFICIENT_FUNDS));

        let ok_b = wallet_ok("t_ok", "player_1", "JPY", "0", None);
        assert_eq!(ok_b.get("status").as_str(), Some(status_code::SC_OK));
        assert_eq!(ok_b.get("data").get("balance").as_str(), Some("0"));
        assert!(ok_b.get("data").get("timestamp").as_i64().unwrap_or(0) > 0);
        let err_b = wallet_error("t_err", status_code::SC_USER_DISABLED, "disabled");
        assert_eq!(err_b.get("status").as_str(), Some(status_code::SC_USER_DISABLED));
        assert_eq!(err_b.get("message").as_str(), Some("disabled"));

        for bad_st in [
            "",
            "   ",
            status_code::SC_OK,
            " SC_OK ",
            "sc_ok",
            "Sc_Ok",
            " sc_ok ",
            "SC_",
            "SC_TIMEOUT",
            "SC_CUSTOM",
            "INSUFFICIENT_FUNDS",
        ] {
            let coerced = wallet_error("t_coerce", bad_st, "guarded");
            assert_eq!(coerced.get("status").as_str(), Some(status_code::SC_OPERATOR_TIMEOUT));
            assert_eq!(coerced.get("message").as_str(), Some("Temporary wallet handler error"));
            let coerced_empty = wallet_error("t_coerce_empty", bad_st, "");
            assert_eq!(coerced_empty.get("status").as_str(), Some(status_code::SC_OPERATOR_TIMEOUT));
            assert_eq!(coerced_empty.get("message").as_str(), Some("Temporary wallet handler error"));
        }
        for bad_bal in ["", "   ", "-1.00", "abc", "10.", ".5", "10.00 "] {
            let res = std::panic::catch_unwind(|| wallet_ok("t_bad", "player_1", "USD", bad_bal, None));
            assert!(res.is_err(), "expected wallet_ok({:?}) to panic", bad_bal);
        }

        // Strict JSON whitespace in extract_trace_hint must reject non-string values or key-like string values
        assert_eq!(extract_trace_hint(br#"{"traceId": 123, "username": "alice"}"#), "");
        assert_eq!(extract_trace_hint(br#"{"a": "traceId", "b": "evil"}"#), "");
        assert_eq!(extract_trace_hint(br#"{"a": "traceId", "traceId": "t_real_1"}"#), "t_real_1");
        let bad_hint_res = pw_disp.handle("/wallet/bet", "bad_key", "bad_sig", br#"{"traceId": 123, "username": "alice"}"#);
        assert_eq!(bad_hint_res.get("traceId").as_str(), Some(""));
        let fake_key_res = pw_disp.handle("/wallet/bet", "bad_key", "bad_sig", br#"{"a": "traceId", "b": "evil"}"#);
        assert_eq!(fake_key_res.get("traceId").as_str(), Some(""));

        // Multi-byte UTF-8 split at byte 1024 boundary must still extract traceId hint
        let mut split_utf8 = br#"{"traceId":"t_split_1024","pad":""#.to_vec();
        while split_utf8.len() < 1023 {
            split_utf8.push(b'a');
        }
        split_utf8.extend_from_slice("中".as_bytes()); // 3-byte char split across byte 1024
        split_utf8.extend_from_slice(br#""}"#);
        let hint_res = pw_disp.handle("/wallet/bet", "bad_key", "bad_sig", &split_utf8);
        assert_eq!(hint_res.get("status").as_str(), Some(status_code::SC_AUTHENTICATION_FAILED));
        assert_eq!(hint_res.get("traceId").as_str(), Some("t_split_1024"));

        // P3-2: InMemoryWallet::on_bet_result & on_rollback must NOT mutate bet state on i128 balance overflow
        let ov_wallet = InMemoryWallet::new();
        // i128::MAX = 170141183460469231731687303715884105727; exp=0 => 1 unit = 0.001 => 170141183460469231731687303715884105 leaves 727 units headroom
        ov_wallet
            .add_account("whale_settle", "JPY", "170141183460469231731687303715884105", 0, &[])
            .unwrap();
        let mut bet_ov = Json::object();
        bet_ov.set("traceId", Json::Str("t_ov_bet_1".into()));
        bet_ov.set("transactionId", Json::Str("tx_ov_bet_1".into()));
        bet_ov.set("betId", Json::Str("bet_ov_1".into()));
        bet_ov.set("externalTransactionId", Json::Str("bet_ov_1".into()));
        bet_ov.set("roundId", Json::Str("r_ov_1".into()));
        bet_ov.set("username", Json::Str("whale_settle".into()));
        bet_ov.set("currency", Json::Str("JPY".into()));
        bet_ov.set("gameCode", Json::Str("BACCARAT".into()));
        bet_ov.set("amount", Json::Str("1".into()));
        assert_eq!(ov_wallet.on_bet(&bet_ov).get("status").as_str(), Some(status_code::SC_OK));

        let mut stl_ov = Json::object();
        stl_ov.set("traceId", Json::Str("t_ov_stl_fail".into()));
        stl_ov.set("transactionId", Json::Str("tx_ov_stl_fail".into()));
        stl_ov.set("betId", Json::Str("bet_ov_1".into()));
        stl_ov.set("externalTransactionId", Json::Str("bet_ov_1".into()));
        stl_ov.set("roundId", Json::Str("r_ov_1".into()));
        stl_ov.set("username", Json::Str("whale_settle".into()));
        stl_ov.set("currency", Json::Str("JPY".into()));
        stl_ov.set("gameCode", Json::Str("BACCARAT".into()));
        stl_ov.set("betAmount", Json::Str("1".into()));
        stl_ov.set("winAmount", Json::Str("2".into()));
        let stl_fail_res = ov_wallet.on_bet_result(&stl_ov);
        assert_eq!(stl_fail_res.get("status").as_str(), Some(status_code::SC_INVALID_REQUEST));
        assert_eq!(stl_fail_res.get("message").as_str(), Some("Balance overflow"));

        // Bet must still be Deducted so a valid non-overflowing settlement succeeds
        let mut stl_ok = stl_ov.clone();
        stl_ok.set("traceId", Json::Str("t_ov_stl_ok".into()));
        stl_ok.set("transactionId", Json::Str("tx_ov_stl_ok".into()));
        stl_ok.set("winAmount", Json::Str("1".into()));
        assert_eq!(ov_wallet.on_bet_result(&stl_ok).get("status").as_str(), Some(status_code::SC_OK));

        // Same atomicity check for on_rollback
        ov_wallet
            .add_account("whale_rb", "JPY", "170141183460469231731687303715884104", 0, &[])
            .unwrap();
        let mut bet_rb = bet_ov.clone();
        bet_rb.set("traceId", Json::Str("t_ov_rb_bet".into()));
        bet_rb.set("transactionId", Json::Str("tx_ov_rb_bet".into()));
        bet_rb.set("betId", Json::Str("bet_ov_rb".into()));
        bet_rb.set("externalTransactionId", Json::Str("bet_ov_rb".into()));
        bet_rb.set("username", Json::Str("whale_rb".into()));
        assert_eq!(ov_wallet.on_bet(&bet_rb).get("status").as_str(), Some(status_code::SC_OK));

        // Credit adjustment pushes balance to ...105000 (727 headroom), so rollback of 1 (1000 units) overflows
        let mut adj_up = Json::object();
        adj_up.set("traceId", Json::Str("t_ov_adj_up".into()));
        adj_up.set("transactionId", Json::Str("tx_ov_adj_up".into()));
        adj_up.set("betId", Json::Str("bet_ov_rb".into()));
        adj_up.set("externalTransactionId", Json::Str("bet_ov_rb".into()));
        adj_up.set("roundId", Json::Str("r_ov_1".into()));
        adj_up.set("username", Json::Str("whale_rb".into()));
        adj_up.set("currency", Json::Str("JPY".into()));
        adj_up.set("gameCode", Json::Str("BACCARAT".into()));
        adj_up.set("direction", Json::Str("CREDIT".into()));
        adj_up.set("reasonCode", Json::Str("MANUAL".into()));
        adj_up.set("amount", Json::Str("2".into()));
        assert_eq!(ov_wallet.on_adjustment(&adj_up).get("status").as_str(), Some(status_code::SC_OK));

        let mut rb_fail = Json::object();
        rb_fail.set("traceId", Json::Str("t_ov_rb_fail".into()));
        rb_fail.set("transactionId", Json::Str("tx_ov_rb_fail".into()));
        rb_fail.set("betId", Json::Str("bet_ov_rb".into()));
        rb_fail.set("externalTransactionId", Json::Str("bet_ov_rb".into()));
        rb_fail.set("roundId", Json::Str("r_ov_1".into()));
        rb_fail.set("username", Json::Str("whale_rb".into()));
        rb_fail.set("currency", Json::Str("JPY".into()));
        rb_fail.set("gameCode", Json::Str("BACCARAT".into()));
        rb_fail.set("amount", Json::Str("1".into()));
        let rb_fail_res = ov_wallet.on_rollback(&rb_fail);
        assert_eq!(rb_fail_res.get("status").as_str(), Some(status_code::SC_INVALID_REQUEST));
        assert_eq!(rb_fail_res.get("message").as_str(), Some("Balance overflow"));

        // Debit adjustment restores headroom, then rollback must succeed because bet remained Deducted
        let mut adj_down = adj_up.clone();
        adj_down.set("traceId", Json::Str("t_ov_adj_down".into()));
        adj_down.set("transactionId", Json::Str("tx_ov_adj_down".into()));
        adj_down.set("direction", Json::Str("DEBIT".into()));
        adj_down.set("amount", Json::Str("1".into()));
        assert_eq!(ov_wallet.on_adjustment(&adj_down).get("status").as_str(), Some(status_code::SC_OK));

        let mut rb_ok = rb_fail.clone();
        rb_ok.set("traceId", Json::Str("t_ov_rb_ok".into()));
        rb_ok.set("transactionId", Json::Str("tx_ov_rb_ok".into()));
        assert_eq!(ov_wallet.on_rollback(&rb_ok).get("status").as_str(), Some(status_code::SC_OK));
    }

    #[test]
    fn v160_s2s_and_webhook_contracts() {
        let api_key = "ak_0123456789abcdef0123456789abcdef";
        let secret = "dGVzdF9zZWNyZXRfNDBfY2hhcnNfYmFzZTY0dXJsX2s";

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();

        let srv_handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut s) = stream else { break };
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(idx) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(idx);
                            let head_str = String::from_utf8_lossy(&req_buf[..idx]);
                            for line in head_str.lines() {
                                if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                    content_len = rest.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(idx) = header_end {
                        if req_buf.len() >= idx + 4 + content_len {
                            break;
                        }
                    }
                }
                let Some(idx) = header_end else { continue };
                let head_str = String::from_utf8_lossy(&req_buf[..idx]);
                let raw_body = &req_buf[idx + 4..idx + 4 + content_len];
                let mut lines = head_str.lines();
                let first_line = lines.next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let mut x_key = "";
                let mut x_sig = "";
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("x-api-key") {
                            x_key = v;
                        } else if k.eq_ignore_ascii_case("x-signature") {
                            x_sig = v;
                        }
                    }
                }

                let st = verify_webhook_headers(x_key, x_sig, raw_body, api_key, secret);
                let body = Json::parse(&String::from_utf8_lossy(raw_body)).unwrap();
                let mut resp = Json::object();
                resp.set("traceId", body.get("traceId").clone());
                if st != status_code::SC_OK {
                    resp.set("status", Json::Str(st.into()));
                    resp.set("message", Json::Str("bad auth".into()));
                } else {
                    resp.set("status", Json::Str(status_code::SC_OK.into()));
                    match path {
                        "/operator/v1/player/balance-notify" => {
                            let uname = body.get("username").as_str().unwrap_or("");
                            let mut data = Json::object();
                            data.set("username", Json::Str(uname.into()));
                            if uname == "player_offline" {
                                data.set("currency", Json::Null);
                                data.set("notified", Json::Bool(false));
                                data.set("activeSessions", Json::Int(0));
                                data.set("serverTime", Json::Int(1_764_200_000_001));
                            } else {
                                let cur = body
                                    .get("currency")
                                    .as_str()
                                    .filter(|c| !c.is_empty())
                                    .unwrap_or("USD");
                                data.set("currency", Json::Str(cur.into()));
                                data.set("notified", Json::Bool(true));
                                data.set("activeSessions", Json::Int(2));
                                data.set("serverTime", Json::Int(1_764_200_000_000));
                            }
                            resp.set("data", data);
                        }
                        "/operator/v1/game/ccu" => {
                            let tid = body.get("tableId").as_str().unwrap_or("").trim();
                            let mut data = Json::object();
                            data.set("operatorId", Json::Str("OP_TEST".into()));
                            if !tid.is_empty() {
                                let mut t1 = Json::object();
                                t1.set("tableId", Json::Str(tid.into()));
                                t1.set("gameCode", Json::Str(format!("BACCARAT_{}", tid)));
                                t1.set("playerCount", Json::Int(7));
                                data.set("onlinePlayers", Json::Int(7));
                                data.set("seatedPlayers", Json::Int(7));
                                data.set("lobbyPlayers", Json::Int(0));
                                data.set("tables", Json::Arr(vec![t1]));
                                data.set("serverTime", Json::Int(1_764_200_000_100));
                            } else {
                                let mut t1 = Json::object();
                                t1.set("tableId", Json::Str("T-A2".into()));
                                t1.set("gameCode", Json::Str("BACCARAT_T-A2".into()));
                                t1.set("playerCount", Json::Int(7));
                                let mut t2 = Json::object();
                                t2.set("tableId", Json::Str("T-A3".into()));
                                t2.set("gameCode", Json::Str("BACCARAT_T-A3".into()));
                                t2.set("playerCount", Json::Int(2));
                                data.set("onlinePlayers", Json::Int(12));
                                data.set("seatedPlayers", Json::Int(9));
                                data.set("lobbyPlayers", Json::Int(3));
                                data.set("tables", Json::Arr(vec![t1, t2]));
                                data.set("serverTime", Json::Int(1_764_200_000_200));
                            }
                            resp.set("data", data);
                        }
                        "/operator/v1/wallet/transaction-status" => {
                            let pno = body.get("pageNo").as_i64().unwrap_or(1);
                            let psize = body.get("pageSize").as_i64().unwrap_or(200);
                            let all_rows: Vec<Json> = (1..=3)
                                .map(|i| {
                                    let mut row = Json::object();
                                    row.set("transactionId", Json::Str(format!("bet_rs_{}", i)));
                                    row.set("username", body.get("username").clone());
                                    row.set("status", Json::Str("COMPLETED".into()));
                                    row
                                })
                                .collect();
                            let start = ((pno - 1).max(0) * psize.max(0)) as usize;
                            let page_rows: Vec<Json> = all_rows
                                .into_iter()
                                .skip(start)
                                .take(psize.max(0) as usize)
                                .collect();
                            let total = 3_i64;
                            let mut data = Json::object();
                            data.set("transactions", Json::Arr(page_rows));
                            data.set("pageNo", Json::Int(pno));
                            data.set("pageSize", Json::Int(psize));
                            data.set("total", Json::Int(total));
                            data.set("hasMore", Json::Bool(pno * psize < total));
                            resp.set("data", data);
                        }
                        _ => {
                            resp.set("status", Json::Str(status_code::SC_INVALID_REQUEST.into()));
                            resp.set("message", Json::Str("unexpected path".into()));
                        }
                    }
                }
                let out_str = resp.dump();
                let http_msg = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    out_str.len(),
                    out_str
                );
                let _ = s.write_all(http_msg.as_bytes());
            }
        });

        let cfg = Config {
            api_key: api_key.into(),
            hmac_secret: secret.into(),
            environment: Environment::Production,
            base_url: Some(format!("http://127.0.0.1:{}", port)),
            timeout_ms: 5000,
        };
        let client = Client::new(cfg).unwrap();

        // 1. notify_player_balance: online (notified: true) & offline (notified: false, nullable currency)
        let mut bn_online = Json::object();
        bn_online.set("username", Json::Str("player_online".into()));
        bn_online.set("currency", Json::Str("CNY".into()));
        bn_online.set("reason", Json::Str("DEPOSIT".into()));
        let bn_online_res = client.notify_player_balance(bn_online).unwrap();
        assert_eq!(bn_online_res.get("traceId").as_str().unwrap().len(), 36);
        assert_eq!(bn_online_res.get("status").as_str(), Some(status_code::SC_OK));
        let bn_on_data = bn_online_res.get("data");
        assert_eq!(bn_on_data.get("username").as_str(), Some("player_online"));
        assert_eq!(bn_on_data.get("currency").as_str(), Some("CNY"));
        assert_eq!(bn_on_data.get("notified").as_bool(), Some(true));
        assert_eq!(bn_on_data.get("activeSessions").as_i64(), Some(2));
        assert_eq!(bn_on_data.get("serverTime").as_i64(), Some(1_764_200_000_000));

        let mut bn_offline = Json::object();
        bn_offline.set("username", Json::Str("player_offline".into()));
        let bn_offline_res = client.notify_player_balance(bn_offline).unwrap();
        let bn_off_data = bn_offline_res.get("data");
        assert_eq!(bn_off_data.get("username").as_str(), Some("player_offline"));
        assert!(bn_off_data.get("currency").is_null());
        assert_eq!(bn_off_data.get("notified").as_bool(), Some(false));
        assert_eq!(bn_off_data.get("activeSessions").as_i64(), Some(0));
        assert_eq!(bn_off_data.get("serverTime").as_i64(), Some(1_764_200_000_001));

        assert!(matches!(client.notify_player_balance(Json::object()), Err(SdkError::Argument(_))));
        let mut bn_blank = Json::object();
        bn_blank.set("username", Json::Str("   ".into()));
        assert!(matches!(client.notify_player_balance(bn_blank), Err(SdkError::Argument(_))));
        let mut bn_int_user = Json::object();
        bn_int_user.set("username", Json::Int(42));
        assert!(matches!(client.notify_player_balance(bn_int_user), Err(SdkError::Argument(_))));

        // 2. get_game_ccu: aggregate & tableId filter
        let ccu_all_res = client.get_game_ccu(Json::object()).unwrap();
        assert_eq!(ccu_all_res.get("traceId").as_str().unwrap().len(), 36);
        let ccu_all = ccu_all_res.get("data");
        assert_eq!(ccu_all.get("operatorId").as_str(), Some("OP_TEST"));
        assert_eq!(ccu_all.get("onlinePlayers").as_i64(), Some(12));
        assert_eq!(ccu_all.get("seatedPlayers").as_i64(), Some(9));
        assert_eq!(ccu_all.get("lobbyPlayers").as_i64(), Some(3));
        assert_eq!(ccu_all.get("serverTime").as_i64(), Some(1_764_200_000_200));
        let all_tables = ccu_all.get("tables").as_array().unwrap();
        assert_eq!(all_tables.len(), 2);
        assert_eq!(all_tables[0].get("tableId").as_str(), Some("T-A2"));
        assert_eq!(all_tables[0].get("gameCode").as_str(), Some("BACCARAT_T-A2"));
        assert_eq!(all_tables[0].get("playerCount").as_i64(), Some(7));
        assert_eq!(all_tables[1].get("tableId").as_str(), Some("T-A3"));
        assert_eq!(all_tables[1].get("gameCode").as_str(), Some("BACCARAT_T-A3"));
        assert_eq!(all_tables[1].get("playerCount").as_i64(), Some(2));

        let mut ccu_tbl_req = Json::object();
        ccu_tbl_req.set("tableId", Json::Str("T-A2".into()));
        let ccu_tbl_res = client.get_game_ccu(ccu_tbl_req).unwrap();
        let ccu_tbl = ccu_tbl_res.get("data");
        assert_eq!(ccu_tbl.get("operatorId").as_str(), Some("OP_TEST"));
        assert_eq!(ccu_tbl.get("onlinePlayers").as_i64(), Some(7));
        assert_eq!(ccu_tbl.get("seatedPlayers").as_i64(), Some(7));
        assert_eq!(ccu_tbl.get("lobbyPlayers").as_i64(), Some(0));
        assert_eq!(ccu_tbl.get("serverTime").as_i64(), Some(1_764_200_000_100));
        let tbl_rows = ccu_tbl.get("tables").as_array().unwrap();
        assert_eq!(tbl_rows.len(), 1);
        assert_eq!(tbl_rows[0].get("tableId").as_str(), Some("T-A2"));
        assert_eq!(tbl_rows[0].get("gameCode").as_str(), Some("BACCARAT_T-A2"));
        assert_eq!(tbl_rows[0].get("playerCount").as_i64(), Some(7));

        // 3. get_wallet_transaction_status with pageNo/pageSize & pagination metadata
        let mut wts_base = Json::object();
        wts_base.set("username", Json::Str("player_9527".into()));
        wts_base.set("fromTime", Json::Int(0));
        wts_base.set("toTime", Json::Int(86_400_000));

        let mut wts_p1 = wts_base.clone();
        wts_p1.set("pageNo", Json::Int(1));
        wts_p1.set("pageSize", Json::Int(2));
        let p1 = client.get_wallet_transaction_status(wts_p1).unwrap();
        assert_eq!(p1.get("data").get("transactions").as_array().unwrap().len(), 2);
        assert_eq!(p1.get("data").get("pageNo").as_i64(), Some(1));
        assert_eq!(p1.get("data").get("pageSize").as_i64(), Some(2));
        assert_eq!(p1.get("data").get("total").as_i64(), Some(3));
        assert_eq!(p1.get("data").get("hasMore").as_bool(), Some(true));

        let mut wts_p2 = wts_base.clone();
        wts_p2.set("pageNo", Json::Int(2));
        wts_p2.set("pageSize", Json::Int(2));
        let p2 = client.get_wallet_transaction_status(wts_p2).unwrap();
        let p2_rows = p2.get("data").get("transactions").as_array().unwrap();
        assert_eq!(p2_rows.len(), 1);
        assert_eq!(p2_rows[0].get("transactionId").as_str(), Some("bet_rs_3"));
        assert_eq!(p2.get("data").get("pageNo").as_i64(), Some(2));
        assert_eq!(p2.get("data").get("pageSize").as_i64(), Some(2));
        assert_eq!(p2.get("data").get("total").as_i64(), Some(3));
        assert_eq!(p2.get("data").get("hasMore").as_bool(), Some(false));

        let mut wts_null_pg = wts_base.clone();
        wts_null_pg.set("pageNo", Json::Null);
        wts_null_pg.set("pageSize", Json::Null);
        let p_def = client.get_wallet_transaction_status(wts_null_pg).unwrap();
        assert_eq!(p_def.get("data").get("pageNo").as_i64(), Some(1));
        assert_eq!(p_def.get("data").get("pageSize").as_i64(), Some(200));
        assert_eq!(p_def.get("data").get("total").as_i64(), Some(3));
        assert_eq!(p_def.get("data").get("hasMore").as_bool(), Some(false));

        for (field, bad_val) in [
            ("pageNo", Json::Int(0)),
            ("pageNo", Json::Int(1_000_001)),
            ("pageNo", Json::Str("1".into())),
            ("pageSize", Json::Int(0)),
            ("pageSize", Json::Int(201)),
            ("pageSize", Json::Bool(true)),
        ] {
            let mut bad = wts_base.clone();
            bad.set(field, bad_val);
            assert!(matches!(client.get_wallet_transaction_status(bad), Err(SdkError::Argument(_))));
        }

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = srv_handle.join();

        // 4. /wallet/bet_result with isEndRound: 0 (non-last) and isEndRound: 1 (last) in same round,
        //    plus confirming outbound X-Timestamp header does not break X-Signature verification.
        let tok = "b2bt_9f81c204d7e641b8a5309c17e248f6b109d3a4c5e6f70819";
        let wallet = InMemoryWallet::new();
        wallet.add_account("player_v16", "USD", "1000.00", 2, &[tok]).unwrap();
        let disp = WebhookDispatcher::from_credentials(api_key, secret, &wallet).unwrap();

        let make_bet = |tx_id: &str, bet_id: &str, amount: &str| {
            let mut p = Json::object();
            p.set("traceId", Json::Str(format!("tr_{}", tx_id)));
            p.set("transactionId", Json::Str(tx_id.into()));
            p.set("username", Json::Str("player_v16".into()));
            p.set("betId", Json::Str(bet_id.into()));
            p.set("externalTransactionId", Json::Str(bet_id.into()));
            p.set("roundId", Json::Str("round_v16_multi_1".into()));
            p.set("currency", Json::Str("USD".into()));
            p.set("gameCode", Json::Str("BACCARAT_T-A2".into()));
            p.set("token", Json::Str(tok.into()));
            p.set("amount", Json::Str(amount.into()));
            p
        };
        let make_settle = |tx_id: &str, bet_id: &str, bet_amt: &str, win_amt: &str, win_loss: &str, res_type: &str, is_end_round: i64| {
            let mut p = Json::object();
            p.set("traceId", Json::Str(format!("tr_{}", tx_id)));
            p.set("transactionId", Json::Str(tx_id.into()));
            p.set("username", Json::Str("player_v16".into()));
            p.set("betId", Json::Str(bet_id.into()));
            p.set("externalTransactionId", Json::Str(bet_id.into()));
            p.set("roundId", Json::Str("round_v16_multi_1".into()));
            p.set("currency", Json::Str("USD".into()));
            p.set("gameCode", Json::Str("BACCARAT_T-A2".into()));
            p.set("betAmount", Json::Str(bet_amt.into()));
            p.set("winAmount", Json::Str(win_amt.into()));
            p.set("effectiveTurnover", Json::Str(bet_amt.into()));
            p.set("winLoss", Json::Str(win_loss.into()));
            p.set("jackpotAmount", Json::Str("0.00".into()));
            p.set("resultType", Json::Str(res_type.into()));
            p.set("isFreespin", Json::Int(0));
            p.set("isEndRound", Json::Int(is_end_round));
            p.set("betTime", Json::Int(1_764_200_000_000));
            p
        };
        let dispatch_with_ts = |route: &str, payload: &Json, x_timestamp: &str| -> Json {
            let raw = payload.dump();
            let sig = sign_body(raw.as_bytes(), secret).unwrap();
            let mut headers = HashMap::new();
            headers.insert("X-API-Key", api_key);
            headers.insert("X-Signature", sig.as_str());
            headers.insert("X-Timestamp", x_timestamp);
            assert_eq!(
                verify_webhook_headers(
                    headers["X-API-Key"],
                    headers["X-Signature"],
                    raw.as_bytes(),
                    api_key,
                    secret,
                ),
                status_code::SC_OK
            );
            let mut ts_prefixed = x_timestamp.as_bytes().to_vec();
            ts_prefixed.extend_from_slice(raw.as_bytes());
            let wrong_ts_sig = sign_body(&ts_prefixed, secret).unwrap();
            assert!(!verify_signature(raw.as_bytes(), &wrong_ts_sig, secret));
            disp.handle(route, headers["X-API-Key"], headers["X-Signature"], raw.as_bytes())
        };

        let b1 = make_bet("bet_v16_1", "b2btkt_v16_1", "50.00");
        let b2 = make_bet("bet_v16_2", "b2btkt_v16_2", "30.00");
        assert_eq!(dispatch_with_ts("/wallet/bet", &b1, "1764200000010").get("data").get("balance").as_str(), Some("950.00"));
        assert_eq!(dispatch_with_ts("/wallet/bet", &b2, "1764200000020").get("data").get("balance").as_str(), Some("920.00"));

        // Non-last ticket in round: isEndRound = 0
        let stl1 = make_settle("stl_v16_1", "b2btkt_v16_1", "50.00", "100.00", "50.00", "WIN", 0);
        assert_eq!(dispatch_with_ts("/wallet/bet_result", &stl1, "1764200001000").get("data").get("balance").as_str(), Some("1020.00"));
        let mut stl1_retry = stl1.clone();
        stl1_retry.set("traceId", Json::Str("tr_stl_v16_1_retry".into()));
        assert_eq!(dispatch_with_ts("/wallet/bet_result", &stl1_retry, "1764200002000").get("data").get("balance").as_str(), Some("1020.00"));
        let mut stl1_conflict = stl1.clone();
        stl1_conflict.set("isEndRound", Json::Int(1));
        assert_eq!(
            dispatch_with_ts("/wallet/bet_result", &stl1_conflict, "1764200003000").get("status").as_str(),
            Some(status_code::SC_TRANSACTION_DUPLICATED)
        );

        // Last ticket in same round: isEndRound = 1
        let stl2 = make_settle("stl_v16_2", "b2btkt_v16_2", "30.00", "0.00", "-30.00", "LOSE", 1);
        assert_eq!(dispatch_with_ts("/wallet/bet_result", &stl2, "1764200004000").get("data").get("balance").as_str(), Some("1020.00"));
        let mut stl2_retry = stl2.clone();
        stl2_retry.set("traceId", Json::Str("tr_stl_v16_2_retry".into()));
        assert_eq!(dispatch_with_ts("/wallet/bet_result", &stl2_retry, "1764200005000").get("data").get("balance").as_str(), Some("1020.00"));
    }

    #[test]
    fn test_v170_multi_currency_wallet_balances_and_shared_token() {
        let legacy = wallet_ok("t_rs_v17_legacy", "p_mc", "USD", "1000.00", Some(1763612000000));
        assert!(legacy.get("data").get("balances").is_null());

        let multi = wallet_ok_with_balances(
            "t_rs_v17_multi",
            "p_mc",
            "USD",
            "1000.00",
            &[
                WalletBalanceItem { currency: " usd ".into(), balance: "1000.00".into() },
                WalletBalanceItem { currency: "cny".into(), balance: "7200.00".into() },
                WalletBalanceItem { currency: "JPY".into(), balance: "150000".into() },
            ],
            Some(1763612000000),
        );
        let arr = multi.get("data").get("balances").as_array().expect("balances array");
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0].get("currency").as_str(), Some("USD"));
        assert_eq!(arr[1].get("currency").as_str(), Some("CNY"));
        assert_eq!(arr[2].get("balance").as_str(), Some("150000"));

        let over64: Vec<WalletBalanceItem> = (0..65)
            .map(|i| WalletBalanceItem {
                currency: format!("{}{}A", (b'A' + (i / 26) as u8) as char, (b'A' + (i % 26) as u8) as char),
                balance: "1.00".into(),
            })
            .collect();
        assert!(std::panic::catch_unwind(|| wallet_ok_with_balances("t", "u", "USD", "1.00", &[WalletBalanceItem { currency: "US".into(), balance: "1.00".into() }], Some(1))).is_err());
        assert!(std::panic::catch_unwind(|| wallet_ok_with_balances("t", "u", "USD", "1.00", &[WalletBalanceItem { currency: "USD".into(), balance: "-1.00".into() }], Some(1))).is_err());
        assert!(std::panic::catch_unwind(|| wallet_ok_with_balances("t", "u", "USD", "1.00", &[WalletBalanceItem { currency: "USD".into(), balance: "1.00".into() }, WalletBalanceItem { currency: "usd".into(), balance: "2.00".into() }], Some(1))).is_err());
        assert!(std::panic::catch_unwind(|| wallet_ok_with_balances("t", "u", "USD", "1.00", &over64, Some(1))).is_err());

        let api_key = "ak_v170_rs_multicurrency_0001";
        let secret = "dGVzdF9zZWNyZXRfNDBfY2hhcnNfYmFzZTY0dXJsX2s";
        let tok = "b2bt_v17_rs_multicurrency_0123456789abcdef0123456";
        let wallet = InMemoryWallet::new();
        wallet.add_account("p_mc", "USD", "1000.00", 2, &[tok]).unwrap();
        wallet.add_currency("p_mc", "CNY", "7200.00", 2).unwrap();
        wallet.add_currency("p_mc", "JPY", "50000", 0).unwrap();
        let disp = WebhookDispatcher::from_credentials(api_key, secret, &wallet).unwrap();

        let call_wh = |route: &str, payload: &Json| -> Json {
            let raw = payload.dump();
            let sig = sign_body(raw.as_bytes(), secret).unwrap();
            disp.handle(route, api_key, &sig, raw.as_bytes())
        };

        let mut bal_req = Json::object();
        bal_req.set("traceId", Json::Str("t_rs_mc_1".into()));
        bal_req.set("username", Json::Str("p_mc".into()));
        bal_req.set("currency", Json::Str("USD".into()));
        bal_req.set("token", Json::Str(tok.into()));
        let bal_res = call_wh("/wallet/balance", &bal_req);
        assert_eq!(bal_res.get("status").as_str(), Some(status_code::SC_OK));
        let mc_arr = bal_res.get("data").get("balances").as_array().unwrap();
        assert_eq!(mc_arr.len(), 3);
        assert_eq!(mc_arr[2].get("balance").as_str(), Some("50000"));

        let mut eur_req = bal_req.clone();
        eur_req.set("currency", Json::Str("EUR".into()));
        assert_eq!(call_wh("/wallet/balance", &eur_req).get("status").as_str(), Some(status_code::SC_WRONG_CURRENCY));

        let mut bet_req = Json::object();
        bet_req.set("traceId", Json::Str("t_rs_mc_bet".into()));
        bet_req.set("transactionId", Json::Str("bet_rs_mc_1".into()));
        bet_req.set("betId", Json::Str("tkt_rs_mc_1".into()));
        bet_req.set("externalTransactionId", Json::Str("tkt_rs_mc_1".into()));
        bet_req.set("roundId", Json::Str("rnd_rs_mc_1".into()));
        bet_req.set("username", Json::Str("p_mc".into()));
        bet_req.set("currency", Json::Str("JPY".into()));
        bet_req.set("gameCode", Json::Str("BACCARAT:T-A2".into()));
        bet_req.set("token", Json::Str(tok.into()));
        bet_req.set("amount", Json::Str("1000".into()));
        let bet_res = call_wh("/wallet/bet", &bet_req);
        assert_eq!(bet_res.get("status").as_str(), Some(status_code::SC_OK));
        assert_eq!(bet_res.get("data").get("balance").as_str(), Some("49000"));
        assert!(bet_res.get("data").get("balances").is_null());

        let mut stl_req = Json::object();
        stl_req.set("traceId", Json::Str("t_rs_mc_stl".into()));
        stl_req.set("transactionId", Json::Str("stl_rs_mc_1".into()));
        stl_req.set("betId", Json::Str("tkt_rs_mc_1".into()));
        stl_req.set("externalTransactionId", Json::Str("tkt_rs_mc_1".into()));
        stl_req.set("roundId", Json::Str("rnd_rs_mc_1".into()));
        stl_req.set("username", Json::Str("p_mc".into()));
        stl_req.set("currency", Json::Str("JPY".into()));
        stl_req.set("gameCode", Json::Str("BACCARAT:T-A2".into()));
        stl_req.set("betAmount", Json::Str("1000".into()));
        stl_req.set("winAmount", Json::Str("2000".into()));
        stl_req.set("effectiveTurnover", Json::Str("1000".into()));
        stl_req.set("winLoss", Json::Str("1000".into()));
        stl_req.set("jackpotAmount", Json::Str("0".into()));
        stl_req.set("resultType", Json::Str("WIN".into()));
        stl_req.set("isFreespin", Json::Int(0));
        stl_req.set("isEndRound", Json::Int(1));
        stl_req.set("betTime", Json::Int(1764200000100));
        let stl_res = call_wh("/wallet/bet_result", &stl_req);
        assert_eq!(stl_res.get("status").as_str(), Some(status_code::SC_OK));
        assert_eq!(stl_res.get("data").get("balance").as_str(), Some("51000"));

        let bal_after = call_wh("/wallet/balance", &bal_req);
        let after_arr = bal_after.get("data").get("balances").as_array().unwrap();
        assert_eq!(after_arr[2].get("balance").as_str(), Some("51000"));
    }
}
