use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use thiserror::Error;

const CLIENT_ID_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const FRAME_VERSION: u8 = 1;

#[derive(Debug, Error)]
enum CoreError {
    #[error("config pointer is null")]
    NullConfig,
    #[error("config json is not valid utf-8")]
    ConfigUtf8,
    #[error("config json parse failed: {0}")]
    ConfigParse(#[from] serde_json::Error),
    #[error("tunnel_key_hex must be 64 hex chars")]
    BadKeyLength,
    #[error("tunnel_key_hex is not valid hex")]
    BadKeyHex,
    #[error("random generator failed")]
    Random,
    #[error("core pointer is null")]
    NullCore,
    #[error("packet pointer is null")]
    NullPacket,
    #[error("envelope is too short")]
    ShortEnvelope,
    #[error("unsupported frame version")]
    UnsupportedVersion,
    #[error("client id mismatch")]
    ClientMismatch,
    #[error("decrypt failed")]
    Decrypt,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RelayConfig {
    pub profile_name: String,
    pub transport_url: String,
    pub relay_auth: String,
    pub tunnel_key_hex: String,
    pub google_host: String,
    pub sni: Vec<String>,
    pub deployment_ids: Vec<String>,
    pub socks_username: String,
    pub socks_password: String,
    pub mode: RelayMode,
    pub mtu: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    SecureVps,
    WorkerRelay,
    LocalProxyOnly,
}

#[derive(Debug, Serialize)]
struct ConfigSummary<'a> {
    profile_name: &'a str,
    mode: &'a RelayMode,
    transport_host: String,
    deployment_count: usize,
    sni_count: usize,
    has_socks_auth: bool,
    mtu: u16,
}

#[derive(Debug, Serialize)]
struct CoreStats {
    started: bool,
    sealed_packets: u64,
    opened_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    next_sequence: u64,
}

#[repr(C)]
pub struct RelayBuffer {
    ptr: *mut u8,
    len: usize,
}

pub struct RelayCore {
    config: RelayConfig,
    cipher: Aes256Gcm,
    client_id: [u8; CLIENT_ID_LEN],
    started: AtomicBool,
    sequence: AtomicU64,
    sealed_packets: AtomicU64,
    opened_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

impl RelayCore {
    fn new(config: RelayConfig) -> Result<Self, CoreError> {
        let key = decode_hex_key(&config.tunnel_key_hex)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| CoreError::BadKeyLength)?;
        let mut client_id = [0_u8; CLIENT_ID_LEN];
        getrandom::getrandom(&mut client_id).map_err(|_| CoreError::Random)?;
        Ok(Self {
            config,
            cipher,
            client_id,
            started: AtomicBool::new(true),
            sequence: AtomicU64::new(1),
            sealed_packets: AtomicU64::new(0),
            opened_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        })
    }

    fn seal_packet(&self, packet: &[u8]) -> Result<Vec<u8>, CoreError> {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mut nonce_bytes = [0_u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| CoreError::Random)?;

        let mut plain = Vec::with_capacity(1 + CLIENT_ID_LEN + 8 + 4 + packet.len());
        plain.push(FRAME_VERSION);
        plain.extend_from_slice(&self.client_id);
        plain.extend_from_slice(&seq.to_be_bytes());
        plain.extend_from_slice(&(packet.len() as u32).to_be_bytes());
        plain.extend_from_slice(packet);

        let cipher_text = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_slice())
            .map_err(|_| CoreError::Decrypt)?;

        let mut envelope = Vec::with_capacity(NONCE_LEN + cipher_text.len());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&cipher_text);

        self.sealed_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
        Ok(B64.encode(envelope).into_bytes())
    }

    fn open_packet(&self, envelope_b64: &[u8]) -> Result<Vec<u8>, CoreError> {
        let envelope = B64.decode(envelope_b64).map_err(|_| CoreError::Decrypt)?;
        if envelope.len() < NONCE_LEN + 16 {
            return Err(CoreError::ShortEnvelope);
        }
        let nonce = &envelope[..NONCE_LEN];
        let cipher_text = &envelope[NONCE_LEN..];
        let plain = self
            .cipher
            .decrypt(Nonce::from_slice(nonce), cipher_text)
            .map_err(|_| CoreError::Decrypt)?;

        if plain.len() < 1 + CLIENT_ID_LEN + 8 + 4 {
            return Err(CoreError::ShortEnvelope);
        }
        if plain[0] != FRAME_VERSION {
            return Err(CoreError::UnsupportedVersion);
        }
        let cid_start = 1;
        let cid_end = cid_start + CLIENT_ID_LEN;
        if plain[cid_start..cid_end] != self.client_id {
            return Err(CoreError::ClientMismatch);
        }
        let len_start = cid_end + 8;
        let body_len = u32::from_be_bytes([
            plain[len_start],
            plain[len_start + 1],
            plain[len_start + 2],
            plain[len_start + 3],
        ]) as usize;
        let body_start = len_start + 4;
        if plain.len() < body_start + body_len {
            return Err(CoreError::ShortEnvelope);
        }
        let packet = plain[body_start..body_start + body_len].to_vec();
        self.opened_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
        Ok(packet)
    }

    fn stats(&self) -> CoreStats {
        CoreStats {
            started: self.started.load(Ordering::Relaxed),
            sealed_packets: self.sealed_packets.load(Ordering::Relaxed),
            opened_packets: self.opened_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            next_sequence: self.sequence.load(Ordering::Relaxed),
        }
    }
}

fn decode_hex_key(input: &str) -> Result<[u8; 32], CoreError> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::BadKeyLength);
    }
    let mut out = [0_u8; 32];
    for i in 0..32 {
        let part = &trimmed[i * 2..i * 2 + 2];
        out[i] = u8::from_str_radix(part, 16).map_err(|_| CoreError::BadKeyHex)?;
    }
    Ok(out)
}

fn transport_host(url: &str) -> String {
    let no_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    no_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .split('@')
        .last()
        .unwrap_or("")
        .to_string()
}

fn buffer_from_vec(mut data: Vec<u8>) -> RelayBuffer {
    data.shrink_to_fit();
    let buffer = RelayBuffer {
        ptr: data.as_mut_ptr(),
        len: data.len(),
    };
    std::mem::forget(data);
    buffer
}

fn buffer_from_string(text: String) -> RelayBuffer {
    buffer_from_vec(text.into_bytes())
}

fn error_buffer(err: CoreError) -> RelayBuffer {
    buffer_from_string(err.to_string())
}

fn with_core<T>(core: *mut RelayCore, f: impl FnOnce(&RelayCore) -> Result<T, CoreError>) -> Result<T, CoreError> {
    if core.is_null() {
        return Err(CoreError::NullCore);
    }
    let core = unsafe { &*core };
    f(core)
}

#[no_mangle]
pub extern "C" fn relay_core_new(config_json: *const c_char, error_out: *mut RelayBuffer) -> *mut RelayCore {
    let result = (|| {
        if config_json.is_null() {
            return Err(CoreError::NullConfig);
        }
        let raw = unsafe { CStr::from_ptr(config_json) };
        let json = raw.to_str().map_err(|_| CoreError::ConfigUtf8)?;
        let config: RelayConfig = serde_json::from_str(json)?;
        RelayCore::new(config)
    })();

    match result {
        Ok(core) => Box::into_raw(Box::new(core)),
        Err(err) => {
            if !error_out.is_null() {
                unsafe { ptr::write(error_out, error_buffer(err)); }
            }
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn relay_core_free(core: *mut RelayCore) {
    if !core.is_null() {
        unsafe { drop(Box::from_raw(core)); }
    }
}

#[no_mangle]
pub extern "C" fn relay_core_config_summary(core: *mut RelayCore) -> RelayBuffer {
    match with_core(core, |core| {
        let summary = ConfigSummary {
            profile_name: &core.config.profile_name,
            mode: &core.config.mode,
            transport_host: transport_host(&core.config.transport_url),
            deployment_count: core.config.deployment_ids.len(),
            sni_count: core.config.sni.len(),
            has_socks_auth: !core.config.socks_username.is_empty() && !core.config.socks_password.is_empty(),
            mtu: core.config.mtu,
        };
        serde_json::to_string(&summary).map_err(CoreError::ConfigParse)
    }) {
        Ok(json) => buffer_from_string(json),
        Err(err) => error_buffer(err),
    }
}

#[no_mangle]
pub extern "C" fn relay_core_stats_json(core: *mut RelayCore) -> RelayBuffer {
    match with_core(core, |core| {
        serde_json::to_string(&core.stats()).map_err(CoreError::ConfigParse)
    }) {
        Ok(json) => buffer_from_string(json),
        Err(err) => error_buffer(err),
    }
}

#[no_mangle]
pub extern "C" fn relay_core_seal_packet(
    core: *mut RelayCore,
    packet_ptr: *const u8,
    packet_len: usize,
) -> RelayBuffer {
    if packet_ptr.is_null() {
        return error_buffer(CoreError::NullPacket);
    }
    let packet = unsafe { std::slice::from_raw_parts(packet_ptr, packet_len) };
    match with_core(core, |core| core.seal_packet(packet)) {
        Ok(out) => buffer_from_vec(out),
        Err(err) => error_buffer(err),
    }
}

#[no_mangle]
pub extern "C" fn relay_core_open_packet(
    core: *mut RelayCore,
    envelope_ptr: *const u8,
    envelope_len: usize,
) -> RelayBuffer {
    if envelope_ptr.is_null() {
        return error_buffer(CoreError::NullPacket);
    }
    let envelope = unsafe { std::slice::from_raw_parts(envelope_ptr, envelope_len) };
    match with_core(core, |core| core.open_packet(envelope)) {
        Ok(out) => buffer_from_vec(out),
        Err(err) => error_buffer(err),
    }
}

#[no_mangle]
pub extern "C" fn relay_core_buffer_free(buffer: RelayBuffer) {
    if !buffer.ptr.is_null() && buffer.len > 0 {
        unsafe {
            drop(Vec::from_raw_parts(buffer.ptr, buffer.len, buffer.len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> RelayConfig {
        RelayConfig {
            profile_name: "dev".to_string(),
            transport_url: "https://relay.example/tunnel".to_string(),
            relay_auth: "outer-auth".to_string(),
            tunnel_key_hex: "00".repeat(32),
            google_host: "216.239.38.120".to_string(),
            sni: vec!["www.google.com".to_string()],
            deployment_ids: vec!["TEST_APPS_SCRIPT_DEPLOYMENT".to_string()],
            socks_username: "user".to_string(),
            socks_password: "pass".to_string(),
            mode: RelayMode::SecureVps,
            mtu: 1280,
        }
    }

    #[test]
    fn seal_open_round_trips_packet() {
        let core = RelayCore::new(config()).unwrap();
        let packet = b"fake-ip-packet";
        let sealed = core.seal_packet(packet).unwrap();
        let opened = core.open_packet(&sealed).unwrap();
        assert_eq!(opened, packet);
        assert_eq!(core.stats().sealed_packets, 1);
        assert_eq!(core.stats().opened_packets, 1);
    }

    #[test]
    fn rejects_wrong_key_length() {
        let mut cfg = config();
        cfg.tunnel_key_hex = "bad".to_string();
        assert!(RelayCore::new(cfg).is_err());
    }
}
