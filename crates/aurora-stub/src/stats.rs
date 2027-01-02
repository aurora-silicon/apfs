// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Anonymous, opt-in statistics for `aurora-stub upgrade-stub`.
//!
//! Sends one `stub_upgrade` report to `telemetry.aurorasilicon.org/api/report`
//! only when the owner opts in (interactively after confirming the upgrade, or
//! via `--share-stats`). Off by default; no terminal sends nothing without
//! `--share-stats`. Failures to send never disturb the upgrade.

use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::Error;
use crate::upgrade_stub::PolicyMode;

pub const DEFAULT_STATS_URL: &str = "https://telemetry.aurorasilicon.org/api/report";
pub const PRIVACY_URL: &str = "https://github.com/aurora-silicon/telemetry/blob/main/PRIVACY.md";
const STATS_URL_ENV: &str = "AURORA_STUB_STATS_URL";
const DMI_PRODUCT_SKU_PATH: &str = "/sys/class/dmi/id/product_sku";
const DEFAULT_TIMEOUT_SECS: u32 = 5;

/// Closed failure reason list. Must stay in sync with `STUB_UPGRADE_REASONS`
/// in `aurora-silicon/telemetry/src/reports.ts`.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NotRoot,
    StubDiscovery,
    Unqualified,
    SysfwTooOld,
    AlreadyInProgress,
    PowerCheck,
    SpaceShort,
    Stage1Source,
    OwnerMissing,
    FallbackMissing,
    IpswMedia,
    BackupFailed,
    GrowFailed,
    StagingFailed,
    TssFailed,
    PolicyRetire,
    PolicyCommit,
    PolicyAmbiguous,
    VerifyFailed,
    FinalizeFailed,
    ApfsError,
    IoError,
    Interrupted,
    Other,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRoot => "not_root",
            Self::StubDiscovery => "stub_discovery",
            Self::Unqualified => "unqualified",
            Self::SysfwTooOld => "sysfw_too_old",
            Self::AlreadyInProgress => "already_in_progress",
            Self::PowerCheck => "power_check",
            Self::SpaceShort => "space_short",
            Self::Stage1Source => "stage1_source",
            Self::OwnerMissing => "owner_missing",
            Self::FallbackMissing => "fallback_missing",
            Self::IpswMedia => "ipsw_media",
            Self::BackupFailed => "backup_failed",
            Self::GrowFailed => "grow_failed",
            Self::StagingFailed => "staging_failed",
            Self::TssFailed => "tss_failed",
            Self::PolicyRetire => "policy_retire",
            Self::PolicyCommit => "policy_commit",
            Self::PolicyAmbiguous => "policy_ambiguous",
            Self::VerifyFailed => "verify_failed",
            Self::FinalizeFailed => "finalize_failed",
            Self::ApfsError => "apfs_error",
            Self::IoError => "io_error",
            Self::Interrupted => "interrupted",
            Self::Other => "other",
        }
    }
}

pub fn policy_mode_wire(mode: PolicyMode) -> Option<&'static str> {
    match mode {
        PolicyMode::FullMainAndRecovery => Some("full_main_and_recovery"),
        PolicyMode::OneTrip => Some("one_trip"),
        PolicyMode::TwoTrip => Some("two_trip"),
        PolicyMode::Stage1Only => None,
    }
}

pub fn valid_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            14 => {
                if c != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(c, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

pub fn random_uuid_v4() -> Option<String> {
    let mut bytes = crate::tss::random_bytes::<16>().ok()?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn is_valid_apple_model(s: &str) -> bool {
    let prefixes = ["MacBookAir", "MacBookPro", "Macmini", "iMac", "Mac"];
    for prefix in prefixes {
        if let Some(rest) = s.strip_prefix(prefix) {
            let Some((major, minor)) = rest.split_once(',') else {
                return false;
            };
            return (1..=2).contains(&major.len())
                && (1..=2).contains(&minor.len())
                && major.bytes().all(|b| b.is_ascii_digit())
                && minor.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn is_valid_board_tag(s: &str) -> bool {
    let b = s.as_bytes();
    if !(4..=6).contains(&b.len()) {
        return false;
    }
    matches!(b[0], b'j' | b'k')
        && b[1..4].iter().all(|c| c.is_ascii_digit())
        && b[4..].iter().all(|c| c.is_ascii_lowercase())
}

pub fn sanitize_model(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\0');
    if is_valid_apple_model(trimmed) || is_valid_board_tag(trimmed) {
        return trimmed.to_string();
    }
    "unknown".to_string()
}

pub fn detect_model(board_fallback: Option<&str>) -> String {
    detect_model_from(Path::new(DMI_PRODUCT_SKU_PATH), board_fallback)
}

fn detect_model_from(dmi_sku_path: &Path, board_fallback: Option<&str>) -> String {
    if let Ok(raw) = fs::read_to_string(dmi_sku_path) {
        let model = sanitize_model(&raw);
        if model != "unknown" {
            return model;
        }
    }
    if let Some(board) = board_fallback {
        let lower = board.trim().to_ascii_lowercase();
        let stripped = lower.strip_prefix("apple,").unwrap_or(&lower);
        let stripped = stripped.strip_suffix("ap").unwrap_or(stripped);
        let model = sanitize_model(stripped);
        if model != "unknown" {
            return model;
        }
    }
    "unknown".to_string()
}

pub fn sanitize_firmware(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('\0');
    let prefix: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let prefix = prefix.trim_end_matches('.');
    let parts: Vec<&str> = prefix.split('.').collect();
    let ok = (1..=3).contains(&parts.len())
        && parts[0].len() == 2
        && parts[0].bytes().all(|b| b.is_ascii_digit())
        && parts[1..]
            .iter()
            .all(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    if ok {
        prefix.to_string()
    } else {
        "unknown".to_string()
    }
}

fn allowed_proto(url: &str) -> Option<&'static str> {
    if url.starts_with("https://") {
        return Some("=https");
    }
    if url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://[::1]:")
    {
        return Some("=http");
    }
    None
}

fn stats_url() -> String {
    match std::env::var(STATS_URL_ENV) {
        Ok(val) if !val.trim().is_empty() => val.trim().to_string(),
        _ => DEFAULT_STATS_URL.to_string(),
    }
}

pub fn stats_state_path(upgrade_state_path: &Path) -> PathBuf {
    let mut os = upgrade_state_path.as_os_str().to_owned();
    os.push(".stats");
    PathBuf::from(os)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SavedState {
    report_id: String,
    model: String,
    boot_firmware_before: String,
    target: String,
    policy_mode: String,
    consent: Option<bool>,
    sent: bool,
}

impl SavedState {
    fn load(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        let mut id = None;
        let mut model = None;
        let mut fw_before = None;
        let mut target = None;
        let mut policy_mode = None;
        let mut consent = None;
        let mut sent = false;
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "id" => id = Some(v.to_string()),
                "model" => model = Some(sanitize_model(v)),
                "boot_firmware_before" => fw_before = Some(sanitize_firmware(v)),
                "target" => target = Some(sanitize_firmware(v)),
                "policy_mode" => {
                    if matches!(v, "full_main_and_recovery" | "one_trip" | "two_trip") {
                        policy_mode = Some(v.to_string());
                    }
                }
                "consent" => match v {
                    "yes" => consent = Some(true),
                    "no" => consent = Some(false),
                    _ => {}
                },
                "sent" => sent = v == "1",
                _ => {}
            }
        }
        let report_id = id.filter(|s| valid_uuid_v4(s))?;
        Some(Self {
            report_id,
            model: model.unwrap_or_else(|| "unknown".into()),
            boot_firmware_before: fw_before.unwrap_or_else(|| "unknown".into()),
            target: target.unwrap_or_else(|| "unknown".into()),
            policy_mode: policy_mode.unwrap_or_else(|| "full_main_and_recovery".into()),
            consent,
            sent,
        })
    }

    fn save(&self, path: &Path) {
        let Some(parent) = path.parent() else {
            return;
        };
        let _ = fs::create_dir_all(parent);
        let consent = match self.consent {
            Some(true) => "yes",
            Some(false) | None => "no",
        };
        let sent = if self.sent { "1" } else { "0" };
        let body = format!(
            "id={}\nmodel={}\nboot_firmware_before={}\ntarget={}\npolicy_mode={}\nconsent={}\nsent={}\n",
            self.report_id,
            self.model,
            self.boot_firmware_before,
            self.target,
            self.policy_mode,
            consent,
            sent,
        );
        let tmp = PathBuf::from(format!("{}.new", path.display()));
        let Ok(mut file) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
        else {
            return;
        };
        if file.write_all(body.as_bytes()).is_ok() {
            let _ = file.sync_all();
            let _ = fs::rename(&tmp, path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn build_payload(
    report_id: &str,
    model: &str,
    boot_firmware_before: &str,
    target: &str,
    policy_mode: &str,
    reason: Option<Reason>,
    pretty: bool,
) -> String {
    let result = if reason.is_some() { "failed" } else { "finished" };
    if pretty {
        match reason {
            Some(r) => format!(
                "{{\n  \"type\": \"stub_upgrade\",\n  \"schema\": 1,\n  \"report_id\": \"{report_id}\",\n  \"model\": \"{model}\",\n  \"boot_firmware_before\": \"{boot_firmware_before}\",\n  \"target\": \"{target}\",\n  \"policy_mode\": \"{policy_mode}\",\n  \"result\": \"{result}\",\n  \"reason\": \"{}\"\n}}\n",
                r.as_str()
            ),
            None => format!(
                "{{\n  \"type\": \"stub_upgrade\",\n  \"schema\": 1,\n  \"report_id\": \"{report_id}\",\n  \"model\": \"{model}\",\n  \"boot_firmware_before\": \"{boot_firmware_before}\",\n  \"target\": \"{target}\",\n  \"policy_mode\": \"{policy_mode}\",\n  \"result\": \"{result}\"\n}}\n"
            ),
        }
    } else {
        match reason {
            Some(r) => format!(
                "{{\"type\":\"stub_upgrade\",\"schema\":1,\"report_id\":\"{report_id}\",\"model\":\"{model}\",\"boot_firmware_before\":\"{boot_firmware_before}\",\"target\":\"{target}\",\"policy_mode\":\"{policy_mode}\",\"result\":\"{result}\",\"reason\":\"{}\"}}",
                r.as_str()
            ),
            None => format!(
                "{{\"type\":\"stub_upgrade\",\"schema\":1,\"report_id\":\"{report_id}\",\"model\":\"{model}\",\"boot_firmware_before\":\"{boot_firmware_before}\",\"target\":\"{target}\",\"policy_mode\":\"{policy_mode}\",\"result\":\"{result}\"}}"
            ),
        }
    }
}

fn prompt_io<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    url: &str,
    preview_json: &str,
) -> bool {
    let intro = format!(
        "\nShare an anonymous report about this stub upgrade?\n\
         It sends only your Mac model, boot firmware version before and target,\n\
         policy mode, and whether the upgrade finished or failed (with a one-word\n\
         reason if it fails). No names, serial numbers, paths or logs are sent.\n\
         Privacy details: {PRIVACY_URL}\n"
    );
    if output.write_all(intro.as_bytes()).is_err() {
        return false;
    }
    let mut prompt = "Share anonymous stub upgrade statistics? [y/N/s(how)] ";
    loop {
        if output.write_all(prompt.as_bytes()).is_err() || output.flush().is_err() {
            return false;
        }
        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => {
                let _ = writeln!(output);
                return false;
            }
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("s") || trimmed.eq_ignore_ascii_case("show") {
            let _ = write!(
                output,
                "\nEndpoint: {url}\n\
                 Report to be sent (if the upgrade fails, \"result\" is \"failed\" with one reason word):\n\
                 {preview_json}\n"
            );
            prompt = "Share anonymous stub upgrade statistics? [y/N] ";
            continue;
        }
        return trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes");
    }
}

fn ask_interactive(url: &str, preview_json: &str) -> bool {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return false;
    }
    let stdin = io::stdin();
    let stderr = io::stderr();
    let mut input = stdin.lock();
    let mut output = stderr.lock();
    prompt_io(&mut input, &mut output, url, preview_json)
}

fn post_payload(url: &str, payload: &str, timeout_secs: u32) -> bool {
    let Some(proto) = allowed_proto(url) else {
        return false;
    };
    let timeout_str = timeout_secs.max(1).to_string();
    let connect_timeout = timeout_secs.clamp(1, 3).to_string();
    let Ok(mut child) = Command::new("curl")
        .args([
            "--silent",
            "--connect-timeout",
            &connect_timeout,
            "--max-time",
            &timeout_str,
            "--max-redirs",
            "0",
            "--proto",
            proto,
            "-H",
            "Content-Type: application/json",
            "-H",
            "User-Agent: AuroraStub",
            "-H",
            "Accept-Language: en",
            "-X",
            "POST",
            "--data-binary",
            "@-",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let code = String::from_utf8_lossy(&out.stdout);
    matches!(code.trim(), "200" | "201")
}

/// Best-effort single-report session for one `upgrade-stub` run.
pub struct StubStatsSession {
    enabled: bool,
    sent_this_run: bool,
    state_path: PathBuf,
    url: String,
    timeout_secs: u32,
    state: Option<SavedState>,
}

impl StubStatsSession {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            sent_this_run: false,
            state_path: PathBuf::new(),
            url: String::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            state: None,
        }
    }

    /// Prepare consent and deduplication state for a committed `upgrade-stub`
    /// run. Asks at most once interactively; non-interactive runs send nothing
    /// unless `share_stats_flag` is set.
    pub fn prepare(
        upgrade_state_path: &Path,
        board: &str,
        boot_firmware_before: &str,
        target_firmware: &str,
        policy_mode: PolicyMode,
        interactive: bool,
        share_stats_flag: bool,
    ) -> Self {
        let Some(mode_wire) = policy_mode_wire(policy_mode) else {
            return Self::disabled();
        };
        let url = stats_url();
        Self::prepare_with(
            &stats_state_path(upgrade_state_path),
            &detect_model(Some(board)),
            &sanitize_firmware(boot_firmware_before),
            &sanitize_firmware(target_firmware),
            mode_wire,
            interactive,
            share_stats_flag,
            &url,
            DEFAULT_TIMEOUT_SECS,
            |u, preview| ask_interactive(u, preview),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_with(
        state_path: &Path,
        model: &str,
        fw_before: &str,
        target: &str,
        policy_mode: &str,
        interactive: bool,
        share_stats_flag: bool,
        url: &str,
        timeout_secs: u32,
        mut ask_fn: impl FnMut(&str, &str) -> bool,
    ) -> Self {
        let existing = SavedState::load(state_path).filter(|s| s.target == target);
        if let Some(prev) = &existing
            && prev.sent
        {
            return Self::disabled();
        }
        let mut st = match existing {
            Some(prev) => SavedState {
                policy_mode: policy_mode.to_string(),
                ..prev
            },
            None => {
                let Some(report_id) = random_uuid_v4() else {
                    return Self::disabled();
                };
                SavedState {
                    report_id,
                    model: sanitize_model(model),
                    boot_firmware_before: sanitize_firmware(fw_before),
                    target: sanitize_firmware(target),
                    policy_mode: policy_mode.to_string(),
                    consent: None,
                    sent: false,
                }
            }
        };

        let share = if share_stats_flag {
            st.consent = Some(true);
            true
        } else if let Some(prev_choice) = st.consent {
            prev_choice
        } else if interactive {
            let preview = build_payload(
                &st.report_id,
                &st.model,
                &st.boot_firmware_before,
                &st.target,
                &st.policy_mode,
                None,
                true,
            );
            let choice = ask_fn(url, &preview);
            st.consent = Some(choice);
            choice
        } else {
            // Non-interactive without --share-stats: never ask, never send,
            // and do not overwrite state so a later interactive run can ask.
            return Self::disabled();
        };

        st.save(state_path);
        Self {
            enabled: share,
            sent_this_run: false,
            state_path: state_path.to_path_buf(),
            url: url.to_string(),
            timeout_secs,
            state: Some(st),
        }
    }

    pub fn send_finished(&mut self) {
        self.send(None);
    }

    pub fn send_failed(&mut self, reason: Reason) {
        self.send(Some(reason));
    }

    fn send(&mut self, reason: Option<Reason>) {
        if !self.enabled || self.sent_this_run {
            return;
        }
        self.sent_this_run = true;
        let Some(st) = self.state.as_mut() else {
            return;
        };
        if st.sent {
            return;
        }
        let payload = build_payload(
            &st.report_id,
            &st.model,
            &st.boot_firmware_before,
            &st.target,
            &st.policy_mode,
            reason,
            false,
        );
        if post_payload(&self.url, &payload, self.timeout_secs) {
            st.sent = true;
            st.save(&self.state_path);
        }
    }
}

/// Map an `upgrade-stub` failure and its active phase into a closed reason word.
pub fn classify_error(phase_hint: Reason, err: &Error) -> Reason {
    match err {
        Error::Apfs(_) => Reason::ApfsError,
        Error::Verify(_) => Reason::VerifyFailed,
        Error::Io(_) => Reason::IoError,
        Error::Image4(_) | Error::Plist(_) | Error::Zip(_) => Reason::IpswMedia,
        Error::Refused(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("ambiguous") {
                Reason::PolicyAmbiguous
            } else if lower.contains("not qualified") {
                Reason::Unqualified
            } else if lower.contains("newer than system firmware") {
                Reason::SysfwTooOld
            } else if lower.contains("ac power") || lower.contains("battery") || lower.contains("charger") {
                Reason::PowerCheck
            } else if lower.contains("free space") || lower.contains("grow-stub") || lower.contains("too small") {
                Reason::SpaceShort
            } else if lower.contains("owner") {
                Reason::OwnerMissing
            } else if lower.contains("fallback") {
                Reason::FallbackMissing
            } else if lower.contains("tss") || lower.contains("personaliz") {
                Reason::TssFailed
            } else if lower.contains("ipsw") || lower.contains("restore media") {
                Reason::IpswMedia
            } else {
                phase_hint
            }
        }
        Error::Usage(_) | Error::Exit(_) => Reason::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    struct LocalCollector {
        url: String,
        received: Arc<Mutex<Vec<String>>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl LocalCollector {
        fn start(status: u16, delay: Duration, expected: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let received = Arc::new(Mutex::new(Vec::new()));
            let rec = Arc::clone(&received);
            let handle = thread::spawn(move || {
                for _ in 0..expected {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    while let Ok(n) = stream.read(&mut chunk) {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            for line in headers.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(start) = header_end
                            && buf.len() >= start + content_len
                        {
                            break;
                        }
                    }
                    if let Some(start) = header_end {
                        let body = String::from_utf8_lossy(&buf[start..]).to_string();
                        rec.lock().unwrap().push(body);
                    }
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{{\"ok\":true,\"result\":\"counted\"}}\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}/api/report"),
                received,
                handle: Some(handle),
            }
        }

        fn join(mut self) -> Vec<String> {
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            self.received.lock().unwrap().clone()
        }
    }

    fn temp_state(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aurora-stub-stats-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("upgrade-state.json.stats")
    }

    #[test]
    fn sanitizers_refuse_free_text_and_accept_known_values() {
        assert_eq!(sanitize_model("Mac16,7"), "Mac16,7");
        assert_eq!(sanitize_model("MacBookPro18,3\n"), "MacBookPro18,3");
        assert_eq!(sanitize_model("j413"), "j413");
        assert_eq!(sanitize_model("j616s"), "j616s");
        assert_eq!(sanitize_model("Sam's MacBook Pro"), "unknown");
        assert_eq!(sanitize_model("C02XXXXXXXXX"), "unknown");

        assert_eq!(sanitize_firmware("13.5"), "13.5");
        assert_eq!(sanitize_firmware("27.2.1"), "27.2.1");
        assert_eq!(sanitize_firmware("27.3 beta"), "27.3");
        assert_eq!(sanitize_firmware("13.5 (22G74)"), "13.5");
        assert_eq!(sanitize_firmware("/dev/nvme0n1p4"), "unknown");

        let id = random_uuid_v4().unwrap();
        assert!(valid_uuid_v4(&id), "{id}");
    }

    #[test]
    fn prompt_defaults_to_no_and_show_prints_exact_report() {
        let id = random_uuid_v4().unwrap();
        let preview = build_payload(&id, "Mac14,2", "13.5", "27.2", "full_main_and_recovery", None, true);

        for (input, expect) in [("\n", false), ("n\n", false), ("s\nn\n", false), ("s\ny\n", true), ("y\n", true), ("", false)] {
            let mut r = io::Cursor::new(input.as_bytes());
            let mut out = Vec::new();
            let got = prompt_io(&mut r, &mut out, DEFAULT_STATS_URL, &preview);
            assert_eq!(got, expect, "input={input:?}");
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("Share an anonymous report about this stub upgrade?"));
            assert!(text.contains("No names, serial numbers, paths or logs are sent."));
            if input.starts_with('s') {
                assert!(text.contains("\"type\": \"stub_upgrade\""));
                assert!(text.contains(&id));
                assert!(text.contains(DEFAULT_STATS_URL));
            }
        }
    }

    #[test]
    fn sends_finished_and_deduplicates_rerun_against_local_collector() {
        let state = temp_state("finished");
        let col = LocalCollector::start(201, Duration::ZERO, 1);

        // Non-interactive without --share-stats sends nothing.
        let mut s0 = StubStatsSession::prepare_with(
            &state, "Mac14,2", "13.5", "27.2", "full_main_and_recovery",
            false, false, &col.url, 5, |_, _| panic!("must not prompt"),
        );
        s0.send_finished();
        assert!(!state.exists());

        // Interactive yes sends once.
        let mut asked = 0usize;
        let mut s1 = StubStatsSession::prepare_with(
            &state, "Mac14,2", "13.5", "27.2", "full_main_and_recovery",
            true, false, &col.url, 5, |_, _| { asked += 1; true },
        );
        s1.send_finished();
        s1.send_finished(); // duplicate call in same run is a no-op
        assert_eq!(asked, 1);

        // Second run for the same target does not ask again and sends nothing.
        let mut s2 = StubStatsSession::prepare_with(
            &state, "Mac14,2", "13.5", "27.2", "full_main_and_recovery",
            true, true, &col.url, 5, |_, _| panic!("must not prompt twice"),
        );
        s2.send_finished();

        let bodies = col.join();
        assert_eq!(bodies.len(), 1);
        let doc = crate::json::parse(&bodies[0]).unwrap();
        assert_eq!(doc.str_field("type"), Some("stub_upgrade"));
        assert_eq!(doc.str_field("model"), Some("Mac14,2"));
        assert_eq!(doc.str_field("boot_firmware_before"), Some("13.5"));
        assert_eq!(doc.str_field("target"), Some("27.2"));
        assert_eq!(doc.str_field("policy_mode"), Some("full_main_and_recovery"));
        assert_eq!(doc.str_field("result"), Some("finished"));
        assert!(doc.get("reason").is_none());
        assert!(valid_uuid_v4(doc.str_field("report_id").unwrap()));
        let _ = fs::remove_dir_all(state.parent().unwrap());
    }

    #[test]
    fn sends_failed_reason_and_timeout_never_panics() {
        let state = temp_state("failed");
        let col = LocalCollector::start(201, Duration::ZERO, 1);
        let mut s = StubStatsSession::prepare_with(
            &state, "j413", "13.5", "27.2", "two_trip",
            false, true, &col.url, 5, |_, _| panic!("--share-stats must not prompt"),
        );
        s.send_failed(Reason::SpaceShort);
        let bodies = col.join();
        assert_eq!(bodies.len(), 1);
        let doc = crate::json::parse(&bodies[0]).unwrap();
        assert_eq!(doc.str_field("result"), Some("failed"));
        assert_eq!(doc.str_field("reason"), Some("space_short"));
        assert_eq!(doc.str_field("model"), Some("j413"));
        assert_eq!(doc.str_field("policy_mode"), Some("two_trip"));
        let _ = fs::remove_dir_all(state.parent().unwrap());

        // Timeout is bounded and silent.
        let slow_state = temp_state("slow");
        let slow = LocalCollector::start(201, Duration::from_secs(3), 1);
        let t0 = Instant::now();
        let mut s_slow = StubStatsSession::prepare_with(
            &slow_state, "Mac14,2", "13.5", "27.2", "full_main_and_recovery",
            false, true, &slow.url, 1, |_, _| false,
        );
        s_slow.send_finished();
        assert!(t0.elapsed() < Duration::from_millis(2500));
        let _ = slow.join();
        let _ = fs::remove_dir_all(slow_state.parent().unwrap());

        // Redirects are never followed.
        let redir_state = temp_state("redir");
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target.local_addr().unwrap().port();
        target.set_nonblocking(true).unwrap();
        let redir = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_port = redir.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            if let Ok((mut stream, _)) = redir.accept() {
                let mut sink = [0u8; 2048];
                let _ = stream.read(&mut sink);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/api/report\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let mut s_redir = StubStatsSession::prepare_with(
            &redir_state, "Mac14,2", "13.5", "27.2", "full_main_and_recovery",
            false, true, &format!("http://127.0.0.1:{redir_port}/api/report"), 5, |_, _| false,
        );
        s_redir.send_finished();
        h.join().unwrap();
        assert!(target.accept().is_err(), "redirect target must not be contacted");
        let _ = fs::remove_dir_all(redir_state.parent().unwrap());
    }
}
