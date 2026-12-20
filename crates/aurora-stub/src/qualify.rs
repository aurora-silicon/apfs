// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Data-driven firmware qualification table (`schema_version: 1`).
//!
//! No chip, board, or firmware gates are hard-coded in Rust. Instead, every
//! `(soc, board, firmware, build)` tuple is evaluated against the schema v1
//! qualification table generated from merged fwabi data and hardware validation
//! receipts (`crates/aurora-stub/data/qualified-firmware.json`, overridable
//! with `--qualified-data <path>`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Result, refuse};
use crate::json::{self, Value};

/// Built-in schema v1 qualification table shipped in this repository.
pub const BUILTIN_TABLE_JSON: &str = include_str!("../data/qualified-firmware.json");

/// Default target OS firmware for `aurora-stub upgrade-stub`.
pub const DEFAULT_TARGET_FIRMWARE: &str = "27.2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwabiState {
    Merged,
    Missing,
    Unknown,
    NotApplicable,
}

impl FwabiState {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "merged" => Ok(Self::Merged),
            "missing" => Ok(Self::Missing),
            "unknown" => Ok(Self::Unknown),
            "not_applicable" => Ok(Self::NotApplicable),
            other => refuse!("invalid fwabi state {other:?} in qualification table"),
        }
    }

    pub fn is_admitted(self) -> bool {
        matches!(self, Self::Merged | Self::NotApplicable)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merged => "merged",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Pass,
    Fail,
    Missing,
    NotApplicable,
}

impl CheckState {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            "missing" => Ok(Self::Missing),
            "not_applicable" => Ok(Self::NotApplicable),
            other => refuse!("invalid hardware check state {other:?} in qualification table"),
        }
    }

    pub fn is_admitted(self) -> bool {
        matches!(self, Self::Pass | Self::NotApplicable)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Missing => "missing",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualificationRow {
    pub soc: String,
    pub board: String,
    pub firmware: String,
    pub build: String,
    pub kernel_sha: String,
    pub aura_sha: String,
    pub fwabi: BTreeMap<String, FwabiState>,
    pub hardware: BTreeMap<String, CheckState>,
    pub evidence: Vec<String>,
    pub qualified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualificationTable {
    pub schema_version: u64,
    pub expected_blocks: Vec<String>,
    pub expected_checks: Vec<String>,
    pub rows: Vec<QualificationRow>,
    /// Firmware releases approved for every Mac regardless of per-board rows
    /// (`release_approvals`, optional): `(firmware, approved_by)`.
    pub release_approvals: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub soc: String,
    pub board: String,
    pub firmware: String,
    pub build: Option<String>,
    pub row_found: bool,
    pub fwabi_ok: bool,
    pub hardware_ok: bool,
    pub qualified: bool,
    pub matched_build: Option<String>,
    pub missing_blocks: Vec<String>,
    pub failed_checks: Vec<String>,
    pub reasons: Vec<String>,
}

impl QualificationTable {
    pub fn builtin() -> Result<Self> {
        Self::parse(BUILTIN_TABLE_JSON)
    }

    pub fn load(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)?;
                Self::parse(&text)
            }
            None => Self::builtin(),
        }
    }

    pub fn parse(input: &str) -> Result<Self> {
        let doc = json::parse(input)?;
        let Some(schema_version) = doc.get("schema_version").and_then(Value::as_u64) else {
            refuse!("qualification table missing integer schema_version");
        };
        if schema_version != 1 {
            refuse!("unsupported qualification table schema_version {schema_version} (expected 1)");
        }
        let expected_blocks = parse_unique_strings(&doc, "expected_blocks")?;
        let expected_checks = parse_unique_strings(&doc, "expected_checks")?;
        if expected_blocks.is_empty() {
            refuse!("qualification table expected_blocks must not be empty");
        }
        if expected_checks.is_empty() {
            refuse!("qualification table expected_checks must not be empty");
        }
        let Some(rows_val) = doc.get("rows").and_then(Value::as_array) else {
            refuse!("qualification table missing rows array");
        };
        let mut rows = Vec::with_capacity(rows_val.len());
        let mut seen = BTreeSet::new();
        for (idx, item) in rows_val.iter().enumerate() {
            let row = parse_row(item, idx)?;
            let key = (
                row.soc.to_ascii_lowercase(),
                row.board.to_ascii_lowercase(),
                row.firmware.clone(),
                row.build.to_ascii_uppercase(),
            );
            if !seen.insert(key) {
                refuse!(
                    "qualification table has duplicate row for {}/{} {} ({})",
                    row.soc,
                    row.board,
                    row.firmware,
                    row.build
                );
            }
            rows.push(row);
        }
        let mut release_approvals = Vec::new();
        if let Some(list) = doc.get("release_approvals") {
            let Some(items) = list.as_array() else {
                refuse!("qualification table release_approvals must be an array");
            };
            for (idx, item) in items.iter().enumerate() {
                let field = |name: &str| item.get(name).and_then(Value::as_str).map(str::to_owned);
                let (Some(firmware), Some(by)) = (field("firmware"), field("approved_by")) else {
                    refuse!("release_approvals entry {idx} needs string firmware and approved_by");
                };
                if firmware.trim().is_empty() || by.trim().is_empty() {
                    refuse!("release_approvals entry {idx} has an empty field");
                }
                release_approvals.push((firmware.trim().to_owned(), by));
            }
        }
        Ok(Self {
            schema_version,
            expected_blocks,
            expected_checks,
            rows,
            release_approvals,
        })
    }

    /// Evaluate whether `(soc, board, firmware, build)` is qualified for
    /// production upgrade. Partial fwabi or partial hardware data never
    /// qualifies, even if a row sets `"qualified": true`.
    pub fn evaluate(
        &self,
        soc: &str,
        board: &str,
        firmware: &str,
        build: Option<&str>,
    ) -> Evaluation {
        let mut eval = self.evaluate_rows(soc, board, firmware, build);
        if !eval.qualified
            && let Some((_, by)) = self
                .release_approvals
                .iter()
                .find(|(fw, _)| *fw == eval.firmware)
        {
            eval.reasons.push(format!(
                "firmware {} is release-approved for every Mac ({by}); the board evidence above is informational",
                eval.firmware
            ));
            eval.qualified = true;
        }
        eval
    }

    fn evaluate_rows(
        &self,
        soc: &str,
        board: &str,
        firmware: &str,
        build: Option<&str>,
    ) -> Evaluation {
        let soc_norm = soc.trim().to_ascii_lowercase();
        let board_norm = board.trim().to_ascii_lowercase();
        let fw_norm = firmware.trim().to_string();
        let build_norm = build.map(|b| b.trim().to_ascii_uppercase());

        let candidates: Vec<&QualificationRow> = self
            .rows
            .iter()
            .filter(|r| {
                r.soc.eq_ignore_ascii_case(&soc_norm)
                    && r.board.eq_ignore_ascii_case(&board_norm)
                    && r.firmware == fw_norm
            })
            .collect();

        let matched = match (&build_norm, candidates.as_slice()) {
            (Some(want), _) => candidates
                .iter()
                .copied()
                .find(|r| r.build.eq_ignore_ascii_case(want)),
            (None, [only]) => Some(*only),
            (None, many) => many.iter().copied().find(|r| r.qualified).or_else(|| many.first().copied()),
        };

        let Some(row) = matched else {
            let mut reasons = Vec::new();
            if let Some(want) = &build_norm
                && !candidates.is_empty()
            {
                let known: Vec<&str> = candidates.iter().map(|r| r.build.as_str()).collect();
                reasons.push(format!(
                    "no qualification row for {soc_norm}/{board_norm} firmware {fw_norm} build {want} (table lists build(s): {})",
                    known.join(", ")
                ));
            } else {
                reasons.push(format!(
                    "no qualification row for {soc_norm}/{board_norm} firmware {fw_norm}"
                ));
            }
            return Evaluation {
                soc: soc_norm,
                board: board_norm,
                firmware: fw_norm,
                build: build_norm,
                row_found: false,
                fwabi_ok: false,
                hardware_ok: false,
                qualified: false,
                matched_build: None,
                missing_blocks: self.expected_blocks.clone(),
                failed_checks: self.expected_checks.clone(),
                reasons,
            };
        };

        let mut missing_blocks = Vec::new();
        for block in &self.expected_blocks {
            match row.fwabi.get(block).copied() {
                Some(state) if state.is_admitted() => {}
                Some(state) => missing_blocks.push(format!("{block}={}", state.as_str())),
                None => missing_blocks.push(format!("{block}=absent")),
            }
        }
        let mut failed_checks = Vec::new();
        for check in &self.expected_checks {
            match row.hardware.get(check).copied() {
                Some(state) if state.is_admitted() => {}
                Some(state) => failed_checks.push(format!("{check}={}", state.as_str())),
                None => failed_checks.push(format!("{check}=absent")),
            }
        }

        let fwabi_ok = missing_blocks.is_empty();
        let hardware_ok = failed_checks.is_empty();
        let mut reasons = Vec::new();
        if !fwabi_ok {
            reasons.push(format!(
                "missing/unmerged fwabi blocks for {soc_norm}/{board_norm} {fw_norm} ({}): {}",
                row.build,
                missing_blocks.join(", ")
            ));
        }
        if !hardware_ok {
            reasons.push(format!(
                "incomplete/failing hardware checks for {soc_norm}/{board_norm} {fw_norm} ({}): {}",
                row.build,
                failed_checks.join(", ")
            ));
        }
        if row.evidence.is_empty() {
            reasons.push(format!(
                "qualification row for {soc_norm}/{board_norm} {fw_norm} ({}) has no evidence URLs",
                row.build
            ));
        }
        if !row.qualified {
            reasons.push(format!(
                "qualification row for {soc_norm}/{board_norm} {fw_norm} ({}) is marked qualified=false",
                row.build
            ));
        }

        let qualified = row.qualified && fwabi_ok && hardware_ok && !row.evidence.is_empty();
        Evaluation {
            soc: soc_norm,
            board: board_norm,
            firmware: fw_norm,
            build: build_norm,
            row_found: true,
            fwabi_ok,
            hardware_ok,
            qualified,
            matched_build: Some(row.build.clone()),
            missing_blocks,
            failed_checks,
            reasons,
        }
    }

    /// List all firmware versions currently qualified for `(soc, board)`.
    pub fn qualified_versions_for(&self, soc: &str, board: &str) -> Vec<(String, String)> {
        self.rows
            .iter()
            .filter(|r| {
                r.soc.eq_ignore_ascii_case(soc)
                    && r.board.eq_ignore_ascii_case(board)
                    && self
                        .evaluate(&r.soc, &r.board, &r.firmware, Some(&r.build))
                        .qualified
            })
            .map(|r| (r.firmware.clone(), r.build.clone()))
            .collect()
    }
}

fn parse_unique_strings(doc: &Value, key: &str) -> Result<Vec<String>> {
    let Some(arr) = doc.get(key).and_then(Value::as_array) else {
        refuse!("qualification table missing {key} array");
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for item in arr {
        let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) else {
            refuse!("qualification table {key} entries must be non-empty strings");
        };
        if !seen.insert(s.to_string()) {
            refuse!("qualification table {key} has duplicate entry {s:?}");
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn req_str<'a>(obj: &'a Value, key: &str, idx: usize) -> Result<&'a str> {
    obj.str_field(key)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            crate::error::Error::Refused(format!(
                "qualification table row {idx} missing non-empty string field {key:?}"
            ))
        })
}

fn parse_row(obj: &Value, idx: usize) -> Result<QualificationRow> {
    let soc = req_str(obj, "soc", idx)?.to_ascii_lowercase();
    let board = req_str(obj, "board", idx)?.to_ascii_lowercase();
    let firmware = req_str(obj, "firmware", idx)?.to_string();
    let build = req_str(obj, "build", idx)?.to_string();
    let kernel_sha = req_str(obj, "kernel_sha", idx)?.to_string();
    let aura_sha = req_str(obj, "aura_sha", idx)?.to_string();
    let Some(qualified) = obj.get("qualified").and_then(Value::as_bool) else {
        refuse!("qualification table row {idx} missing boolean qualified");
    };
    let Some(fwabi_map) = obj.get("fwabi").and_then(Value::as_object) else {
        refuse!("qualification table row {idx} missing fwabi object");
    };
    let mut fwabi = BTreeMap::new();
    for (k, v) in fwabi_map {
        let Some(s) = v.as_str() else {
            refuse!("qualification table row {idx} fwabi.{k} must be a string");
        };
        fwabi.insert(k.clone(), FwabiState::parse(s)?);
    }
    let Some(hw_map) = obj.get("hardware").and_then(Value::as_object) else {
        refuse!("qualification table row {idx} missing hardware object");
    };
    let mut hardware = BTreeMap::new();
    for (k, v) in hw_map {
        let Some(s) = v.as_str() else {
            refuse!("qualification table row {idx} hardware.{k} must be a string");
        };
        hardware.insert(k.clone(), CheckState::parse(s)?);
    }
    let Some(ev_arr) = obj.get("evidence").and_then(Value::as_array) else {
        refuse!("qualification table row {idx} missing evidence array");
    };
    let mut evidence = Vec::with_capacity(ev_arr.len());
    for item in ev_arr {
        let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) else {
            refuse!("qualification table row {idx} evidence entries must be non-empty strings");
        };
        evidence.push(s.to_string());
    }
    Ok(QualificationRow {
        soc,
        board,
        firmware,
        build,
        kernel_sha,
        aura_sha,
        fwabi,
        hardware,
        evidence,
        qualified,
    })
}

/// Derive a canonical board identifier from a BuildManifest `DeviceClass`
/// (for example `"j316sap"` -> `"j316s"`, `"j413ap"` -> `"j413"`,
/// `"k114sap"` -> `"k114s"`). Only an exact trailing `"ap"` suffix is removed.
pub fn board_from_device_class(device_class: &str) -> String {
    let lower = device_class.trim().to_ascii_lowercase();
    lower.strip_suffix("ap").unwrap_or(&lower).to_string()
}

/// Derive a canonical SoC identifier from a BuildManifest `ApChipID`
/// (for example `"0x6000"` -> `"t6000"`, `"0x8132"` -> `"t8132"`).
pub fn soc_from_chip_id(chip_id: &str) -> Result<String> {
    let chip = crate::tss::parse_u64(chip_id, "ApChipID")?;
    Ok(format!("t{chip:x}"))
}

/// Parse `(board, soc)` from a NUL-separated Linux `/proc/device-tree/compatible`
/// buffer (for example `apple,j316s\0apple,t6000\0apple,arm-platform\0`).
pub fn soc_board_from_compatible(bytes: &[u8]) -> Option<(String, String)> {
    let mut board = None;
    let mut soc = None;
    for item in bytes.split(|&b| b == 0) {
        let Ok(s) = std::str::from_utf8(item) else {
            continue;
        };
        let Some(rest) = s.strip_prefix("apple,") else {
            continue;
        };
        if rest == "arm-platform" || rest.is_empty() {
            continue;
        }
        let lower = rest.to_ascii_lowercase();
        let is_soc = lower.starts_with('t')
            && lower.len() == 5
            && lower[1..].bytes().all(|b| b.is_ascii_hexdigit());
        if is_soc {
            if soc.is_none() {
                soc = Some(lower);
            }
        } else if board.is_none() {
            board = Some(lower);
        }
    }
    Some((soc?, board?))
}

/// Detect `(soc, board)` from explicit overrides, Linux device tree
/// `/proc/device-tree/compatible`, or the stub's installed BuildManifest.
pub fn detect_soc_board(
    soc_override: Option<&str>,
    board_override: Option<&str>,
    chip_id: Option<&str>,
    device_class: Option<&str>,
) -> Result<(String, String)> {
    // Synthetic image tests have their own installed identity. They may
    // run on any Apple Silicon host, including a different SoC family.
    #[cfg(test)]
    let dt = None;
    #[cfg(not(test))]
    let dt = std::fs::read("/proc/device-tree/compatible")
        .ok()
        .and_then(|b| soc_board_from_compatible(&b));

    resolve_soc_board(soc_override, board_override, chip_id, device_class, dt)
}

fn resolve_soc_board(
    soc_override: Option<&str>,
    board_override: Option<&str>,
    chip_id: Option<&str>,
    device_class: Option<&str>,
    dt: Option<(String, String)>,
) -> Result<(String, String)> {
    let soc = match soc_override {
        Some(s) => s.trim().to_ascii_lowercase(),
        None => match (&dt, chip_id) {
            (Some((s, _)), _) => s.clone(),
            (None, Some(c)) => soc_from_chip_id(c)?,
            (None, None) => refuse!(
                "cannot determine SoC (no /proc/device-tree/compatible and no ApChipID); pass --soc"
            ),
        },
    };
    let board = match board_override {
        Some(b) => b.trim().to_ascii_lowercase(),
        None => match (&dt, device_class) {
            (Some((_, b)), _) => b.clone(),
            (None, Some(dc)) => board_from_device_class(dc),
            (None, None) => refuse!(
                "cannot determine board (no /proc/device-tree/compatible and no DeviceClass); pass --board"
            ),
        },
    };
    Ok((soc, board))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_tests_are_host_independent_but_live_compatibility_takes_precedence() {
        let chip = Some("0x8112");
        let board = Some("j413ap");
        let fixture = detect_soc_board(None, None, chip, board).unwrap();
        assert_eq!(fixture, ("t8112".into(), "j413".into()));
        for (host, soc) in [("j316s", "t6000"), ("j615", "t8122")] {
            let compatible = format!("apple,{host}\0apple,{soc}\0apple,arm-platform\0");
            let dt = soc_board_from_compatible(compatible.as_bytes());
            let live = resolve_soc_board(None, None, chip, board, dt).unwrap();
            assert_eq!(live, (soc.into(), host.into()));
            assert_ne!(live.0, fixture.0);
        }
    }

    #[test]
    fn builtin_table_parses_and_refuses_unqualified_j316s_and_cross_build_k114s() {
        let table = QualificationTable::builtin().unwrap();
        assert_eq!(table.schema_version, 1);
        assert_eq!(table.rows.len(), 65);
        let j516s = table.evaluate("t6030", "j516s", "27.2", Some("26B123"));
        assert!(j516s.row_found);
        assert!(!j516s.qualified);
        assert!(!table.evaluate("t6030", "j516s", "27.2", Some("26B999")).row_found);

        // J316s T6000 27.2 lacks merged GPU fwabi and has unknown AVE/ANE.
        let j316s = table.evaluate_rows("t6000", "j316s", "27.2", Some("26B123"));
        assert!(j316s.row_found);
        assert!(!j316s.fwabi_ok);
        assert!(!j316s.qualified);
        assert!(j316s.missing_blocks.iter().any(|b| b == "gpu=missing"));

        // K114s uses 26B8125 and must never inherit 26B123.
        let k114s_wrong_build = table.evaluate_rows("t6050", "k114s", "27.2", Some("26B123"));
        assert!(!k114s_wrong_build.row_found);
        assert!(!k114s_wrong_build.qualified);
        assert!(k114s_wrong_build.reasons[0].contains("26B8125"));

        // Built-in v1 has zero qualified rows until exact-pin hardware receipts land,
        // but 27.2 is release-approved for every Mac.
        for row in &table.rows {
            assert!(
                !table
                    .evaluate_rows(&row.soc, &row.board, &row.firmware, Some(&row.build))
                    .qualified
            );
            assert!(
                table
                    .evaluate(&row.soc, &row.board, &row.firmware, Some(&row.build))
                    .qualified
            );
        }
        assert!(table.evaluate("t6000", "j314s", "27.2", None).qualified);
        assert!(!table.evaluate("t6000", "j314s", "27.3", None).qualified);
    }

    #[test]
    fn admits_only_when_all_blocks_checks_evidence_and_flag_pass() {
        let json = r#"{
          "schema_version": 1,
          "expected_blocks": ["gpu", "dcp"],
          "expected_checks": ["boot", "gpu"],
          "rows": [
            {
              "soc": "t6040",
              "board": "j616s",
              "firmware": "27.2",
              "build": "26B123",
              "kernel_sha": "abc123",
              "aura_sha": "def456",
              "fwabi": { "gpu": "merged", "dcp": "merged" },
              "hardware": { "boot": "pass", "gpu": "pass" },
              "evidence": ["https://github.com/aurora-silicon/hardware-validation/blob/main/status/j616s.yml"],
              "qualified": true
            },
            {
              "soc": "t8112",
              "board": "j473",
              "firmware": "27.2",
              "build": "26B123",
              "kernel_sha": "abc123",
              "aura_sha": "def456",
              "fwabi": { "gpu": "merged" },
              "hardware": { "boot": "pass", "gpu": "pass" },
              "evidence": ["https://example.invalid/receipt"],
              "qualified": true
            }
          ]
        }"#;
        let table = QualificationTable::parse(json).unwrap();
        let ok = table.evaluate("t6040", "j616s", "27.2", Some("26B123"));
        assert!(ok.qualified && ok.fwabi_ok && ok.hardware_ok);
        assert_eq!(
            table.qualified_versions_for("t6040", "j616s"),
            vec![("27.2".to_string(), "26B123".to_string())]
        );

        // Partial fwabi (missing dcp) must NOT qualify even though row says qualified=true!
        let partial = table.evaluate("t8112", "j473", "27.2", Some("26B123"));
        assert!(partial.row_found);
        assert!(!partial.fwabi_ok);
        assert!(!partial.qualified);
        assert!(partial.missing_blocks.iter().any(|b| b == "dcp=absent"));
    }

    #[test]
    fn derives_soc_and_board_from_compatible_and_manifest_ids() {
        let compat = b"apple,j316s\0apple,t6000\0apple,arm-platform\0";
        assert_eq!(
            soc_board_from_compatible(compat),
            Some(("t6000".into(), "j316s".into()))
        );
        assert_eq!(board_from_device_class("j316sap"), "j316s");
        assert_eq!(board_from_device_class("j413ap"), "j413");
        assert_eq!(board_from_device_class("k114sap"), "k114s");
        assert_eq!(soc_from_chip_id("0x6000").unwrap(), "t6000");
        assert_eq!(soc_from_chip_id("0x8132").unwrap(), "t8132");
    }
}
