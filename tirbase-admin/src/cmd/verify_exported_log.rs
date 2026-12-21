// SPDX-License-Identifier: AGPL-3.0-only

//! `tirbase-admin verify-exported-log` — offline verification of an exported
//! tamper-evident security event log (P027). No database, no network.

use anyhow::{Context, Result};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct VerifyExportedLogArgs {
    pub input: Option<PathBuf>,
    pub path: Option<PathBuf>,
    pub file: Option<PathBuf>,
    pub json: bool,
}

impl VerifyExportedLogArgs {
    pub fn resolved_path(&self) -> Option<PathBuf> {
        self.input
            .clone()
            .or_else(|| self.path.clone())
            .or_else(|| self.file.clone())
    }
}

pub fn run(
    args: &VerifyExportedLogArgs,
) -> Result<tirbase_gateway::security_log_export::VerifyReport> {
    let p = args
        .resolved_path()
        .ok_or_else(|| anyhow::anyhow!("input path required"))?;
    tirbase_gateway::security_log_export::verify_exported_log_at_path(&p)
        .map_err(|e| anyhow::anyhow!(e))
        .with_context(|| format!("verify exported log at {}", p.display()))
}

pub fn print_report(
    report: &tirbase_gateway::security_log_export::VerifyReport,
    json: bool,
) -> Result<bool> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else if report.ok {
        println!("OK: {} ({} events checked)", report.message, report.checked);
    } else {
        println!(
            "FAILED: {} ({} events checked)",
            report.message, report.checked
        );
        for r in &report.broken_ranges {
            println!(
                "  broken range seq {}..{}: {}",
                r.start_seq, r.end_seq, r.reason
            );
        }
    }
    Ok(report.ok)
}
