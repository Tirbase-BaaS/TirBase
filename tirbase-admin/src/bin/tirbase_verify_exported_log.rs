// SPDX-License-Identifier: AGPL-3.0-only

//! `tirbase-verify-exported-log` CLI (P028): offline verification of an
//! exported tamper-evident security event log. Exit 0 on intact chain and
//! valid signature, non-zero otherwise.

use anyhow::Result;
use tirbase_admin::cmd::verify_exported_log;

fn main() -> Result<()> {
    let mut input = None;
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--input" | "--path" | "--file" => input = args.next(),
            "--json" => json = true,
            "-h" | "--help" => {
                eprintln!(
                    "Usage: tirbase-verify-exported-log <exported-log-file> [--json]"
                );
                return Ok(());
            }
            other if input.is_none() && !other.starts_with('-') => {
                input = Some(other.to_string())
            }
            _ => {}
        }
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("input path required"))?;
    let report = verify_exported_log::run(&verify_exported_log::VerifyExportedLogArgs {
        input: Some(input.into()),
        path: None,
        file: None,
        json,
    })?;
    let ok = verify_exported_log::print_report(&report, json)?;
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}
