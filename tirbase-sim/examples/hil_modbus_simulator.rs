// SPDX-License-Identifier: AGPL-3.0-only

//! Example: run the CC-22 HIL campaign against the in-process Modbus simulator.
//!
//! Prints the campaign report, which states which target mode ran (simulator).

use tirbase_sim::hil::{run_campaign, RunTarget};

fn main() {
    let report = run_campaign(22);
    println!("target: {}", report.target.name());
    println!("mode: {}", report.mode);
    println!("passed: {}", report.passed);
    println!("{}", report.to_json());
    let _ = RunTarget::Simulator;
}
