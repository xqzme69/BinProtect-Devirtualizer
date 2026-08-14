mod cff;
mod cfg;
mod console;
#[cfg(test)]
mod corpus_tests;
mod error;
mod handler;
mod lift;
mod linear;
mod mba;
mod native;
mod opaque;
mod pe;
mod smt;
mod vm;
mod x86;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::Parser;
use serde::Serialize;

use crate::cff::{CffAnalysis, recover_cff, render_text as render_cff_text};
use crate::cfg::{VmCfg, build_cfg};
use crate::error::{Error, Result};
use crate::handler::{HandlerRecovery, SourceRecovery};
use crate::lift::{render_jsonl, render_operation, render_text};
use crate::linear::{LinearAnalysis, recover_linear, render_text as render_linear_text};
use crate::mba::{MbaAnalysis, recover_mba, render_text as render_mba_text};
use crate::opaque::{OpaqueAnalysis, recover_opaque, render_text as render_opaque_text};
use crate::pe::PeImage;
use crate::vm::{Discovery, VmSegment, discover_segments};

const CONSOLE_DIAGNOSTIC_LIMIT: usize = 10;
const BANNER: &str = r#" ____  _       ____            _            _     ____             _      _
| __ )(_)_ __ |  _ \ _ __ ___ | |_ ___  ___| |_  |  _ \  _____   _(_)_ __| |_
|  _ \| | '_ \| |_) | '__/ _ \| __/ _ \/ __| __| | | | |/ _ \ \ / / | '__| __|
| |_) | | | | |  __/| | | (_) | ||  __/ (__| |_  | |_| |  __/\ V /| | |  | |_
|____/|_|_| |_|_|   |_|  \___/ \__\___|\___|\__| |____/ \___| \_/ |_|_|   \__|"#;

#[derive(Debug, Parser)]
#[command(name = "binprotect-devirt", version, about)]
struct Cli {
    /// Protected x86-64 PE file
    input: PathBuf,

    /// Output directory. Defaults to <input>-devirt next to the input file.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Print counts and output paths without recovered listings.
    #[arg(long)]
    summary_only: bool,

    /// Do not wait for Enter when launched by drag-and-drop from Explorer.
    #[arg(long)]
    no_pause: bool,
}

#[derive(Serialize)]
struct AnalysisReport {
    input: String,
    image_base: u64,
    vm_segments: Vec<VmSegment>,
    diagnostics: Vec<String>,
}

#[derive(Serialize)]
struct CompleteAnalysis<'a> {
    schema_version: u32,
    tool_version: &'static str,
    input: &'a str,
    image_base: u64,
    vm_segments: &'a [VmSegment],
    vm_cfg: &'a VmCfg,
    cff: &'a CffAnalysis,
    mba: &'a MbaAnalysis,
    linear: &'a LinearAnalysis,
    opaque: &'a OpaqueAnalysis,
    diagnostics: &'a [String],
}

fn main() {
    print_banner();
    let owns_console = console::owns_console();
    let mut args = env::args_os().collect::<Vec<_>>();

    if should_pick_input(args.len(), owns_console) {
        match console::pick_executable() {
            Ok(Some(input)) => args.push(input.into_os_string()),
            Ok(None) => {
                println!("[!] No file selected.");
                println!(
                    "[*] Drag a protected PE onto this executable or pass its path in a terminal."
                );
                console::wait_for_enter();
                return;
            }
            Err(error) => {
                eprintln!("[-] Could not open the file picker: {error}");
                console::wait_for_enter();
                std::process::exit(1);
            }
        }
    }

    let cli = Cli::parse_from(args);
    let pause = owns_console && !cli.no_pause;
    let failed = if let Err(error) = run(cli) {
        eprintln!("[-] {error}");
        true
    } else {
        false
    };

    if pause {
        console::wait_for_enter();
    }

    if failed {
        std::process::exit(1);
    }
}

fn should_pick_input(argument_count: usize, owns_console: bool) -> bool {
    owns_console && argument_count == 1
}

fn print_banner() {
    println!("{BANNER}");
    println!("               static binprotect PE64 devirtualizer");
}

fn run(cli: Cli) -> Result<()> {
    let started = Instant::now();
    println!("[*] Loaded: {}", cli.input.display());

    let bytes = fs::read(&cli.input).map_err(|source| Error::ReadFile {
        path: cli.input.clone(),
        source,
    })?;
    let image = PeImage::parse(&bytes)?;
    let Discovery {
        segments: vm_segments,
        diagnostics,
    } = discover_segments(&image)?;
    let output = cli
        .output
        .unwrap_or_else(|| default_output_path(&cli.input));
    let report = AnalysisReport {
        input: cli.input.display().to_string(),
        image_base: image.image_base(),
        vm_segments,
        diagnostics,
    };
    let cfg = build_cfg(&report.vm_segments);
    let cff = recover_cff(&image, &report.vm_segments)?;
    let mba = recover_mba(&image, &report.vm_segments)?;
    let linear = recover_linear(&image, &report.vm_segments)?;
    let opaque = recover_opaque(&image, &report.vm_segments)?;

    fs::create_dir_all(&output).map_err(|source| Error::CreateDirectory {
        path: output.clone(),
        source,
    })?;
    let complete = CompleteAnalysis {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION"),
        input: &report.input,
        image_base: report.image_base,
        vm_segments: &report.vm_segments,
        vm_cfg: &cfg,
        cff: &cff,
        mba: &mba,
        linear: &linear,
        opaque: &opaque,
        diagnostics: &report.diagnostics,
    };
    write_json(&output.join("analysis.json"), &complete)?;
    write_json(&output.join("segments.json"), &report)?;
    write_json(&output.join("cfg.json"), &cfg)?;
    write_json(&output.join("cff.json"), &cff)?;
    write_json(&output.join("mba.json"), &mba)?;
    write_json(&output.join("linear.json"), &linear)?;
    write_json(&output.join("opaque.json"), &opaque)?;
    write_text(&output.join("segments.txt"), &format_report(&report))?;
    write_text(
        &output.join("lift.jsonl"),
        &render_jsonl(&report.vm_segments)?,
    )?;
    write_text(&output.join("lift.txt"), &render_text(&report.vm_segments))?;
    write_text(&output.join("cff.txt"), &render_cff_text(&cff))?;
    write_text(&output.join("mba.txt"), &render_mba_text(&mba))?;
    write_text(&output.join("linear.txt"), &render_linear_text(&linear))?;
    write_text(&output.join("opaque.txt"), &render_opaque_text(&opaque))?;

    print_summary(&complete, &output, started.elapsed().as_secs_f64());

    if !cli.summary_only {
        print_recoveries(&complete);
    }

    Ok(())
}

fn print_summary(analysis: &CompleteAnalysis<'_>, output: &Path, elapsed: f64) {
    let operations = analysis
        .vm_segments
        .iter()
        .flat_map(|segment| &segment.operations)
        .collect::<Vec<_>>();
    let handlers = operations
        .iter()
        .filter(|operation| matches!(operation.handler, HandlerRecovery::Recovered { .. }))
        .count();
    let lifted = operations
        .iter()
        .filter(|operation| matches!(operation.source, SourceRecovery::Recovered { .. }))
        .count();
    let cff_states = analysis
        .cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.states.len())
        .sum::<usize>();
    let cff_edges = analysis
        .cff
        .dispatchers
        .iter()
        .map(|dispatcher| dispatcher.edges.len())
        .sum::<usize>();
    let segment_diagnostics = analysis
        .vm_segments
        .iter()
        .map(|segment| segment.decode_diagnostics.len())
        .sum::<usize>();
    let diagnostic_count = analysis.diagnostics.len()
        + analysis.vm_cfg.diagnostics.len()
        + analysis.cff.diagnostics.len()
        + segment_diagnostics;

    println!("[+] ImageBase: {:#x}", analysis.image_base);
    println!(
        "[+] VM: segments={} operations={} handlers={}/{} lifted={}/{}",
        analysis.vm_segments.len(),
        operations.len(),
        handlers,
        operations.len(),
        lifted,
        operations.len()
    );
    println!(
        "[+] CFF: dispatchers={} states={} recovered_edges={}",
        analysis.cff.dispatchers.len(),
        cff_states,
        cff_edges
    );
    println!(
        "[+] Native cleanup: opaque={} linear={} mba={}",
        analysis.opaque.predicates.len(),
        analysis.linear.recoveries.len(),
        analysis.mba.recoveries.len()
    );
    println!("[+] Diagnostics: {diagnostic_count}");
    println!("[+] Runtime: {elapsed:.3}s");
    println!("[+] Output: {}", output.display());

    let diagnostics = analysis
        .diagnostics
        .iter()
        .chain(&analysis.vm_cfg.diagnostics)
        .chain(&analysis.cff.diagnostics)
        .chain(
            analysis
                .vm_segments
                .iter()
                .flat_map(|segment| &segment.decode_diagnostics),
        );

    for diagnostic in diagnostics.take(CONSOLE_DIAGNOSTIC_LIMIT) {
        println!("[!] {diagnostic}");
    }

    if diagnostic_count > CONSOLE_DIAGNOSTIC_LIMIT {
        println!(
            "[!] ... {} more diagnostics; see analysis.json",
            diagnostic_count - CONSOLE_DIAGNOSTIC_LIMIT
        );
    }
}

fn print_recoveries(analysis: &CompleteAnalysis<'_>) {
    print_section("VM LIFT", &render_text(analysis.vm_segments));
    print_section("CONTROL FLOW FLATTENING", &render_cff_text(analysis.cff));
    print_section("OPAQUE PREDICATES", &render_opaque_text(analysis.opaque));
    print_section("LINEAR SUBSTITUTION", &render_linear_text(analysis.linear));
    print_section("MIXED BOOLEAN ARITHMETIC", &render_mba_text(analysis.mba));
}

fn print_section(title: &str, body: &str) {
    if body.is_empty() {
        return;
    }

    const RULE: &str = "========================================================================================================";
    println!("\n{RULE}\n{title}\n{RULE}");
    print!("{body}");
}

fn default_output_path(input: &Path) -> PathBuf {
    let stem = input
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("binprotect");

    input.with_file_name(format!("{stem}-devirt"))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    fs::write(path, json).map_err(|source| Error::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    fs::write(path, text).map_err(|source| Error::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

fn format_report(report: &AnalysisReport) -> String {
    let mut output = String::new();
    output.push_str(&format!("input: {}\n", report.input));
    output.push_str(&format!("image base: {:#x}\n", report.image_base));
    output.push_str(&format!("VM segments: {}\n", report.vm_segments.len()));

    if !report.diagnostics.is_empty() {
        output.push_str("\ndiagnostics:\n");

        for diagnostic in &report.diagnostics {
            output.push_str(&format!("  - {diagnostic}\n"));
        }
    }

    for (index, segment) in report.vm_segments.iter().enumerate() {
        output.push_str(&format!(
            "\nsegment {index}: {:#x}..{:#x}\n",
            segment.entry_rva, segment.end_rva
        ));
        output.push_str(&format!(
            "  prologue end: {:#x}\n",
            segment.prologue_end_rva
        ));
        output.push_str(&format!("  epilogue: {:#x}\n", segment.epilogue_rva));
        output.push_str(&format!("  evidence: {}\n", segment.evidence.join(", ")));
        output.push_str(&format!("  call sites: {:?}\n", segment.call_sites));
        output.push_str(&format!("  return sites: {:?}\n", segment.return_sites));
        output.push_str("  virtual register stack:\n");

        for slot in &segment.register_slots {
            output.push_str(&format!(
                "    [rbp+{:#04x}] {}\n",
                slot.offset, slot.register
            ));
        }

        output.push_str(&format!(
            "  recovered operations: {}\n",
            segment.operations.len()
        ));

        for operation in &segment.operations {
            output.push_str(&format!("    {}\n", render_operation(operation)));
        }

        for diagnostic in &segment.decode_diagnostics {
            output.push_str(&format!("  decode warning: {diagnostic}\n"));
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_output_stays_beside_the_input() {
        let input = Path::new("samples").join("protected.exe");

        assert_eq!(
            default_output_path(&input),
            Path::new("samples").join("protected-devirt")
        );
    }

    #[test]
    fn explorer_launch_without_arguments_opens_the_file_picker() {
        assert!(should_pick_input(1, true));
        assert!(!should_pick_input(1, false));
        assert!(!should_pick_input(2, true));
    }
}
