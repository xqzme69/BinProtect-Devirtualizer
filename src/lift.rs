use serde::Serialize;

use crate::handler::{HandlerRecovery, SourceRecovery, VmOperation};
use crate::vm::VmSegment;

#[derive(Serialize)]
struct LiftRecord<'a> {
    segment_index: usize,
    segment_entry_rva: u32,
    call_sites: &'a [u32],
    operation: &'a VmOperation,
}

pub fn render_jsonl(segments: &[VmSegment]) -> serde_json::Result<String> {
    let mut output = String::new();

    for (segment_index, segment) in segments.iter().enumerate() {
        for operation in &segment.operations {
            output.push_str(&serde_json::to_string(&LiftRecord {
                segment_index,
                segment_entry_rva: segment.entry_rva,
                call_sites: &segment.call_sites,
                operation,
            })?);
            output.push('\n');
        }
    }

    Ok(output)
}

pub fn render_text(segments: &[VmSegment]) -> String {
    let mut output = String::new();

    for (segment_index, segment) in segments.iter().enumerate() {
        output.push_str(&format!(
            "segment_{segment_index:03} {:#x} calls={}\n",
            segment.entry_rva,
            format_rvas(&segment.call_sites)
        ));

        for operation in &segment.operations {
            output.push_str(&format!("  {}\n", render_operation(operation)));
        }

        output.push_str(&format!(
            "  return {} via {:#x}\n\n",
            format_rvas(&segment.return_sites),
            segment.epilogue_rva
        ));
    }

    output
}

pub fn render_operation(operation: &VmOperation) -> String {
    match (&operation.handler, &operation.source) {
        (
            HandlerRecovery::Recovered { semantic_rva, .. },
            SourceRecovery::Recovered { lifted, .. },
        ) => format!("{:03}  {semantic_rva:#010x}  {lifted}", operation.index),
        (
            HandlerRecovery::Recovered {
                semantic_rva,
                pseudo,
                ..
            },
            SourceRecovery::Unknown { reason },
        ) => format!(
            "{:03}  {semantic_rva:#010x}  vm_unknown_source  ; {pseudo}; {reason}",
            operation.index
        ),
        (HandlerRecovery::Recovered { semantic_rva, .. }, SourceRecovery::NotAttempted) => {
            format!(
                "{:03}  {semantic_rva:#010x}  vm_unknown_source  ; source recovery was not attempted",
                operation.index
            )
        }
        (HandlerRecovery::Unknown { reason, .. }, _) => format!(
            "{:03}  {:#010x}  vm_unknown_handler  ; {reason}",
            operation.index, operation.handler_rva
        ),
    }
}

fn format_rvas(rvas: &[u32]) -> String {
    if rvas.is_empty() {
        return "[]".into();
    }

    format!(
        "[{}]",
        rvas.iter()
            .map(|rva| format!("{rva:#x}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
