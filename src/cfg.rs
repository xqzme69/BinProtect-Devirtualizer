use serde::Serialize;

use crate::handler::{HandlerRecovery, SourceRecovery};
use crate::vm::VmSegment;

#[derive(Debug, Serialize)]
pub struct VmCfg {
    pub segments: Vec<VmCfgSegment>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct VmCfgSegment {
    pub entry_rva: u32,
    pub epilogue_rva: u32,
    pub entry_operation: Option<usize>,
    pub calls: Vec<VmCallEdge>,
    pub nodes: Vec<VmCfgNode>,
}

#[derive(Debug, Serialize)]
pub struct VmCallEdge {
    pub call_rva: u32,
    pub entry_rva: u32,
    pub return_rva: u32,
}

#[derive(Debug, Serialize)]
pub struct VmCfgNode {
    pub index: usize,
    pub carrier_rva: u32,
    pub handler_rva: u32,
    pub semantic_rva: Option<u32>,
    pub status: VmNodeStatus,
    pub edge: VmCfgEdge,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmNodeStatus {
    Lifted,
    SourceUnknown,
    HandlerUnknown,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmCfgEdge {
    Operation {
        index: usize,
        carrier_rva: u32,
    },
    Return {
        final_unload_rva: u32,
        epilogue_rva: u32,
        return_sites: Vec<u32>,
    },
    BrokenChain {
        target_rva: u32,
        expected_rva: u32,
    },
}

pub fn build_cfg(segments: &[VmSegment]) -> VmCfg {
    let mut diagnostics = Vec::new();
    let segments = segments
        .iter()
        .map(|segment| build_segment_cfg(segment, &mut diagnostics))
        .collect();

    VmCfg {
        segments,
        diagnostics,
    }
}

fn build_segment_cfg(segment: &VmSegment, diagnostics: &mut Vec<String>) -> VmCfgSegment {
    let calls = segment
        .call_sites
        .iter()
        .copied()
        .zip(segment.return_sites.iter().copied())
        .map(|(call_rva, return_rva)| VmCallEdge {
            call_rva,
            entry_rva: segment.entry_rva,
            return_rva,
        })
        .collect();

    if segment.call_sites.len() != segment.return_sites.len() {
        diagnostics.push(format!(
            "VM segment {:#x} has {} call site(s) but {} return site(s)",
            segment.entry_rva,
            segment.call_sites.len(),
            segment.return_sites.len()
        ));
    }

    let nodes = segment
        .operations
        .iter()
        .enumerate()
        .map(|(position, operation)| {
            let (semantic_rva, status) = match (&operation.handler, &operation.source) {
                (
                    HandlerRecovery::Recovered { semantic_rva, .. },
                    SourceRecovery::Recovered { .. },
                ) => (Some(*semantic_rva), VmNodeStatus::Lifted),
                (HandlerRecovery::Recovered { semantic_rva, .. }, _) => {
                    (Some(*semantic_rva), VmNodeStatus::SourceUnknown)
                }
                (HandlerRecovery::Unknown { .. }, _) => (None, VmNodeStatus::HandlerUnknown),
            };
            let edge = match segment.operations.get(position + 1) {
                Some(next) if operation.unload_rva == next.carrier_rva => VmCfgEdge::Operation {
                    index: next.index,
                    carrier_rva: next.carrier_rva,
                },
                Some(next) => {
                    diagnostics.push(format!(
                        "VM segment {:#x} operation {} unloads to {:#x}, expected {:#x}",
                        segment.entry_rva, operation.index, operation.unload_rva, next.carrier_rva
                    ));
                    VmCfgEdge::BrokenChain {
                        target_rva: operation.unload_rva,
                        expected_rva: next.carrier_rva,
                    }
                }
                None => VmCfgEdge::Return {
                    final_unload_rva: operation.unload_rva,
                    epilogue_rva: segment.epilogue_rva,
                    return_sites: segment.return_sites.clone(),
                },
            };

            VmCfgNode {
                index: operation.index,
                carrier_rva: operation.carrier_rva,
                handler_rva: operation.handler_rva,
                semantic_rva,
                status,
                edge,
            }
        })
        .collect();

    VmCfgSegment {
        entry_rva: segment.entry_rva,
        epilogue_rva: segment.epilogue_rva,
        entry_operation: segment.operations.first().map(|operation| operation.index),
        calls,
        nodes,
    }
}
