use std::collections::{BTreeMap, BTreeSet, VecDeque};

use iced_x86::{FlowControl, Mnemonic, OpKind};
use serde::Serialize;

use crate::error::Result;
use crate::handler::{HandlerRecovery, SourceOperand, SourceRecovery};
use crate::native::instruction_slices;
use crate::pe::PeImage;
use crate::vm::{GpRegister, VmSegment};
use crate::x86::{DecodedInstruction, decode};

#[derive(Debug, Serialize)]
pub struct CffAnalysis {
    pub dispatchers: Vec<CffDispatcher>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct CffDispatcher {
    pub marker_rva: u32,
    pub end_rva: u32,
    pub id_register: GpRegister,
    pub states: Vec<CffState>,
    pub setters: Vec<CffSetter>,
    pub edges: Vec<CffEdge>,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct CffState {
    pub id: u16,
    pub block_rva: u32,
    pub compare_rva: u32,
    pub jump_rva: u32,
    pub compare_from_vm: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct CffSetter {
    pub start_rva: u32,
    pub end_rva: u32,
    pub id: u16,
    pub block_rva: u32,
    pub id_write_rva: u32,
    pub id_write_from_vm: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CffEdgeKind {
    Branch,
    Fallthrough,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CffEdge {
    pub source_id: u16,
    pub source_block_rva: u32,
    pub target_id: u16,
    pub target_block_rva: u32,
    pub evidence_rva: u32,
    pub kind: CffEdgeKind,
}

#[derive(Clone, Debug)]
struct LogicalInstruction {
    rva: u32,
    end_rva: u32,
    mnemonic: Mnemonic,
    operands: Vec<LogicalOperand>,
    direct_target: Option<u32>,
    flow_control: FlowControl,
    from_vm: bool,
}

#[derive(Clone, Debug)]
enum LogicalOperand {
    Register { register: GpRegister, width: u32 },
    Immediate(u64),
    Other,
}

struct DispatchEntry {
    state: CffState,
    next_rva: u32,
    id_register: GpRegister,
}

pub fn recover_cff(image: &PeImage<'_>, vm_segments: &[VmSegment]) -> Result<CffAnalysis> {
    let instructions = logical_instructions(image, vm_segments)?;
    let rva_indices = instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.rva, index))
        .collect::<BTreeMap<_, _>>();
    let mut dispatchers = Vec::new();
    let diagnostics = Vec::new();
    let mut seen_markers = BTreeSet::new();

    for index in 0..instructions.len() {
        let Some(mut dispatcher) = parse_dispatcher(&instructions, index) else {
            continue;
        };

        if !seen_markers.insert(dispatcher.marker_rva) {
            continue;
        }

        dispatcher.setters = find_setters(&instructions, &rva_indices, &dispatcher);
        dispatcher.edges = infer_edges(&instructions, &dispatcher);

        dispatchers.push(dispatcher);
    }

    Ok(CffAnalysis {
        dispatchers,
        diagnostics,
    })
}

pub fn render_text(analysis: &CffAnalysis) -> String {
    let mut output = String::new();

    for (index, dispatcher) in analysis.dispatchers.iter().enumerate() {
        output.push_str(&format!(
            "dispatcher_{index:03} {:#x}..{:#x} state={}\n",
            dispatcher.marker_rva, dispatcher.end_rva, dispatcher.id_register
        ));

        for state in &dispatcher.states {
            output.push_str(&format!(
                "  state {:#06x} -> {:#x}  cmp={:#x}{}\n",
                state.id,
                state.block_rva,
                state.compare_rva,
                if state.compare_from_vm { " [vm]" } else { "" }
            ));
        }

        for setter in &dispatcher.setters {
            output.push_str(&format!(
                "  set {:#06x} -> {:#x}  at {:#x}{}\n",
                setter.id,
                setter.block_rva,
                setter.start_rva,
                if setter.id_write_from_vm { " [vm]" } else { "" }
            ));
        }

        for edge in &dispatcher.edges {
            output.push_str(&format!(
                "  edge {:#06x} -> {:#06x}  {:?} at {:#x}\n",
                edge.source_id, edge.target_id, edge.kind, edge.evidence_rva
            ));
        }

        output.push('\n');
    }

    if !analysis.diagnostics.is_empty() {
        output.push_str("diagnostics:\n");

        for diagnostic in &analysis.diagnostics {
            output.push_str(&format!("  - {diagnostic}\n"));
        }
    }

    output
}

fn logical_instructions(
    image: &PeImage<'_>,
    vm_segments: &[VmSegment],
) -> Result<Vec<LogicalInstruction>> {
    let calls = vm_segments
        .iter()
        .flat_map(|segment| {
            segment
                .call_sites
                .iter()
                .copied()
                .map(move |call_rva| (call_rva, segment))
        })
        .collect::<BTreeMap<_, _>>();
    let mut logical = Vec::new();

    for section in image.executable_sections()? {
        let instructions = decode(section.bytes, image.image_base(), section.rva);

        for instructions in instruction_slices(&instructions, vm_segments) {
            for decoded in instructions {
                if let Some(segment) = calls.get(&decoded.rva)
                    && let Some(recovered) = logical_vm_call(decoded, segment)
                {
                    logical.extend(recovered);
                    continue;
                }

                logical.push(logical_native(decoded));
            }
        }
    }

    logical.sort_by_key(|instruction| instruction.rva);
    Ok(logical)
}

fn logical_vm_call(
    call: &DecodedInstruction,
    segment: &VmSegment,
) -> Option<Vec<LogicalInstruction>> {
    if call.instruction.mnemonic() != Mnemonic::Call {
        return None;
    }

    segment
        .operations
        .iter()
        .map(|operation| {
            let HandlerRecovery::Recovered { mnemonic, .. } = &operation.handler else {
                return None;
            };
            let SourceRecovery::Recovered { operands, .. } = &operation.source else {
                return None;
            };
            let mnemonic = match mnemonic.as_str() {
                "cmp" => Mnemonic::Cmp,
                "mov" => Mnemonic::Mov,
                _ => return None,
            };
            let operands = operands
                .iter()
                .map(|operand| match operand {
                    SourceOperand::Register { register, width } => LogicalOperand::Register {
                        register: *register,
                        width: *width,
                    },
                    SourceOperand::Immediate { value, .. } => LogicalOperand::Immediate(*value),
                    SourceOperand::Memory { .. } => LogicalOperand::Other,
                })
                .collect();

            Some(LogicalInstruction {
                rva: call.rva,
                end_rva: call.end_rva(),
                mnemonic,
                operands,
                direct_target: None,
                flow_control: FlowControl::Next,
                from_vm: true,
            })
        })
        .collect()
}

fn logical_native(decoded: &DecodedInstruction) -> LogicalInstruction {
    let instruction = &decoded.instruction;
    let operands = (0..instruction.op_count())
        .map(|index| match instruction.op_kind(index) {
            OpKind::Register => GpRegister::from_iced(instruction.op_register(index))
                .map(|register| LogicalOperand::Register {
                    register,
                    width: (instruction.op_register(index).size() * 8) as u32,
                })
                .unwrap_or(LogicalOperand::Other),
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => instruction
                .try_immediate(index)
                .map(LogicalOperand::Immediate)
                .unwrap_or(LogicalOperand::Other),
            _ => LogicalOperand::Other,
        })
        .collect();

    LogicalInstruction {
        rva: decoded.rva,
        end_rva: decoded.end_rva(),
        mnemonic: instruction.mnemonic(),
        operands,
        direct_target: direct_target(decoded),
        flow_control: instruction.flow_control(),
        from_vm: false,
    }
}

fn parse_dispatcher(instructions: &[LogicalInstruction], marker: usize) -> Option<CffDispatcher> {
    if instructions.get(marker)?.mnemonic != Mnemonic::Nop {
        return None;
    }

    let mut entries = Vec::new();
    let mut cursor = marker + 1;

    while let Some(entry) = parse_dispatch_entry(instructions, cursor) {
        if let Some(expected) = entries
            .first()
            .map(|entry: &DispatchEntry| entry.id_register)
            && entry.id_register != expected
        {
            return None;
        }

        entries.push(entry);
        cursor += 5;

        if instructions.get(cursor).and_then(match_cmp_id).is_none() {
            break;
        }

        if entries.last()?.next_rva != instructions[cursor].rva {
            return None;
        }
    }

    if entries.len() < 2 {
        return None;
    }

    let id_register = entries[0].id_register;
    let states = entries
        .into_iter()
        .map(|entry| entry.state)
        .collect::<Vec<_>>();

    if states
        .iter()
        .map(|state| state.id)
        .collect::<BTreeSet<_>>()
        .len()
        != states.len()
        || states
            .iter()
            .map(|state| state.block_rva)
            .collect::<BTreeSet<_>>()
            .len()
            != states.len()
    {
        return None;
    }

    Some(CffDispatcher {
        marker_rva: instructions[marker].rva,
        end_rva: instructions[cursor - 1].end_rva,
        id_register,
        states,
        setters: Vec::new(),
        edges: Vec::new(),
    })
}

fn parse_dispatch_entry(
    instructions: &[LogicalInstruction],
    index: usize,
) -> Option<DispatchEntry> {
    let compare = instructions.get(index)?;
    let branch = instructions.get(index + 1)?;
    let pop = instructions.get(index + 2)?;
    let pop_flags = instructions.get(index + 3)?;
    let jump = instructions.get(index + 4)?;
    let (id_register, id) = match_cmp_id(compare)?;

    if branch.mnemonic != Mnemonic::Jne
        || pop_register(pop)? != id_register
        || pop_flags.mnemonic != Mnemonic::Popfq
        || !pop_flags.operands.is_empty()
        || jump.mnemonic != Mnemonic::Jmp
    {
        return None;
    }

    Some(DispatchEntry {
        state: CffState {
            id,
            block_rva: jump.direct_target?,
            compare_rva: compare.rva,
            jump_rva: jump.rva,
            compare_from_vm: compare.from_vm,
        },
        next_rva: branch.direct_target?,
        id_register,
    })
}

fn find_setters(
    instructions: &[LogicalInstruction],
    rva_indices: &BTreeMap<u32, usize>,
    dispatcher: &CffDispatcher,
) -> Vec<CffSetter> {
    let states = dispatcher
        .states
        .iter()
        .map(|state| (state.id, state.block_rva))
        .collect::<BTreeMap<_, _>>();
    let mut setters = Vec::new();

    for index in 0..instructions.len().saturating_sub(3) {
        let push_flags = &instructions[index];
        let push = &instructions[index + 1];
        let write = &instructions[index + 2];
        let jump = &instructions[index + 3];

        if push_flags.mnemonic != Mnemonic::Pushfq
            || !push_flags.operands.is_empty()
            || push_register(push) != Some(dispatcher.id_register)
            || jump.mnemonic != Mnemonic::Jmp
        {
            continue;
        }

        let Some(jump_target) = jump.direct_target else {
            continue;
        };

        if jump_target != dispatcher.marker_rva
            && !can_reach(
                instructions,
                rva_indices,
                jump_target,
                dispatcher.marker_rva,
            )
        {
            continue;
        }

        let Some((register, id)) = match_mov_id(write) else {
            continue;
        };

        if register != dispatcher.id_register {
            continue;
        }

        let Some(&block_rva) = states.get(&id) else {
            continue;
        };

        setters.push(CffSetter {
            start_rva: push_flags.rva,
            end_rva: jump.end_rva,
            id,
            block_rva,
            id_write_rva: write.rva,
            id_write_from_vm: write.from_vm,
        });
    }

    setters.sort_by_key(|setter| setter.start_rva);
    setters.dedup_by_key(|setter| setter.start_rva);
    setters
}

fn can_reach(
    instructions: &[LogicalInstruction],
    rva_indices: &BTreeMap<u32, usize>,
    start_rva: u32,
    target_rva: u32,
) -> bool {
    const MAX_VISITED: usize = 1024;

    let Some(&start) = rva_indices.get(&start_rva) else {
        return false;
    };
    let mut pending = VecDeque::from([start]);
    let mut visited = BTreeSet::new();

    while let Some(index) = pending.pop_front() {
        if !visited.insert(index) || visited.len() > MAX_VISITED {
            continue;
        }

        let instruction = &instructions[index];

        if instruction.rva == target_rva {
            return true;
        }

        match instruction.flow_control {
            FlowControl::UnconditionalBranch => {
                if let Some(next) = instruction
                    .direct_target
                    .and_then(|target| rva_indices.get(&target))
                {
                    pending.push_back(*next);
                }
            }
            FlowControl::ConditionalBranch => {
                if let Some(next) = instruction
                    .direct_target
                    .and_then(|target| rva_indices.get(&target))
                {
                    pending.push_back(*next);
                }

                if let Some(next) = fallthrough_index(instructions, index) {
                    pending.push_back(next);
                }
            }
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                if let Some(next) = fallthrough_index(instructions, index) {
                    pending.push_back(next);
                }
            }
            FlowControl::IndirectBranch
            | FlowControl::Return
            | FlowControl::Interrupt
            | FlowControl::XbeginXabortXend
            | FlowControl::Exception => {}
        }
    }

    false
}

fn fallthrough_index(instructions: &[LogicalInstruction], index: usize) -> Option<usize> {
    let current = instructions.get(index)?;
    let next = instructions.get(index + 1)?;

    (next.rva == current.rva || next.rva == current.end_rva).then_some(index + 1)
}

fn infer_edges(instructions: &[LogicalInstruction], dispatcher: &CffDispatcher) -> Vec<CffEdge> {
    let setters = dispatcher
        .setters
        .iter()
        .map(|setter| (setter.start_rva, setter))
        .collect::<BTreeMap<_, _>>();
    let boundaries = block_boundaries(dispatcher);
    let mut edges = BTreeSet::new();

    for instruction in instructions {
        let Some(setter) = instruction
            .direct_target
            .and_then(|target| setters.get(&target))
        else {
            continue;
        };

        if !matches!(
            instruction.flow_control,
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) {
            continue;
        }

        if let Some(source) = owning_state(instruction.rva, &boundaries) {
            edges.insert(CffEdge {
                source_id: source.id,
                source_block_rva: source.block_rva,
                target_id: setter.id,
                target_block_rva: setter.block_rva,
                evidence_rva: instruction.rva,
                kind: CffEdgeKind::Branch,
            });
        }
    }

    for setter in &dispatcher.setters {
        let Some(previous) = instructions
            .iter()
            .rev()
            .find(|instruction| instruction.end_rva == setter.start_rva)
        else {
            continue;
        };

        if matches!(
            previous.flow_control,
            FlowControl::UnconditionalBranch | FlowControl::Return | FlowControl::Exception
        ) {
            continue;
        }

        if let Some(source) = owning_state(previous.rva, &boundaries) {
            edges.insert(CffEdge {
                source_id: source.id,
                source_block_rva: source.block_rva,
                target_id: setter.id,
                target_block_rva: setter.block_rva,
                evidence_rva: setter.start_rva,
                kind: CffEdgeKind::Fallthrough,
            });
        }
    }

    edges.into_iter().collect()
}

fn block_boundaries(dispatcher: &CffDispatcher) -> Vec<(u32, Option<CffState>)> {
    let mut boundaries = dispatcher
        .states
        .iter()
        .copied()
        .map(|state| (state.block_rva, Some(state)))
        .chain(
            dispatcher
                .setters
                .iter()
                .map(|setter| (setter.start_rva, None)),
        )
        .chain([(dispatcher.marker_rva, None)])
        .collect::<Vec<_>>();
    boundaries.sort_by_key(|(rva, _)| *rva);
    boundaries
}

fn owning_state(rva: u32, boundaries: &[(u32, Option<CffState>)]) -> Option<CffState> {
    boundaries
        .iter()
        .rev()
        .find(|(boundary_rva, _)| *boundary_rva <= rva)
        .and_then(|(_, state)| *state)
}

fn match_cmp_id(instruction: &LogicalInstruction) -> Option<(GpRegister, u16)> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (
            Mnemonic::Cmp,
            [
                LogicalOperand::Register {
                    register,
                    width: 32,
                },
                LogicalOperand::Immediate(id),
            ],
        ) => Some((*register, u16::try_from(*id).ok()?)),
        _ => None,
    }
}

fn match_mov_id(instruction: &LogicalInstruction) -> Option<(GpRegister, u16)> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (
            Mnemonic::Mov,
            [
                LogicalOperand::Register {
                    register,
                    width: 32,
                },
                LogicalOperand::Immediate(id),
            ],
        ) => Some((*register, u16::try_from(*id).ok()?)),
        _ => None,
    }
}

fn push_register(instruction: &LogicalInstruction) -> Option<GpRegister> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (
            Mnemonic::Push,
            [
                LogicalOperand::Register {
                    register,
                    width: 64,
                },
            ],
        ) => Some(*register),
        _ => None,
    }
}

fn pop_register(instruction: &LogicalInstruction) -> Option<GpRegister> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (
            Mnemonic::Pop,
            [
                LogicalOperand::Register {
                    register,
                    width: 64,
                },
            ],
        ) => Some(*register),
        _ => None,
    }
}

fn direct_target(decoded: &DecodedInstruction) -> Option<u32> {
    if !matches!(
        decoded.instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        return None;
    }

    let image_base = decoded
        .instruction
        .ip()
        .checked_sub(u64::from(decoded.rva))?;
    u32::try_from(
        decoded
            .instruction
            .near_branch_target()
            .checked_sub(image_base)?,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dispatcher_with_vm_lifted_compares() {
        let instructions = vec![
            logical(
                0x1000,
                Mnemonic::Nop,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1001,
                Mnemonic::Cmp,
                vec![
                    register(GpRegister::R9, 32),
                    LogicalOperand::Immediate(0x1111),
                ],
                None,
                FlowControl::Next,
                true,
            ),
            logical(
                0x1006,
                Mnemonic::Jne,
                vec![],
                Some(0x1010),
                FlowControl::ConditionalBranch,
                false,
            ),
            logical(
                0x1008,
                Mnemonic::Pop,
                vec![register(GpRegister::R9, 64)],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1009,
                Mnemonic::Popfq,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x100a,
                Mnemonic::Jmp,
                vec![],
                Some(0x2000),
                FlowControl::UnconditionalBranch,
                false,
            ),
            logical(
                0x1010,
                Mnemonic::Cmp,
                vec![
                    register(GpRegister::R9, 32),
                    LogicalOperand::Immediate(0x2222),
                ],
                None,
                FlowControl::Next,
                true,
            ),
            logical(
                0x1015,
                Mnemonic::Jne,
                vec![],
                Some(0x3000),
                FlowControl::ConditionalBranch,
                false,
            ),
            logical(
                0x1017,
                Mnemonic::Pop,
                vec![register(GpRegister::R9, 64)],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1018,
                Mnemonic::Popfq,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1019,
                Mnemonic::Jmp,
                vec![],
                Some(0x3000),
                FlowControl::UnconditionalBranch,
                false,
            ),
        ];

        let dispatcher = parse_dispatcher(&instructions, 0).expect("valid dispatcher");

        assert_eq!(dispatcher.id_register, GpRegister::R9);
        assert_eq!(dispatcher.states.len(), 2);
        assert_eq!(dispatcher.states[0].id, 0x1111);
        assert_eq!(dispatcher.states[0].block_rva, 0x2000);
        assert!(dispatcher.states[0].compare_from_vm);
        assert_eq!(dispatcher.states[1].id, 0x2222);
    }

    #[test]
    fn follows_bounded_opaque_gate_to_dispatcher() {
        let instructions = vec![
            logical(
                0x1000,
                Mnemonic::Nop,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1001,
                Mnemonic::Je,
                vec![],
                Some(0x2000),
                FlowControl::ConditionalBranch,
                false,
            ),
            logical(
                0x1002,
                Mnemonic::Popfq,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x1003,
                Mnemonic::Nop,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                0x2000,
                Mnemonic::Ret,
                vec![],
                None,
                FlowControl::Return,
                false,
            ),
        ];

        let rva_indices = instructions
            .iter()
            .enumerate()
            .map(|(index, instruction)| (instruction.rva, index))
            .collect::<BTreeMap<_, _>>();

        assert!(can_reach(&instructions, &rva_indices, 0x1000, 0x1003));
        assert!(!can_reach(&instructions, &rva_indices, 0x1000, 0x3000));
    }

    fn logical(
        rva: u32,
        mnemonic: Mnemonic,
        operands: Vec<LogicalOperand>,
        direct_target: Option<u32>,
        flow_control: FlowControl,
        from_vm: bool,
    ) -> LogicalInstruction {
        LogicalInstruction {
            rva,
            end_rva: rva + 1,
            mnemonic,
            operands,
            direct_target,
            flow_control,
            from_vm,
        }
    }

    fn register(register: GpRegister, width: u32) -> LogicalOperand {
        LogicalOperand::Register { register, width }
    }
}
