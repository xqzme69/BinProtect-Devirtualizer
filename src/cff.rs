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

#[derive(Clone, Copy)]
struct DispatchEntry {
    state: CffState,
    next_rva: u32,
    id_register: GpRegister,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DispatchKey {
    id_register: GpRegister,
    id: u16,
    block_rva: u32,
}

#[derive(Clone, Copy)]
struct DispatchCandidate {
    index: usize,
    entry: DispatchEntry,
}

#[derive(Default)]
struct DispatchWalk {
    next: BTreeSet<DispatchKey>,
    reaches_trap: bool,
}

pub fn recover_cff(image: &PeImage<'_>, vm_segments: &[VmSegment]) -> Result<CffAnalysis> {
    let instructions = logical_instructions(image, vm_segments)?;
    let mut rva_indices = BTreeMap::new();
    for (index, instruction) in instructions.iter().enumerate() {
        rva_indices.entry(instruction.rva).or_insert(index);
    }
    let mut dispatchers = Vec::new();
    let diagnostics = Vec::new();
    let mut seen_markers = BTreeSet::new();
    let mut seen_states = BTreeSet::new();

    for index in 0..instructions.len() {
        let Some(dispatcher) = parse_dispatcher(&instructions, index) else {
            continue;
        };

        if !seen_markers.insert(dispatcher.marker_rva)
            || !seen_states.insert(dispatcher_signature(&dispatcher))
        {
            continue;
        }

        dispatchers.push(dispatcher);
    }

    for dispatcher in parse_distributed_dispatchers(&instructions, &rva_indices) {
        if seen_states.insert(dispatcher_signature(&dispatcher)) {
            dispatchers.push(dispatcher);
        }
    }

    dispatchers.sort_by_key(|dispatcher| dispatcher.marker_rva);

    for dispatcher in &mut dispatchers {
        dispatcher.setters = find_setters(&instructions, &rva_indices, dispatcher);
        dispatcher.edges = infer_edges(&instructions, dispatcher);
    }

    Ok(CffAnalysis {
        dispatchers,
        diagnostics,
    })
}

fn dispatcher_signature(dispatcher: &CffDispatcher) -> Vec<(u16, u32)> {
    let mut states = dispatcher
        .states
        .iter()
        .map(|state| (state.id, state.block_rva))
        .collect::<Vec<_>>();
    states.sort_unstable();
    states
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

    if !is_contiguous(&instructions[index..=index + 4])
        || branch.mnemonic != Mnemonic::Jne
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

fn is_contiguous(instructions: &[LogicalInstruction]) -> bool {
    instructions
        .windows(2)
        .all(|pair| pair[1].rva == pair[0].rva || pair[1].rva == pair[0].end_rva)
}

fn parse_distributed_dispatchers(
    instructions: &[LogicalInstruction],
    rva_indices: &BTreeMap<u32, usize>,
) -> Vec<CffDispatcher> {
    let candidates = (0..instructions.len())
        .filter_map(|index| {
            parse_dispatch_entry(instructions, index)
                .map(|entry| DispatchCandidate { index, entry })
        })
        .collect::<Vec<_>>();

    if candidates.len() < 2 {
        return Vec::new();
    }

    let mut candidates_by_rva = BTreeMap::<u32, Vec<usize>>::new();
    let mut candidates_by_key = BTreeMap::<DispatchKey, Vec<usize>>::new();

    for (candidate_index, candidate) in candidates.iter().enumerate() {
        let key = dispatch_key(candidate.entry);
        candidates_by_rva
            .entry(candidate.entry.state.compare_rva)
            .or_default()
            .push(candidate_index);
        candidates_by_key
            .entry(key)
            .or_default()
            .push(candidate_index);
    }

    let mut possible_next = BTreeMap::<DispatchKey, BTreeSet<DispatchKey>>::new();
    let mut reaches_trap = BTreeSet::new();

    for (&key, group) in &candidates_by_key {
        let current_rva = first_compare_rva(key, &candidates, &candidates_by_key);

        for &candidate_index in group {
            let candidate = candidates[candidate_index];
            let walk = walk_dispatch_target(
                instructions,
                rva_indices,
                &candidates,
                &candidates_by_rva,
                candidate.entry.next_rva,
            );

            if walk.reaches_trap {
                reaches_trap.insert(key);
            }

            possible_next
                .entry(key)
                .or_default()
                .extend(walk.next.into_iter().filter(|next| {
                    next.id_register == key.id_register
                        && first_compare_rva(*next, &candidates, &candidates_by_key) > current_rva
                }));
        }
    }

    // Comparison blocks are created in chain order. Later passes may put opaque
    // gates between them, but they preserve that order in the output section.
    // Resolve from the end so a decoy candidate is only usable if it reaches a
    // complete chain ending at the dispatcher's trap block.
    let mut keys = candidates_by_key.keys().copied().collect::<Vec<_>>();
    keys.sort_by_key(|key| first_compare_rva(*key, &candidates, &candidates_by_key));

    let mut next_by_key = BTreeMap::new();
    let mut terminal_keys = BTreeSet::new();
    let mut invalid_keys = BTreeSet::new();

    for &key in keys.iter().rev() {
        let next = possible_next.get(&key).and_then(|successors| {
            successors
                .iter()
                .filter(|successor| {
                    terminal_keys.contains(*successor) || next_by_key.contains_key(*successor)
                })
                .min_by_key(|successor| {
                    first_compare_rva(**successor, &candidates, &candidates_by_key)
                })
                .copied()
        });

        if let Some(next) = next {
            next_by_key.insert(key, next);
        } else if reaches_trap.contains(&key) {
            terminal_keys.insert(key);
        } else {
            invalid_keys.insert(key);
        }
    }

    let incoming = next_by_key.values().copied().collect::<BTreeSet<_>>();
    let mut roots = candidates_by_key
        .keys()
        .copied()
        .filter(|key| !incoming.contains(key) && !invalid_keys.contains(key))
        .collect::<Vec<_>>();
    roots.sort_by_key(|key| first_compare_rva(*key, &candidates, &candidates_by_key));

    let mut dispatchers = Vec::new();
    let mut consumed = BTreeSet::new();

    for root in roots {
        if consumed.contains(&root) {
            continue;
        }

        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = root;

        loop {
            if !seen.insert(current)
                || invalid_keys.contains(&current)
                || current.id_register != root.id_register
            {
                chain.clear();
                break;
            }

            chain.push(current);

            if terminal_keys.contains(&current) {
                break;
            }

            let Some(&next) = next_by_key.get(&current) else {
                chain.clear();
                break;
            };
            current = next;
        }

        if chain.len() < 2 {
            continue;
        }

        let states = chain
            .iter()
            .map(|key| merged_state(*key, &candidates, &candidates_by_key))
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
            continue;
        }

        let marker_rva = states[0].compare_rva;
        let end_rva = chain
            .iter()
            .flat_map(|key| candidates_by_key[key].iter())
            .map(|&candidate_index| instructions[candidates[candidate_index].index + 4].end_rva)
            .max()
            .unwrap_or(marker_rva);

        consumed.extend(chain);
        dispatchers.push(CffDispatcher {
            marker_rva,
            end_rva,
            id_register: root.id_register,
            states,
            setters: Vec::new(),
            edges: Vec::new(),
        });
    }

    dispatchers
}

fn dispatch_key(entry: DispatchEntry) -> DispatchKey {
    DispatchKey {
        id_register: entry.id_register,
        id: entry.state.id,
        block_rva: entry.state.block_rva,
    }
}

fn first_compare_rva(
    key: DispatchKey,
    candidates: &[DispatchCandidate],
    candidates_by_key: &BTreeMap<DispatchKey, Vec<usize>>,
) -> u32 {
    candidates_by_key[&key]
        .iter()
        .map(|&index| candidates[index].entry.state.compare_rva)
        .min()
        .unwrap_or(u32::MAX)
}

fn merged_state(
    key: DispatchKey,
    candidates: &[DispatchCandidate],
    candidates_by_key: &BTreeMap<DispatchKey, Vec<usize>>,
) -> CffState {
    let group = &candidates_by_key[&key];
    let first = candidates[group[0]].entry.state;

    CffState {
        compare_rva: group
            .iter()
            .map(|&index| candidates[index].entry.state.compare_rva)
            .min()
            .unwrap_or(first.compare_rva),
        jump_rva: group
            .iter()
            .map(|&index| candidates[index].entry.state.jump_rva)
            .min()
            .unwrap_or(first.jump_rva),
        compare_from_vm: group
            .iter()
            .any(|&index| candidates[index].entry.state.compare_from_vm),
        ..first
    }
}

fn walk_dispatch_target(
    instructions: &[LogicalInstruction],
    rva_indices: &BTreeMap<u32, usize>,
    candidates: &[DispatchCandidate],
    candidates_by_rva: &BTreeMap<u32, Vec<usize>>,
    start_rva: u32,
) -> DispatchWalk {
    let Some(&start) = rva_indices.get(&start_rva) else {
        return DispatchWalk::default();
    };
    let mut walk = DispatchWalk::default();
    let mut pending = VecDeque::from([start]);
    let mut visited = BTreeSet::new();

    while let Some(index) = pending.pop_front() {
        if !visited.insert(index) {
            continue;
        }

        let instruction = &instructions[index];

        if let Some(candidate_indices) = candidates_by_rva.get(&instruction.rva) {
            walk.next.extend(
                candidate_indices
                    .iter()
                    .map(|&candidate_index| dispatch_key(candidates[candidate_index].entry)),
            );
            continue;
        }

        if instruction.mnemonic == Mnemonic::Int3 {
            walk.reaches_trap = true;
            continue;
        }

        match instruction.flow_control {
            FlowControl::UnconditionalBranch => {
                push_direct_target(instruction, rva_indices, &mut pending);
            }
            FlowControl::ConditionalBranch => {
                push_direct_target(instruction, rva_indices, &mut pending);
                push_fallthrough(instructions, index, &mut pending);
            }
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                push_fallthrough(instructions, index, &mut pending);
            }
            FlowControl::Interrupt => walk.reaches_trap = true,
            FlowControl::IndirectBranch
            | FlowControl::Return
            | FlowControl::XbeginXabortXend
            | FlowControl::Exception => {}
        }
    }

    walk
}

fn push_direct_target(
    instruction: &LogicalInstruction,
    rva_indices: &BTreeMap<u32, usize>,
    pending: &mut VecDeque<usize>,
) {
    if let Some(next) = instruction
        .direct_target
        .and_then(|target| rva_indices.get(&target))
    {
        pending.push_back(*next);
    }
}

fn push_fallthrough(
    instructions: &[LogicalInstruction],
    index: usize,
    pending: &mut VecDeque<usize>,
) {
    if let Some(next) = fallthrough_index(instructions, index) {
        pending.push_back(next);
    }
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
    let mut reachable_targets = BTreeMap::new();

    for index in 0..instructions.len().saturating_sub(3) {
        let push_flags = &instructions[index];
        let push = &instructions[index + 1];
        let write = &instructions[index + 2];
        let jump = &instructions[index + 3];

        if !is_contiguous(&instructions[index..=index + 3])
            || push_flags.mnemonic != Mnemonic::Pushfq
            || !push_flags.operands.is_empty()
            || push_register(push) != Some(dispatcher.id_register)
            || jump.mnemonic != Mnemonic::Jmp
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

        let Some(jump_target) = jump.direct_target else {
            continue;
        };

        let reaches_dispatcher = *reachable_targets.entry(jump_target).or_insert_with(|| {
            jump_target == dispatcher.marker_rva
                || can_reach(
                    instructions,
                    rva_indices,
                    jump_target,
                    dispatcher.marker_rva,
                )
        });

        if !reaches_dispatcher {
            continue;
        }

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
    let Some(&start) = rva_indices.get(&start_rva) else {
        return false;
    };
    let mut pending = VecDeque::from([start]);
    let mut visited = BTreeSet::new();

    while let Some(index) = pending.pop_front() {
        if !visited.insert(index) {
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
        let mut instructions = vec![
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
        make_contiguous(&mut instructions, 1, 5);
        make_contiguous(&mut instructions, 6, 10);

        let dispatcher = parse_dispatcher(&instructions, 0).expect("valid dispatcher");

        assert_eq!(dispatcher.id_register, GpRegister::R9);
        assert_eq!(dispatcher.states.len(), 2);
        assert_eq!(dispatcher.states[0].id, 0x1111);
        assert_eq!(dispatcher.states[0].block_rva, 0x2000);
        assert!(dispatcher.states[0].compare_from_vm);
        assert_eq!(dispatcher.states[1].id, 0x2222);
    }

    #[test]
    fn follows_opaque_gate_to_dispatcher() {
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

    #[test]
    fn recovers_dispatcher_split_by_opaque_gates() {
        let mut instructions = Vec::new();
        instructions.extend(dispatch_entry(0x100, 0x1111, 0x1000, 0x200));
        instructions.push(logical(
            0x200,
            Mnemonic::Je,
            vec![],
            Some(0x250),
            FlowControl::ConditionalBranch,
            false,
        ));
        instructions.push(logical(
            0x201,
            Mnemonic::Jmp,
            vec![],
            Some(0x300),
            FlowControl::UnconditionalBranch,
            false,
        ));

        // This looks like a dispatcher entry, but its miss path cannot reach
        // another entry or the trap. The real opaque path continues at 0x300.
        instructions.extend(dispatch_entry(0x250, 0x0001, 0x300, 0x900));
        instructions.extend(dispatch_entry(0x300, 0x2222, 0x2000, 0x400));
        instructions.push(logical(
            0x400,
            Mnemonic::Jmp,
            vec![],
            Some(0x500),
            FlowControl::UnconditionalBranch,
            false,
        ));
        instructions.extend(dispatch_entry(0x500, 0x3333, 0x3000, 0x600));
        instructions.push(logical(
            0x600,
            Mnemonic::Int3,
            vec![],
            None,
            FlowControl::Interrupt,
            false,
        ));
        instructions.push(logical(
            0x900,
            Mnemonic::Ret,
            vec![],
            None,
            FlowControl::Return,
            false,
        ));
        instructions.sort_by_key(|instruction| instruction.rva);

        let rva_indices = instructions
            .iter()
            .enumerate()
            .map(|(index, instruction)| (instruction.rva, index))
            .collect::<BTreeMap<_, _>>();
        let dispatchers = parse_distributed_dispatchers(&instructions, &rva_indices);

        assert_eq!(dispatchers.len(), 1);
        assert_eq!(dispatchers[0].marker_rva, 0x100);
        assert_eq!(
            dispatchers[0]
                .states
                .iter()
                .map(|state| state.id)
                .collect::<Vec<_>>(),
            [0x1111, 0x2222, 0x3333]
        );
    }

    fn dispatch_entry(
        base: u32,
        id: u16,
        block_rva: u32,
        next_rva: u32,
    ) -> Vec<LogicalInstruction> {
        vec![
            logical(
                base,
                Mnemonic::Cmp,
                vec![
                    register(GpRegister::R9, 32),
                    LogicalOperand::Immediate(u64::from(id)),
                ],
                None,
                FlowControl::Next,
                true,
            ),
            logical(
                base + 1,
                Mnemonic::Jne,
                vec![],
                Some(next_rva),
                FlowControl::ConditionalBranch,
                false,
            ),
            logical(
                base + 2,
                Mnemonic::Pop,
                vec![register(GpRegister::R9, 64)],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                base + 3,
                Mnemonic::Popfq,
                vec![],
                None,
                FlowControl::Next,
                false,
            ),
            logical(
                base + 4,
                Mnemonic::Jmp,
                vec![],
                Some(block_rva),
                FlowControl::UnconditionalBranch,
                false,
            ),
        ]
    }

    fn make_contiguous(instructions: &mut [LogicalInstruction], first: usize, last: usize) {
        for index in first..last {
            instructions[index].end_rva = instructions[index + 1].rva;
        }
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
