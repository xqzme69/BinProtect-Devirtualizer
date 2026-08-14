use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use iced_x86::{Mnemonic, OpKind, Register};
use serde::Serialize;

use crate::error::{Error, Result};
use crate::handler::{OperationRecovery, VmOperation, recover_operations};
use crate::pe::{PeImage, RuntimeFunction};
use crate::x86::{DecodedInstruction, decode, decode_exact, decode_until};

const VM_REGISTER_COUNT: usize = 14;
const STACK_SLOT_SIZE: u32 = 8;
const ENTRY_PROBE_SIZE: usize = 256;
const MAX_EPILOGUE_INSTRUCTIONS: usize = VM_REGISTER_COUNT * 2 + 3;
const INITIAL_STACK_SIZE: u32 = (VM_REGISTER_COUNT as u32 + 3) * STACK_SLOT_SIZE;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GpRegister {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl GpRegister {
    pub(crate) fn from_iced(register: Register) -> Option<Self> {
        Some(match register.full_register() {
            Register::RAX => Self::Rax,
            Register::RCX => Self::Rcx,
            Register::RDX => Self::Rdx,
            Register::RBX => Self::Rbx,
            Register::RSI => Self::Rsi,
            Register::RDI => Self::Rdi,
            Register::R8 => Self::R8,
            Register::R9 => Self::R9,
            Register::R10 => Self::R10,
            Register::R11 => Self::R11,
            Register::R12 => Self::R12,
            Register::R13 => Self::R13,
            Register::R14 => Self::R14,
            Register::R15 => Self::R15,
            _ => return None,
        })
    }
}

impl fmt::Display for GpRegister {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", format!("{self:?}").to_lowercase())
    }
}

#[derive(Debug, Serialize)]
pub struct RegisterSlot {
    pub register: GpRegister,
    pub offset: u32,
}

#[derive(Debug, Serialize)]
pub struct VmSegment {
    pub entry_rva: u32,
    pub end_rva: u32,
    pub prologue_end_rva: u32,
    pub epilogue_rva: u32,
    pub unwind_info_rva: Option<u32>,
    pub call_sites: Vec<u32>,
    pub return_sites: Vec<u32>,
    pub evidence: Vec<&'static str>,
    pub register_slots: Vec<RegisterSlot>,
    pub flags_offset: u32,
    pub saved_rbp_offset: u32,
    pub return_address_offset: u32,
    pub initial_stack_size: u32,
    pub operations: Vec<VmOperation>,
    pub decode_diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Discovery {
    pub segments: Vec<VmSegment>,
    pub diagnostics: Vec<String>,
}

struct EntryMatch {
    consumed: usize,
    push_order: Vec<GpRegister>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DirectCallSite {
    call_rva: u32,
    return_rva: u32,
}

pub fn discover_segments(image: &PeImage<'_>) -> Result<Discovery> {
    let calls = direct_call_sites(image)?;
    let mut segments = BTreeMap::new();
    let mut diagnostics = Vec::new();

    for runtime_function in image.runtime_functions()? {
        match match_runtime_function(image, runtime_function, &calls) {
            Ok(Some(segment)) => {
                segments.insert(segment.entry_rva, segment);
            }
            Ok(None) => {}
            Err(error) => diagnostics.push(format!(
                "ignored runtime function {:#x}..{:#x}: {error}",
                runtime_function.begin_rva, runtime_function.end_rva
            )),
        }
    }

    for (&target_rva, call_sites) in &calls {
        if segments.contains_key(&target_rva) {
            continue;
        }

        if let Some(segment) = match_called_entry(image, target_rva, call_sites)? {
            segments.insert(segment.entry_rva, segment);
        }
    }

    Ok(Discovery {
        segments: segments.into_values().collect(),
        diagnostics,
    })
}

fn direct_call_sites(image: &PeImage<'_>) -> Result<BTreeMap<u32, Vec<DirectCallSite>>> {
    let mut calls = BTreeMap::<u32, Vec<DirectCallSite>>::new();
    let image_base = image.image_base();

    for section in image.executable_sections()? {
        for decoded in decode(section.bytes, image_base, section.rva) {
            let instruction = &decoded.instruction;

            if instruction.mnemonic() != Mnemonic::Call || instruction.op_count() != 1 {
                continue;
            }

            if !matches!(
                instruction.op0_kind(),
                OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                continue;
            }

            let target = instruction.near_branch_target();
            let Some(target_rva) = target.checked_sub(image_base) else {
                continue;
            };
            let Ok(target_rva) = u32::try_from(target_rva) else {
                continue;
            };

            calls.entry(target_rva).or_default().push(DirectCallSite {
                call_rva: decoded.rva,
                return_rva: decoded.end_rva(),
            });
        }
    }

    Ok(calls)
}

fn match_runtime_function(
    image: &PeImage<'_>,
    runtime_function: RuntimeFunction,
    calls: &BTreeMap<u32, Vec<DirectCallSite>>,
) -> Result<Option<VmSegment>> {
    if runtime_function.end_rva <= runtime_function.begin_rva {
        return Err(Error::Malformed(format!(
            "runtime function {:#x} has an invalid end RVA {:#x}",
            runtime_function.begin_rva, runtime_function.end_rva
        )));
    }

    let size = (runtime_function.end_rva - runtime_function.begin_rva) as usize;
    let bytes = image.bytes_at(runtime_function.begin_rva, size)?;
    let instructions = decode_exact(bytes, image.image_base(), runtime_function.begin_rva)?;
    let Some(entry) = match_entry(&instructions) else {
        return Ok(None);
    };
    let Some(epilogue_index) = find_terminal_epilogue(&instructions, &entry.push_order) else {
        return Ok(None);
    };

    let call_sites = calls
        .get(&runtime_function.begin_rva)
        .cloned()
        .unwrap_or_default();
    let mut evidence = vec!["runtime_function"];

    if !call_sites.is_empty() {
        evidence.push("direct_call");
    }

    Ok(Some(build_segment(
        &instructions,
        entry,
        epilogue_index,
        runtime_function.end_rva,
        Some(runtime_function.unwind_info_rva),
        call_sites,
        evidence,
    )))
}

fn match_called_entry(
    image: &PeImage<'_>,
    entry_rva: u32,
    call_sites: &[DirectCallSite],
) -> Result<Option<VmSegment>> {
    let Some(bytes) = image.bytes_from_rva(entry_rva) else {
        return Ok(None);
    };
    let probe = &bytes[..bytes.len().min(ENTRY_PROBE_SIZE)];
    let probe_instructions = decode(probe, image.image_base(), entry_rva);

    let Some(entry) = match_entry(&probe_instructions) else {
        return Ok(None);
    };
    let instructions = decode_until(bytes, image.image_base(), entry_rva, |instructions| {
        ends_with_epilogue(instructions, &entry.push_order)
    });
    let Some(epilogue_index) = find_terminal_epilogue(&instructions, &entry.push_order) else {
        return Ok(None);
    };
    let Some(last) = instructions.last() else {
        return Ok(None);
    };
    let end_rva = last.end_rva();

    Ok(Some(build_segment(
        &instructions,
        entry,
        epilogue_index,
        end_rva,
        None,
        call_sites.to_vec(),
        vec!["direct_call", "entry_exit_contract"],
    )))
}

fn build_segment(
    instructions: &[DecodedInstruction],
    entry: EntryMatch,
    epilogue_index: usize,
    end_rva: u32,
    unwind_info_rva: Option<u32>,
    mut calls: Vec<DirectCallSite>,
    evidence: Vec<&'static str>,
) -> VmSegment {
    calls.sort_unstable();
    calls.dedup();
    let call_sites = calls.iter().map(|call| call.call_rva).collect();
    let return_sites = calls.iter().map(|call| call.return_rva).collect();
    let register_slots: Vec<_> = entry
        .push_order
        .iter()
        .rev()
        .enumerate()
        .map(|(index, &register)| RegisterSlot {
            register,
            offset: index as u32 * STACK_SLOT_SIZE,
        })
        .collect();
    let register_map = register_slots
        .iter()
        .map(|slot| (slot.offset, slot.register))
        .collect();
    let OperationRecovery {
        operations,
        diagnostics: decode_diagnostics,
    } = recover_operations(instructions, entry.consumed, epilogue_index, &register_map);

    VmSegment {
        entry_rva: instructions[0].rva,
        end_rva,
        prologue_end_rva: instructions[entry.consumed - 1].end_rva(),
        epilogue_rva: instructions[epilogue_index].rva,
        unwind_info_rva,
        call_sites,
        return_sites,
        evidence,
        register_slots,
        flags_offset: VM_REGISTER_COUNT as u32 * STACK_SLOT_SIZE,
        saved_rbp_offset: (VM_REGISTER_COUNT as u32 + 1) * STACK_SLOT_SIZE,
        return_address_offset: (VM_REGISTER_COUNT as u32 + 2) * STACK_SLOT_SIZE,
        initial_stack_size: INITIAL_STACK_SIZE,
        operations,
        decode_diagnostics,
    }
}

fn match_entry(instructions: &[DecodedInstruction]) -> Option<EntryMatch> {
    let mut index = 0;

    if !is_push_register(instructions.get(index)?, Register::RBP) {
        return None;
    }
    index += 1;

    if instructions.get(index)?.instruction.mnemonic() != Mnemonic::Pushfq {
        return None;
    }
    index += 1;

    let mut push_order = Vec::with_capacity(VM_REGISTER_COUNT);
    let mut unique_registers = BTreeSet::new();

    for _ in 0..VM_REGISTER_COUNT {
        let (register, consumed) = match_saved_register(&instructions[index..])?;

        if !unique_registers.insert(register) {
            return None;
        }

        push_order.push(register);
        index += consumed;
    }

    if unique_registers.len() != VM_REGISTER_COUNT || !is_lea_rbp_rsp(instructions.get(index)?) {
        return None;
    }

    Some(EntryMatch {
        consumed: index + 1,
        push_order,
    })
}

fn match_saved_register(instructions: &[DecodedInstruction]) -> Option<(GpRegister, usize)> {
    let first = instructions.first()?;

    if first.instruction.mnemonic() == Mnemonic::Push && first.instruction.op_count() == 1 {
        let register = GpRegister::from_iced(first.instruction.op0_register())?;
        return Some((register, 1));
    }

    let second = instructions.get(1)?;

    if is_stack_adjust(first, Mnemonic::Sub) && is_mov_rsp_store(second) {
        return Some((GpRegister::from_iced(second.instruction.op1_register())?, 2));
    }

    None
}

fn find_terminal_epilogue(
    instructions: &[DecodedInstruction],
    push_order: &[GpRegister],
) -> Option<usize> {
    (0..instructions.len()).find(|&index| {
        match_epilogue(&instructions[index..], push_order)
            .is_some_and(|size| index + size == instructions.len())
    })
}

fn ends_with_epilogue(instructions: &[DecodedInstruction], push_order: &[GpRegister]) -> bool {
    let start = instructions.len().saturating_sub(MAX_EPILOGUE_INSTRUCTIONS);

    (start..instructions.len()).any(|index| {
        match_epilogue(&instructions[index..], push_order)
            .is_some_and(|size| index + size == instructions.len())
    })
}

fn match_epilogue(instructions: &[DecodedInstruction], push_order: &[GpRegister]) -> Option<usize> {
    let mut index = 0;

    for &expected in push_order.iter().rev() {
        let consumed = match_restored_register(&instructions[index..], expected)?;
        index += consumed;
    }

    if instructions.get(index)?.instruction.mnemonic() != Mnemonic::Popfq {
        return None;
    }
    index += 1;

    if !is_pop_register(instructions.get(index)?, Register::RBP) {
        return None;
    }
    index += 1;

    if instructions.get(index)?.instruction.mnemonic() != Mnemonic::Ret {
        return None;
    }

    Some(index + 1)
}

fn match_restored_register(
    instructions: &[DecodedInstruction],
    expected: GpRegister,
) -> Option<usize> {
    let first = instructions.first()?;

    if first.instruction.mnemonic() == Mnemonic::Pop
        && GpRegister::from_iced(first.instruction.op0_register()) == Some(expected)
    {
        return Some(1);
    }

    let second = instructions.get(1)?;

    if is_mov_rsp_load(first)
        && GpRegister::from_iced(first.instruction.op0_register()) == Some(expected)
        && is_stack_adjust(second, Mnemonic::Add)
    {
        return Some(2);
    }

    None
}

fn is_push_register(instruction: &DecodedInstruction, register: Register) -> bool {
    instruction.instruction.mnemonic() == Mnemonic::Push
        && instruction.instruction.op_count() == 1
        && instruction.instruction.op0_kind() == OpKind::Register
        && instruction.instruction.op0_register() == register
}

fn is_pop_register(instruction: &DecodedInstruction, register: Register) -> bool {
    instruction.instruction.mnemonic() == Mnemonic::Pop
        && instruction.instruction.op_count() == 1
        && instruction.instruction.op0_kind() == OpKind::Register
        && instruction.instruction.op0_register() == register
}

fn is_stack_adjust(instruction: &DecodedInstruction, mnemonic: Mnemonic) -> bool {
    instruction.instruction.mnemonic() == mnemonic
        && instruction.instruction.op_count() == 2
        && instruction.instruction.op0_kind() == OpKind::Register
        && instruction.instruction.op0_register() == Register::RSP
        && instruction.instruction.try_immediate(1).ok() == Some(STACK_SLOT_SIZE as u64)
}

fn is_mov_rsp_store(instruction: &DecodedInstruction) -> bool {
    instruction.instruction.mnemonic() == Mnemonic::Mov
        && instruction.instruction.op_count() == 2
        && instruction.instruction.op0_kind() == OpKind::Memory
        && instruction.instruction.op1_kind() == OpKind::Register
        && instruction.instruction.memory_base() == Register::RSP
        && instruction.instruction.memory_index() == Register::None
        && instruction.instruction.memory_displacement64() == 0
        && GpRegister::from_iced(instruction.instruction.op1_register()).is_some()
}

fn is_mov_rsp_load(instruction: &DecodedInstruction) -> bool {
    instruction.instruction.mnemonic() == Mnemonic::Mov
        && instruction.instruction.op_count() == 2
        && instruction.instruction.op0_kind() == OpKind::Register
        && instruction.instruction.op1_kind() == OpKind::Memory
        && instruction.instruction.memory_base() == Register::RSP
        && instruction.instruction.memory_index() == Register::None
        && instruction.instruction.memory_displacement64() == 0
        && GpRegister::from_iced(instruction.instruction.op0_register()).is_some()
}

fn is_lea_rbp_rsp(instruction: &DecodedInstruction) -> bool {
    instruction.instruction.mnemonic() == Mnemonic::Lea
        && instruction.instruction.op_count() == 2
        && instruction.instruction.op0_register() == Register::RBP
        && instruction.instruction.op1_kind() == OpKind::Memory
        && instruction.instruction.memory_base() == Register::RSP
        && instruction.instruction.memory_index() == Register::None
        && instruction.instruction.memory_displacement64() == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_bytes(register: GpRegister) -> &'static [u8] {
        match register {
            GpRegister::Rax => &[0x50],
            GpRegister::Rcx => &[0x51],
            GpRegister::Rdx => &[0x52],
            GpRegister::Rbx => &[0x53],
            GpRegister::Rsi => &[0x56],
            GpRegister::Rdi => &[0x57],
            GpRegister::R8 => &[0x41, 0x50],
            GpRegister::R9 => &[0x41, 0x51],
            GpRegister::R10 => &[0x41, 0x52],
            GpRegister::R11 => &[0x41, 0x53],
            GpRegister::R12 => &[0x41, 0x54],
            GpRegister::R13 => &[0x41, 0x55],
            GpRegister::R14 => &[0x41, 0x56],
            GpRegister::R15 => &[0x41, 0x57],
        }
    }

    fn pop_bytes(register: GpRegister) -> &'static [u8] {
        match register {
            GpRegister::Rax => &[0x58],
            GpRegister::Rcx => &[0x59],
            GpRegister::Rdx => &[0x5A],
            GpRegister::Rbx => &[0x5B],
            GpRegister::Rsi => &[0x5E],
            GpRegister::Rdi => &[0x5F],
            GpRegister::R8 => &[0x41, 0x58],
            GpRegister::R9 => &[0x41, 0x59],
            GpRegister::R10 => &[0x41, 0x5A],
            GpRegister::R11 => &[0x41, 0x5B],
            GpRegister::R12 => &[0x41, 0x5C],
            GpRegister::R13 => &[0x41, 0x5D],
            GpRegister::R14 => &[0x41, 0x5E],
            GpRegister::R15 => &[0x41, 0x5F],
        }
    }

    fn register_order() -> Vec<GpRegister> {
        vec![
            GpRegister::Rsi,
            GpRegister::Rcx,
            GpRegister::Rdx,
            GpRegister::R10,
            GpRegister::R9,
            GpRegister::R11,
            GpRegister::R13,
            GpRegister::R15,
            GpRegister::R14,
            GpRegister::R8,
            GpRegister::Rax,
            GpRegister::R12,
            GpRegister::Rdi,
            GpRegister::Rbx,
        ]
    }

    fn decode_test(bytes: &[u8]) -> Vec<DecodedInstruction> {
        decode(bytes, 0x140000000, 0x1000)
    }

    #[test]
    fn matches_push_pop_entry_contract() {
        let order = register_order();
        let mut bytes = vec![0x55, 0x9C];

        for &register in &order {
            bytes.extend_from_slice(push_bytes(register));
        }
        bytes.extend_from_slice(&[0x48, 0x8D, 0x2C, 0x24]);
        for &register in order.iter().rev() {
            bytes.extend_from_slice(pop_bytes(register));
        }
        bytes.extend_from_slice(&[0x9D, 0x5D, 0xC3]);

        let instructions = decode_test(&bytes);
        let entry = match_entry(&instructions).expect("valid entry");
        let epilogue =
            find_terminal_epilogue(&instructions, &entry.push_order).expect("valid epilogue");

        assert_eq!(entry.push_order, order);
        assert_eq!(instructions[epilogue].instruction.mnemonic(), Mnemonic::Pop);
    }

    #[test]
    fn matches_expanded_save_restore_form() {
        let order = register_order();
        let mut bytes = vec![0x55, 0x9C, 0x48, 0x83, 0xEC, 0x08, 0x48, 0x89, 0x34, 0x24];

        for &register in &order[1..] {
            bytes.extend_from_slice(push_bytes(register));
        }
        bytes.extend_from_slice(&[0x48, 0x8D, 0x2C, 0x24]);
        for &register in order.iter().rev().take(order.len() - 1) {
            bytes.extend_from_slice(pop_bytes(register));
        }
        bytes.extend_from_slice(&[
            0x48, 0x8B, 0x34, 0x24, 0x48, 0x83, 0xC4, 0x08, 0x9D, 0x5D, 0xC3,
        ]);

        let instructions = decode_test(&bytes);
        let entry = match_entry(&instructions).expect("valid expanded entry");

        assert_eq!(entry.push_order, order);
        assert!(find_terminal_epilogue(&instructions, &entry.push_order).is_some());
    }

    #[test]
    fn rejects_duplicate_saved_register() {
        let order = register_order();
        let mut bytes = vec![0x55, 0x9C];

        for &register in &order[..order.len() - 1] {
            bytes.extend_from_slice(push_bytes(register));
        }
        bytes.extend_from_slice(push_bytes(order[0]));
        bytes.extend_from_slice(&[0x48, 0x8D, 0x2C, 0x24]);

        assert!(match_entry(&decode_test(&bytes)).is_none());
    }
}
