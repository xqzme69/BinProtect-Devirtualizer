use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;

use crate::error::Result;
use crate::native::instruction_slices;
use crate::pe::PeImage;
use crate::vm::{GpRegister, VmSegment};
use crate::x86::{DecodedInstruction, decode};

#[derive(Debug, Serialize)]
pub struct OpaqueAnalysis {
    pub predicates: Vec<OpaquePredicate>,
}

#[derive(Debug, Serialize)]
pub struct OpaquePredicate {
    pub start_rva: u32,
    pub end_rva: u32,
    pub power: u32,
    pub registers: OpaqueRegisters,
    pub zf_toggles: u32,
    pub branch_rva: u32,
    pub branch_target_rva: u32,
    pub fallthrough_rva: u32,
    pub expected_live_rva: u32,
    pub expected_dead_rva: u32,
    pub proof: OpaqueProof,
}

#[derive(Debug, Serialize)]
pub struct OpaqueRegisters {
    pub x: GpRegister,
    pub y: GpRegister,
    pub z: GpRegister,
    pub holder: GpRegister,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpaqueProof {
    SourceAssumedFermatInequality,
}

pub fn recover_opaque(image: &PeImage<'_>, vm_segments: &[VmSegment]) -> Result<OpaqueAnalysis> {
    let mut predicates = Vec::new();

    for section in image.executable_sections()? {
        let instructions = decode(section.bytes, image.image_base(), section.rva);
        let rva_mnemonics = instructions
            .iter()
            .map(|decoded| (decoded.rva, decoded.instruction.mnemonic()))
            .collect::<BTreeMap<_, _>>();
        for instructions in instruction_slices(&instructions, vm_segments) {
            let mut index = 0;

            while index < instructions.len() {
                if let Some((predicate, next)) =
                    parse_predicate(instructions, &rva_mnemonics, index)
                {
                    predicates.push(predicate);
                    index = next;
                } else {
                    index += 1;
                }
            }
        }
    }

    Ok(OpaqueAnalysis { predicates })
}

pub fn render_text(analysis: &OpaqueAnalysis) -> String {
    let mut output = String::new();

    for predicate in &analysis.predicates {
        output.push_str(&format!(
            "{:#010x}..{:#010x}  power={} toggles={}  live={:#x} dead={:#x}  source_assumed\n",
            predicate.start_rva,
            predicate.end_rva,
            predicate.power,
            predicate.zf_toggles,
            predicate.expected_live_rva,
            predicate.expected_dead_rva
        ));
    }

    output
}

fn parse_predicate(
    instructions: &[DecodedInstruction],
    rva_mnemonics: &BTreeMap<u32, Mnemonic>,
    start: usize,
) -> Option<(OpaquePredicate, usize)> {
    let first = instructions.get(start)?;

    if first.instruction.mnemonic() != Mnemonic::Pushfq {
        return None;
    }

    let pushed = (1..=4)
        .map(|offset| push_register(&instructions.get(start + offset)?.instruction))
        .collect::<Option<Vec<_>>>()?;

    if pushed.iter().copied().collect::<BTreeSet<_>>().len() != pushed.len() {
        return None;
    }

    let [x, y, z, holder] = pushed.as_slice() else {
        return None;
    };

    if !match_lea_base(&instructions.get(start + 5)?.instruction, *x, Register::RSP)
        || !match_lea_base(&instructions.get(start + 6)?.instruction, *y, Register::RIP)
        || !match_register_immediate(
            &instructions.get(start + 7)?.instruction,
            Mnemonic::Sub,
            *z,
            |immediate| u16::try_from(immediate).is_ok(),
        )
    {
        return None;
    }

    let mut cursor = start + 8;
    let mut multiplication_count = None;

    for variable in [*x, *y, *z] {
        if !match_register_register(
            &instructions.get(cursor)?.instruction,
            Mnemonic::Mov,
            *holder,
            variable,
        ) {
            return None;
        }
        cursor += 1;

        let begin = cursor;

        while instructions.get(cursor).is_some_and(|decoded| {
            match_register_register(&decoded.instruction, Mnemonic::Imul, variable, *holder)
        }) {
            cursor += 1;
        }

        let count = cursor - begin;

        if !(2..=6).contains(&count)
            || multiplication_count.is_some_and(|expected| expected != count)
        {
            return None;
        }

        multiplication_count = Some(count);
    }

    if !match_register_register(
        &instructions.get(cursor)?.instruction,
        Mnemonic::Add,
        *x,
        *y,
    ) || !match_register_register(
        &instructions.get(cursor + 1)?.instruction,
        Mnemonic::Cmp,
        *z,
        *x,
    ) || instructions.get(cursor + 2)?.instruction.mnemonic() != Mnemonic::Pushfq
        || !match_stack_load(&instructions.get(cursor + 3)?.instruction, *holder)
    {
        return None;
    }
    cursor += 4;

    let mut zf_toggles = 0;

    while instructions.get(cursor).is_some_and(|decoded| {
        match_register_immediate(&decoded.instruction, Mnemonic::Xor, *holder, |immediate| {
            immediate == 1 << 6
        })
    }) {
        zf_toggles += 1;
        cursor += 1;
    }

    if !(1..=2).contains(&zf_toggles)
        || !match_stack_store(&instructions.get(cursor)?.instruction, *holder)
        || instructions.get(cursor + 1)?.instruction.mnemonic() != Mnemonic::Popfq
    {
        return None;
    }
    cursor += 2;

    for register in pushed.iter().rev() {
        if pop_register(&instructions.get(cursor)?.instruction) != Some(*register) {
            return None;
        }
        cursor += 1;
    }

    let branch = instructions.get(cursor)?;

    if branch.instruction.mnemonic() != Mnemonic::Je {
        return None;
    }

    let branch_target_rva = direct_target(branch)?;
    let fallthrough_rva = branch.end_rva();

    if rva_mnemonics.get(&branch_target_rva) != Some(&Mnemonic::Popfq)
        || rva_mnemonics.get(&fallthrough_rva) != Some(&Mnemonic::Popfq)
    {
        return None;
    }

    let (expected_live_rva, expected_dead_rva) = if zf_toggles == 1 {
        (branch_target_rva, fallthrough_rva)
    } else {
        (fallthrough_rva, branch_target_rva)
    };

    Some((
        OpaquePredicate {
            start_rva: first.rva,
            end_rva: branch.end_rva(),
            power: multiplication_count? as u32 + 1,
            registers: OpaqueRegisters {
                x: *x,
                y: *y,
                z: *z,
                holder: *holder,
            },
            zf_toggles,
            branch_rva: branch.rva,
            branch_target_rva,
            fallthrough_rva,
            expected_live_rva,
            expected_dead_rva,
            proof: OpaqueProof::SourceAssumedFermatInequality,
        },
        cursor + 1,
    ))
}

fn push_register(instruction: &Instruction) -> Option<GpRegister> {
    if instruction.mnemonic() == Mnemonic::Push
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().size() == 8
    {
        GpRegister::from_iced(instruction.op0_register())
    } else {
        None
    }
}

fn pop_register(instruction: &Instruction) -> Option<GpRegister> {
    if instruction.mnemonic() == Mnemonic::Pop
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().size() == 8
    {
        GpRegister::from_iced(instruction.op0_register())
    } else {
        None
    }
}

fn match_lea_base(instruction: &Instruction, destination: GpRegister, base: Register) -> bool {
    instruction.mnemonic() == Mnemonic::Lea
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && GpRegister::from_iced(instruction.op0_register()) == Some(destination)
        && instruction.op1_kind() == OpKind::Memory
        && instruction.memory_base() == base
        && instruction.memory_index() == Register::None
}

fn match_register_register(
    instruction: &Instruction,
    mnemonic: Mnemonic,
    destination: GpRegister,
    source: GpRegister,
) -> bool {
    instruction.mnemonic() == mnemonic
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && GpRegister::from_iced(instruction.op0_register()) == Some(destination)
        && GpRegister::from_iced(instruction.op1_register()) == Some(source)
        && instruction.op0_register().size() == 8
        && instruction.op1_register().size() == 8
}

fn match_register_immediate(
    instruction: &Instruction,
    mnemonic: Mnemonic,
    destination: GpRegister,
    immediate_matches: impl FnOnce(u64) -> bool,
) -> bool {
    instruction.mnemonic() == mnemonic
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && GpRegister::from_iced(instruction.op0_register()) == Some(destination)
        && instruction.op0_register().size() == 8
        && instruction.try_immediate(1).is_ok_and(immediate_matches)
}

fn match_stack_load(instruction: &Instruction, destination: GpRegister) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && GpRegister::from_iced(instruction.op0_register()) == Some(destination)
        && instruction.op1_kind() == OpKind::Memory
        && stack_memory(instruction)
}

fn match_stack_store(instruction: &Instruction, source: GpRegister) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Memory
        && instruction.op1_kind() == OpKind::Register
        && GpRegister::from_iced(instruction.op1_register()) == Some(source)
        && stack_memory(instruction)
}

fn stack_memory(instruction: &Instruction) -> bool {
    instruction.memory_base() == Register::RSP
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement64() == 0
        && instruction.memory_size().size() == 8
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
    fn matches_complete_fermat_emitter_frame() {
        let bytes = [
            0x9c, // pushfq
            0x41, 0x50, // push r8
            0x41, 0x51, // push r9
            0x41, 0x52, // push r10
            0x41, 0x53, // push r11
            0x4c, 0x8d, 0x84, 0x24, 0x34, 0x12, 0x00, 0x00, // lea r8, [rsp+1234h]
            0x4c, 0x8d, 0x0d, 0x20, 0x00, 0x00, 0x00, // lea r9, [rip+20h]
            0x49, 0x81, 0xea, 0x34, 0x12, 0x00, 0x00, // sub r10, 1234h
            0x4d, 0x89, 0xc3, // mov r11, r8
            0x4d, 0x0f, 0xaf, 0xc3, // imul r8, r11
            0x4d, 0x0f, 0xaf, 0xc3, // imul r8, r11
            0x4d, 0x89, 0xcb, // mov r11, r9
            0x4d, 0x0f, 0xaf, 0xcb, // imul r9, r11
            0x4d, 0x0f, 0xaf, 0xcb, // imul r9, r11
            0x4d, 0x89, 0xd3, // mov r11, r10
            0x4d, 0x0f, 0xaf, 0xd3, // imul r10, r11
            0x4d, 0x0f, 0xaf, 0xd3, // imul r10, r11
            0x4d, 0x01, 0xc8, // add r8, r9
            0x4d, 0x39, 0xc2, // cmp r10, r8
            0x9c, // pushfq
            0x4c, 0x8b, 0x1c, 0x24, // mov r11, [rsp]
            0x49, 0x83, 0xf3, 0x40, // xor r11, 40h
            0x49, 0x83, 0xf3, 0x40, // xor r11, 40h
            0x4c, 0x89, 0x1c, 0x24, // mov [rsp], r11
            0x9d, // popfq
            0x41, 0x5b, // pop r11
            0x41, 0x5a, // pop r10
            0x41, 0x59, // pop r9
            0x41, 0x58, // pop r8
            0x74, 0x01, // je second popfq
            0x9d, // live fallthrough
            0x9d, // dead target
        ];
        let instructions = decode(&bytes, 0x140000000, 0x1000);
        let rva_mnemonics = instructions
            .iter()
            .map(|decoded| (decoded.rva, decoded.instruction.mnemonic()))
            .collect();
        let (predicate, next) =
            parse_predicate(&instructions, &rva_mnemonics, 0).expect("valid opaque frame");

        assert_eq!(predicate.power, 3);
        assert_eq!(predicate.zf_toggles, 2);
        assert_eq!(predicate.registers.x, GpRegister::R8);
        assert_eq!(predicate.registers.holder, GpRegister::R11);
        assert_eq!(predicate.expected_live_rva, predicate.fallthrough_rva);
        assert_eq!(next + 2, instructions.len());
    }
}
