use iced_x86::{Mnemonic, Register};
use serde::Serialize;

use crate::error::Result;
use crate::mba::{
    Operand, SemanticInstruction, format_address, format_operand, mnemonic_name, simplified_chunks,
};
use crate::pe::PeImage;
use crate::vm::VmSegment;

#[derive(Debug, Serialize)]
pub struct LinearAnalysis {
    pub recoveries: Vec<LinearRecovery>,
}

#[derive(Debug, Serialize)]
pub struct LinearRecovery {
    pub start_rva: u32,
    pub end_rva: u32,
    pub kind: LinearKind,
    pub mba_passes: usize,
    pub mnemonic: String,
    pub operands: Vec<String>,
    pub lifted: String,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinearKind {
    Immediate,
    Memory,
}

pub fn recover_linear(image: &PeImage<'_>, vm_segments: &[VmSegment]) -> Result<LinearAnalysis> {
    let mut recoveries = Vec::new();

    for chunk in simplified_chunks(image, vm_segments)? {
        let mut index = 0;

        while index < chunk.len() {
            if let Some((recovery, next)) = parse_linear(&chunk, index) {
                recoveries.push(recovery);
                index = next;
            } else {
                index += 1;
            }
        }
    }

    Ok(LinearAnalysis { recoveries })
}

pub fn render_text(analysis: &LinearAnalysis) -> String {
    let mut output = String::new();

    for recovery in &analysis.recoveries {
        output.push_str(&format!(
            "{:#010x}..{:#010x}  {:?}  mba_passes={}  {}\n",
            recovery.start_rva,
            recovery.end_rva,
            recovery.kind,
            recovery.mba_passes,
            recovery.lifted
        ));
    }

    output
}

fn parse_linear(
    instructions: &[SemanticInstruction],
    start: usize,
) -> Option<(LinearRecovery, usize)> {
    parse_immediate(instructions, start).or_else(|| parse_memory(instructions, start))
}

fn parse_immediate(
    instructions: &[SemanticInstruction],
    start: usize,
) -> Option<(LinearRecovery, usize)> {
    let sequence = instructions.get(start..start + 9)?;
    let saved = pushed_register(&sequence[0])?;

    if !is_flags(&sequence[1], Mnemonic::Pushfq)
        || !is_flags(&sequence[4], Mnemonic::Popfq)
        || pushed_register(&sequence[5])? != saved
        || popped_register(&sequence[7])? != saved
        || popped_register(&sequence[8])? != saved
    {
        return None;
    }

    let (work, first) = register_immediate(&sequence[2], Mnemonic::Mov)?;
    let (sub_work, second) = register_immediate(&sequence[3], Mnemonic::Sub)?;

    if work != sub_work || work.full_register() != saved {
        return None;
    }

    let width = work.size() * 8;
    let immediate = truncate(first.wrapping_sub(second), width);
    let mut target = sequence[6].clone();
    let replaced =
        replace_register_operand(&mut target.operands, work, Operand::Immediate(immediate));

    if replaced != 1 {
        return None;
    }

    Some((
        make_recovery(sequence, LinearKind::Immediate, target),
        start + sequence.len(),
    ))
}

fn parse_memory(
    instructions: &[SemanticInstruction],
    start: usize,
) -> Option<(LinearRecovery, usize)> {
    parse_memory_with_base(instructions, start)
        .or_else(|| parse_memory_without_base(instructions, start))
}

fn parse_memory_with_base(
    instructions: &[SemanticInstruction],
    start: usize,
) -> Option<(LinearRecovery, usize)> {
    let sequence = instructions.get(start..start + 10)?;
    let saved = pushed_register(&sequence[0])?;

    if !is_flags(&sequence[1], Mnemonic::Pushfq)
        || !is_flags(&sequence[5], Mnemonic::Popfq)
        || pushed_register(&sequence[6])? != saved
        || popped_register(&sequence[8])? != saved
        || popped_register(&sequence[9])? != saved
    {
        return None;
    }

    let (work, base) = register_register(&sequence[2], Mnemonic::Mov)?;
    let (add_work, first) = register_immediate(&sequence[3], Mnemonic::Add)?;
    let (sub_work, second) = register_immediate(&sequence[4], Mnemonic::Sub)?;

    if work.full_register() != saved
        || work != add_work
        || work != sub_work
        || base.full_register() == saved
    {
        return None;
    }

    recover_memory_target(sequence, work, Some(base), first, second)
        .map(|recovery| (recovery, start + sequence.len()))
}

fn parse_memory_without_base(
    instructions: &[SemanticInstruction],
    start: usize,
) -> Option<(LinearRecovery, usize)> {
    let sequence = instructions.get(start..start + 9)?;
    let saved = pushed_register(&sequence[0])?;

    if !is_flags(&sequence[1], Mnemonic::Pushfq)
        || !is_flags(&sequence[4], Mnemonic::Popfq)
        || pushed_register(&sequence[5])? != saved
        || popped_register(&sequence[7])? != saved
        || popped_register(&sequence[8])? != saved
    {
        return None;
    }

    let (work, first) = register_immediate(&sequence[2], Mnemonic::Mov)?;
    let (sub_work, second) = register_immediate(&sequence[3], Mnemonic::Sub)?;

    if work.full_register() != saved || work != sub_work {
        return None;
    }

    recover_memory_target(sequence, work, None, first, second)
        .map(|recovery| (recovery, start + sequence.len()))
}

fn recover_memory_target(
    sequence: &[SemanticInstruction],
    work: Register,
    base: Option<Register>,
    first: u64,
    second: u64,
) -> Option<LinearRecovery> {
    let target_index = sequence.len() - 3;
    let mut target = sequence[target_index].clone();
    let mut displacement = i64::from(first.wrapping_sub(second) as u32 as i32);

    if base.is_some_and(|register| register.full_register() == Register::RSP) {
        displacement -= 16;
    }

    let mut replaced = 0;

    for operand in &mut target.operands {
        let Operand::Memory {
            base: memory_base,
            displacement: memory_displacement,
            ..
        } = operand
        else {
            continue;
        };

        if memory_base.full_register() == work.full_register() && *memory_displacement == 0 {
            *memory_base = base.unwrap_or(Register::None);
            *memory_displacement = displacement;
            replaced += 1;
        } else if memory_base.full_register() == Register::RSP {
            *memory_displacement -= 16;
        }
    }

    (replaced == 1).then(|| make_recovery(sequence, LinearKind::Memory, target))
}

fn make_recovery(
    sequence: &[SemanticInstruction],
    kind: LinearKind,
    target: SemanticInstruction,
) -> LinearRecovery {
    let mnemonic = mnemonic_name(target.mnemonic);
    let operands = target
        .operands
        .iter()
        .map(|operand| format_target_operand(target.mnemonic, operand))
        .collect::<Vec<_>>();
    let lifted = if operands.is_empty() {
        mnemonic.clone()
    } else {
        format!("{mnemonic} {}", operands.join(", "))
    };

    LinearRecovery {
        start_rva: sequence[0].start_rva,
        end_rva: sequence.last().expect("non-empty linear sequence").end_rva,
        kind,
        mba_passes: sequence
            .iter()
            .map(|instruction| instruction.passes)
            .max()
            .unwrap_or(0),
        mnemonic,
        operands,
        lifted,
    }
}

fn format_target_operand(mnemonic: Mnemonic, operand: &Operand) -> String {
    if mnemonic == Mnemonic::Lea
        && let Operand::Memory {
            base,
            index,
            scale,
            displacement,
            ..
        } = operand
    {
        return format_address(*base, *index, *scale, *displacement);
    }

    format_operand(operand)
}

fn pushed_register(instruction: &SemanticInstruction) -> Option<Register> {
    unary_register(instruction, Mnemonic::Push).map(Register::full_register)
}

fn popped_register(instruction: &SemanticInstruction) -> Option<Register> {
    unary_register(instruction, Mnemonic::Pop).map(Register::full_register)
}

fn unary_register(instruction: &SemanticInstruction, mnemonic: Mnemonic) -> Option<Register> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (found, [Operand::Register(register)]) if found == mnemonic => Some(*register),
        _ => None,
    }
}

fn is_flags(instruction: &SemanticInstruction, mnemonic: Mnemonic) -> bool {
    instruction.mnemonic == mnemonic && instruction.operands.is_empty()
}

fn register_immediate(
    instruction: &SemanticInstruction,
    mnemonic: Mnemonic,
) -> Option<(Register, u64)> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (found, [Operand::Register(register), Operand::Immediate(immediate)])
            if found == mnemonic =>
        {
            Some((*register, *immediate))
        }
        _ => None,
    }
}

fn register_register(
    instruction: &SemanticInstruction,
    mnemonic: Mnemonic,
) -> Option<(Register, Register)> {
    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (found, [Operand::Register(destination), Operand::Register(source)])
            if found == mnemonic =>
        {
            Some((*destination, *source))
        }
        _ => None,
    }
}

fn replace_register_operand(
    operands: &mut [Operand],
    register: Register,
    replacement: Operand,
) -> usize {
    let mut replaced = 0;

    for operand in operands {
        if *operand == Operand::Register(register) {
            *operand = replacement.clone();
            replaced += 1;
        }
    }

    replaced
}

fn truncate(value: u64, width: usize) -> u64 {
    if width >= 64 {
        value
    } else {
        value & ((1_u64 << width) - 1)
    }
}

#[cfg(test)]
mod tests {
    use iced_x86::MemorySize;

    use super::*;

    #[test]
    fn recovers_immediate_substitution() {
        let sequence = vec![
            instruction(Mnemonic::Push, vec![reg(Register::R10)]),
            instruction(Mnemonic::Pushfq, vec![]),
            instruction(
                Mnemonic::Mov,
                vec![reg(Register::R10D), Operand::Immediate(0x1234_7777)],
            ),
            instruction(
                Mnemonic::Sub,
                vec![reg(Register::R10D), Operand::Immediate(0x7777)],
            ),
            instruction(Mnemonic::Popfq, vec![]),
            instruction(Mnemonic::Push, vec![reg(Register::R10)]),
            instruction(Mnemonic::Xor, vec![reg(Register::EAX), reg(Register::R10D)]),
            instruction(Mnemonic::Pop, vec![reg(Register::R10)]),
            instruction(Mnemonic::Pop, vec![reg(Register::R10)]),
        ];

        let (recovery, next) = parse_linear(&sequence, 0).expect("valid immediate stub");

        assert_eq!(next, sequence.len());
        assert_eq!(recovery.lifted, "xor eax, 0x12340000");
    }

    #[test]
    fn recovers_memory_substitution_and_rsp_adjustment() {
        let sequence = vec![
            instruction(Mnemonic::Push, vec![reg(Register::R10)]),
            instruction(Mnemonic::Pushfq, vec![]),
            instruction(Mnemonic::Mov, vec![reg(Register::R10), reg(Register::RCX)]),
            instruction(
                Mnemonic::Add,
                vec![reg(Register::R10), Operand::Immediate(0x4455_6688)],
            ),
            instruction(
                Mnemonic::Sub,
                vec![reg(Register::R10), Operand::Immediate(0x4455_6678)],
            ),
            instruction(Mnemonic::Popfq, vec![]),
            instruction(Mnemonic::Push, vec![reg(Register::R10)]),
            instruction(
                Mnemonic::Mov,
                vec![
                    reg(Register::RAX),
                    Operand::Memory {
                        size: MemorySize::UInt64,
                        base: Register::R10,
                        index: Register::RDX,
                        scale: 4,
                        displacement: 0,
                    },
                ],
            ),
            instruction(Mnemonic::Pop, vec![reg(Register::R10)]),
            instruction(Mnemonic::Pop, vec![reg(Register::R10)]),
        ];

        let (recovery, _) = parse_linear(&sequence, 0).expect("valid memory stub");

        assert_eq!(recovery.lifted, "mov rax, qword ptr [rcx + rdx*4 + 0x10]");
    }

    fn instruction(mnemonic: Mnemonic, operands: Vec<Operand>) -> SemanticInstruction {
        SemanticInstruction {
            mnemonic,
            operands,
            start_rva: 0x1000,
            end_rva: 0x1001,
            passes: 0,
            mba_method: None,
            smt_verified: false,
        }
    }

    fn reg(register: Register) -> Operand {
        Operand::Register(register)
    }
}
