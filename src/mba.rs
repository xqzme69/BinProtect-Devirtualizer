use iced_x86::{Instruction, MemorySize, Mnemonic, OpKind, Register};
use serde::Serialize;

use crate::error::Result;
use crate::native::instruction_slices;
use crate::pe::PeImage;
use crate::smt::{BinaryOp, ExprArena, Primitive, Proof, UnaryOp, identify_primitive};
use crate::vm::VmSegment;
use crate::x86::{DecodedInstruction, decode};

const MAX_WRAPPER_INSTRUCTIONS: usize = 4096;

#[derive(Debug, Serialize)]
pub struct MbaAnalysis {
    pub recoveries: Vec<MbaRecovery>,
}

#[derive(Debug, Serialize)]
pub struct MbaRecovery {
    pub start_rva: u32,
    pub end_rva: u32,
    pub passes: usize,
    pub mnemonic: String,
    pub destination: String,
    pub source: String,
    pub lifted: String,
    pub method: MbaMethod,
    pub smt_verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MbaMethod {
    SourcePattern,
    Smt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Operand {
    Register(Register),
    Immediate(u64),
    Memory {
        size: MemorySize,
        base: Register,
        index: Register,
        scale: u32,
        displacement: i64,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct SemanticInstruction {
    pub(crate) mnemonic: Mnemonic,
    pub(crate) operands: Vec<Operand>,
    pub(crate) start_rva: u32,
    pub(crate) end_rva: u32,
    pub(crate) passes: usize,
    pub(crate) mba_method: Option<MbaMethod>,
    pub(crate) smt_verified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StackValue {
    Register(Register),
    Flags,
}

pub fn recover_mba(image: &PeImage<'_>, vm_segments: &[VmSegment]) -> Result<MbaAnalysis> {
    let recoveries = simplified_chunks(image, vm_segments)?
        .iter()
        .flatten()
        .filter(|instruction| instruction.passes != 0)
        .map(to_recovery)
        .collect();

    Ok(MbaAnalysis { recoveries })
}

pub(crate) fn simplified_chunks(
    image: &PeImage<'_>,
    vm_segments: &[VmSegment],
) -> Result<Vec<Vec<SemanticInstruction>>> {
    let mut chunks = Vec::new();

    for section in image.executable_sections()? {
        let instructions = decode(section.bytes, image.image_base(), section.rva);
        for instructions in instruction_slices(&instructions, vm_segments) {
            simplify_slice(instructions, &mut chunks);
        }
    }

    Ok(chunks)
}

fn simplify_slice(instructions: &[DecodedInstruction], chunks: &mut Vec<Vec<SemanticInstruction>>) {
    let mut chunk = Vec::new();
    let mut index = 0;

    while index < instructions.len() {
        if let Some((instruction, next)) = parse_wrapper(instructions, index, instructions.len()) {
            chunk.push(instruction);
            index = next;
            continue;
        }

        if let Some(instruction) = decode_semantic(&instructions[index]) {
            chunk.push(instruction);
        } else if !chunk.is_empty() {
            chunks.push(std::mem::take(&mut chunk));
        }

        index += 1;
    }

    if !chunk.is_empty() {
        chunks.push(chunk);
    }
}

pub fn render_text(analysis: &MbaAnalysis) -> String {
    let mut output = String::new();

    for recovery in &analysis.recoveries {
        output.push_str(&format!(
            "{:#010x}..{:#010x}  passes={}  method={}  z3={}  {}\n",
            recovery.start_rva,
            recovery.end_rva,
            recovery.passes,
            method_name(recovery.method),
            if recovery.smt_verified {
                "verified"
            } else {
                "not-run"
            },
            recovery.lifted
        ));
    }

    output
}

fn method_name(method: MbaMethod) -> &'static str {
    match method {
        MbaMethod::SourcePattern => "source-pattern",
        MbaMethod::Smt => "smt",
    }
}

fn to_recovery(instruction: &SemanticInstruction) -> MbaRecovery {
    let mnemonic = mnemonic_name(instruction.mnemonic);
    let destination = format_operand(&instruction.operands[0]);
    let source = format_operand(&instruction.operands[1]);
    let lifted = format!("{mnemonic} {destination}, {source}");

    MbaRecovery {
        start_rva: instruction.start_rva,
        end_rva: instruction.end_rva,
        passes: instruction.passes,
        mnemonic,
        destination,
        source,
        lifted,
        method: instruction
            .mba_method
            .expect("MBA recovery must record its recovery method"),
        smt_verified: instruction.smt_verified,
    }
}

fn parse_wrapper(
    instructions: &[DecodedInstruction],
    start: usize,
    limit: usize,
) -> Option<(SemanticInstruction, usize)> {
    let first = instructions.get(start)?;
    let second = instructions.get(start + 1)?;
    let first_saved = pushed_register(&first.instruction)?;
    let second_saved = pushed_register(&second.instruction)?;

    if first_saved == second_saved {
        return None;
    }

    let end = find_balanced_end(instructions, start, limit)?;

    if end - start < 7 || end - start > MAX_WRAPPER_INSTRUCTIONS {
        return None;
    }

    if popped_register(&instructions[end - 2].instruction)? != second_saved
        || popped_register(&instructions[end - 1].instruction)? != first_saved
    {
        return None;
    }

    let (first_holder, destination) = match_copy(&instructions[start + 2].instruction)?;
    let (second_holder, source) = match_copy(&instructions[start + 3].instruction)?;

    if first_holder.full_register() != first_saved
        || second_holder.full_register() != second_saved
        || first_holder.size() != second_holder.size()
        || operand_width(&destination)? != first_holder.size()
        || operand_width(&source).is_some_and(|width| width != first_holder.size())
    {
        return None;
    }

    let first_holder = Operand::Register(first_holder);
    let second_holder = Operand::Register(second_holder);
    let body = simplify_range(instructions, start + 4, end - 2)?;
    let source_match = match_formula(&body, &destination, &source, &first_holder, &second_holder);
    let smt_match = if source_match.is_none() {
        prove_formula(
            &body,
            &destination,
            &source,
            &first_holder,
            &second_holder,
            width_bits(&first_holder)?,
        )
    } else {
        None
    };
    let (mnemonic, mba_method, smt_verified) = choose_recovery(source_match, smt_match)?;
    let passes = body
        .iter()
        .map(|instruction| instruction.passes)
        .max()
        .unwrap_or(0)
        + 1;

    Some((
        SemanticInstruction {
            mnemonic,
            operands: vec![destination, source],
            start_rva: first.rva,
            end_rva: instructions[end - 1].end_rva(),
            passes,
            mba_method: Some(mba_method),
            smt_verified,
        },
        end,
    ))
}

fn simplify_range(
    instructions: &[DecodedInstruction],
    start: usize,
    end: usize,
) -> Option<Vec<SemanticInstruction>> {
    let mut simplified = Vec::new();
    let mut index = start;

    while index < end {
        if let Some((instruction, next)) = parse_wrapper(instructions, index, end) {
            simplified.push(instruction);
            index = next;
            continue;
        }

        simplified.push(decode_semantic(&instructions[index])?);
        index += 1;
    }

    Some(simplified)
}

fn find_balanced_end(
    instructions: &[DecodedInstruction],
    start: usize,
    limit: usize,
) -> Option<usize> {
    let mut stack = Vec::new();

    for (relative, decoded) in instructions.get(start..limit)?.iter().enumerate() {
        let instruction = &decoded.instruction;

        if let Some(value) = pushed_value(instruction) {
            stack.push(value);
        } else if let Some(value) = popped_value(instruction) {
            if stack.pop()? != value {
                return None;
            }

            if stack.is_empty() {
                return Some(start + relative + 1);
            }
        } else if writes_rsp(instruction) {
            return None;
        }
    }

    None
}

fn pushed_value(instruction: &Instruction) -> Option<StackValue> {
    pushed_register(instruction)
        .map(StackValue::Register)
        .or_else(|| (instruction.mnemonic() == Mnemonic::Pushfq).then_some(StackValue::Flags))
}

fn popped_value(instruction: &Instruction) -> Option<StackValue> {
    popped_register(instruction)
        .map(StackValue::Register)
        .or_else(|| (instruction.mnemonic() == Mnemonic::Popfq).then_some(StackValue::Flags))
}

fn pushed_register(instruction: &Instruction) -> Option<Register> {
    if instruction.mnemonic() == Mnemonic::Push
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
    {
        Some(instruction.op0_register().full_register())
    } else {
        None
    }
}

fn popped_register(instruction: &Instruction) -> Option<Register> {
    if instruction.mnemonic() == Mnemonic::Pop
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
    {
        Some(instruction.op0_register().full_register())
    } else {
        None
    }
}

fn writes_rsp(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Add | Mnemonic::Sub)
        && instruction.op_count() != 0
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().full_register() == Register::RSP
}

fn match_copy(instruction: &Instruction) -> Option<(Register, Operand)> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
    {
        return None;
    }

    Some((instruction.op0_register(), decode_operand(instruction, 1)?))
}

fn decode_semantic(decoded: &DecodedInstruction) -> Option<SemanticInstruction> {
    let instruction = &decoded.instruction;
    let operands = (0..instruction.op_count())
        .map(|index| decode_operand(instruction, index))
        .collect::<Option<Vec<_>>>()?;

    Some(SemanticInstruction {
        mnemonic: instruction.mnemonic(),
        operands,
        start_rva: decoded.rva,
        end_rva: decoded.end_rva(),
        passes: 0,
        mba_method: None,
        smt_verified: false,
    })
}

fn decode_operand(instruction: &Instruction, index: u32) -> Option<Operand> {
    match instruction.op_kind(index) {
        OpKind::Register => Some(Operand::Register(instruction.op_register(index))),
        OpKind::Memory => Some(Operand::Memory {
            size: instruction.memory_size(),
            base: instruction.memory_base(),
            index: instruction.memory_index(),
            scale: instruction.memory_index_scale(),
            displacement: instruction.memory_displacement64() as i64,
        }),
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
            .ok()
            .map(Operand::Immediate),
        _ => None,
    }
}

fn operand_width(operand: &Operand) -> Option<usize> {
    match operand {
        Operand::Register(register) => Some(register.size()),
        Operand::Immediate(_) => None,
        Operand::Memory { size, .. } => Some(size.size()),
    }
}

fn width_bits(operand: &Operand) -> Option<u32> {
    u32::try_from(operand_width(operand)?.checked_mul(8)?).ok()
}

fn choose_recovery(
    source_match: Option<Mnemonic>,
    smt_match: Option<Proof>,
) -> Option<(Mnemonic, MbaMethod, bool)> {
    match (source_match, smt_match) {
        (Some(source), Some(Proof::Equivalent(smt))) if source == primitive_mnemonic(smt) => {
            Some((source, MbaMethod::SourcePattern, true))
        }
        (Some(_), Some(Proof::Equivalent(_) | Proof::NoMatch)) => None,
        (Some(source), Some(Proof::Unknown) | None) => {
            Some((source, MbaMethod::SourcePattern, false))
        }
        (None, Some(Proof::Equivalent(operation))) => {
            Some((primitive_mnemonic(operation), MbaMethod::Smt, true))
        }
        (None, Some(Proof::NoMatch | Proof::Unknown) | None) => None,
    }
}

fn primitive_mnemonic(operation: Primitive) -> Mnemonic {
    match operation {
        Primitive::Add => Mnemonic::Add,
        Primitive::Sub => Mnemonic::Sub,
        Primitive::And => Mnemonic::And,
        Primitive::Or => Mnemonic::Or,
        Primitive::Xor => Mnemonic::Xor,
    }
}

fn prove_formula(
    body: &[SemanticInstruction],
    destination: &Operand,
    source: &Operand,
    first_holder: &Operand,
    second_holder: &Operand,
    width: u32,
) -> Option<Proof> {
    if first_holder == destination
        || first_holder == source
        || second_holder == destination
        || second_holder == source
    {
        return None;
    }

    let mut arena = ExprArena::new();
    let mut values = Vec::with_capacity(4);
    let left = arena.x();
    let right = match source {
        Operand::Immediate(value) => arena.constant(*value),
        _ if source == destination => left,
        _ => arena.y(),
    };

    bind(&mut values, destination.clone(), left);

    if !matches!(source, Operand::Immediate(_)) {
        bind(&mut values, source.clone(), right);
    }

    bind(&mut values, first_holder.clone(), left);
    bind(&mut values, second_holder.clone(), right);

    let writable = [destination, first_holder, second_holder];

    for instruction in body {
        symbolic_step(instruction, &writable, &mut values, &mut arena)?;
    }

    if !matches!(source, Operand::Immediate(_)) && lookup(&values, source)? != right {
        return None;
    }

    let root = lookup(&values, destination)?;
    Some(identify_primitive(&arena, root, left, right, width))
}

fn symbolic_step(
    instruction: &SemanticInstruction,
    writable: &[&Operand],
    values: &mut Vec<(Operand, usize)>,
    arena: &mut ExprArena,
) -> Option<()> {
    let destination = instruction.operands.first()?;

    if !writable.contains(&destination) {
        return None;
    }

    match (instruction.mnemonic, instruction.operands.as_slice()) {
        (Mnemonic::Mov, [destination, source]) => {
            let value = read(source, values, arena)?;
            bind(values, destination.clone(), value);
        }
        (Mnemonic::Not, [destination]) => {
            let value = read(destination, values, arena)?;
            let result = arena.unary(UnaryOp::Not, value);
            bind(values, destination.clone(), result);
        }
        (Mnemonic::Neg, [destination]) => {
            let value = read(destination, values, arena)?;
            let result = arena.unary(UnaryOp::Neg, value);
            bind(values, destination.clone(), result);
        }
        (Mnemonic::Inc, [destination]) => {
            let value = read(destination, values, arena)?;
            let one = arena.constant(1);
            let result = arena.binary(BinaryOp::Add, value, one);
            bind(values, destination.clone(), result);
        }
        (Mnemonic::Dec, [destination]) => {
            let value = read(destination, values, arena)?;
            let one = arena.constant(1);
            let result = arena.binary(BinaryOp::Sub, value, one);
            bind(values, destination.clone(), result);
        }
        (Mnemonic::Imul, [destination, source, immediate]) => {
            let source = read(source, values, arena)?;
            let immediate = read(immediate, values, arena)?;
            let result = arena.binary(BinaryOp::Mul, source, immediate);
            bind(values, destination.clone(), result);
        }
        (mnemonic, [destination, source]) => {
            let operation = match mnemonic {
                Mnemonic::Add => BinaryOp::Add,
                Mnemonic::Sub => BinaryOp::Sub,
                Mnemonic::Imul => BinaryOp::Mul,
                Mnemonic::And => BinaryOp::And,
                Mnemonic::Or => BinaryOp::Or,
                Mnemonic::Xor => BinaryOp::Xor,
                Mnemonic::Shl => BinaryOp::Shl,
                Mnemonic::Shr => BinaryOp::LogicalShr,
                Mnemonic::Sar => BinaryOp::ArithmeticShr,
                _ => return None,
            };
            let left = read(destination, values, arena)?;
            let right = read(source, values, arena)?;
            let result = arena.binary(operation, left, right);
            bind(values, destination.clone(), result);
        }
        _ => return None,
    }

    Some(())
}

fn read(operand: &Operand, values: &[(Operand, usize)], arena: &mut ExprArena) -> Option<usize> {
    match operand {
        Operand::Immediate(value) => Some(arena.constant(*value)),
        Operand::Register(_) | Operand::Memory { .. } => lookup(values, operand),
    }
}

fn lookup(values: &[(Operand, usize)], operand: &Operand) -> Option<usize> {
    values
        .iter()
        .rev()
        .find_map(|(found, value)| (found == operand).then_some(*value))
}

fn bind(values: &mut Vec<(Operand, usize)>, operand: Operand, value: usize) {
    if let Some((_, current)) = values.iter_mut().rev().find(|(found, _)| *found == operand) {
        *current = value;
    } else {
        values.push((operand, value));
    }
}

fn match_formula(
    body: &[SemanticInstruction],
    x: &Operand,
    y: &Operand,
    u: &Operand,
    v: &Operand,
) -> Option<Mnemonic> {
    if matches_add(body, x, y, u, v) {
        Some(Mnemonic::Add)
    } else if matches_and(body, x, y, u, v) {
        Some(Mnemonic::And)
    } else if matches_xor(body, x, y, u) {
        Some(Mnemonic::Xor)
    } else if matches_sub(body, x, y, u, v) {
        Some(Mnemonic::Sub)
    } else if matches_or(body, x, y, u, v) {
        Some(Mnemonic::Or)
    } else {
        None
    }
}

fn matches_add(
    body: &[SemanticInstruction],
    x: &Operand,
    y: &Operand,
    u: &Operand,
    v: &Operand,
) -> bool {
    matches!(
        body,
        [a, b, c]
            if binary(a, Mnemonic::And, u, y)
                && binary(b, Mnemonic::Or, x, y)
                && binary(c, Mnemonic::Add, x, u)
    ) || matches!(
        body,
        [a, b, c, d]
            if binary(a, Mnemonic::And, u, y)
                && binary(b, Mnemonic::Xor, x, y)
                && shift_one(c, u)
                && binary(d, Mnemonic::Add, x, u)
    ) || matches!(
        body,
        [a, b, c, d]
            if binary(a, Mnemonic::Xor, u, y)
                && binary(b, Mnemonic::Or, x, v)
                && shift_one(c, x)
                && binary(d, Mnemonic::Sub, x, u)
    )
}

fn matches_and(
    body: &[SemanticInstruction],
    x: &Operand,
    y: &Operand,
    u: &Operand,
    v: &Operand,
) -> bool {
    matches!(
        body,
        [a, b, c]
            if binary(a, Mnemonic::Or, u, y)
                && binary(b, Mnemonic::Add, x, y)
                && binary(c, Mnemonic::Sub, x, u)
    ) || matches!(
        body,
        [a, b, c, d]
            if unary(a, Mnemonic::Not, u)
                && unary(b, Mnemonic::Not, x)
                && binary(c, Mnemonic::Or, x, v)
                && binary(d, Mnemonic::Sub, x, u)
    )
}

fn matches_xor(body: &[SemanticInstruction], x: &Operand, y: &Operand, u: &Operand) -> bool {
    matches!(
        body,
        [a, b, c]
            if binary(a, Mnemonic::And, u, y)
                && binary(b, Mnemonic::Or, x, y)
                && binary(c, Mnemonic::Sub, x, u)
    )
}

fn matches_sub(
    body: &[SemanticInstruction],
    x: &Operand,
    y: &Operand,
    u: &Operand,
    v: &Operand,
) -> bool {
    matches!(
        body,
        [a, b, c, d, e]
            if binary(a, Mnemonic::Xor, u, y)
                && unary(b, Mnemonic::Not, v)
                && binary(c, Mnemonic::And, x, v)
                && shift_one(d, x)
                && binary(e, Mnemonic::Sub, x, u)
    ) || matches!(
        body,
        [a, b, c, d, e]
            if unary(a, Mnemonic::Not, u)
                && unary(b, Mnemonic::Not, v)
                && binary(c, Mnemonic::And, u, y)
                && binary(d, Mnemonic::And, x, v)
                && binary(e, Mnemonic::Sub, x, u)
    ) || matches!(
        body,
        [a, b, c, d, e]
            if unary(a, Mnemonic::Not, u)
                && binary(b, Mnemonic::And, u, y)
                && shift_one(c, u)
                && binary(d, Mnemonic::Xor, x, y)
                && binary(e, Mnemonic::Sub, x, u)
    )
}

fn matches_or(
    body: &[SemanticInstruction],
    x: &Operand,
    y: &Operand,
    u: &Operand,
    v: &Operand,
) -> bool {
    matches!(
        body,
        [a, b, c, d, e, f]
            if binary(a, Mnemonic::Add, u, y)
                && binary(b, Mnemonic::Add, u, &Operand::Immediate(1))
                && unary(c, Mnemonic::Not, v)
                && unary(d, Mnemonic::Not, x)
                && binary(e, Mnemonic::Or, x, v)
                && binary(f, Mnemonic::Add, x, u)
    ) || matches!(
        body,
        [a, b, c, d]
            if unary(a, Mnemonic::Not, v)
                && binary(b, Mnemonic::And, x, v)
                && unary(c, Mnemonic::Not, v)
                && binary(d, Mnemonic::Add, x, v)
    )
}

fn binary(
    instruction: &SemanticInstruction,
    mnemonic: Mnemonic,
    destination: &Operand,
    source: &Operand,
) -> bool {
    instruction.mnemonic == mnemonic
        && instruction.operands.as_slice() == [destination.clone(), source.clone()]
}

fn unary(instruction: &SemanticInstruction, mnemonic: Mnemonic, operand: &Operand) -> bool {
    instruction.mnemonic == mnemonic && instruction.operands.as_slice() == [operand.clone()]
}

fn shift_one(instruction: &SemanticInstruction, operand: &Operand) -> bool {
    binary(instruction, Mnemonic::Shl, operand, &Operand::Immediate(1))
}

pub(crate) fn mnemonic_name(mnemonic: Mnemonic) -> String {
    format!("{mnemonic:?}").to_ascii_lowercase()
}

pub(crate) fn format_operand(operand: &Operand) -> String {
    match operand {
        Operand::Register(register) => format!("{register:?}").to_ascii_lowercase(),
        Operand::Immediate(value) => format!("{value:#x}"),
        Operand::Memory {
            size,
            base,
            index,
            scale,
            displacement,
        } => format!(
            "{} ptr {}",
            memory_size_name(*size),
            format_address(*base, *index, *scale, *displacement)
        ),
    }
}

pub(crate) fn format_address(
    base: Register,
    index: Register,
    scale: u32,
    displacement: i64,
) -> String {
    let mut address = Vec::new();

    if base != Register::None {
        address.push(format!("{base:?}").to_ascii_lowercase());
    }

    if index != Register::None {
        let index = format!("{index:?}").to_ascii_lowercase();
        address.push(if scale == 1 {
            index
        } else {
            format!("{index}*{scale}")
        });
    }

    let mut address = address.join(" + ");

    if displacement != 0 || address.is_empty() {
        let magnitude = displacement.unsigned_abs();

        if address.is_empty() {
            address = if displacement < 0 {
                format!("-{magnitude:#x}")
            } else {
                format!("{magnitude:#x}")
            };
        } else if displacement < 0 {
            address.push_str(&format!(" - {magnitude:#x}"));
        } else {
            address.push_str(&format!(" + {magnitude:#x}"));
        }
    }

    format!("[{address}]")
}

fn memory_size_name(size: MemorySize) -> &'static str {
    match size.size() {
        1 => "byte",
        2 => "word",
        4 => "dword",
        8 => "qword",
        16 => "xmmword",
        32 => "ymmword",
        64 => "zmmword",
        _ => "memory",
    }
}

#[cfg(test)]
mod tests {
    use crate::x86::decode;

    use super::*;

    #[test]
    fn recovers_single_pass_add_wrapper() {
        let bytes = [
            0x41, 0x52, // push r10
            0x41, 0x53, // push r11
            0x49, 0x89, 0xC2, // mov r10, rax
            0x49, 0x89, 0xCB, // mov r11, rcx
            0x49, 0x21, 0xCA, // and r10, rcx
            0x48, 0x09, 0xC8, // or rax, rcx
            0x4C, 0x01, 0xD0, // add rax, r10
            0x41, 0x5B, // pop r11
            0x41, 0x5A, // pop r10
        ];
        let instructions = decode(&bytes, 0x140000000, 0x1000);
        let (recovered, next) =
            parse_wrapper(&instructions, 0, instructions.len()).expect("valid one-pass wrapper");

        assert_eq!(next, instructions.len());
        assert_eq!(recovered.mnemonic, Mnemonic::Add);
        assert_eq!(recovered.operands[0], Operand::Register(Register::RAX));
        assert_eq!(recovered.operands[1], Operand::Register(Register::RCX));
        assert_eq!(recovered.passes, 1);
        assert_eq!(recovered.mba_method, Some(MbaMethod::SourcePattern));
        assert!(!recovered.smt_verified);
    }

    #[test]
    fn recursively_recovers_nested_add_wrapper() {
        let bytes = [
            0x41, 0x52, // push r10
            0x41, 0x53, // push r11
            0x49, 0x89, 0xC2, // mov r10, rax
            0x49, 0x89, 0xCB, // mov r11, rcx
            0x49, 0x21, 0xCA, // and r10, rcx
            0x48, 0x09, 0xC8, // or rax, rcx
            0x41, 0x50, // push r8
            0x41, 0x51, // push r9
            0x49, 0x89, 0xC0, // mov r8, rax
            0x4D, 0x89, 0xD1, // mov r9, r10
            0x4D, 0x21, 0xD0, // and r8, r10
            0x4C, 0x09, 0xD0, // or rax, r10
            0x4C, 0x01, 0xC0, // add rax, r8
            0x41, 0x59, // pop r9
            0x41, 0x58, // pop r8
            0x41, 0x5B, // pop r11
            0x41, 0x5A, // pop r10
        ];
        let instructions = decode(&bytes, 0x140000000, 0x1000);
        let (recovered, next) =
            parse_wrapper(&instructions, 0, instructions.len()).expect("valid nested wrapper");

        assert_eq!(next, instructions.len());
        assert_eq!(recovered.mnemonic, Mnemonic::Add);
        assert_eq!(recovered.passes, 2);
        assert_eq!(recovered.mba_method, Some(MbaMethod::SourcePattern));
        assert!(!recovered.smt_verified);
    }

    #[test]
    fn smt_recovers_changed_add_formula() {
        let bytes = [
            0x41, 0x52, // push r10
            0x41, 0x53, // push r11
            0x49, 0x89, 0xC2, // mov r10, rax
            0x49, 0x89, 0xCB, // mov r11, rcx
            0x49, 0x83, 0xF3, 0x00, // xor r11, 0
            0x4C, 0x01, 0xD8, // add rax, r11
            0x41, 0x5B, // pop r11
            0x41, 0x5A, // pop r10
        ];
        let instructions = decode(&bytes, 0x140000000, 0x1000);
        let (recovered, next) =
            parse_wrapper(&instructions, 0, instructions.len()).expect("valid changed formula");

        assert_eq!(next, instructions.len());
        assert_eq!(recovered.mnemonic, Mnemonic::Add);
        assert_eq!(recovered.mba_method, Some(MbaMethod::Smt));
        assert!(recovered.smt_verified);
    }

    #[test]
    fn source_formulas_are_bitvector_equivalent() {
        for x in 0..=u8::MAX {
            for y in 0..=u8::MAX {
                assert_formulas(u64::from(x), u64::from(y), 8);
            }
        }

        let edges = [
            0,
            1,
            2,
            0x7f,
            0x80,
            0xff,
            0x5555_5555_5555_5555,
            0xaaaa_aaaa_aaaa_aaaa,
            0x7fff_ffff_ffff_ffff,
            u64::MAX,
        ];

        for width in [16, 32, 64] {
            for &x in &edges {
                for &y in &edges {
                    assert_formulas(x, y, width);
                }
            }
        }
    }

    fn assert_formulas(x: u64, y: u64, width: usize) {
        let x = wrap(x, width);
        let y = wrap(y, width);
        let add = wrap(x.wrapping_add(y), width);
        let sub = wrap(x.wrapping_sub(y), width);

        assert_eq!(wrap((x & y).wrapping_add(x | y), width), add);
        assert_eq!(
            wrap((x ^ y).wrapping_add((x & y).wrapping_mul(2)), width),
            add
        );
        assert_eq!(
            wrap((x | y).wrapping_mul(2).wrapping_sub(x ^ y), width),
            add
        );

        assert_eq!(wrap(x.wrapping_add(y).wrapping_sub(x | y), width), x & y);
        assert_eq!(
            wrap((not(x, width) | y).wrapping_sub(not(x, width)), width),
            x & y
        );

        assert_eq!(wrap((x | y).wrapping_sub(x & y), width), x ^ y);

        assert_eq!(
            wrap(
                (x & not(y, width)).wrapping_mul(2).wrapping_sub(x ^ y),
                width
            ),
            sub
        );
        assert_eq!(
            wrap((x & not(y, width)).wrapping_sub(not(x, width) & y), width),
            sub
        );
        assert_eq!(
            wrap(
                (x ^ y).wrapping_sub((not(x, width) & y).wrapping_mul(2)),
                width
            ),
            sub
        );

        assert_eq!(
            wrap(
                (not(x, width) | not(y, width))
                    .wrapping_add(x)
                    .wrapping_add(y)
                    .wrapping_add(1),
                width
            ),
            x | y
        );
        assert_eq!(wrap((x & not(y, width)).wrapping_add(y), width), x | y);
    }

    fn wrap(value: u64, width: usize) -> u64 {
        if width == 64 {
            value
        } else {
            value & ((1_u64 << width) - 1)
        }
    }

    fn not(value: u64, width: usize) -> u64 {
        wrap(!value, width)
    }
}
