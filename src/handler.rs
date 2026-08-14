use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;

use crate::vm::GpRegister;
use crate::x86::{DecodedInstruction, format_instruction, format_operand};

const STACK_SLOT_SIZE: u32 = 8;
const FLAGS_BASE_OFFSET: u32 = 14 * STACK_SLOT_SIZE;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OperandTransform {
    Not,
    Xor { key: u16 },
}

#[derive(Debug, Serialize)]
pub struct OperandSlot {
    pub index: usize,
    pub holder: GpRegister,
    pub transform: OperandTransform,
    pub write_back: bool,
}

#[derive(Debug, Serialize)]
pub struct VmOperation {
    pub index: usize,
    pub carrier_rva: u32,
    pub handler_rva: u32,
    pub unload_rva: u32,
    pub handler: HandlerRecovery,
    pub source: SourceRecovery,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HandlerRecovery {
    Recovered {
        semantic_rva: u32,
        mnemonic: String,
        native: String,
        pseudo: String,
        uses_flags: bool,
        operands: Vec<OperandSlot>,
    },
    Unknown {
        reason: String,
        handler_listing: Vec<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceOperand {
    Register {
        register: GpRegister,
        width: u32,
    },
    Immediate {
        value: u64,
        width: u32,
    },
    Memory {
        width: u32,
        base: Option<GpRegister>,
        index: Option<GpRegister>,
        scale: u32,
        displacement: i64,
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SourceRecovery {
    Recovered {
        lifted: String,
        operands: Vec<SourceOperand>,
    },
    Unknown {
        reason: String,
    },
    NotAttempted,
}

pub struct OperationRecovery {
    pub operations: Vec<VmOperation>,
    pub diagnostics: Vec<String>,
}

struct RecoveredHandler {
    semantic: Instruction,
    semantic_rva: u32,
    mnemonic: String,
    native: String,
    pseudo: String,
    uses_flags: bool,
    operands: Vec<OperandSlot>,
}

pub fn recover_operations(
    instructions: &[DecodedInstruction],
    first_carrier: usize,
    epilogue: usize,
    register_slots: &BTreeMap<u32, GpRegister>,
) -> OperationRecovery {
    let rva_indices = instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.rva, index))
        .collect::<BTreeMap<_, _>>();
    let mut operations = Vec::new();
    let mut diagnostics = Vec::new();
    let mut visited_carriers = BTreeSet::new();
    let mut carrier = first_carrier;

    while carrier < epilogue {
        if !visited_carriers.insert(carrier) {
            diagnostics.push(format!(
                "VM block chain loops back to {:#x}",
                instructions[carrier].rva
            ));
            break;
        }

        let Some(dispatch_jump) = find_direct_jump(instructions, carrier, epilogue) else {
            break;
        };
        let Some(handler_rva) = direct_jump_target(&instructions[dispatch_jump]) else {
            diagnostics.push(format!(
                "dispatch at {:#x} has no direct target",
                instructions[dispatch_jump].rva
            ));
            break;
        };
        let Some(&handler) = rva_indices.get(&handler_rva) else {
            diagnostics.push(format!(
                "dispatch at {:#x} targets {handler_rva:#x} outside the VM segment",
                instructions[dispatch_jump].rva
            ));
            break;
        };
        let Some(handler_jump) = find_direct_jump(instructions, handler, epilogue) else {
            diagnostics.push(format!("handler {handler_rva:#x} has no unload jump"));
            break;
        };
        let Some(unload_rva) = direct_jump_target(&instructions[handler_jump]) else {
            diagnostics.push(format!(
                "handler jump at {:#x} has no direct target",
                instructions[handler_jump].rva
            ));
            break;
        };
        let Some(&unload) = rva_indices.get(&unload_rva) else {
            diagnostics.push(format!(
				"handler {handler_rva:#x} targets unload block {unload_rva:#x} outside the VM segment"
			));
            break;
        };

        let operation_index = operations.len();
        let handler_body = &instructions[handler..handler_jump];
        let recovered = recover_handler(handler_body).and_then(|recovered| {
            validate_operand_allocation(
                &instructions[carrier..dispatch_jump],
                recovered.operands.len(),
            )?;
            Ok(recovered)
        });

        let operation = match recovered {
            Ok(recovered) => {
                let source = match recover_source_operands(
                    &instructions[carrier..dispatch_jump],
                    &recovered.semantic,
                    &recovered.operands,
                    register_slots,
                ) {
                    Ok(operands) => SourceRecovery::Recovered {
                        lifted: format_lifted(&recovered.semantic, &recovered.operands, &operands),
                        operands,
                    },
                    Err(reason) => SourceRecovery::Unknown { reason },
                };

                VmOperation {
                    index: operation_index,
                    carrier_rva: instructions[carrier].rva,
                    handler_rva,
                    unload_rva,
                    handler: HandlerRecovery::Recovered {
                        semantic_rva: recovered.semantic_rva,
                        mnemonic: recovered.mnemonic,
                        native: recovered.native,
                        pseudo: recovered.pseudo,
                        uses_flags: recovered.uses_flags,
                        operands: recovered.operands,
                    },
                    source,
                }
            }
            Err(reason) => VmOperation {
                index: operation_index,
                carrier_rva: instructions[carrier].rva,
                handler_rva,
                unload_rva,
                handler: HandlerRecovery::Unknown {
                    reason,
                    handler_listing: handler_body
                        .iter()
                        .map(|decoded| {
                            format!(
                                "{:#x}: {}",
                                decoded.rva,
                                format_instruction(&decoded.instruction)
                            )
                        })
                        .collect(),
                },
                source: SourceRecovery::NotAttempted,
            },
        };

        operations.push(operation);

        if unload <= carrier {
            diagnostics.push(format!(
                "unload block {unload_rva:#x} does not advance the VM block chain"
            ));
            break;
        }

        carrier = unload;
    }

    OperationRecovery {
        operations,
        diagnostics,
    }
}

fn recover_handler(instructions: &[DecodedInstruction]) -> Result<RecoveredHandler, String> {
    let mut cursor = 0;
    let mut operands = Vec::new();

    while let Some((holder, transform)) = match_operand_load(instructions, cursor, operands.len()) {
        operands.push(OperandSlot {
            index: operands.len(),
            holder,
            transform,
            write_back: false,
        });
        cursor += 2;
    }

    let flags_offset = FLAGS_BASE_OFFSET + operands.len() as u32 * STACK_SLOT_SIZE;
    let loads_flags = match_flags_load(instructions, cursor, flags_offset);

    if loads_flags {
        cursor += 3;
    }

    let mut tail = instructions.len();
    let mut written_slots = BTreeSet::new();

    while let Some(slot) = match_operand_write(instructions, tail, &operands) {
        if !written_slots.insert(slot) {
            return Err(format!("operand slot {slot} is written more than once"));
        }
        tail -= 2;
    }

    let saves_flags = match_flags_save(instructions, tail, flags_offset);

    if saves_flags {
        tail -= 4;
    }

    if loads_flags != saves_flags {
        return Err("handler restores and saves flags asymmetrically".into());
    }

    if tail != cursor + 1 {
        return Err(format!(
            "expected one semantic instruction, found {}",
            tail.saturating_sub(cursor)
        ));
    }

    let semantic = &instructions[cursor];

    for operand in &mut operands {
        operand.write_back = written_slots.contains(&operand.index);
    }

    Ok(RecoveredHandler {
        semantic: semantic.instruction,
        semantic_rva: semantic.rva,
        mnemonic: format!("{:?}", semantic.instruction.mnemonic()).to_ascii_lowercase(),
        native: format_instruction(&semantic.instruction),
        pseudo: format_pseudo(&semantic.instruction, &operands),
        uses_flags: loads_flags,
        operands,
    })
}

fn match_operand_load(
    instructions: &[DecodedInstruction],
    index: usize,
    expected_slot: usize,
) -> Option<(GpRegister, OperandTransform)> {
    let (holder, offset) = match_stack_load(&instructions.get(index)?.instruction)?;

    if offset != expected_slot as u32 * STACK_SLOT_SIZE {
        return None;
    }

    let transform = match_transform(&instructions.get(index + 1)?.instruction, holder)?;
    Some((GpRegister::from_iced(holder)?, transform))
}

fn match_operand_write(
    instructions: &[DecodedInstruction],
    tail: usize,
    operands: &[OperandSlot],
) -> Option<usize> {
    if tail < 2 {
        return None;
    }

    let (offset, holder) = match_stack_store(&instructions[tail - 1].instruction)?;
    let slot = usize::try_from(offset / STACK_SLOT_SIZE).ok()?;
    let operand = operands.get(slot)?;

    if offset % STACK_SLOT_SIZE != 0 || operand.holder != GpRegister::from_iced(holder)? {
        return None;
    }

    let transform = match_transform(&instructions[tail - 2].instruction, holder)?;

    if transform != operand.transform {
        return None;
    }

    Some(slot)
}

fn match_flags_load(instructions: &[DecodedInstruction], index: usize, flags_offset: u32) -> bool {
    let Some(first) = instructions.get(index) else {
        return false;
    };
    let Some(second) = instructions.get(index + 1) else {
        return false;
    };
    let Some(third) = instructions.get(index + 2) else {
        return false;
    };
    let Some((holder, offset)) = match_stack_load(&first.instruction) else {
        return false;
    };

    offset == flags_offset
        && is_push_register(&second.instruction, holder)
        && third.instruction.mnemonic() == Mnemonic::Popfq
}

fn match_flags_save(instructions: &[DecodedInstruction], tail: usize, flags_offset: u32) -> bool {
    if tail < 4 {
        return false;
    }

    let sequence = &instructions[tail - 4..tail];
    let Some((holder, load_offset)) = match_stack_load(&sequence[1].instruction) else {
        return false;
    };
    let Some((store_offset, stored_holder)) = match_stack_store(&sequence[3].instruction) else {
        return false;
    };

    sequence[0].instruction.mnemonic() == Mnemonic::Pushfq
        && load_offset == 0
        && sequence[2].instruction.mnemonic() == Mnemonic::Popfq
        && store_offset == flags_offset
        && stored_holder == holder
}

fn match_transform(instruction: &Instruction, holder: Register) -> Option<OperandTransform> {
    if instruction.mnemonic() == Mnemonic::Not
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == holder
    {
        return Some(OperandTransform::Not);
    }

    if instruction.mnemonic() != Mnemonic::Xor
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || instruction.op0_register() != holder
    {
        return None;
    }

    let key = instruction.try_immediate(1).ok()?;
    Some(OperandTransform::Xor {
        key: u16::try_from(key).ok()?,
    })
}

fn match_stack_load(instruction: &Instruction) -> Option<(Register, u32)> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || instruction.op1_kind() != OpKind::Memory
        || instruction.op0_register().size() != STACK_SLOT_SIZE as usize
    {
        return None;
    }

    Some((
        instruction.op0_register(),
        stack_memory_offset(instruction)?,
    ))
}

fn match_stack_store(instruction: &Instruction) -> Option<(u32, Register)> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Memory
        || instruction.op1_kind() != OpKind::Register
        || instruction.op1_register().size() != STACK_SLOT_SIZE as usize
    {
        return None;
    }

    Some((
        stack_memory_offset(instruction)?,
        instruction.op1_register(),
    ))
}

fn stack_memory_offset(instruction: &Instruction) -> Option<u32> {
    if instruction.memory_base() != Register::RSP
        || instruction.memory_index() != Register::None
        || instruction.memory_size().size() != STACK_SLOT_SIZE as usize
    {
        return None;
    }

    u32::try_from(instruction.memory_displacement64()).ok()
}

fn recover_source_operands(
    carrier: &[DecodedInstruction],
    semantic: &Instruction,
    operand_slots: &[OperandSlot],
    register_slots: &BTreeMap<u32, GpRegister>,
) -> Result<Vec<SourceOperand>, String> {
    if operand_slots.is_empty() {
        return Ok(Vec::new());
    }

    let operand_widths = semantic_operand_widths(semantic, operand_slots)?;
    let allocation_size = operand_slots.len() as u64 * STACK_SLOT_SIZE as u64;
    let allocation = carrier
        .iter()
        .rposition(|decoded| is_stack_allocation(&decoded.instruction, allocation_size))
        .ok_or_else(|| {
            format!(
                "carrier block does not allocate {} operand slot(s)",
                operand_slots.len()
            )
        })?;
    let load = &carrier[allocation + 1..];
    let mut cursor = 0;
    let mut recovered = Vec::with_capacity(operand_slots.len());

    for operand in operand_slots {
        let expected_offset = operand.index as u32 * STACK_SLOT_SIZE;
        let store = (cursor..load.len())
            .find(|&index| {
                match_stack_store(&load[index].instruction)
                    .is_some_and(|(offset, _)| offset == expected_offset)
            })
            .ok_or_else(|| format!("operand slot {} has no load-side store", operand.index))?;
        let width = operand_widths[&operand.index];
        let source = recover_load_chunk(
            &load[cursor..=store],
            operand,
            width,
            allocation_size as u32,
            register_slots,
        )?;

        recovered.push(source);
        cursor = store + 1;
    }

    if cursor != load.len() {
        return Err(format!(
            "{} trailing load instruction(s) remain after operand decoding",
            load.len() - cursor
        ));
    }

    Ok(recovered)
}

fn recover_load_chunk(
    chunk: &[DecodedInstruction],
    operand: &OperandSlot,
    width: u32,
    operand_stack_size: u32,
    register_slots: &BTreeMap<u32, GpRegister>,
) -> Result<SourceOperand, String> {
    let (_, holder_register) = chunk
        .last()
        .and_then(|decoded| match_stack_store(&decoded.instruction))
        .ok_or_else(|| format!("operand slot {} has an invalid final store", operand.index))?;
    let mut source_end = chunk.len() - 1;
    let has_explicit_transform = source_end != 0
        && match_transform(&chunk[source_end - 1].instruction, holder_register)
            == Some(operand.transform.clone());

    if has_explicit_transform {
        source_end -= 1;
    }

    let source = &chunk[..source_end];

    if source.len() == 1 {
        let instruction = &source[0].instruction;

        if let Some((loaded_register, offset)) = match_stack_load(instruction)
            && loaded_register.full_register() == holder_register.full_register()
        {
            if !has_explicit_transform {
                return Err(format!(
                    "register operand {} is missing its load transform",
                    operand.index
                ));
            }

            let register = virtual_register_at(offset, operand_stack_size, register_slots)
                .ok_or_else(|| {
                    format!(
                        "operand {} reads unknown VM stack offset {offset:#x}",
                        operand.index
                    )
                })?;

            return Ok(SourceOperand::Register { register, width });
        }

        if let Some(encoded) = match_immediate_load(instruction, holder_register) {
            if has_explicit_transform {
                return Err(format!(
                    "immediate operand {} has an unexpected runtime transform",
                    operand.index
                ));
            }

            return Ok(SourceOperand::Immediate {
                value: decode_immediate(encoded, &operand.transform, width),
                width,
            });
        }
    }

    if !has_explicit_transform {
        return Err(format!(
            "non-immediate operand {} is missing its load transform",
            operand.index
        ));
    }

    recover_memory_operand(
        source,
        operand,
        holder_register,
        operand_stack_size,
        register_slots,
    )
}

fn recover_memory_operand(
    source: &[DecodedInstruction],
    operand: &OperandSlot,
    holder_register: Register,
    operand_stack_size: u32,
    register_slots: &BTreeMap<u32, GpRegister>,
) -> Result<SourceOperand, String> {
    let value_load = source
        .last()
        .ok_or_else(|| format!("operand {} has an empty load", operand.index))?;
    let instruction = &value_load.instruction;

    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || instruction.op1_kind() != OpKind::Memory
        || instruction.op0_register().full_register() != holder_register.full_register()
    {
        return Err(format!(
            "operand {} does not end in a memory value load",
            operand.index
        ));
    }

    let mut address_registers = BTreeMap::new();

    for helper in &source[..source.len() - 1] {
        let (holder, offset) = match_stack_load(&helper.instruction).ok_or_else(|| {
            format!(
                "operand {} contains unsupported address setup at {:#x}",
                operand.index, helper.rva
            )
        })?;
        let holder = GpRegister::from_iced(holder)
            .ok_or_else(|| format!("operand {} uses a non-GP address holder", operand.index))?;
        let original =
            virtual_register_at(offset, operand_stack_size, register_slots).ok_or_else(|| {
                format!(
                    "operand {} address reads unknown VM stack offset {offset:#x}",
                    operand.index
                )
            })?;

        if address_registers.insert(holder, original).is_some() {
            return Err(format!(
                "operand {} defines address holder {holder} twice",
                operand.index
            ));
        }
    }

    let base = address_component(instruction.memory_base(), &address_registers)?;
    let index = address_component(instruction.memory_index(), &address_registers)?;
    let used_registers = [instruction.memory_base(), instruction.memory_index()]
        .into_iter()
        .filter_map(GpRegister::from_iced)
        .collect::<BTreeSet<_>>();

    if address_registers
        .keys()
        .any(|holder| !used_registers.contains(holder))
    {
        return Err(format!(
            "operand {} contains an unused address helper",
            operand.index
        ));
    }

    Ok(SourceOperand::Memory {
        width: (instruction.memory_size().size() * 8) as u32,
        base,
        index,
        scale: instruction.memory_index_scale(),
        displacement: instruction.memory_displacement64() as i64,
    })
}

fn semantic_operand_widths(
    semantic: &Instruction,
    operands: &[OperandSlot],
) -> Result<BTreeMap<usize, u32>, String> {
    let holders = operands
        .iter()
        .map(|operand| (operand.holder, operand.index))
        .collect::<BTreeMap<_, _>>();
    let mut widths = BTreeMap::new();

    for index in 0..semantic.op_count() {
        if semantic.op_kind(index) != OpKind::Register {
            continue;
        }

        let register = semantic.op_register(index);
        let Some(slot) = GpRegister::from_iced(register).and_then(|family| holders.get(&family))
        else {
            continue;
        };

        widths.insert(*slot, (register.size() * 8) as u32);
    }

    if let Some(missing) = operands
        .iter()
        .find(|operand| !widths.contains_key(&operand.index))
    {
        return Err(format!(
            "semantic instruction does not reference operand slot {}",
            missing.index
        ));
    }

    Ok(widths)
}

fn virtual_register_at(
    stack_offset: u32,
    operand_stack_size: u32,
    register_slots: &BTreeMap<u32, GpRegister>,
) -> Option<GpRegister> {
    let register_offset = stack_offset.checked_sub(operand_stack_size)?;
    register_slots.get(&register_offset).copied()
}

fn address_component(
    holder: Register,
    address_registers: &BTreeMap<GpRegister, GpRegister>,
) -> Result<Option<GpRegister>, String> {
    if holder == Register::None {
        return Ok(None);
    }

    let holder = GpRegister::from_iced(holder)
        .ok_or_else(|| format!("memory address uses unsupported register {holder:?}"))?;
    address_registers
        .get(&holder)
        .copied()
        .map(Some)
        .ok_or_else(|| format!("memory address holder {holder} has no VM register source"))
}

fn match_immediate_load(instruction: &Instruction, holder: Register) -> Option<u64> {
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op_count() != 2
        || instruction.op0_kind() != OpKind::Register
        || instruction.op0_register().full_register() != holder.full_register()
    {
        return None;
    }

    instruction.try_immediate(1).ok()
}

fn decode_immediate(encoded: u64, transform: &OperandTransform, width: u32) -> u64 {
    let decoded = match transform {
        OperandTransform::Not => !encoded,
        OperandTransform::Xor { key } => encoded ^ u64::from(*key),
    };

    if width >= 64 {
        decoded
    } else {
        decoded & ((1_u64 << width) - 1)
    }
}

fn is_stack_allocation(instruction: &Instruction, size: u64) -> bool {
    instruction.mnemonic() == Mnemonic::Sub
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == Register::RSP
        && instruction.try_immediate(1).ok() == Some(size)
}

fn validate_operand_allocation(
    carrier: &[DecodedInstruction],
    operand_count: usize,
) -> Result<(), String> {
    if operand_count == 0 {
        return Ok(());
    }

    let expected_size = operand_count as u64 * STACK_SLOT_SIZE as u64;
    let found = carrier.iter().any(|decoded| {
        let instruction = &decoded.instruction;
        instruction.mnemonic() == Mnemonic::Sub
            && instruction.op_count() == 2
            && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register() == Register::RSP
            && instruction.try_immediate(1).ok() == Some(expected_size)
    });

    if found {
        Ok(())
    } else {
        Err(format!(
            "carrier block does not allocate {operand_count} operand slot(s)"
        ))
    }
}

fn find_direct_jump(
    instructions: &[DecodedInstruction],
    start: usize,
    end: usize,
) -> Option<usize> {
    (start..end).find(|&index| direct_jump_target(&instructions[index]).is_some())
}

fn direct_jump_target(instruction: &DecodedInstruction) -> Option<u32> {
    if instruction.instruction.mnemonic() != Mnemonic::Jmp
        || instruction.instruction.op_count() != 1
        || !matches!(
            instruction.instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    {
        return None;
    }

    let image_base = instruction.instruction.ip() - instruction.rva as u64;
    let target = instruction
        .instruction
        .near_branch_target()
        .checked_sub(image_base)?;
    u32::try_from(target).ok()
}

fn is_push_register(instruction: &Instruction, register: Register) -> bool {
    instruction.mnemonic() == Mnemonic::Push
        && instruction.op_count() == 1
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == register
}

fn format_lifted(
    instruction: &Instruction,
    operand_slots: &[OperandSlot],
    source_operands: &[SourceOperand],
) -> String {
    let holders = operand_slots
        .iter()
        .map(|operand| (operand.holder, operand.index))
        .collect::<BTreeMap<_, _>>();
    let mnemonic = format!("{:?}", instruction.mnemonic()).to_ascii_lowercase();
    let rendered = (0..instruction.op_count())
        .map(|index| {
            if instruction.op_kind(index) == OpKind::Register {
                let register = instruction.op_register(index);

                if let Some(slot) =
                    GpRegister::from_iced(register).and_then(|family| holders.get(&family))
                {
                    return format_source_operand(&source_operands[*slot]);
                }
            }

            format_operand(instruction, index).unwrap_or_else(|| {
                format!("<{:?}>", instruction.op_kind(index)).to_ascii_lowercase()
            })
        })
        .collect::<Vec<_>>();

    if rendered.is_empty() {
        mnemonic
    } else {
        format!("{mnemonic} {}", rendered.join(", "))
    }
}

fn format_source_operand(operand: &SourceOperand) -> String {
    match operand {
        SourceOperand::Register { register, width } => register_name(*register, *width),
        SourceOperand::Immediate { value, .. } => format!("{value:#x}"),
        SourceOperand::Memory {
            width,
            base,
            index,
            scale,
            displacement,
        } => {
            let mut address = Vec::new();

            if let Some(base) = base {
                address.push(register_name(*base, 64));
            }

            if let Some(index) = index {
                let index = register_name(*index, 64);
                address.push(if *scale == 1 {
                    index
                } else {
                    format!("{index}*{scale}")
                });
            }

            let mut address = address.join(" + ");

            if *displacement != 0 || address.is_empty() {
                let magnitude = displacement.unsigned_abs();

                if address.is_empty() {
                    address = if *displacement < 0 {
                        format!("-{magnitude:#x}")
                    } else {
                        format!("{magnitude:#x}")
                    };
                } else if *displacement < 0 {
                    address.push_str(&format!(" - {magnitude:#x}"));
                } else {
                    address.push_str(&format!(" + {magnitude:#x}"));
                }
            }

            format!("{} ptr [{address}]", memory_width_name(*width))
        }
    }
}

fn register_name(register: GpRegister, width: u32) -> String {
    let name = match (register, width) {
        (GpRegister::Rax, 64) => "rax",
        (GpRegister::Rax, 32) => "eax",
        (GpRegister::Rax, 16) => "ax",
        (GpRegister::Rax, 8) => "al",
        (GpRegister::Rcx, 64) => "rcx",
        (GpRegister::Rcx, 32) => "ecx",
        (GpRegister::Rcx, 16) => "cx",
        (GpRegister::Rcx, 8) => "cl",
        (GpRegister::Rdx, 64) => "rdx",
        (GpRegister::Rdx, 32) => "edx",
        (GpRegister::Rdx, 16) => "dx",
        (GpRegister::Rdx, 8) => "dl",
        (GpRegister::Rbx, 64) => "rbx",
        (GpRegister::Rbx, 32) => "ebx",
        (GpRegister::Rbx, 16) => "bx",
        (GpRegister::Rbx, 8) => "bl",
        (GpRegister::Rsi, 64) => "rsi",
        (GpRegister::Rsi, 32) => "esi",
        (GpRegister::Rsi, 16) => "si",
        (GpRegister::Rsi, 8) => "sil",
        (GpRegister::Rdi, 64) => "rdi",
        (GpRegister::Rdi, 32) => "edi",
        (GpRegister::Rdi, 16) => "di",
        (GpRegister::Rdi, 8) => "dil",
        (GpRegister::R8, 64) => "r8",
        (GpRegister::R8, 32) => "r8d",
        (GpRegister::R8, 16) => "r8w",
        (GpRegister::R8, 8) => "r8b",
        (GpRegister::R9, 64) => "r9",
        (GpRegister::R9, 32) => "r9d",
        (GpRegister::R9, 16) => "r9w",
        (GpRegister::R9, 8) => "r9b",
        (GpRegister::R10, 64) => "r10",
        (GpRegister::R10, 32) => "r10d",
        (GpRegister::R10, 16) => "r10w",
        (GpRegister::R10, 8) => "r10b",
        (GpRegister::R11, 64) => "r11",
        (GpRegister::R11, 32) => "r11d",
        (GpRegister::R11, 16) => "r11w",
        (GpRegister::R11, 8) => "r11b",
        (GpRegister::R12, 64) => "r12",
        (GpRegister::R12, 32) => "r12d",
        (GpRegister::R12, 16) => "r12w",
        (GpRegister::R12, 8) => "r12b",
        (GpRegister::R13, 64) => "r13",
        (GpRegister::R13, 32) => "r13d",
        (GpRegister::R13, 16) => "r13w",
        (GpRegister::R13, 8) => "r13b",
        (GpRegister::R14, 64) => "r14",
        (GpRegister::R14, 32) => "r14d",
        (GpRegister::R14, 16) => "r14w",
        (GpRegister::R14, 8) => "r14b",
        (GpRegister::R15, 64) => "r15",
        (GpRegister::R15, 32) => "r15d",
        (GpRegister::R15, 16) => "r15w",
        (GpRegister::R15, 8) => "r15b",
        _ => return format!("{register}:{width}"),
    };

    name.into()
}

fn memory_width_name(width: u32) -> &'static str {
    match width {
        8 => "byte",
        16 => "word",
        32 => "dword",
        64 => "qword",
        _ => "memory",
    }
}

fn format_pseudo(instruction: &Instruction, operands: &[OperandSlot]) -> String {
    let holders = operands
        .iter()
        .map(|operand| (operand.holder, operand.index))
        .collect::<BTreeMap<_, _>>();
    let mnemonic = format!("{:?}", instruction.mnemonic()).to_ascii_lowercase();
    let rendered = (0..instruction.op_count())
        .map(|index| {
            if instruction.op_kind(index) == OpKind::Register {
                let register = instruction.op_register(index);

                if let Some(slot) =
                    GpRegister::from_iced(register).and_then(|family| holders.get(&family))
                {
                    return format!("op{slot}:{}", register.size() * 8);
                }
            }

            format_operand(instruction, index).unwrap_or_else(|| {
                format!("<{:?}>", instruction.op_kind(index)).to_ascii_lowercase()
            })
        })
        .collect::<Vec<_>>();

    if rendered.is_empty() {
        mnemonic
    } else {
        format!("{mnemonic} {}", rendered.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::x86::decode;

    use super::*;

    #[test]
    fn recovers_operand_transforms_and_semantic_instruction() {
        let bytes = [
            0x48, 0x8B, 0x04, 0x24, // mov rax, [rsp]
            0x48, 0x35, 0x34, 0x12, 0x00, 0x00, // xor rax, 1234h
            0x48, 0x8B, 0x5C, 0x24, 0x08, // mov rbx, [rsp+8]
            0x48, 0xF7, 0xD3, // not rbx
            0x48, 0x89, 0xD8, // mov rax, rbx
            0x48, 0x35, 0x34, 0x12, 0x00, 0x00, // xor rax, 1234h
            0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
        ];
        let instructions = decode(&bytes, 0x140000000, 0x1000);
        let recovered = recover_handler(&instructions).expect("valid handler");

        assert_eq!(recovered.mnemonic, "mov");
        assert_eq!(recovered.pseudo, "mov op0:64, op1:64");
        assert!(recovered.operands[0].write_back);
        assert!(!recovered.operands[1].write_back);
        assert_eq!(
            recovered.operands[0].transform,
            OperandTransform::Xor { key: 0x1234 }
        );
        assert_eq!(recovered.operands[1].transform, OperandTransform::Not);
    }

    #[test]
    fn recovers_sources_when_load_and_handler_holders_differ() {
        let original_immediate = 0x1234_5678_9abc_def0_u64;
        let encoded_immediate = original_immediate ^ 0x5678;
        let mut bytes = vec![
            0x48, 0x83, 0xEC, 0x10, // sub rsp, 10h
            0x4C, 0x8B, 0x54, 0x24, 0x10, // mov r10, [rsp+10h]
            0x49, 0x81, 0xF2, 0x34, 0x12, 0x00, 0x00, // xor r10, 1234h
            0x4C, 0x89, 0x14, 0x24, // mov [rsp], r10
            0x49, 0xBB, // mov r11, encoded immediate
        ];
        bytes.extend_from_slice(&encoded_immediate.to_le_bytes());
        bytes.extend_from_slice(&[
            0x4C, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], r11
        ]);
        let carrier = decode(&bytes, 0x140000000, 0x1000);
        let semantic = decode(&[0x4D, 0x89, 0xEC], 0x140000000, 0x2000)
            .remove(0)
            .instruction; // mov r12, r13
        let operands = [
            OperandSlot {
                index: 0,
                holder: GpRegister::R12,
                transform: OperandTransform::Xor { key: 0x1234 },
                write_back: true,
            },
            OperandSlot {
                index: 1,
                holder: GpRegister::R13,
                transform: OperandTransform::Xor { key: 0x5678 },
                write_back: false,
            },
        ];
        let register_slots = BTreeMap::from([(0, GpRegister::Rax)]);

        let recovered = recover_source_operands(&carrier, &semantic, &operands, &register_slots)
            .expect("valid source operands");

        assert_eq!(
            recovered,
            [
                SourceOperand::Register {
                    register: GpRegister::Rax,
                    width: 64,
                },
                SourceOperand::Immediate {
                    value: original_immediate,
                    width: 64,
                },
            ]
        );
    }

    #[test]
    fn recovers_memory_address_components() {
        let bytes = [
            0x48, 0x83, 0xEC, 0x08, // sub rsp, 8
            0x4C, 0x8B, 0x54, 0x24, 0x08, // mov r10, [rsp+8]
            0x4C, 0x8B, 0x5C, 0x24, 0x10, // mov r11, [rsp+10h]
            0x4B, 0x8B, 0x44, 0x9A, 0x10, // mov rax, [r10+r11*4+10h]
            0x48, 0x35, 0x34, 0x12, 0x00, 0x00, // xor rax, 1234h
            0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
        ];
        let carrier = decode(&bytes, 0x140000000, 0x1000);
        let semantic = decode(&[0x49, 0xF7, 0xD4], 0x140000000, 0x2000)
            .remove(0)
            .instruction; // not r12
        let operands = [OperandSlot {
            index: 0,
            holder: GpRegister::R12,
            transform: OperandTransform::Xor { key: 0x1234 },
            write_back: true,
        }];
        let register_slots = BTreeMap::from([(0, GpRegister::Rcx), (8, GpRegister::Rdx)]);

        let recovered = recover_source_operands(&carrier, &semantic, &operands, &register_slots)
            .expect("valid memory operand");

        assert_eq!(
            recovered,
            [SourceOperand::Memory {
                width: 64,
                base: Some(GpRegister::Rcx),
                index: Some(GpRegister::Rdx),
                scale: 4,
                displacement: 0x10,
            }]
        );
    }
}
