use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter};

use crate::error::{Error, Result};

#[derive(Clone, Debug)]
pub struct DecodedInstruction {
    pub rva: u32,
    pub instruction: Instruction,
}

impl DecodedInstruction {
    pub fn end_rva(&self) -> u32 {
        self.rva + self.instruction.len() as u32
    }
}

pub fn decode_exact(
    bytes: &[u8],
    image_base: u64,
    start_rva: u32,
) -> Result<Vec<DecodedInstruction>> {
    let instructions = decode(bytes, image_base, start_rva);
    let decoded_size = instructions
        .last()
        .map_or(0, |instruction| instruction.end_rva() - start_rva);

    if decoded_size as usize != bytes.len() {
        return Err(Error::Malformed(format!(
            "instruction at RVA {:#x} crosses a bounded code range",
            start_rva + decoded_size
        )));
    }

    Ok(instructions)
}

pub fn decode(bytes: &[u8], image_base: u64, start_rva: u32) -> Vec<DecodedInstruction> {
    decode_until(bytes, image_base, start_rva, |_| false)
}

pub fn decode_until(
    bytes: &[u8],
    image_base: u64,
    start_rva: u32,
    mut stop: impl FnMut(&[DecodedInstruction]) -> bool,
) -> Vec<DecodedInstruction> {
    let mut decoder = Decoder::with_ip(
        64,
        bytes,
        image_base + start_rva as u64,
        DecoderOptions::NONE,
    );
    let mut decoded = Vec::new();

    while decoder.can_decode() {
        let instruction = decoder.decode();

        if instruction.is_invalid() {
            break;
        }

        decoded.push(DecodedInstruction {
            rva: (instruction.ip() - image_base) as u32,
            instruction,
        });

        if stop(&decoded) {
            break;
        }
    }

    decoded
}

pub fn format_instruction(instruction: &Instruction) -> String {
    let mut formatter = IntelFormatter::new();
    let mut output = String::new();
    formatter.format(instruction, &mut output);
    output
}

pub fn format_operand(instruction: &Instruction, operand: u32) -> Option<String> {
    let mut formatter = IntelFormatter::new();
    let mut output = String::new();
    formatter
        .format_operand(instruction, &mut output, operand)
        .ok()
        .map(|()| output)
}
