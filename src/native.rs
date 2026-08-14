use crate::vm::VmSegment;
use crate::x86::DecodedInstruction;

pub(crate) fn instruction_slices<'a>(
    instructions: &'a [DecodedInstruction],
    vm_segments: &[VmSegment],
) -> Vec<&'a [DecodedInstruction]> {
    if instructions.is_empty() {
        return Vec::new();
    }

    let mut slices = Vec::new();
    let mut cursor = 0;

    for segment in vm_segments {
        let start = instructions.partition_point(|instruction| instruction.rva < segment.entry_rva);
        let end = instructions.partition_point(|instruction| instruction.rva < segment.end_rva);

        if start > cursor {
            slices.push(&instructions[cursor..start]);
        }

        cursor = cursor.max(end);

        if cursor == instructions.len() {
            break;
        }
    }

    if cursor < instructions.len() {
        slices.push(&instructions[cursor..]);
    }

    slices
}

#[cfg(test)]
mod tests {
    use crate::vm::VmSegment;
    use crate::x86::decode;

    use super::*;

    #[test]
    fn splits_instruction_stream_around_vm_ranges() {
        let instructions = decode(&[0x90, 0x90, 0x90, 0x90, 0x90], 0x140000000, 0x1000);
        let segments = vec![segment(0x1001, 0x1003)];
        let slices = instruction_slices(&instructions, &segments);

        assert_eq!(slices.len(), 2);
        assert_eq!(
            slices[0].iter().map(|item| item.rva).collect::<Vec<_>>(),
            [0x1000]
        );
        assert_eq!(
            slices[1].iter().map(|item| item.rva).collect::<Vec<_>>(),
            [0x1003, 0x1004]
        );
    }

    fn segment(entry_rva: u32, end_rva: u32) -> VmSegment {
        VmSegment {
            entry_rva,
            end_rva,
            prologue_end_rva: entry_rva,
            epilogue_rva: end_rva,
            unwind_info_rva: None,
            call_sites: Vec::new(),
            return_sites: Vec::new(),
            evidence: Vec::new(),
            register_slots: Vec::new(),
            flags_offset: 0,
            saved_rbp_offset: 0,
            return_address_offset: 0,
            initial_stack_size: 0,
            operations: Vec::new(),
            decode_diagnostics: Vec::new(),
        }
    }
}
