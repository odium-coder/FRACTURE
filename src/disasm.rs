//! Bounded static instruction decoding. No execution or control-flow traversal.
//! Caller supplies a PE parsed from the same already-hashed bounded prefix.
use crate::analysis::{EntryStatus, Pe};
use iced_x86::{Decoder, DecoderError, DecoderOptions, FlowControl};
use serde::Serialize;

pub const MAX_ENTRY_BYTES: usize = 256;
pub const MAX_INSTRUCTIONS: usize = 64;
pub const MAX_SECTION_SAMPLES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisasmStatus {
    /// A bounded, raw-backed x86/x64 byte window was passed to the decoder.
    Available,
    UnsupportedArchitecture,
    EntryUnavailable,
    InvalidMapping,
    OutsidePrefix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    WindowEnd,
    InstructionLimit,
    TerminalTransfer,
    InvalidInstruction,
    TruncatedInstruction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowClass {
    Sequential,
    ConditionalBranch,
    UnconditionalBranch,
    IndirectBranch,
    Call,
    IndirectCall,
    Return,
    Interrupt,
    Exception,
    Transaction,
}
impl FlowClass {
    fn from_decoder(flow: FlowControl) -> Self {
        match flow {
            FlowControl::Next => Self::Sequential,
            FlowControl::ConditionalBranch => Self::ConditionalBranch,
            FlowControl::UnconditionalBranch => Self::UnconditionalBranch,
            FlowControl::IndirectBranch => Self::IndirectBranch,
            FlowControl::Call => Self::Call,
            FlowControl::IndirectCall => Self::IndirectCall,
            FlowControl::Return => Self::Return,
            FlowControl::Interrupt => Self::Interrupt,
            FlowControl::Exception => Self::Exception,
            FlowControl::XbeginXabortXend => Self::Transaction,
        }
    }

    fn terminal(self) -> bool {
        matches!(
            self,
            Self::UnconditionalBranch
                | Self::IndirectBranch
                | Self::Return
                | Self::Interrupt
                | Self::Exception
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InstructionObservation {
    /// Relative virtual address within the declared image, not a runtime VA.
    pub rva: u32,
    pub length: u8,
    /// Decoder mnemonic only. No operand, target, raw byte or decompiled source.
    pub mnemonic: String,
    pub flow: FlowClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SectionSample {
    pub section_name: String,
    pub rva: u32,
    /// Declared raw section start; not dereferenced unless mapping is valid.
    pub file_offset: u64,
    pub status: DisasmStatus,
    pub window_bytes: usize,
    pub decoded_bytes: usize,
    pub instructions: Vec<InstructionObservation>,
    pub stop: Option<StopReason>,
    /// Identical start and mapping; reuse the entry window, do not double count.
    pub entry_reused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DisasmReport {
    pub status: DisasmStatus,
    pub bitness: Option<u8>,
    pub entry_rva: u32,
    pub file_offset: Option<u64>,
    /// Actual bytes made available to the decoder, including unused bytes.
    pub window_bytes: usize,
    /// Sum of lengths of successfully decoded observations only.
    pub decoded_bytes: usize,
    pub instructions: Vec<InstructionObservation>,
    pub stop: Option<StopReason>,
    /// Count of declared executable sections with nonempty raw data.
    pub executable_raw_sections: usize,
    /// Number excluded by the section-start sampling limit.
    pub section_samples_omitted: usize,
    pub section_samples: Vec<SectionSample>,
}
impl DisasmReport {
    fn new(pe: &Pe) -> Self {
        Self {
            status: DisasmStatus::UnsupportedArchitecture,
            bitness: None,
            entry_rva: pe.entry_point_rva,
            file_offset: None,
            window_bytes: 0,
            decoded_bytes: 0,
            instructions: Vec::new(),
            stop: None,
            executable_raw_sections: 0,
            section_samples_omitted: 0,
            section_samples: Vec::new(),
        }
    }
}

/// Real x86/x64 decoding of the declared entry and up to eight executable
/// raw-backed section starts, in the already-hashed prefix. The same mapping
/// checks and bounded decoder apply to both. No branch target is traversed.
///
/// An available window can still contain data, padding, or malformed bytes.
/// A valid decode does NOT imply that code is reachable, executable by the OS,
/// safe, malicious, or representative of the complete program.
pub fn inspect(prefix: &[u8], pe: &Pe) -> DisasmReport {
    let mut report = DisasmReport::new(pe);
    let bitness = match (pe.machine, pe.bitness) {
        (0x014c, 32) => Some(32),
        (0x8664, 64) => Some(64),
        _ => None,
    };
    report.bitness = bitness;
    if let Some(bits) = bitness {
        report = if pe.entry_point_status == EntryStatus::ExecutableRawBacked {
            inspect_location(
                prefix,
                pe,
                bits,
                pe.entry_point_rva,
                pe.entry_point_file_offset,
            )
        } else {
            report.status = DisasmStatus::EntryUnavailable;
            report
        };
    }

    // Sampling order is the declared PE section-table order; no inference
    // about reachability or prioritization. Each section must be executable
    // and have nonempty raw data; invalid/ambiguous mappings are reported.
    let candidates = pe
        .section_details
        .iter()
        .filter(|s| s.execute && s.raw_size > 0);
    report.executable_raw_sections = candidates.clone().count();
    report.section_samples_omitted = report
        .executable_raw_sections
        .saturating_sub(MAX_SECTION_SAMPLES);
    for section in candidates.take(MAX_SECTION_SAMPLES) {
        let rva = section.virtual_address;
        let file_offset = u64::from(section.raw_offset);
        let entry_reused = report.entry_rva == rva && report.file_offset == Some(file_offset);
        let sample = if entry_reused {
            // This is the same exact observation, not another byte window.
            let mut c = DisasmReport::new(pe);
            c.status = report.status;
            c.window_bytes = report.window_bytes;
            c.decoded_bytes = report.decoded_bytes;
            c.stop = report.stop;
            c.instructions = report.instructions.clone();
            c
        } else if let Some(bits) = bitness {
            inspect_location(prefix, pe, bits, rva, Some(file_offset))
        } else {
            DisasmReport::new(pe)
        };
        report.section_samples.push(SectionSample {
            section_name: crate::analysis::sanitize_display(&section.name, 8),
            rva,
            file_offset,
            status: sample.status,
            window_bytes: sample.window_bytes,
            decoded_bytes: sample.decoded_bytes,
            instructions: sample.instructions,
            stop: sample.stop,
            entry_reused,
        });
    }
    report
}

fn inspect_location(
    prefix: &[u8],
    pe: &Pe,
    bitness: u8,
    rva: u32,
    expected_offset: Option<u64>,
) -> DisasmReport {
    let mut report = DisasmReport::new(pe);
    report.bitness = Some(bitness);
    report.entry_rva = rva;
    report.status = DisasmStatus::InvalidMapping;
    let entry = u64::from(rva);
    let headers = u64::from(pe.header_size);
    let image_end = u64::from(pe.size_of_image);
    if entry == 0 || entry < headers || entry >= image_end {
        return report;
    }

    // Validate the mapping, rather than using a file offset on faith. Never
    // decode from a second raw section or through a boundary of ambiguity.
    let mut sections = pe.section_details.iter().enumerate().filter(|(_, s)| {
        let va = u64::from(s.virtual_address);
        let extent = u64::from(s.virtual_size.max(s.raw_size));
        entry >= va && entry < va + extent
    });
    let Some((index, section)) = sections.next() else {
        return report;
    };
    if sections.next().is_some() || !section.execute {
        return report;
    }
    let delta = entry - u64::from(section.virtual_address);
    let raw_start = u64::from(section.raw_offset);
    let raw_end = raw_start + u64::from(section.raw_size);
    if delta >= u64::from(section.raw_size) || raw_start < headers {
        return report;
    }
    let offset = raw_start + delta;
    if expected_offset != Some(offset) {
        return report;
    }
    // The raw size can include file-alignment padding. When the declared
    // virtual size is nonzero, do not interpret padding outside that extent
    // as a code window. Mapping metadata alone is not a loader verdict.
    let declared_remaining = if section.virtual_size == 0 {
        raw_end - offset
    } else {
        let Some(remaining) = u64::from(section.virtual_size).checked_sub(delta) else {
            return report;
        };
        if remaining == 0 {
            return report;
        }
        remaining
    };
    let mut length = (raw_end - offset)
        .min(declared_remaining)
        .min(image_end - entry)
        .min(MAX_ENTRY_BYTES as u64);

    // A section can overlap at an RVA later in the window without making the
    // entry itself ambiguous. Limit the decode before that overlap. An
    // inconsistent public PE value with overlapping raw ranges is rejected.
    for (other_index, other) in pe.section_details.iter().enumerate() {
        if other_index == index {
            continue;
        }
        let va = u64::from(other.virtual_address);
        let extent = u64::from(other.virtual_size.max(other.raw_size));
        if extent > 0 && va > entry {
            length = length.min(va - entry);
        }
        let other_raw_start = u64::from(other.raw_offset);
        let other_raw_end = other_raw_start + u64::from(other.raw_size);
        if other.raw_size > 0 && raw_start < other_raw_end && other_raw_start < raw_end {
            return report;
        }
    }
    report.file_offset = Some(offset);
    report.status = DisasmStatus::OutsidePrefix;
    let Ok(start) = usize::try_from(offset) else {
        return report;
    };
    let Some(available) = prefix.get(start..) else {
        return report;
    };
    let take = available.len().min(length as usize);
    if take == 0 {
        return report;
    }
    let window = &available[..take];

    // try_with_ip has a fallible API even though bitness and range are already
    // checked. IP is the RVA solely for location metadata; no target is used.
    let Ok(mut decoder) =
        Decoder::try_with_ip(u32::from(bitness), window, entry, DecoderOptions::NONE)
    else {
        report.status = DisasmStatus::InvalidMapping;
        return report;
    };
    report.status = DisasmStatus::Available;
    report.window_bytes = take;
    while decoder.can_decode() && report.instructions.len() < MAX_INSTRUCTIONS {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            report.stop = Some(if decoder.last_error() == DecoderError::NoMoreBytes {
                StopReason::TruncatedInstruction
            } else {
                StopReason::InvalidInstruction
            });
            return report;
        }
        let len = instruction.len();
        let Some(next) = report.decoded_bytes.checked_add(len) else {
            report.stop = Some(StopReason::InvalidInstruction);
            return report;
        };
        if !(1..=15).contains(&len) || next > take {
            report.stop = Some(StopReason::InvalidInstruction);
            return report;
        }
        let Some(rva) = report.entry_rva.checked_add(report.decoded_bytes as u32) else {
            report.stop = Some(StopReason::InvalidInstruction);
            return report;
        };
        let flow = FlowClass::from_decoder(instruction.flow_control());
        report.instructions.push(InstructionObservation {
            rva,
            length: len as u8,
            mnemonic: format!("{:?}", instruction.mnemonic()).to_ascii_lowercase(),
            flow,
        });
        report.decoded_bytes = next;
        // No branch targets followed or arbitrary linear decode past clearly
        // terminal transfers. Calls/conditional branches retain only the
        // subsequent contiguous byte metadata, NOT a reachability claim.
        if flow.terminal() {
            report.stop = Some(StopReason::TerminalTransfer);
            return report;
        }
    }
    report.stop = Some(if decoder.can_decode() {
        StopReason::InstructionLimit
    } else {
        StopReason::WindowEnd
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::parse_pe_detailed;

    fn set16(d: &mut [u8], off: usize, n: u16) {
        d[off..off + 2].copy_from_slice(&n.to_le_bytes());
    }
    fn set32(d: &mut [u8], off: usize, n: u32) {
        d[off..off + 4].copy_from_slice(&n.to_le_bytes());
    }

    // In-memory synthetic PE only; no executable artifacts or samples run.
    fn fixture(bitness: u8, code: &[u8]) -> (Vec<u8>, Pe) {
        assert!(code.len() <= 512);
        let mut d = vec![0x90; 0x400];
        d[..0x200].fill(0);
        d[..2].copy_from_slice(b"MZ");
        set32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        set16(&mut d, 0x84, if bitness == 32 { 0x014c } else { 0x8664 });
        set16(&mut d, 0x86, 1);
        let o = 0x98;
        let os = if bitness == 32 { 224 } else { 240 };
        set16(&mut d, 0x94, os as u16);
        set16(&mut d, 0x96, 2);
        set16(&mut d, o, if bitness == 32 { 0x10b } else { 0x20b });
        set32(&mut d, o + 16, 0x1000);
        set32(&mut d, o + 32, 0x1000);
        set32(&mut d, o + 36, 0x200);
        set32(&mut d, o + 56, 0x2000);
        set32(&mut d, o + 60, 0x200);
        set16(&mut d, o + 68, 3);
        let s = o + os;
        d[s..s + 5].copy_from_slice(b".text");
        set32(&mut d, s + 8, 0x200);
        set32(&mut d, s + 12, 0x1000);
        set32(&mut d, s + 16, 0x200);
        set32(&mut d, s + 20, 0x200);
        set32(&mut d, s + 36, 0x6000_0020);
        d[0x200..0x200 + code.len()].copy_from_slice(code);
        let p = parse_pe_detailed(&d, d.len() as u64).unwrap();
        assert_eq!(p.entry_point_status, EntryStatus::ExecutableRawBacked);
        (d, p)
    }

    #[test]
    fn real_x86_and_x64_instruction_lengths_are_different() {
        // In x64, 0x48 is REX.W and belongs to the following MOV; in x86 it
        // is a distinct DEC. Only inert register arithmetic and return.
        let code = [0x48, 0x89, 0xd8, 0xc3];
        let (d32, p32) = fixture(32, &code);
        let (d64, p64) = fixture(64, &code);
        let x = inspect(&d32, &p32);
        let y = inspect(&d64, &p64);
        assert_eq!(x.bitness, Some(32));
        assert_eq!(y.bitness, Some(64));
        assert_eq!(x.status, DisasmStatus::Available);
        assert_eq!(y.status, DisasmStatus::Available);
        assert_eq!(
            x.instructions
                .iter()
                .map(|i| (i.mnemonic.as_str(), i.length))
                .collect::<Vec<_>>(),
            [("dec", 1), ("mov", 2), ("ret", 1)]
        );
        assert_eq!(
            y.instructions
                .iter()
                .map(|i| (i.mnemonic.as_str(), i.length))
                .collect::<Vec<_>>(),
            [("mov", 3), ("ret", 1)]
        );
        assert_eq!(y.instructions[0].rva, 0x1000);
        assert_eq!(y.instructions[1].rva, 0x1003);
        assert_eq!(y.instructions[1].flow, FlowClass::Return);
        assert_eq!(x.stop, Some(StopReason::TerminalTransfer));
        assert_eq!(y.stop, Some(StopReason::TerminalTransfer));
    }

    #[test]
    fn conditional_branch_and_call_are_observations_not_followed_targets() {
        // Benign synthetic bytes: JNE, CALL, NOP, RET. No operand/target is
        // emitted and no jump changes the linear cursor.
        let code = [0x75, 0x05, 0xe8, 0, 0, 0, 0, 0x90, 0xc3];
        let (d, p) = fixture(64, &code);
        let r = inspect(&d, &p);
        assert_eq!(r.decoded_bytes, code.len());
        assert_eq!(
            r.instructions.iter().map(|i| i.flow).collect::<Vec<_>>(),
            [
                FlowClass::ConditionalBranch,
                FlowClass::Call,
                FlowClass::Sequential,
                FlowClass::Return
            ]
        );
        assert_eq!(r.instructions[1].rva, 0x1002);
        assert_eq!(r.instructions[3].rva, 0x1008);
        let json = serde_json::to_value(&r.instructions[0]).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 4);
        assert!(json.get("target").is_none());
        assert!(json.get("operands").is_none());
    }

    #[test]
    fn terminal_unconditional_transfer_stops_before_following_bytes() {
        let (d, p) = fixture(64, &[0xeb, 0, 0x90, 0xc3]);
        let r = inspect(&d, &p);
        assert_eq!(r.instructions.len(), 1);
        assert_eq!(r.decoded_bytes, 2);
        assert_eq!(r.instructions[0].flow, FlowClass::UnconditionalBranch);
        assert_eq!(r.stop, Some(StopReason::TerminalTransfer));
    }

    #[test]
    fn max_window_and_instruction_count_are_bounded() {
        let (d, p) = fixture(32, &[]);
        let r = inspect(&d, &p);
        assert_eq!(r.window_bytes, MAX_ENTRY_BYTES);
        assert_eq!(r.instructions.len(), MAX_INSTRUCTIONS);
        assert_eq!(r.decoded_bytes, MAX_INSTRUCTIONS);
        assert_eq!(r.stop, Some(StopReason::InstructionLimit));
    }

    #[test]
    fn truncated_and_invalid_encodings_are_not_called_valid() {
        let (d, p) = fixture(64, &[0x90, 0x0f]);
        let truncated = inspect(&d[..0x202], &p);
        assert_eq!(truncated.decoded_bytes, 1);
        assert_eq!(truncated.instructions.len(), 1);
        assert_eq!(truncated.stop, Some(StopReason::TruncatedInstruction));
        // LOCK prefix is invalid when applied to NOP in normal options.
        let (bad, p) = fixture(64, &[0xf0, 0x90]);
        let invalid = inspect(&bad, &p);
        assert_eq!(invalid.decoded_bytes, 0);
        assert!(invalid.instructions.is_empty());
        assert_eq!(invalid.stop, Some(StopReason::InvalidInstruction));
    }

    #[test]
    fn window_never_crosses_raw_section_or_prefix_end() {
        let (d, mut p) = fixture(64, &[]);
        p.entry_point_rva = 0x11fe;
        p.entry_point_file_offset = Some(0x3fe);
        let r = inspect(&d, &p);
        assert_eq!(r.window_bytes, 2);
        assert_eq!(r.decoded_bytes, 2);
        assert_eq!(r.stop, Some(StopReason::WindowEnd));
        let outside = inspect(&d[..0x3fe], &p);
        assert_eq!(outside.status, DisasmStatus::OutsidePrefix);
        assert_eq!(outside.window_bytes, 0);
        assert!(outside.instructions.is_empty());
    }

    #[test]
    fn nonzero_virtual_size_excludes_raw_alignment_padding() {
        let (d, mut p) = fixture(64, &[]);
        p.section_details[0].virtual_size = 16;
        let entry = inspect(&d, &p);
        assert_eq!(entry.status, DisasmStatus::Available);
        assert_eq!(entry.window_bytes, 16);
        assert_eq!(entry.decoded_bytes, 16);
        assert_eq!(entry.stop, Some(StopReason::WindowEnd));
        p.entry_point_rva = 0x1010;
        p.entry_point_file_offset = Some(0x210);
        let padding = inspect(&d, &p);
        assert_eq!(padding.status, DisasmStatus::InvalidMapping);
        assert!(padding.instructions.is_empty());
        assert!(!padding.section_samples[0].entry_reused);
        p.section_details[0].virtual_size = 0;
        let unspecified = inspect(&d, &p);
        assert_eq!(unspecified.status, DisasmStatus::Available);
        assert_eq!(unspecified.window_bytes, MAX_ENTRY_BYTES);
    }

    #[test]
    fn unsupported_architecture_and_non_raw_entry_fail_closed() {
        let (d, mut p) = fixture(64, &[0x90, 0xc3]);
        p.machine = 0xaa64;
        assert_eq!(
            inspect(&d, &p).status,
            DisasmStatus::UnsupportedArchitecture
        );
        p.machine = 0x8664;
        p.bitness = 32;
        assert_eq!(
            inspect(&d, &p).status,
            DisasmStatus::UnsupportedArchitecture
        );
        p.bitness = 64;
        p.entry_point_status = EntryStatus::VirtualOnly;
        assert_eq!(inspect(&d, &p).status, DisasmStatus::EntryUnavailable);
        p.entry_point_status = EntryStatus::ExecutableRawBacked;
        p.entry_point_file_offset = Some(0x201);
        assert_eq!(inspect(&d, &p).status, DisasmStatus::InvalidMapping);
    }

    #[test]
    fn independent_section_starts_are_bounded_and_entry_is_reused_once() {
        let (mut d, mut p) = fixture(64, &[0x90, 0xc3]);
        let mut other = p.section_details[0].clone();
        other.name = ".next".into();
        other.virtual_address = 0x2000;
        other.raw_offset = 0x400;
        p.size_of_image = 0x3000;
        p.section_details.push(other);
        d.resize(0x600, 0x90);
        d[0x400] = 0xc3;
        let r = inspect(&d, &p);
        assert_eq!(r.executable_raw_sections, 2);
        assert_eq!(r.section_samples_omitted, 0);
        assert_eq!(r.section_samples.len(), 2);
        assert!(r.section_samples[0].entry_reused);
        assert_eq!(r.section_samples[0].decoded_bytes, r.decoded_bytes);
        let separate = &r.section_samples[1];
        assert!(!separate.entry_reused);
        assert_eq!(separate.status, DisasmStatus::Available);
        assert_eq!(separate.decoded_bytes, 1);
        assert_eq!(separate.instructions[0].rva, 0x2000);
        assert_eq!(separate.instructions[0].mnemonic, "ret");
        let limited = inspect(&d[..0x400], &p);
        assert_eq!(
            limited.section_samples[1].status,
            DisasmStatus::OutsidePrefix
        );
        assert_eq!(limited.section_samples[1].decoded_bytes, 0);
        // Even if entry metadata is unavailable, raw executable starts are
        // separately inspected; no entry reachability claim follows.
        p.entry_point_status = EntryStatus::NotDeclared;
        let no_entry = inspect(&d, &p);
        assert_eq!(no_entry.status, DisasmStatus::EntryUnavailable);
        assert_eq!(no_entry.section_samples[1].status, DisasmStatus::Available);
        assert!(!no_entry.section_samples[0].entry_reused);
    }

    #[test]
    fn section_sampling_caps_count_and_reports_omissions() {
        let (mut d, mut p) = fixture(32, &[]);
        for i in 1..10 {
            let mut next = p.section_details[0].clone();
            next.name = format!(".code{i}");
            next.virtual_address = 0x1000 + i * 0x1000;
            next.raw_offset = 0x200 + i * 0x200;
            p.section_details.push(next);
        }
        p.size_of_image = 0xb000;
        d.resize(0x1600, 0x90);
        let r = inspect(&d, &p);
        assert_eq!(r.executable_raw_sections, 10);
        assert_eq!(r.section_samples_omitted, 2);
        assert_eq!(r.section_samples.len(), MAX_SECTION_SAMPLES);
        assert!(
            r.section_samples
                .iter()
                .all(|v| v.window_bytes <= MAX_ENTRY_BYTES)
        );
        assert!(
            r.section_samples
                .iter()
                .all(|v| v.instructions.len() <= MAX_INSTRUCTIONS)
        );
        assert!(
            r.section_samples
                .iter()
                .all(|v| v.status == DisasmStatus::Available)
        );
    }

    #[test]
    fn ambiguous_and_overlapping_mappings_are_rejected_or_clamped() {
        let (d, mut p) = fixture(64, &[]);
        let mut second = p.section_details[0].clone();
        second.raw_offset = 0x400;
        p.section_details.push(second.clone());
        assert_eq!(inspect(&d, &p).status, DisasmStatus::InvalidMapping);
        second.virtual_address = 0x100a;
        p.section_details[1] = second;
        let r = inspect(&d, &p);
        assert_eq!(r.window_bytes, 10);
        assert_eq!(r.decoded_bytes, 10);
        assert_eq!(r.stop, Some(StopReason::WindowEnd));
        p.section_details[1].raw_offset = 0x300;
        assert_eq!(inspect(&d, &p).status, DisasmStatus::InvalidMapping);
    }
}
