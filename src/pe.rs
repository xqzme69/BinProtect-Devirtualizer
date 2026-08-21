use goblin::options::ParseMode;
use goblin::pe::{PE, options::ParseOptions, section_table::IMAGE_SCN_MEM_EXECUTE};

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_info_rva: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct ExecutableSection<'a> {
    pub rva: u32,
    pub bytes: &'a [u8],
}

pub struct PeImage<'a> {
    bytes: &'a [u8],
    pe: PE<'a>,
}

impl<'a> PeImage<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        // Current binprotect can leave a non-empty relocation directory at RVA
        // zero. We do not consume relocations, imports, resources, or TLS data.
        let mut options = ParseOptions::default()
            .with_parse_mode(ParseMode::Permissive)
            .with_parse_tls_data(false)
            .with_parse_resources(false)
            .with_parse_imports(false);
        options.parse_attribute_certificates = false;

        let pe = PE::parse_with_opts(bytes, &options)?;

        if !pe.is_64 {
            return Err(Error::Unsupported(
                "binprotect currently targets PE64 images",
            ));
        }

        if pe.header.coff_header.machine != 0x8664 {
            return Err(Error::Unsupported("only x86-64 PE images are supported"));
        }

        let has_exception_directory = pe
            .header
            .optional_header
            .as_ref()
            .and_then(|header| header.data_directories.get_exception_table())
            .is_some();

        if has_exception_directory && pe.exception_data.is_none() {
            return Err(Error::Malformed(
                "PE exception directory could not be parsed".into(),
            ));
        }

        Ok(Self { bytes, pe })
    }

    pub fn image_base(&self) -> u64 {
        self.pe.image_base
    }

    pub fn runtime_functions(&self) -> Result<Vec<RuntimeFunction>> {
        let Some(exception_data) = &self.pe.exception_data else {
            return Ok(Vec::new());
        };

        exception_data
            .functions()
            .map(|function| {
                let function = function?;
                Ok(RuntimeFunction {
                    begin_rva: function.begin_address,
                    end_rva: function.end_address,
                    unwind_info_rva: function.unwind_info_address,
                })
            })
            .collect()
    }

    pub fn executable_sections(&self) -> Result<Vec<ExecutableSection<'a>>> {
        self.pe
            .sections
            .iter()
            .filter(|section| section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
            .map(|section| {
                let raw_start = section.pointer_to_raw_data as usize;
                let raw_size = section.size_of_raw_data as usize;
                let raw_end = raw_start.checked_add(raw_size).ok_or_else(|| {
                    Error::Malformed("executable section file range overflowed".into())
                })?;

                let bytes = self.bytes.get(raw_start..raw_end).ok_or_else(|| {
                    Error::Malformed(format!(
                        "executable section at RVA {:#x} is outside the file",
                        section.virtual_address
                    ))
                })?;

                Ok(ExecutableSection {
                    rva: section.virtual_address,
                    bytes,
                })
            })
            .collect()
    }

    pub fn bytes_at(&self, rva: u32, size: usize) -> Result<&'a [u8]> {
        let section_bytes = self.bytes_from_rva(rva).ok_or_else(|| {
            Error::Malformed(format!("RVA {rva:#x} is outside executable sections"))
        })?;

        section_bytes.get(..size).ok_or_else(|| {
            Error::Malformed(format!(
                "range {rva:#x}..{:#x} exceeds its executable section",
                rva as u64 + size as u64
            ))
        })
    }

    pub fn bytes_from_rva(&self, rva: u32) -> Option<&'a [u8]> {
        self.pe.sections.iter().find_map(|section| {
            if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
                return None;
            }

            let delta = rva.checked_sub(section.virtual_address)? as usize;
            let raw_size = section.size_of_raw_data as usize;

            if delta >= raw_size {
                return None;
            }

            let raw_start = section.pointer_to_raw_data as usize;
            let start = raw_start.checked_add(delta)?;
            let end = raw_start.checked_add(raw_size)?.min(self.bytes.len());

            self.bytes.get(start..end)
        })
    }
}
