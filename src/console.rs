use std::io;
use std::path::PathBuf;

#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;
#[cfg(windows)]
use windows_sys::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

#[cfg(windows)]
const FILE_BUFFER_LEN: usize = 32_768;

#[cfg(windows)]
#[link(name = "Kernel32")]
unsafe extern "system" {
    fn GetConsoleProcessList(process_list: *mut u32, process_count: u32) -> u32;
}

pub fn owns_console() -> bool {
    #[cfg(windows)]
    {
        let mut processes = [0_u32; 2];

        // A console created by Explorer only has this process attached to it.
        unsafe { GetConsoleProcessList(processes.as_mut_ptr(), processes.len() as u32) == 1 }
    }

    #[cfg(not(windows))]
    {
        false
    }
}

pub fn wait_for_enter() {
    eprintln!("\nPress Enter to close...");
    let mut input = String::new();
    let _ = io::stdin().read_line(&mut input);
}

#[cfg(windows)]
pub fn pick_executable() -> io::Result<Option<PathBuf>> {
    let filter = "PE executables (*.exe)\0*.exe\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let title = "Select a protected PE executable\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut file = [0_u16; FILE_BUFFER_LEN];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: filter.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrTitle: title.as_ptr(),
        Flags: OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_EXPLORER,
        ..Default::default()
    };

    if unsafe { GetOpenFileNameW(&mut dialog) } != 0 {
        let end = file
            .iter()
            .position(|code_unit| *code_unit == 0)
            .unwrap_or(0);
        if end == 0 {
            return Err(io::Error::other("file picker returned an empty path"));
        }

        return Ok(Some(PathBuf::from(OsString::from_wide(&file[..end]))));
    }

    let dialog_error = unsafe { CommDlgExtendedError() };
    if dialog_error == 0 {
        Ok(None)
    } else {
        Err(io::Error::other(format!(
            "Windows file picker failed with code 0x{dialog_error:08x}"
        )))
    }
}

#[cfg(not(windows))]
pub fn pick_executable() -> io::Result<Option<PathBuf>> {
    Ok(None)
}
