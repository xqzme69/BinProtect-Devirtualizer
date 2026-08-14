use std::io;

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
