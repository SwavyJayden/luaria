//! Orchestrator: seize target threads, write shellcode, spawn clone thread, detect it.

pub mod shellcode;

use std::fs;
use std::io;
use std::os::raw::c_void;
use std::time::{Duration, Instant};

pub const PTRACE_SEIZE: i64 = 0x4205;
pub const PTRACE_INTERRUPT: i64 = 0x4207;
pub const PTRACE_CONT: i64 = 7;
pub const PTRACE_GETREGS: i64 = 12;
pub const PTRACE_SETREGS: i64 = 13;
pub const PTRACE_DETACH: i64 = 17;

#[repr(C)]
pub struct Regs {
    pub r15: u64, pub r14: u64, pub r13: u64, pub r12: u64,
    pub rbp: u64, pub rbx: u64, pub r11: u64, pub r10: u64,
    pub r9: u64,  pub r8: u64,  pub rax: u64, pub rcx: u64,
    pub rdx: u64, pub rsi: u64, pub di: u64,  pub orig_rax: u64,
    pub rip: u64, pub cs: u64, pub eflags: u64, pub rsp: u64,
    pub ss: u64,  pub fs_base: u64, pub gs_base: u64,
    pub ds: u64, pub es: u64, pub fs: u64, pub gs: u64,
}

pub struct InjectConfig {
    pub pid: u32,
    pub base: u64,           // library base address
    pub stub_base: u64,      // stub page base (RWX)
    pub cave_addr: u64,      // where shellcode goes (inside stub page)
    pub child_stack_off: u64,// offset from stub_base for child stack region
    pub child_stack_size: u64, // size of child stack (e.g. 0x40000 = 256KB)
    pub l: u64,              // lua_State* for the child to use
    pub data_ptr: u64,       // bytecode blob address in stub page
    pub data_len: u64,       // bytecode length
    pub chunkname_ptr: u64,  // string address in stub page ("=luaria\0")
}

fn ptrace(req: i64, pid: i32, addr: *mut c_void, data: *mut c_void) -> io::Result<i64> {
    let ret = unsafe { libc::ptrace(req as u32, pid, addr, data) };
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Enumerate all tids in /proc/{pid}/task/
pub fn list_tids(pid: u32) -> Vec<i32> {
    let path = format!("/proc/{}/task", pid);
    let mut tids = Vec::new();
    if let Ok(entries) = fs::read_dir(&path) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(tid) = name.parse::<i32>() {
                    tids.push(tid);
                }
            }
        }
    }
    tids.sort();
    tids
}

/// Write bytes to remote process memory via process_vm_writev.
pub fn remote_write(pid: u32, addr: u64, data: &[u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: data.as_ptr() as *mut c_void,
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: data.len(),
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_process_vm_writev,
            pid as i32,
            &local as *const libc::iovec,
            1usize,
            &remote as *const libc::iovec,
            1usize,
            0u64,
        )
    };
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Stop all threads of the target. Returns the list of seized tids and the donor's saved regs.
pub fn seize_all(pid: u32) -> io::Result<(Vec<i32>, Regs)> {
    let tids = list_tids(pid);
    if tids.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no tids found"));
    }

    let mut seized = Vec::new();
    let mut donor_regs: Option<Regs> = None;

    // Repeat until no new threads appear (sigma-star pattern)
    loop {
        let current = list_tids(pid);
        let mut new_found = false;
        for tid in &current {
            if seized.contains(tid) {
                continue;
            }
            // SEIZE + INTERRUPT
            let _ = ptrace(PTRACE_SEIZE, *tid, std::ptr::null_mut(), 0i64 as *mut c_void);
            let _ = ptrace(PTRACE_INTERRUPT, *tid, std::ptr::null_mut(), 0i64 as *mut c_void);
            // Wait for stop
            let mut status: i32 = 0;
            unsafe { libc::waitpid(*tid, &mut status, libc::__WALL) };
            seized.push(*tid);
            new_found = true;

            // Save first non-main thread's regs as donor candidate
            if donor_regs.is_none() && seized.len() > 1 {
                let mut regs = unsafe { std::mem::zeroed::<Regs>() };
                if ptrace(PTRACE_GETREGS, *tid, std::ptr::null_mut(),
                    &mut regs as *mut Regs as *mut c_void).is_ok() {
                    donor_regs = Some(regs);
                }
            }
        }
        if !new_found {
            break;
        }
    }

    let regs = donor_regs.ok_or_else(|| {
        io::Error::new(io::ErrorKind::Other, "no donor thread found")
    })?;

    Ok((seized, regs))
}

/// Release all seized threads (PTRACE_CONT + detach).
pub fn release_all(tids: &[i32]) {
    for &tid in tids {
        let _ = ptrace(PTRACE_CONT, tid, std::ptr::null_mut(), 0i64 as *mut c_void);
        let _ = ptrace(PTRACE_DETACH, tid, std::ptr::null_mut(), 0i64 as *mut c_void);
    }
}

/// Main injection sequence. Returns the child tid on success.
pub fn inject(cfg: &InjectConfig) -> io::Result<i32> {
    let pid = cfg.pid as i32;
    let original_tids = list_tids(cfg.pid);

    // 1. Seize and stop all threads
    let (seized, donor_regs) = seize_all(cfg.pid)?;
    eprintln!("[injector] seized {} threads", seized.len());

    // 2. Assemble shellcode + spawn config
    let code = crate::shellcode::assemble(cfg);
    let spawn_cfg = crate::shellcode::build_spawn_config(cfg);
    let cfg_addr = cfg.cave_addr - 32;

    // 3. Write to target memory
    // Zero-fill child stack region
    let stack_base = cfg.stub_base + cfg.child_stack_off;
    let zero_page = vec![0u8; 4096];
    let mut written = 0usize;
    while written < cfg.child_stack_size as usize {
        let chunk = cfg.child_stack_size as usize - written;
        let n = chunk.min(4096);
        remote_write(cfg.pid, stack_base + written as u64, &zero_page[..n])?;
        written += n;
    }

    // Write spawn config just below cave
    remote_write(cfg.pid, cfg_addr, &spawn_cfg)?;
    // Write shellcode at cave
    remote_write(cfg.pid, cfg.cave_addr, &code)?;
    eprintln!("[injector] wrote {} bytes shellcode at {:#x}, config at {:#x}",
        code.len(), cfg.cave_addr, cfg_addr);

    // 4. Set donor registers: rip=cave, rsp=scratch, rdi=cfg_addr, orig_rax=-1
    let mut new_regs = donor_regs;
    new_regs.rip = cfg.cave_addr;
    new_regs.rsp = stack_base + cfg.child_stack_size - 64; // scratch below child stack top
    new_regs.di = cfg_addr; // rdi = SpawnConfig ptr
    new_regs.orig_rax = u64::MAX; // -1: prevent syscall restart
    // Clear volatile regs that shellcode expects to be clean
    new_regs.rax = 0;
    new_regs.rcx = 0;
    new_regs.rdx = 0;
    new_regs.rsi = 0;
    new_regs.r8 = 0;
    new_regs.r9 = 0;
    new_regs.r10 = 0;
    new_regs.r11 = 0;

    let donor_tid = *seized.iter().find(|&&t| t != original_tids[0]).unwrap_or(&seized[0]);
    ptrace(PTRACE_SETREGS, donor_tid, std::ptr::null_mut(),
        &new_regs as *const Regs as *mut c_void)?;
    eprintln!("[injector] donor tid={donor_tid}, rip={:#x}, rsp={:#x}", new_regs.rip, new_regs.rsp);

    // 5. PTRACE_CONT the donor — it executes our shellcode
    ptrace(PTRACE_CONT, donor_tid, std::ptr::null_mut(), 0i64 as *mut c_void)?;

    // 6. Poll for new tid (the clone child)
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut child_tid: Option<i32> = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        let current = list_tids(cfg.pid);
        for tid in current {
            if !original_tids.contains(&tid) && tid != donor_tid {
                child_tid = Some(tid);
                break;
            }
        }
        if child_tid.is_some() {
            break;
        }
    }

    let child = child_tid.ok_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "clone child never appeared within 500ms")
    })?;
    eprintln!("[injector] child tid={child} spawned");

    // 7. Release all originally-stopped threads (except donor which is now parked,
    // and child which runs independently)
    for &tid in &seized {
        if tid == donor_tid {
            // Donor is parked at EB FE — just detach, don't CONT (it would unpark)
            let _ = ptrace(PTRACE_DETACH, tid, std::ptr::null_mut(), 0i64 as *mut c_void);
        } else {
            let _ = ptrace(PTRACE_CONT, tid, std::ptr::null_mut(), 0i64 as *mut c_void);
            let _ = ptrace(PTRACE_DETACH, tid, std::ptr::null_mut(), 0i64 as *mut c_void);
        }
    }

    Ok(child)
}