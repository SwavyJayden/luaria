//! CLI binary for the clone-thread injector.
//!
//! Usage: injector --pid PID --base BASE --stub STUB --cave CAVE [--stack-off OFF] [--stack-size SIZE]
//!          --l LUA_STATE --data DATA_PTR --data-len LEN --chunkname CHUNKNAME_PTR

use std::process;

fn parse_u64(s: &str) -> u64 {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or_else(|e| {
            eprintln!("invalid hex '{s}': {e}");
            process::exit(1);
        })
    } else {
        s.parse::<u64>().unwrap_or_else(|e| {
            eprintln!("invalid number '{s}': {e}");
            process::exit(1);
        })
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: {} --pid PID --base BASE --stub STUB --cave CAVE [options]", args[0]);
        eprintln!("Options:");
        eprintln!("  --stack-off OFFSET   offset from stub for child stack (default: 0x30000)");
        eprintln!("  --stack-size SIZE    child stack size (default: 0x40000 = 256KB)");
        eprintln!("  --l ADDR             lua_State* pointer");
        eprintln!("  --data ADDR          bytecode blob address");
        eprintln!("  --data-len N         bytecode length");
        eprintln!("  --chunkname ADDR     chunkname string address");
        process::exit(1);
    }

    let mut pid: u32 = 0;
    let mut base: u64 = 0;
    let mut stub_base: u64 = 0;
    let mut cave_addr: u64 = 0;
    let mut child_stack_off: u64 = 0x30000;
    let mut child_stack_size: u64 = 0x40000;
    let mut l: u64 = 0;
    let mut data_ptr: u64 = 0;
    let mut data_len: u64 = 0;
    let mut chunkname_ptr: u64 = 0;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => { pid = args[i+1].parse().unwrap_or_else(|_| { eprintln!("bad pid"); process::exit(1); }); i += 2; }
            "--base" => { base = parse_u64(&args[i+1]); i += 2; }
            "--stub" => { stub_base = parse_u64(&args[i+1]); i += 2; }
            "--cave" => { cave_addr = parse_u64(&args[i+1]); i += 2; }
            "--stack-off" => { child_stack_off = parse_u64(&args[i+1]); i += 2; }
            "--stack-size" => { child_stack_size = parse_u64(&args[i+1]); i += 2; }
            "--l" => { l = parse_u64(&args[i+1]); i += 2; }
            "--data" => { data_ptr = parse_u64(&args[i+1]); i += 2; }
            "--data-len" => { data_len = parse_u64(&args[i+1]); i += 2; }
            "--chunkname" => { chunkname_ptr = parse_u64(&args[i+1]); i += 2; }
            _ => { eprintln!("unknown arg: {}", args[i]); i += 1; }
        }
    }

    if pid == 0 || base == 0 || stub_base == 0 || cave_addr == 0 {
        eprintln!("--pid, --base, --stub, --cave are required");
        process::exit(1);
    }

    let cfg = injector::InjectConfig {
        pid,
        base,
        stub_base,
        cave_addr,
        child_stack_off,
        child_stack_size,
        l,
        data_ptr,
        data_len,
        chunkname_ptr,
    };

    eprintln!("[injector] config: pid={pid} base={base:#x} stub={stub_base:#x} cave={cave_addr:#x}");
    eprintln!("[injector]   L={l:#x} data={data_ptr:#x} len={data_len} chunkname={chunkname_ptr:#x}");
    eprintln!("[injector]   child stack: {:#x}..{:#x} ({}KB)",
        stub_base + child_stack_off,
        stub_base + child_stack_off + child_stack_size,
        child_stack_size / 1024);

    match injector::inject(&cfg) {
        Ok(child_tid) => {
            println!("OK child_tid={child_tid}");
        }
        Err(e) => {
            eprintln!("[injector] FAILED: {e}");
            process::exit(1);
        }
    }
}