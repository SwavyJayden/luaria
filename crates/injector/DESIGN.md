# Injector crate — clone() thread spawn for Luaria

## Architecture

Single shellcode blob written at a cave in the target's RWX stub page space.
A donor thread (any stopped game thread) is pointed at it. The blob:
1. Calls raw `clone(56)` with flags `0x10900` (CLONE_VM|CLONE_SIGHAND|CLONE_THREAD),
   child stack = stub+0x30000 (pre-zeroed 256KB), parent_tid=NULL, child_tid=NULL, tls=0.
2. Parent (donor): `jmp $` (EB FE park forever).
3. Child (rax==0): loads SpawnConfig from a known address, calls `luau_load`
   (+0x2719d32: rdi=L, rsi=chunkname, rdx=data, rcx=size, r8=env), then parks.

No mmap needed — stub pages are already RWX at known base.
No separate exec entry — child continues at the instruction after syscall (fork-like raw ABI).

## Raw clone syscall ABI (x86-64 Linux)

```
rax = 56 (SYS_clone)
rdi = flags (u32 zero-extended)
rsi = stack (child stack TOP, grows down, must be ≡ 0 mod 16 with CLONE_VM)
rdx = parent_tid (int*, NULL ok)
r10 = child_tid (int*, NULL ok)
r9  = tls (unsigned long, 0 ok)
syscall
→ rax = 0 in child, child's TID in parent
→ both continue at instruction after syscall
```

Flags: CLONE_VM(0x100) | CLONE_SIGHAND(0x800) | CLONE_THREAD(0x10000) = 0x10900

## Orchestrator flow (Rust side)

1. Enumerate tids from `/proc/{pid}/task/`
2. PTRACE_SEIZE + PTRACE_INTERRUPT each tid, wait for stop
3. Save donor thread's registers (PTRACE_GETREGS)
4. Write via process_vm_writev:
   - Shellcode bytes at `cave_addr`
   - SpawnConfig (32 bytes: L, data_ptr, data_len, chunkname_ptr) at `cave_addr - 32`
   - Zero-fill 256KB at `stub_base + 0x30000` (child stack)
5. Set donor registers: rip=cave_addr, rsp=scratch_writable, rdi=cave_addr-32
   Also set orig_rax = -1 (prevent syscall restart)
6. PTRACE_CONT donor
7. Poll `/proc/{pid}/task/` every 5ms up to 500ms for new tid
8. Once found: that's our child. Optionally seize+interrupt to read state.
9. Release all originally-stopped threads (PTRACE_CONT / detach)
10. Return child_tid to caller

## luau_load calling convention (+0x2719d32)

```
rdi = L (lua_State*)
rsi = chunkname (const char*, e.g. "=luaria")
rdx = data (const uint8_t*, bytecode blob in stub page)
rcx = size (size_t)
r8  = env (global table ptr, or 0)
→ returns 0 on success, closure pushed on L's stack
```

Internally calls FN_CARREGAR (+0x2719e6e) → undump (+0x271a0f8) → cache pass (+0x4707f50) → LOADFN (+0x3608610).

## Files

- `Cargo.toml` — zero deps beyond libc
- `src/main.rs` — CLI binary
- `src/lib.rs` — orchestrator (ptrace, process_vm_writev, tid polling)
- `src/shellcode.rs` — raw byte arrays with Intel SDM encoding comments