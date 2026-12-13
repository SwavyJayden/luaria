//! Shellcode assembler for the clone-thread injector.
//!
//! Layout of the blob (all offsets relative to cave_addr):
//!
//! ```text
//! +0:  b8 38 00 00 00          mov  eax, 56          ; SYS_clone
//! +5:  bf 00 09 01 00          mov  edi, 0x10900     ; CLONE_VM|SIGHAND|THREAD
//! +10: 48 be <imm64>           mov  rsi, STACK_TOP   ; child stack top
//! +20: 31 d2                   xor  edx, edx         ; parent_tid = NULL
//! +22: 45 31 d2                xor  r10d, r10d       ; child_tid = NULL
//! +25: 45 31 c9                xor  r9d, r9d         ; tls = 0
//! +28: 0f 05                   syscall
//! +30: 48 83 f8 00             cmp  rax, 0
//! +34: 0f 84 <rel32>           je   child            ; rel32 = 2 (child is at +42, next instr at +40)
//! +40: eb fe                   jmp  $                ; parent parks
//! +42: CHILD:
//!       48 8b 1f               mov  rbx, [rdi]       ; L
//!       4c 8b 67 08            mov  r12, [rdi+8]     ; data_ptr
//!       4c 8b 6f 10            mov  r13, [rdi+16]    ; data_len
//!       4c 8b 77 18            mov  r14, [rdi+24]    ; chunkname_ptr
//!       48 89 df               mov  rdi, rbx         ; arg0 = L
//!       4c 89 f6               mov  rsi, r14         ; arg1 = chunkname
//!       4c 89 e2               mov  rdx, r12         ; arg2 = data
//!       4c 89 e9               mov  rcx, r13         ; arg3 = size
//!       45 31 c0               xor  r8d, r8d         ; arg4 = env = NULL
//!       e8 <rel32>             call luau_load        ; rel32 = target - (cave+77)
//!       eb fe                  jmp  $                ; park
//! ```
//!
//! SpawnConfig (32 bytes, written at cave_addr - 32):
//!   +0:  L (lua_State*)
//!   +8:  data_ptr (bytecode blob address in stub page)
//!   +16: data_len (u64)
//!   +24: chunkname_ptr (string address in stub page, e.g. "=luaria")

use crate::InjectConfig;

/// Total shellcode blob size.
pub const SHELLCODE_LEN: usize = 79;

/// Assemble the clone+exec shellcode blob for the given config.
pub fn assemble(cfg: &InjectConfig) -> Vec<u8> {
    let mut code = Vec::with_capacity(SHELLCODE_LEN);

    let stack_top = cfg.stub_base + cfg.child_stack_off + cfg.child_stack_size;
    let luau_load = cfg.base + 0x2719_d32;
    let cave = cfg.cave_addr;

    // +0: mov eax, 56 (SYS_clone)
    code.extend_from_slice(&[0xb8, 0x38, 0x00, 0x00, 0x00]);

    // +5: mov edi, 0x10900 (CLONE_VM|CLONE_SIGHAND|CLONE_THREAD)
    code.extend_from_slice(&[0xbf, 0x00, 0x09, 0x01, 0x00]);

    // +10: mov rsi, imm64 (stack_top) — REX.W + B8+7 = 48 BE <8 bytes>
    code.push(0x48);
    code.push(0xbe);
    code.extend_from_slice(&stack_top.to_le_bytes());

    // +20: xor edx, edx
    code.extend_from_slice(&[0x31, 0xd2]);

    // +22: xor r10d, r10d — REX.R + 31 /r, reg=r10(2), rm=r10(2) → 45 31 D2
    code.extend_from_slice(&[0x45, 0x31, 0xd2]);

    // +25: xor r9d, r9d — REX.R + 31 /r, reg=r9(1), rm=r9(1) → 45 31 C9
    code.extend_from_slice(&[0x45, 0x31, 0xc9]);

    // +28: syscall
    code.extend_from_slice(&[0x0f, 0x05]);

    // +30: cmp rax, 0 — REX.W + 83 /7 imm8 → 48 83 F8 00
    code.extend_from_slice(&[0x48, 0x83, 0xf8, 0x00]);

    // +34: je child — 0F 84 rel32. Child is at offset 42, next instr after je is at 40.
    // rel32 = 42 - 40 = 2.
    let je_rel: i32 = 2; // child_offset - (je_offset + 6) = 42 - 40
    code.extend_from_slice(&[0x0f, 0x84]);
    code.extend_from_slice(&je_rel.to_le_bytes());

    // +40: jmp $ (parent park) — EB FE
    code.extend_from_slice(&[0xeb, 0xfe]);

    // +42: CHILD starts here. rdi still = SpawnConfig ptr (cave - 32).
    // mov rbx, [rdi] — 48 8B 1F (REX.W + 8B /r, mod=00 reg=011(rbx) rm=111([rdi]))
    code.extend_from_slice(&[0x48, 0x8b, 0x1f]);

    // mov r12, [rdi+8] — 4C 8B 67 08 (REX.W+R reg=100(r12) rm=111([rdi+disp8]))
    code.extend_from_slice(&[0x4c, 0x8b, 0x67, 0x08]);

    // mov r13, [rdi+16] — 4C 8B 6F 10
    code.extend_from_slice(&[0x4c, 0x8b, 0x6f, 0x10]);

    // mov r14, [rdi+24] — 4C 8B 77 18
    code.extend_from_slice(&[0x4c, 0x8b, 0x77, 0x18]);

    // mov rdi, rbx — 48 89 DF (REX.W + 89 /r, mod=11 reg=011(rbx) rm=111(rdi))
    code.extend_from_slice(&[0x48, 0x89, 0xdf]);

    // mov rsi, r14 — 4C 89 F6 (REX.W+R + 89 /r, mod=11 reg=110(r14) rm=110(rsi))
    code.extend_from_slice(&[0x4c, 0x89, 0xf6]);

    // mov rdx, r12 — 4C 89 E2 (REX.W+R + 89 /r, mod=11 reg=100(r12) rm=010(rdx))
    code.extend_from_slice(&[0x4c, 0x89, 0xe2]);

    // mov rcx, r13 — 4C 89 E9 (REX.W+R + 89 /r, mod=11 reg=101(r13) rm=001(rcx))
    code.extend_from_slice(&[0x4c, 0x89, 0xe9]);

    // xor r8d, r8d — 45 31 C0 (REX.R + 31 /r, reg=000(r8) rm=000(r8))
    code.extend_from_slice(&[0x45, 0x31, 0xc0]);

    // call luau_load — E8 rel32. rel32 = luau_load - (cave + 77).
    // call is at offset 72, next instr at 77.
    let call_rel = (luau_load as i64) - (cave as i64 + 77);
    assert!(call_rel >= i32::MIN as i64 && call_rel <= i32::MAX as i64,
        "luau_load too far from cave: rel32={call_rel:#x}");
    code.push(0xe8);
    code.extend_from_slice(&(call_rel as i32).to_le_bytes());

    // jmp $ (child park after luau_load returns) — EB FE
    code.extend_from_slice(&[0xeb, 0xfe]);

    debug_assert_eq!(code.len(), SHELLCODE_LEN, "shellcode length mismatch: {}", code.len());
    code
}

/// Build the SpawnConfig struct (32 bytes) to write at cave_addr - 32.
pub fn build_spawn_config(cfg: &InjectConfig) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&cfg.l.to_le_bytes());
    buf[8..16].copy_from_slice(&cfg.data_ptr.to_le_bytes());
    buf[16..24].copy_from_slice(&cfg.data_len.to_le_bytes());
    buf[24..32].copy_from_slice(&cfg.chunkname_ptr.to_le_bytes());
    buf
}