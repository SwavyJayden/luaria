//! Chamada remota de função dentro do processo: ptrace para parar a thread,
//! montar a pilha, trocar RIP e esperar o `int3` de retorno.
//!
//! Estado salvo e restaurado corretamente, com alinhamento de pilha explícito (SysV: na
//! entrada de função `rsp % 16 == 8`).

use std::io;

use crate::process::Alvo;

pub const PTRACE_ATTACH: i32 = 16;
pub const PTRACE_INTERRUPT: i32 = 18;
pub const PTRACE_DETACH: i32 = 17;
pub const PTRACE_GETREGS: i32 = 12;
pub const PTRACE_SETREGS: i32 = 13;
pub const PTRACE_CONT: i32 = 7;
pub const PTRACE_KILL: i32 = 8;
pub const PTRACE_SINGLESTEP: i32 = 9;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Regs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

extern "C" {
    fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;

}

fn regs(tid: i32) -> io::Result<Regs> {
    let mut r = Regs::default();
    let ok = unsafe { ptrace(PTRACE_GETREGS, tid, std::ptr::null_mut(), &mut r as *mut Regs as *mut u8) };
    if ok != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r)
}

pub fn setregs(tid: i32, r: &Regs) -> io::Result<()> {
    let ok = unsafe {
        ptrace(
            PTRACE_SETREGS,
            tid,
            std::ptr::null_mut(),
            r as *const Regs as *mut u8,
        )
    };
    if ok != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn parar(tid: i32) -> io::Result<()> {
    if unsafe { ptrace(PTRACE_ATTACH, tid, std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut st = 0;
    unsafe { waitpid(tid, &mut st, 0) };
    if (st & 0xff) != 0x7f {
        return Err(io::Error::new(io::ErrorKind::Other, "thread did not stop"));
    }
    Ok(())
}

/// PTRACE_INTERRUPT: força uma thread já ptraceada (ou freshly cloned) a parar
/// mesmo sem breakpoint. Usado para anexar a criança clone logo após o syscall.
pub fn parar_interrupt(tid: i32) -> io::Result<()> {
    // Freshly cloned threads are NOT traced yet: ATTACH first to become their
    // tracer, then INTERRUPT to force the stop (ATTACH alone can leave the
    // thread spinning in its park loop without ever stopping).
    if unsafe { ptrace(PTRACE_ATTACH, tid, std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut st = 0;
    unsafe { waitpid(tid, &mut st, 0) };
    if (st & 0xff) == 0x7f {
        return Ok(());
    }
    // Not stopped yet: force it with INTERRUPT and wait again.
    if unsafe { ptrace(PTRACE_INTERRUPT, tid, std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    st = 0;
    unsafe { waitpid(tid, &mut st, 0) };
    if (st & 0xff) != 0x7f {
        return Err(io::Error::new(io::ErrorKind::Other, "interrupt: thread did not stop"));
    }
    Ok(())
}

pub fn soltar(tid: i32) {
    unsafe { ptrace(PTRACE_DETACH, tid, std::ptr::null_mut(), std::ptr::null_mut()) };
}

/// PTRACE_CONT sem detach: deixa a thread correr (usada para forçar um worker
/// ocioso a entrar no luaD_call e no laço de pausa do stub).
pub fn continuar(tid: i32) -> io::Result<()> {
    if unsafe { ptrace(PTRACE_CONT, tid, std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub struct Sessao {
    pub tid: i32,
    pub regs_originais: Regs,
    /// true quando fomos nós que anexamos (e portanto devemos soltar)
    proprio: bool,
}

impl Sessao {
    pub fn nova(tid: i32) -> io::Result<Sessao> {
        parar(tid)?;
        let regs_originais = regs(tid)?;
        Ok(Sessao { tid, regs_originais, proprio: true })
    }

    /// Usa uma thread que já está parada por `Alvo::parar_threads`.
    pub fn ja_parada(tid: i32) -> io::Result<Sessao> {
        let regs_originais = regs(tid)?;
        Ok(Sessao { tid, regs_originais, proprio: false })
    }

    /// Chama `fn_addr(args[0..6])` e devolve `rax`. A thread precisa estar parada.
    pub fn chamar(
        &self,
        alvo: &Alvo,
        fn_addr: u64,
        args: [u64; 6],
        trap: u64,
        scratch: u64,
    ) -> io::Result<u64> {
        let mut r = self.regs_originais;
        // pilha: 16 bytes alinhados, menos 8 para o endereço de retorno
        let mut rsp = (r.rsp & !0xF) - 0x200;
        rsp &= !0xF;
        rsp -= 8;
        alvo.escrever(rsp, &trap.to_le_bytes())?;
        // área de rascunho fica acima, sem pisar no que a função vai usar
        let _ = scratch;

        r.rdi = args[0];
        r.rsi = args[1];
        r.rdx = args[2];
        r.rcx = args[3];
        r.r8 = args[4];
        r.r9 = args[5];
        r.rsp = rsp;
        r.rip = fn_addr;
        r.rax = 0;
        setregs(self.tid, &r)?;
        // LUARIA_STEP=1: modo passo-a-passo, só para a chamada de exec
        // (FN_CORPO_CALL 0x35f9470): o undump de luau_load tem milhões de
        // instruções e queimaria o orçamento de passos inteiro. Cada
        // instrução vira um stop SIGTRAP; grava rip/registradores em
        // /tmp/step.log e para ao entrar na janela do barrier de GC
        // (+0x2dff1a0..+0x2dff1e1), ao bater no int3 de retorno ou após
        // 80k passos.
        if std::env::var("LUARIA_STEP").is_ok() && fn_addr == alvo.base + 0x35f_9470 {
            use std::io::Write;
            let base = alvo.base;
            let barrier_lo = base + 0x2dff_1a0;
            let barrier_hi = base + 0x2dff_1e1;
            // Janela do traceback-walker de crash (cluster 0x2e48xxx): ao entrar
            // aqui o SIGSEGV original já foi capturado pelo handler do Roblox e o
            // rip da falha primária está perdido. Paramos na transição para ver os
            // últimos passos de precall/luaV_execute até a instrução que falhou.
            let handler_lo = base + 0x2e48_000;
            let handler_hi = base + 0x2e4e_000;
            let mut f = std::fs::File::create("/tmp/step.log")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("step.log: {e}")))?;
            let mut n = 0u32;
            loop {
                unsafe { ptrace(PTRACE_SINGLESTEP, self.tid, std::ptr::null_mut(), std::ptr::null_mut()) };
                let mut st = 0;
                unsafe { waitpid(self.tid, &mut st, 0) };
                let rr = regs(self.tid)?;
                writeln!(
                    f,
                    "{n} rip={:#x} rsp={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} r10={:#x} r11={:#x} r8={:#x} r9={:#x}",
                    rr.rip.wrapping_sub(base), rr.rsp, rr.rax, rr.rbx, rr.rcx, rr.rdx, rr.rsi, rr.rdi, rr.r12, rr.r13, rr.r14, rr.r15, rr.r10, rr.r11, rr.r8, rr.r9
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("write: {e}")))?;
                // Na entrada do invoke (0x3607027) o frame ainda nao foi
                // escrito: r13=[L+0x20]=top=frame base. Dump de rdx(entry),
                // rcx(self) e r8(arg) como TValues de 16B cada.
                if rr.rip == base + 0x3607027 {
                    let tv = |a: u64| -> String {
                        match alvo.bytes(a, 16) {
                            Ok(b) => b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
                            Err(_) => "ERR".into(),
                        }
                    };
                    writeln!(
                        f,
                        "INV top={:#x} entry(rdx)={} self(rcx)={} arg(r8)={} r8={:#x}",
                        rr.r13,
                        tv(rr.rdx),
                        tv(rr.rcx),
                        tv(rr.r8),
                        rr.r8
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("write: {e}")))?;
                }
                // No check pós-resolver (0x35fbad5: cmpl $0,0xc(r10+rax)) o que
                // importa é a janela de registradores: rbx=L, [L+0x20]=top,
                // [L+0x28]=base da janela. Dump completo uma vez por passagem.
                if rr.rip == base + 0x35f_bad5 {
                    let l = rr.rbx;
                    let rd = |off: u64| -> u64 {
                        alvo
                            .bytes(l + off, 8)
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .map(u64::from_le_bytes)
                            .unwrap_or(0)
                    };
                    let win = rd(0x28);
                    let mem = alvo.bytes(win, 0x60).unwrap_or_default();
                    writeln!(
                        f,
                        "CHK L={l:#x} top={:#x} win={win:#x} r10={:#x} rax={:#x} mem={}",
                        rd(0x20),
                        rr.r10,
                        rr.rax,
                        mem.iter().map(|x| format!("{x:02x}")).collect::<String>()
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("write: {e}")))?;
                }
                n += 1;
                let sig = st & 0xff;
                if rr.rip >= barrier_lo && rr.rip < barrier_hi {
                    break;
                }
                if rr.rip >= handler_lo && rr.rip < handler_hi {
                    break;
                }
                if (sig == 5 || sig == 0x7f) && (rr.rip == trap || rr.rip == trap.wrapping_add(1)) {
                    break;
                }
                if sig != 0 && sig != 5 && sig != 0x7f {
                    break;
                }
                if n >= 500_000 {
                    break;
                }
            }
            let depois = regs(self.tid)?;
            return Ok(depois.rax);
        }
        unsafe { ptrace(PTRACE_CONT, self.tid, std::ptr::null_mut(), std::ptr::null_mut()) };

        let mut st = 0;
        // LUARIA_CHAMAR_TIMEOUT = segundos de tolerância (padrão 25; 0 = para
        // sempre, comportamento antigo). O waitpid pelado PENDURAVA para
        // sempre quando o evento de parada nunca chegava — foi assim que as
        // tentativas own-thread de 2026-12-18 (15:55 e 16:02) morreram sem
        // UMA linha de diagnóstico: o evento do tid emprestado não veio
        // (possível handler de crash do Roblox interceptando o evento do
        // filho, ou corrida de group-stop). Com prazo, PARAMOS a thread com
        // INTERRUPT e despejamos ONDE ela estava de verdade (rip relativo à
        // base) e devolvemos erro — o cliente sobrevive e o log prova a causa.
        let limite = std::env::var("LUARIA_CHAMAR_TIMEOUT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(25u64);
        let inicio = std::time::Instant::now();
        loop {
            // WNOHANG = 1 (não usamos a crate libc; extern pelado acima)
            if unsafe { waitpid(self.tid, &mut st, 1) } != 0 {
                break;
            }
            if limite > 0 && inicio.elapsed().as_secs() >= limite {
                unsafe { ptrace(PTRACE_INTERRUPT, self.tid, std::ptr::null_mut(), std::ptr::null_mut()) };
                let mut sti = 0;
                unsafe { waitpid(self.tid, &mut sti, 0) };
                let onde = match regs(self.tid) {
                    Ok(r) => format!(
                        "rip={:#x} (+{:#x}) rsp={:#x} rax={:#x} rdi={:#x}",
                        r.rip,
                        r.rip.wrapping_sub(alvo.base),
                        r.rsp,
                        r.rax,
                        r.rdi
                    ),
                    Err(e) => format!("regs ilegíveis: {e}"),
                };
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "chamar tid {} TIMEOUT {}s: fn={fn_addr:#x} args0={} {onde}",
                        self.tid, limite, args[0]
                    ),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let sig = st & 0xff;
        // SIGSEGV dentro da chamada (finalize pós-print do corpo do print ou VM
        // em runaway após o redispatch): aborta a execução e força o thread de
        // volta ao trap. A sessão é restaurada no Drop e o jogo segue vivo —
        // melhor que perder o worker inteiro. A linha já foi flushada pelo
        // CreatorOutput antes da falha.
        if sig == 0x7f && ((st >> 8) & 0xff) == 11 {
            if let Ok(mut r) = regs(self.tid) {
                r.rip = trap;
                r.rax = 0;
                setregs(self.tid, &r)?;
                unsafe { ptrace(PTRACE_SINGLESTEP, self.tid, std::ptr::null_mut(), std::ptr::null_mut()) };
                let mut st2 = 0;
                unsafe { waitpid(self.tid, &mut st2, 0) };
                let depois = regs(self.tid)?;
                return Ok(depois.rax);
            }
        }
        if sig != 0x7f || ((st >> 8) & 0xff) != 5 {
            // A thread parou por outro motivo (ex.: SIGSEGV dentro da chamada).
            // Lê os registradores no ponto da falha para saber ONDE quebrou:
            // o barrier de GC em +0x2dff1aa usa rsi=objecto e [rsi+0], então
            // todos os registradores importam para diagnosticar.
            let msg = match regs(self.tid) {
                Ok(r) => format!(
                    "call did not return via int3: status={st:#x} sig={sig} \
                     rip={:#x} rsp={:#x} rbp={:#x} rbx={:#x} r12={:#x} r13={:#x} r14={:#x} r15={:#x} \
                     rax={:#x} rcx={:#x} rdx={:#x} rsi={:#x} rdi={:#x} r8={:#x} r9={:#x} r10={:#x} r11={:#x}",
                    r.rip, r.rsp, r.rbp, r.rbx, r.r12, r.r13, r.r14, r.r15,
                    r.rax, r.rcx, r.rdx, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11
                ),
                Err(e) => format!("call did not return via int3: status={st:#x} sig={sig} (regs unreadable: {e})"),
            };
            // Sonda os objectos envolvidos no barrier: [rsi] é o campo que
            // quebrou ([rax-0x18]); mostra o conteúdo de rsi e de rax.
            let probe = |addr: u64| -> String {
                match alvo.bytes(addr, 0x20) {
                    Ok(b) => format!("[{addr:#x}]={}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
                    Err(e) => format!("[{addr:#x}]=ERR({e})"),
                }
            };
            let r = regs(self.tid).ok();
            let extra = if let Some(r) = &r {
                // Endereços de retorno candidatos na pilha da falha: qwords que
                // caem no texto do payload viram chamadores do barrier.
                let mut callers = String::new();
                if let Ok(b) = alvo.bytes(r.rsp, 0x100) {
                    for i in (0..0x100).step_by(8) {
                        let q = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
                        let off = q.wrapping_sub(alvo.base);
                        if (0x100_0000..0x700_0000).contains(&off) {
                            callers.push_str(&format!(" [rsp+{i:#x}]+{off:#x}"));
                        }
                    }
                }
                format!(
                    " | rsi@ {} | rdi@ {} | callers:{callers}",
                    probe(r.rsi),
                    probe(r.rdi)
                ) + &maps_ctx(alvo, r.rsi)
            } else {
                String::new()
            };
            return Err(io::Error::new(io::ErrorKind::Other, msg + &extra));
        }
        let depois = regs(self.tid)?;
        Ok(depois.rax)
    }

    pub fn restaurar(&self) {
        let _ = setregs(self.tid, &self.regs_originais);
    }
}

impl Drop for Sessao {
    fn drop(&mut self) {
        self.restaurar();
        if self.proprio {
            soltar(self.tid);
        }
    }
}

/// Escreve um byte `int3` num endereço livre do payload e devolve o endereço.
/// Contexto de /proc/pid/maps para um endereço: a faixa que o contém e os
/// bytes ao redor (objeto zero-filled freshly allocated vs campo zerado de
/// um objecto vivo).
fn maps_ctx(alvo: &Alvo, addr: u64) -> String {
    let mut s = String::new();
    if let Ok(txt) = std::fs::read_to_string(format!("/proc/{}/maps", alvo.pid)) {
        for l in txt.lines() {
            let Some((faixa, _)) = l.split_once(' ') else { continue };
            let Some((ini, fim)) = faixa.split_once('-') else { continue };
            let (Ok(a), Ok(b)) = (u64::from_str_radix(ini, 16), u64::from_str_radix(fim, 16)) else { continue };
            if addr >= a && addr < b {
                s.push_str(&format!(" | faixa: {l}"));
                break;
            }
        }
    }
    let antes = alvo.bytes(addr.wrapping_sub(0x40), 0x40).unwrap_or_default();
    let depois = alvo.bytes(addr + 0x20, 0x40).unwrap_or_default();
    s.push_str(&format!(" | [-0x40..+0x60]={} {}", hex_bytes(&antes), hex_bytes(&depois)));
    s
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

pub fn preparar_trap(alvo: &Alvo, pg: u64) -> io::Result<u64> {
    let addr = pg + 0x110;
    alvo.escrever(addr, &[0xCC])?;
    Ok(addr)
}
