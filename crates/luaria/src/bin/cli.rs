//! CLI do executor: resolve âncoras no payload, inspeciona funções e (mais adiante)
//! anexa no cliente. Sem GTK — é a bancada de medição.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use luaria::elf::Elf;
use luaria::scan;
use luaria::vm;

const OCIOSO_PONTE: Duration = Duration::from_secs(5);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        uso();
        std::process::exit(2);
    }
    match args[0].as_str() {
        "resolve" => cmd_resolve(&args[1..]),
        "fn" => cmd_fn(&args[1..]),
        "xrefs" => cmd_xrefs(&args[1..]),
        "strings" => cmd_strings(&args[1..]),
        "watch" | "run" => cmd_watch(&args[1..]),
        "cands" => cmd_cands(&args[1..]),
        "plt" => cmd_plt(&args[1..]),
        "rawrun" => cmd_rawrun(&args[1..]),
        "fns" => cmd_fns(&args[1..]),
        "cands2" => cmd_cands2(&args[1..]),
        "fcall" => cmd_fcall(&args[1..]),
        "around" => cmd_around(&args[1..]),
        "findglobal" => cmd_findglobal(&args[1..]),
        "prof" => cmd_prof(&args[1..]),
        "exec" => cmd_exec(&args[1..]),
        "servir" => cmd_servir(&args[1..]),
        "captura" => cmd_captura(&args[1..]),
        "opcodes" => cmd_opcodes(&args[1..]),
        "chunk" => cmd_chunk(&args[1..]),
        "callers" => cmd_callers(&args[1..]),
        "hook-undump" => cmd_hook_undump(&args[1..]),
        "undump-probe" => cmd_undump_probe(&args[1..]),
        "thread-probe" => cmd_thread_probe(&args[1..]),
        "state" => cmd_state(&args[1..]),
        _ => {
            uso();
            std::process::exit(2);
        }
    }
}

fn uso() {
    eprintln!(
        "usage:\n  \
         luaria-cli resolve [payload.so] [--json]\n  \
         luaria-cli fn <payload.so> <offset_hex> [n_bytes]\n  \
         luaria-cli xrefs <payload.so> <string|0xalvo>\n  \
         luaria-cli strings <payload.so> <texto>\n\n\
         No payload: uses the Mocktail current.json."
    );
}

fn carregar(arg: Option<&String>) -> Elf {
    match arg {
        Some(p) => Elf::open(p).unwrap_or_else(|e| {
            eprintln!("error opening {p}: {e}");
            std::process::exit(1);
        }),
        None => {
            let p = luaria::payload_ativo().unwrap_or_else(|| {
                eprintln!("no active payload (current.json missing); pass the path");
                std::process::exit(1);
            });
            Elf::open(&p).unwrap_or_else(|e| {
                eprintln!("error opening {}: {e}", p.display());
                std::process::exit(1);
            })
        }
    }
}

fn cmd_resolve(args: &[String]) {
    let json = args.iter().any(|a| a == "--json");
    let caminho = args.iter().find(|a| !a.starts_with("--"));
    let t0 = std::time::Instant::now();
    let elf = carregar(caminho);
    eprintln!("[luaria] {} ({} MB) in {:.0?}", elf.path, elf.data.len() / 1_048_576, t0.elapsed());

    let t1 = std::time::Instant::now();
    let a = vm::resolve(&elf);
    eprintln!("[luaria] resolution in {:.1?}", t1.elapsed());

    if json {
        println!("{}", serde_json::to_string_pretty(&a.to_json()).unwrap());
    } else {
        print!("{}", a.resumo());
    }
}

fn cmd_fn(args: &[String]) {
    if args.len() < 2 {
        uso();
        std::process::exit(2);
    }
    let elf = carregar(Some(&args[0]));
    let off = parse_hex(&args[1]);
    let n: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0x400);
    let bytes = match elf.bytes_at(off, n as usize) {
        Some(b) => b,
        None => {
            eprintln!("offset outside the file");
            std::process::exit(1);
        }
    };
    use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
    let mut dec = Decoder::with_ip(64, bytes, off, DecoderOptions::NONE);
    let mut fmt = NasmFormatter::new();
    let mut s = String::new();
    while dec.can_decode() {
        let instr = dec.decode();
        s.clear();
        fmt.format(&instr, &mut s);
        println!("{:#010x}  {s}", instr.ip());
        if instr.flow_control() == iced_x86::FlowControl::Return {
            break;
        }
    }
}

fn cmd_xrefs(args: &[String]) {
    if args.len() < 2 {
        uso();
        std::process::exit(2);
    }
    let elf = carregar(Some(&args[0]));
    let alvo = if args[1].starts_with("0x") {
        parse_hex(&args[1])
    } else {
        let hits = scan::find_cstr(&elf, &args[1]);
        if hits.is_empty() {
            eprintln!("string not found");
            std::process::exit(1);
        }
        for h in &hits {
            println!("string at {h:#x}");
        }
        hits[0]
    };
    let mut alvos = HashSet::new();
    alvos.insert(alvo);
    let xs = scan::xrefs_to(&elf, &alvos);
    for x in &xs {
        let f = scan::find_fn_start(&elf, x.from);
        println!("{:#x} -> {:#x} {:?}  fn_start={}", x.from, x.target, x.kind, f.map(|v| format!("{v:#x}")).unwrap_or_default());
    }
    println!("total: {}", xs.len());
}

fn cmd_strings(args: &[String]) {
    if args.len() < 2 {
        uso();
        std::process::exit(2);
    }
    let elf = carregar(Some(&args[0]));
    for h in scan::find_cstr(&elf, &args[1]) {
        println!("{h:#x}  {:?}", elf.read_cstr_at(h, 200).unwrap_or_default());
    }
}

/// Procura funções com a assinatura de `lua_pcall`: pequena, exatamente uma
/// chamada direta, lê `L->top` (+0x10) e desloca o topo por TValue de 16 bytes.
fn cmd_cands(args: &[String]) {
    let elf = carregar(args.first());
    let padrao: [u8; 4] = [0x48, 0x8B, 0x47, 0x10];
    let mut vistos = std::collections::HashSet::new();
    println!("[cands] scanning lua_pcall signature...");
    for (ini, fim) in elf.exec_ranges() {
        let off = match elf.va_to_off(ini) {
            Some(o) => o as usize,
            None => continue,
        };
        let len = (fim - ini) as usize;
        if off + len > elf.data.len() {
            continue;
        }
        for hit in memchr::memmem::find_iter(&elf.data[off..off + len], &padrao) {
            let va = ini + hit as u64;
            let start = match luaria::scan::find_fn_start(&elf, va) {
                Some(s) => s,
                None => continue,
            };
            if !vistos.insert(start) {
                continue;
            }
            let instrs = luaria::scan::decode_function(&elf, start, 0x300);
            if instrs.is_empty() || instrs.len() > 40 {
                continue;
            }
            let calls: Vec<u64> = instrs
                .iter()
                .filter(|i| i.flow_control() == iced_x86::FlowControl::Call)
                .map(|i| i.near_branch64())
                .collect();
            if calls.len() != 1 || !elf.in_exec(calls[0]) {
                continue;
            }
            // deslocamento de TValue (16 bytes): aparece como multiplicação por 16 no código
            let mexe_top = instrs.iter().any(|i| {
                let m = i.mnemonic();
                let nome = format!("{m:?}");
                (nome.contains("Shl") && i.immediate8() == 4) || nome.contains("Neg")
            });
            if !mexe_top {
                continue;
            }
            println!(
                "[cand] {start:#x}  instrs={}  call->{:#x}  tamanho~{}",
                instrs.len(),
                calls[0],
                (instrs.last().unwrap().next_ip()).saturating_sub(start)
            );
            for i in instrs.iter().take(24) {
                use iced_x86::{Formatter, NasmFormatter};
                let mut f = NasmFormatter::new();
                let mut s = String::new();
                f.format(i, &mut s);
                println!("     {:#x}  {s}", i.ip());
            }
        }
    }
}

fn cmd_plt(args: &[String]) {
    let elf = carregar(args.first());
    let imp = luaria::plt::Imports::load(&elf);
    let filtro = args.iter().skip(1).find(|a| !a.starts_with("--"));
    let mut v: Vec<(&u64, &String)> = imp.plt.iter().collect();
    v.sort_by_key(|(a, _)| **a);
    for (a, n) in v {
        if let Some(f) = filtro {
            if !n.contains(f.as_str()) {
                continue;
            }
        }
        println!("{a:#x}  {n}");
    }
}

fn cmd_callers(args: &[String]) {
    let elf = carregar(Some(&args[0]));
    let imp = luaria::plt::Imports::load(&elf);
    let alvo = if args[1].starts_with("0x") {
        parse_hex(&args[1])
    } else {
        imp.stub(&args[1]).unwrap_or_else(|| erro(&format!("import not found: {}", args[1])))
    };
    println!("[callers] alvo {alvo:#x}");
    let tabela = luaria::xref::XrefTable::build(&elf);
    let mut fns = std::collections::BTreeSet::new();
    for c in tabela.chamadores(alvo) {
        if let Some(f) = luaria::scan::find_fn_start(&elf, c) {
            fns.insert(f);
        }
        println!("  chamada em {c:#x} (fn {:#x})", luaria::scan::find_fn_start(&elf, c).unwrap_or(0));
    }
    println!("[callers] functions: {}", fns.len());
    for f in fns.iter().take(40) {
        println!("  fn {f:#x}");
    }
}

fn cmd_watch(args: &[String]) {
    let mut pid: Option<i32> = None;
    let mut off: Option<u64> = None;
    let mut segs: i64 = 120;
    let mut src: Option<String> = None;
    let mut so_armar = false;
    let mut disarmar = false;
    let mut dump = false;
    let mut sempre = false;
    let mut so_com_f = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--src" => {
                src = args.get(i + 1).cloned();
                i += 2;
            }
            "--set-src" => {
                src = args.get(i + 1).cloned();
                so_armar = true;
                i += 2;
            }
            "--disarm" => {
                disarmar = true;
                i += 1;
            }
            "--dump" => {
                dump = true;
                i += 1;
            }
            "--f-nulo" => {
                so_com_f = true;
                i += 1;
            }
            "--sempre" => {
                sempre = true;
                i += 1;
            }
            a => {
                if pid.is_none() {
                    pid = a.parse().ok();
                } else if off.is_none() {
                    off = Some(parse_hex(a));
                } else if let Ok(v) = a.parse() {
                    segs = v;
                }
                i += 1;
            }
        }
    }

    let pid = pid
        .or_else(luaria::process::achar_pid)
        .unwrap_or_else(|| erro("Mocktail client not found (libroblox has no map)"));
    let alvo = luaria::process::Alvo::novo(pid)
        .unwrap_or_else(|e| erro(&format!("could not open pid {pid}: {e}")));
    let elf = luaria::elf::Elf::open(&alvo.caminho)
        .unwrap_or_else(|e| erro(&format!("unreadable payload ({}): {e}", alvo.caminho)));
    let off = match off {
        Some(o) => o,
        None => {
            let tabela = luaria::xref::XrefTable::build(&elf);
            match luaria::vm::resolve_luau_load(&elf, &tabela) {
                Some((load, wrapper)) => {
                    println!("[watch] luau_load +{load:#x} (wrapper +{wrapper:#x})");
                    load
                }
                None => erro("luau_load not resolved; pass the offset"),
            }
        }
    };

    let fonte = src.as_ref().map(|p| {
        std::fs::read(p).unwrap_or_else(|e| erro(&format!("could not read {p}: {e}")))
    });

    let hook = match luaria::hook::Hook::adotar(&alvo, off) {
        Ok(h) => {
            println!("[watch] hook already installed (stub {:#x})", h.stub);
            if disarmar {
                h.desarmar(&alvo).ok();
                println!("[watch] fonte desarmada");
                return;
            }
            if let Some(f) = &fonte {
                h.armar(&alvo, f).ok();
                println!("[watch] source armed ({} bytes) on existing hook", f.len());
            }
            h
        }
        Err(_) => {
            let h = luaria::hook::Hook::instalar(&alvo, &elf, off, fonte.as_deref(), sempre)
                .unwrap_or_else(|e| erro(&format!("failed to install hook: {e}")));
            println!(
                "[watch] hook installed at {:#x} (prologue {} bytes, stub {:#x})",
                h.fn_addr, h.prologo, h.stub
            );
            if let Some(f) = &fonte {
                println!("[watch] fonte armada ({} bytes)", f.len());
            }
            h
        }
    };
    if so_armar && fonte.is_none() {
        erro("--set-src needs a file");
    }

    let indice = luaria::eh_frame::Indice::novo(&elf);
    println!("[watch] watching for {segs}s — join an experience to generate script load");
    let inicio = std::time::Instant::now();
    let mut ultima_conta = hook.contador(&alvo).unwrap_or(0);
    while inicio.elapsed().as_secs() < segs as u64 {
        let conta = match hook.contador(&alvo) {
            Ok(c) => c,
            Err(_) => break,
        };
        if conta == ultima_conta {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        }
        ultima_conta = conta;
        let a = match hook.args(&alvo) {
            Ok(a) => a,
            Err(_) => continue,
        };
        let l = a[0];
        if l == 0 {
            continue;
        }
        // --f-nulo: só interessa a chamada que INICIA uma função (rsi != 0);
        // as de rsi == 0 são retomada de script já carregado
        if so_com_f && a[1] == 0 {
            continue;
        }
        let tam = a[3];
        let rv = hook.retval(&alvo).unwrap_or(0);
        let ret = hook.retorno(&alvo).unwrap_or(0);
        let chamador = if ret > alvo.base && ret < alvo.exec.1 {
            let off = ret - alvo.base;
            format!("chamador=+{off:#x} (fn +{:#x})", indice.inicio(off).unwrap_or(0))
        } else {
            String::from("caller=outside the payload")
        };
        if dump {
            for (k, nome) in ["rdi", "rsi", "rdx", "rcx", "r8", "r9"].iter().enumerate() {
                let p = a[k];
                let b = alvo.bytes(p, 32).unwrap_or_default();
                let hex: Vec<String> = b.iter().take(24).map(|x| format!("{x:02x}")).collect();
                println!("  {nome}={p:#x} {}", hex.join(" "));
            }
        }
        println!(
            "[{:>6.2}s] call L={:#x} tam={} ret={:#x} {chamador}",
            inicio.elapsed().as_secs_f64(),
            l,
            tam,
            rv
        );
        uso_stdout();
    }
}

fn uso_stdout() {
    use std::io::Write;
    std::io::stdout().flush().ok();
}

fn erro(msg: &str) -> ! {
    eprintln!("[erro] {msg}");
    std::process::exit(1);
}

fn parse_hex(s: &str) -> u64 {    let s = s.trim().trim_start_matches("0x");
    u64::from_str_radix(s, 16).unwrap_or_else(|_| {
        eprintln!("invalid hex: {s}");
        std::process::exit(2);
    })
}

/// Acha `luaD_rawrunprotected` (chama setjmp e depois a função de trabalho por
/// ponteiro) e sobe a cadeia até `luaD_pcall` / `lua_pcall`.
fn cmd_rawrun(args: &[String]) {
    let elf = carregar(args.iter().find(|a| !a.starts_with("--") && !a.starts_with("0x")));
    let imp = luaria::plt::Imports::load(&elf);
    let setjmp = imp.stub("setjmp").unwrap_or_else(|| erro("no setjmp import"));
    let tabela = luaria::xref::XrefTable::build(&elf);
    let idx = luaria::eh_frame::Indice::novo(&elf);
    let mut fns = std::collections::BTreeSet::new();
    for c in tabela.chamadores(setjmp) {
        if let Some(f) = idx.inicio(c) {
            fns.insert(f);
        }
    }
    println!("[rawrun] {} functions call setjmp (.eh_frame limits)", fns.len());
    for f in fns {
        let fim = idx.fim(f).unwrap_or(f + 0x400);
        let instrs = luaria::scan::decode_bytes(
            elf.bytes_at(f, (fim - f) as usize).unwrap_or(&[]),
            f,
        );
        let indireto: Vec<u64> = instrs
            .iter()
            .filter(|i| {
                i.flow_control() == iced_x86::FlowControl::IndirectBranch
                    || i.flow_control() == iced_x86::FlowControl::IndirectCall
            })
            .map(|i| i.ip())
            .collect();
        if indireto.is_empty() {
            continue;
        }
        let args = {
            // conta pushes de registradores salvos como pista de número de args
            let mut r = std::collections::BTreeSet::new();
            for i in instrs.iter().take(12) {
                if i.op_count() > 0 && i.op0_kind() == iced_x86::OpKind::Register {
                    r.insert(format!("{:?}", i.op0_register()));
                }
            }
            r.len()
        };
        println!(
            "[rawrun] {f:#x} instrs={} call_indireto={:?} regs={args}",
            instrs.len(),
            indireto.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>()
        );
        for i in instrs.iter().take(12) {
            use iced_x86::{Formatter, NasmFormatter};
            let mut fm = NasmFormatter::new();
            let mut s = String::new();
            fm.format(i, &mut s);
            println!("      {:#x}  {s}", i.ip());
        }
    }
}

fn cmd_fns(args: &[String]) {
    let elf = carregar(args.iter().find(|a| !a.starts_with("--") && !a.starts_with("0x")));
    let idx = luaria::eh_frame::Indice::novo(&elf);
    println!("[fns] {} functions in the .eh_frame table", idx.funcoes.len());
    for a in args.iter().filter(|a| a.starts_with("0x")) {
        let v = parse_hex(a);
        match idx.contendo(v) {
            Some(f) => println!("  {v:#x} -> inicio {:#x} fim {:#x} ({} bytes)", f.ini, f.fim, f.fim - f.ini),
            None => println!("  {v:#x} -> outside a function"),
        }
    }
    // estatística de tamanhos
    let mut pequenas = 0;
    for f in &idx.funcoes {
        if f.fim - f.ini < 0x100 {
            pequenas += 1;
        }
    }
    println!("[fns] functions < 256 bytes: {pequenas}");
}

/// Candidatos a `lua_pcall`: função pequena, exatamente uma chamada direta,
/// lê `L->top` (+0x10) e monta um struct de chamada na pilha.
fn cmd_cands2(args: &[String]) {
    let elf = carregar(args.first().filter(|a| !a.starts_with("--")));
    let idx = luaria::eh_frame::Indice::novo(&elf);
    let tabela = luaria::xref::XrefTable::build(&elf);
    let padrao: [u8; 4] = [0x48, 0x8B, 0x47, 0x10];
    let mut vistos = std::collections::BTreeSet::new();
    let mut achados: Vec<(usize, u64, u64, u64, u64)> = Vec::new();
    for (ini, fim) in elf.exec_ranges() {
        let off = match elf.va_to_off(ini) {
            Some(o) => o as usize,
            None => continue,
        };
        let len = (fim - ini) as usize;
        if off + len > elf.data.len() {
            continue;
        }
        for hit in memchr::memmem::find_iter(&elf.data[off..off + len], &padrao) {
            let va = ini + hit as u64;
            let f = match idx.contendo(va) {
                Some(f) => f,
                None => continue,
            };
            if f.fim - f.ini > 0x120 {
                continue;
            }
            if !vistos.insert(f.ini) {
                continue;
            }
            let instrs = luaria::scan::decode_bytes(
                elf.bytes_at(f.ini, (f.fim - f.ini) as usize).unwrap_or(&[]),
                f.ini,
            );
            let calls: Vec<u64> = instrs
                .iter()
                .filter(|i| i.flow_control() == iced_x86::FlowControl::Call)
                .map(|i| i.near_branch64())
                .collect();
            if calls.len() != 1 || !elf.in_exec(calls[0]) {
                continue;
            }
            let alvo_tam = idx
                .contendo(calls[0])
                .map(|c| c.fim - c.ini)
                .unwrap_or(0);
            let chamadores = tabela.chamadores(f.ini).len();
            achados.push((chamadores, f.ini, f.fim - f.ini, calls[0], alvo_tam));
        }
    }
    achados.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for (n, ini, tam, alvo, alvo_tam) in achados.iter().take(25) {
        println!("[cand2] chamadores={n:<5} {ini:#x} tam={tam} alvo={alvo:#x} (alvo {alvo_tam} bytes)");
    }
}

/// Acha `f_call` (o callback estático que `lua_pcall` passa para `luaD_pcall`):
/// função minúscula que lê `[rsi]` e `[rsi+8]` e faz uma única chamada.
fn cmd_fcall(args: &[String]) {
    let elf = carregar(args.first().filter(|a| !a.starts_with("--")));
    let idx = luaria::eh_frame::Indice::novo(&elf);
    let tabela = luaria::xref::XrefTable::build(&elf);
    let mut achados = Vec::new();
    for f in &idx.funcoes {
        let tam = f.fim - f.ini;
        if tam == 0 || tam > 0x60 {
            continue;
        }
        let bytes = match elf.bytes_at(f.ini, tam as usize) {
            Some(b) => b,
            None => continue,
        };
        let instrs = luaria::scan::decode_bytes(bytes, f.ini);
        let calls: Vec<u64> = instrs
            .iter()
            .filter(|i| i.flow_control() == iced_x86::FlowControl::Call)
            .map(|i| i.near_branch64())
            .collect();
        if calls.len() != 1 || !elf.in_exec(calls[0]) {
            continue;
        }
        // lê dois campos de [rsi] (struct { func, nresults })
        let mut leu0 = false;
        let mut leu8 = false;
        for i in &instrs {
            use iced_x86::{Mnemonic, OpKind, Register};
            if !matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Lea) {
                continue;
            }
            for k in 0..i.op_count() {
                if i.op_kind(k) != OpKind::Memory {
                    continue;
                }
                if i.memory_base() == Register::RSI || i.memory_base() == Register::RDX
                    || i.memory_base() == Register::RCX
                {
                    let d = i.memory_displacement64();
                    if d == 0 {
                        leu0 = true;
                    } else if d == 8 {
                        leu8 = true;
                    }
                }
            }
        }
        if !(leu0 && leu8) {
            continue;
        }
        let tam_alvo = idx.contendo(calls[0]).map(|c| c.fim - c.ini).unwrap_or(0);
        achados.push((f.ini, tam, calls[0], tam_alvo));
    }
    println!("[fcall] {} candidatos", achados.len());
    for (ini, tam, alvo, tam_alvo) in &achados {
        let refs = tabela.referencias(*ini);
        println!(
            "[fcall] {ini:#x} tam={tam} chama {alvo:#x} ({tam_alvo} bytes) refs={}",
            refs.len()
        );
        for r in refs.iter().take(6) {
            let quem = idx.inicio(*r).unwrap_or(0);
            println!("        ref at {r:#x} (fn {quem:#x})");
        }
    }
}

/// Lista as funções da tabela num raio de endereço (para mapear vizinhanças).
fn cmd_around(args: &[String]) {
    let elf = carregar(args.iter().find(|a| !a.starts_with("--") && !a.starts_with("0x")));
    let alvo = parse_hex(&args.iter().find(|a| a.starts_with("0x")).cloned().unwrap_or_else(|| erro("pass 0xaddress")));
    let raio: u64 = args
        .iter()
        .find(|a| a.starts_with("--raio="))
        .and_then(|a| a.trim_start_matches("--raio=").parse().ok())
        .unwrap_or(0x4000);
    let idx = luaria::eh_frame::Indice::novo(&elf);
    for f in &idx.funcoes {
        if f.ini + raio < alvo || f.ini > alvo + raio {
            continue;
        }
        let tam = f.fim - f.ini;
        let primeira = elf
            .bytes_at(f.ini, 8)
            .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        println!("{:#x} tam={:<6} {primeira}", f.ini, tam);
    }
}

/// Acha uma função C da lib base lendo a memória viva:
/// string "nome" -> TString -> nó da tabela de globais -> closure -> ponteiro C.
fn cmd_findglobal(args: &[String]) {
    let nome = args
        .iter()
        .find(|a| !a.starts_with("--") && !a.starts_with("0x"))
        .cloned()
        .unwrap_or_else(|| erro("pass the global name (e.g. pcall)"));
    let pid = args
        .iter()
        .find(|a| a.starts_with("--pid="))
        .and_then(|a| a.trim_start_matches("--pid=").parse().ok())
        .or_else(luaria::process::achar_pid)
        .unwrap_or_else(|| erro("client not found"));
    let alvo = luaria::process::Alvo::novo(pid).unwrap_or_else(|e| erro(&format!("{e}")));

    println!("[glob] pid={pid} base={:#x} searching for {nome:?}", alvo.base);

    // 1. todas as ocorrências da string na memória (candidatas a TString)
    let needle = nome.as_bytes();
    let mut tstrings = Vec::new();
    let mut total_lido = 0u64;
    let faixas = alvo.faixas.borrow().clone();
    for f in faixas.iter().filter(|f| f.perm.starts_with('r')) {
        let mut a = f.ini;
        while a < f.fim {
            let n = (f.fim - a).min(1 << 20) as usize;
            let mut buf = vec![0u8; n];
            if alvo.ler(a, &mut buf).is_ok() {
                total_lido += n as u64;
                for hit in memchr::memmem::find_iter(&buf, needle) {
                    let va = a + hit as u64;
                    // confere o TString: len em +0xc, dados em +0x10
                    if let Ok(len) = alvo.u32_em(va.wrapping_sub(0x10) + 0xc) {
                        if len as usize == nome.len() {
                            tstrings.push(va - 0x10);
                        }
                    }
                }
            }
            a += n as u64;
        }
    }
    tstrings.sort_unstable();
    tstrings.dedup();
    println!("[glob] li {} MB, {} TStrings candidatas", total_lido / 1_048_576, tstrings.len());

    // 2. nós de tabela: qword == TString* seguido de tt == 5 (LUA_TSTRING)
    for ts in tstrings.iter().take(64) {
        let pat = ts.to_le_bytes();
        for f in faixas.iter().filter(|f| f.perm.starts_with('r')) {
            let mut a = f.ini;
            while a < f.fim {
                let n = (f.fim - a).min(1 << 20) as usize;
                let mut buf = vec![0u8; n];
                if alvo.ler(a, &mut buf).is_ok() {
                    for hit in memchr::memmem::find_iter(&buf, &pat) {
                        let pos = a + hit as u64;
                        // tt da chave em pos+8
                        if alvo.u32_em(pos + 8).unwrap_or(0) != 5 {
                            continue;
                        }
                        // valor em pos+0x10
                        let vtt = alvo.u32_em(pos + 0x18).unwrap_or(0);
                        let vptr = alvo.u64_em(pos + 0x10).unwrap_or(0);
                        if vtt != 6 && vtt != 7 {
                            continue; // função (C ou Lua)
                        }
                        println!("[glob] node {pos:#x}: value tt={vtt} ptr={vptr:#x}");
                        // closure: procura um ponteiro de código nos primeiros 0x40 bytes
                        for off in (0..0x40).step_by(8) {
                            if let Ok(p) = alvo.u64_em(vptr + off) {
                                if p > alvo.base && p < alvo.exec.1 {
                                    println!("        closure+{off:#x} -> code {p:#x} (offset +{:#x})", p - alvo.base);
                                }
                            }
                        }
                    }
                }
                a += n as u64;
            }
        }
    }
}

/// Amostra o RIP de todas as threads e monta um histograma por função.
/// Serve para achar o interpretador (função mais quente) sem símbolos.
fn cmd_prof(args: &[String]) {
    let segs: u64 = args
        .iter()
        .find(|a| !a.starts_with("--") && !a.starts_with("0x"))
        .and_then(|a| a.parse().ok())
        .unwrap_or(10);
    let pid = args
        .iter()
        .find(|a| a.starts_with("--pid="))
        .and_then(|a| a.trim_start_matches("--pid=").parse().ok())
        .or_else(luaria::process::achar_pid)
        .unwrap_or_else(|| erro("client not found"));
    let alvo = luaria::process::Alvo::novo(pid).unwrap_or_else(|e| erro(&format!("{e}")));
    let elf = luaria::elf::Elf::open(&alvo.caminho).unwrap_or_else(|e| erro(&format!("{e}")));
    let idx = luaria::eh_frame::Indice::novo(&elf);

    println!("[prof] sampling pid={pid} for {segs}s");
    let mut hist: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut retornos: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mut total = 0u64;
    let fim = std::time::Instant::now() + std::time::Duration::from_secs(segs);
    while std::time::Instant::now() < fim {
        for tid in alvo.tids() {
            if let Some((rip, rsp)) = regs_rip(tid) {
                if rip >= alvo.exec.0 && rip < alvo.exec.1 {
                    // a tabela .eh_frame é indexada por endereço de arquivo
                    let off = rip - alvo.base;
                    let base = idx.inicio(off).unwrap_or(off);
                    *hist.entry(base).or_insert(0) += 1;
                    total += 1;
                    if base == 0x66fa0df {
                        let mut buf = [0u8; 512];
                        if alvo.ler(rsp, &mut buf).is_ok() {
                            for i in 0..64 {
                                let q = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
                                if q > alvo.exec.0 && q < alvo.exec.1 {
                                    let off = q - alvo.base;
                                    let f = idx.inicio(off).unwrap_or(off);
                                    *retornos.entry(f).or_insert(0) += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let mut v: Vec<(u64, u64)> = hist.into_iter().collect();
    v.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    println!("[prof] {} samples in payload", total);
    for (f, n) in v.iter().take(15) {
        let tam = idx.fim(*f).unwrap_or(0).saturating_sub(*f);
        let pct = 100.0 * *n as f64 / total.max(1) as f64;
        println!("  {f:#x} tam={tam:<7} {n:>6} amostras ({pct:.1}%)");
    }
    let mut r: Vec<(u64, u64)> = retornos.into_iter().collect();
    r.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    println!("[prof] returns on the luau_execute stack (who calls the interpreter):");
    for (f, n) in r.iter().take(10) {
        let tam = idx.fim(*f).unwrap_or(0).saturating_sub(*f);
        println!("  {f:#x} tam={tam:<7} {n:>5}x");
    }
}

fn regs_rip(tid: i32) -> Option<(u64, u64)> {
    #[repr(C)]
    #[derive(Default)]
    struct UserRegs {
        r15: u64, r14: u64, r13: u64, r12: u64, rbp: u64, rbx: u64, r11: u64, r10: u64,
        r9: u64, r8: u64, rax: u64, rcx: u64, rdx: u64, rsi: u64, rdi: u64, orig_rax: u64,
        rip: u64, cs: u64, eflags: u64, rsp: u64, ss: u64, fs_base: u64, gs_base: u64,
        ds: u64, es: u64, fs: u64, gs: u64,
    }
    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    }
    let mut regs = UserRegs::default();
    unsafe {
        if ptrace(16, tid, std::ptr::null_mut(), std::ptr::null_mut()) != 0 {
            return None;
        }
        let mut st = 0;
        extern "C" {
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        }
        waitpid(tid, &mut st, 0);
        let ok = ptrace(
            12,
            tid,
            std::ptr::null_mut(),
            &mut regs as *mut UserRegs as *mut u8,
        ) == 0;
        ptrace(17, tid, std::ptr::null_mut(), std::ptr::null_mut());
        if ok {
            Some((regs.rip, regs.rsp))
        } else {
            None
        }
    }
}

/// Executa um script Lua de verdade: luau_load + luaD_call por chamada remota,
/// com todas as threads paradas. O script é embrulhado em `pcall` pelo lado do
/// Lua, então erro de script não derruba o cliente.
fn cmd_exec(args: &[String]) {
    let caminho = args
        .iter()
        .find(|a| !a.starts_with("--") && !a.starts_with("0x"))
        .cloned()
        .unwrap_or_else(|| erro("usage: luaria-cli exec <script.lua> [--pid=N]"));
    let codigo = std::fs::read_to_string(&caminho)
        .unwrap_or_else(|e| erro(&format!("could not read {caminho}: {e}")));
    let mut motor = match args.iter().find(|a| a.starts_with("--pid=")) {
        Some(p) => {
            let pid: i32 = p.trim_start_matches("--pid=").parse().unwrap_or(0);
            luaria::engine::Motor::conectar_pid(pid)
        }
        None => luaria::engine::Motor::conectar(),
    }
    .unwrap_or_else(|e| erro(&e.to_string()));
    println!(
        "[exec] pid={} luau_load=+{:#x} luaD_call=+{:#x}",
        motor.pid,
        motor.anchors.luau_load.unwrap_or(0),
        motor.anchors.lua_d_call.unwrap_or(0)
    );
    match motor.executar(&codigo) {
        Ok(log) => {
            for l in log {
                println!("[exec] {l}");
            }
            println!("[exec] ok");
            // RESTAURA JÁ (backup): em LUARIA_RICH o restore pré-soltura dentro
            // do motor já rodou com as threads paradas; aqui só quando não rodou.
            if !motor.restaurado.get() {
                match motor.restaurar_texto() {
                    Ok(n) => println!("[exec] texto do jogo restaurado ({n} janelas)"),
                    Err(e) => println!("[exec] WARNING restaurar texto: {e}"),
                }
            }
            // Deixa o jogo vivo por alguns segundos: o anel do CreatorOutput
            // só dá flush periódico.
            let settle: u64 = std::env::var("LUARIA_SETTLE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(12);
            if settle > 0 {
                std::thread::sleep(std::time::Duration::from_secs(settle));
            }
            servir_ponte(&motor, args.iter().any(|a| a == "--ficar"));
        }
        Err(e) => erro(&e.to_string()),
    }
}

/// Atende os pedidos HTTP do jogo até ficar ocioso. Sem `--ficar`, sai após `OCIOSO_PONTE`
/// sem pedido novo; com ele, só Ctrl-C encerra.
fn servir_ponte(motor: &luaria::engine::Motor, ficar: bool) {
    let Some(anel) = motor.anel_ponte() else { return };
    let vigia = match luaria::ponte::Vigia::iniciar(motor.pid, anel, luaria::ponte::atender_padrao) {
        Ok(vigia) => vigia,
        Err(luaria::ponte::ErroPonte::JaAtendido) => {
            println!("[ponte] the luaria UI already serves pid {}", motor.pid);
            return;
        }
        Err(e) => {
            println!("[ponte] did not start: {e:?}");
            return;
        }
    };
    let fim = if ficar { "Ctrl-C encerra" } else { "sai ocioso" };
    println!("[ponte] serving pid {} ({fim})", motor.pid);
    let mut ultimo_pedido = Instant::now();
    let mut atendidos = vigia.pedidos_atendidos();
    while !vigia.terminou() {
        std::thread::sleep(Duration::from_millis(100));
        if vigia.pedidos_atendidos() != atendidos {
            atendidos = vigia.pedidos_atendidos();
            ultimo_pedido = Instant::now();
        }
        if !ficar && ultimo_pedido.elapsed() >= OCIOSO_PONTE {
            break;
        }
    }
    match vigia.parar() {
        Ok(()) => println!("[ponte] ended after {atendidos} request(s)"),
        Err(e) => println!("[ponte] stopped: {e:?}"),
    }
}

fn cmd_captura(args: &[String]) {
    let pid: i32 = args
        .iter()
        .find_map(|a| a.strip_prefix("--pid="))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| erro("usage: luaria-cli captura --pid=<pid>"));
    let mut motor = luaria::engine::Motor::conectar_pid(pid).unwrap_or_else(|e| erro(&e.to_string()));
    let mut log = Vec::new();
    match motor.capturar_load(&mut log) {
        Ok(()) => {
            for l in log {
                println!("[captura] {l}");
            }
        }
        Err(e) => erro(&e.to_string()),
    }
}

/// Compila um script e mostra o chunk remapeado, sem precisar do cliente.
/// Serve para conferir o parser/remapeamento offline.
fn cmd_chunk(args: &[String]) {
    let caminho = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| erro("usage: luaria-cli chunk <script.lua> [--sem-remapear]"));
    let codigo = std::fs::read_to_string(&caminho)
        .unwrap_or_else(|e| erro(&format!("could not read {caminho}: {e}")));
    let fonte = format!("return pcall(function()\n{codigo}\nend)\n");
    let bruto = luaria::engine::compilar(&fonte).unwrap_or_else(|e| erro(&e));
    println!("compilado: {} bytes", bruto.len());
    if args.iter().any(|a| a == "--sem-remapear") {
        hex_dump(&bruto);
        return;
    }
    let mapa = match args.iter().find(|a| a.starts_with("--mapa=")) {
        Some(m) => {
            // mapa lido de um arquivo "idx byte" por linha (saída de opcodes)
            let txt = std::fs::read_to_string(m.trim_start_matches("--mapa=")).unwrap_or_else(|e| erro(&e.to_string()));
            luaria::opcodes::Mapa::do_texto(&txt).unwrap_or_else(|e| erro(&e))
        }
        None => erro("missing --mapa=<file> (output of `luaria-cli opcodes`)"),
    };
    let saida = luaria::opcodes::remapear(&bruto, &mapa).unwrap_or_else(|e| erro(&e));
    let protos = luaria::opcodes::percorrer(&saida).unwrap_or_else(|e| erro(&e));
    for (i, p) in protos.iter().enumerate() {
        println!("proto {i}: {} palavras", p.sizecode);
        hex_dump(&saida[p.codigo.clone()]);
    }
}

fn hex_dump(b: &[u8]) {
    for linha in b.chunks(16) {
        let s: Vec<String> = linha.iter().map(|x| format!("{x:02x}")).collect();
        println!("  {}", s.join(" "));
    }
}

/// Mostra o embaralhamento de opcodes deste build: o byte que a VM do cliente
/// espera para cada opcode do compilador.
fn cmd_opcodes(args: &[String]) {
    let motor = match args.iter().find(|a| a.starts_with("--pid=")) {
        Some(p) => {
            let pid: i32 = p.trim_start_matches("--pid=").parse().unwrap_or(0);
            luaria::engine::Motor::conectar_pid(pid)
        }
        None => luaria::engine::Motor::conectar(),
    }
    .unwrap_or_else(|e| erro(&e.to_string()));
    let mapa = motor.mapa_opcodes().unwrap_or_else(|e| erro(&e.to_string()));
    for (i, nome) in luaria::opcodes::OPS_ENUM.iter().enumerate() {
        println!("{i:2} {nome:16} -> {:#04x}", mapa.por_enum[i]);
    }
}
/// Injeta o hook de captura do undump (0x271a0f8): salva rsi (descriptor) em
/// base+0x6dac800 e rdx (buffer de saída) em base+0x6dac800+16, para o
/// `carregar` ler o Proto* da desserialização em out+0x10. O trampoline vive
/// na cave rwx base+0x6dac610 (medida no payload 3222).
fn cmd_hook_undump(args: &[String]) {
    let pid: i32 = args
        .iter()
        .find_map(|a| a.strip_prefix("--pid="))
        .and_then(|v| v.parse().ok())
        .or_else(luaria::process::achar_pid)
        .unwrap_or_else(|| erro("usage: luaria-cli hook-undump [--pid=N]"));
    let alvo = luaria::process::Alvo::novo(pid).unwrap_or_else(|e| erro(&format!("could not open pid {pid}: {e}")));
    let off = 0x271_a0f8u64; // FN_UNDUMP do build 3222
    let fn_addr = alvo.base + off;
    let globals = alvo.base + 0x6dac_800; // OFF_GLOBALS_UNDUMP do build 3222
    let tramp = alvo.base + 0x6dac_610;
    // prólogo medido do undump 3222: push rbp; mov rsp,rbp; push r15/r14/r13/r12/rbx; sub rsp,0x38
    let prologo: [u8; 17] = [
        0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x38,
    ];
    let atual = alvo.bytes(fn_addr, 17).unwrap_or_else(|e| erro(&format!("undump unreadable: {e}")));
    // Reinstalação: se o entry já está patcheado (jmp), o prólogo é o conhecido;
    // reescreve trampoline+patch de qualquer forma (corrige o back-jump).
    let ja_patched = atual[0] == 0xe9;
    if !ja_patched && atual != prologo {
        let hx: Vec<String> = atual.iter().map(|b| format!("{b:02x}")).collect();
        erro(&format!("undump prologue mismatch at +{off:#x}: {}", hx.join(" ")));
    }
    let cave = alvo.bytes(tramp, 64).unwrap_or_default();
    if cave.iter().any(|&b| b != 0) {
        let hx: Vec<String> = cave.iter().map(|b| format!("{b:02x}")).collect();
        println!("[hook-undump] WARNING: cave at {tramp:#x} is not zero: {}", hx.join(" "));
    }
    let paradas = alvo.parar_com_guarda();
    let mut t: Vec<u8> = Vec::with_capacity(64);
    // movabs rax, &globals[16]; mov [rax], rdx   (output)
    t.extend_from_slice(&[0x48, 0xb8]);
    t.extend_from_slice(&(globals + 16).to_le_bytes());
    t.extend_from_slice(&[0x48, 0x89, 0x10]);
    // movabs rax, &globals[0]; mov [rax], rsi    (descriptor)
    t.extend_from_slice(&[0x48, 0xb8]);
    t.extend_from_slice(&globals.to_le_bytes());
    t.extend_from_slice(&[0x48, 0x89, 0x30]);
    // prólogo roubado + jmp de volta para undump+0x11. O jmp (E9 rel32, 5 bytes)
    // fica em tramp+t.len(); o rel32 é relativo à PRÓXIMA instrução
    // (tramp+t.len()+5), então back = destino - (tramp+t.len()+5).
    t.extend_from_slice(&prologo);
    let back = (fn_addr + 0x11) as i64 - (tramp + t.len() as u64 + 5) as i64;
    t.extend_from_slice(&[0xe9]);
    t.extend_from_slice(&(back as i32).to_le_bytes());
    // patch no undump: jmp trampoline + nops no resto do prólogo
    let rel = tramp as i64 - (fn_addr + 5) as i64;
    let mut patch = vec![0x90u8; 17];
    patch[0] = 0xe9;
    patch[1..5].copy_from_slice(&(rel as i32).to_le_bytes());
    // Hook #2: em 0x25232c4 (logo após `call *0x8(%rax)` do método virtual de
    // desserialização) rax = Proto* retornado. Em 0x25232c8 `mov 0x0(%r13),%rax`
    // o sobrescreve. Patchamos 0x25232c4 c/ jmp p/ uma cave que salva rax (Proto)
    // em globals+40 e o local da stack [rbp-0x38..rbp-0x28] em globals+48..0x70,
    // depois replaya as instruções roubadas (mov rax,[r13]; cmp rax,[rbp-0x30])
    // e volta para 0x25232cc (jne).
    let deser_hook = alvo.base + 0x252_32c4;
    let deser_cave = alvo.base + 0x6dac_680; // cave após o trampoline do undump
    let atual2 = alvo.bytes(deser_hook, 5).unwrap_or_default();
    let ja_patched2 = !atual2.is_empty() && atual2[0] == 0xe9;
    let mut t2: Vec<u8> = Vec::with_capacity(64);
    // movabs rcx, &globals[40]; mov [rcx], rax   (rax = Proto)
    t2.extend_from_slice(&[0x48, 0xb9]);
    t2.extend_from_slice(&(globals + 40).to_le_bytes());
    t2.extend_from_slice(&[0x48, 0x89, 0x01]);
    // mov rdx, rbp; movups xmm0,[rdx-0x38]; movups [rcx+8],xmm0  (local[0..16])
    t2.extend_from_slice(&[0x48, 0x89, 0xea]);
    t2.extend_from_slice(&[0x0f, 0x10, 0x42, 0xc8]);
    t2.extend_from_slice(&[0x0f, 0x11, 0x41, 0x08]);
    // mov rdx,[rdx-0x28]; mov [rcx+24],rdx        (local[0x10])
    t2.extend_from_slice(&[0x48, 0x8b, 0x52, 0xd8]);
    t2.extend_from_slice(&[0x48, 0x89, 0x51, 0x18]);
    // replay roubado: mov rax,[r13] (49 8b 45 00); cmp rax,[rbp-0x30] (48 3b 45 d0)
    t2.extend_from_slice(&[0x49, 0x8b, 0x45, 0x00]);
    t2.extend_from_slice(&[0x48, 0x3b, 0x45, 0xd0]);
    // jmp de volta para 0x25232cc (jne 25232e0)
    let back2 = (alvo.base + 0x252_32cc) as i64 - (deser_cave + t2.len() as u64 + 5) as i64;
    t2.extend_from_slice(&[0xe9]);
    t2.extend_from_slice(&(back2 as i32).to_le_bytes());
    let rel2 = deser_cave as i64 - (deser_hook + 5) as i64;
    let mut patch2 = vec![0x90u8; 5];
    patch2[0] = 0xe9;
    patch2[1..5].copy_from_slice(&(rel2 as i32).to_le_bytes());
    // Hook #3: captura o objeto desserializador (rdi) ANTES do call virtual.
    // Em 0x25232b5 `mov rdi,[rbp-0x38]` carrega o objeto; em 0x25232b9
    // `test rdi,rdi; je +6` (5 bytes) é substituído por jmp p/ uma cave que
    // salva rdi em globals+0x80 e volta p/ 0x25232be (`mov rax,[rdi]`).
    let obj_hook = alvo.base + 0x252_32b9;
    let obj_cave = alvo.base + 0x6dac_6b0; // cave livre após deser_cave
    let mut t3: Vec<u8> = Vec::with_capacity(64);
    // movabs rcx, &globals[0x80]; mov [rcx], rdi   (obj)
    t3.extend_from_slice(&[0x48, 0xb9]);
    t3.extend_from_slice(&(globals + 0x80).to_le_bytes());
    t3.extend_from_slice(&[0x48, 0x89, 0x39]);
    // mov rax, [rdi]   (rax = [obj] = vtable no instante do call)
    t3.extend_from_slice(&[0x48, 0x8b, 0x07]);
    // movabs rcx, &globals[0x88]; mov [rcx], rax   (vtable)
    t3.extend_from_slice(&[0x48, 0xb9]);
    t3.extend_from_slice(&(globals + 0x88).to_le_bytes());
    t3.extend_from_slice(&[0x48, 0x89, 0x01]);
    // mov rdx, [rax+8]   (rdx = método virtual)
    t3.extend_from_slice(&[0x48, 0x8b, 0x50, 0x08]);
    // movabs rcx, &globals[0x90]; mov [rcx], rdx   (método)
    t3.extend_from_slice(&[0x48, 0xb9]);
    t3.extend_from_slice(&(globals + 0x90).to_le_bytes());
    t3.extend_from_slice(&[0x48, 0x89, 0x11]);
    // jmp de volta para 0x25232be
    let back3 = (alvo.base + 0x252_32be) as i64 - (obj_cave + t3.len() as u64 + 5) as i64;
    t3.extend_from_slice(&[0xe9]);
    t3.extend_from_slice(&(back3 as i32).to_le_bytes());
    let rel3 = obj_cave as i64 - (obj_hook + 5) as i64;
    let mut patch3 = vec![0x90u8; 5];
    patch3[0] = 0xe9;
    patch3[1..5].copy_from_slice(&(rel3 as i32).to_le_bytes());
    let r = (|| {
        alvo.escrever(tramp, &t)?;
        alvo.escrever(fn_addr, &patch)?;
        alvo.escrever(deser_cave, &t2)?;
        alvo.escrever(deser_hook, &patch2)?;
        alvo.escrever(obj_cave, &t3)?;
        alvo.escrever(obj_hook, &patch3)?;
        // restaura o ret de 252326d (0x25232df) caso um install anterior tenha
        // deixado um jmp lá — senão o ret cai na cave com r13=tam e dá SIGSEGV.
        alvo.escrever(alvo.base + 0x252_32df, &[0xc3])
    })();
    drop(paradas);
    r.unwrap_or_else(|e| erro(&format!("write failed: {e}")));
    println!(
        "[hook-undump] installed: tramp={tramp:#x} ({} bytes), globals={globals:#x}, undump=+{off:#x}, deser_hook={deser_hook:#x} cave={deser_cave:#x} ({} bytes) obj_hook={obj_hook:#x} obj_cave={obj_cave:#x} ({} bytes) ja_patched2={ja_patched2}",
        t.len(),
        t2.len(),
        t3.len()
    );
}

fn hexb(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

/// Bancada de RE do undump: anexa no cliente, para as threads, chama o undump
/// (ou o FN_CARREGAR) DIRETO com um chunk arbitrário e despeja o buffer de saída
/// cru + cada slot dereferenciado. Loop de ~1s: sem sonda, sem brake hook, sem
/// relançar o Mocktail. `--fn=undump` (default) não precisa de lua_State;
/// `--fn=carregar` varre os registradores da thread atrás de um L plausível e
/// requer o hook-undump instalado (lê out_ptr de base+0x6dac816).
fn cmd_undump_probe(args: &[String]) {
    let pid: i32 = args
        .iter()
        .find_map(|a| a.strip_prefix("--pid="))
        .and_then(|v| v.parse().ok())
        .or_else(luaria::process::achar_pid)
        .unwrap_or_else(|| erro("usage: luaria-cli undump-probe [--pid=N] --chunk=FILE [--fn=undump|carregar] [--nome==luaria]"));
    let chunk_path = args
        .iter()
        .find_map(|a| a.strip_prefix("--chunk="))
        .unwrap_or_else(|| erro("undump-probe requer --chunk=FILE (bytecode compilado)"));
    let mut chunk = std::fs::read(chunk_path).unwrap_or_else(|e| erro(&format!("could not read {chunk_path}: {e}")));
    let modo = args.iter().find_map(|a| a.strip_prefix("--fn=")).unwrap_or("undump");
    let nome_arg = args.iter().find_map(|a| a.strip_prefix("--nome=")).unwrap_or("=luaria");
    // o loader interno exige o trailer de 40 bytes (A@0, B=A^magic@8, C@16, D@36);
    // luau-compile --binary não emite, então anexamos (a=c=d=0).
    if !args.iter().any(|a| a == "--sem-container") && chunk.len() >= 0x28 {
        let magic: u32 = 0x946ac432;
        let a: u32 = 0;
        let b = a ^ magic;
        let mut tr = Vec::with_capacity(40);
        tr.extend_from_slice(&a.to_le_bytes());
        tr.extend_from_slice(&[0u8; 4]);
        tr.extend_from_slice(&b.to_le_bytes());
        tr.extend_from_slice(&[0u8; 4]);
        tr.extend_from_slice(&0u32.to_le_bytes());
        tr.extend_from_slice(&[0u8; 16]);
        tr.extend_from_slice(&0u32.to_le_bytes());
        chunk.extend_from_slice(&tr);
    }

    let alvo = luaria::process::Alvo::novo(pid).unwrap_or_else(|e| erro(&format!("could not open pid {pid}: {e}")));
    let elf = luaria::Elf::open(&alvo.caminho).unwrap_or_else(|e| erro(&format!("elf {}: {e}", alvo.caminho)));

    let paradas = alvo.parar_com_guarda();
    if paradas.tids.is_empty() {
        erro("no threads stopped");
    }
    // thread não-Main com rsp válido (qualquer worker parado serve de trampoline)
    let tid = paradas
        .tids
        .iter()
        .copied()
        .find(|t| alvo.nome_thread(*t).map(|n| n != "Main").unwrap_or(true))
        .unwrap_or(paradas.tids[0]);
    let sessao = luaria::remote::Sessao::ja_parada(tid).unwrap_or_else(|e| erro(&format!("sessao {tid}: {e}")));

    let trap_pg = alvo.pagina_livre().unwrap_or(alvo.exec.0);
    let trap = luaria::remote::preparar_trap(&alvo, trap_pg).unwrap_or_else(|e| erro(&format!("trap: {e}")));
    let tam = chunk.len() + 0x2000;
    let mmap_off = luaria::plt::Imports::load(&elf)
        .stub("mmap")
        .unwrap_or_else(|| erro("payload does not import mmap"));
    let region = sessao
        .chamar(&alvo, alvo.base + mmap_off as u64, [0, tam as u64, 3, 0x22, u64::MAX, 0], trap, 0)
        .unwrap_or_else(|e| erro(&format!("remote mmap failed: {e}")));
    if region == 0 || region >= 0x8000_0000_0000 {
        erro(&format!("bad mmap {region:#x}"));
    }
    let nome = region + 0x80;
    let desc = region + 0x100;
    let out = region + 0x200;
    let dados = region + 0x1000;
    alvo.escrever(nome, nome_arg.as_bytes()).unwrap_or_else(|e| erro(&e.to_string()));
    alvo.escrever(nome + nome_arg.len() as u64, &[0]).ok();
    let mut d = [0u8; 0x20];
    d[0..8].copy_from_slice(&nome.to_le_bytes());
    d[8..16].copy_from_slice(&dados.to_le_bytes());
    d[16..24].copy_from_slice(&(chunk.len() as u64).to_le_bytes());
    alvo.escrever(desc, &d).unwrap_or_else(|e| erro(&e.to_string()));
    alvo.escrever(out, &[0u8; 0x80]).unwrap_or_else(|e| erro(&e.to_string()));
    alvo.escrever(dados, &chunk).unwrap_or_else(|e| erro(&e.to_string()));

    // anchors do build 3222
    const FN_CARREGAR: u64 = 0x271_9e6e;
    const FN_UNDUMP: u64 = 0x271_a0f8;
    const FN_UNDUMP_CACHE: u64 = 0x744_eb80;
    const OFF_GLOBALS_UNDUMP: u64 = 0x6dac_800;

    let out_ptr = if modo == "carregar" {
        let l = achar_lua_state(&alvo, tid).unwrap_or_else(|e| erro(&e));
        let st = sessao
            .chamar(&alvo, alvo.base + FN_CARREGAR, [l, nome, dados, chunk.len() as u64, 9, 0], trap, 0)
            .unwrap_or_else(|e| erro(&format!("FN_CARREGAR: {e}")));
        println!("[probe] fn=carregar L={l:#x} status={st}");
        // a cache 4707f50 grava o Proto em base+0x744eb80 (keyed pelo hash); despeja
        // a estrutura e dereferencia cada slot para achar o Proto.
        let cache = alvo.base + 0x744_eb80;
        let cd = alvo.bytes(cache, 0x80).unwrap_or_else(|_| vec![0; 0x80]);
        println!("[probe] cache[0..0x80]={}", hexb(&cd));
        for off in (0..0x80u64).step_by(8) {
            let p = u64::from_le_bytes(cd[off as usize..off as usize + 8].try_into().unwrap());
            if p >= 0x10_000 && alvo.dentro_do_processo(p) {
                let t = alvo.bytes(p, 0x20).unwrap_or_else(|_| vec![0; 0x20]);
                println!("[probe]   cache+{off:#04x} -> {p:#x}: {}", hexb(&t));
            }
        }
        let g = alvo.u64_em(alvo.base + OFF_GLOBALS_UNDUMP + 16).unwrap_or(0);
        if g != 0 { g } else { out }
    } else {
        let st = sessao
            .chamar(&alvo, alvo.base + FN_UNDUMP, [alvo.base + FN_UNDUMP_CACHE, desc, out, 0, 0, 0], trap, 0)
            .unwrap_or_else(|e| erro(&format!("undump: {e}")));
        println!("[probe] fn=undump status={st} region={region:#x} desc={desc:#x} out={out:#x} chunk={} bytes", chunk.len());
        out
    };

    let outdump = alvo.bytes(out_ptr, 0x80).unwrap_or_else(|_| vec![0; 0x80]);
    println!("[probe] out_ptr={out_ptr:#x} out[0..0x80]={}", hexb(&outdump));
    let trailer = u32::from_le_bytes(outdump[0..4].try_into().unwrap());
    let magic = u32::from_le_bytes(outdump[4..8].try_into().unwrap());
    println!("[probe] out+0x00 trailer={trailer:#x} out+0x04 magic={magic:#x}");
    for off in (0..0x80u64).step_by(8) {
        let p = u64::from_le_bytes(outdump[off as usize..off as usize + 8].try_into().unwrap());
        if p >= 0x10_000 && alvo.dentro_do_processo(p) {
            let t = alvo.bytes(p, 0x20).unwrap_or_else(|_| vec![0; 0x20]);
            let asc: String = t.iter().map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect();
            let s = alvo
                .u32_em(p + 0x14)
                .ok()
                .filter(|&len| len > 0 && len < 4096)
                .and_then(|len| alvo.bytes(p + 0x18, len as usize).ok())
                .map(|b| String::from_utf8_lossy(&b).to_string())
                .unwrap_or_default();
            let extra = if s.is_empty() { String::new() } else { format!(" str={s:?}") };
            println!("[probe]   out+{off:#04x} -> {p:#x}: {} | {}{extra}", hexb(&t), asc);
        } else {
            println!("[probe]   out+{off:#04x} = {p:#x}");
        }
    }
    drop(paradas);
}

/// Varre os registradores de uma thread parada atrás de um lua_State plausível:
/// `[L+0x18]` (G) é ponteiro do processo e `[L+0x28]` (top) dentro da pilha.
fn achar_lua_state(alvo: &luaria::process::Alvo, tid: i32) -> Result<u64, String> {
    #[repr(C)]
    struct R {
        v: [u64; 27],
    }
    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    }
    let mut r = R { v: [0; 27] };
    if unsafe { ptrace(12, tid, std::ptr::null_mut(), &mut r as *mut R as *mut u8) } != 0 {
        return Err("GETREGS failed".into());
    }
    for &v in r.v.iter() {
        if v < 0x10_000 || !alvo.dentro_do_processo(v) {
            continue;
        }
        let g = alvo.u64_em(v + 0x18).unwrap_or(0);
        if g == 0 || !alvo.dentro_do_processo(g) {
            continue;
        }
        let top = alvo.u64_em(v + 0x28).unwrap_or(0);
        let stack = alvo.u64_em(v + 0x30).unwrap_or(0);
        if top >= stack && top.saturating_sub(stack) <= 0x100_000 {
            return Ok(v);
        }
    }
    for &v in r.v.iter() {
        if v < 0x10_000 || !alvo.dentro_do_processo(v) {
            continue;
        }
        let g = alvo.u64_em(v + 0x18).unwrap_or(0);
        if g != 0 && alvo.dentro_do_processo(g) {
            return Ok(v);
        }
    }
    Err("no plausible lua_State in thread registers".into())
}

// ============================================================================
// thread-probe: prova de conceito do caminho "thread PRÓPRIA" como veículo das
// chamadas remotas, em vez de estacionar um worker do jogo (o frame suspenso
// desse worker é a vítima do GC = H1). Cria uma thread no processo alvo com o
// shellcode de clone validado (keystone), deixa-a estacionada e dirige essa
// thread pelo MESMO mecanismo `Sessao::chamar` que hoje usa o worker emprestado.
//
// Shellcode A' = SHELLCODE_A do keystone + caminho do pai que devolve o tid da
// criança num slot e retorna (em vez de girar para sempre), para poder rodar via
// `chamar` (que precisa do int3 de retorno).
//   [rdi]    = SpawnConfig { child_stack(top), child_fn, child_arg, &tid_slot }
// Marcadores embutidos (o `chamar` engole SIGSEGV como Ok(0), então o único
// regresso fiel é O QUE FOI ESCRITO NA MEMÓRIA):
//   [tid+8]  = marker1: child_stack, gravada ANTES do syscall (prólogo correu)
//   [tid+16] = marker2: rax bruto do clone, gravada IMEDIATAMENTE após ( syscall
//              correu; vale p/ pai E criança — basta "≠ sentinela" como prova)
//   [tid]    = store final do pai (só o pai grava)
// REX/ModRM à mão; os testes + objdump guardam os bytes (já pegamos 3 bugs de
// encoding: JE≠JLE, xor r10d real, r8/tls zerado).
const SHELLCODE_CLONE: [u8; 79] = [
    0x48, 0x8B, 0x1F, //  0: mov rbx,[rdi]        ; child_stack top
    0x48, 0x8B, 0x6F, 0x08, //  3: mov rbp,[rdi+8]   ; child_fn
    0x4C, 0x8B, 0x67, 0x10, //  7: mov r12,[rdi+16]  ; child_arg
    0x4C, 0x8B, 0x6F, 0x18, // 11: mov r13,[rdi+24]  ; &tid_slot (cedo)
    0x49, 0x89, 0x5D, 0x08, // 15: mov [r13+8],rbx   ; MARKER1 (prólogo correu)
    0x48, 0x83, 0xEB, 0x10, // 19: sub rbx,16
    0x48, 0x89, 0x2B, // 23: mov [rbx],rbp
    0x4C, 0x89, 0x63, 0x08, // 26: mov [rbx+8],r12
    0xB8, 0x38, 0x00, 0x00, 0x00, // 30: mov eax,56   ; SYS_clone
    0xBF, 0x00, 0x0D, 0x01, 0x00, // 35: mov edi,0x10D00 (VM|FILES|SIGHAND|THREAD)
    0x48, 0x89, 0xDE, // 40: mov rsi,rbx
    0x31, 0xD2, // 43: xor edx,edx            ; parent_tidptr=0
    0x45, 0x31, 0xD2, // 45: xor r10d,r10d     ; child_tidptr=0 (REX.R+B)
    0x45, 0x31, 0xC0, // 48: xor r8d,r8d       ; tls=0
    0x0F, 0x05, // 51: syscall
    0x49, 0x89, 0x45, 0x10, // 53: mov [r13+16],rax  ; MARKER2 (rax bruto)
    0x48, 0x85, 0xC0, // 57: test rax,rax
    0x74, 0x0B, // 60: je +11 -> 73 (child). JE: clone falho é negativo
    0x49, 0x89, 0x45, 0x00, // 62: mov [r13],rax     ; parent: store tid
    0x31, 0xC0, // 66: xor eax,eax
    0xC3, // 68: ret (chamar volta pelo int3)
    0x90, 0x90, 0x90, 0x90, // 69: padding até 73
    0x31, 0xED, // 73: child: xor ebp,ebp
    0x58, // 75: pop rax
    0x5F, // 76: pop rdi
    0xFF, 0xE0, // 77: jmp rax
];
const SHELLCODE_EXEC: [u8; 35] = [
    0x48, 0x89, 0xFB, // mov rbx,rdi
    0x48, 0x8B, 0x03, // mov rax,[rbx]
    0x48, 0x8B, 0x7B, 0x08, // mov rdi,[rbx+8]
    0x48, 0x8B, 0x73, 0x10, // mov rsi,[rbx+16]
    0x48, 0x8B, 0x53, 0x18, // mov rdx,[rbx+24]
    0x48, 0x8B, 0x4B, 0x20, // mov rcx,[rbx+32]
    0x4C, 0x8B, 0x43, 0x28, // mov r8,[rbx+40]
    0x4C, 0x8B, 0x63, 0x30, // mov r12,[rbx+48]
    0xFF, 0xD0, // call rax
    0x41, 0xFF, 0xE4, // jmp r12
];

fn tp_regs(tid: i32) -> Option<[u64; 27]> {
    #[repr(C)]
    struct R {
        v: [u64; 27],
    }
    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    }
    let mut r = R { v: [0; 27] };
    (unsafe { ptrace(12, tid, std::ptr::null_mut(), &mut r as *mut R as *mut u8) } == 0)
        .then_some(r.v)
}

fn cmd_thread_probe(args: &[String]) {
    // erro() sai sem rodar Drops: por isso o corpo vive em thread_probe(), que
    // devolve Result e deixa as guardas (Paradas/Sessao) soltarem em TODOS os
    // caminhos antes de reportar — senão, num erro depois de um `chamar`, a
    // thread emprestada fica com rip no trap (executa zero) e os workers ficam
    // anexados (cliente congelado).
    if let Err(e) = thread_probe(args) {
        erro(&e);
    }
}

fn thread_probe(args: &[String]) -> Result<(), String> {
    let pid: i32 = args
        .iter()
        .find_map(|a| a.strip_prefix("--pid="))
        .and_then(|v| v.parse().ok())
        .or_else(luaria::process::achar_pid)
        .ok_or_else(|| "usage: luaria-cli thread-probe [--pid=N]".to_string())?;
    let alvo = luaria::process::Alvo::novo(pid).map_err(|e| format!("pid {pid}: {e}"))?;
    let elf = luaria::Elf::open(&alvo.caminho).map_err(|e| format!("elf: {e}"))?;

    let paradas = alvo.parar_com_guarda();
    println!("[tp] stopped threads: {}", paradas.tids.len());
    if paradas.tids.is_empty() {
        return Err("no threads stopped".into());
    }

    // Conta frames de loadsafe na pilha nativa: o veículo ideal não está com uma
    // carga de script em voo (é esse frame suspenso que o GC come durante o churn).
    let ls_lo = alvo.base + 0x3608610;
    let ls_hi = alvo.base + 0x360a095;
    let n_ls = |tid: i32| -> Option<usize> {
        let r = tp_regs(tid)?;
        let (rbp, rsp) = (r[4], r[19]);
        if !(rsp > 0x1_0000 && rbp > 0x1000 && rsp < rbp + 0x10_0000) {
            return Some(0);
        }
        let ini = rsp - 0x10000;
        let fim = (rbp + 0x200).min(ini + 0x20000);
        let b = alvo.bytes(ini, (fim - ini) as usize).ok()?;
        Some(
            b.chunks_exact(8)
                .filter(|w| {
                    let q = u64::from_le_bytes((*w).try_into().unwrap());
                    q >= ls_lo && q < ls_hi
                })
                .count(),
        )
    };
    let mut cands: Vec<(usize, i32, String)> = Vec::new();
    for &t in &paradas.tids {
        let nome = alvo.nome_thread(t).unwrap_or_default();
        if nome == "Main" || nome.contains("mocktail") {
            continue; // Main = render; mocktail já é ptraced pelo injetor
        }
        if let Some(n) = n_ls(t) {
            cands.push((n, t, nome));
        }
    }
    cands.sort_by_key(|c| c.0);
    let (nls, tid, nome) = cands
        .first()
        .cloned()
        .ok_or_else(|| "no usable borrowed thread".to_string())?;
    println!("[tp] borrowed: tid={tid} ({nome}) loadsafe_frames={nls}");

    let sessao =
        luaria::remote::Sessao::ja_parada(tid).map_err(|e| format!("sessao {tid}: {e}"))?;

    let trap_pg = alvo
        .pagina_livre_contigua(1)
        .or_else(|| alvo.pagina_livre())
        .unwrap_or(alvo.exec.0);
    let trap = luaria::remote::preparar_trap(&alvo, trap_pg).map_err(|e| format!("trap: {e}"))?;
    let mmap_off = luaria::plt::Imports::load(&elf)
        .stub("mmap")
        .ok_or_else(|| "no mmap import".to_string())?;

    let stack_sz: u64 = 0x40000;
    let stack = sessao
        .chamar(
            &alvo,
            alvo.base + mmap_off as u64,
            [0, stack_sz, 3, 0x22, u64::MAX, 0],
            trap,
            0,
        )
        .map_err(|e| format!("mmap stack: {e}"))?;
    if stack == 0 || stack >= 0x8000_0000_0000 {
        return Err(format!("bad stack mmap {stack:#x}"));
    }
    // RWX: o shellcode/parque/stub são EXECUTADOS a partir daqui. Com prot=3 o
    // primeiro fetch dá NX-SIGSEGV — que o chamar engole e devolve rax=0, dando
    // um "clone failed" silencioso e enganoso.
    let region = sessao
        .chamar(
            &alvo,
            alvo.base + mmap_off as u64,
            [0, 0x4000, 7, 0x22, u64::MAX, 0],
            trap,
            0,
        )
        .map_err(|e| format!("mmap region: {e}"))?;
    if region == 0 || region >= 0x8000_0000_0000 {
        return Err(format!("bad region mmap {region:#x}"));
    }
    println!("[tp] stack={stack:#x} region={region:#x}");

    let cfg = region + 0x100;
    let execargs = region + 0x280;
    let park = region + 0x300;
    let stub = region + 0x340;
    let tid_slot = region + 0x3C0;
    let child_top = stack + stack_sz; // alinhado

    alvo.escrever(region, &SHELLCODE_CLONE)
        .map_err(|e| e.to_string())?;
    alvo.escrever(region + 0x200, &SHELLCODE_EXEC)
        .map_err(|e| e.to_string())?;
    alvo.escrever(park, &[0xEB, 0xFE]).ok(); // jmp $
    alvo.escrever(stub, &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
        .map_err(|e| e.to_string())?; // mov eax,0x2a; ret
    // Sentinela em 3 slots: tid (store final do pai), +8 (marker1: prólogo),
    // +16 (marker2: rax bruto pós-syscall). O `chamar` engole SIGSEGV como
    // Ok(0), então a ÚNICA evidência fiel é o que aterrou na memória.
    let sentinela: u64 = 0xdead_beef_dead_beef;
    let mut sent = [0u8; 24];
    for w in sent.chunks_mut(8) {
        w.copy_from_slice(&sentinela.to_le_bytes());
    }
    alvo.escrever(tid_slot, &sent).map_err(|e| e.to_string())?;

    // Controlo de mecanismo NA MESMA thread, antes do clone: um stub puro
    // (mov eax,0x2a; ret) tem de voltar com 0x2a. Se vier 0, o chamar está a
    // engolir um SIGSEGV (fake success) — e o problema é o mecanismo, não o
    // shellcode.
    let ctrl = sessao.chamar(&alvo, stub, [0, 0, 0, 0, 0, 0], trap, 0);
    match ctrl {
        Ok(v) => println!(
            "[tp] control stub ret={v:#x} (expected 0x2a) -> {}",
            if v == 0x2a { "MECHANISM OK" } else { "WRONG VALUE" }
        ),
        Err(e) => println!("[tp] control stub ERRO: {e}"),
    }
    let mut ea = [0u8; 56];
    ea[0..8].copy_from_slice(&stub.to_le_bytes()); // target_fn
    ea[48..56].copy_from_slice(&park.to_le_bytes()); // park_addr
    alvo.escrever(execargs, &ea).map_err(|e| e.to_string())?;
    let mut sc = [0u8; 32];
    sc[0..8].copy_from_slice(&child_top.to_le_bytes());
    sc[8..16].copy_from_slice(&(region + 0x200).to_le_bytes()); // shellcode B
    sc[16..24].copy_from_slice(&execargs.to_le_bytes());
    sc[24..32].copy_from_slice(&tid_slot.to_le_bytes());
    alvo.escrever(cfg, &sc).map_err(|e| e.to_string())?;

    let r = sessao
        .chamar(&alvo, region, [cfg, 0, 0, 0, 0, 0], trap, 0)
        .map_err(|e| format!("clone shellcode: {e}"))?;
    println!("[tp] clone call ret={r:#x}");
    std::thread::sleep(Duration::from_millis(50));
    let slot_raw = alvo.u64_em(tid_slot).unwrap_or(u64::MAX);
    let m1 = alvo.u64_em(tid_slot + 8).unwrap_or(u64::MAX);
    let m2 = alvo.u64_em(tid_slot + 16).unwrap_or(u64::MAX);
    println!(
        "[tp] slots: tid={slot_raw:#x} m1={m1:#x} m2={m2:#x} (sentinel={sentinela:#x})"
    );

    let child: i32 = if slot_raw > 0 && slot_raw <= i32::MAX as u64 {
        slot_raw as i32
    } else {
        // Diagnóstico por marcadores: até onde a execução chegou.
        if slot_raw == sentinela && m1 == sentinela && m2 == sentinela {
            println!("[tp] DIAG: nenhum store — execução não passou do prólogo (fake success do chamar?)");
        } else if m1 == sentinela {
            println!("[tp] DIAG: prólogo incompleto (m1 intacta)");
        } else if m2 == sentinela {
            println!("[tp] DIAG: parou entre prólogo e pós-syscall (m2 intacta)");
        } else if m2 == 0 {
            println!("[tp] DIAG: clone devolveu 0 na thread que executa (caminho da criança)");
        } else if m2 > i32::MAX as u64 {
            println!(
                "[tp] DIAG: clone falhou com rax={m2:#x} (errno {})",
                (m2 as i64).wrapping_neg()
            );
        }
        // Fallback: uma irmã com o MESMO comm parada no parque é a nossa
        // criança mesmo se o store do pai não aterrou.
        let comm = alvo.nome_thread(tid).unwrap_or_default();
        let sibs: Vec<i32> = alvo
            .tids()
            .into_iter()
            .filter(|&t| t != tid && alvo.nome_thread(t).as_deref() == Some(comm.as_str()))
            .collect();
        for &s in &sibs {
            let rip = alvo.rip(s).unwrap_or(0);
            println!(
                "[tp] sibling {s}: rip={rip:#x} {}",
                if rip == park { "<- PARK (nossa criança)" } else { "" }
            );
        }
        let found = sibs
            .iter()
            .copied()
            .find(|&s| alvo.rip(s) == Some(park));
        match found {
            Some(t) => t,
            None => return Err(format!(
                "child thread not present (slots tid={slot_raw:#x} m1={m1:#x} m2={m2:#x}; siblings={sibs:?})"
            )),
        }
    };
    println!("[tp] child tid={child}");

    // Anexa à NOSSA thread e confirma que parou no parque, então dirige o bridge.
    luaria::remote::parar(child).map_err(|e| format!("attach child: {e}"))?;
    if let Some(rip) = alvo.rip(child) {
        println!("[tp] child rip={rip:#x} (park={park:#x})");
    }
    let cs =
        luaria::remote::Sessao::ja_parada(child).map_err(|e| format!("sessao child: {e}"))?;
    let r2 = cs
        .chamar(&alvo, stub, [0, 0, 0, 0, 0, 0], trap, 0)
        .map_err(|e| format!("bridge on own thread: {e}"))?;
    println!(
        "[tp] bridge ret on own thread = {r2:#x} (expected 0x2a) -> {}",
        if r2 == 0x2a { "PASS" } else { "FAIL" }
    );

    // Encerra a thread própria apontando rip para um `exit(60)` e DESANEXANDO
    // (DETACH retoma a thread e ela sai sozinha). Solta a Sessao da criança
    // ANTES: o Drop dela restauraria os regs do parque e desfaria o exit.
    drop(cs);
    if let Some(mut r) = tp_regs(child) {
        let exit_stub = region + 0x380;
        alvo.escrever(exit_stub, &[0xB8, 0x3C, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05])
            .ok();
        r[16] = exit_stub; // rip
        luaria::remote::setregs(
            child,
            &unsafe { std::mem::transmute::<[u64; 27], luaria::remote::Regs>(r) },
        )
        .ok();
        luaria::remote::soltar(child);
        std::thread::sleep(Duration::from_millis(30));
        println!("[tp] child still present: {}", alvo.tids().contains(&child));
    }
    println!("[tp] done");
    Ok(())
}

/// Escreve o estado atual (pid/base/hook) em /tmp/luaria-state.json para um
/// relançamento não precisar re-derivá-los.
fn cmd_state(_args: &[String]) {
    let pid = luaria::process::achar_pid().unwrap_or_else(|| erro("no payload process"));
    let alvo = luaria::process::Alvo::novo(pid).unwrap_or_else(|e| erro(&e.to_string()));
    let entry = alvo.bytes(alvo.base + 0x271_a0f8, 1).map(|b| b[0]).unwrap_or(0);
    let hook = if entry == 0xe9 { "installed" } else { "absent" };
    let json = format!(
        "{{\"pid\":{},\"base\":\"{:#x}\",\"hook_undump\":\"{}\",\"threads\":{}}}",
        pid,
        alvo.base,
        hook,
        alvo.tids().len()
    );
    std::fs::write("/tmp/luaria-state.json", &json).ok();
    println!("{json}");
}

/// Executa o script a cada `--intervalo` segundos com UM Motor só, até `--max`
/// execuções. Serve para medir a troca de jogo: o cliente é fechado e reaberto
/// por fora e o motor tem que se recuperar sozinho. `{N}` no script vira o
/// número da execução.
fn cmd_servir(args: &[String]) {
    let caminho = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| erro("usage: luaria-cli servir <script.lua> [--intervalo=s] [--max=n]"));
    let modelo = std::fs::read_to_string(&caminho)
        .unwrap_or_else(|e| erro(&format!("could not read {caminho}: {e}")));
    let numero = |nome: &str, padrao: u64| {
        args.iter()
            .find_map(|a| a.strip_prefix(nome))
            .and_then(|v| v.parse().ok())
            .unwrap_or(padrao)
    };
    let intervalo = numero("--intervalo=", 5);
    let maximo = numero("--max=", 100);
    let mut motor: Option<luaria::engine::Motor> = None;
    for n in 1..=maximo {
        let codigo = modelo.replace("{N}", &n.to_string());
        let resultado = match motor.as_mut() {
            Some(m) => m.executar(&codigo).map(|_| ()),
            None => match luaria::engine::Motor::conectar() {
                Ok(mut m) => {
                    let r = m.executar(&codigo).map(|_| ());
                    motor = Some(m);
                    r
                }
                Err(e) => Err(e),
            },
        };
        match resultado {
            Ok(()) => println!("[servir] n={n} ok pid={}", motor.as_ref().map_or(0, |m| m.pid)),
            Err(e) => println!("[servir] n={n} error: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_secs(intervalo));
    }
}

#[cfg(test)]
mod tp_tests {
    use super::{SHELLCODE_CLONE, SHELLCODE_EXEC};

    #[test]
    fn clone_shellcode_layout() {
        assert_eq!(SHELLCODE_CLONE.len(), 79);
        assert_eq!(&SHELLCODE_CLONE[0..3], &[0x48, 0x8B, 0x1F]); // mov rbx,[rdi]
        assert_eq!(
            &SHELLCODE_CLONE[11..15],
            &[0x4C, 0x8B, 0x6F, 0x18]
        ); // mov r13,[rdi+24] (cedo)
        assert_eq!(
            &SHELLCODE_CLONE[15..19],
            &[0x49, 0x89, 0x5D, 0x08]
        ); // marker1: mov [r13+8],rbx
        assert_eq!(
            &SHELLCODE_CLONE[19..23],
            &[0x48, 0x83, 0xEB, 0x10]
        ); // sub rbx,16
        assert_eq!(
            u32::from_le_bytes(SHELLCODE_CLONE[31..35].try_into().unwrap()),
            56
        );
        assert_eq!(
            u32::from_le_bytes(SHELLCODE_CLONE[36..40].try_into().unwrap()),
            0x10D00
        );
        assert_eq!(&SHELLCODE_CLONE[43..45], &[0x31, 0xD2]); // xor edx,edx
        assert_eq!(&SHELLCODE_CLONE[45..48], &[0x45, 0x31, 0xD2]); // xor r10d,r10d
        assert_eq!(&SHELLCODE_CLONE[48..51], &[0x45, 0x31, 0xC0]); // xor r8d,r8d
        assert_eq!(&SHELLCODE_CLONE[51..53], &[0x0F, 0x05]); // syscall
        assert_eq!(
            &SHELLCODE_CLONE[53..57],
            &[0x49, 0x89, 0x45, 0x10]
        ); // marker2: mov [r13+16],rax
        assert_eq!(&SHELLCODE_CLONE[57..60], &[0x48, 0x85, 0xC0]); // test rax,rax
        assert_eq!(&SHELLCODE_CLONE[60..62], &[0x74, 0x0B]); // je +11
        assert_eq!(62 + SHELLCODE_CLONE[61] as usize, 73); // je alvo = child
        assert_eq!(
            &SHELLCODE_CLONE[62..66],
            &[0x49, 0x89, 0x45, 0x00]
        ); // parent: mov [r13],rax
        assert_eq!(SHELLCODE_CLONE[68], 0xC3); // ret
        assert_eq!(&SHELLCODE_CLONE[69..73], &[0x90, 0x90, 0x90, 0x90]); // padding
        assert_eq!(&SHELLCODE_CLONE[73..75], &[0x31, 0xED]); // child: xor ebp,ebp
        assert_eq!(SHELLCODE_CLONE[75], 0x58); // pop rax
        assert_eq!(SHELLCODE_CLONE[76], 0x5F); // pop rdi
        assert_eq!(&SHELLCODE_CLONE[77..79], &[0xFF, 0xE0]); // jmp rax
    }

    #[test]
    fn exec_shellcode_layout() {
        assert_eq!(SHELLCODE_EXEC.len(), 35);
        assert_eq!(&SHELLCODE_EXEC[0..3], &[0x48, 0x89, 0xFB]); // mov rbx,rdi
        assert_eq!(&SHELLCODE_EXEC[30..32], &[0xFF, 0xD0]); // call rax
        assert_eq!(&SHELLCODE_EXEC[32..35], &[0x41, 0xFF, 0xE4]); // jmp r12
    }
}
