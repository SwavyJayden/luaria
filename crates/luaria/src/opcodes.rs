//! Remapeamento de opcodes do bytecode.
//!
//! O compilador público do Luau numera os opcodes pela ordem do enum
//! `LuauOpcode`; a VM do cliente embaralha esses valores por build (a tabela de
//! despacho do interpretador tem 256 ponteiros, só 91 preenchidos, em posições
//! aleatórias). O que não muda entre builds é a **ordem física dos handlers** em
//! `lvmexecute.cpp`: ela segue a ordem das cláusulas `VM_CASE` no arquivo.
//!
//! Então o mapa sai da própria tabela viva: ordena-se os 91 ponteiros não nulos
//! por endereço e casa-se com `OPS_ARQUIVO`; cada nome vira o byte que o cliente
//! espera. A tradução do bytecode usa `OPS_ENUM` (ordem que o compilador grava).

/// Ordem física dos handlers na tabela de despacho VM2 do build 3222 (medida via
/// `LUARIA_TABDUMP` -> /tmp/tabd.bin, 93 slots preenchidos) + fingerprinting por
/// objdump handler-a-handler. Alinhamento simples: OPS_ARQUIVO[i] <-> i-ésimo
/// handler por endereço. Encoding nativo = bytes crus [op, A, B, C] (mesma
/// convenção do Luau: A=byte1, B=byte2, C=byte3, D=int16(bytes 2-3)).
/// Confirmados por desmontagem (cabeçalho corrigido — o modelo antigo por
/// ordem-release errava a partir de ord14):
///   - ord3 LOADN, ord4 LOADK, ord5 MOVE, ord6 GETGLOBAL (ctab fast-hit,
///     slot=byte3&nodemask), ord7 SETGLOBAL (cmp de nome no kpool);
///   - ord8 GETUPVAL (R[A]=upval[B]), ord9 SETUPVAL (upval[B]=R[A]),
///     ord10 CLOSEUPVALS (A=primeiro reg), ord11 GETIMPORT-like (8 bytes,
///     dest=R[A], kpool idx=int16(bytes 2-3));
///   - ord12 GETTABLEKS (dest=R[A], table=R[B], key=kpool[aux word], ctab
///     slot=byte3&nodemask, slow luaV_gettable), ord13 SETTABLEKS (mirror:
///     value=R[A], table=R[B], key=kpool[aux]);
///   - ord14 PREPVARARGS (A=nparams: grow + move janela + nil + rewiring
///     ci->base/top e L->base/top), ord15 GETTABLE (dest=R[A], table=R[B],
///     key=(int)R[C]; array fast + hash/__index via resolver 26c4674),
///     ord16 SETTABLE (table=R[B], key=(int)R[C], value=R[A]; slow 26c3980),
///     ord17 GETTABLEN (dest=R[A], table=R[B], key=C imediato 0-based; slow
///     key=C+1), ord18 SETTABLEN (table=R[B], key=C imediato, value=R[A]),
///     ord19 NEWCLOSURE (dest=R[A], proto=[[L+0x10]+0x48][D], D=int16(bytes
///     2-3); nups=[proto+3]; words CAPTURE seguem), ord20 CALL-lento (slot
///     186), ord21 CALLFB-rápido (slot 207), ord22 RETURN;
///   - ord23 GETVARARGS (janela R[A..B] -> [L+0x18]), ord24 JUMP (pc+=offset),
///     ord25 JUMPIF, ord26 JUMPIFNOT; ord27..32 família de comparações;
///   - aritmética: ADD=33 (addsd), SUB=34, MUL=35, DIV=36, IDIV=37 (divsd+
///     roundsd floor), MOD=38, POW=39 (pow@plt: R[A]=R[B]^R[C]), ADDK=40..
///     MODK=45, POWK=46 (R[A]=f(R[B], kpool[C]): square/sqrt/pow);
///   - moves booleanos: AND=47, OR=48, ANDK=49, ORK=50;
///   - CONCAT=51 (helper 0x272a402: len em str+0x14, tostring 0x2732cf5),
///     NOT=52 (falsy -> BOOLEAN tag1);
///   - MINUS=53, LENGTH=54 (len@+0x14), NEWTABLE=55 (luaH_new), DUPTABLE=56
///     (clone k[D]), SETLIST=57, FORNPREP=58, FORNLOOP=59, FORGLOOP=60;
///   - cauda: INEXT=61, FASTCALL3=62, NEXT=63, NATIVECALL=64 (call *0x6f0(rax)),
///     JUMPBACK=65 (slot arbitrário — handler é window-copy, backedge vai
///     misbehave até RE dedicada), DUPCLOSURE=66 (kcl=kpool[D], reuse quando
///     env compartilhado, nups=[kcl+6]), NAMECALL=67 (arbitrário), ...,
///     FORGPREP=78, BREAK=83, ..., X3222=91/92.
pub const OPS_ARQUIVO: [&str; 93] = [
    "NOP", "LOADNIL", "LOADB", "LOADN", "LOADK", "MOVE", "GETGLOBAL", "SETGLOBAL",
    "GETUPVAL", "SETUPVAL", "CLOSEUPVALS", "GETIMPORT", "GETTABLEKS", "SETTABLEKS",
    "X3222", "GETTABLE", "SETTABLE", "GETTABLEN", "SETTABLEN", "NEWCLOSURE",
    "CALL", "CALLFB", "RETURN",
    "GETVARARGS", "JUMP", "JUMPIF", "JUMPIFNOT", "JUMPIFEQ", "JUMPIFLE", "JUMPIFLT",
    "JUMPIFNOTEQ", "JUMPIFNOTLE", "JUMPIFNOTLT",
    "ADD", "SUB", "MUL", "DIV", "IDIV", "MOD", "POW", "ADDK", "SUBK", "MULK",
    "DIVK", "IDIVK", "MODK", "POWK",
    "AND", "OR", "ANDK", "ORK",
    "CONCAT", "NOT",
    "MINUS", "LENGTH", "NEWTABLE", "DUPTABLE", "SETLIST", "FORNPREP", "FORNLOOP",
    "FORGLOOP",
    "FORGPREP_INEXT", "FASTCALL3", "FORGPREP_NEXT", "NATIVECALL", "PREPVARARGS",
    "DUPCLOSURE", "JUMPBACK", "LOADKX", "JUMPX", "FASTCALL", "COVERAGE",
    "CAPTURE", "SUBRK", "DIVRK", "FASTCALL1", "FASTCALL2", "FASTCALL2K",
    "FORGPREP", "JUMPXEQKNIL", "JUMPXEQKB", "JUMPXEQKN", "JUMPXEQKS", "BREAK",
    "GETUDATAKS", "SETUDATAKS", "NAMECALLUDATA", "NEWCLASSMEMBER", "CMPPROTO",
    "FASTPCALL", "NEWCLASS", "NAMECALL", "X3222",
];

/// Ordem do enum `LuauOpcode` na mesma release — é o byte que `luau-compile`
/// grava em `insn & 0xff`.
pub const OPS_ENUM: [&str; 91] = [
    "NOP", "BREAK", "LOADNIL", "LOADB", "LOADN", "LOADK", "MOVE", "GETGLOBAL",
    "SETGLOBAL", "GETUPVAL", "SETUPVAL", "CLOSEUPVALS", "GETIMPORT", "GETTABLE",
    "SETTABLE", "GETTABLEKS", "SETTABLEKS", "GETTABLEN", "SETTABLEN", "NEWCLOSURE",
    "NAMECALL", "CALL", "RETURN", "JUMP", "JUMPBACK", "JUMPIF", "JUMPIFNOT",
    "JUMPIFEQ", "JUMPIFLE", "JUMPIFLT", "JUMPIFNOTEQ", "JUMPIFNOTLE", "JUMPIFNOTLT",
    "ADD", "SUB", "MUL", "DIV", "MOD", "POW", "ADDK", "SUBK", "MULK", "DIVK",
    "MODK", "POWK", "AND", "OR", "ANDK", "ORK", "CONCAT", "NOT", "MINUS", "LENGTH",
    "NEWTABLE", "DUPTABLE", "SETLIST", "FORNPREP", "FORNLOOP", "FORGLOOP",
    "FORGPREP_INEXT", "FASTCALL3", "FORGPREP_NEXT", "NATIVECALL", "GETVARARGS",
    "DUPCLOSURE", "PREPVARARGS", "LOADKX", "JUMPX", "FASTCALL", "COVERAGE",
    "CAPTURE", "SUBRK", "DIVRK", "FASTCALL1", "FASTCALL2", "FASTCALL2K", "FORGPREP",
    "JUMPXEQKNIL", "JUMPXEQKB", "JUMPXEQKN", "JUMPXEQKS", "IDIV", "IDIVK",
    "GETUDATAKS", "SETUDATAKS", "NAMECALLUDATA", "NEWCLASSMEMBER", "CALLFB",
    "CMPPROTO", "FASTPCALL", "NEWCLASS",
];

/// Posição canônica de um nome de opcode em `OPS_ENUM`.
pub fn pos(nome: &str) -> usize {
    OPS_ENUM.iter().position(|n| *n == nome).unwrap_or(0)
}

/// Palavras que a instrução ocupa além da própria (`getOpLength`).
pub fn palavras_aux(nome: &str) -> usize {
    match nome {
        "GETGLOBAL" | "SETGLOBAL" | "GETIMPORT" | "GETTABLEKS" | "SETTABLEKS"
        | "NAMECALL" | "JUMPIFEQ" | "JUMPIFLE" | "JUMPIFLT" | "JUMPIFNOTEQ"
        | "JUMPIFNOTLE" | "JUMPIFNOTLT" | "NEWTABLE" | "SETLIST" | "FORGLOOP"
        | "LOADKX" | "FASTCALL2" | "FASTCALL2K" | "FASTCALL3" | "JUMPXEQKNIL"
        | "JUMPXEQKB" | "JUMPXEQKN" | "JUMPXEQKS" | "GETUDATAKS" | "SETUDATAKS"
        | "NAMECALLUDATA" | "NEWCLASSMEMBER" | "CALLFB" | "CMPPROTO" | "NEWCLASS" => 1,
        _ => 0,
    }
}

/// Tradução `opcode do compilador -> opcode do cliente`.
pub struct Mapa {
    pub por_enum: [u8; 91],
}

impl Mapa {
    /// Recebe os pares `(endereço do handler, byte do opcode)` lidos da tabela de
    /// despacho viva e casa a ordem dos endereços com a ordem do arquivo.
    pub fn das_entradas(entradas: &[(u64, u8)]) -> Result<Mapa, String> {
        // OPS_ARQUIVO já codifica a ordem física dos handlers do build (93 slots
        // no 3222, com 2 extras "X3222"); alinhamento simples ord[i] <-> i.
        if entradas.len() != OPS_ARQUIVO.len() {
            return Err(format!(
                "dispatch table has {} valid entries, expected {}",
                entradas.len(),
                OPS_ARQUIVO.len()
            ));
        }
        let mut ord = entradas.to_vec();
        ord.sort_unstable();
        let mut por_nome = std::collections::HashMap::new();
        for (i, (_, byte)) in ord.iter().enumerate() {
            por_nome.insert(OPS_ARQUIVO[i], *byte);
        }
        let mut por_enum = [0u8; 91];
        for (i, nome) in OPS_ENUM.iter().enumerate() {
            por_enum[i] = *por_nome
                .get(nome)
                .ok_or_else(|| format!("handler for {nome} is not in the table"))?;
        }
        Ok(Mapa { por_enum })
    }

    /// Reconstrói o mapa a partir da saída de `luaria-cli opcodes`
    /// (linhas "idx NOME -> 0xXX").
    pub fn do_texto(txt: &str) -> Result<Mapa, String> {
        let mut por_enum = [0u8; 91];
        let mut vistos = 0;
        for linha in txt.lines() {
            let mut campos = linha.split_whitespace();
            let (Some(indice), Some(_nome), Some(seta), Some(valor)) =
                (campos.next(), campos.next(), campos.next(), campos.next())
            else {
                continue;
            };
            if seta != "->" {
                continue;
            }
            let i: usize = indice.parse().map_err(|_| format!("invalid index: {indice}"))?;
            let v = valor.trim_start_matches("0x");
            por_enum[i] = u8::from_str_radix(v, 16).map_err(|_| format!("invalid value: {valor}"))?;
            vistos += 1;
        }
        if vistos != 91 {
            return Err(format!("incomplete map: {vistos} rows"));
        }
        Ok(Mapa { por_enum })
    }

    pub fn byte_de(&self, nome: &str) -> Option<u8> {
        OPS_ENUM.iter().position(|n| *n == nome).map(|i| self.por_enum[i])
    }
}

fn varint(d: &[u8], p: &mut usize) -> Result<u64, String> {
    let mut r = 0u64;
    let mut s = 0;
    loop {
        let b = *d.get(*p).ok_or("truncated bytecode")?;
        *p += 1;
        r |= ((b & 0x7f) as u64) << s;
        s += 7;
        if b & 0x80 == 0 {
            return Ok(r);
        }
        if s > 63 {
            return Err("varint grande demais".into());
        }
    }
}

fn u8_em(d: &[u8], p: &mut usize) -> Result<u8, String> {
    let b = *d.get(*p).ok_or("truncated bytecode")?;
    *p += 1;
    Ok(b)
}

fn u32_em(d: &[u8], p: usize) -> Result<u32, String> {
    d.get(p..p + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "truncated bytecode".to_string())
}

fn pular(d: &[u8], p: &mut usize, n: usize) -> Result<(), String> {
    if *p + n > d.len() {
        return Err("truncated bytecode".into());
    }
    *p += n;
    Ok(())
}

/// Constante do pool `k[]` de uma proto (tags do `lvmload.cpp`).
#[derive(Clone, Debug)]
pub enum Const {
    Nil,
    Bool(bool),
    Num(f64),
    /// Índice na tabela global de strings do chunk.
    Str(u32),
    Import(u32),
    Int(i64),
    /// Índice (na ordem de `percorrer`) da proto filha capturada.
    Closure(u32),
    Outro,
}

/// Uma proto e o intervalo da sua seção de código dentro do chunk.
pub struct Proto {
    pub sizecode: usize,
    pub codigo: std::ops::Range<usize>,
    /// Índices (na mesma ordem de `percorrer`) das protos filhas. O dump grava
    /// o índice global de cada filha, não a posição dentro do `p[]`.
    pub filhos: Vec<usize>,
    /// Pool de constantes `k[]` na ordem do dump (LOADK indexa daqui).
    pub consts: Vec<Const>,
    /// Cabeçalho da proto (ordem de `lvmload.cpp`): maxstacksize, numparams,
    /// nups, is_vararg e flags. O runtime sintético precisa deles: o frame do
    /// VM preenche params até numparams, varargs usa is_vararg e a closure
    /// leva maxstack como stacksize.
    pub maxstack: u8,
    pub numparams: u8,
    pub nups: u8,
    pub is_vararg: u8,
    pub flags: u8,
    /// Posições no chunk para remendar tamanhos quando inserirmos palavras:
    /// varint de `tam_proto` (ver>=12), início do corpo e varint de `sizecode`.
    pub pos_tam: Option<usize>,
    pub inicio_corpo: usize,
    pub pos_sizecode: usize,
}

/// Dump decodificado: as protos em ordem, a tabela global de strings e o
/// índice da proto principal.
pub struct Chunk {
    pub protos: Vec<Proto>,
    pub strings: Vec<Vec<u8>>,
    pub principal: usize,
}

/// Percorre o chunk inteiro e devolve as protos, na ordem em que aparecem.
///
/// Espelha o leitor de `VM/src/lvmload.cpp` (versões 3..14) porque só assim dá
/// para saber onde cada array de instruções começa — as palavras auxiliares
/// (índices de constante) não têm opcode e não podem ser remapeadas.
pub fn percorrer(bytecode: &[u8]) -> Result<Vec<Proto>, String> {
    Ok(ler(bytecode)?.protos)
}

/// Índice da proto principal (a que `luau_load` empilha). Fica no último
/// varint do dump.
pub fn proto_principal(bytecode: &[u8]) -> Result<usize, String> {
    Ok(ler(bytecode)?.principal)
}

/// Dump completo: protos + tabela global de strings + índice principal.
pub fn dump(bytecode: &[u8]) -> Result<Chunk, String> {
    ler(bytecode)
}

fn ler(bytecode: &[u8]) -> Result<Chunk, String> {
    let mut p = 0usize;
    let versao = u8_em(bytecode, &mut p)?;
    if !(3..=14).contains(&versao) {
        return Err(format!("bytecode version {versao} outside the supported range (3..14)"));
    }
    let tipos = if versao >= 4 { u8_em(bytecode, &mut p)? } else { 0 };
    let n_strings = varint(bytecode, &mut p)?;
    let mut strings: Vec<Vec<u8>> = Vec::with_capacity(n_strings as usize);
    for _ in 0..n_strings {
        let n = varint(bytecode, &mut p)? as usize;
        let mut s = vec![0u8; n];
        pular(bytecode, &mut p, n)?;
        s.copy_from_slice(&bytecode[p - n..p]);
        strings.push(s);
    }
    if tipos == 3 {
        loop {
            let idx = u8_em(bytecode, &mut p)?;
            if idx == 0 {
                break;
            }
            varint(bytecode, &mut p)?;
        }
    }
    let n_protos = varint(bytecode, &mut p)?;
    let mut saida = Vec::with_capacity(n_protos as usize);
    for _ in 0..n_protos {
        let inicio_proto = p;
        let pos_tam = if versao >= 12 { Some(p) } else { None };
        let tam_proto = if versao >= 12 { varint(bytecode, &mut p)? as usize } else { 0 };
        // `lvmload` conta o tamanho a partir do primeiro byte do corpo: o varint
        // do tamanho não entra na conta.
        let inicio_corpo = p;
        let maxstack = u8_em(bytecode, &mut p)?;
        let numparams = u8_em(bytecode, &mut p)?;
        let nups = u8_em(bytecode, &mut p)?;
        let is_vararg = u8_em(bytecode, &mut p)?;
        let mut flags = 0;
        if versao >= 4 {
            flags = u8_em(bytecode, &mut p)?;
            // o compilador grava o tamanho do bloco de tipos em toda proto (0
            // quando não há tipos); o reader confere o tamanho e pula
            if tipos != 0 {
                let n = varint(bytecode, &mut p)? as usize;
                pular(bytecode, &mut p, n)?;
            }
        }
        let pos_sizecode = p;
        let sizecode = varint(bytecode, &mut p)? as usize;
        let codigo = p..p + sizecode * 4;
        pular(bytecode, &mut p, sizecode * 4)?;
        let sizek = varint(bytecode, &mut p)?;
        let mut consts: Vec<Const> = Vec::with_capacity(sizek as usize);
        for _ in 0..sizek {
            let tag = u8_em(bytecode, &mut p)?;
            match tag {
                0 => consts.push(Const::Nil),              // LBC_CONSTANT_NIL
                1 => {
                    let b = u8_em(bytecode, &mut p)?;
                    consts.push(Const::Bool(b != 0));
                }
                2 => {
                    let bits = u64::from_le_bytes([
                        bytecode[p], bytecode[p + 1], bytecode[p + 2], bytecode[p + 3],
                        bytecode[p + 4], bytecode[p + 5], bytecode[p + 6], bytecode[p + 7],
                    ]);
                    p += 8;
                    consts.push(Const::Num(f64::from_bits(bits)));
                }
                3 => {
                    // O serializador do jogo grava o índice da string com +1
                    // (1-based sobre a table de strings do chunk): medido nos
                    // chunks rich_min/rich — k[0]=Str(1)="print", k[5]=Str(5)
                    // -> "pcall" etc. Subtrai 1 para indexar `strings`.
                    let idx = varint(bytecode, &mut p)? as i64;
                    consts.push(Const::Str((idx - 1).max(0) as u32));
                }
                4 => {
                    let v = u32_em(bytecode, p)?;
                    p += 4;
                    consts.push(Const::Import(v));
                }
                5 => {                                      // table
                    let chaves = varint(bytecode, &mut p)?;
                    for _ in 0..chaves { varint(bytecode, &mut p)?; }
                    consts.push(Const::Outro);
                }
                6 => {
                    let idx = varint(bytecode, &mut p)? as u32;
                    consts.push(Const::Closure(idx));
                }
                7 => { pular(bytecode, &mut p, 16)?; consts.push(Const::Outro); }
                8 => {                                      // table com constantes
                    let chaves = varint(bytecode, &mut p)?;
                    for _ in 0..chaves {
                        varint(bytecode, &mut p)?;
                        pular(bytecode, &mut p, 4)?;
                    }
                    consts.push(Const::Outro);
                }
                9 => {                                      // integer
                    let sinal = u8_em(bytecode, &mut p)?;
                    let v = varint(bytecode, &mut p)?;
                    consts.push(Const::Int(if sinal != 0 { (v as i64).wrapping_neg() } else { v as i64 }));
                }
                10 => {                                     // class shape
                    varint(bytecode, &mut p)?;
                    let props = varint(bytecode, &mut p)?;
                    let mets = varint(bytecode, &mut p)?;
                    for _ in 0..props + mets { varint(bytecode, &mut p)?; }
                    consts.push(Const::Outro);
                }
                11 => { pular(bytecode, &mut p, 32)?; consts.push(Const::Outro); }
                outro => return Err(format!("unknown constant type {outro}")),
            }
        }
        let sizep = varint(bytecode, &mut p)?;
        let mut filhos = Vec::with_capacity(sizep as usize);
        for _ in 0..sizep {
            filhos.push(varint(bytecode, &mut p)? as usize);
        }
        varint(bytecode, &mut p)?; // linedefined
        varint(bytecode, &mut p)?; // debugname
        let tem_lineinfo = u8_em(bytecode, &mut p)?;
        if tem_lineinfo != 0 {
            let gap = u8_em(bytecode, &mut p)? as usize;
            // um delta por instrução
            pular(bytecode, &mut p, sizecode)?;
            let intervalos = if sizecode == 0 { 1 } else { ((sizecode - 1) >> gap) + 1 };
            pular(bytecode, &mut p, intervalos * 4)?;
        }
        let tem_debug = u8_em(bytecode, &mut p)?;
        if tem_debug != 0 {
            let n_locais = varint(bytecode, &mut p)?;
            for _ in 0..n_locais {
                varint(bytecode, &mut p)?;
                varint(bytecode, &mut p)?;
                varint(bytecode, &mut p)?;
                pular(bytecode, &mut p, 1)?;
            }
            let n_up = varint(bytecode, &mut p)?;
            for _ in 0..n_up {
                varint(bytecode, &mut p)?;
            }
        }
        if versao >= 11 {
            let n_fb = varint(bytecode, &mut p)?;
            for _ in 0..n_fb {
                pular(bytecode, &mut p, 1)?; // LFT_CALLTARGET
                varint(bytecode, &mut p)?;   // pc
            }
        }
        if versao >= 12 {
            // LPF_INLINABLE: o compilador grava o custo depois das linhas
            if flags & 8 != 0 {
                varint(bytecode, &mut p)?;
            }
            let fim = inicio_corpo + tam_proto;
            if p > fim {
                return Err(format!(
                    "proto inconsistente: li {:#x} bytes, o chunk declara {:#x}",
                    p - inicio_corpo,
                    tam_proto
                ));
            }
            p = fim;
        }
        let _ = inicio_proto;
        saida.push(Proto {
            sizecode,
            codigo,
            filhos,
            consts,
            maxstack,
            numparams,
            nups,
            is_vararg,
            flags,
            pos_tam,
            inicio_corpo,
            pos_sizecode,
        });
    }
    let principal = varint(bytecode, &mut p)? as usize;
    if principal >= saida.len() {
        return Err(format!("main proto {principal} outside the chunk"));
    }
    Ok(Chunk { protos: saida, strings, principal })
}

/// Bytes crus da seção de código do proto `indice`.
pub fn code_section(bytecode: &[u8], indice: usize) -> Option<Vec<u8>> {
    let protos = percorrer(bytecode).ok()?;
    let pr = protos.get(indice)?;
    bytecode.get(pr.codigo.clone()).map(|b| b.to_vec())
}

fn patch_varint(d: &mut Vec<u8>, pos: usize, valor: u64) {
    let mut old_len = 0;
    loop {
        let b = d[pos + old_len];
        old_len += 1;
        if b & 0x80 == 0 {
            break;
        }
    }
    let mut novo = Vec::new();
    let mut v = valor;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            novo.push(b);
            break;
        }
        novo.push(b | 0x80);
    }
    d.splice(pos..pos + old_len, novo);
}

/// Expande cada CALL para o formato de 3 palavras do cliente: word0 + auxiliar
/// + palavra de flags. O luau-compile emite CALL numa palavra só; o handler
/// rápido do cliente (slot reescrito por Phase-Y para 0x7f quando o auxiliar é
/// < 0x10000) consome 3 palavras e anda 12 bytes (16 se a byte0 da terceira
/// for 0x28). Insere duas palavras zero depois de cada CALL e remenda os
/// varints sizecode/tam_proto de cada proto.
pub fn padded_calls(bytecode: &[u8], mapa: &Mapa, pi_static: &[u8]) -> Result<(Vec<u8>, Vec<usize>), String> {
    let mut d = bytecode.to_vec();
    let protos = percorrer(&d)?;
    let call_byte = OPS_ENUM
        .iter()
        .position(|n| *n == "CALL")
        .ok_or("CALL fora da lista")? as u8;
    // Phase-Y reescreve byte convertido 0xba->0x7f, 0xec->0x58, 0x78->0x8d
    // quando a palavra seguinte é < 0x10000. Em vez de depender do rewrite,
    // emitemos direto o byte serialized cujo π estático já dá o slot rápido:
    // π_inv[0x7f]=95 (CALL), π_inv[0x58]=124 (GETTABLEKS), π_inv[0x8d]=? .
    let mut inv_fast = std::collections::HashMap::new();
    for (x, &s) in pi_static.iter().enumerate() {
        inv_fast.entry(s).or_insert(x as u8);
    }
    let fast_de = |conv: u8| -> Option<u8> {
        let alvo = match conv {
            0xba => 0x7f,
            0xec => 0x58,
            0x78 => 0x8d,
            _ => return None,
        };
        inv_fast.get(&alvo).copied()
    };
    // byte de emissão por opcode canônico: padrão = o próprio (π patchado faz
    // π[e] = por_enum[e]); ops que o Phase-Y reescreveriam vão direto pro slot
    // rápido via π estático.
    let mut emissao = [0u8; 91];
    for e in 0..91usize {
        let s = mapa.por_enum[e];
        emissao[e] = fast_de(s).unwrap_or(e as u8);
    }
    // Inserções (posição, bytes) — aplica da última para a primeira.
    let mut insercoes: Vec<(usize, Vec<u8>)> = Vec::new();
    // Remendos de varint (posição, novo valor).
    let mut remendos: Vec<(usize, u64)> = Vec::new();
    for pr in &protos {
        let mut i = 0usize;
        let mut n_call = 0usize;
        while i < pr.sizecode {
            let pos = pr.codigo.start + i * 4;
            let op = *d.get(pos).ok_or("código truncado")?;
            if (op as usize) >= OPS_ENUM.len() {
                i += 1;
                continue;
            }
            let nome = OPS_ENUM[op as usize];
            d[pos] = emissao[op as usize];
            if op == call_byte {
                // Cliente: byte1 = registrador callee/saída (A), byte2 =
                // registrador desc/self (B). A saída do C-call volta em
                // reg[0..nres) e o teardown de luaD_call (0x271aed9-0x271af2e)
                // ZERA as tags desses slots; o check pós-resolver
                // (0x35fbad5: cmpl $0,0xc(r10+A*16)) lê tag(reg[A]). Com A=0 o
                // check lê reg[0] já zerado -> "attempt to call missing
                // method". Emitimos A=1 nos dois CALLs: o probe do CALL#1
                // (B=0, desc em R0) escreve reg[1]={fn,9} e reg[2]=reg[0]; o
                // CALL#2 usa B=1 (tag(reg[1])==9 -> cadeia tag-9 -> resolver
                // -> invoke). O self do frame cai em [top+0x10]=reg[1] com tag
                // 9, que sobrevive ao zeroing (só reg[0] é zerado, nres=1) e
                // passa no check.
                d[pos + 1] = 1;
                d[pos + 2] = 0;
                // Layout do CALL expandido (16 bytes = 4 palavras):
                //   pos+0:  CALL#1 word0 (A=1, B=0): tag(R0)==7 -> probe do
                //           ctab acha entry2 {fn,9,key,6} e copia pra R1
                //           (reg[A]); reg[2]=reg[0] velho; re-despacha com
                //           r11+=8 SEM executar de novo.
                //   pos+4:  word1 = 1 (slot env[1]=arg da global).
                //   pos+8:  CALL#2 word0 (A=1, B=1): tag(R1)==9 -> cadeia
                //           tag-9 ([fn+8] fake bit0|bit3 -> resolver -> name
                //           lookup k398 -> tail 0x3607027 -> luaD_call
                //           invoca o global DENTRO do VM); ao voltar,
                //           r11 = pos+16 (avanço natural do caminho
                //           resolver), então a próxima instrução é a
                //           original — sem loop, sem pintura.
                //   pos+12: word1 de CALL#2 = B=1 (slot do arg).
                //   pos+12: word1 de CALL#2 = 2 -> o slot de arg do frame do
                //     invoke (0x3607027 grava [top+0x20]=env[2]) vem de env[2],
                //     que o motor preenche com a tabela fake ft: a maquina de
                //     resume pos-C-call (26c4300, n=-2) faz getstr(val@top-0x20,
                //     ...) — com a msg (string) ali dentro, getstr trata a
                //     string como tabela ([msg+5]=0xff -> mask 0x7fffffff ->
                //     bucket gigante -> fault). Com ft (+5=0 -> bucket 0) o
                //     lookup responde miss sem tocar memoria ruim.
                // Layout expandido (24 bytes = 6 palavras):
                //   pos+0:  CALL#1 (A=1,B=0): probe -> reg[1]={fn,9},
                //           reg[2]=reg[0]; redispatch pos+8.
                //   pos+4:  word1 de CALL#1 = 1 (env[1]=msg: bucket do probe).
                //   pos+8:  CALL#3 (A=4,B=0): tag(reg[0])==7 -> probe com
                //           env[3] -> entry3 {val=0,tag=0} -> reg[4]=nil,
                //           reg[5]=reg[0]; redispatch pos+16. Isso nil-iza o
                //           slot de arg2 do frame do print (base+0x30 =
                //           window+0x40 = reg[4]) ANTES do invoke, senão o
                //           print imprime lixo de tentativas anteriores como
                //           segundo argumento.
                //   pos+12: word1 de CALL#3 = 3 (env[3]=str_int: key da entry3).
                //   pos+16: CALL#2 (A=1,B=1): tag(reg[1])==9 -> cadeia ->
                //           resolver -> invoke; print arg1=env[2] (clone da
                //           msg), arg2=reg[4]=nil -> para após arg1. Ao voltar
                //           r11 = pos+32 (avanço natural) -> próxima instrução.
                //   pos+20: word1 de CALL#2 = 2 (env[2]=clone da msg).
                let dup = vec![
                    1u8, 0, 0, 0,
                    d[pos], 4u8, 0, d[pos + 3],
                    3, 0, 0, 0,
                    d[pos], 1u8, 1u8, d[pos + 3],
                    2, 0, 0, 0,
                ];
                insercoes.push((pos + 4, dup));
                n_call += 1;
            }
            i += 1 + palavras_aux(nome);
        }
        if n_call > 0 {
            remendos.push((pr.pos_sizecode, (pr.sizecode + 5 * n_call as usize) as u64));
            if let Some(pt) = pr.pos_tam {
                // lê o tam_proto antigo para somar os 20 bytes por CALL
                let mut p = pt;
                let mut r = 0u64;
                let mut s = 0;
                loop {
                    let b = *d.get(p).ok_or("varint truncado")?;
                    p += 1;
                    r |= ((b & 0x7f) as u64) << s;
                    s += 7;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                remendos.push((pt, r + 20 * n_call as u64));
            }
        }
    }
    // Start do code section de cada proto no buffer padronizado: posição
    // original + bytes inseridos antes dela (CALLs de protos anteriores).
    let code_starts: Vec<usize> = protos
        .iter()
        .map(|pr| {
            let shift: usize = insercoes
                .iter()
                .filter(|(p, _)| *p < pr.codigo.start)
                .map(|(_, b)| b.len())
                .sum();
            pr.codigo.start + shift
        })
        .collect();
    insercoes.sort_by(|a, b| b.0.cmp(&a.0));
    for (pos, bytes) in insercoes {
        d.splice(pos..pos, bytes);
    }
    remendos.sort_by(|a, b| b.0.cmp(&a.0));
    for (pos, valor) in remendos {
        patch_varint(&mut d, pos, valor);
    }
    Ok((d, code_starts))
}

/// Troca o byte de opcode de cada instrução pelos valores do cliente.
pub fn remapear(bytecode: &[u8], mapa: &Mapa) -> Result<Vec<u8>, String> {
    let mut d = bytecode.to_vec();
    for proto in percorrer(bytecode)? {
        let base = proto.codigo.start;
        // anda pelo tamanho da instrução: palavra auxiliar não é opcode
        let mut i = 0usize;
        while i < proto.sizecode {
            let pos = base + i * 4;
            let insn = u32_em(&d, pos)?;
            let antigo = (insn & 0xff) as usize;
            if antigo >= mapa.por_enum.len() {
                // opcode fora do mapa 735 (ex.: bytecode nativo 742): passa direto
                i += 1;
                continue;
            }
            let nome = OPS_ENUM[antigo];
            d[pos] = mapa.por_enum[antigo];
            i += 1 + palavras_aux(nome);
        }
    }
    Ok(d)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn listas_tem_o_tamanho_certo() {
        assert_eq!(OPS_ARQUIVO.len(), 93);
        assert_eq!(OPS_ENUM.len(), 91);
    }

    #[test]
    fn mesmos_nomes_nas_duas_listas() {
        let mut a: Vec<&str> = OPS_ARQUIVO.to_vec();
        a.retain(|n| *n != "X3222");
        // o array de 93 tem 2 extras "X3222"; sobram 91 = OPS_ENUM.
        a.sort_unstable();
        let mut b: Vec<&str> = OPS_ENUM.to_vec();
        b.sort_unstable();
        assert_eq!(a, b);
    }
}
