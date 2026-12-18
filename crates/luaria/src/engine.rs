//! Motor do executor: conecta no cliente, resolve as âncoras, instala o hook e
//! executa scripts. É o que a CLI e a UI compartilham.

use std::path::PathBuf;

use crate::elf::Elf;
use crate::estado_jogo::{
    checar_folga, Identidade, MARGEM_EXEC_SLOTS, MAX_NCCALLS, MAX_REJEITADOS, SLOTS_CARGA,
};
use crate::hook::Hook;
use crate::nativas;
use crate::ponte_layout;
use crate::ponte_nativas;
use crate::process::Alvo;
use crate::remote::Sessao;
use crate::vm::Anchors;
use crate::xref::XrefTable;

// Layout de `lua_State` medido por payload (ver docs/arquitetura.md).
// O precall faz base = func+1 e grava o topo; o `tt` do TValue fica em +0xc.
// FUNÇÃO é 8 neste build: é o valor que o argv pausado tinha e o que o precall usa para pular o __call.
pub(crate) const OFF_TOP: u64 = 0x28;
pub(crate) const OFF_BASE: u64 = 0x20;
pub(crate) const OFF_STACK: u64 = 0x30;
// Fim lógico da pilha (stacksize +0x80 inclui 5 slots extras após stack_last), e
// contador de chamadas C (u16). Medidos por payload.
pub(crate) const OFF_STACK_LAST: u64 = 0x08;
pub(crate) const OFF_NCCALLS: u64 = 0x58;
pub(crate) const OFF_TT: u64 = 0xC;
pub(crate) const TT_FUNCAO: u32 = 8;

// Capability neste build (medida por payload, ver docs/arquitetura.md): a VM
// calcula as caps efetivas do código em execução como
//   base & [ [proto+0x20] ]
// onde `base = [[L+0x60]+0xa0]` é o teto do contexto (cheio na thread de
// CorePackages) e `proto` é o Proto do closure em execução. [proto+0x20] é o
// PONTEIRO para um objeto de capability, não a máscara: o checker faz
// `and base, [ret]`, ou seja lê a máscara em [[proto+0x20]].
//
// Nosso chunk sai do luau_load com [proto+0x20]=0, então o checker cai no
// objeto default (restritivo) e o script roda sandboxed. Para elevar,
// `proto+0x20` tem que APONTAR para um u64 com a máscara cheia — escrever a
// máscara crua ali faz a VM desreferenciar um ponteiro inválido e derruba o
// cliente (medido na marra). O objeto da máscara fica num slot estável da página
// do stub. Caps efetivas = base & cheia = base.
pub(crate) const OFF_PROTO_CAPS: u64 = 0x20;
pub(crate) const CAPS_CHEIA: u64 = 0xFFFF_FFFF_FFFF_FFFF;
// Slot livre na página do stub onde a máscara cheia é gravada (entre RETVAL=0x748
// e ARGS=0x800).
pub(crate) const OFF_CAPS_OBJ: u64 = 0x758;
// Endereço do mmap do chunk, gravado na página do stub: um Motor novo no mesmo
// processo (UI reaberta, reconexão) readota a região em vez de vazar 2 MB por anexo.
pub(crate) const OFF_REGIAO: u64 = 0x760;
// Página de código e anel da ponte host→jogo (`ponte_nativas`/`ponte_layout`). Ficam no
// stub para a adoção de um hook já instalado reencontrar os mesmos endereços.
pub(crate) const OFF_PONTE_PAGINA: u64 = 0x768;
pub(crate) const OFF_PONTE_ANEL: u64 = 0x770;

/// Identidade/elevação pedida por `LUARIA_IDENTIDADE`. Sem a variável, eleva para 8
/// (validado ao vivo em 25/10: `GetService("Players")` e `Instance.new` passam a
/// funcionar). `0` desliga e mantém o chunk sandboxed.
pub(crate) fn identidade_pedida() -> u32 {
    identidade_de(std::env::var("LUARIA_IDENTIDADE").ok().as_deref())
}

const IDENTIDADE_PADRAO: u32 = 8;

/// Valor ilegível vira 0 (sem elevação): nunca liga escrita em memória por engano.
fn identidade_de(v: Option<&str>) -> u32 {
    let Some(v) = v else { return IDENTIDADE_PADRAO };
    v.trim().parse::<u32>().unwrap_or(0)
}

// Nome do chunk (C string): o f_parser faz strlen nele.
pub(crate) const OFF_NOME: u64 = 0x780;
// Fonte do probe de "estou num jogo?" — área livre antes do descritor.
pub(crate) const OFF_PROBE: u64 = 0x200;
pub(crate) const TAM_PROBE: usize = 0x100;

/// Primeira linha do chunk que pertence ao script do usuário (1-based).
///
/// O chunk é `wrapper(1) + instantâneo de arquivos(1) + prelude + código`. A UI usa isso para converter o
/// número de linha de um erro de volta para a linha do editor.
pub fn linha_do_usuario() -> usize {
    crate::prelude::completo().lines().count() + 3
}

/// Tamanho da região de dados mapeada no cliente para o chunk.
pub(crate) const TAM_REGIAO: usize = 0x20_0000;

/// Tamanho da região anônima RWX dedicada ao runtime do motor (ring 0x80000 +
/// flat + pfake). NÃO pode ficar na página do stub (5 páginas dentro do
/// próprio libroblox.so): escrever o ring de 0x80000 ali grava por cima de
/// .rodata/.gcc_except_table do .so (o pfake caía em .gcc_except_table) e o
/// IoEvLoop lia a LSDA corrompida e saltava para o stub -> GP fault pós-exec.
pub(crate) const TAM_RING: usize = 0x9_0000;

/// Tamanho da região anônima RWX dedicada à arena do runtime sintético
/// (strings + code_exec + protos + desc + envs + parrs + ctab). Antes vivia na
/// página do stub, DENTRO do livroblox.so — a mesma página que o jogo já pisa
/// (o antigo clobber do flat[0] prova escrita do cliente ali). O clobber
/// intermitente derrubava o hit do GETGLOBAL (~2/3 das vezes quebrava, com os
/// MESMOS bytes de exec e as MESMAS entradas de ctab). Fora do .so é estável.
pub(crate) const TAM_ARENA: usize = 0x1_0000;

/// Quantas vezes o motor reaproveita o freio quando a thread freada não serve
/// (o cliente sobrevive ao SIGSEGV: a chamada remota roda na thread do hook).
const TENTATIVAS: u32 = 3;

/// Teto da descida em `Proto::p[]`. Hub inlinado pelo host (remoto.rs) aninha
/// função dentro de função e passa fácil de 8 níveis; a descida é iterativa e
/// já tem o `feitos`, então o teto só barra um `p[]` corrompido.
const MAX_PROFUNDIDADE: usize = 64;

// Endereços medidos por payload; cada um é conferido
// pelo prólogo antes do uso (`conferir_prologo`), então payload novo falha alto.
pub(crate) const FN_CORPO_CALL: u64 = 0x35f_9470; // corpo de luaD_call: luaD_precall + luaV_execute (3222)
pub(crate) const FN_PRECALL: u64 = 0x27_1ade2; // luaD_precall(L, func, nresults) (3222)
pub(crate) const FN_EXECUTAR: u64 = 0x27_1e810; // luaV_execute(L) (3222)
// luau_load(L, nome, dados, tamanho, env): undump + proteção + limpeza; é o
// caminho que o próprio cliente usa para carregar script. PRELOAD ONLY: ele
// desserializa o chunk e devolve status, sem empilhar closure (medido ao vivo).
pub(crate) const FN_CARREGAR: u64 = 0x271_9e6e;
// luau_load real (3222): luau_load(L=rdi, data=rsi, size=rdx, chunkname=rcx, env=r8).
// Chama luaD_rawrunprotected(0x26bf9b8) com loadsafe(0x3608610); loadsafe
// desserializa o bytecode ver=9 e empilha a closure principal (setclvalue +
// incr_top), devolvendo 0. Diferente do FN_CARREGAR (preload-only, só hash).
pub(crate) const FN_LUAU_LOAD: u64 = 0x271_9d32;
// undump(cache, descriptor, output): o parser de trailer (0x271a370) decide o
// caminho; o resultado da desserialização (Proto* do chunk) sai em output+0x10.
pub(crate) const FN_UNDUMP: u64 = 0x271_a0f8;
// Alocador de GC objects: luaM_newgco_(L, size, tt) -> objeto (release/742
// lmem.h). Com size=sizeLclosure(0)=0x20 e tt=8 cria uma Closure crua.
pub(crate) const FN_ALLOC_CLOSURE: u64 = 0x26b_fa6b;
// Slots do hook de captura do undump (instalado por `luaria-cli hook-undump`):
// +0 = descriptor (rsi), +16 = output (rdx). O trampoline vive em base+0x6dac610.
pub(crate) const OFF_GLOBALS_UNDUMP: u64 = 0x6dac_800;
// Chamada direta do undump: descritor e buffer de saída na faixa livre do stub
// (0x360..0x700). `undump(cache, desc, out)`; desc = {+0x00 nome, +0x08 dados,
// +0x10 tamanho, +0x18 env}. O Proto do chunk sai em out+0x18 (0x271a1ec copia o
// struct de desserialização após `rbx += 8`, então o campo +0x10 do struct cai em
// out+0x18; out+0x10 fica com um campo zerado). O cache global é o que o
// FN_CARREGAR passa como 1º arg (`lea 0x744eb80`).
pub(crate) const OFF_UNDUMP_DESC: u64 = 0x400;
pub(crate) const OFF_UNDUMP_OUT: u64 = 0x480;
pub(crate) const FN_UNDUMP_CACHE: u64 = 0x744_eb80;

// Tabela de despacho do interpretador: 256 ponteiros para handler, indexada pelo
// byte de opcode. É preenchida por relocação (o arquivo só tem zeros), então a
// única leitura confiável é a memória do processo vivo. O índice é embaralhado
// por build; o conteúdo não.
pub(crate) const TAB_DESPACHO: u64 = 0x6e8_c3c0;
const TAM_TAB_DESPACHO: u64 = 256;

// No `loadsafe` o resultado do verificador de assinatura é comparado com 1 e, se bater, o load morre com "bytecode corrupted". Chunks
// abaixo de 0x118 bytes nunca chegam à verificação de verdade; a partir daí ela
// roda e recusa qualquer bytecode sem assinatura da Roblox. Como não dá para
// assinar, trocamos a constante do compare por um valor que o verificador nunca
// devolve (ele só retorna 0 ou 1) e o undump segue normalmente.
pub(crate) const SITE_VERIFICACAO: u64 = 0x360_87bb;
const BYTES_VERIFICACAO: [u8; 4] = [0x83, 0xf8, 0x01, 0x75];
const BYTES_VERIFICACAO_PATCH: [u8; 4] = [0x83, 0xf8, 0x7f, 0x75];
/// Tamanho a partir do qual o `loadsafe` executa a verificação de assinatura.
const TAM_MIN_VERIFICACAO: usize = 0x118;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}

pub struct Motor {
    pub pid: i32,
    pub alvo: Alvo,
    pub elf: Elf,
    pub anchors: Anchors,
    pub hook: Option<Hook>,
    /// Estados já identificados como LuaApp, com validade (ver `estado_jogo`).
    pub estados: std::cell::RefCell<crate::estado_jogo::Estados>,
    pub identidade: crate::estado_jogo::Identidade,
    /// Região mmap no cliente onde o chunk é escrito (0 = ainda não criada).
    pub regiao: std::cell::Cell<u64>,
    /// Região mmap anônima RWX dedicada ao runtime do motor (ring + flat +
    /// pfake). Fica fora do .so de propósito (ver `TAM_RING`). 0 = não criada.
    pub ring: std::cell::Cell<u64>,
    /// Região mmap anônima RWX da arena do runtime sintético (ver `TAM_ARENA`).
    /// 0 = ainda não criada.
    pub arena: std::cell::Cell<u64>,
    /// Stub cru de `mmap` (12 B) no fim da página da ponte — ver
    /// `ponte_nativas::OFF_SYSCALL_MMAP`. 0 = ainda não montada; nesse caso
    /// `mmap_anonimo` cai no stub do PLT (wrapper do jogo, frágil).
    pub syscall_stub: std::cell::Cell<u64>,
    pub indice: crate::eh_frame::Indice,
    /// Primeiros bytes da seção de código do último chunk compilado: serve para
    /// localizar o campo `code` do Proto em runtime (o offset muda por build).
    pub assinatura: std::cell::RefCell<Vec<u8>>,
    /// Último chunk já traduzido para os opcodes do cliente (usado pelo patch).
    pub chunk_remapeado: std::cell::RefCell<Vec<u8>>,
    /// Buffer compilado pelo luau-compile (antes do remap/padding): usado para
    /// derivar os bytes esperados do code entry da closure principal.
    pub chunk_compilado: std::cell::RefCell<Vec<u8>>,
    /// Prefixos de code-entry esperados (bytes convertidos) de TODOS os protos
    /// do buffer remapeado: o heap-scan do empilhar_closure pontua candidatos
    /// cujo [proto+0x38] casa com qualquer um deles.
    pub ce_esperados: std::cell::RefCell<Vec<Vec<u8>>>,
    /// Direct-call (0x3607027) já executou o print? Quando sim, o corpo do
    /// chunk não precisa rodar no VM (o CALL do VM é que está quebrado).
    pub direct_call_ok: std::cell::Cell<bool>,
    /// Snapshot (endereço, bytes originais) de células do JOGO que o motor
    /// patcheia para executar o chunk (flags globais, Gcache, tabela VM2,
    /// cache do loadsafe). Restauradas antes de soltar as threads — sem isso
    /// os workers do jogo despacham por estado nosso e morrem em segundos.
    pub salvaguardas: std::cell::RefCell<Vec<(u64, Vec<u8>)>>,
    /// O restore pré-soltura (texto+dados) já rodou nesta execução; o backup
    /// tardio do cli não deve tentar de novo (a essa altura o processo pode
    /// ter morrido e o jogo muda as células legitimamente).
    pub restaurado: std::cell::Cell<bool>,
}

#[derive(Debug)]
pub enum ErroMotor {
    SemCliente,
    SemPayload(String),
    SemAncoras,
    Io(String),
    Compilacao(i32),
    TempoEsgotado,
    /// A thread freada pertence ao LuaApp (tela inicial), não a um jogo.
    ForaDoJogo,
}

impl std::fmt::Display for ErroMotor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErroMotor::SemCliente => write!(f, "Mocktail client is not open"),
            ErroMotor::SemPayload(e) => write!(f, "unreadable payload: {e}"),
            ErroMotor::SemAncoras => write!(f, "VM anchors not resolved in this payload"),
            ErroMotor::Io(e) => write!(f, "memory failure: {e}"),
            ErroMotor::Compilacao(s) => write!(f, "the chunk did not compile (status {s})"),
            ErroMotor::TempoEsgotado => write!(f, "no script load in 120s"),
            ErroMotor::ForaDoJogo => write!(f, "LuaApp state, not a game"),
        }
    }
}

/// Zera o flag de pausa do hook do Luaria em `off`. Sem hook nosso ali, não faz nada.
fn soltar_hook(alvo: &Alvo, off: u64) {
    if let Ok(h) = Hook::adotar(alvo, off) {
        h.liberar(alvo).ok();
    }
}

/// Sem isso, um luaria morto no meio da execução deixa o freio armado e a thread
/// do jogo presa no laço do stub. Erro é ignorado: se o processo morreu, não há
/// o que soltar.
impl Drop for Motor {
    fn drop(&mut self) {
        if let Ok(off) = self.offset_freio() {
            soltar_hook(&self.alvo, off);
        }
        if let (Some(_), Some(off)) = (&self.hook, self.anchors.luau_load) {
            soltar_hook(&self.alvo, off);
        }
    }
}

impl Motor {
    /// Conecta no processo vivo e resolve tudo que depende da versão do payload.
    pub fn conectar() -> Result<Motor, ErroMotor> {
        Self::conectar_excluindo(&[])
    }

    /// `excluidos` são pids de clientes que já têm motor: não os escolhe de novo.
    pub fn conectar_excluindo(excluidos: &[i32]) -> Result<Motor, ErroMotor> {
        let pid = crate::process::escolher_candidato(&crate::process::candidatos_payload(), excluidos)
            .ok_or(ErroMotor::SemCliente)?;
        Self::conectar_pid(pid)
    }

    pub fn conectar_pid(pid: i32) -> Result<Motor, ErroMotor> {
        let alvo = Alvo::novo(pid).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let elf = Elf::open(&alvo.caminho).map_err(|e| ErroMotor::SemPayload(e.to_string()))?;
        let tabela = XrefTable::build(&elf);
        let anchors = crate::vm::resolve_com(&elf, &tabela);
        if anchors.luau_load.is_none() || anchors.lua_d_call.is_none() {
            return Err(ErroMotor::SemAncoras);
        }
        let indice = crate::eh_frame::Indice::novo(&elf);
        let base = alvo.base;
        Self::validar_ancoras(&alvo, &indice)?;
        let motor = Motor {
            pid,
            alvo,
            elf,
            anchors,
            hook: None,
            indice,
            estados: Default::default(),
            regiao: Default::default(),
            ring: Default::default(),
            arena: Default::default(),
            syscall_stub: Default::default(),
            identidade: Identidade {
                pid,
                inicio: crate::process::inicio_do_processo(pid).unwrap_or(0),
                base,
            },
            assinatura: Default::default(),
            chunk_remapeado: Default::default(),
            chunk_compilado: Default::default(),
            ce_esperados: Default::default(),
            direct_call_ok: std::cell::Cell::new(false),
            salvaguardas: Default::default(),
            restaurado: std::cell::Cell::new(false),
        };
        // luaria anterior pode ter morrido com o freio armado: solta antes de usar
        if let Ok(off) = motor.offset_freio() {
            soltar_hook(&motor.alvo, off);
        }
        Ok(motor)
    }

    pub fn caminho_payload(&self) -> PathBuf {
        PathBuf::from(&self.alvo.caminho)
    }

    /// (só viu LuaApp, PlaceId) para a UI classificar o cliente sem anexar.
    pub fn estado_cliente(&self) -> (bool, Option<u64>) {
        let estados = self.estados.borrow();
        (estados.so_menu(), estados.place())
    }

    /// Anel da ponte jogo→host, lido do stub do freio. `None` antes da primeira execução
    /// nossa neste processo ou se o endereço gravado não aponta mais para um anel válido.
    pub fn anel_ponte(&self) -> Option<u64> {
        let stub = Hook::adotar(&self.alvo, self.offset_freio().ok()?).ok()?.stub;
        let anel = self.alvo.u64_em(stub + OFF_PONTE_ANEL).ok().filter(|a| *a != 0)?;
        self.anel_valido(anel).then_some(anel)
    }

    /// Lê a tabela de despacho viva e monta o mapa de opcodes deste build.
    ///
    /// O interpretador despacha pela tabela indexada pelo opcode; quantos índices existem não muda,
    /// mas quais estão preenchidos (e em que byte) é embaralhado por build. A
    /// ordem dos handlers por endereço é a ordem do arquivo `lvmexecute.cpp`,
    /// então ela é a âncora estável do casamento.
    pub fn mapa_opcodes(&self) -> Result<crate::opcodes::Mapa, ErroMotor> {
        let mut entradas = Vec::new();
        for i in 0..TAM_TAB_DESPACHO {
            let p = self.alvo.base + TAB_DESPACHO + i * 8;
            let v = self.alvo.u64_em(p).map_err(|e| ErroMotor::Io(e.to_string()))?;
            if v != 0 {
                entradas.push((v, i as u8));
            }
        }
        eprintln!(
            "[mapa] {} entradas preenchidas, slots: {:?}",
            entradas.len(),
            entradas.iter().map(|(_, b)| b).collect::<Vec<_>>()
        );
        // Dump ordenado por endereço: posição física = ordem das cláusulas
        // VM_CASE em lvmexecute.cpp. Útil para caçar deslocamentos do mapa.
        if std::env::var("LUARIA_MAPA_DUMP").is_ok() {
            let mut ord = entradas.clone();
            ord.sort_unstable();
            let base = self.alvo.base;
            let txt: String = ord
                .iter()
                .enumerate()
                .map(|(i, (v, b))| format!("{i}\t{:#x}\t{}\n", v - base, b))
                .collect();
            std::fs::write("/tmp/mapa_entries.txt", txt).ok();
        }
        crate::opcodes::Mapa::das_entradas(&entradas)
            .map_err(|e| ErroMotor::Io(format!("opcode map: {e}")))
    }

    /// Instala o hook (idempotente) e devolve a página de trabalho.
    pub fn garantir_hook(&mut self) -> Result<Hook, ErroMotor> {
        let off = self.anchors.luau_load.ok_or(ErroMotor::SemAncoras)?;
        if let Some(h) = &self.hook {
            return Ok(h.clone());
        }
        let mut instalado = None;
        for tentativa in 1..=12 {
            match Hook::adotar(&self.alvo, off) {
                Ok(h) => {
                    instalado = Some(h);
                    break;
                }
                Err(_) => match Hook::instalar(&self.alvo, &self.elf, off, None, true) {
                    Ok(h) => {
                        instalado = Some(h);
                        break;
                    }
                    // função quente: espera ela sair dos bytes e tenta de novo
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(60 * tentativa));
                    }
                    Err(e) => return Err(ErroMotor::Io(e.to_string())),
                },
            }
        }
        let h = instalado.ok_or_else(|| {
            ErroMotor::Io("could not install the hook: function always running".into())
        })?;
        self.hook = Some(h.clone());
        Ok(h)
    }

    /// Executa Lua no cliente. Retorna as linhas de diagnóstico do caminho usado.
    ///
    /// O freio fica em `luaD_call` (chamada o tempo todo): quando armado, a
    /// primeira chamada de script para a thread com o `lua_State` vivo, o host
    /// aproveita a pausa, executa e solta.
    pub fn executar(&mut self, codigo: &str) -> Result<Vec<String>, ErroMotor> {
        let mut log = Vec::new();
        let r = self.executar_log(codigo, &mut log);
        if r.is_err() {
            for l in &log {
                eprintln!("[exec] {l}");
            }
        }
        r.map(|_| log)
    }

    /// Restaura no jogo os bytes originais de .text que o motor patcheou para
    /// executar o chunk (stubs/trampolins/discriminadores/NOPs de hook).
    ///
    /// Por quê: depois que o chunk termina, o VM do jogo continua despachando
    /// pelos mesmos stubs — com o hook-check NOPado, o fill-loop de re-entrada
    /// pulado e o estado compartilhado (ring/fake_ci/página AX) clobberado por
    /// threads do jogo. Medido: workers morrem em segundos com segfault em
    /// 271eb65 (FN_EXECUTAR), 6daa1ac (meio do tramp_ent) e 3602835. Com o
    /// texto restaurado, o jogo volta ao comportamento 100% original.
    ///
    /// Chamado depois que o print do chunk já vazou pro console (settle do
    /// CreatorOutput). Janelas = ranges contíguos que cobrem todos os sítios:
    ///   A: 35fa105..35fc1e0 — stub tracer, table-jump@35fa156, epi@35fa168,
    ///      nc5@35fb358, sc@35fbb58, hook-nop@35fbb6d, fs@35fbc84,
    ///      bd/nf/fill-skip/lf/da/cb/re @35fbd6b..35fbdb5, ret-hook-nop
    ///      @35fbe60, pb@35fbf60, res@35fc0a2, discriminador@35fc189.
    ///   B: 271aae0..271ac90 — nc7@271aae3, nc6@271ab1b, flag resolver@271ac87.
    ///   C: 2733c00..2733c40 — tft@2733c26 (+ ent@2733c0f, desligado).
    ///   D: 360a011 (5B) — hook push-closure do loadsafe.
    pub fn restaurar_texto(&self) -> Result<usize, ErroMotor> {
        // Para o VM inteiro durante a troca: sem isso um worker pode despachar
        // por um stub enquanto os bytes do E9/original estão sendo trocados.
        // A guarda solta todas as threads tanto no sucesso quanto no erro.
        let paradas = self.alvo.parar_com_guarda();
        if paradas.tids.is_empty() {
            return Err(ErroMotor::Io(
                "restaurar texto: nenhuma thread pôde ser parada".into(),
            ));
        }
        let r = self.restaurar_texto_parado();
        drop(paradas);
        r
    }

    /// Variante para `fase_remota`, que já detém TODAS as threads. Restaurar
    /// aqui — antes da guarda dela soltar os workers — elimina a janela em que
    // o jogo despacha pelos stubs depois do chunk e antes de `cmd_exec` rodar.
    fn restaurar_texto_parado(&self) -> Result<usize, ErroMotor> {
        const JANELAS: [(u64, usize); 5] = [
            (0x35fa0a5, 0x35fc1e0 - 0x35fa0a5), // inclui pro@35fa0a5, fp@35fa0ff
            (0x271aae0, 0x1b0),
            (0x2733c00, 0x40),
            (0x360a011, 5),
            (0x36087bb, 4), // dispensar_verificacao byte
        ];
        let mut n = 0usize;
        for (off, len) in JANELAS {
            let bytes = self
                .elf
                .bytes_at(off, len)
                .ok_or_else(|| ErroMotor::Io(format!("janela {off:#x} fora do ELF")))?
                .to_vec();
            let addr = self.alvo.base + off;
            self.alvo
                .escrever(addr, &bytes)
                .map_err(|e| ErroMotor::Io(format!("restaurar {off:#x}: {e}")))?;
            // Prova binária pós-escrita, ainda com o jogo parado.
            let atual = self
                .alvo
                .bytes(addr, len)
                .map_err(|e| ErroMotor::Io(format!("verificar {off:#x}: {e}")))?;
            if atual != bytes {
                return Err(ErroMotor::Io(format!(
                    "restauração {off:#x} não confere"
                )));
            }
            n += 1;
        }
        Ok(n)
    }

    /// Guarda os bytes originais de uma célula do JOGO antes de patcheá-la.
    /// Dedupe por (endereço, tamanho): o primeiro snapshot é o valor pré-execução.
    fn salvaguarda(&self, addr: u64, bytes: usize) {
        if addr < 0x1000 || bytes == 0 {
            return;
        }
        {
            let sv = self.salvaguardas.borrow();
            if sv.iter().any(|(a, b)| *a == addr && b.len() == bytes) {
                return;
            }
        }
        if let Ok(b) = self.alvo.bytes(addr, bytes) {
            self.salvaguardas.borrow_mut().push((addr, b));
        }
    }

    /// Devolve ao jogo todas as células salvas por `salvaguarda`. Roda com as
    /// threads paradas (dentro de `fase_remota`), antes de soltar os workers.
    pub fn restaurar_dados(&self) -> Result<usize, ErroMotor> {
        let sv = self.salvaguardas.borrow();
        let mut n = 0usize;
        for (addr, bytes) in sv.iter().rev() {
            self.alvo
                .escrever(*addr, bytes)
                .map_err(|e| ErroMotor::Io(format!("restaurar {addr:#x}: {e}")))?;
            n += 1;
        }
        Ok(n)
    }

    /// Igual a `executar`, mas entrega o log mesmo em caso de erro — a UI usa
    /// isso para mostrar onde o diagnóstico parou.
    pub fn executar_com_log(&mut self, codigo: &str, log: &mut Vec<String>) -> Result<(), ErroMotor> {
        self.executar_log(codigo, log)
    }

    /// Captura um load real do jogo: freia no loadsafe e lê os
    /// argumentos + os primeiros bytes do chunk. Serve para descobrir a versão
    /// de bytecode que o payload realmente usa.
    pub fn capturar_load(&mut self, log: &mut Vec<String>) -> Result<(), ErroMotor> {
        let alvo = self.anchors.luau_load_wrapper.ok_or(ErroMotor::SemAncoras)?;
        let freio = match Hook::adotar(&self.alvo, alvo) {
            Ok(h) => h,
            Err(_) => Hook::instalar(&self.alvo, &self.elf, alvo, None, false)
                .map_err(|e| ErroMotor::Io(e.to_string()))?,
        };
        freio.desarmar(&self.alvo).ok();
        freio.pedir_pausa(&self.alvo).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let t0 = std::time::Instant::now();
        while !freio.em_pausa(&self.alvo) {
            if t0.elapsed().as_secs() > 90 {
                freio.liberar(&self.alvo).ok();
                return Err(ErroMotor::TempoEsgotado);
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // os slots do stub são compartilhados entre threads; os registradores da
        // thread freada são a única fonte confiável dos argumentos desta chamada
        let paradas = self.alvo.parar_com_guarda();
        let r = (|| -> Result<(), ErroMotor> {
            let tid = self
                .thread_em_pausa(&paradas.tids, freio.stub)
                .ok_or(ErroMotor::Io("pause thread not found".into()))?;
            let r = regs_completos(tid).ok_or(ErroMotor::Io("no registers".into()))?;
            let a = [r[14], r[13], r[12], r[11], r[9], r[8]];
            log.push(format!(
                "load: L={:#x} nome={:#x} dados={:#x} tam={} env={}",
                a[0], a[1], a[2], a[3], a[4]
            ));
            let n = (a[3] as usize).min(64);
            if let Ok(b) = self.alvo.bytes(a[2], n) {
                log.push(format!("bytes: {}", hex(&b)));
            }
            if let Ok(nome) = self.alvo.bytes(a[1], 32) {
                log.push(format!("nome: {}", hex(&nome)));
            }
            Ok(())
        })();
        freio.liberar(&self.alvo).ok();
        r
    }

    /// Reconecta se o cliente trocou (jogo novo = processo novo) e só então
    /// executa. O freio sai sempre desarmado, qualquer que seja o resultado.
    fn executar_log(&mut self, codigo: &str, log: &mut Vec<String>) -> Result<(), ErroMotor> {
        self.revalidar(log)?;
        let off_call = self.offset_freio()?;
        let r = self.executar_com_freio(codigo, off_call, log);
        soltar_hook(&self.alvo, off_call);
        r
    }

    fn offset_freio(&self) -> Result<u64, ErroMotor> {
        match std::env::var("LUARIA_FREIO") {
            Ok(v) => u64::from_str_radix(v.trim_start_matches("0x"), 16)
                .map_err(|_| ErroMotor::Io("invalid LUARIA_FREIO".into())),
            Err(_) => self.anchors.lua_d_call.ok_or(ErroMotor::SemAncoras),
        }
    }

    fn executar_com_freio(
        &mut self,
        codigo: &str,
        off_call: u64,
        log: &mut Vec<String>,
    ) -> Result<(), ErroMotor> {
        let freio = match Hook::adotar(&self.alvo, off_call) {
            Ok(h) => h,
            Err(_) => Hook::instalar(&self.alvo, &self.elf, off_call, None, false)
                .map_err(|e| ErroMotor::Io(e.to_string()))?,
        };
        freio.desarmar(&self.alvo).map_err(|e| ErroMotor::Io(e.to_string()))?;

        let chunk = self.preparar_chunk(codigo, log)?;
        let nome = freio.stub + OFF_NOME;
        self.alvo
            .escrever(nome, b"=luaria\0")
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        let tam_dados = chunk.len();
        // Chunk grande cai na verificação de assinatura do loadsafe e volta
        // status 1; neutraliza o compare só quando o tamanho chega lá.
        if tam_dados >= TAM_MIN_VERIFICACAO {
            self.dispensar_verificacao(log)?;
        }
        let trap = crate::remote::preparar_trap(&self.alvo, freio.stub)
            .map_err(|e| ErroMotor::Io(e.to_string()))?;

        // O freio consome uma entrada em luaD_call por tentativa. Se a thread
        // que parou não serve (estado quebrado pelo undump), limpa o estado e
        // arma de novo — a thread que morreu no SIGSEGV é descartável e o
        // cliente continua jogando.
        let mut ultimo = ErroMotor::TempoEsgotado;
        let comeco = std::time::Instant::now();
        let mut tentativa = 0u32;
        // Sem o sleep de 50 ms no ramo do app o laço gira sem pausa: este teto
        // evita travar para sempre se o cliente estiver parado no menu.
        const VOLTAS_APP_MAX: u32 = 3000;
        const TEMPO_APP_MAX: u64 = 30;
        let mut app_seguidas = 0u32;
        let mut app_desde: Option<std::time::Instant> = None;
        fn erro_menu(voltas: u32) -> ErroMotor {
            ErroMotor::Io(format!(
                "{voltas} LuaApp captures in a row and none from a game; is the client on the menu?"
            ))
        }
        loop {
            tentativa += 1;
            if comeco.elapsed().as_secs() > 180 {
                freio.liberar(&self.alvo).ok();
                return Err(ultimo);
            }
            freio.liberar(&self.alvo).ok();
            if tentativa > 1 {
                log.push(format!("attempt {tentativa}/{TENTATIVAS}"));
                // deixa a thread anterior sair do laço do stub antes de armar de novo
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            freio.pedir_pausa(&self.alvo).map_err(|e| ErroMotor::Io(e.to_string()))?;
            let t0 = std::time::Instant::now();
            while !freio.em_pausa(&self.alvo) {
                if t0.elapsed().as_secs() > 20 {
                    break;
                }
                // primeiros 5 ms giram sem dormir: o sleep do kernel custa ~1 ms e atrasa cada volta
                if t0.elapsed() < std::time::Duration::from_millis(5) {
                    std::hint::spin_loop();
                } else {
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
            }
            if !freio.em_pausa(&self.alvo) {
                log.push("the pause did not arrive in 20s (no thread went through the hook?)".into());
                ultimo = ErroMotor::TempoEsgotado;
                continue;
            }
            // L já rejeitado é thread do app: solta antes de mexer nas faixas ou
            // no chunk, senão cada volta custa a restauração inteira.
            let agora = std::time::Instant::now();
            let l_slot = freio.args(&self.alvo).map(|a| a[0]).ok();
            if l_slot.is_some_and(|l| self.estados.borrow_mut().foi_rejeitado(l, agora)) {
                freio.liberar(&self.alvo).ok();
                app_seguidas += 1;
                app_desde.get_or_insert(agora);
                if app_seguidas > VOLTAS_APP_MAX
                    || app_desde.is_some_and(|d| d.elapsed().as_secs() > TEMPO_APP_MAX)
                {
                    return Err(erro_menu(app_seguidas));
                }
                tentativa -= 1;
                continue;
            }
            if let Err(e) = self.alvo.atualizar_faixas() {
                freio.liberar(&self.alvo).ok();
                return Err(ErroMotor::Io(format!("unreadable maps: {e}")));
            }
            match self.fase_remota(&freio, nome, &chunk, trap, log) {
                Ok(()) => {
                    freio.liberar(&self.alvo).ok();
                    return Ok(());
                }
                Err(ErroMotor::ForaDoJogo) => {
                    app_seguidas += 1;
                    app_desde.get_or_insert(agora);
                    if app_seguidas > VOLTAS_APP_MAX
                        || app_desde.is_some_and(|d| d.elapsed().as_secs() > TEMPO_APP_MAX)
                    {
                        freio.liberar(&self.alvo).ok();
                        return Err(erro_menu(app_seguidas));
                    }
                    if self.estados.borrow_mut().esgotou(std::time::Instant::now()) {
                        let (novos, repetidos) = self.estados.borrow().contadores();
                        log.push(format!(
                            "capture: {novos} new app states, {repetidos} re-hits of an already rejected state"
                        ));
                        let lista: Vec<String> = self
                            .estados
                            .borrow()
                            .amostra(6)
                            .iter()
                            .map(|v| format!("{v:#x}"))
                            .collect();
                        freio.liberar(&self.alvo).ok();
                        return Err(ErroMotor::Io(format!(
                            "{MAX_REJEITADOS} LuaApp lua_States and none from a game (e.g. {}); is the client on the menu?",
                            lista.join(", ")
                        )));
                    }
                    // thread do app: solta, deixa outra entrar e tenta de novo.
                    // Não conta como falha — o jogo pode estar carregando.
                    freio.liberar(&self.alvo).ok();
                    tentativa -= 1;
                    continue;
                }
                Err(e) => {
                    app_seguidas = 0;
                    app_desde = None;
                    log.push(format!("attempt {tentativa} failed: {e}"));
                    ultimo = e;
                    if tentativa >= TENTATIVAS {
                        freio.liberar(&self.alvo).ok();
                        return Err(ultimo);
                    }
                }
            }
        }
    }

    /// Embrulha o script (prelude + fronteira de erro), compila e devolve o
    /// bytecode já no mapa de opcodes do cliente.
    ///
    /// A fronteira é `coroutine.resume`: o fast-pcall da Roblox não sobrevive à
    /// nossa pilha falsa, mas `lua_resume` devolve `(false, erro)` sem tocá-lo.
    fn preparar_chunk(&self, codigo: &str, log: &mut Vec<String>) -> Result<Vec<u8>, ErroMotor> {
        let (codigo, remoto) = crate::remoto::resolver_remoto(codigo, log);
        let codigo = codigo.as_str();
        let corpo = if std::env::var("LUARIA_SEM_PRELUDE").is_ok() {
            codigo.to_string()
        } else {
            // a identidade entra colada à linha do instantaneo (antes do prelude,
            // que lê __luaria_identidade ao rodar) e não desloca linha_do_usuario().
            let elev = match identidade_pedida() {
                0 => String::new(),
                n => format!(" __luaria_identidade = {n};"),
            };
            format!(
                "{}{}\n{}\n{}{codigo}",
                crate::arquivos::instantaneo(),
                elev,
                crate::prelude::completo(),
                crate::prelude::ponte_globais(codigo)
            )
        };
        let fonte = match std::env::var("LUARIA_WRAP").as_deref() {
            Ok("0") => corpo,
            Ok("pcall") => format!("return pcall(function()\n{corpo}\nend)\n"),
            _ => embrulhar(&corpo),
        };
        let mut b = if let Ok(path) = std::env::var("LUARIA_RAW_CHUNK") {
            std::fs::read(&path).map_err(|e| ErroMotor::Io(format!("LUARIA_RAW_CHUNK: {e}")))?
        } else {
            compilar(&fonte).map_err(|e| ErroMotor::Io(format!(
                "luau-compile: {e}{}",
                if remoto { " (the code has inlined remote content; line numbers may not match)" } else { "" }
            )))?
        };
        // LUARIA_VER=N sobrescreve o byte de versão do bytecode (o fork emite 14;
        // o build interno pode exigir outro valor no range do lvmload do cliente).
        if let Ok(v) = std::env::var("LUARIA_VER") {
            if let (Some(n), Some(b0)) = (v.parse::<u8>().ok(), b.get_mut(0)) {
                *b0 = n;
            }
        }
        // o bytecode público numera opcode pela ordem do enum; este build
        // embaralha os valores, então traduz antes de entregar ao loader.
        // A cópia p/ chunk_compilado é INCONDICIONAL (crítica round-2, 4b):
        // se `code_section` falhasse, o buffer do chunk ANTERIOR sobrevivia e
        // ce_exp seria computado do chunk errado -> REJEITADO/ATENÇÃO falsos.
        *self.chunk_compilado.borrow_mut() = b.clone();
        if let Some(code) = crate::opcodes::code_section(&b, 0) {
            log.push(format!(
                "code section[0..96] canonico: {}",
                hex(&code[..code.len().min(96)])
            ));
        }
        let mapa = self.mapa_opcodes()?;
        let remapeado = crate::opcodes::remapear(&b, &mapa)
            .map_err(|e| ErroMotor::Io(format!("remapeamento: {e}")))?;
        // LUARIA_SEM_REMAP=1 manda o canônico e deixa o undump do cliente traduzir.
        // CALL vai para o formato de 3 palavras do cliente (word0+aux+flags):
        // o handler rápido (Phase-Y -> 0x7f) consome 3 palavras.
        let mut final_;
        let mut code_starts: Vec<usize>;
        if std::env::var("LUARIA_SEM_REMAP").is_ok() {
            // π estático (pré-patch) para inverter serialized->slot rápido.
            let pi_static = self
                .alvo
                .bytes(self.alvo.base + 0x74b09c, 256)
                .unwrap_or_else(|_| vec![0u8; 256]);
            let (d, cs) = crate::opcodes::padded_calls(&b, &mapa, &pi_static)
                .map_err(|e| ErroMotor::Io(format!("padding de CALL: {e}")))?;
            final_ = d;
            code_starts = cs;
        } else {
            final_ = remapeado.clone();
            code_starts = match crate::opcodes::percorrer(&remapeado) {
                Ok(ps) => ps.iter().map(|pr| pr.codigo.start).collect(),
                Err(_) => vec![],
            };
        }
        // LUARIA_OPCODE_SWEEP=1: sonda a permutação serialized->executable do
        // loadsafe. A proto principal vira N instruções [i,77,77,77]; o CE
        // executável devolvido dá π(i) por instrução (operandos preservados).
        if std::env::var("LUARIA_OPCODE_SWEEP").is_ok() {
            // LUARIA_SWEEP_FILL="A,B,C" escolhe os operandos da sonda (default
            // 77,77,77). O padrão muda a saída do conversor para bytes cuja
            // tradução depende dos operandos (77/48/188/198/111...).
            let fill: [u8; 3] = std::env::var("LUARIA_SWEEP_FILL")
                .ok()
                .and_then(|s| {
                    let v: Vec<u8> = s.split(',').filter_map(|x| x.trim().parse().ok()).collect();
                    if v.len() == 3 { Some([v[0], v[1], v[2]]) } else { None }
                })
                .unwrap_or([0x77, 0x77, 0x77]);
            let principal = crate::opcodes::proto_principal(&final_).unwrap_or(0);
            if let Some(pr) = crate::opcodes::percorrer(&final_).ok().and_then(|ps| ps.into_iter().nth(principal)) {
                let r = pr.codigo;
                for (i, w) in final_[r.clone()].chunks_mut(4).enumerate() {
                    w[0] = (i % 256) as u8;
                    w[1] = fill[0];
                    w[2] = fill[1];
                    w[3] = fill[2];
                }
                log.push(format!(
                    "opcode sweep: proto {principal}, {} instrucoes [i,{},{},{}]",
                    r.len() / 4,
                    fill[0],
                    fill[1],
                    fill[2]
                ));
            }
        }
        // LUARIA_CONTAINER=1 anexa o trailer de 40 bytes que o loader interno do
        // cliente exige: A@0, B=A^0x946ac432@8, C@16, D@36 (ver 0x271a370 do payload).
        // LUARIA_CONTAINER=0 desliga (chunk já traz o próprio trailer, ex.:
        // contêiner nativo capturado do jogo).
        let container_on = std::env::var("LUARIA_CONTAINER").map(|v| v != "0").unwrap_or(false);
        if container_on {
            let a: u32 = std::env::var("LUARIA_TRAILER_A").ok().and_then(|v| u32::from_str_radix(v.trim(), 10).ok()).unwrap_or(0);
            let c: u32 = std::env::var("LUARIA_TRAILER_C").ok().and_then(|v| u32::from_str_radix(v.trim(), 10).ok()).unwrap_or(0);
            let d: u32 = std::env::var("LUARIA_TRAILER_D").ok().and_then(|v| u32::from_str_radix(v.trim(), 10).ok()).unwrap_or(0);
            final_.extend_from_slice(&trailer_container(a, c, d));
        }
        if final_.len() > TAM_REGIAO {
            return Err(ErroMotor::Io(format!("bytecode of {} bytes exceeds {} KB", final_.len(), TAM_REGIAO / 1024)));
        }
        *self.chunk_remapeado.borrow_mut() = final_.clone();
        // Prefixos de code-entry esperados de TODOS os protos do buffer
        // remapeado (já com opcodes convertidos pelo mapa): o heap-scan do
        // empilhar_closure pontua candidatos cujo [proto+0x38] casa com
        // qualquer prefixo. O prelude desloca os índices, então não dá para
        // assumir proto0 = chunk principal.
        // Prefixos de code-entry esperados: bytes CRUS do code section de cada
        // proto no buffer final_ (o que o undump desserializa verbatim no heap;
        // a tradução π acontece no dispatch da VM, não no load). code_starts dá
        // o offset de cada code section após o padding de CALLs.
        let mut esperados: Vec<Vec<u8>> = Vec::new();
        for (i, &cs) in code_starts.iter().enumerate() {
            if let Some(code) = final_.get(cs..cs + 16) {
                log.push(format!("esperado proto[{i}]: raw code[0..16]={}", hex(code)));
                esperados.push(code.to_vec());
            }
        }
        *self.ce_esperados.borrow_mut() = esperados;
        if std::env::var("LUARIA_DUMP_FINAL").is_ok() {
            let pi = self.alvo.bytes(self.alvo.base + 0x74b09c, 256).unwrap_or_default();
            log.push(format!("DUMP final_ ({} bytes): {}", final_.len(), hex(&final_)));
            log.push(format!(
                "DUMP π: [0x41]={:#x} [0x07]={:#x} full={}",
                pi.get(0x41).copied().unwrap_or(0xff),
                pi.get(0x07).copied().unwrap_or(0xff),
                hex(&pi)
            ));
        }
        if let Some(code) = crate::opcodes::code_section(&remapeado, 0) {
            *self.assinatura.borrow_mut() = code[..code.len().min(16)].to_vec();
            log.push(format!(
                "code section[0..128] remapeado: {}",
                hex(&code[..code.len().min(128)])
            ));
        }
        log.push(format!("mapa por_enum: {}", mapa.por_enum.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        log.push(format!("luau-compile: {} bytes", final_.len()));
        Ok(final_)
    }

    /// Valida os prólogos vivos e grava o bloco de nativas na página do stub (só se os
    /// bytes diferirem: reescrever código que um script anterior ainda possa estar
    /// chamando seria perigoso). `None` = roda sem nativas, o executor continua.
    fn preparar_nativas(&self, sessao: &Sessao, trap: u64, stub: u64, log: &mut Vec<String>) -> Option<[u64; nativas::QTD as usize]> {
        if !nativas::ligadas() {
            log.push("nativas desligadas (LUARIA_NATIVAS=0)".into());
            return None;
        }
        let conferido = nativas::FUNCOES_JOGO
            .iter()
            .try_for_each(|f| self.conferir_prologo(f.va, &f.prologo));
        if let Err(e) = conferido {
            log.push(format!("WARNING: natives disabled, payload changed: {e}"));
            return None;
        }
        let bloco = nativas::montar_bloco(self.alvo.base);
        let destino = stub + nativas::OFF_NATIVAS;
        if self.alvo.bytes(destino, bloco.len()).map_or(true, |atual| atual != bloco) {
            let gravou = self.alvo.escrever(destino, &bloco).is_ok()
                && self.alvo.bytes(destino, bloco.len()).map_or(false, |lido| lido == bloco);
            if !gravou {
                log.push("WARNING: natives disabled, failed to write the block to the stub".into());
                return None;
            }
            log.push(format!("natives: {} byte block written at stub+{:#x}", bloco.len(), nativas::OFF_NATIVAS));
        }
        let (pagina, _) = match self.preparar_ponte(sessao, stub, trap) {
            Ok(ponte) => ponte,
            Err(e) => {
                log.push(format!("AVISO: nativas desligadas, ponte: {e}"));
                return None;
            }
        };
        Some([
            stub + nativas::OFF_GETRAWMETATABLE,
            stub + nativas::OFF_SETRAWMETATABLE,
            stub + nativas::OFF_SETREADONLY,
            stub + nativas::OFF_GETCONSTANT,
            stub + nativas::OFF_GETUPVALUE,
            stub + nativas::OFF_GETGC,
            pagina + ponte_nativas::OFF_PE as u64,
            pagina + ponte_nativas::OFF_PR as u64,
            pagina + ponte_nativas::OFF_SK as u64,
            pagina + ponte_nativas::OFF_SU as u64,
        ])
    }

    /// Página de código e anel da ponte, guardados no stub. Reusa os da execução
    /// anterior (ou de um Motor que readotou o stub) se ainda baterem; senão aloca.
    /// Por que reescrever a página se o conteúdo difere: o endereço do anel ou do
    /// pushlstring pode ter mudado desde que ela foi gravada.
    fn preparar_ponte(&self, sessao: &Sessao, stub: u64, trap: u64) -> Result<(u64, u64), ErroMotor> {
        self.conferir_prologo(nativas::PUSHLSTRING_VA, &nativas::PROLOGO_PUSHLSTRING)?;
        self.conferir_prologo(nativas::BARRIERF_VA, &nativas::PROLOGO_BARRIERF)?;
        self.conferir_prologo(nativas::LUA_SETUPVALUE_VA, &nativas::PROLOGO_LUA_SETUPVALUE)?;
        let guardado_anel = self.alvo.u64_em(stub + OFF_PONTE_ANEL).unwrap_or(0);
        let anel = if self.anel_valido(guardado_anel) {
            guardado_anel
        } else {
            self.criar_anel(sessao, trap)?
        };
        let base = self.alvo.base;
        let esperado = ponte_nativas::montar_pagina(
            base + nativas::PUSHLSTRING_VA,
            base + nativas::BARRIERF_VA,
            base + nativas::LUA_SETUPVALUE_VA,
            anel,
        );
        let guardada = self.alvo.u64_em(stub + OFF_PONTE_PAGINA).unwrap_or(0);
        let pagina = if guardada != 0 && self.alvo.bytes(guardada, ponte_nativas::TAM_PAGINA).is_ok() {
            guardada
        } else {
            // Por que mmap e não página do payload: o payload medido tem uma única página zerada e o stub já a usa.
            self.mmap_anonimo(sessao, trap, ponte_nativas::TAM_PAGINA, PROT_RWX)?
        };
        if self.alvo.bytes(pagina, ponte_nativas::TAM_PAGINA).map_or(true, |atual| atual != esperado) {
            self.alvo.escrever(pagina, &esperado).map_err(|e| ErroMotor::Io(e.to_string()))?;
        }
        // O stub cru de mmap mora no fim desta página (ver OFF_SYSCALL_MMAP):
        // readback OK ⇒ todas as mmaps seguintes dispensam o wrapper do jogo.
        let st = pagina + ponte_nativas::OFF_SYSCALL_MMAP as u64;
        let rb = self.alvo.bytes(st, ponte_nativas::SYSCALL_MMAP.len());
        eprintln!(
            "[stage] ponte pagina={pagina:#x} stub-readback={:?} esperado={:02x?}",
            rb.as_deref().ok(),
            ponte_nativas::SYSCALL_MMAP
        );
        if rb.is_ok_and(|b| b == ponte_nativas::SYSCALL_MMAP) {
            self.syscall_stub.set(st);
        }
        if pagina != guardada || anel != guardado_anel {
            self.alvo.escrever(stub + OFF_PONTE_PAGINA, &pagina.to_le_bytes()).map_err(|e| ErroMotor::Io(e.to_string()))?;
            self.alvo.escrever(stub + OFF_PONTE_ANEL, &anel.to_le_bytes()).map_err(|e| ErroMotor::Io(e.to_string()))?;
        }
        Ok((pagina, anel))
    }

    fn anel_valido(&self, anel: u64) -> bool {
        anel != 0 && self.alvo.bytes(anel, 12).map_or(false, |cabecalho| cabecalho == cabecalho_anel())
    }

    fn criar_anel(&self, sessao: &Sessao, trap: u64) -> Result<u64, ErroMotor> {
        let anel = self.mmap_anonimo(sessao, trap, ponte_layout::TAM_ANEL, PROT_RW)?;
        self.alvo.escrever(anel, &cabecalho_anel()).map_err(|e| ErroMotor::Io(e.to_string()))?;
        Ok(anel)
    }

    /// mmap anônimo dentro do cliente, chamado remotamente com a thread parada.
    fn mmap_anonimo(&self, sessao: &Sessao, trap: u64, tam: usize, prot: u64) -> Result<u64, ErroMotor> {
        // Preferir NOSSO stub cru (fim da página da ponte, readback verificado):
        // o wrapper PLT→GOT do jogo vive na página descompactada (base+0xd87000)
        // e já devolveu para dados matando o filho own-thread (2026-12-18
        // 16:41, coredump core1641). O PLT fica como fallback só até a página
        // da ponte estar montada (a criação DA PÁGINA é o próprio chamador).
        let st = self.syscall_stub.get();
        let (fn_mmap, cru) = if st != 0
            && self
                .alvo
                .bytes(st, ponte_nativas::SYSCALL_MMAP.len())
                .is_ok_and(|b| b == ponte_nativas::SYSCALL_MMAP)
        {
            (st, true)
        } else {
            let mmap = crate::plt::Imports::load(&self.elf)
                .stub("mmap")
                .ok_or_else(|| ErroMotor::Io("payload does not import mmap".into()))?;
            (self.alvo.base + mmap, false)
        };
        eprintln!(
            "[stage] mmap_anonimo({tam:#x}, prot={prot}) via {} (cell={:#x})",
            if cru { "stub-raw" } else { "plt-wrapper" },
            st
        );
        const MAP_PRIVADO_ANONIMO: u64 = 0x22;
        let r = sessao
            .chamar(
                &self.alvo,
                fn_mmap,
                [0, tam as u64, prot, MAP_PRIVADO_ANONIMO, u64::MAX, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        if r == u64::MAX || r == 0 || r >= 0x8000_0000_0000 {
            return Err(ErroMotor::Io(format!("remote mmap failed ({r:#x})")));
        }
        // A faixa nova precisa entrar no snapshot IMEDIATAMENTE: ainda na mesma
        // tentativa, gates de legitimidade (`dentro_do_processo`/`gravavel`)
        // consomem-no. Com snapshot congelado no attach, o harness fica cego
        // para as próprias arenas — causa raiz do bug cand de 2026-12-18 (F4-F7).
        self.alvo
            .atualizar_faixas()
            .map_err(|e| ErroMotor::Io(format!("maps pós-mmap ilegível: {e} (arena órfã {r:#x} +0x{tam:x} não devolvida)")))?;
        // Âncora geral do stub cru (a da página da ponte é caminho MORTO neste
        // payload: a checagem de prólogos desliga as nativas ANTES de
        // preparar_ponte — medido 2026-12-18 17:05, `cell=0x0`). Plantamos nos
        // últimos 64 B de qualquer região RWX NOSSA recém-criada: arena
        // (staging sobe do início, cauda nunca tocada) e ring (maior offset
        // documentado = pfake+0x60 em ring+0x80060; 0x81000..0x90000 deserto).
        // Assim o primeiro RWX criado (arena) habilita o stub para o ring —
        // que foi o sítio exato da morte rodata (rsi=0x90000).
        if prot & 4 != 0 && tam >= 0x1_0000 && self.syscall_stub.get() == 0 {
            let st2 = r + tam as u64 - 0x40;
            if self.alvo.escrever(st2, &ponte_nativas::SYSCALL_MMAP).is_ok()
                && self
                    .alvo
                    .bytes(st2, ponte_nativas::SYSCALL_MMAP.len())
                    .is_ok_and(|b| b == ponte_nativas::SYSCALL_MMAP)
            {
                self.syscall_stub.set(st2);
                eprintln!("[stage] syscall-stub plantado em {st2:#x} (região {r:#x}+0x{tam:x})");
            }
        }
        Ok(r)
    }

    /// Região de dados do chunk: mmap anônimo dentro do cliente, criado na
    /// primeira execução. A página livre do payload só comporta ~18 KB, pouco
    /// para o teste da UNC. Reaproveitada nas execuções seguintes.
    fn regiao_dados(&self, sessao: &Sessao, stub: u64, trap: u64) -> Result<u64, ErroMotor> {
        if self.regiao.get() != 0 {
            return Ok(self.regiao.get());
        }
        let guardada = self.alvo.u64_em(stub + OFF_REGIAO).unwrap_or(0);
        if guardada != 0 && self.alvo.regiao_gravavel(guardada, TAM_REGIAO as u64) {
            self.regiao.set(guardada);
            return Ok(guardada);
        }
        let r = self.mmap_anonimo(sessao, trap, TAM_REGIAO, PROT_RW)?;
        self.alvo.escrever(stub + OFF_REGIAO, &r.to_le_bytes()).map_err(|e| ErroMotor::Io(e.to_string()))?;
        self.regiao.set(r);
        Ok(r)
    }

    /// Tudo que acontece com as threads paradas. Qualquer erro aqui ainda passa
    /// pela limpeza de `executar_log`.
    /// `stack_last` e nCcalls de `l`. Leitura falha fica do lado seguro: `stack_last`
    /// zero e nCcalls no teto fazem `checar_folga` recusar.
    fn ler_folga(&self, l: u64, top: u64) -> (u64, u16) {
        let mut stack_last = self.alvo.u64_em(l + OFF_STACK_LAST).unwrap_or(0);
        // Em builds novos o campo em OFF_STACK_LAST nem sempre é o fim da pilha:
        // quando lê abaixo de top, usa o fim da faixa de memória que contém top
        // como teto (a pilha alocada está dentro dela; folga levemente supervalorizada).
        if stack_last < top {
            let fx = self.alvo.faixas.borrow();
            if let Some(f) = fx
                .iter()
                .find(|f| top >= f.ini && top < f.fim && f.perm.contains('r'))
            {
                stack_last = f.fim;
            }
        }
        let nc = self
            .alvo
            .bytes(l + OFF_NCCALLS, 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .unwrap_or(MAX_NCCALLS);
        (stack_last, nc)
    }

    fn fase_remota(
        &self,
        freio: &Hook,
        nome: u64,
        chunk: &[u8],
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<(), ErroMotor> {
        let mut guard = self.alvo.parar_com_guarda();
        let mut paradas: Vec<i32> = std::mem::take(&mut guard.tids);
        log.push(format!("threads paradas: {}", paradas.len()));
        let mut own_child_out: Option<(i32, u64)> = None;
        let mut forcada: Option<(i32, [u64; 27])> = None;
        // (tid, L) da thread forçada: o corpo do luaD_call clobbers r14/rsi/rdx
        // antes do nosso interrupt parar a thread, então os regs lidos pós-pausa
        // mentem. Confiamos nos valores que injetamos.
        let mut forced_l: Option<(i32, u64)> = None;
        let r = (|| -> Result<(), ErroMotor> {
            // A thread que importa é a que está girando no laço de pausa do
            // stub: é a dona do lua_State da chamada freada. Os slots do stub
            // são globais — qualquer outra entrada em luaD_call os regrava —
            // então os argumentos têm de vir dos registradores dela.
            let evitar_ls = std::env::var("LUARIA_EVITAR_LOADSAFE").is_ok();
            let mut tid_opt = None;
            // Seleção com filtro: prefere workers pausados SEM frames de
            // loadsafe na pilha nativa — o contexto de carga em voo é a vítima
            // do GC durante nosso carregar (H1 confirmado ao vivo). Sem
            // candidato limpo, volta atrás e aceita qualquer um.
            for round in [true, false] {
                if !evitar_ls && round {
                    break;
                }
                for &t in &paradas {
                    let Some(r) = regs_completos(t) else { continue };
                    let Some(off) = r[16].checked_sub(freio.stub) else { continue };
                    if !(crate::hook::SPIN_INICIO..crate::hook::SPIN_FIM).contains(&off) {
                        continue;
                    }
                    let nls = self.n_loadsafe_frames(&r);
                    if round && nls > 0 {
                        log.push(format!("thread {t} mid-loadsafe ({nls} frames) — pulado"));
                        continue;
                    }
                    tid_opt = Some(t);
                    break;
                }
                if tid_opt.is_some() {
                    break;
                }
            }
            if tid_opt.is_none() {
                eprintln!("[stage] selection: no spinning worker -> force-worker path");
                // Jogo ocioso: nenhum worker entrou no luaD_call desde o arm.
                // Força um worker não-Main a entrar: salva os regs, reposiciona
                // rip na entrada do hook com (L, argv, nres) e deixa correr —
                // ele bate no prologo do stub e gira no laço de pausa.
                // Prefere workers do jogo (RBX Worker*): as threads do mocktail
                // já são ptraced pelo injetor e GETREGS falha nelas.
                let nomes: Vec<(i32, String)> = paradas
                    .iter()
                    .map(|&t| (t, self.alvo.nome_thread(t).unwrap_or_default()))
                    .collect();
                // Pontua todos os candidatos e força o de globals mais ligados:
                // muitos slots Gcache não-zero = worker que já serviu script do
                // jogo (ambiente com print/workspace). RBX Worker vale mais que
                // os demais. Empate desempata pelo cache. Forçar o primeiro que
                // passar dava worker boot-idle cujo print resolve nil (AAA mudo).
                let mut cands: Vec<(i64, i32, String, u64, [u64; 27])> = Vec::new();
                // G (=[L+0x18]) de cada thread coerente — o freeze/auditoria de
                // GC por-worker precisa deles (audit 2026-12-13: o thread que
                // morre em 0x360a016 é um Worker C cujo G nunca era congelado).
                let mut gs_workers: Vec<(i32, u64, u64)> = Vec::new();
                eprintln!("[stage] force-worker: scanning {} candidates", nomes.len());
                for &(t, ref nome) in &nomes {
                    if nome == "Main" {
                        continue;
                    }
                    let Some(r) = regs_completos(t) else { continue };
                    let l = r[14];
                    if l < 0x1000 || l % 8 != 0 {
                        continue;
                    }
                    let g_cand = self.alvo.u64_em(l + 0x18).unwrap_or(0);
                    if g_cand < 0x1000 {
                        continue;
                    }
                    let cache_n = (0..128u64)
                        .filter(|i| {
                            self.alvo
                                .u64_em(g_cand + 0x328 + i * 8)
                                .map(|v| v != 0)
                                .unwrap_or(false)
                        })
                        .count() as i64;
                    if cache_n == 0 {
                        continue;
                    }
                    eprintln!("[stage] force-worker: thread {t} cache_n={cache_n}");
                    // Coerência REAL do lua_State. Offsets: OFF_BASE=0x20 (reg
                    // base/r10), OFF_TOP=0x28, OFF_STACK=0x30. O código antigo
                    // lia l+0x20 como se fosse "top" e nunca checava o base — por
                    // isso um worker com base lixo (abaixo da stack) era forçado e
                    // depois abortava o run no guard de fase_remota ("inconsistent
                    // state"). Espelha o mesmo guard aqui: topo E base têm de cair
                    // na janela [stack, stack+0x100000].
                    let base_cand = self.alvo.u64_em(l + OFF_BASE).unwrap_or(0);
                    let top_cand = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
                    let stk_cand = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
                    let dentro_stk = |p: u64| p >= stk_cand && p.saturating_sub(stk_cand) <= 0x100_000;
                    eprintln!("[stage] force-worker: thread {t} coherence: stk={stk_cand:#x} top={top_cand:#x} base={base_cand:#x}");
                    if stk_cand < 0x10_0000
                        || !self.alvo.dentro_do_processo(stk_cand)
                        || !dentro_stk(top_cand)
                        || base_cand == 0
                        || !dentro_stk(base_cand)
                    {
                        log.push(format!(
                            "  thread {t}: L={l:#x} incoerente (top={top_cand:#x} base={base_cand:#x} stk={stk_cand:#x}) — skip"
                        ));
                        continue;
                    }
                    if std::env::var("LUARIA_EVITAR_LOADSAFE").is_ok()
                        && self.n_loadsafe_frames(&r) > 0
                    {
                        continue;
                    }
                    let eh_worker = nome.starts_with("RBX Worker");
                    let score = cache_n * 2 + if eh_worker { 1000 } else { 0 };
                    eprintln!("[stage] force-worker: thread {t} passed coherence, score={score}");
                    let g_cand = self.alvo.u64_em(l + 0x18).unwrap_or(0);
                    eprintln!("[stage] force-worker: thread {t} pushed to cands");
                    gs_workers.push((t, l, g_cand));
                    cands.push((score, t, nome.clone(), l, r));
                }
                cands.sort_by(|a, b| b.0.cmp(&a.0));
                eprintln!("[stage] force-worker: scan done, {} cands", cands.len());
                eprintln!("[stage] force-worker: G-freeze audit starting");
                // Congelamento de GC por-worker (auditoria de sobrevivência:
                // o G congelado até hoje era só o do worker forçado; quem morre
                // em +0x360a016 é outro worker). Com LUARIA_CONGELA_TODOS=1,
                // aplica a MESMA receita do freeze a cada G distinto; sem a
                // env, só audita (loga os campos de cada G).
                {
                    let mut vistos: Vec<u64> = Vec::new();
                    for (t, l, g) in gs_workers.iter() {
                        if *g < 0x1000 || vistos.contains(g) {
                            continue;
                        }
                        vistos.push(*g);
                        let s08 = self.alvo.u64_em(*g + 0x08).unwrap_or(0);
                        let s10 = self.alvo.u64_em(*g + 0x10).unwrap_or(0);
                        log.push(format!(
                            "G workers: tid={t} L={l:#x} G={g:#x} G+0x08={s08:#x} G+0x10={s10:#x}"
                        ));
                        if std::env::var("LUARIA_CONGELA_TODOS").is_ok() {
                            let _ = self.alvo.escrever(*g + 0x08, &u64::MAX.to_le_bytes());
                            let novo10 = s10.wrapping_add(0xffff_ffff_8000_0000);
                            let _ = self.alvo.escrever(*g + 0x10, &novo10.to_le_bytes());
                        }
                    }
                    log.push(format!("G workers: {} G distintos", vistos.len()));
                }
                eprintln!("[stage] force-worker: G-freeze audit done, {} Gs", gs_workers.len());
                let mut forcou = false;
                for &(score, t, ref nome, l, orig) in &cands {
                    if forcou {
                        break;
                    }
                    if std::env::var("LUARIA_OWNTHREAD").is_ok() {
                        // Veículo de thread própria (H1): o worker emprestado
                        // NÃO roda nenhuma instrução. Armar o frame sintético de
                        // luaD_call é exatamente o que fabrica a vítima — foi o
                        // que matou 1189554 no ar antes da gate em 2026-12-18
                        // ("no registers for thread" logo após "regs set,
                        // detaching"). Aqui só anexamos e paramos via
                        // INTERRUPT: regs originais intocados, o worker retoma
                        // o próprio loadsafe intacto no fim. O veículo das
                        // chamadas remotas é a child clonada mais abaixo.
                        // O mundo já foi parado por ATTACH em parar_com_guarda,
                        // então o candidato normalmente já está anexado e parado
                        // (regs legíveis). Só falta INTERRUPT se algo o soltou.
                        if regs_completos(t).is_none()
                            && crate::remote::parar_interrupt(t).is_err()
                        {
                            log.push(format!("thread {t} ({nome}): interrupt falhou (ownthread)"));
                            continue;
                        }
                        forcada = Some((t, orig));
                        forced_l = Some((t, l));
                        tid_opt = Some(t);
                        forcou = true;
                        log.push(format!(
                            "thread {t} ({nome}) parada SEM ARMAR score={score} L={l:#x} (ownthread)"
                        ));
                        break;
                    }
                    let mut nr = orig;
                        // Frame sintético: o rsp parado aponta para dado morto —
                        // o `ret` do epílogo de luaD_call saltaria para lixo.
                        // Plantamos um sentinela no topo da pilha nativa: um
                        // laço de parque (jmp $) em espaço livre da página do
                        // stub. O worker roda luaD_call com os args sintéticos e,
                        // ao voltar, fica girando aqui até o restore de regs.
                        let park = freio.stub + crate::hook::SPIN_INICIO - 4; // 4 bytes before SPIN_INICIO: the cmp instruction that checks flag==3
                        // Trampoline at park: mov rax, L then jmp to stub pause loop
                        // so the stub's pause check reads [rax+OFF_FLAG] correctly.
                        let mut tramp_bytes = Vec::new();
                        tramp_bytes.extend_from_slice(&[0x48, 0xB8]); // mov rax, imm64
                        tramp_bytes.extend_from_slice(&l.to_le_bytes());
                        tramp_bytes.extend_from_slice(&[0xE9]); // jmp rel32
                        // jmp target: stub+SPIN_INICIO-4 (the cmp instruction)
                        let jmp_target = freio.stub + crate::hook::SPIN_INICIO - 4;
                        // rel32 = target - (rip after jmp instruction) = target - (park + 10)
                        // park == jmp_target, so offset = -10
                        let jmp_off = -10i32;
                        tramp_bytes.extend_from_slice(&jmp_off.to_le_bytes());
                        self.alvo.escrever(park, &tramp_bytes).ok();
                        // Fresh stack region: mmap a new 8MB stack for the synthetic frame.
                        let mmap_off = crate::plt::Imports::load(&self.elf)
                            .stub("mmap")
                            .ok_or_else(|| ErroMotor::Io("payload does not import mmap".into()))?;
                        let fresh_stack = self.alvo.base + mmap_off as u64;
                        let sessao_tmp = Sessao::ja_parada(t).map_err(|e| ErroMotor::Io(e.to_string()))?;
                        let sp_raw = sessao_tmp
                            .chamar(&self.alvo, fresh_stack, [0, 0x800_000, 3, 0x22, u64::MAX, 0], trap, 0)
                            .map_err(|e| ErroMotor::Io(format!("fresh stack mmap: {e}")))?;
                        drop(sessao_tmp);
                        if sp_raw == 0 || sp_raw >= 0x8000_0000_0000 {
                            log.push(format!("fresh stack mmap bad: {sp_raw:#x}"));
                            continue;
                        }
                        // Valid x86-64 stack frame for luaD_call entry:
                        // rsp points to a return address (park sentinel), and
                        // luaD_call's prologue pushes registers below rsp.
                        // The epilogue ret pops rsp which has the park sentinel.
                        let mut sp = sp_raw + 0x800_000 - 0x100;
                        if sp % 16 != 8 {
                            sp -= 8;
                        }
                        let sp_al = sp;
                        // Write the stub's catcher as the return address at [rsp]:
                        // luaD_call's epilogue ret lands in the catcher, which
                        // stores retval/retsave and jmps to the stub's pause loop.
                        // The catcher needs valid retval/retsave slots written first.
                        let catcher = freio.stub + crate::hook::OFF_CATCHER;
                        let retval_slot = freio.stub + crate::hook::OFF_RETVAL;
                        let retsave_slot = freio.stub + crate::hook::OFF_RETSAVE;
                        // Write dummy values so the catcher's mov instructions don't fault
                        let _ = self.alvo.escrever(retval_slot, &0u64.to_le_bytes());
                        let _ = self.alvo.escrever(retsave_slot, &park.to_le_bytes());
                        match self.alvo.escrever(sp_al, &catcher.to_le_bytes()) {
                            Ok(()) => {}
                            Err(e) => {
                                log.push(format!("catcher stack falhou: {e}"));
                                continue;
                            }
                        }
                        // Synthetic frame regs, correct x86-64 ptrace layout:
                        // nr[0..3]=r15,r14,r13,r12; nr[4]=rbp; nr[5]=rbx;
                        // nr[6..11]=r11,r10,r9,r8,rax,rcx; nr[12]=rdx; nr[13]=rsi;
                        // nr[14]=rdi; nr[16]=rip; nr[19]=rsp; nr[20]=ss.
                        nr[0] = 0;   // r15
                        nr[1] = 0;   // r14
                        nr[2] = 0;   // r13
                        nr[3] = 0;   // r12
                        nr[4] = sp_al - 0x100; // rbp = frame pointer after luaD_call prologue pushes 8 regs (0x100 bytes)
                        nr[5] = 0;   // rbx
                        nr[6] = park; // r11 = park sentinel (catcher jmp *%r11 lands here)
                        nr[7] = 0;   // r10
                        nr[8] = 0;   // r9
                        nr[9] = 0;   // r8
                        nr[10] = l;  // rax = L (stub pause check reads [rax+OFF_FLAG])
                        nr[11] = 0;  // rcx
                        nr[12] = 1;  // rdx = nres
                        nr[13] = freio.stub + 0x800; // rsi = argv slot
                        nr[14] = l;  // rdi = L (luaD_call first arg)
                        nr[19] = sp_al; // rsp
                        nr[20] = 0x2b; // ss (user data segment)
                        nr[16] = self.alvo.base + 0x271acc5; // rip = luaD_call entry
                        // Set flag=3 BEFORE detaching: the stub's pause loop
                        // checks flag==4 after the host sets flag==3. Without
                        // this, the thread enters the stub but never pauses.
                        let _ = self.alvo.escrever(freio.stub + crate::hook::OFF_FLAG, &3u32.to_le_bytes());
                        if crate::remote::setregs(t, &unsafe { std::mem::transmute::<[u64; 27], crate::remote::Regs>(nr) }).is_err() {
                            continue;
                        }
                        eprintln!("[stage] force-worker: thread {t} regs set, detaching");
                        // Detach so the thread runs FREE and can reach the stub.
                        // PTRACE_CONT would leave it traced and stuck.
                        crate::remote::soltar(t);
                        // A thread solta corre sem tracer → GETREGS falha com
                        // ESRCH. Re-paramos com PTRACE_INTERRUPT assim que ela
                        // entra no laço de pausa do stub (user-space spin): fica
                        // anexada, parada e legível para o resto do fluxo.
                        {
                            extern "C" {
                                fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
                                fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
                            }
                            const PTRACE_INTERRUPT: i32 = 1702;
                            const WALL: i32 = 0x4000_0000;
                            // Primeiro deixa ela chegar ao laço de pausa (flag=4);
                            // só então interrompe — parar antes nunca veria a pausa.
                            let t_int = std::time::Instant::now();
                            while !freio.em_pausa(&self.alvo) && t_int.elapsed().as_secs() < 3 {
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            let mut stopped = false;
                            for _ in 0..50 {
                                let _ = unsafe {
                                    ptrace(PTRACE_INTERRUPT, t, std::ptr::null_mut(), std::ptr::null_mut())
                                };
                                let mut st = 0i32;
                                let wp = unsafe { waitpid(t, &mut st, WALL) };
                                if wp == t && (st & 0x7f) != 0 {
                                    stopped = true;
                                    break;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(2));
                            }
                            if !stopped {
                                log.push(format!("thread {t}: interrupt não pegou — segue sem attach"));
                            }
                        }
                        forcada = Some((t, orig));
                        forced_l = Some((t, l));
                        tid_opt = Some(t);
                        forcou = true;
                        log.push(format!(
                            "thread {t} ({nome}) forçada score={score} L={l:#x} rsp_sint={sp_al:#x}"
                        ));
                        break;
                    }
                // espera ela chegar ao laço de pausa (flag=4). Em ownthread a
                // thread parada nunca entra no stub (não foi armada) — pular.
                if tid_opt.is_some() && std::env::var("LUARIA_OWNTHREAD").is_err() {
                    let t0 = std::time::Instant::now();
                    while !freio.em_pausa(&self.alvo) && t0.elapsed().as_secs() < 3 {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                }
            }
            let tid = tid_opt.ok_or_else(|| {
                ErroMotor::Io("no thread stopped in the stub pause loop".into())
            })?;
            // A chamada remota segura TODAS as threads até voltar. Se a thread
            // freada for a principal/render, o quadro para junto e o watchdog do
            // Mocktail derruba o cliente; os workers de script batem no
            // luaD_call o tempo todo, então basta recusar a Main e tentar de novo.
            if let Some(nome) = self.alvo.nome_thread(tid) {
                log.push(format!("thread {tid} ({nome}) paused"));
                if nome == "Main" && std::env::var("LUARIA_PERMITIR_MAIN").is_err() {
                    return Err(ErroMotor::Io(format!(
                        "thread {tid} is the main thread; refused so the render is not paused"
                    )));
                }
            }
            let regs = regs_completos(tid)
                .ok_or_else(|| ErroMotor::Io(format!("no registers for thread {tid}")))?;
            // Thread forçada: r14/rsi/rdx já foram clobberados pelo corpo do
            // luaD_call — usa os valores que injetamos no force.
            let (l, argv, nres) = if forcada.is_some_and(|(ft, _)| ft == tid) {
                (forced_l.map(|(_, fl)| fl).unwrap_or(regs[14]), freio.stub + 0x800, 1u64)
            } else {
                (regs[14], regs[13], regs[12])
            };
            if l < 0x1000 {
                return Err(ErroMotor::Io(format!("invalid lua_State ({l:#x}) in thread {tid}")));
            }
            let g = self.alvo.u64_em(l + 0x18).unwrap_or(0);
            log.push(format!("L={l:#x} G={g:#x}"));
            // Diagnóstico de globals (LUARIA_DIAG_G): o resolver de nome usa
            // cache [G+0x328+tag*8] e tabela [G+0x398]. Se a tabela estiver
            // vazia, todo global resolve nil ("attempt to index nil with 'print'").
            if std::env::var("LUARIA_DIAG_G").is_ok() && g != 0 {
                let tab = self.alvo.u64_em(g + 0x398).unwrap_or(0);
                let mut n_cache = 0;
                for i in 0..128u64 {
                    if let Ok(v) = self.alvo.u64_em(g + 0x328 + i * 8) {
                        if v != 0 {
                            n_cache += 1;
                            if n_cache <= 12 {
                                log.push(format!("  Gcache[{i}]={v:#x}"));
                            }
                        }
                    }
                }
                log.push(format!("  G+0x398 key={tab:#x} cache_naozero={n_cache}"));
                // Varre TODAS as threads paradas: qual G tem table6 != 0?
                let mut gs_todos: Vec<u64> = Vec::new();
                for &t in &paradas {
                    let Some(r) = regs_completos(t) else { continue };
                    let lt = r[14];
                    if lt < 0x1000 {
                        continue;
                    }
                    let gt = self.alvo.u64_em(lt + 0x18).unwrap_or(0);
                    if gt == 0 {
                        continue;
                    }
                    let t6 = self.alvo.u64_em(gt + 0x348).unwrap_or(0xdead_dead);
                    let nmc = (0..128u64)
                        .filter(|i| self.alvo.u64_em(gt + 0x328 + i * 8).map(|v| v != 0).unwrap_or(false))
                        .count();
                    let nome = self.alvo.nome_thread(t).unwrap_or_default();
                    log.push(format!(
                        "  thread {t} ({nome}) L={lt:#x} G={gt:#x} table6={t6:#x} cache={nmc}"
                    ));
                    // Só congela workers de verdade. Medido 2026-12-13: o
                    // filtro fraco (cache>0) aceitou um G apontando para CÓDIGO
                    // (G+0x08 = bytes de instrução) -> o -1 corrompeu memória
                    // viva e o jogo congelou/caiu. Agora exige: nome RBX Worker
                    // + table6 válido (0 ou ponteiro do processo) + cache>0.
                    let t6_ok = t6 == 0 || self.alvo.dentro_do_processo(t6);
                    if nmc > 0
                        && t6_ok
                        && nome.starts_with("RBX Worker")
                        && !gs_todos.contains(&gt)
                    {
                        gs_todos.push(gt);
                    }
                }
                // Freeze de GC para TODOS os workers reais (LUARIA_CONGELA_TODOS):
                // o G congelado até 2026-12-13 era só o do worker forçado; os
                // crash records mostram que quem morre em +0x360a016 é OUTRO
                // worker (Worker C), cujo G nunca era congelado.
                if std::env::var("LUARIA_CONGELA_TODOS").is_ok() {
                    for g in gs_todos.iter() {
                        let s08 = self.alvo.u64_em(*g + 0x08).unwrap_or(0);
                        if s08 == u64::MAX {
                            // já congelado (threshold = SIZE_MAX): não reescrever.
                            continue;
                        }
                        let s10 = self.alvo.u64_em(*g + 0x10).unwrap_or(0);
                        // GCthreshold = SIZE_MAX (o que lua_gc(LUA_GCSTOP) faz).
                        // NÃO mexer em totalbytes (G+0x10) — era o erro antigo.
                        let _ = self.alvo.escrever(*g + 0x08, &u64::MAX.to_le_bytes());
                        log.push(format!(
                            "GC freeze por-worker: G={g:#x} GCthreshold {s08:#x}->-1 totalbytes={s10:#x}"
                        ));
                    }
                    log.push(format!("GC freeze por-worker: {} G", gs_todos.len()));
                }
                // A chave da busca é a string em [G+0x398]; a tabela do global
                // tag-6 é [G+0x328+6*8] = [G+0x348]. Dumpa os dois.
                let keyb = self.alvo.bytes(tab, 0x28).unwrap_or_default();
                log.push(format!("  key obj[0..0x28]={}", hex(&keyb)));
                let tab6 = self.alvo.u64_em(g + 0x348).unwrap_or(0);
                log.push(format!("  G+0x348 table6={tab6:#x}"));
                if tab6 != 0 && self.alvo.dentro_do_processo(tab6) {
                    let hdr = self.alvo.bytes(tab6, 0x20).unwrap_or_default();
                    log.push(format!("  table6[0..0x20]={}", hex(&hdr)));
                    // buckets: base @+0x10, entrada 32B, key ptr @+0x10, tag @+0x1c
                    let base_buckets = self.alvo.u64_em(tab6 + 0x10).unwrap_or(0);
                    let mut mostrados = 0;
                    for b_i in 0..512u64 {
                        let e = base_buckets + b_i * 32;
                        let key = self.alvo.u64_em(e + 0x10).unwrap_or(0);
                        let tag = self.alvo.u32_em(e + 0x1c).unwrap_or(0xffff_ffff);
                        if key == 0 || !self.alvo.dentro_do_processo(key) || tag & 0xf != 6 {
                            continue;
                        }
                        let sb = self.alvo.bytes(key + 0x18, 12).unwrap_or_default();
                        let txt: String = sb
                            .iter()
                            .map(|&c| if c.is_ascii_graphic() { c as char } else { '.' })
                            .collect();
                        let val = self.alvo.u64_em(e).unwrap_or(0);
                        log.push(format!("  bucket[{b_i}] key={key:#x} val={val:#x} str=\"{txt}\""));
                        mostrados += 1;
                        if mostrados >= 24 {
                            break;
                        }
                    }
                    if mostrados == 0 {
                        log.push("  table6: nenhum bucket tag-6 nos primeiros 512".into());
                    }
                }
            }
            let top_antes = self.alvo.u64_em(l + OFF_TOP).map_err(|e| {
                ErroMotor::Io(format!("lua_State {l:#x} of thread {tid} unreadable: {e}"))
            })?;
            let base = self.alvo.u64_em(l + OFF_BASE).unwrap_or(0);
            let stack = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
            // coerência mínima: topo e base dentro da pilha alocada
            let dentro = |p: u64| p >= stack && p.saturating_sub(stack) <= 0x100_000;
            if !dentro(top_antes) || (base != 0 && !dentro(base)) {
                return Err(ErroMotor::Io(format!(
                    "inconsistent state in thread {tid}: top={top_antes:#x} base={base:#x} stack={stack:#x}"
                )));
            }
            log.push(format!(
                "hook thread: {tid} (stub+{:#x}), lua_State = {l:#x}",
                regs[16].saturating_sub(freio.stub)
            ));
            let t20_pre = self.alvo.u64_em(l + 0x20).unwrap_or(0);
            log.push(format!("top={top_antes:#x} base={base:#x} stack={stack:#x} argv={argv:#x} nres={nres} t20_pre={t20_pre:#x}"));
            // Classificação do frame nativo do worker emprestado: [rbp-0x158] é
            // o cache r12 do loadsafe; onde ele aponta decide H2 (native-stack)
            // vs H1/H3 (heap/vm-buffer).
            let rbp_nat = regs[4];
            let rsp_nat = regs[19];
            if rbp_nat > 0x1000 {
                let r12_val = self.alvo.u64_em(rbp_nat.wrapping_sub(0x158)).unwrap_or(0);
                let classe = if r12_val >= stack && r12_val.saturating_sub(stack) < 0x10_0000 {
                    "vm-buffer"
                } else if r12_val >= rsp_nat.wrapping_sub(0x20_0000) && r12_val <= rbp_nat + 0x10_0000 {
                    "native-stack"
                } else if r12_val > 0x1000 {
                    "heap"
                } else {
                    "zero"
                };
                log.push(format!(
                    "native frame: rbp={rbp_nat:#x} rsp={rsp_nat:#x} [rbp-0x158]={r12_val:#x} class={classe}"
                ));
            }
            // (d) Seleção de worker ocioso: conta frames de retorno do loadsafe
            // (0x3608610..0x360a095) na pilha nativa. >0 = worker com carga de
            // script em voo — contexto não-raiz que o GC devora durante nosso
            // carregar (H1 confirmado ao vivo).
            let ls_lo = self.alvo.base + 0x3608610;
            let ls_hi = self.alvo.base + 0x360a095;
            let mut n_loadsafe = 0usize;
            if rsp_nat > 0x1000 && rbp_nat > 0x1000 && rsp_nat < rbp_nat + 0x10_0000 {
                let ini = rsp_nat.wrapping_sub(0x10000);
                let fim = (rbp_nat + 0x200).min(ini + 0x20000);
                if let Ok(b) = self.alvo.bytes(ini, (fim - ini) as usize) {
                    for w in b.chunks_exact(8) {
                        let q = u64::from_le_bytes(w.try_into().unwrap());
                        if q >= ls_lo && q < ls_hi {
                            n_loadsafe += 1;
                        }
                    }
                }
            }
            log.push(format!("loadsafe frames na pilha nativa: {n_loadsafe}"));
            if std::env::var("LUARIA_DIAG").is_ok() {
                for off in (0..0xa0u64).step_by(8) {
                    log.push(format!("  L+{off:#04x} = {:#018x}", self.alvo.u64_em(l + off).unwrap_or(0)));
                }
                let ud = self.alvo.u64_em(l + 0x98).unwrap_or(0);
                for off in (0..0x100u64).step_by(8) {
                    log.push(format!("  UD+{off:#04x} = {:#018x}", self.alvo.u64_em(ud + off).unwrap_or(0)));
                }
            }
            // Sem folga, o luau_load/luaD_precall tentaria crescer a pilha dentro da
            // chamada remota. Erro comum (não rejeita o estado): a folga muda com o tempo.
            let (stack_last, nc) = self.ler_folga(l, top_antes);
            let extra = if nativas::ligadas() { nativas::QTD } else { 0 };
            let livres = checar_folga(stack, top_antes, stack_last, nc, SLOTS_CARGA + extra)
                .map_err(|m| ErroMotor::Io(format!("thread {tid} has no stack headroom: {m}")))?;
            log.push(format!("stack_last={stack_last:#x} livres={livres} nCcalls={nc}"));
            if let Ok(slots) = freio.args(&self.alvo) {
                if slots[0] != l {
                    log.push(format!(
                        "stub slots had L={:#x} (another thread); register value used",
                        slots[0]
                    ));
                }
            }
            for (rotulo, ptr) in [("argv", argv), ("top", top_antes), ("base", base)] {
                if let Ok(b) = self.alvo.bytes(ptr, 16) {
                    log.push(format!("  {rotulo}@{ptr:#x}: {}", hex(&b)));
                }
            }
            if std::env::var("LUARIA_PROBE").is_ok() {
                return Ok(());
            }

            // Estado já descartado antes: não para o mundo de novo para nada.
            // Rejeição por VM (G compartilhado entre threads do mesmo app) fica
            // atrás de LUARIA_REJEITAR_VM até medir se G de app e de jogo são disjuntos.
            let agora = std::time::Instant::now();
            let por_vm = std::env::var("LUARIA_REJEITAR_VM").is_ok() && g != 0;
            if por_vm && self.estados.borrow_mut().vm_rejeitada(g, agora) {
                return Err(ErroMotor::ForaDoJogo);
            }
            if self.estados.borrow_mut().foi_rejeitado(l, agora) {
                return Err(ErroMotor::ForaDoJogo);
            }

            let mut own_child: Option<(i32, u64)> = None;
            if std::env::var("LUARIA_OWNTHREAD").is_ok() {
                // Guard de clean moment: antes do churn, varre TODOS os workers
                // parados; se algum tem frames de loadsafe na pilha nativa,
                // solta o mundo, ~100ms, re-pausa e re-checa (raça medida:
                // hb25 4/6 printed, 1/6 survived — a vítima é um worker
                // mid-loadsafe cujo ctx buffer o churn libera).
                let ls_lo = self.alvo.base + 0x3608610;
                let ls_hi = self.alvo.base + 0x360a095;
                let n_ls = |t: i32| -> usize {
                    let Some(r) = regs_completos(t) else { return 0 };
                    let (rbp, rsp) = (r[4], r[19]);
                    if !(rsp > 0x1_0000 && rbp > 0x1000 && rsp < rbp + 0x10_0000) {
                        return 0;
                    }
                    let ini = rsp - 0x10000;
                    let fim = (rbp + 0x200).min(ini + 0x20000);
                    let Ok(b) = self.alvo.bytes(ini, (fim - ini) as usize) else { return 0 };
                    b.chunks_exact(8)
                        .filter(|w| {
                            let q = u64::from_le_bytes((*w).try_into().unwrap());
                            q >= ls_lo && q < ls_hi
                        })
                        .count()
                };
                for round in 0..3 {
                    let sujo = paradas
                        .iter()
                        .copied()
                        .filter(|&t| self.alvo.nome_thread(t).as_deref() != Some("Main"))
                        .filter(|&t| n_ls(t) > 0)
                        .collect::<Vec<_>>();
                    if sujo.is_empty() {
                        break;
                    }
                    log.push(format!(
                        "clean-moment round {round}: {} workers mid-loadsafe ({sujo:?}) — solta o mundo",
                        sujo.len()
                    ));
                    drop(guard);
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    guard = self.alvo.parar_com_guarda();
                    paradas = std::mem::take(&mut guard.tids);
                    log.push(format!("re-pausa: {} threads", paradas.len()));
                    if paradas.is_empty() {
                        // Re-pausou nothing: workers are mid-loadsafe and never
                        // entered the stub. Keep the original pause state and
                        // pick the cleanest thread from the first paradas list.
                        log.push("re-pausa caught 0 threads: using original pause set".into());
                        guard = self.alvo.parar_com_guarda();
                        paradas = std::mem::take(&mut guard.tids);
                        break;
                    }
                }
                // pick a clean borrowed thread (non-Main, no loadsafe frames)
                // used ONLY to run the clone shellcode
                let clean = paradas
                    .iter()
                    .copied()
                    .filter(|&t| self.alvo.nome_thread(t).as_deref() != Some("Main"))
                    .filter(|&t| n_ls(t) == 0)
                    .min()
                    .ok_or_else(|| ErroMotor::Io(format!("no clean borrowed thread for clone: paradas={paradas:?}")))?;
                let sessao_clone = Sessao::ja_parada(clean).map_err(|e| ErroMotor::Io(e.to_string()))?;
                let mmap_off = crate::plt::Imports::load(&self.elf)
                    .stub("mmap")
                    .ok_or_else(|| ErroMotor::Io("payload does not import mmap".into()))?;
                let stack_sz: u64 = 0x800_000; // 8 MB: plan's deepest-call budget
                let stack = sessao_clone
                    .chamar(
                        &self.alvo,
                        self.alvo.base + mmap_off as u64,
                        [0, stack_sz, 3, 0x22, u64::MAX, 0],
                        trap,
                        0,
                    )
                    .map_err(|e| ErroMotor::Io(format!("own-thread stack mmap: {e}")))?;
                if stack == 0 || stack >= 0x8000_0000_0000 {
                    return Err(ErroMotor::Io(format!("bad own stack mmap {stack:#x}")));
                }
                let region = sessao_clone
                    .chamar(
                        &self.alvo,
                        self.alvo.base + mmap_off as u64,
                        [0, 0x4000, 7, 0x22, u64::MAX, 0],
                        trap,
                        0,
                    )
                    .map_err(|e| ErroMotor::Io(format!("own-thread region mmap: {e}")))?;
                if region == 0 || region >= 0x8000_0000_0000 {
                    return Err(ErroMotor::Io(format!("bad own region mmap {region:#x}")));
                }
                drop(sessao_clone);
                // shellcode bytes identical to cli.rs thread-probe (PASS live)
                const SC_CLONE: [u8; 79] = [
                    0x48, 0x8B, 0x1F, 0x48, 0x8B, 0x6F, 0x08, 0x4C, 0x8B, 0x67,
                    0x10, 0x4C, 0x8B, 0x6F, 0x18, 0x49, 0x89, 0x5D, 0x08, 0x48,
                    0x83, 0xEB, 0x10, 0x48, 0x89, 0x2B, 0x4C, 0x89, 0x63, 0x08,
                    0xB8, 0x38, 0x00, 0x00, 0x00, 0xBF, 0x00, 0x0D, 0x01, 0x00,
                    0x48, 0x89, 0xDE, 0x31, 0xD2, 0x45, 0x31, 0xD2, 0x45, 0x31,
                    0xC0, 0x0F, 0x05, 0x49, 0x89, 0x45, 0x10, 0x48, 0x85, 0xC0,
                    0x74, 0x0B, 0x49, 0x89, 0x45, 0x00, 0x31, 0xC0, 0xC3, 0x90,
                    0x90, 0x90, 0x90, 0x31, 0xED, 0x58, 0x5F, 0xFF, 0xE0,
                ];
                const SC_EXEC: [u8; 35] = [
                    0x48, 0x89, 0xFB, 0x48, 0x8B, 0x03, 0x48, 0x8B, 0x7B, 0x08,
                    0x48, 0x8B, 0x73, 0x10, 0x48, 0x8B, 0x53, 0x18, 0x48, 0x8B,
                    0x4B, 0x20, 0x4C, 0x8B, 0x43, 0x28, 0x4C, 0x8B, 0x63, 0x30,
                    0xFF, 0xD0, 0x41, 0xFF, 0xE4,
                ];
                let cfg = region + 0x100;
                let execargs = region + 0x280;
                let park = region + 0x300;
                let stub = region + 0x340;
                let tid_slot = region + 0x3C0;
                self.alvo.escrever(region, &SC_CLONE).map_err(|e| ErroMotor::Io(e.to_string()))?;
                self.alvo.escrever(region + 0x200, &SC_EXEC).map_err(|e| ErroMotor::Io(e.to_string()))?;
                self.alvo.escrever(park, &[0xEB, 0xFE]).ok();
                // ret stub (mov eax,0x2a; ret): o PRIMEIRO call do SC_EXEC na
                // criança cai aqui e volta limpo pro parque. Sem isto ea[0]=0 e
                // a criança chama NULL → SIGSEGV dentro do processo → handler
                // de crash do Roblox congela o mundo → chamar pendura (causa
                // da morte das tentativas de 16:00).
                self.alvo.escrever(stub, &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
                    .map_err(|e| ErroMotor::Io(e.to_string()))?;
                let mut sc = [0u8; 32];
                sc[0..8].copy_from_slice(&(stack + stack_sz).to_le_bytes());
                sc[8..16].copy_from_slice(&(region + 0x200).to_le_bytes());
                sc[16..24].copy_from_slice(&execargs.to_le_bytes());
                sc[24..32].copy_from_slice(&tid_slot.to_le_bytes());
                self.alvo.escrever(cfg, &sc).map_err(|e| ErroMotor::Io(e.to_string()))?;
                let mut ea = [0u8; 56];
                ea[0..8].copy_from_slice(&stub.to_le_bytes()); // alvo do 1º call da criança
                ea[48..56].copy_from_slice(&park.to_le_bytes());
                self.alvo.escrever(execargs, &ea).map_err(|e| ErroMotor::Io(e.to_string()))?;
                // run the clone shellcode on the clean borrowed thread
                let sessao_clone2 = Sessao::ja_parada(clean).map_err(|e| ErroMotor::Io(e.to_string()))?;
                eprintln!("[stage] own-thread: running clone shellcode on {clean}");
                let r = sessao_clone2
                    .chamar(&self.alvo, region, [cfg, 0, 0, 0, 0, 0], trap, 0)
                    .map_err(|e| ErroMotor::Io(format!("own clone shellcode: {e}")))?;
                log.push(format!("own-thread: clone call ret={r:#x}"));
                // Read tid_slot IMMEDIATELY: the clone syscall just stored the
                // child TID there. Attach before the child runs far.
                let slot_raw = self.alvo.u64_em(tid_slot).unwrap_or(u64::MAX);
                let mut child: i32 = if slot_raw > 0 && slot_raw <= i32::MAX as u64 {
                    slot_raw as i32
                } else {
                    let comm = self.alvo.nome_thread(clean).unwrap_or_default();
                    self.alvo
                        .tids()
                        .into_iter()
                        .filter(|&t| t != clean && self.alvo.nome_thread(t).as_deref() == Some(comm.as_str()))
                        .find(|&t| self.alvo.rip(t) == Some(park))
                        .ok_or_else(|| ErroMotor::Io(format!("own child not present (slot={slot_raw:#x})")))?
                };
                crate::remote::parar_interrupt(child).map_err(|e| ErroMotor::Io(format!("attach own child: {e}")))?;
                drop(sessao_clone2);
                // confirm the child actually parked at `park` before using it
                if let Some(rip) = self.alvo.rip(child) {
                    log.push(format!("own-thread: child rip={rip:#x} (park={park:#x})"));
                    if rip != park {
                        // child didn't park where expected; it may have run SC_EXEC
                        // and jumped to stub. Re-attach and check.
                        log.push(format!("own-thread: child not at park, checking siblings"));
                        let sibs: Vec<i32> = self.alvo.tids()
                            .into_iter()
                            .filter(|&t| t != clean && t != tid && self.alvo.nome_thread(t).as_deref() == Some(self.alvo.nome_thread(clean).unwrap_or_default().as_str()))
                            .collect();
                        for &s in &sibs {
                            let r = self.alvo.rip(s).unwrap_or(0);
                            let marker = if r == park { "<- PARK" } else { "" };
                            log.push(format!("  sibling {s}: rip={r:#x} {}", marker));
                        }
                        let found = sibs.iter().copied().find(|&s| self.alvo.rip(s) == Some(park));
                        match found {
                            Some(t) => {
                                crate::remote::parar_interrupt(t).map_err(|e| ErroMotor::Io(format!("re-attach {t}: {e}")))?;
                                child = t;
                            }
                            None => return Err(ErroMotor::Io(format!("child not parked at {park:#x}; siblings={sibs:?}"))),
                        }
                    }
                }
                let cs = Sessao::ja_parada(child).map_err(|e| ErroMotor::Io(e.to_string()))?;
                eprintln!("[stage] own-thread: child={child} parked as bridge vehicle");
                log.push(format!("own-thread: child tid={child} as bridge vehicle"));
                own_child = Some((child, region));
                own_child_out = Some((child, region));
                // the borrowed worker that sniffed L is released immediately:
                // no suspended frame = no GC victim (H1 by-construction)
                crate::remote::soltar(tid);
                paradas.retain(|&t| t != tid);
                log.push(format!("worker {tid} liberado após sniff (sem frame suspenso)"));
            }

            // own-thread vehicle: the cloned thread parked at `park` drives the
            // whole pipeline (preparar_nativas, regiao_dados, carregar→spawn,
            // executar_estrategia) exactly like the thread-probe PASS measured
            // live. Without LUARIA_OWNTHREAD the borrowed paused worker stays.
            let sessao = match own_child {
                Some((child, _region)) => {
                    let cs = Sessao::ja_parada(child).map_err(|e| ErroMotor::Io(e.to_string()))?;
                    log.push(format!("own-thread: bridge vehicle = child {child}"));
                    cs
                }
                None => Sessao::ja_parada(tid).map_err(|e| ErroMotor::Io(e.to_string()))?,
            };

            // O cliente mantém o LuaApp (menu) vivo ao lado do jogo. As threads
            // do app também chamam luaD_call, então sem filtro o script roda no
            // ambiente sandboxed da tela inicial (sem Players, sem Instance.new).
            // LUARIA_SEM_SONDA=1 pula o teste game/menu (a sonda quebra em
            // chunks multi-proto no wire format do build interno) e aceita o estado.
            let place = if std::env::var("LUARIA_SEM_SONDA").is_ok() {
                Some(0u64)
            } else {
                match self.sonda_jogo(&sessao, l, top_antes, freio, trap, log)? {
                    Some(p) => Some(p),
                    None => {
                        log.push(format!("L={l:#x} G={g:#x}: app (LuaApp)"));
                        let mut estados = self.estados.borrow_mut();
                        estados.rejeitar(l, agora);
                        if por_vm {
                            estados.rejeitar_vm(g, agora);
                        }
                        return Err(ErroMotor::ForaDoJogo);
                    }
                }
            };
            let place = place.unwrap_or(0);
            log.push(format!("L={l:#x} G={g:#x}: jogo (PlaceId {place})"));
            if self.estados.borrow_mut().observar_place(place) {
                log.push(format!("place change detected: now PlaceId {place}"));
            }

            // Gate de bissecção em três níveis (Hydrogen exp#4): só
            // borrow/resume — sem natives, sem carregar, sem closure. Se
            // morrer assim, a culpa é do ciclo de pausa/retomada ou dos hooks;
            // se sobreviver e SEM_EXEC morrer, é carregar/montar_runtime/patches.
            if std::env::var("LUARIA_SEM_ZEROEXEC").is_ok() {
                log.push("SEM_ZEROEXEC: borrow/resume only — sem carregar, sem closure".into());
                if std::env::var("LUARIA_RICH").is_ok() {
                    match self.restaurar_dados() {
                        Ok(n) => log.push(format!("dados do jogo restaurados ({n} células)")),
                        Err(e) => log.push(format!("WARNING restaurar dados: {e}")),
                    }
                    match self.restaurar_texto_parado() {
                        Ok(n) => log.push(format!(
                            "texto do jogo restaurado antes de soltar threads ({n} janelas)"
                        )),
                        Err(e) => log.push(format!("WARNING restaurar texto: {e}")),
                    }
                    self.restaurado.set(true);
                }
                return Ok(());
            }
            let nativas = self.preparar_nativas(&sessao, trap, freio.stub, log);
            eprintln!("[stage] pipeline: natives ready");
            let src_addr = self.regiao_dados(&sessao, freio.stub, trap)?;
            eprintln!("[stage] pipeline: src={src_addr:#x}");
            self.alvo.escrever(src_addr, chunk).map_err(|e| ErroMotor::Io(e.to_string()))?;
            eprintln!("[stage] pipeline: chunk written to {src_addr:#x}");
            let (func, assinatura) =
                self.carregar(&sessao, tid, freio, l, top_antes, nome, src_addr, chunk.len(), trap, log)?;
            eprintln!("[stage] pipeline: carregar done func={func:#x}");
            // Pós-carregar: o cache-pass inicializou a deser-cache (arr/msk
            // eram NULL antes do load). Re-lê e salva as regiões agora válidas
            // pra que restaurar_dados as devolva ao jogo antes de soltar threads.
            let arr_post = self.alvo.u64_em(self.alvo.base + 0x744_ec28).unwrap_or(0);
            let msk_post = self.alvo.u64_em(self.alvo.base + 0x744_ec40).unwrap_or(0);
            if arr_post != 0 && self.alvo.dentro_do_processo(arr_post) {
                self.salvaguarda(arr_post, 0x4000);
            }
            if msk_post != 0 && self.alvo.dentro_do_processo(msk_post) {
                self.salvaguarda(msk_post, 0x4000);
            }
            log.push(format!(
                "deser-cache pós-load: arr={arr_post:#x} msk={msk_post:#x}"
            ));
            // LUARIA_PROBE_UNDUMP=1: harness de RE — para logo depois do carregar
            // (que já despejou o output bruto do undump/cache) e não executa nada.
            if std::env::var("LUARIA_PROBE_UNDUMP").is_ok() {
                log.push(format!("probe: carregar ok, func={func:#x} assinatura={}", hex(&assinatura)));
                return Ok(());
            }
            // M1 do caminho SCHEDULER: o carregar já entregou a closure ao
            // spawn do jogo (base+0x276d2b8). Aqui só devolvemos dados/texto do
            // jogo (como no RICH) e saímos — SEM estacionar nem forçar worker.
            if std::env::var("LUARIA_SPAWN").is_ok() {
                match self.restaurar_dados() {
                    Ok(n) => log.push(format!("spawn M1: dados restaurados ({n} células)")),
                    Err(e) => log.push(format!("spawn M1: WARNING restaurar dados: {e}")),
                }
                match self.restaurar_texto_parado() {
                    Ok(n) => log.push(format!("spawn M1: texto restaurado ({n} janelas)")),
                    Err(e) => log.push(format!("spawn M1: WARNING restaurar texto: {e}")),
                }
                self.restaurado.set(true);
                return Ok(());
            }
            if self.direct_call_ok.get() {
                log.push("direct-call ok; rodando corpo do chunk no VM tambem".into());
            }
            let r_exec = self.chamar_closure(
                &sessao,
                tid,
                l,
                func,
                top_antes,
                &assinatura,
                nativas,
                trap,
                log,
            );
            if std::env::var("LUARIA_RICH").is_ok() {
                // Ainda estamos com todas as threads paradas. É a última chance
                // segura de devolver texto e dados originais: ao sair desta
                // closure a guarda solta os workers e eles despacham imediatamente.
                match self.restaurar_dados() {
                    Ok(n) => log.push(format!("dados do jogo restaurados ({n} células)")),
                    Err(e) => log.push(format!("WARNING restaurar dados: {e}")),
                }
                match self.restaurar_texto_parado() {
                    Ok(n) => log.push(format!(
                        "texto do jogo restaurado antes de soltar threads ({n} janelas)"
                    )),
                    Err(e) => log.push(format!("WARNING restaurar texto: {e}")),
                }
                self.restaurado.set(true);
            }
            r_exec
        })();
        // Devolve ao worker forçado os registradores originais (ele ficou
        // reposicionado na entrada do luaD_call para entrar no laço de pausa).
        if let Some((t, orig)) = forcada {
            crate::remote::setregs(t, &unsafe { std::mem::transmute::<[u64; 27], crate::remote::Regs>(orig) }).ok();
        }
        // LUARIA_OWNTHREAD: encerra a thread própria apontando rip para um
        // `exit(60)` e DESANEXANDO (DETACH retoma a thread e ela sai sozinha).
        // A Sessao da criança já foi solta no Drop acima; aqui só reescreve
        // rip e detacha. Sem isso a thread nossa vive para sempre no processo.
        if let Some((child, region)) = own_child_out {
            if let Some(mut r) = regs_completos(child) {
                let exit_stub = region + 0x380;
                let _ = self.alvo.escrever(exit_stub, &[0xB8, 0x3C, 0x00, 0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05]);
                r[16] = exit_stub; // rip
                crate::remote::setregs(child, &unsafe { std::mem::transmute::<[u64; 27], crate::remote::Regs>(r) }).ok();
                crate::remote::soltar(child);
                std::thread::sleep(std::time::Duration::from_millis(30));
                log.push(format!("own-thread: child {child} exited via exit(60)"));
            } else {
                crate::remote::soltar(child);
                log.push(format!("own-thread: child {child} detached (regs unreadable)"));
            }
        }
        r
    }


    /// Chama o undump (0x271a0f8) diretamente com um descritor e um buffer de
    /// saída na página do stub, e devolve o status. `undump(cache, desc, out)`:
    /// desc = {+0x00 nome, +0x08 dados, +0x10 tamanho, +0x18 env}. O undump não
    /// toca a pilha de `l` (não recebe `l`), então a proteção do rawrunprotected
    /// do FN_CARREGAR é dispensável aqui; o Proto sai em out+0x18.
    pub(crate) fn undump_direto(
        &self,
        sessao: &Sessao,
        stub: u64,
        nome: u64,
        src: u64,
        tam: usize,
        trap: u64,
    ) -> Result<u64, ErroMotor> {
        let desc = stub + OFF_UNDUMP_DESC;
        let out = stub + OFF_UNDUMP_OUT;
        let mut d = [0u8; 0x20];
        d[0..8].copy_from_slice(&nome.to_le_bytes());
        d[8..16].copy_from_slice(&src.to_le_bytes());
        d[16..24].copy_from_slice(&(tam as u64).to_le_bytes());
        self.alvo.escrever(desc, &d).map_err(|e| ErroMotor::Io(e.to_string()))?;
        self.alvo.escrever(out, &[0u8; 0x40]).map_err(|e| ErroMotor::Io(e.to_string()))?;
        sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_UNDUMP,
                [self.alvo.base + FN_UNDUMP_CACHE, desc, out, 0, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(e.to_string()))
    }

    /// Põe a closure do script no topo da pilha de `l` e devolve o endereço dela.
    ///
    /// O undump é preload-only (só desserializa, não empilha closure): a closure é
    /// montada à mão em `empilhar_closure` e empurrada em `L->top`.
    fn carregar(
        &self,
        sessao: &Sessao,
        _tid: i32,
        freio: &Hook,
        l: u64,
        top_antes: u64,
        nome: u64,
        src_addr: u64,
        tam_dados: usize,
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<(u64, Vec<u8>), ErroMotor> {
        if let Ok(b) = self.alvo.bytes(src_addr, 24) {
            log.push(format!("stub+{src_addr:#x} before load: {}", hex(&b)));
        }
        // FN_CARREGAR (0x2719e6e) roda o undump (que só produz o hash do container
        // em out+0x18) e depois a cache 0x4707f50, que resolve o Proto* pelo hash e
        // o grava no output. O hook salva o ponteiro de output (rdx do undump) em
        // base+0x6dac800+16; lemos o Proto dele depois da chamada.
        let globals = self.alvo.base + OFF_GLOBALS_UNDUMP;
        // O trampoline ESCREVE nesses globals em todo load (output ptr, hook#2,
        // hook#3). Restaurar valores boot-time por cima dos pós-load conflita
        // com o próximo load do jogo. Zeroamos e deixamos o trampoline preencher.
        self.alvo.escrever(globals + 16, &0u64.to_le_bytes()).ok();
        // limpa a captura do hook #2 (25232c4): globals+40..0x70 e o objeto
        // desserializador do hook #3 em globals+0x80
        self.alvo.escrever(globals + 40, &[0u8; 48]).ok();
        // hook #3: obj (0x80), vtable (0x88), método virtual (0x90)
        self.alvo.escrever(globals + 0x80, &[0u8; 24]).ok();
        // luau_load real (0x2719d32): luau_load(L=rdi, chunkname=rsi, data=rdx,
        // size=rcx, env=r8) — ordem Roblox, name antes de data. loadsafe
        // (0x3608610) lê ud+0x30=chunkname, ud+0x38=data, ud+0x40=counter,
        // ud+0x48=flags; o struct de luau_load casa com essa ordem (arg2 em
        // struct+0x18 = ud+0x30). Desserializa o bytecode remapeado (ver=9) e
        // empilha a closure principal; devolve 0 em sucesso.
        // Força cache FRIA antes do luau_load: o objecto de cache em
        // base+0x744eb80 (flag em 744ebf0) controla a forma da closure que o
        // loadsafe cria. Com cache quente sai a forma B ([cl+0x18]=env, sem
        // Proto); com cache frio (como no primeiro load do processo) sai a
        // forma A ([cl+0x18]=Proto, codeentry@+0x28) que o VM executa.
        // Zeroar o flag faz o 271a066 reinicializar o objecto do zero.
        let cache_flag = self.alvo.base + 0x744ebf0;
        let cache_obj = self.alvo.base + 0x744eb80;
        // células do JOGO: snapshot pra devolver no fim da execução.
        self.salvaguarda(cache_flag, 8);
        self.salvaguarda(cache_obj, 0x70);
        // deser-cache hash-keyed (XOR): o cache-pass do FN_CARREGAR grava o
        // nosso Proto nos slots; o próximo load do jogo fareja a MESMA tabela.
        // Células de controle (begin/end/arr/msk) + as duas regiões de slots.
        self.salvaguarda(self.alvo.base + 0x744ec10, 0x38);
        // FN_CARREGAR limpa bit 30 de [G+0x630] em +0x2719f5b (rooting flag).
        // Sem restaurar, L fica unrooted e o GC varre ele ~5s após release.
        let g_ptr = self.alvo.u64_em(l + 0x18).unwrap_or(0);
        if g_ptr >= 0x1000 && self.alvo.dentro_do_processo(g_ptr) {
            self.salvaguarda(g_ptr + 0x630, 8);
            log.push(format!("rooting: G={g_ptr:#x} G+0x630 salvo"));
        } else {
            log.push(format!("rooting: G ilegível ({g_ptr:#x}) — bit 30 NÃO salvo"));
        }
        let arr_dc = self.alvo.u64_em(self.alvo.base + 0x744_ec28).unwrap_or(0);
        let msk_dc = self.alvo.u64_em(self.alvo.base + 0x744_ec40).unwrap_or(0);
        log.push(format!(
            "deser-cache: ctrl={:#x} arr={arr_dc:#x} msk={msk_dc:#x}",
            self.alvo.base + 0x744ec10
        ));
        if arr_dc != 0 && self.alvo.dentro_do_processo(arr_dc) {
            self.salvaguarda(arr_dc, 0x4000);
        }
        if msk_dc != 0 && self.alvo.dentro_do_processo(msk_dc) {
            self.salvaguarda(msk_dc, 0x4000);
        }
        if std::env::var("LUARIA_SEM_ZEROCACHE").is_err() {
            self.alvo.escrever(cache_flag, &[0u8]).ok();
            self.alvo.escrever(cache_obj, &[0u8; 0x70]).ok();
        } else {
            // O loadsafe do worker emprestado mantém o contexto de carga em voo
            // apontando por esta cadeia; zerá-la desgrava o objeto do GC e ele
            // é coletado/reaproveitado durante o nosso carregar (H1 confirmado:
            // [r12+0x20] vira lixo pós-run). Intacto = objeto sobrevive.
            log.push("SEM_ZEROCACHE: cache obj/flag intactos (contexto do load em voo preservado)".into());
        }
        log.push("cache do loadsafe reinicializada (forma A forçada)".into());
        // LUARIA_PI_PATCH (default ON): o conversor de bytecode do loadsafe usa a
        // tabela π em base+0x74b09c (256 bytes, serialized->exec). Reescrevemos
        // os 91 primeiros com por_enum: byte canônico e vira direto o slot de
        // despacho. E neutralizamos o fixup do phase-Y (base+0x3609837): os três
        // cmp imm (0x78/0xba/0xec -> 0xfe) fazem todo instruction cair no caminho
        // geral, sem reescrita condicional de 120/186/236.
        // LUARIA_TABDUMP: despeja a tabela de despacho VM2 (base+0x6e8c3c0,
        // 256 qwords indexados por byte0) para mapear op -> handler offline.
        if std::env::var("LUARIA_TABDUMP").is_ok() {
            match self.alvo.bytes(self.alvo.base + 0x6e8c3c0, 256 * 8) {
                Ok(tab) => {
                    let _ = std::fs::write("/tmp/tabd.bin", &tab);
                    log.push("tabdump: 256 qwords -> /tmp/tabd.bin".into());
                }
                Err(e) => log.push(format!("tabdump falhou: {e}")),
            }
        }
        let mut pi_restore: Option<Vec<u8>> = None;
        let mut fx_restore: Option<(u64, Vec<u8>)> = None;
        if std::env::var("LUARIA_PI_PATCH").map(|v| v != "0").unwrap_or(true) {
            let mapa = self.mapa_opcodes()?;
            let pi_tab = self.alvo.base + 0x74b09c;
            // guarda os 91 bytes originais ANTES de sobrescrever
            if let Ok(orig) = self.alvo.bytes(pi_tab, 91) {
                pi_restore = Some(orig);
            }
            let antes = self.alvo.bytes(pi_tab, 8).unwrap_or_default();
            match self.alvo.escrever(pi_tab, &mapa.por_enum) {
                Ok(()) => {
                    let depois = self.alvo.bytes(pi_tab, 8).unwrap_or_default();
                    log.push(format!(
                        "π table patched: {} -> {}",
                        hex(&antes),
                        hex(&depois)
                    ));
                }
                Err(e) => log.push(format!("WARNING: π table patch failed: {e}")),
            }
            // fixup phase-Y: 8b 0b | 80 f9 78 | 74 25 | 0f b6 c8 | 3d ba 00 00 00 | 74 13 | 3d ec 00 00 00 | 75 94
            let fx = self.alvo.base + 0x3609835;
            if let Ok(mut b) = self.alvo.bytes(fx, 0x18) {
                // 0x3609835: 8b 0b | 80 f9 78 | 74 25 | 0f b6 c8 | 3d ba 00 00 00 | 74 13 | 3d ec 00 00 00 | 75 94
                if b[0..5] == [0x8b, 0x0b, 0x80, 0xf9, 0x78]
                    && b[10..15] == [0x3d, 0xba, 0, 0, 0]
                    && b[17..22] == [0x3d, 0xec, 0, 0, 0]
                {
                    fx_restore = Some((fx, b.clone()));
                    if std::env::var("LUARIA_FX_OFF").is_ok() {
                        b[4] = 0xfe;
                        b[11] = 0xfe;
                        b[18] = 0xfe;
                        match self.alvo.escrever(fx, &b) {
                            Ok(()) => log.push("phase-Y fixup neutralizado (cmp imm -> 0xfe)".into()),
                            Err(e) => log.push(format!("WARNING: fixup patch failed: {e}")),
                        }
                    } else {
                        log.push("phase-Y ativo (CALL 0xba -> 0x7f quando aux < 0x10000)".into());
                    }
                } else {
                    log.push(format!(
                        "WARNING: fixup pattern mismatch em 0x3609835: {}",
                        hex(&b)
                    ));
                }
            }
        }
        // O parser de trailer (0x271a370) devolve eax=1 pro nosso container; o
        // undump escolhe o sub-caminho de deserialize por [0x744eab8]:
        // >=2 -> 0x271a224; <2 -> deser-core 0x23924bc. LUARIA_AB8 força o valor.
        let ab8 = self.alvo.base + 0x744eab8;
        let ab8_antes = self.alvo.u32_em(ab8).unwrap_or(0);
        if let Ok(v) = std::env::var("LUARIA_AB8") {
            if let Ok(n) = v.parse::<u32>() {
                self.alvo.escrever(ab8, &n.to_le_bytes()).ok();
            }
        }
        let ab30 = self.alvo.u32_em(self.alvo.base + 0x744eb30).unwrap_or(0);
        log.push(format!("[0x744eab8]={ab8_antes} -> {} [0x744eb30]={ab30}", self.alvo.u32_em(ab8).unwrap_or(0)));
        // Hook do push da closure pelo loadsafe (0x360a011 `mov 0x20(%r12),%rcx`):
        // salva rax (closure nova) em base+0x6dac840 ANTES de o chunk executar
        // inline e clobberar a pilha (chunks maiores rodam prologue dentro do
        // load e sobrescrevem [L+0x20]-16 com constantes). Instrução roubada =
        // os 5 bytes exatos do sítio; replay no cave + jmp de volta a +0x360a016.
        let push_site = self.alvo.base + 0x360a011;
        let push_cave = self.alvo.base + 0x6dac6c0;
        let cl_slot = self.alvo.base + 0x6dac840;
        self.alvo.escrever(cl_slot, &0u64.to_le_bytes()).ok();
        if let Ok(atual) = self.alvo.bytes(push_site, 5) {
            if atual[0] != 0xe9 {
                let mut t: Vec<u8> = Vec::with_capacity(48);
                // replay do指令 roubada: rcx = [r12+0x20] (slot de push)
                t.extend_from_slice(&[0x49, 0x8b, 0x4c, 0x24, 0x20]);
                // só o PRIMEIRO push deste load grava (a closure principal do
                // chunk; os pushes seguintes são closures aninhadas). O flag é
                // o próprio cl_slot: host zera antes de cada chamar.
                t.extend_from_slice(&[0x49, 0xbb]); // movabs r11, imm64
                t.extend_from_slice(&cl_slot.to_le_bytes());
                t.extend_from_slice(&[0x49, 0x83, 0x3b, 0x00]); // cmpq $0,(%r11)
                t.extend_from_slice(&[0x75, 0x03]);       // jne +3 (pula o store)
                t.extend_from_slice(&[0x49, 0x89, 0x03]); // mov [r11], rax
                let back = (push_site + 5) as i64 - (push_cave + t.len() as u64 + 5) as i64;
                t.extend_from_slice(&[0xe9]);
                t.extend_from_slice(&(back as i32).to_le_bytes());
                self.alvo.escrever(push_cave, &t).ok();
                let rel = push_cave as i64 - (push_site + 5) as i64;
                let mut patch = vec![0xe9u8];
                patch.extend_from_slice(&(rel as i32).to_le_bytes());
                self.alvo.escrever(push_site, &patch).ok();
                log.push(format!("hook push-closure @{push_site:#x} -> cave {push_cave:#x}"));
            }
        }
        let status = sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_LUAU_LOAD,
                [l, nome, src_addr, tam_dados as u64, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        // luau_load aloca no allocator do jogo, que pode ter crescido via mmap
        // nova: as ponteiros da deser-cache (arr/msk) e suas salvaguardas, e o
        // hash-walk rico, consultam o snapshot (`dentro_do_processo`). Sem este
        // refresh, salvaguardas de regiões recém-alocadas eram puladas em
        // silêncio (F5) -> restaurar_dados devolvia menos do que o load suja.
        self.alvo.atualizar_faixas().ok();
        log.push(format!(
            "cl_slot pós-load={:#x}",
            self.alvo.u64_em(self.alvo.base + 0x6dac840).unwrap_or(0)
        ));
        // Restaura π + fixup logo após o load: o CE já está convertido no heap
        // e as threads do jogo convertem bytecode próprio em paralelo — com a
        // tabela globalmente trocada o cliente morre ~2s depois (visto em
        // modo load-only). A restauração imediata encurta a janela de corrida.
        let mut restaurados = false;
        if let Some(orig) = pi_restore.take() {
            self.alvo.escrever(self.alvo.base + 0x74b09c, &orig).ok();
            restaurados = true;
        }
        if let Some((addr, orig)) = fx_restore.take() {
            self.alvo.escrever(addr, &orig).ok();
        }
        if restaurados {
            log.push("π table + fixup phase-Y restaurados pós-load".into());
        }
        let top = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        let t20 = self.alvo.u64_em(l + 0x20).unwrap_or(0);
        let ver = self.chunk_remapeado.borrow().first().copied().unwrap_or(0);
        log.push(format!("luau_load status={status} ver={ver} tam={tam_dados} top(0x28) {top_antes:#x} -> {top:#x} top(0x20)={t20:#x}"));
        if status != 0 {
            return Err(ErroMotor::Io(format!("luau_load falhou: status={status}")));
        }
        let rich = std::env::var("LUARIA_RICH").is_ok();
        let mut f = t20.wrapping_sub(16);
        let mut cl = self.alvo.u64_em(f).unwrap_or(0);
        let mut tt = self.alvo.u32_em(f + OFF_TT).unwrap_or(0);
        if rich {
            // Runtime sintético completo (desc/ctab/proto/env/code no stub):
            // sem seleção de closure do jogo — o VM executa o chunk de verdade.
            // Hashes de referência das internadas do cliente: o proto carregado
            // tem os objetos-string reais em env (k[]): hash em +0x10, chars
            // NUL-terminados em +0x18 (hello3: "print" -> 0x511baae46). Walk
            // main + filhos (array Proto* em +0x60, contagem em +0xa8).
            // name -> (objeto internado real, hash do cliente). O luau_load
            // internou TODAS as strings do chunk (main + filhos): usar os
            // objetos reais nos k[]/ctab dá ao VM e ao print exatamente o que
            // o cliente nativo usa (header/chars/render idênticos).
            let mut hashes: std::collections::HashMap<String, (u64, u64)> = std::collections::HashMap::new();
            let pr0 = self.alvo.u64_em(cl + 0x18).unwrap_or(0);
            let mut fila: Vec<u64> = vec![pr0];
            let mut vistos = 0usize;
            while vistos < 32 {
                let Some(pr) = fila.pop() else { break };
                if pr == 0 || !self.alvo.dentro_do_processo(pr) {
                    continue;
                }
                vistos += 1;
                let env = match self.alvo.u64_em(pr + 0x20) {
                    Ok(e) if e != 0 && self.alvo.dentro_do_processo(e) => e,
                    _ => continue,
                };
                for i in 0..64u64 {
                    let kv = self.alvo.u64_em(env + i * 16).unwrap_or(0);
                    let kt = self.alvo.u32_em(env + i * 16 + 0xc).unwrap_or(0);
                    if kv == 0 || kt != 6 || !self.alvo.dentro_do_processo(kv) {
                        continue;
                    }
                    let cb = self.alvo.bytes(kv + 0x18, 0x28).unwrap_or_default();
                    let end = cb.iter().position(|&b| b == 0).unwrap_or(cb.len());
                    if end == 0 {
                        continue;
                    }
                    let nm = String::from_utf8_lossy(&cb[..end]).to_string();
                    if !hashes.contains_key(&nm) {
                        hashes.insert(nm, (kv, self.alvo.u64_em(kv + 0x10).unwrap_or(0)));
                    }
                }
                let nfil = self.alvo.u64_em(pr + 0xa8).unwrap_or(0).min(16);
                for j in 0..nfil {
                    if let Ok(ch) = self.alvo.u64_em(pr + 0x60 + j * 8) {
                        if ch != 0 {
                            fila.push(ch);
                        }
                    }
                }
            }
            log.push(format!("runtime: {} internadas reais do proto carregado", hashes.len()));
            let cand = self.montar_runtime(sessao, l, top_antes, trap, freio.stub, &hashes, log)?;
            f = cand;
            cl = self.alvo.u64_em(cand).unwrap_or(0);
            tt = 8;
        }
        // ---- M1 (LUARIA_SPAWN=1): caminho do SCHEDULER. Em vez de estacionar
        // um worker e forçar um frame sintético (que é o que cria a vítima do
        // GC invisível), entrega a closure já carregada ao `spawn` interno do
        // cliente (base+0x276d2b8): o scheduler do PRÓPRIO jogo roda o chunk
        // numa thread dele. Convenção (confirmada no código do spawn:
        // gettop=([L+0x20]-[L+0x28])>>4, e no comentário do loadsafe):
        // [L+0x20]=top, [L+0x28]=base; arg1 = [base+0].
        if std::env::var("LUARIA_SPAWN").is_ok() {
            let t20 = self.alvo.u64_em(l + 0x20).unwrap_or(0);
            let t28 = self.alvo.u64_em(l + 0x28).unwrap_or(0);
            let a1 = self.alvo.u64_em(t28).unwrap_or(0);
            log.push(format!(
                "spawn M1: L={l:#x} top[+0x20]={t20:#x} base[+0x28]={t28:#x} arg1[base]={a1:#x} cl={cl:#x} gettop={}",
                t20.wrapping_sub(t28) / 16
            ));
            let mut tv: Vec<u8> = cl.to_le_bytes().to_vec();
            tv.extend_from_slice(&[0, 0, 0, 0]);
            tv.extend_from_slice(&8u32.to_le_bytes()); // tt = FUNCTION(8) em +0xC
            // Guarda o conteúdo original do slot arg1 e o top: o spawn COPIA a
            // função para uma corrotina própria, então depois da chamada a
            // pilha do jogo pode (e deve) voltar ao estado original — senão o
            // reportador de erro do jogo anda por cima da NOSSA closure e
            // morre em 0x35f6228 (medido 4/4).
            let orig_arg1 = self.alvo.bytes(t28, 16).unwrap_or_default();
            if self.alvo.escrever(t28, &tv).is_ok() {
                let _ = self
                    .alvo
                    .escrever(l + 0x20, &(t28 + 0x10).to_le_bytes());
                log.push(format!("spawn M1: arg1<-{cl:#x} top<-{:#x}", t28 + 0x10));
            } else {
                log.push("spawn M1: escrever arg1 FALHOU".into());
            }
            match sessao.chamar(
                &self.alvo,
                self.alvo.base + 0x276d2b8,
                [l, 0, 0, 0, 0, 0],
                trap,
                0,
            ) {
                Ok(r) => log.push(format!("spawn M1: spawn(L) ret={r:#x}")),
                Err(e) => log.push(format!("spawn M1: spawn(L) FALHOU: {e}")),
            }
            // Desfaz as DUAS escritas (arg1 + top): a função já está na
            // corrotina do scheduler; a pilha do jogo fica como estava.
            if orig_arg1.len() == 16 {
                let _ = self.alvo.escrever(t28, &orig_arg1);
            }
            let _ = self.alvo.escrever(l + 0x20, &t20.to_le_bytes());
            log.push("spawn M1: arg1/top restaurados".into());
            // carregar devolve (closure, assinatura da janela de L p/ restore).
            return Ok((f, self.assinatura.borrow().clone()));
        }
        // loadsafe empilha a closure em [L+0x20] (setclvalue + incr_top em
        // 0x360a011..0x360a05d): o TValue está em [L+0x20]-16, não em
        // [L+0x28]-16 (0x28 é o reg-window que o VM usa como base de registradores).
        // A closure pode não estar em [L+0x20]-16: chunks maiores executam
        // prologue inline e clobberam o slot âncora. Varre a janela da pilha
        // (top-0x60 .. t20+0x10) atrás de um TValue tag-8 cujo objeto tenha
        // header de função válido (byte0==0x08, C body em +0x18 não-nulo) e
        // escolhe o de endereço mais alto (push mais recente = chunk principal).
        let ini = top.wrapping_sub(0x80).min(t20.wrapping_sub(0x80));
        let fim = top.wrapping_add(0x20).max(t20.wrapping_add(0x20));
        let eh_fn = |o: u64| -> bool {
            if o == 0 || !self.alvo.dentro_do_processo(o) {
                return false;
            }
            match self.alvo.bytes(o, 0x20) {
                Ok(b) => b[0] == 0x08 && u64::from_le_bytes(b[0x18..0x20].try_into().unwrap_or([0; 8])) != 0,
                Err(_) => false,
            }
        };
        // Fonte determinística: o hook em 0x360a011 gravou a closure em
        // base+0x6dac840 no instante do push (antes do inline-exec clobberar).
        let cl_hook = self.alvo.u64_em(self.alvo.base + 0x6dac840).unwrap_or(0);
        // Discriminador forte: os primeiros bytes do code entry da closure têm
        // de ser a conversão π-static do código canônico do NOSSO chunk.
        let pi_static = self.alvo.bytes(self.alvo.base + 0x74b09c, 256).unwrap_or_default();
        let mapa_ce = self.mapa_opcodes().ok();
        let chunk_buf = self.chunk_compilado.borrow().clone();
        log.push(format!("ce_exp: compilado={} bytes", chunk_buf.len()));
        let ce_exp: Vec<u8> = match crate::opcodes::percorrer(&chunk_buf) {
            Ok(ps) => match ps.get(0).and_then(|pr| chunk_buf.get(pr.codigo.clone())) {
                Some(code) if code.len() >= 4 => {
                    // Só o byte do opcode (byte 0 da word0) é convertido por π;
                    // os operandos passam intactos.
                    let mut w = [0u8; 4];
                    w.copy_from_slice(&code[..4]);
                    w[0] = mapa_ce
                        .as_ref()
                        .map(|m| m.por_enum[w[0] as usize])
                        .unwrap_or(pi_static[w[0] as usize]);
                    w.to_vec()
                }
                _ => vec![],
            },
            Err(e) => {
                log.push(format!("ce_exp: percorrer falhou: {e}"));
                vec![]
            }
        };
        let ce_casa = |o: u64| -> bool {
            if ce_exp.is_empty() {
                return false;
            }
            let proto = match self.alvo.u64_em(o + 0x18) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let ce = match self.alvo.u64_em(proto + 0x28) {
                Ok(v) => v,
                Err(_) => return false,
            };
            match self.alvo.bytes(ce, 4) {
                Ok(b) => b == ce_exp.as_slice(),
                Err(_) => false,
            }
        };
        // Discriminador: o const[0] do proto da closure é a primeira constante
        // do chunk (nosso chunk começa com "print"/"RICH..."; chunks do jogo
        // têm "__component...", "<uninitialized...", etc.). Varre a janela e
        // escolhe a closure cujo const[0] casa com o marcador do chunk.
        let const0_casa = |o: u64| -> bool {
            let proto = match self.alvo.u64_em(o + 0x18) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let env = match self.alvo.u64_em(proto + 0x20) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let c0 = match self.alvo.u64_em(env) {
                Ok(v) => v,
                Err(_) => return false,
            };
            match self.alvo.bytes(c0 + 0x18, 16) {
                Ok(b) => {
                    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
                    let s = &b[..end];
                    s.starts_with(b"print")
                        || s.starts_with(b"pcall")
                        || s.starts_with(b"ipairs")
                        || s.starts_with(b"setmetatable")
                        || s.starts_with(b"tostring")
                        || s.starts_with(b"select")
                        || s.starts_with(b"RICH")
                        || s.starts_with(b"EXECUTOR")
                }
                Err(_) => false,
            }
        };
        let mut melhor: Option<(u64, u64)> = None;
        if !rich {
        // Fonte determinística: o hook de push capturou a closure que o
        // luau_load empilhou (cl_slot). É a do NOSSO chunk — use-a quando for
        // um objeto fn válido, antes de qualquer varredura de janela.
        if eh_fn(cl_hook) {
            let proto = self.alvo.u64_em(cl_hook + 0x18).unwrap_or(0);
            let ce = if proto != 0 { self.alvo.u64_em(proto + 0x28).unwrap_or(0) } else { 0 };
            let ceb = self.alvo.bytes(ce, 16).unwrap_or_default();
            let env = if proto != 0 { self.alvo.u64_em(proto + 0x20).unwrap_or(0) } else { 0 };
            let c0 = if env != 0 { self.alvo.u64_em(env).unwrap_or(0) } else { 0 };
            let s = if c0 != 0 { self.alvo.bytes(c0 + 0x18, 16).unwrap_or_default() } else { vec![] };
            let st = String::from_utf8_lossy(&s[..s.iter().position(|c| *c == 0).unwrap_or(s.len())]).to_string();
            log.push(format!(
                "cl_hook={cl_hook:#x} proto={proto:#x} codeentry={ce:#x} ce[0..16]={} const0={st:?} ce_exp={}",
                hex(&ceb),
                hex(&ce_exp)
            ));
            melhor = Some((t20.wrapping_sub(16), cl_hook));
        }
        let ini = top.wrapping_sub(0x80).min(t20.wrapping_sub(0x80));
        let fim = top.wrapping_add(0x20).max(t20.wrapping_add(0x20));
        if melhor.is_none() {
            let mut a = ini;
            while a <= fim {
                let t = self.alvo.u32_em(a + OFF_TT).unwrap_or(0);
                let v = self.alvo.u64_em(a).unwrap_or(0);
                if t == 8 && eh_fn(v) && ce_casa(v) {
                    melhor = Some((a, v));
                }
                a += 16;
            }
        }
        if melhor.is_none() {
            let mut a = ini;
            while a <= fim {
                let t = self.alvo.u32_em(a + OFF_TT).unwrap_or(0);
                let v = self.alvo.u64_em(a).unwrap_or(0);
                if t == 8 && eh_fn(v) && const0_casa(v) {
                    melhor = Some((a, v));
                }
                a += 16;
            }
        }
        if melhor.is_none() && (!ce_exp.is_empty() || !self.ce_esperados.borrow().is_empty()) {
            // Heap scan de três passadas: (1) acha o CE pelo padrão π-mapeado
            // dos primeiros bytes canônicos; (2) acha o proto como o slot whose
            // qword == CE (proto+0x28); (3) acha a closure principal como objeto
            // byte0==0x08 com [obj+0x18]==proto.
            let txt = std::fs::read_to_string(format!("/proc/{}/maps", self.alvo.pid)).unwrap_or_default();
            let ranges: Vec<(u64, u64)> = txt
                .lines()
                .filter_map(|l| {
                    let t: Vec<&str> = l.split(' ').collect();
                    if t.len() < 5 || !t[1].contains('r') {
                        return None;
                    }
                    // Só heap anônimo/brk: exclui .rodata/.text do PIE (falso
                    // positivo da varredura de prefixo de código).
                    let caminho = if t.len() >= 6 { t[5..].join(" ") } else { String::new() };
                    if !caminho.is_empty() && !caminho.starts_with('[') {
                        return None;
                    }
                    let (i, f) = t[0].split_once('-')?;
                    let (i, f) = (
                        u64::from_str_radix(i, 16).unwrap_or(0),
                        u64::from_str_radix(f, 16).unwrap_or(0),
                    );
                    if f - i > 0x4000_0000 {
                        return None;
                    }
                    Some((i, f))
                })
                .collect();
            let esperados_p1 = self.ce_esperados.borrow().clone();
            let pats: Vec<Vec<u8>> = if esperados_p1.is_empty() {
                vec![ce_exp.clone()]
            } else {
                esperados_p1
            };
            let mut ce_addr = 0u64;
            let mut proto_idx = usize::MAX;
            'p1: for (i, f) in ranges.iter() {
                let len = (f - i).min(0x2000_0000) as usize;
                let mut buf = vec![0u8; len];
                if self.alvo.ler(*i, &mut buf).is_err() {
                    continue;
                }
                for (pi, pat) in pats.iter().enumerate() {
                    if pat.is_empty() {
                        continue;
                    }
                    for pos in crate::scan::find_all(&buf, pat) {
                        ce_addr = i + pos as u64;
                        proto_idx = pi;
                        break 'p1;
                    }
                }
            }
            log.push(format!(
                "p1: ce_addr={ce_addr:#x} proto_idx={proto_idx} pats={} src_addr={src_addr:#x} stub={stub:#x}",
                pats.len(),
                stub = freio.stub
            ));
            // Faixas sem filtro (inclui file-backed) para p2/p3: o proto pode
            // viver fora do heap anônimo.
            let ranges_all: Vec<(u64, u64)> = txt
                .lines()
                .filter_map(|l| {
                    let t: Vec<&str> = l.split(' ').collect();
                    if t.len() < 5 || !t[1].contains('r') {
                        return None;
                    }
                    let (i, f) = t[0].split_once('-')?;
                    let (i, f) = (
                        u64::from_str_radix(i, 16).unwrap_or(0),
                        u64::from_str_radix(f, 16).unwrap_or(0),
                    );
                    if f - i > 0x4000_0000 {
                        return None;
                    }
                    Some((i, f))
                })
                .collect();
            if std::env::var("LUARIA_DUMP_FINAL").is_ok() {
                // Varre TODAS as faixas legíveis por três variantes do prefixo
                // do proto0: remapeado (por_enum), cru do final_ (canônico) e
                // traduzido pelo π estático. Mostra onde cada um existe.
                let pat_rem = self.ce_esperados.borrow().first().cloned().unwrap_or_default();
                let fin = self.chunk_remapeado.borrow().clone();
                let comp = self.chunk_compilado.borrow().clone();
                // offset do code section do proto0 no buffer canônico == no
                // final_ (o padding só entra DENTRO do corpo, após o start).
                let code_off = crate::opcodes::percorrer(&comp)
                    .ok()
                    .and_then(|ps| ps.first().map(|pr| pr.codigo.start))
                    .unwrap_or(0);
                let pat_raw = fin.get(code_off..code_off + 16).map(|s| s.to_vec()).unwrap_or_default();
                let pi = self.alvo.bytes(self.alvo.base + 0x74b09c, 256).unwrap_or_default();
                let pat_pi: Vec<u8> = pat_raw.iter().map(|&b| pi[b as usize]).collect();
                let pats: [(&str, Vec<u8>); 3] = [
                    ("rem", pat_rem),
                    ("raw", pat_raw),
                    ("pi", pat_pi),
                ];
                let txt2 = std::fs::read_to_string(format!("/proc/{}/maps", self.alvo.pid)).unwrap_or_default();
                for (nome, pat) in pats.iter() {
                    if pat.is_empty() {
                        continue;
                    }
                    let mut hits = 0;
                    for l in txt2.lines() {
                        let t: Vec<&str> = l.split(' ').collect();
                        if t.len() < 5 || !t[1].contains('r') {
                            continue;
                        }
                        let Some((si, sf)) = t[0].split_once('-') else { continue };
                        let (ini, fim) = (
                            u64::from_str_radix(si, 16).unwrap_or(0),
                            u64::from_str_radix(sf, 16).unwrap_or(0),
                        );
                        if fim - ini > 0x4000_0000 {
                            continue;
                        }
                        let len = (fim - ini).min(0x2000_0000) as usize;
                        let mut buf = vec![0u8; len];
                        if self.alvo.ler(ini, &mut buf).is_err() {
                            continue;
                        }
                        for pos in crate::scan::find_all(&buf, pat) {
                            let caminho = if t.len() >= 6 { t[5..].join(" ") } else { "<anon>".to_string() };
                            log.push(format!("DUMP hit[{nome}] @ {:#x} ({caminho}) bytes={}", ini + pos as u64, hex(&buf[pos..(pos + 16).min(buf.len())])));
                            hits += 1;
                            if hits >= 8 {
                                break;
                            }
                        }
                        if hits >= 8 {
                            break;
                        }
                    }
                    log.push(format!("DUMP varredura[{nome}] pat={} hits={}", hex(pat), hits));
                }
            }
            // p2: todo qword == ce_addr é um campo que referencia o buffer de
            // código; o proto pode guardá-lo em +0x28 (codeentry) ou +0x38
            // (code). Coletamos candidatos dos dois offsets.
            let mut protos_cand: Vec<u64> = Vec::new();
            if ce_addr != 0 {
                'p2: for (i, f) in ranges_all.iter() {
                    let len = (f - i).min(0x2000_0000) as usize;
                    let mut buf = vec![0u8; len];
                    if self.alvo.ler(*i, &mut buf).is_err() {
                        continue;
                    }
                    for off in (0..len.saturating_sub(8)).step_by(8) {
                        let q = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                        // Aceita qualquer ponteiro para DENTRO do container de
                        // origem (undump é zero-copy: o code fica em src_addr).
                        if q >= src_addr && q < src_addr + tam_dados as u64 {
                            let base = i + off as u64;
                            for d in [0x28u64, 0x38] {
                                let p = base.wrapping_sub(d);
                                if !protos_cand.contains(&p) {
                                    protos_cand.push(p);
                                }
                            }
                            if protos_cand.len() >= 16 {
                                break 'p2;
                            }
                        }
                    }
                }
            }
            let proto = protos_cand.first().copied().unwrap_or(0);
            log.push(format!(
                "p2: {} candidatos proto {:x?} (src={src_addr:#x} tam={tam_dados})",
                protos_cand.len(),
                protos_cand
            ));
            if std::env::var("LUARIA_DUMP_FINAL").is_ok() {
                for &c in protos_cand.iter().take(16) {
                    let envp = self.alvo.u64_em(c + 0x20).unwrap_or(0);
                    let ce = self.alvo.u64_em(c + 0x28).unwrap_or(0);
                    let code = self.alvo.u64_em(c + 0x38).unwrap_or(0);
                    let sizecode = self.alvo.u32_em(c + 0x88).unwrap_or(0);
                    let maxstack = self.alvo.bytes(c + 6, 1).map(|b| b[0]).unwrap_or(0);
                    let ceb = self.alvo.bytes(ce, 8).unwrap_or_default();
                    let c0 = if envp != 0 { self.alvo.u64_em(envp).unwrap_or(0) } else { 0 };
                    let s = if c0 != 0 { self.alvo.bytes(c0 + 0x18, 12).unwrap_or_default() } else { vec![] };
                    let st = String::from_utf8_lossy(&s[..s.iter().position(|x| *x == 0).unwrap_or(s.len())]).to_string();
                    log.push(format!(
                        "  cand {c:#x}: env={envp:#x} codeentry={ce:#x} ce[0..8]={} code={code:#x} sizecode={sizecode} maxstack={maxstack} const0={st:?}",
                        hex(&ceb)
                    ));
                }
            }
            if !protos_cand.is_empty() {
                'p3: for (i, f) in ranges_all.iter() {
                    let len = (f - i).min(0x2000_0000) as usize;
                    let mut buf = vec![0u8; len];
                    if self.alvo.ler(*i, &mut buf).is_err() {
                        continue;
                    }
                    for off in (0..len.saturating_sub(0x20)).step_by(8) {
                        let pv = u64::from_le_bytes(buf[off + 0x18..off + 0x20].try_into().unwrap());
                        if buf[off] == 0x08 && protos_cand.contains(&pv) {
                            log.push(format!(
                                "closure via heap-scan: obj={:#x} proto={pv:#x} ce={ce_addr:#x}",
                                i + off as u64,
                            ));
                            melhor = Some((t20.wrapping_sub(16), i + off as u64));
                            break 'p3;
                        }
                    }
                }
            }
        }
        if let Some((a, v)) = melhor {
            log.push(format!("closure selecionada: slot={a:#x} cl={v:#x} ce_casa={}", ce_casa(v)));
            // O slot âncora pode estar clobberado (tt=6): reescreve o TValue
            // {cl, tag 8} para que o contrato func=TValue valha.
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&v.to_le_bytes());
            tv[0xC..0x10].copy_from_slice(&8u32.to_le_bytes());
            self.alvo.escrever(a, &tv).ok();
            f = a;
            cl = v;
            tt = 8;
        }
        } // fim do if !rich (seleção de closure do jogo)
        log.push(format!("closure TValue={f:#x} cl={cl:#x} tt={tt}"));
        if tt != 8 {
            // A closure não caiu em [L+0x20]-16: despeja a janela de TValues
            // ao redor (e o topo real) para achar onde o loadsafe empilhou.
            let top_real = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
            log.push(format!("  top_real(0x28)={top_real:#x} t20={t20:#x} ce_exp={}", hex(&ce_exp)));
            let mut a = ini;
            while a <= fim {
                let t = self.alvo.u32_em(a + OFF_TT).unwrap_or(0);
                let v = self.alvo.u64_em(a).unwrap_or(0);
                let proto = if t == 8 { self.alvo.u64_em(v + 0x18).unwrap_or(0) } else { 0 };
                let ce = if proto != 0 { self.alvo.u64_em(proto + 0x28).unwrap_or(0) } else { 0 };
                let ceb = self.alvo.bytes(ce, 4).unwrap_or_default();
                let env = if proto != 0 { self.alvo.u64_em(proto + 0x20).unwrap_or(0) } else { 0 };
                let c0 = self.alvo.u64_em(env).unwrap_or(0);
                    let s = self.alvo.bytes(c0 + 0x18, 20).map(|b| {
                        let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
                        String::from_utf8_lossy(&b[..end]).to_string()
                    }).unwrap_or_default();
                    let hdr = self.alvo.bytes(v, 0x20).unwrap_or_default();
                    log.push(format!("  cand[{a:#x}] cl={v:#x} tt={t} hdr={} ce={} const0={s:?}", hex(&hdr), hex(&ceb)));
                a += 16;
            }
            for d in (-0x50i64..=0x30).step_by(16) {
                let a = t20.wrapping_add(d as u64);
                let v = self.alvo.u64_em(a).unwrap_or(0);
                let t = self.alvo.u32_em(a + OFF_TT).unwrap_or(0);
                let s = if t == 6 && v != 0 {
                    self.alvo
                        .bytes(v + 8, 32)
                        .map(|b| {
                            let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
                            String::from_utf8_lossy(&b[..end]).to_string()
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                log.push(format!("  slot[{a:#x}] = {v:#x} tt={t} str={s:?}"));
            }
            // Fallback determinístico: a closure do nosso chunk não está na
            // pilha (o FN_CARREGAR clobberou o slot âncora com uma string).
            // Monta à mão a partir do Proto que o undump/cache gravou no
            // output capturado pelo hook (globals+16) e empurra em top_antes.
            match self.empilhar_closure(sessao, l, top_antes, trap, log) {
                Ok(cand) => {
                    f = cand;
                    cl = self.alvo.u64_em(cand).unwrap_or(0);
                    tt = self.alvo.u32_em(cand + OFF_TT).unwrap_or(0);
                    log.push(format!("closure manual: TValue={f:#x} cl={cl:#x} tt={tt}"));
                }
                Err(e) => log.push(format!("empilhar_closure falhou: {e}")),
            }
        }
        if tt != 8 {
            return Err(ErroMotor::Io(format!(
                "luau_load não empilhou closure (tt={tt} em {f:#x})"
            )));
        }
        // Contrato decodificado (precall 0x271ade2, VM 0x3600755, newLclosure
        // 0x271aae3, loadsafe 0x360a00c):
        //   C = endereço do TValue (func); dword[C+0xC]=8; [C+0]=F (header).
        //   F+0=0x08, F+3=0 -> caminho Lua no precall; F+5=stacksize do frame.
        //   Proto=[F+0x18]: [Proto+0x28]=fluxo de bytecode (CI+0x20 <- precall),
        //   [Proto+0x20]=env (VM lê [[CI+0x10]+0x20]), byte[Proto+6]=maxstack,
        //   byte[Proto+7]=flag, [Proto+0x68/0x70]=flags da closure.
        //   O VM despacha byte[code] pela tabela em base+0x6e8cbc0.
        if let Ok(full) = self.alvo.bytes(cl, 0x40) {
            log.push(format!("closure[0..0x40]={}", hex(&full)));
        }
        // O fast path do GETGLOBAL indexa a tabela de consts de 32B em
        // [[F+0x10]+0x10] + ((byte[F+0x10+6] & byte3(word0)) * 32). Dumpa essa
        // tabela para ver o que há nos slots (o nosso const0="print" cai em qual?).
        if std::env::var("LUARIA_DIAG_G").is_ok() {
            let f10 = self.alvo.u64_em(cl + 0x10).unwrap_or(0);
            if f10 != 0 && self.alvo.dentro_do_processo(f10) {
                let b = self.alvo.bytes(f10, 0x40).unwrap_or_default();
                log.push(format!("DIAG F+0x10={f10:#x} [0..0x40]={}", hex(&b)));
                let p10 = self.alvo.u64_em(f10 + 0x10).unwrap_or(0);
                log.push(format!("DIAG [[F+0x10]+0x10]={p10:#x}"));
                for i in 0..8u64 {
                    let e = p10 + i * 32;
                    let eb = self.alvo.bytes(e, 32).unwrap_or_default();
                    let key = self.alvo.u64_em(e + 0x10).unwrap_or(0);
                    let mut txt = String::new();
                    if key != 0 && self.alvo.dentro_do_processo(key) {
                        let sb = self.alvo.bytes(key + 0x18, 12).unwrap_or_default();
                        txt = sb
                            .iter()
                            .map(|&c| if c.is_ascii_graphic() { c as char } else { '.' })
                            .collect();
                    }
                    log.push(format!("DIAG ctab[{i}]={} key={key:#x} str=\"{txt}\"", hex(&eb)));
                }
            }
        }
        // maps fresco: o heap cresceu desde Alvo::novo
        let faixas_scan: Vec<(u64, u64)> = std::fs::read_to_string(format!("/proc/{}/maps", self.alvo.pid))
            .map(|txt| {
                txt.lines()
                    .filter_map(|l| {
                        let toks: Vec<&str> = l.split(' ').collect();
                        if toks.len() < 5 {
                            return None;
                        }
                        let (faixa, perm) = (toks[0], toks[1]);
                        if !perm.contains('w') {
                            return None;
                        }
                        // anônimas ou [heap]/[stack]; não varre arquivos mapeados
                        let caminho = if toks.len() >= 6 { toks[5..].join(" ") } else { String::new() };
                        if !caminho.is_empty() && !caminho.starts_with('[') {
                            return None;
                        }
                        let (ini, fim) = faixa.split_once('-')?;
                        Some((
                            u64::from_str_radix(ini, 16).unwrap_or(0),
                            u64::from_str_radix(fim, 16).unwrap_or(0),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Resolve globals no pós-load: o fast path do GETGLOBAL (op-58) só
        // acerta quando [ctab[idx]+0x10] (key) == valor do slot operand em
        // [Proto+0x20]+aux*16 e o tag de cache em [ctab[idx]+0xc] != 0. O
        // undump deixa o cache zero -> slow resolver -> "_G" nil. Estratégia:
        // achar a string INTERNADA do jogo (chars "print" em +0x18, len byte
        // em +0x05), achar a entrada de registry que a usa como key (tag
        // nibble 6 em +0x1c, TValue resolvido em +0x00/+0x0c) e remendar
        // ctab[idx] + slot operand. idx = byte[F+0x10+6] & byte3(word0).
        if !rich && std::env::var("LUARIA_RESOLVE_G").map(|v| v != "0").unwrap_or(true) {
            let proto_g = self.alvo.u64_em(cl + 0x18).unwrap_or(0);
            let env_g = self.alvo.u64_em(proto_g + 0x20).unwrap_or(0);
            let f10_g = self.alvo.u64_em(cl + 0x10).unwrap_or(0);
            let ce_g = self.alvo.u64_em(proto_g + 0x28).unwrap_or(0);
            if env_g != 0 && f10_g != 0 && ce_g != 0 {
                let ctab_g = self.alvo.u64_em(f10_g + 0x10).unwrap_or(0);
                let shape_g = self.alvo.bytes(f10_g + 6, 1).map(|b| b[0]).unwrap_or(0);
                let mapa_g = self.mapa_opcodes().ok();
                let gg_byte = mapa_g.as_ref().map(|m| m.por_enum[7]);
                let code_g = self.alvo.bytes(ce_g, 0x400).unwrap_or_default();
                let cl_hook_dbg = self.alvo.u64_em(self.alvo.base + 0x6dac840).unwrap_or(0);
                // 1) candidatos a string "print": conteúdo em +0x18. O offset
                // do len byte é incerto; aceita qualquer hit e deixa o filtro
                // de registry (abaixo) decidir. Loga o objeto nosso p/ RE.
                let str_print_dbg = self.alvo.u64_em(env_g).unwrap_or(0);
                if let Ok(b) = self.alvo.bytes(str_print_dbg, 0x20) {
                    log.push(format!("resolve-G: str_print obj[0..0x20]={}", hex(&b)));
                }
                // hash da string "print" (qword em +0x10 do objeto): o hash é
                // por conteúdo, então a internada do jogo tem o mesmo valor.
                let hash_print = self.alvo.u64_em(str_print_dbg + 0x10).unwrap_or(0);
                let mut cands: Vec<u64> = Vec::new();
                // Candidatos diretos: as chaves nativas dos sítios GETGLOBAL do
                // chunk (ctab[idx]+0x10). Chunks multi-global têm várias; a
                // varredura de heap abaixo continua como complemento.
                if let (Some(gb0), Some(mapa0)) = (gg_byte, mapa_g.as_ref()) {
                    let mut b2c = [u16::MAX; 256];
                    for e in 0..91usize {
                        b2c[mapa0.por_enum[e] as usize] = e as u16;
                    }
                    b2c[0x7f] = 21;
                    b2c[0x8d] = 15;
                    b2c[0x58] = 16;
                    let mut i = 0usize;
                    while i + 4 <= code_g.len() {
                        let op = code_g[i];
                        let cu = b2c[op as usize];
                        if cu == u16::MAX {
                            break;
                        }
                        let nome = crate::opcodes::OPS_ENUM[cu as usize];
                        if op == gb0 {
                            let idx = (shape_g & code_g[i + 3]) as u64;
                            if let Ok(k) = self.alvo.u64_em(ctab_g + idx * 32 + 0x10) {
                                if k != 0 && !cands.contains(&k) {
                                    cands.push(k);
                                }
                            }
                        }
                        let w = 1 + crate::opcodes::palavras_aux(nome);
                        i += if nome == "CALL" { 4 * (w + 3) } else { 4 * w };
                    }
                }
                let mut n_faixas = 0usize;
                // inclui faixas legíveis (strings internadas podem viver em
                // páginas GC read-only), não só graváveis. Filtra por
                // proximidade do ctab (heap GC): exclui .rodata do PIE.
                let faixas_leitura: Vec<(u64, u64)> = {
                    let txt = std::fs::read_to_string(format!("/proc/{}/maps", self.alvo.pid)).unwrap_or_default();
                    txt.lines()
                        .filter_map(|l| {
                            let toks: Vec<&str> = l.split(' ').collect();
                            if toks.len() < 5 || !toks[1].contains('r') {
                                return None;
                            }
                            let (ini, fim) = toks[0].split_once('-')?;
                            let (ini, fim) = (
                                u64::from_str_radix(ini, 16).unwrap_or(0),
                                u64::from_str_radix(fim, 16).unwrap_or(0),
                            );
                            if ctab_g.abs_diff(ini) > 0x4_0000_0000 && ctab_g.abs_diff(fim) > 0x4_0000_0000 {
                                return None;
                            }
                            Some((ini, fim))
                        })
                        .collect()
                };
                for (ini, fim) in faixas_leitura.iter() {
                    let len = (fim - ini).min(512 * 1024 * 1024) as usize;
                    let mut buf = vec![0u8; len];
                    if self.alvo.ler(*ini, &mut buf).is_err() {
                        continue;
                    }
                    n_faixas += 1;
                    for pos in crate::scan::find_all(&buf, b"print") {
                        let cand = ini + pos as u64 - 0x18;
                        if cand < 0x1000 || !self.alvo.dentro_do_processo(cand) {
                            continue;
                        }
                        // hash por conteúdo em +0x10: só objetos-string reais.
                        let h = self.alvo.u64_em(cand + 0x10).unwrap_or(0);
                        if (h & 0xffff_ffff) != (hash_print & 0xffff_ffff) {
                            continue;
                        }
                        if !cands.contains(&cand) {
                            cands.push(cand);
                        }
                        if cands.len() >= 32 {
                            break;
                        }
                    }
                    if cands.len() >= 32 {
                        break;
                    }
                }
                // 2) registry: entrada 32B com key (+0x10) == um dos candidatos,
                // tag nibble 6 em +0x1c, TValue resolvido em +0x00/+0x0c.
                let mut str_int = 0u64;
                let mut reg_hit = 0u64;
                let mut reg_val = 0u64;
                let mut reg_tag = 0u32;
                let mut log_hits = 0usize;
                'outer: for &cand in &cands {
                    let pat = cand.to_le_bytes();
                    for (ini, fim) in faixas_leitura.iter() {
                        let len = (fim - ini).min(512 * 1024 * 1024) as usize;
                        let mut buf = vec![0u8; len];
                        if self.alvo.ler(*ini, &mut buf).is_err() {
                            continue;
                        }
                        for pos in crate::scan::find_all(&buf, &pat) {
                            let e = ini + pos as u64 - 0x10;
                            let t = self.alvo.u32_em(e + 0x1c).unwrap_or(0);
                            let v = self.alvo.u64_em(e).unwrap_or(0);
                            let tg = self.alvo.u32_em(e + 0xc).unwrap_or(0);
                            if log_hits < 6 {
                                let ctx = self.alvo.bytes(e, 32).unwrap_or_default();
                                log.push(format!(
                                    "resolve-G: hit cand={cand:#x} e={e:#x} tag1c={t:#x} val={v:#x} tagc={tg:#x} ctx={}",
                                    hex(&ctx)
                                ));
                                log_hits += 1;
                            }
                            if t & 0xf != 6 {
                                continue;
                            }
                            if v == 0 || v == cand || tg == 0 || tg > 0xff {
                                continue;
                            }
                            str_int = cand;
                            reg_hit = e;
                            reg_val = v;
                            reg_tag = tg;
                            break 'outer;
                        }
                    }
                }
                log.push(format!(
                    "resolve-G: internada={str_int:#x} shape={shape_g:#x} reg={reg_hit:#x} val={reg_val:#x} tag={reg_tag:#x} faixas={n_faixas} cands={} f10={f10_g:#x} ctab={ctab_g:#x} cl_hook={cl_hook_dbg:#x} code0={} gb={}",
                    cands.len(),
                    hex(&code_g[..code_g.len().min(8)]),
                    gg_byte.unwrap_or(0xff)
                ));                // 3) remenda cada GETGLOBAL do CE andando pelas larguras do
                // cliente: byte -> idx canônico (posição em por_enum) -> nome
                // -> palavras_aux; CALL ocupa 3 palavras no cliente.
                if let (Some(gb), Some(mapa)) = (gg_byte, mapa_g.as_ref()) {
                    // byte cliente -> idx canônico: por_enum + variantes rápidas
                    // do Phase-Y/padded_calls (0x7f=CALL, 0x8d=GETTABLEKS,
                    // 0x58=SETTABLEKS).
                    let mut byte2canon = [u16::MAX; 256];
                    for e in 0..91usize {
                        byte2canon[mapa.por_enum[e] as usize] = e as u16;
                    }
                    byte2canon[0x7f] = 21; // CALL
                    byte2canon[0x8d] = 15; // GETTABLEKS
                    byte2canon[0x58] = 16; // SETTABLEKS
                    let mut i = 0usize;
                    while i + 4 <= code_g.len() {
                        let op = code_g[i];
                        let canon_u = byte2canon[op as usize];
                        if canon_u == u16::MAX {
                            break;
                        }
                        let canon = canon_u as usize;
                        let nome = crate::opcodes::OPS_ENUM[canon];
                        let aux = if i + 8 <= code_g.len() {
                            u32::from_le_bytes([code_g[i + 4], code_g[i + 5], code_g[i + 6], code_g[i + 7]])
                        } else {
                            0
                        };
                        if op == gb && reg_hit != 0 {
                            let idx = (shape_g & code_g[i + 3]) as u64;
                            let e = ctab_g + idx * 32;
                            let antes = self.alvo.bytes(e, 32).unwrap_or_default();
                            let mut novo = [0u8; 32];
                            novo[0..8].copy_from_slice(&f10_g.to_le_bytes());
                            // Espelho do native: entry do GETGLOBAL fast-hit =
                            // {desc, tag 7} -> R0={desc,7}; CALL tag==7 faz
                            // probe por hash no ctab de [desc+0x10] e copia a
                            // entry achada pra R(byte1); segunda passada do
                            // CALL despacha pelo tag da fn.
                            novo[0xc..0x10].copy_from_slice(&7u32.to_le_bytes());
                            novo[0x10..0x18].copy_from_slice(&str_int.to_le_bytes());
                            novo[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(e, &novo).map_err(|er| ErroMotor::Io(format!("ctab[{idx}]: {er}")))?;
                            // Entry 2: bucket do probe do CALL tag==7. O probe
                            // usa slot[B=1] (= env_g[1]) como chave: hash e
                            // chave da entry vêm desse objeto exato.
                            let mut msg_str = self.alvo.u64_em(env_g + 16).unwrap_or(0);
                            if msg_str == 0 || msg_str == str_int {
                                for si in 0..8u64 {
                                    let ev = self.alvo.u64_em(env_g + si * 16).unwrap_or(0);
                                    let et = self.alvo.u32_em(env_g + si * 16 + 12).unwrap_or(0);
                                    if et == 6 && ev != 0 && ev != str_int {
                                        msg_str = ev;
                                        break;
                                    }
                                }
                            }
                            // Hash da msg -> 0x40 ANTES da colocação do bucket:
                            // o probe do CALL#1 e o getstr do resume derivam o
                            // bucket deste mesmo campo (ver bloco do clone).
                            if msg_str != 0 && msg_str != str_int {
                                self.alvo
                                    .escrever(msg_str + 0x10, &0x40u64.to_le_bytes())
                                    .ok();
                            }
                            let dhdr = self.alvo.bytes(f10_g, 8).unwrap_or_default();
                            let mut cl = dhdr.get(5).copied().unwrap_or(0);
                            let hsh = self.alvo.u64_em(if msg_str != 0 { msg_str } else { str_int } + 0x10).unwrap_or(0) as u32;
                            // Seleção conjunta de buckets: entry2 (probe do
                            // CALL#1, key=msg, hash reescrito p/ 0x40) e entry3
                            // (probe do CALL#3, key=str_int) precisam cair em
                            // buckets distintos entre si e do idx do
                            // GETGLOBAL. Sobe [desc+5] até satisfazer tudo.
                            let hsh3 = self.alvo.u64_em(str_int + 0x10).unwrap_or(0) as u32;
                            let msk = |c: u8| -> u64 { !0xffff_ffffu32.wrapping_shl((c & 31) as u32) as u64 };
                            let mut bucket = ((hsh as u64) & msk(cl));
                            let mut bucket3 = ((hsh3 as u64) & msk(cl));
                            if bucket == idx || bucket3 == idx || bucket3 == bucket {
                                for cl2 in 1..=31u8 {
                                    let b2 = (hsh as u64) & msk(cl2);
                                    let b3 = (hsh3 as u64) & msk(cl2);
                                    if b2 != idx && b3 != idx && b3 != b2 {
                                        cl = cl2;
                                        bucket = b2;
                                        bucket3 = b3;
                                        self.alvo.escrever(f10_g + 5, &[cl]).ok();
                                        break;
                                    }
                                }
                            }
                            let mask = msk(cl);
                            let e2 = ctab_g + bucket * 32;
                            let key2 = if msg_str != 0 { msg_str } else { str_int };
                            let mut novo2 = [0u8; 32];
                            novo2[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            // Tag 9: o CALL#2 (byte2=0 -> R0={fn,9}) entra na
                            // cadeia tag-9 do slow CALL: [fn+8] fake com
                            // bit0|bit3 pula o getstr(k3b0) e vai direto ao
                            // resolver; name lookup (caso tag 9) faz
                            // getstr([fn+8], k398), acha {fn,8,k398,6} e o
                            // resolver dá tail-call em 0x3607027 (luaD_call)
                            // => o global roda DENTRO do VM.
                            novo2[0xc..0x10].copy_from_slice(&9u32.to_le_bytes());
                            novo2[0x10..0x18].copy_from_slice(&key2.to_le_bytes());
                            novo2[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(e2, &novo2).map_err(|er| ErroMotor::Io(format!("ctab2[{bucket}]: {er}")))?;
                            // Entry 3: probe do CALL#3 (A=4,B=0, word1=3 ->
                            // env[3]={str_int,6}) escreve reg[4]={val=0,tag=0}
                            // = nil no slot de arg2 do frame do print ANTES do
                            // invoke. consttag=6 e key=str_int batem com o
                            // operando do probe.
                            let e3 = ctab_g + bucket3 * 32;
                            let mut novo3 = [0u8; 32];
                            // tag=6 (string) com val=0: o probe EXIGE tag!=0
                            // (cmpl $0,0xc(%r9) em 0x35fb5ed senão vai pro
                            // caminho miss/getstr). reg[4]={0,6} -> o print
                            // itera até nil e faz deref de [0+0x18]: falha
                            // controlada que ainda assim executa/descompacta o
                            // corpo do print (dump em /tmp/print_code.bin).
                            novo3[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                            novo3[0x10..0x18].copy_from_slice(&str_int.to_le_bytes());
                            novo3[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(e3, &novo3).map_err(|er| ErroMotor::Io(format!("ctab3[{bucket3}]: {er}")))?;
                            let e3dbg = self.alvo.bytes(e3, 32).unwrap_or_default();
                            log.push(format!(
                                "resolve-G: ctab[{bucket3}] (entry3 nil-izer) -> {} ; hsh3={hsh3:#x} cl={cl:#x}",
                                hex(&e3dbg)
                            ));
                            let e3s = env_g + 3 * 16;
                            let mut s3v = [0u8; 16];
                            s3v[0..8].copy_from_slice(&str_int.to_le_bytes());
                            s3v[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(e3s, &s3v).map_err(|er| ErroMotor::Io(format!("env3: {er}")))?;
                            // slot operand: env + aux*16; o valor precisa ser a
                            // mesma string internada (comparação do fast path).
                            let slot = env_g + (aux as u64 & 0xffff) * 16;
                            let mut s16 = [0u8; 16];
                            s16[0..8].copy_from_slice(&str_int.to_le_bytes());
                            s16[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(slot, &s16).map_err(|er| ErroMotor::Io(format!("slot({aux:#x}): {er}")))?;
                            let depois = self.alvo.bytes(e, 32).unwrap_or_default();
                            let slot_dep = self.alvo.bytes(slot, 16).unwrap_or_default();
                            let g_base_dbg = self.alvo.u64_em(l + 0x18).unwrap_or(0);
                            let gc8 = self.alvo.u64_em(g_base_dbg + 0x328 + 8 * 8).unwrap_or(0);
                            let k3b0 = self.alvo.u64_em(g_base_dbg + 0x3b0).unwrap_or(0);
                            let s3b0 = self.alvo.bytes(k3b0 + 0x18, 8).unwrap_or_default();
                            let depois2 = self.alvo.bytes(e2, 32).unwrap_or_default();
                            log.push(format!(
                                "resolve-G: ctab[{idx}] {} -> {} ; ctab[{bucket}] -> {} ; slot({aux:#x})={} ; desc+5={cl:#x} mask={mask:#x} hash={hsh:#x} Gcache8={gc8:#x} key[G+0x3b0]={:?}",
                                hex(&antes),
                                hex(&depois),
                                hex(&depois2),
                                hex(&slot_dep),
                                String::from_utf8_lossy(&s3b0)
                            ));
                            let db = self.alvo.bytes(f10_g, 0x18).unwrap_or_default();
                            log.push(format!("resolve-G: desc[0..0x18]={}", hex(&db)));
                            // Dump da shape-dispatch table do worker: blocos de
                            // 72B em G+0x920+s*72 (+0x20 TValue, +0x2c guard,
                            // +0x40 trampoline do fast-CALL).
                            let g_sh_base = self.alvo.u64_em(l + 0x18).unwrap_or(0);
                            let sh = self.alvo.bytes(g_sh_base + 0x920, 0x180).unwrap_or_default();
                            log.push(format!("resolve-G: G+0x920[0..0x180]={}", hex(&sh)));
                            // dump do objeto fn e de [fn+8] (o resolver final
                            // indexa [fn+8] com a chave "print").
                            let fnb = self.alvo.bytes(reg_val, 0x60).unwrap_or_default();
                            log.push(format!("resolve-G: fn[0..0x60]={}", hex(&fnb)));
                            let p8 = self.alvo.u64_em(reg_val + 8).unwrap_or(0);
                            let o8 = self.alvo.bytes(p8, 0x40).unwrap_or_default();
                            log.push(format!("resolve-G: [fn+8]={p8:#x} obj[0..0x40]={}", hex(&o8)));
                            // O corpo REAL do print é [fn+0x18] (o dispatchador
                            // genérico em base+0xd87000 -> trampolim -> 0xc9acd3
                            // chama *([fn+0x18])). Descompactado em runtime na
                            // code pool; dumpa 2KB direto.
                            let p18 = self.alvo.u64_em(reg_val + 0x18).unwrap_or(0);
                            match self.alvo.bytes(p18, 0x800) {
                                Ok(real) => {
                                    let _ = std::fs::write("/tmp/print_real.bin", &real);
                                    log.push(format!("resolve-G: [fn+0x18]={p18:#x} -> /tmp/print_real.bin"));
                                }
                                Err(e) => log.push(format!("resolve-G: [fn+0x18]={p18:#x}: {e}")),
                            }
                            // objeto compartilhado em fn+0x10, chave em [G+0x430],
                            // Gcache[8], e contexto do array de entries ao redor de fn.
                            let p10 = self.alvo.u64_em(reg_val + 0x10).unwrap_or(0);
                            let o10 = self.alvo.bytes(p10, 0x40).unwrap_or_default();
                            log.push(format!("resolve-G: [fn+0x10]={p10:#x} obj[0..0x40]={}", hex(&o10)));
                            let g_base = self.alvo.u64_em(l + 0x18).unwrap_or(0);
                            let k430 = self.alvo.u64_em(g_base + 0x430).unwrap_or(0);
                            let s430 = self.alvo.bytes(k430, 0x20).unwrap_or_default();
                            let gc8 = self.alvo.u64_em(g_base + 0x328 + 8 * 8).unwrap_or(0);
                            let ctx = self.alvo.bytes(reg_val.wrapping_sub(0x60), 0xc0).unwrap_or_default();
                            log.push(format!(
                                "resolve-G: G={g_base:#x} [G+0x430]={k430:#x} str={:?} Gcache8={gc8:#x} fn-0x60..={}",
                                String::from_utf8_lossy(&s430[0x18..0x18 + 8.min(s430.len().saturating_sub(0x18))]),
                                hex(&ctx)
                            ));
                            // Fix table6=NULL do worker: usa a tabela _G pré-seedada
                            // no ctab[1] (val em +0x00). Também aponta [fn+8] pra
                            // ela — o resolver final indexa [fn+8] com "__type"/
                            // "print" e precisa de uma tabela de verdade.
                            for ci in 1..4u64 {
                                let ce = ctab_g + ci * 32;
                                let cv = self.alvo.u64_em(ce).unwrap_or(0);
                                let ch = self.alvo.bytes(cv, 8).unwrap_or_default();
                                let ck = self.alvo.u64_em(ce + 0x10).unwrap_or(0);
                                let cs = self.alvo.bytes(ck + 0x18, 8).unwrap_or_default();
                                log.push(format!(
                                    "resolve-G: ctab[{ci}] val={cv:#x} hdr={} key_str={:?}",
                                    hex(&ch),
                                    String::from_utf8_lossy(&cs)
                                ));
                            }
                            // Table real: 1º) entry "_G" do próprio ctab da
                            // closure (header byte0==7 = tabela Luau); 2º) fallback
                            // varrendo threads e validando o header do table.
                            fn hdr_eh_tabela(alvo: &Alvo, p: u64) -> bool {
                                matches!(alvo.bytes(p, 1), Ok(b) if b[0] == 7)
                            }
                            let mut g_tbl = 0u64;
                            for ci in 0..8u64 {
                                let ce = ctab_g + ci * 32;
                                let cv = self.alvo.u64_em(ce).unwrap_or(0);
                                let ck = self.alvo.u64_em(ce + 0x10).unwrap_or(0);
                                let cs = self.alvo.bytes(ck + 0x18, 4).unwrap_or_default();
                                if cs.starts_with(b"_G") && hdr_eh_tabela(&self.alvo, cv) {
                                    g_tbl = cv;
                                    break;
                                }
                            }
                            if g_tbl == 0 {
                                if let Ok(tasks) = std::fs::read_dir(format!("/proc/{}/task", self.alvo.pid)) {
                                for ent in tasks.flatten() {
                                    let tid: i32 = match ent.file_name().to_string_lossy().parse() {
                                        Ok(v) => v,
                                        Err(_) => continue,
                                    };
                                    let Some(r) = regs_completos(tid) else { continue };
                                    let lt = r[14];
                                    if lt < 0x1000 {
                                        continue;
                                    }
                                    let gt = self.alvo.u64_em(lt + 0x18).unwrap_or(0);
                                    if gt == 0 || gt == g_base {
                                        continue;
                                    }
                                    let t6 = self.alvo.u64_em(gt + 0x348).unwrap_or(0);
                                    if t6 != 0 && self.alvo.dentro_do_processo(t6) && hdr_eh_tabela(&self.alvo, t6) {
                                        g_tbl = t6;
                                        break;
                                    }
                                }
                                }
                            }
                            if g_tbl != 0 && g_base != 0 {
                                self.alvo
                                    .escrever(g_base + 0x348, &g_tbl.to_le_bytes())
                                    .map_err(|er| ErroMotor::Io(format!("table6: {er}")))?;
                                self.alvo
                                    .escrever(reg_val + 8, &g_tbl.to_le_bytes())
                                    .map_err(|er| ErroMotor::Io(format!("fn+8: {er}")))?;
                                log.push(format!("resolve-G: table6/[fn+8] <- {g_tbl:#x}"));
                            } else {
                                log.push("resolve-G: nenhum table6 de worker encontrado".into());
                            }
                            // Direct-call nativo: 0x3607027 empilha frame
                            // {fn,8}/{self,7}/{arg,6} em [L+0x20] e chama
                            // luaD_call — é o que o cliente faz pós-resolução
                            // de global. Esquiva o CALL do VM (que exige a
                            // shape-table G+0x920, vazia neste worker).
                            let top_stk = self.alvo.u64_em(l + 0x20).unwrap_or(0);
                            if msg_str != 0 {
                                // O probe tag-7 do CALL compara a chave da entry
                                // do ctab com slot[B] (= msg): já reescrita acima.
                            }
                            if std::env::var("LUARIA_DIRECT_OUT").is_ok() && top_stk != 0 && msg_str != 0 {
                                let b_entry = top_stk + 0x40;
                                let b_self = top_stk + 0x50;
                                let b_slot = top_stk + 0x60;
                                let mut e16 = [0u8; 16];
                                e16[0..8].copy_from_slice(&reg_val.to_le_bytes());
                                e16[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                                self.alvo.escrever(b_entry, &e16).map_err(|er| ErroMotor::Io(format!("b_entry: {er}")))?;
                                let mut e16 = [0u8; 16];
                                e16[0..8].copy_from_slice(&f10_g.to_le_bytes());
                                e16[0xc..0x10].copy_from_slice(&7u32.to_le_bytes());
                                self.alvo.escrever(b_self, &e16).map_err(|er| ErroMotor::Io(format!("b_self: {er}")))?;
                                let mut e16 = [0u8; 16];
                                e16[0..8].copy_from_slice(&msg_str.to_le_bytes());
                                e16[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                                self.alvo.escrever(b_slot, &e16).map_err(|er| ErroMotor::Io(format!("b_slot: {er}")))?;
                                match sessao.chamar(
                                    &self.alvo,
                                    self.alvo.base + 0x3607027,
                                    [l, top_stk + 0x30, b_entry, b_self, b_slot, 0],
                                    trap,
                                    0,
                                ) {
                                    Ok(v) => {
                                        log.push(format!("resolve-G: direct-call 0x3607027 ret={v:#x}"));
                                        self.direct_call_ok.set(true);
                                        // A chamada direta pode ter populado a
                                        // shape-table do worker nativamente.
                                        let sh2 = self.alvo.bytes(g_base + 0x920, 0x180).unwrap_or_default();
                                        log.push(format!("resolve-G: G+0x920 pos-direct={}", hex(&sh2)));
                                    }
                                    Err(er) => log.push(format!("resolve-G: direct-call falhou: {er}")),
                                }
                            } else {
                                log.push(format!("resolve-G: direct-call sem top/msg (top={top_stk:#x} msg={msg_str:#x})"));
                            }
                            // Matriz de variantes do print (LUARIA_PMX=1): muta
                            // a PRÓPRIA msg_str in-place (objeto heap -> GC-safe;
                            // clones no stub paginavam fault no finalize), faz um
                            // direct-call por variante e restaura o header. As
                            // linhas saem em ordem => a posição identifica a
                            // variante. arg1={msg,6} via r8=top+0x70; arg2
                            // (top+0x60)=nil pra o print parar após arg1.
                            if std::env::var("LUARIA_PMX").is_ok() && top_stk != 0 && msg_str != 0 {
                                let mut src0 = self.alvo.bytes(msg_str, 0x40).unwrap_or_default();
                                src0.resize(0x40, 0);
                                let mut shdr = self.alvo.bytes(str_int, 0x40).unwrap_or_default();
                                shdr.resize(0x40, 0);
                                log.push(format!("PMX msg[0..0x40]={}", hex(&src0)));
                                log.push(format!("PMX str_int[0..0x40]={}", hex(&shdr)));
                                // Matriz 9: mapeia slot->campo da linha do
                                // print. mc = msg mutada in-place com header
                                // internada (byte1=4, ff ff ff ff, bytes8-0xf
                                // zeroados ou garbage original). Marcador
                                // "V9A".."V9H". arg2 em top+0x30.
                                let obj398 = self.alvo.u64_em(g_base + 0x398).unwrap_or(0);
                                let mut h398 = self.alvo.bytes(obj398, 0x40).unwrap_or_default();
                                h398.resize(0x40, 0);
                                log.push(format!("PMX obj398={obj398:#x} [0..0x40]={}", hex(&h398)));
                                let bk_v = freio.stub + 0xb00;
                                // (sp, st, ap, at, p2, t2, byte1, zero8)
                                let variants: [(u64, u32, u64, u32, u64, u32, u8, u8); 8] = [
                                    (msg_str, 6, 0, 6, 0, 0, 4, 1),        // A chars + {0,6}
                                    (msg_str, 6, 0, 0, 0, 0, 4, 1),        // B chars + nil
                                    (msg_str, 6, str_int, 6, 0, 0, 4, 1),  // C chars + "print"
                                    (msg_str, 6, 0, 6, 0, 0, 1, 0),        // D table-style + garbage8
                                    (msg_str, 6, msg_str, 6, 0, 0, 4, 1),  // E mesmo obj nos 2 campos
                                    (0, 6, msg_str, 6, 0, 0, 4, 1),        // F vazio + chars
                                    (str_int, 6, msg_str, 6, 0, 0, 4, 1),  // G "print" + chars
                                    (msg_str, 6, 0, 6, msg_str, 6, 4, 1),  // H chars + {0,6} + arg2=chars
                                ];
                                for (i, (sp, st, ap, at, p2, t2, b1, z8)) in variants.iter().enumerate() {
                                    let mut mc = src0.clone();
                                    mc[0] = 6;
                                    mc[1] = *b1;
                                    mc[2] = 0x19;
                                    mc[3] = 0;
                                    mc[4] = 0xff;
                                    mc[5] = 0xff;
                                    mc[6] = 0xff;
                                    mc[7] = 0xff;
                                    if *z8 == 1 {
                                        mc[8..0x10].copy_from_slice(&[0u8; 8]);
                                    }
                                    mc[0x10..0x18].copy_from_slice(&bk_v.to_le_bytes());
                                    // marcador "V9<i>" nos chars
                                    mc[0x18] = b'V';
                                    mc[0x19] = b'9';
                                    mc[0x1a] = b'A' + i as u8;
                                    self.alvo.escrever(msg_str, &mc).ok();
                                    // slots fonte do frame: entry@+0x40, self@+0x50,
                                    // arg1@+0x60; arg2 em top+0x30 (frame base
                                    // = [L+0x20] = top_stk, reset a cada volta).
                                    let mut e16 = [0u8; 16];
                                    e16[0..8].copy_from_slice(&reg_val.to_le_bytes());
                                    e16[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                                    self.alvo.escrever(top_stk + 0x40, &e16).ok();
                                    let mut e16 = [0u8; 16];
                                    e16[0..8].copy_from_slice(&sp.to_le_bytes());
                                    e16[0xc..0x10].copy_from_slice(&st.to_le_bytes());
                                    self.alvo.escrever(top_stk + 0x50, &e16).ok();
                                    let mut e16 = [0u8; 16];
                                    e16[0..8].copy_from_slice(&ap.to_le_bytes());
                                    e16[0xc..0x10].copy_from_slice(&at.to_le_bytes());
                                    self.alvo.escrever(top_stk + 0x60, &e16).ok();
                                    let mut e16 = [0u8; 16];
                                    e16[0..8].copy_from_slice(&p2.to_le_bytes());
                                    e16[0xc..0x10].copy_from_slice(&t2.to_le_bytes());
                                    self.alvo.escrever(top_stk + 0x30, &e16).ok();
                                    self.alvo.escrever(l + 0x20, &top_stk.to_le_bytes()).ok();
                                    match sessao.chamar(
                                        &self.alvo,
                                        self.alvo.base + 0x3607027,
                                        [l, top_stk + 0x30, top_stk + 0x40, top_stk + 0x50, top_stk + 0x60, 0],
                                        trap,
                                        0,
                                    ) {
                                        Ok(v) => log.push(format!("PMX V9{} ret={v:#x}", b'A' + i as u8)),
                                        Err(er) => log.push(format!("PMX V9{} falhou: {er}", b'A' + i as u8)),
                                    }
                                }
                                // Restaura msg exata (o probe do VM e o clone
                                // dependem disso) e repõe o top.
                                self.alvo.escrever(msg_str, &src0).ok();
                                self.alvo.escrever(l + 0x20, &top_stk.to_le_bytes()).ok();
                            }
                            // Cadeia do CALL tag-8 no VM: Gcache[8] = tabela
                            // fake com buckets encadeados: probe com [G+0x3b0]
                            // bate no b0 (+0xc==0 -> miss limpo 35fb7b6 -> al|=8
                            // -> test $1 -> resolver); name lookup (0x271ac2b,
                            // tag 8 -> Gcache[8]) faz getstr com [G+0x398]: b0
                            // chave != -> chain (0x16>>4=1) -> b1 {print_fn,8}
                            // -> resolver 26c47c7 -> tail 0x3607027 (frame +
                            // luaD_call) => print roda dentro do CALL do VM.
                            // Layout na página do stub: OFF_ARGS=0x800 (args do
                            // trampoline do hook) e OFF_SRC=0x900 (bytes fonte)
                            // são escritos pelo hook durante a execução — tudo
                            // acima de 0x920 é livre até o fim da página.
                            let k3b0 = self.alvo.u64_em(g_base + 0x3b0).unwrap_or(0);
                            let k398 = self.alvo.u64_em(g_base + 0x398).unwrap_or(0);
                            let ft = freio.stub + 0xa00;
                            let bk = freio.stub + 0xb00;
                            let mut f = [0u8; 0x20];
                            f[3] = 1;
                            f[5] = 0;
                            f[0x10..0x18].copy_from_slice(&bk.to_le_bytes());
                            self.alvo.escrever(ft, &f).map_err(|er| ErroMotor::Io(format!("fake_tbl: {er}")))?;
                            let mut b0 = [0u8; 32];
                            b0[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            b0[0xc..0x10].copy_from_slice(&0u32.to_le_bytes());
                            b0[0x10..0x18].copy_from_slice(&k3b0.to_le_bytes());
                            b0[0x1c..0x20].copy_from_slice(&0x16u32.to_le_bytes());
                            self.alvo.escrever(bk, &b0).map_err(|er| ErroMotor::Io(format!("b0: {er}")))?;
                            let mut b1 = [0u8; 32];
                            b1[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            b1[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                            b1[0x10..0x18].copy_from_slice(&k398.to_le_bytes());
                            b1[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(bk + 32, &b1).map_err(|er| ErroMotor::Io(format!("b1: {er}")))?;
                            self.alvo
                                .escrever(g_base + 0x368, &ft.to_le_bytes())
                                .map_err(|er| ErroMotor::Io(format!("Gcache8: {er}")))?;
                            // env[2] = arg do frame do invoke (CALL#2 word1=2).
                            // O print precisa receber a MSG string exata (UNC
                            // compara stdout), mas a maquina de resume depois
                            // do C-call retornar (2732667 -> 26c4300(L,-2)) le
                            // TValue@(top-0x20) = slot de arg do frame e chama
                            // 26c3c3a: tag-6 => getstr(val@slot, leftover), que
                            // trata o objeto como tabela: [obj+5]=mask byte,
                            // [obj+0x10]=buckets ptr. Com a msg real no slot,
                            // [msg+5]=0xff -> cl=31 -> mask 0x7fffffff ->
                            // bucket ~2^36 -> fault em [bucket+0x1c]. Solução:
                            // clone da msg no stub (0xa40) com byte5=0 (mask 0
                            // -> bucket sempre 0 -> bk: b0/b1 respondem miss
                            // com pointer valido) e +0x10=bk; header/chars
                            // inline intactos para o print outputar a string
                            // exata.
                            // Clone da msg com header EXATO (bytes4..7 = ff ff
                            // ff ff: o print so renderiza como string com esse
                            // marcador; byte5=0 caía em "table: 0x..."). O
                            // getstr do resume lê [clone+5]=0xff -> cl=31 ->
                            // mask 0x7fffffff -> bucket = hash(leftover)&mask.
                            // Reescrevemos o hash da msg pra 0x40: bucket=0x40
                            // -> entry em bk+0x40*32 = bk+0x800, onde gravamos
                            // um array de buckets duplicado. O probe do CALL#1
                            // (env[1]=msg) também deriva o bucket desse mesmo
                            // campo, então a colocação do motor (hsh=0x40) fica
                            // consistente. Chars completos: copia 0x40 bytes.
                            let e_arg = env_g + 2 * 16;
                            let mslot = freio.stub + 0xa40;
                            self.alvo
                                .escrever(msg_str + 0x10, &0x40u64.to_le_bytes())
                                .map_err(|er| ErroMotor::Io(format!("msg-hash: {er}")))?;
                            let mut cl_src = self.alvo.bytes(msg_str, 0x40).unwrap_or_default();
                            cl_src.resize(0x40, 0);
                            // Header estilo internada (str_int "print" renderiza
                            // chars puros): 06 01 len 00 ff ff 00 80; byte2=len
                            // da msg (dump para no tamanho certo).
                            let mlen = cl_src[0x18..]
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(0x19)
                                .min(0xff);
                            let mut mc = cl_src.clone();
                            // Header EXATO da internada str_int ("print" ->
                            // chars puros): 06 04 len 00 ff ff ff ff, bytes
                            // 8-0xf zeroados (field1 "userdata: 0x<g>" vinha
                            // do garbage em [obj+8]).
                            mc[0] = 6;
                            mc[1] = 4;
                            mc[2] = mlen as u8;
                            mc[3] = 0;
                            mc[4] = 0xff;
                            mc[5] = 0xff;
                            mc[6] = 0xff;
                            mc[7] = 0xff;
                            mc[8..0x10].copy_from_slice(&[0u8; 8]);
                            mc[0x10..0x18].copy_from_slice(&bk.to_le_bytes());
                            self.alvo.escrever(mslot, &mc).map_err(|er| ErroMotor::Io(format!("msgclone: {er}")))?;
                            // env[2] = clone da msg: o operand slot do CALL#3
                            // (word1=2) vira self E arg1 do frame do invoke
                            // (r12=r15=&env[aux] => *rcx==*r8). Header estilo
                            // internada (byte1=4, bytes4-7=ff ff ff ff,
                            // bytes8-0xf=0): str_int renderiza chars puros.
                            // env[2] = nil: arg1 do frame = {0,0} => matriz 9
                            // variante B: linha = chars puros do self SEM TAB
                            // nem prefixo ("V9B_EXEC_OK marker=luaria" exato).
                            let mut s2 = [0u8; 16];
                            self.alvo.escrever(e_arg, &s2).map_err(|er| ErroMotor::Io(format!("env2: {er}")))?;
                            // Array de buckets duplicado em bk+0x800: o getstr
                            // do resume (bucket 0x40) cai aqui e responde miss
                            // limpo via b0'/b1' igual ao bk original.
                            let dup = bk + 0x800;
                            let mut d0 = [0u8; 32];
                            d0[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            d0[0xc..0x10].copy_from_slice(&0u32.to_le_bytes());
                            d0[0x10..0x18].copy_from_slice(&k3b0.to_le_bytes());
                            d0[0x1c..0x20].copy_from_slice(&0x16u32.to_le_bytes());
                            self.alvo.escrever(dup, &d0).map_err(|er| ErroMotor::Io(format!("dup0: {er}")))?;
                            let mut d1 = [0u8; 32];
                            d1[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            d1[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                            d1[0x10..0x18].copy_from_slice(&k398.to_le_bytes());
                            d1[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(dup + 32, &d1).map_err(|er| ErroMotor::Io(format!("dup1: {er}")))?;
                            log.push(format!(
                                "resolve-G: Gcache[8]={ft:#x} buckets={bk:#x} k3b0={k3b0:#x} k398={k398:#x}"
                            ));
                            // Cadeia tag-9 do CALL#2: [fn+8] = objeto fake
                            // com +3=0x09 (bit0|bit3: pula o getstr(k3b0) e
                            // desce direto ao resolver em 35fb8de), +5=0
                            // (mask=0 => bucket sempre 0) e array de buckets
                            // com a entrada {fn, 8, k398, 6} que o name
                            // lookup (0x271ac2b, caso tag 9 -> [fn+8]) acha;
                            // o resolver converte hit tag==8 em tail-call
                            // 0x3607027 (frame + luaD_call) => o global roda
                            // dentro do VM, uma vez por site (ao voltar do
                            // resolver r11 = word+16, avanço natural).
                            // Página do stub termina em 0xB00: ft2 em 0x8A0
                            // (depois do bk 0x900..0x940? não — bk acaba em
                            // 0x940, logo 0x8A0 colide... usa 0x950/0x9a0).
                            let ft2 = freio.stub + 0x950;
                            let arr8 = freio.stub + 0x9a0;
                            let mut f2 = [0u8; 0x20];
                            f2[3] = 0x09;
                            f2[5] = 0;
                            f2[0x10..0x18].copy_from_slice(&arr8.to_le_bytes());
                            self.alvo.escrever(ft2, &f2).map_err(|er| ErroMotor::Io(format!("ft2: {er}")))?;
                            let mut a0 = [0u8; 32];
                            a0[0..8].copy_from_slice(&reg_val.to_le_bytes());
                            a0[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                            a0[0x10..0x18].copy_from_slice(&k398.to_le_bytes());
                            a0[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(arr8, &a0).map_err(|er| ErroMotor::Io(format!("arr8: {er}")))?;
                            self.alvo
                                .escrever(reg_val + 8, &ft2.to_le_bytes())
                                .map_err(|er| ErroMotor::Io(format!("fn+8->ft2: {er}")))?;
                            log.push(format!("resolve-G: ft2={ft2:#x} arr8={arr8:#x} [fn+8]<-ft2"));
                            // Matriz 9-B no VM: reg[1]={mslot,6} (self = chars
                            // puros), CALL#3 cai em Gcache[6]=ft2 -> [ft2]=0 ->
                            // resolver direto; name lookup tag-6 default ->
                            // getstr(ft2, k398) -> b1 {fn,8} -> invoke com
                            // self=*reg[1]={mslot,6}, arg1=*env[2]=nil => linha
                            // exata sem prefixo/TAB.
                            let mut novo2c = [0u8; 32];
                            novo2c[0..8].copy_from_slice(&mslot.to_le_bytes());
                            novo2c[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                            novo2c[0x10..0x18].copy_from_slice(&key2.to_le_bytes());
                            novo2c[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                            self.alvo.escrever(e2, &novo2c).map_err(|er| ErroMotor::Io(format!("ctab2c[{bucket}]: {er}")))?;
                            self.alvo
                                .escrever(g_base + 0x358, &ft2.to_le_bytes())
                                .map_err(|er| ErroMotor::Io(format!("Gcache6: {er}")))?;
                        }
                        // Pré-marca os três word0 do CALL expandido com 0xba
                        // (o marcador que o fast-CALL escreve em runtime ao
                        // cair no slow path): todas as tentativas despacham
                        // idêntico pelo slow CALL, sem reescrita in-place.
                        if nome == "CALL" {
                            for k in [0usize, 8, 16] {
                                if i + k < code_g.len() {
                                    self.alvo.escrever(ce_g + i as u64 + k as u64, &[0xba]).ok();
                                }
                            }
                        }
                        let w = 1 + crate::opcodes::palavras_aux(nome);
                        i += if nome == "CALL" { 4 * (w + 3) } else { 4 * w };
                    }
                }
            }
        }
        // Onde o undump pôs o código decodificado? Relê src_addr (decodificação
        // in-place?) e varre as faixas anônimas graváveis atrás da assinatura
        // remapeada; cada hit sai com 32 bytes de contexto.
        let rem = self.chunk_remapeado.borrow().clone();
        if let Some((p0, ce0)) = {
            let p = self.alvo.u64_em(cl + 0x18).ok();
            let ce = p.and_then(|p| self.alvo.u64_em(p + 0x28).ok());
            ce.map(|ce| (p.unwrap_or(0), ce))
        } {
            if let Ok(b) = self.alvo.bytes(p0, 0xd8) {
                log.push(format!("proto F+0x18={p0:#x} [0..0xd8]={}", hex(&b)));
            }
            // LUARIA_DUMP_CE amplia o dump do CE para cobrir sondas longas
            // (603 instrucoes = 0x96C bytes precisam de folga).
            let dump_ce: usize = std::env::var("LUARIA_DUMP_CE")
                .ok()
                .and_then(|v| usize::from_str_radix(&v, 16).ok())
                .unwrap_or(0x440);
            if let Ok(b) = self.alvo.bytes(ce0.wrapping_sub(0x40), dump_ce) {
                log.push(format!("codeentry={ce0:#x} [-0x40..+{dump_ce:#x}]={}", hex(&b)));
            }
            // Onde vive o stream gerado? Procura a sequência de CE nas faixas.
            if let Ok(seq) = self.alvo.bytes(ce0, 16) {
                let mut found = Vec::new();
                for (ini, fim) in faixas_scan.iter() {
                    let len = (fim - ini).min(32 * 1024 * 1024) as usize;
                    let mut buf = vec![0u8; len];
                    if self.alvo.ler(*ini, &mut buf).is_err() {
                        continue;
                    }
                    for pos in crate::scan::find_all(&buf, &seq) {
                        found.push(ini + pos as u64);
                        if found.len() >= 4 {
                            break;
                        }
                    }
                    if found.len() >= 4 {
                        break;
                    }
                }
                log.push(format!("seq CE {} hits: {:?}", hex(&seq), found.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>()));
            }
        }
        if rem.len() >= 12 {
            if let Ok(b) = self.alvo.bytes(src_addr, 24) {
                log.push(format!("stub+{src_addr:#x} after load: {}", hex(&b)));
            }
            let sig: Vec<u8> = crate::opcodes::code_section(&rem, 0)
                .map(|c| c[..c.len().min(12)].to_vec())
                .unwrap_or_else(|| rem[..12].to_vec());
            let mut hits: Vec<(u64, Vec<u8>)> = Vec::new();
            for (ini, fim) in faixas_scan.clone() {
                let len = (fim - ini).min(32 * 1024 * 1024) as usize;
                let mut buf = vec![0u8; len];
                if self.alvo.ler(ini, &mut buf).is_err() {
                    continue;
                }
                for pos in crate::scan::find_all(&buf, &sig) {
                    let at = ini + pos as u64;
                    let ctx = self.alvo.bytes(at, 32).unwrap_or_default();
                    hits.push((at, ctx));
                    if hits.len() >= 6 {
                        break;
                    }
                }
                if hits.len() >= 6 {
                    break;
                }
            }
            log.push(format!("sig {} hits={}", hex(&sig), hits.len()));
            for (at, ctx) in &hits {
                log.push(format!("  hit {at:#x}: {}", hex(ctx)));
            }
        }
        // Ground truth: protos vivos de scripts do jogo/menu. Varre palavras
        // anônimas que apontam para P com [P+0x28]=CE legível cujo primeiro byte
        // é slot preenchido da tabela de despacho e [P+0x20]=env != 0.
        {
            let mut filled = [false; 256];
            for i in 0..256usize {
                if self.alvo.u64_em(self.alvo.base + TAB_DESPACHO + i as u64 * 8).unwrap_or(0) != 0 {
                    filled[i] = true;
                }
            }
            let ranges: Vec<(u64, u64)> = faixas_scan.clone();
            let mut sorted: Vec<(u64, u64)> = ranges.clone();
            sorted.sort();
            let mut vivos: Vec<(u64, u64, u64)> = Vec::new(); // (word_at, P, CE)
            'outer: for (ini, fim) in ranges {
                let len = (fim - ini).min(32 * 1024 * 1024) as usize;
                let mut buf = vec![0u8; len];
                if self.alvo.ler(ini, &mut buf).is_err() {
                    continue;
                }
                for i in (0..len - 8).step_by(8) {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    if w < 0x10_000_000 {
                        continue;
                    }
                    // w precisa cair em alguma faixa rw (busca binária por ini)
                    let in_range = match sorted.binary_search_by(|&(a, _)| a.cmp(&w)) {
                        Ok(idx) => w < sorted[idx].1,
                        Err(0) => false,
                        Err(idx) => w < sorted[idx - 1].1,
                    };
                    if !in_range {
                        continue;
                    }
                    let ce = match self.alvo.u64_em(w + 0x28) {
                        Ok(c) => c,
                        Err(_) => continue,
                    };
                    if ce == 0 || !self.alvo.dentro_do_processo(ce) {
                        continue;
                    }
                    let b0 = self.alvo.bytes(ce, 1).map(|b| b[0]).unwrap_or(0xff);
                    if !filled[b0 as usize] {
                        continue;
                    }
                    let env = self.alvo.u64_em(w + 0x20).unwrap_or(0);
                    if env == 0 {
                        continue;
                    }
                    vivos.push((ini + i as u64, w, ce));
                    if vivos.len() >= 5 {
                        break 'outer;
                    }
                }
            }
            log.push(format!("protos vivos com env: {}", vivos.len()));
            for (at, p, ce) in &vivos {
                let pb = self.alvo.bytes(*p, 0x40).unwrap_or_default();
                let cb = self.alvo.bytes(*ce, 0x100).unwrap_or_default();
                log.push(format!(
                    "  vivo word={at:#x} P={p:#x} CE={ce:#x} env={:#x} proto[0..0x40]={} code[0..0x40]={}",
                    self.alvo.u64_em(p + 0x20).unwrap_or(0),
                    hex(&pb),
                    hex(&cb),
                ));
            }
        }
        // Ground truth 2: a cadeia de CallInfo na pilha do L — frames velhos de
        // scripts reais (menu/jogo) que já passaram por este mesmo estado.
        if let Ok(ci_arr) = self.alvo.u64_em(l + 8) {
            let mut shown = 0;
            for k in -96i64..96i64 {
                let ci = ci_arr.wrapping_add(k as u64 * 0x30);
                let p = match self.alvo.u64_em(ci + 0x10) {
                    Ok(v) if v != 0 && self.alvo.dentro_do_processo(v) => v,
                    _ => continue,
                };
                let ce = match self.alvo.u64_em(p + 0x28) {
                    Ok(v) if v != 0 && self.alvo.dentro_do_processo(v) => v,
                    _ => continue,
                };
                let b0 = self.alvo.bytes(ce, 1).map(|b| b[0]).unwrap_or(0xff);
                let env = self.alvo.u64_em(p + 0x20).unwrap_or(0);
                let pb = self.alvo.bytes(p, 0x40).unwrap_or_default();
                let cb = self.alvo.bytes(ce, 0x30).unwrap_or_default();
                log.push(format!(
                    "  ci[{k:+}]={ci:#x} P={p:#x} CE={ce:#x} b0={b0} env={env:#x} P+6={} proto[0..0x40]={} code={}",
                    pb.get(6).copied().unwrap_or(0xff),
                    hex(&pb),
                    hex(&cb),
                ));
                shown += 1;
                if shown >= 8 {
                    break;
                }
            }
        }
        let b3 = self.alvo.bytes(cl + 3, 1).map(|b| b[0]).unwrap_or(0xff);
        if b3 != 0 {
            self.alvo
                .escrever(cl + 3, &[0u8])
                .map_err(|e| ErroMotor::Io(e.to_string()))?;
            log.push("closure [F+3] normalizado -> 0 (caminho Lua no precall)".into());
        }
        // Valida a cadeia completa: para cada candidato a Proto em [F+off],
        // exige codeentry=[P+0x28] dentro do processo e primeiro byte plausível
        // como opcode da tabela 0x6e8cbc0 (< 93 handlers conhecidos).
        let mut proto = 0u64;
        for off in [0x18u64, 0x10, 0x08, 0x20] {
            let p = self.alvo.u64_em(cl + off).unwrap_or(0);
            // Legitimidade por LEITURA REAL, não por `dentro_do_processo`: as
            // faixas são um snapshot de /proc/maps feito no attach e a arena de
            // staging do rich-mode nasce de um mmap DURANTE o run — invisible
            // pro snapshot (causa raiz do cand de 2026-12-18: o proto certo foi
            // pulado porque sua arena não estava no snapshot).
            if p < 0x10_000 {
                continue;
            }
            // Lê os 0x30 de uma vez (leitura all-or-nothing): garante que o
            // pb[0x20..0x28] da linha de log abaixo existe — o gate de 8 bytes
            // anterior abria panic com candidato legível só em parte (F8).
            let Ok(pb) = self.alvo.bytes(p, 0x30) else {
                continue;
            };
            let ce = self.alvo.u64_em(p + 0x28).unwrap_or(0);
            let cb = if ce >= 0x10_000 {
                self.alvo.bytes(ce, 16).unwrap_or_default()
            } else {
                Vec::new()
            };
            // O primeiro byte do CE deve ser um opcode com handler preenchido na
            // tabela VM2 (0x6e8c3c0). O antigo "< 93" rejeitava o PREPVARARGS
            // (slot 147) e fazia o loop escolher um proto lixo de [F+0x10].
            // + env legível: um Proto de verdade tem [P+0x20] apontando p/ env
            // mapeado; o vizinho-lixo do heap tinha P+0x20=0x2800003fe8 (header
            // de GC, não ponteiro) e PASSAVA só pelo handler do byte 0x90 (NOP).
            let env_p = self.alvo.u64_em(p + 0x20).unwrap_or(0);
            let ok = ce >= 0x10_000
                && !cb.is_empty()
                && env_p >= 0x10_000
                && self.alvo.bytes(env_p, 8).is_ok()
                && cb.first().map(|&b| {
                    self.alvo
                        .u64_em(self.alvo.base + TAB_DESPACHO + b as u64 * 8)
                        .map(|h| h != 0)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            log.push(format!(
                "cand F+{off:#x}={p:#x} (base{:+#x}) codeentry={ce:#x} P+6={} P+7={} P+0x20={:#x} P+0x68={:#x} P+0x70={:#x} code[0..16]={} ok={}",
                p.wrapping_sub(self.alvo.base) as i64,
                pb.get(6).copied().unwrap_or(0xff),
                pb.get(7).copied().unwrap_or(0xff),
                u64::from_le_bytes(pb[0x20..0x28].try_into().unwrap()),
                self.alvo.u64_em(p + 0x68).unwrap_or(0),
                self.alvo.u64_em(p + 0x70).unwrap_or(0),
                hex(&cb),
                ok,
            ));
            if ok && proto == 0 {
                proto = p;
            }
        }
        let actual = self.alvo.u64_em(cl + 0x18).unwrap_or(0);
        let a_env = if actual >= 0x10_000 { self.alvo.u64_em(actual + 0x20).unwrap_or(0) } else { 0 };
        let a_ce = if actual >= 0x10_000 { self.alvo.u64_em(actual + 0x28).unwrap_or(0) } else { 0 };
        let actual_valido = actual >= 0x10_000
            && a_env >= 0x10_000
            && self.alvo.bytes(a_env, 8).is_ok()
            && a_ce >= 0x10_000
            && self.alvo.bytes(a_ce, 4).is_ok();
        if proto == 0 && !actual_valido {
            // No-run GARANTIDO: a closure não tem Proto válido E não há candidato
            // pra consertar. Antes disto (crítica round-2, item 3) o motor só
            // logava e SEGUIA — o luaD_call voltava após 1 dispatch de bytes
            // lixo e `[exec] ok` mentia de novo (a classe do incidente
            // 2026-12-18). Falhar limpo aqui fecha essa classe no exit-status.
            return Err(ErroMotor::Io(format!(
                "closure {cl:#x} sem Proto válido ([+0x18]={actual:#x}, nenhum candidato)"
            )));
        }
        if proto != 0 && actual != proto {
            // NUNCA trocar um Proto cuja própria cadeia é legível (env +
            // codeentry mapeados). Medido 2026-12-18: esta escrita trocou o
            // proto staged (certo) por um objeto-lixo do heap; o VM leu
            // memória crua (começando em NOP 0x90) como bytecode — chunk
            // nunca executou, 1 dispatch de lixo, `[exec] ok` mentiroso.
            if actual_valido {
                    // Observabilidade (crítica F3): se o `actual` mantido NÃO
                    // casa ce_exp, é proto válido de OUTRO chunk — o run vai
                    // acontecer sobre o closure errado. Warn now, error depois
                    // de A/B ao vivo.
                    let a_ce0 = if a_ce >= 0x10_000 { self.alvo.bytes(a_ce, 4).unwrap_or_default() } else { Vec::new() };
                    let aviso = if ce_exp.is_empty() || a_ce0.as_slice() == ce_exp.as_slice() {
                        String::new()
                    } else {
                        format!(
                            " ATENÇÃO: ce[0..4]={} ≠ ce_exp {} — closure pode ser de OUTRO chunk",
                            hex(&a_ce0),
                            hex(&ce_exp)
                        )
                    };
                    log.push(format!(
                        "[F+0x18] mantido {actual:#x} (cadeia env/ce legível; cand {proto:#x} descartado){aviso}"
                    ));
                } else {
                    // Autoria, não só legibilidade: o proto candidato só pode
                    // substituir um quebrado se seu codeentry casar byte-a-byte
                    // com ce_exp (primeira word executável do NOSSO chunk via
                    // por_enum). Legibilidade sozinha deixou o incidente de
                    // 2026-12-18 instalar um objeto-lixo da heap.
                    let ce_cand = self.alvo.u64_em(proto + 0x28).unwrap_or(0);
                    let cb_cand = if ce_cand >= 0x10_000 {
                        self.alvo.bytes(ce_cand, 4).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    if ce_exp.is_empty() || cb_cand.as_slice() != ce_exp.as_slice() {
                        log.push(format!(
                            "[F+0x18] cand {proto:#x} REJEITADO (codeentry {} ≠ ce_exp {}); mantido {actual:#x}",
                            hex(&cb_cand),
                            hex(&ce_exp)
                        ));
                    } else {
                        self.alvo
                            .escrever(cl + 0x18, &proto.to_le_bytes())
                            .map_err(|e| ErroMotor::Io(e.to_string()))?;
                        log.push(format!("[F+0x18] {actual:#x} -> proto {proto:#x} (casa ce_exp)"));
                    }
                }
        } else if proto == 0 {
            log.push("nenhum candidato a Proto válido na closure (corrente atual mantida)".into());
        }
        // O precall (caminho Lua) anda numa cadeia de envs via [env+0xC0] quando
        // o global +0x7392320 != 0. Em L de burst o env é meio-inicializado e a
        // cadeia quebra (SIGSEGV em 0x271af71). Desliga o global: o precall
        // segue directo para 0x271ae3e e devolve 0 (PCRLUA).
        let flag_env = self.alvo.base + 0x7392320;
        if self.alvo.u32_em(flag_env).unwrap_or(0) != 0 {
            self.salvaguarda(flag_env, 8);
            self.alvo
                .escrever(flag_env, &0u32.to_le_bytes())
                .map_err(|e| ErroMotor::Io(e.to_string()))?;
            log.push("global +0x7392320 zerado (cadeia de env desligada no precall)".into());
        }
        // O trampoline FN_EXECUTAR (0x271e810) escolhe o interpretador por
        // [L+6]: ==0 -> VM1 (0x3600755, tabela esparsa em 0x6e8cbc0, maioria
        // dos handlers NULL); !=0 -> VM2 (0x35fa0a5, tabela cheia em 0x6e8c3c0,
        // a que o jogo usa nos scripts). O L de burst vem com [L+6]=0 e cai na
        // VM1 -> despacho para handler nulo (rip=0). Liga o seletor.
        let b6 = self.alvo.bytes(l + 6, 1).map(|b| b[0]).unwrap_or(0xff);
        if b6 == 0 {
            self.alvo
                .escrever(l + 6, &[1u8])
                .map_err(|e| ErroMotor::Io(e.to_string()))?;
            log.push("[L+6] 0 -> 1 (VM2 0x35fa0a5 em vez da VM1 esparsa)".into());
        }
        Ok((f, self.assinatura.borrow().clone()))
    }

    /// Runtime sintético completo para chunks multi-global (rich): constrói no
    /// stub Proto + env (consts) + desc + ctab + código executável (bytes
    /// por_enum) e uma closure manual que os aponta. O VM executa o chunk de
    /// verdade: GETGLOBAL acerta o fast-hit do ctab (key == objeto da string
    /// do env, val = função real resolvida do registry do jogo) e o CALL
    /// despacha pelo tag 8 da função real (builtin roda nativo; filho Lua
    /// reentra no próprio proto do stub).
    ///
    /// Fatos do VM (lvmexecute.cpp + medições 3222):
    ///   GETGLOBAL: slot = C(byte3 do word0) & nodemask8(desc+6); hit quando
    ///     ctab[slot].key(tag6) == env[aux](tag6) e val != nil -> R[A] = val.
    ///     O compilador grava C = hash(nome)&0xff; reescrevemos byte3 com um
    ///     idx único por sítio (shape=0xff) e não há colisão.
    ///   CALL: nparams=B-1, nresults=C-1; tag 8 -> ccl->c.f nativo; isC=0 ->
    ///     reentrada com pc=proto.codeentry, k=proto.env, base=L->base.
    ///   DUPCLOSURE: kcl->env == cl->env -> reusa o template (desc compartilhado).
    ///   NEWCLOSURE: pv = proto.p[D] (array de Proto* em Proto+0x60).
    ///
    /// Layout no stub (5 páginas = 0x5000; código do hook < 0x100, OFF_* <= 0xB00):
    /// strings (0x40 cad.) | code_exec | protos (0xC0 cad.) | desc (0x40) |
    /// envs (0x200/proto) | arrays p[] (0x40/proto) | ctab 256x32 (0x2000).
    fn montar_runtime(
        &self,
        sessao: &Sessao,
        l: u64,
        top_antes: u64,
        trap: u64,
        stub: u64,
        hashes: &std::collections::HashMap<String, (u64, u64)>,
        log: &mut Vec<String>,
    ) -> Result<u64, ErroMotor> {
        let comp = self.chunk_compilado.borrow().clone();
        let _ = std::fs::write("/tmp/chunk.bin", &comp);
        let chunk = crate::opcodes::dump(&comp).map_err(|e| ErroMotor::Io(format!("dump: {e}")))?;
        let mapa = self.mapa_opcodes()?;
        let pi = chunk.principal;
        let pr = &chunk.protos[pi];
        let g_base = self.alvo.u64_em(l + 0x18).unwrap_or(0);
        let n_protos = chunk.protos.len();
        if n_protos > 8 || chunk.strings.len() > 24 {
            return Err(ErroMotor::Io(format!(
                "runtime: chunk grande demais (protos={n_protos} strings={})",
                chunk.strings.len()
            )));
        }
        log.push(format!(
            "runtime: principal={pi} protos={n_protos} strings={} sizecode={} consts={} maxstack={} numparams={} nups={} is_vararg={} flags={:#x}",
            chunk.strings.len(),
            pr.sizecode,
            pr.consts.len(),
            pr.maxstack,
            pr.numparams,
            pr.nups,
            pr.is_vararg,
            pr.flags
        ));

        // ---- layout dinâmico
        let al = |x: u64, a: u64| (x + a - 1) & !(a - 1);
        // Arena fora do .so (ver TAM_ARENA): o cliente pisa a página do stub e
        // clobberava desc/envs/ctab/strings -> o hit do GETGLOBAL virava loteria.
        let arena = {
            let cache = self.arena.get();
            if cache != 0 && self.alvo.bytes(cache, 16).is_ok() {
                cache
            } else {
                let r = self.mmap_anonimo(sessao, trap, TAM_ARENA, PROT_RWX)?;
                self.arena.set(r);
                log.push(format!(
                    "runtime: arena anon RWX em {r:#x} ({TAM_ARENA:#x} bytes)"
                ));
                r
            }
        };
        let str_base = arena + 0xC00;
        let code_base = al(str_base + chunk.strings.len() as u64 * 0x40, 0x100);
        let protos_base = al(code_base + 0x600, 0x40);
        // +16 slots de Proto-resumo (continuação de RETURN por call site).
        const N_RESUME: u64 = 16;
        let desc = protos_base + (n_protos as u64 + N_RESUME) * 0xC0;
        let envs_base = al(desc + 0x40, 0x40);
        let parrs_base = envs_base + n_protos as u64 * 0x200;
        let tv_base = al(parrs_base + n_protos as u64 * 0x40, 0x40);
        // Layout compacto (cabe na página do stub):
        //   ctab  = logo após a região do cell (tv_base+N_RESUME*16) + gap,
        //           evitando a colisão flat==cell que corrompia flat[0].
        //   ring  = depois do ctab (0x2000).
        //   flat  = ring+0x6000 (dentro do ring, memória do motor zeroada;
        //           populate de flat[i]=Proto* DEPOIS do zeroing, ver 8b').
        // O jogo clobberava flat[0] com strings ASCII quando flat morava em
        // tv_base; dentro do ring (zona só-do-motor, hist/markers sobrevivem
        // ao run) fica estável.
        let ctab = al(tv_base + N_RESUME * 16 + 0x100, 0x40);
        if ctab + 0x2000 > arena + TAM_ARENA as u64 {
            return Err(ErroMotor::Io(format!(
                "runtime: layout estoura a arena (ctab={ctab:#x} fim={:#x})",
                ctab + 0x2000
            )));
        }
        // O ring (0x80000) + flat + pfake NÃO cabem nas 5 páginas do stub, que
        // vivem dentro do livroblox.so. Escrevê-los ali gravava 0x80000 bytes
        // sobre .rodata/.gcc_except_table do próprio .so (pfake caía em
        // .gcc_except_table); ao soltar as threads o IoEvLoop lia a LSDA
        // corrompida e saltava para o stub -> GP fault pós-exec. Aloca região
        // anônima RWX dedicada (pfake-0x50 precisa ser executável: o RETURN
        // final do main tailcalla para lá). Reusa entre execuções do mesmo Motor.
        let ring = if std::env::var("LUARIA_RING_SO").is_ok() {
            // A/B de diagnóstico: colocação antiga (dentro do .so) — só para
            // medir se a realocação para região anônima muda a taxa de sucesso.
            log.push("runtime: ring DENTRO do .so (LUARIA_RING_SO, A/B)".into());
            al(ctab + 0x2000, 0x40)
        } else {
            let cache = self.ring.get();
            if cache != 0 && self.alvo.bytes(cache, 16).is_ok() {
                cache
            } else {
                let r = self.mmap_anonimo(sessao, trap, TAM_RING, PROT_RWX)?;
                self.ring.set(r);
                log.push(format!("runtime: ring anon RWX em {r:#x} ({TAM_RING:#x} bytes)"));
                r
            }
        };
        let flat = ring + 0x6000;
        log.push(format!(
            "runtime: str={str_base:#x} code={code_base:#x} protos={protos_base:#x} desc={desc:#x} envs={envs_base:#x} parrs={parrs_base:#x} ctab={ctab:#x}"
        ));
        for (i, pr) in chunk.protos.iter().enumerate() {
            let descs: Vec<String> = pr
                .consts
                .iter()
                .enumerate()
                .map(|(ci, c)| {
                    let d = match c {
                        crate::opcodes::Const::Nil => "nil".to_string(),
                        crate::opcodes::Const::Bool(b) => format!("bool{b}"),
                        crate::opcodes::Const::Num(x) => format!("num{x}"),
                        crate::opcodes::Const::Int(x) => format!("int{x}"),
                        crate::opcodes::Const::Str(si) => format!(
                            "S{}={:?}",
                            si,
                            String::from_utf8_lossy(
                                chunk.strings.get(*si as usize).map(|s| s.as_slice()).unwrap_or(&[])
                            )
                        ),
                        crate::opcodes::Const::Import(v) => format!("imp{v}"),
                        crate::opcodes::Const::Closure(ch) => format!("cl{ch}"),
                        crate::opcodes::Const::Outro => "outro".to_string(),
                    };
                    format!("[{ci}]{d}")
                })
                .collect();
            log.push(format!("rt consts[{i}] ({}): {}", pr.consts.len(), descs.join(" ")));
        }

        // ---- 1. objetos-string no stub (header medido da internada:
        // 06 04 len 00 ff ff ff ff, bytes 8-0xf zero, hash em +0x10, chars
        // inline em +0x18).
        let mut str_objs: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        for (idx, s) in chunk.strings.iter().enumerate() {
            let o = str_base + idx as u64 * 0x40;
            // header idêntico ao medido nas internadas que o print renderizou:
            // 06 02 00 00 ff ff ff ff (hello3: byte1==4 não renderizava).
            let mut h = [0u8; 0x40];
            h[0] = 6;
            h[1] = 2;
            h[2] = 0;
            h[3] = 0;
            h[4..8].copy_from_slice(&[0xff; 4]);
            // +0x10: ponteiro válido (hello3 usava bk=stub+0xb00; o renderer
            // do print lê esse campo — hash cru quebrava o render).
            h[0x10..0x18].copy_from_slice(&o.to_le_bytes());
            // +0x14: len u32 (layout medido da internada: hash32 em +0x10,
            // len em +0x14, chars NUL-terminated em +0x18). Sobrescreve a
            // metade alta do ponteiro — o renderer de byte1==2 não dereferencia
            // +0x10.
            h[0x14..0x18].copy_from_slice(&(s.len() as u32).to_le_bytes());
            let n = s.len().min(0x28);
            h[0x18..0x18 + n].copy_from_slice(&s[..n]);
            self.alvo.escrever(o, &h).map_err(|e| ErroMotor::Io(format!("str obj: {e}")))?;
            str_objs.insert(idx as u32, o);
        }
        // objetos internados reais do cliente por índice da string table:
        // preferidos sobre os stubs em k[]/ctab (render nativo do print).
        let mut objs_reais: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        for (idx, s) in chunk.strings.iter().enumerate() {
            let nm = String::from_utf8_lossy(s).to_string();
            if let Some(&(o, _)) = hashes.get(&nm) {
                objs_reais.insert(idx as u32, o);
            }
        }
        log.push(format!(
            "runtime: {}/{} strings com objeto internado real",
            objs_reais.len(),
            chunk.strings.len()
        ));

        // ---- 2. código executável: byte0 traduzido, operandos crus; os
        // sítios de GETGLOBAL ganham byte3 = idx único do ctab (o compilador
        // grava hash&0xff ali, mas controlamos o valor). CALL ocupa 1 palavra
        // (formato nativo; sem expansão).
        let gb_canon = crate::opcodes::pos("GETGLOBAL") as u8;
        let mut code_exec: Vec<u8> = Vec::new();
        let mut code_offs = vec![0usize; n_protos];
        let mut sizecode_words = vec![0usize; n_protos];
        // (proto_i, idx ctab, índice na string table)
        let mut sites: Vec<(usize, u8, u32)> = Vec::new();
        // (proto_i, A do CALL, word-offset de retomada, callee Lua?) — a
        // continuação de RETURN só importa para sites com callee Lua; o flag
        // é capturado NO MOMENTO do CALL (estado temporal de closure_regs).
        let mut call_sites: Vec<(usize, usize, usize, bool)> = Vec::new();
        // registradores que receberam NEWCLOSURE (callee Lua nos CALLs)
        let mut closure_regs = vec![vec![false; 64]; n_protos];
        let mut site_n = 0u16;
        // reg -> k idx alimentado por LOADK (aux word do CALL)
        let mut argk = vec![0u32; 64];
        for (i, pr) in chunk.protos.iter().enumerate() {
            let canon = comp
                .get(pr.codigo.clone())
                .ok_or_else(|| ErroMotor::Io("código truncado".into()))?;
            code_offs[i] = code_exec.len();
            let mut n_words = 0usize;
            let mut j = 0usize;
            argk = vec![0u32; 64];
            while j + 4 <= canon.len() {
                let op = canon[j];
                if (op as usize) >= crate::opcodes::OPS_ENUM.len() {
                    code_exec.extend_from_slice(&canon[j..j + 4]);
                    j += 4;
                    n_words += 1;
                    continue;
                }
                let nome = crate::opcodes::OPS_ENUM[op as usize];
                let aux = crate::opcodes::palavras_aux(nome);
                let mut w0 = [mapa.por_enum[op as usize], canon[j + 1], canon[j + 2], canon[j + 3]];
                let mut dis = String::new();
                if nome == "PREPVARARGS" {
                    // Dropado: o handler (slot 0x93 -> 0x35fef04) computa
                    // r15d = ~byte[proto+5] + ((r10-[ci+0x18])>>4) onde ci é o
                    // frame DO JOGO no momento do FN_EXECUTAR -> esi varia entre
                    // runs -> grow-check/copy-loop instáveis (mortes aleatórias).
                    // Chunks de teste não usam varargs; o pc segue direto pro
                    // próximo instruction sem efeito colateral.
                    j += 4 * (1 + aux);
                    continue;
                }
                if nome == "LOADK" {
                    // registra qual const alimenta cada registrador (para o
                    // aux word do CALL: arg1 = env[k_idx]).
                    let r = canon[j + 1] as usize;
                    if r < 64 {
                        argk[r] = canon[j + 2] as u32;
                    }
                }
                if i == pi && nome == "RETURN" {
                    // RETURN final do main -> A=7: R[7]={cl_halt,8} C-shape
                    // pré-escrito; tailcall chama stub (mov eax,-1; ret) ->
                    // js 360068a -> saída limpa do loop de execução.
                    w0[1] = 7;
                }
                // aliasing de registradores p/ detectar callee Lua nos CALLs:
                // MOVE propaga, GETGLOBAL zera (builtins C), NEWCLOSURE liga.
                if nome == "MOVE" {
                    let (d, s) = (canon[j + 1] as usize, canon[j + 2] as usize);
                    if d < 64 && s < 64 {
                        closure_regs[i][d] = closure_regs[i][s];
                    }
                }
                if op == gb_canon {
                    let d = canon[j + 1] as usize;
                    if d < 64 {
                        closure_regs[i][d] = false;
                    }
                }
                if nome == "CALL" {
                    // Slot 207 da tabela de despacho VM2 (medido via tabd.bin)
                    // -> handler 0x35fbb54: CALL com semântica padrão Luau —
                    // fn=R[A] (tag8), args R[A+1..A+B-1], nargs=B-1,
                    // nresults=C-1, resultados em R[A..]. C-fns (print/pcall/
                    // tostring...) rodam o corpo direto (closure+0x18); Lua
                    // closures reentram via proto (codeentry=proto+0x28,
                    // k=proto+0x20, maxstack=proto+5, numparams=proto+7).
                    // Sem MOVE/aux: o word canônico já está no formato.
                    let a = w0[1];
                    let b = w0[2];
                    let c = w0[3];
                    code_exec.push(207);
                    code_exec.push(a);
                    code_exec.push(b);
                    code_exec.push(c);
                    n_words += 1;
                    let is_lua = closure_regs[i].get(a as usize).copied().unwrap_or(false);
                    call_sites.push((i, a as usize, n_words, is_lua));
                    j += 4;
                    sizecode_words[i] = n_words;
                    log.push(format!(
                        "rt[{i}] {j:#05x} CALL slot207 A={a:>3} B={b:>3} C={c:>3}"
                    ));
                    continue;
                }
                if nome == "NEWCLOSURE" {
                    // Handler ord19 (+0x35fb358): proto = flat[D] com
                    // D=int16(bytes 2-3); depois consome nups words CAPTURE
                    // ([proto+3] = contagem). O canônico traz as words junto.
                    let pidx = (canon[j + 2] as u16) | ((canon[j + 3] as u16) << 8);
                    let nups = chunk
                        .protos
                        .get(pidx as usize)
                        .map(|p| p.nups as usize)
                        .unwrap_or(0);
                    code_exec.extend_from_slice(&w0);
                    n_words += 1;
                    for k in 0..nups {
                        let p = j + 4 * (k + 1);
                        if p + 4 <= canon.len() {
                            code_exec.extend_from_slice(&canon[p..p + 4]);
                            n_words += 1;
                        }
                    }
                    dis = format!("D={pidx} nups={nups}");
                    let r = canon[j + 1] as usize;
                    if r < 64 {
                        closure_regs[i][r] = true;
                    }
                    log.push(format!(
                        "rt[{i}] {j:#05x} NEWCLOSURE A={:>3} B={:>3} C={:>3} {dis}",
                        canon[j + 1],
                        canon[j + 2],
                        canon[j + 3]
                    ));
                    j += 4 * (1 + nups);
                    continue;
                }
                if op == gb_canon {
                    if site_n > 255 {
                        return Err(ErroMotor::Io("runtime: sítios de GETGLOBAL > 256".into()));
                    }
                    let idx = site_n as u8;
                    site_n += 1;
                    let auxw = if aux >= 1 && j + 8 <= canon.len() {
                        u32::from_le_bytes([canon[j + 4], canon[j + 5], canon[j + 6], canon[j + 7]])
                    } else {
                        u32::MAX
                    };
                    match pr.consts.get(auxw as usize) {
                        Some(crate::opcodes::Const::Str(si)) => {
                            sites.push((i, idx, *si));
                            w0[3] = idx;
                            dis = format!("K{}=\"{}\"", auxw, String::from_utf8_lossy(&chunk.strings[*si as usize]));
                        }
                        _ => {
                            log.push(format!(
                                "runtime: GETGLOBAL proto[{i}] off={j:#x} aux={auxw} não é Str"
                            ));
                        }
                    }
                }
                if i == pi {
                    let auxs: Vec<String> = (1..=aux)
                        .filter_map(|k| {
                            if j + 4 * k + 4 <= canon.len() {
                                Some(format!(
                                    "{:#x}",
                                    u32::from_le_bytes([
                                        canon[j + 4 * k],
                                        canon[j + 4 * k + 1],
                                        canon[j + 4 * k + 2],
                                        canon[j + 4 * k + 3]
                                    ])
                                ))
                            } else {
                                None
                            }
                        })
                        .collect();
                    log.push(format!(
                        "rt[{i}] {j:#05x} {nome:<12} A={:>3} B={:>3} C={:>3} {} {}",
                        canon[j + 1],
                        canon[j + 2],
                        canon[j + 3],
                        if auxs.is_empty() { String::new() } else { format!("aux={auxs:?}") },
                        dis
                    ));
                }
                code_exec.extend_from_slice(&w0);
                n_words += 1;
                for k in 1..=aux {
                    let p = j + 4 * k;
                    code_exec.extend_from_slice(&canon[p..p + 4]);
                    n_words += 1;
                }
                j += 4 * (1 + aux);
            }
            sizecode_words[i] = n_words;
            // Padding sentinel pós-código: o handler RETURN (ord22, +0x35fbe52)
            // lê o aux em [pc+4] e, se != 0xffffffff, ESCREVE 0xffffffff ali
            // (+0x35fc194). Em buffer plano, [pc+4] do último RETURN de um
            // proto cai no word0 do proto seguinte — clobberava o código do
            // chunk principal a cada retorno de função aninhada. O pad faz o
            // aux ler == 0xffffffff (write skipado) e o pc+8 pular além.
            code_exec.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            n_words += 1;
            log.push(format!(
                "  proto[{i}] canon={} aux(L)={} -> exec words={n_words} off={:#x} bytes={} exec={}",
                pr.sizecode,
                crate::opcodes::palavras_aux("LOADK"),
                code_offs[i],
                hex(&canon),
                hex(&code_exec[..code_exec.len().min(48)])
            ));
        }
        if code_exec.len() > 0x600 {
            return Err(ErroMotor::Io(format!(
                "runtime: code_exec {} > reserva 0x600",
                code_exec.len()
            )));
        }

        // ---- 3. resolve os globals no registry do jogo: varre faixas
        // legíveis perto de G atrás do objeto-string (chars em +0x18) e da
        // entrada 32B {val,tagv,key,tagk} com key == objeto e val tag 8.
        let mut nomes: Vec<String> = Vec::new();
        for &(_, _, si) in &sites {
            let nm = String::from_utf8_lossy(&chunk.strings[si as usize]).to_string();
            if !nomes.contains(&nm) {
                nomes.push(nm);
            }
        }
        log.push(format!("runtime: globals necessários: {nomes:?}"));
        // espelha o resolve-G que funcionou no hello3: TODAS as faixas
        // legíveis (internadas podem viver em páginas GC read-only
        // file-backed), filtro por hash de conteúdo (+0x10, mesma fórmula
        // FNV-1a da internada), duas passadas: candidatos -> registry.
        let faixas: Vec<(u64, u64)> = std::fs::read_to_string(format!("/proc/{}/maps", self.alvo.pid))
            .unwrap_or_default()
            .lines()
            .filter_map(|lin| {
                let t: Vec<&str> = lin.split(' ').collect();
                if t.len() < 5 || !t[1].contains('r') {
                    return None;
                }
                let (i, f) = t[0].split_once('-')?;
                let (i, f) = (
                    u64::from_str_radix(i, 16).unwrap_or(0),
                    u64::from_str_radix(f, 16).unwrap_or(0),
                );
                Some((i, f))
            })
            .collect();
        log.push(format!("runtime: {} faixas legíveis p/ scan", faixas.len()));
        let mut resolved: std::collections::HashMap<String, (u64, u64)> = std::collections::HashMap::new();
        for nm in &nomes {
            // referência de hash: internada real do proto carregado (hash do
            // cliente em +0x10, medido no hello3: "print" -> 0x511baae46).
            // Sem referência, fallback estrutural: byte0==6 + chars
            // NUL-terminais exatamente == nome.
            let h_ref = hashes.get(nm).map(|&(_, h)| h);
            let mut cands: Vec<u64> = Vec::new();
            let mut n_ler_err = 0usize;
            let mut n_hits = 0usize;
            let mut n_raw_log = 0usize;
            // passada 1: objetos-string com chars == nome em +0x18 e hash
            // de conteúdo em +0x10 batendo.
            for (ini, fim) in faixas.iter() {
                let len = (fim - ini).min(512 * 1024 * 1024) as usize;
                let mut buf = vec![0u8; len];
                if self.alvo.ler(*ini, &mut buf).is_err() {
                    n_ler_err += 1;
                    continue;
                }
                for pos in crate::scan::find_all(&buf, nm.as_bytes()) {
                    n_hits += 1;
                    let cand = ini + pos as u64 - 0x18;
                    if cand < 0x1000 || !self.alvo.dentro_do_processo(cand) {
                        continue;
                    }
                    let h = self.alvo.u64_em(cand + 0x10).unwrap_or(0);
                    if n_raw_log < 6 {
                        n_raw_log += 1;
                        let hb = self.alvo.bytes(cand, 8).unwrap_or_default();
                        log.push(format!(
                            "runtime: raw {nm:?} cand={cand:#x} hdr={} h={h:#x} (h_ref={h_ref:x?})",
                            hex(&hb)
                        ));
                    }
                    let pasa = match h_ref {
                        Some(rh) => (h & 0xffff_ffff) == (rh & 0xffff_ffff),
                        None => {
                            let hb = self.alvo.bytes(cand, nm.len() + 1 + 0x18).unwrap_or_default();
                            hb[0] == 6
                                && hb[0x18..0x18 + nm.len()] == *nm.as_bytes()
                                && hb[0x18 + nm.len()] == 0
                        }
                    };
                    if !pasa {
                        continue;
                    }
                    if !cands.contains(&cand) {
                        cands.push(cand);
                        log.push(format!("runtime: cand-ok {nm:?} @{cand:#x} h={h:#x}"));
                    }
                    if cands.len() >= 32 {
                        break;
                    }
                }
                if cands.len() >= 32 {
                    break;
                }
            }
            log.push(format!(
                "runtime: scan {nm:?}: hits={n_hits} cands={} ler_err={n_ler_err}",
                cands.len()
            ));
            // passada 2: entrada de registry 32B que usa o objeto como key
            // (tag nibble 6 em +0x1c) e tem val tag 8 (função nativa).
            'ach: for &cand in &cands {
                let pat = cand.to_le_bytes();
                for (ini, fim) in faixas.iter() {
                    let len = (fim - ini).min(512 * 1024 * 1024) as usize;
                    let mut buf = vec![0u8; len];
                    if self.alvo.ler(*ini, &mut buf).is_err() {
                        continue;
                    }
                    for pos2 in crate::scan::find_all(&buf, &pat) {
                        let e = ini + pos2 as u64 - 0x10;
                        if self.alvo.u32_em(e + 0x1c).unwrap_or(0) & 0xf != 6 {
                            continue;
                        }
                        let v = self.alvo.u64_em(e).unwrap_or(0);
                        let vt = self.alvo.u32_em(e + 0xc).unwrap_or(0);
                        // fn precisa ter corpo/proto em [v+0x18] não-zero: um
                        // closure malformado ([v+0x18]==0) faz stdCALL saltar
                        // pra NULL e o corpo de print ler campo lixo -> fault.
                        let v_body = self.alvo.u64_em(v + 0x18).unwrap_or(0);
                        if v != 0 && vt == 8 && self.alvo.dentro_do_processo(v) && v_body != 0 {
                            resolved.insert(nm.clone(), (cand, v));
                            log.push(format!("runtime: global {nm:?} -> str={cand:#x} fn={v:#x}"));
                            // Estrutura da closure print: header, corpo C ([v+0x18]),
                            // campo +0x28 (lido pelo corpo de print -> lixo = fault).
                            let hdr = self.alvo.bytes(v, 0x40).unwrap_or_default();
                            let body = self.alvo.u64_em(v + 0x18).unwrap_or(0);
                            let f28 = self.alvo.u64_em(v + 0x28).unwrap_or(0);
                            log.push(format!(
                                "  print fn hdr[0..0x40]={} body([v+0x18])={body:#x} [v+0x28]={f28:#x}",
                                hex(&hdr)
                            ));
                            if body != 0 && self.alvo.dentro_do_processo(body) {
                                let bc = self.alvo.bytes(body, 32).unwrap_or_default();
                                log.push(format!("  print body[0..32]={}", hex(&bc)));
                            }
                            break 'ach;
                        }
                    }
                }
            }
            if !resolved.contains_key(nm) {
                log.push(format!("runtime: global {nm:?} NÃO resolvido"));
            }
        }

        // ---- 4. desc + ctab. shape=0xff: slot = byte3 reescrito por sítio.
        let mut dh = [0u8; 0x40];
        dh[0] = 7; // tt = tabela
        dh[5] = 8; // lsizenode: 2^8 nodes
        dh[6] = 0xff; // nodemask8
        dh[0x10..0x18].copy_from_slice(&ctab.to_le_bytes());
        self.alvo.escrever(desc, &dh).map_err(|e| ErroMotor::Io(format!("desc: {e}")))?;
        self.alvo.escrever(ctab, &[0u8; 0x2000]).map_err(|e| ErroMotor::Io(format!("ctab: {e}")))?;
        let mut patched = 0usize;
        for &(proto_i, idx, si) in &sites {
            let nm = String::from_utf8_lossy(&chunk.strings[si as usize]).to_string();
            let key = str_objs
                .get(&si)
                .copied()
                .or_else(|| objs_reais.get(&si).copied())
                .unwrap_or(str_base);
            match resolved.get(&nm) {
                Some((_, fn_o)) => {
                    let mut e = [0u8; 32];
                    e[0..8].copy_from_slice(&fn_o.to_le_bytes());
                    e[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
                    e[0x10..0x18].copy_from_slice(&key.to_le_bytes());
                    e[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                    self.alvo.escrever(ctab + idx as u64 * 32, &e).ok();
                    patched += 1;
                }
                None => {
                    // GETGLOBAL de constante-string materializada pelo
                    // compilador (keys de tabela, operandos de concat): o val
                    // é o próprio objeto-string do stub, tag 6.
                    let mut e = [0u8; 32];
                    e[0..8].copy_from_slice(&key.to_le_bytes());
                    e[0xc..0x10].copy_from_slice(&6u32.to_le_bytes());
                    e[0x10..0x18].copy_from_slice(&key.to_le_bytes());
                    e[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
                    self.alvo.escrever(ctab + idx as u64 * 32, &e).ok();
                    patched += 1;
                    log.push(format!("runtime: ctab[{idx}] ({nm:?}) -> string materializada"));
                }
            }
            let _ = proto_i;
        }
        log.push(format!("runtime: ctab patched em {patched}/{} sítios", sites.len()));

        // ---- 4b. recipe hello3 p/ calls com self tag-6 (string): o resolver
        // do slow CALL faz name-lookup default -> Gcache[6] obj -> getstr(obj,
        // k398="__index") -> arr8 bucket 0 (mask=0) -> result fn tag8 ->
        // invoke(entry=fn, self=*reg[B], arg1=*env[aux]). Montamos ft2/arr8
        // no espaço livre do stub e apontamos Gcache[6] (G+0x358) pra ele.
        let k398 = self.alvo.u64_em(g_base + 0x398).unwrap_or(0);
        let fn_arr = resolved
            .get("print")
            .map(|&(_, f)| f)
            .or_else(|| resolved.values().next().map(|&(_, f)| f))
            .unwrap_or(0);
        if k398 != 0 && fn_arr != 0 {
            let ft2 = arena + 0x8000;
            let arr8 = arena + 0x8200;
            let mut f2 = [0u8; 0x40];
            f2[3] = 9; // shape: getstr usa [obj+5]=0 -> mask 0 -> bucket 0
            f2[0x10..0x18].copy_from_slice(&arr8.to_le_bytes());
            self.alvo.escrever(ft2, &f2).ok();
            let mut a0 = [0u8; 32];
            a0[0..8].copy_from_slice(&fn_arr.to_le_bytes());
            a0[0xc..0x10].copy_from_slice(&8u32.to_le_bytes());
            a0[0x10..0x18].copy_from_slice(&k398.to_le_bytes());
            a0[0x1c..0x20].copy_from_slice(&6u32.to_le_bytes());
            self.alvo.escrever(arr8, &a0).ok();
            self.salvaguarda(g_base + 0x358, 8); // Gcache[6] do jogo
            self.alvo
                .escrever(g_base + 0x358, &ft2.to_le_bytes())
                .ok();
            log.push(format!(
                "runtime: Gcache[6]=ft2={ft2:#x} arr8={arr8:#x} fn={fn_arr:#x} k398={k398:#x}"
            ));
        } else {
            log.push(format!(
                "runtime: recipe tag-6 incompleta (k398={k398:#x} fn={fn_arr:#x})"
            ));
        }

        // ---- 5. templates de closure para as consts Closure (DUPCLOSURE
        // reusa o template quando kcl->env == cl->env; nosso desc é único).
        let mut tmpl: Vec<u64> = vec![0; n_protos];
        for pr in chunk.protos.iter() {
            for c in pr.consts.iter() {
                if let crate::opcodes::Const::Closure(child) = c {
                    let ci = *child as usize;
                    if tmpl[ci] != 0 {
                        continue;
                    }
                    let cl = sessao
                        .chamar(
                            &self.alvo,
                            self.alvo.base + FN_ALLOC_CLOSURE,
                            [l, 0x20, 8, 0, 0, 0],
                            trap,
                            0,
                        )
                        .map_err(|e| ErroMotor::Io(format!("alloc template: {e}")))?;
                    let mut cab = self.alvo.bytes(cl, 8).unwrap_or_else(|_| vec![8, 0, 0, 0, 0, 0, 0, 0]);
                    cab[0] = 8;
                    // bit0=0: closure LUA — no handler 0x35fbb54 (slot 207) o
                    // bit0 de [cl+3] separa C-fn (corpo direto em cl+0x18) de
                    // Lua (re-entrada via proto+0x20=k / proto+0x28=codeentry).
                    cab[3] = 0;
                    cab[4] = 0;
                    cab[5] = chunk.protos[ci].maxstack;
                    cab[6] = 0;
                    self.alvo.escrever(cl, &cab).ok();
                    let proto_c = protos_base + ci as u64 * 0xC0;
                    let mut cauda = [0u8; 24];
                    cauda[8..16].copy_from_slice(&desc.to_le_bytes());
                    cauda[16..24].copy_from_slice(&proto_c.to_le_bytes());
                    self.alvo.escrever(cl + 8, &cauda).ok();
                    tmpl[ci] = cl;
                }
            }
        }

        // ---- 6. env (consts) por proto: stride 16, tag do TValue do cliente
        // (nil=0, bool=1, number=3, integer=4, string=6, function=8).
        for (i, pr) in chunk.protos.iter().enumerate() {
            if pr.consts.len() > 32 {
                return Err(ErroMotor::Io(format!(
                    "runtime: proto[{i}] com {} consts > 32",
                    pr.consts.len()
                )));
            }
            let env = envs_base + i as u64 * 0x200;
            self.alvo.escrever(env, &[0u8; 0x200]).ok();
            for (ci, c) in pr.consts.iter().enumerate() {
                let e = env + ci as u64 * 16;
                let mut tv = [0u8; 16];
                match c {
                    crate::opcodes::Const::Nil => {}
                    crate::opcodes::Const::Bool(b) => {
                        tv[0] = *b as u8;
                        tv[0xC..0x10].copy_from_slice(&1u32.to_le_bytes());
                    }
                    crate::opcodes::Const::Num(x) => {
                        tv[0..8].copy_from_slice(&x.to_bits().to_le_bytes());
                        tv[0xC..0x10].copy_from_slice(&3u32.to_le_bytes());
                    }
                    crate::opcodes::Const::Int(x) => {
                        tv[0..8].copy_from_slice(&(*x as u64).to_le_bytes());
                        tv[0xC..0x10].copy_from_slice(&4u32.to_le_bytes());
                    }
                    crate::opcodes::Const::Str(si) => {
                        // stub (header byte1==4, pure chars) primeiro: é ele que
                        // faz o print parar depois do field1 (recipe hello3).
                        let o = str_objs
                            .get(si)
                            .copied()
                            .or_else(|| objs_reais.get(si).copied())
                            .unwrap_or(str_base);
                        tv[0..8].copy_from_slice(&o.to_le_bytes());
                        tv[0xC..0x10].copy_from_slice(&6u32.to_le_bytes());
                    }
                    crate::opcodes::Const::Closure(child) => {
                        let t = tmpl.get(*child as usize).copied().unwrap_or(0);
                        tv[0..8].copy_from_slice(&t.to_le_bytes());
                        tv[0xC..0x10].copy_from_slice(&8u32.to_le_bytes());
                    }
                    _ => {}
                }
                self.alvo.escrever(e, &tv).map_err(|er| ErroMotor::Io(format!("env[{i}][{ci}]: {er}")))?;
            }
        }

        // ---- 7. protos no stub. Campos medidos: +6 maxstack, +0x20 env,
        // +0x28 codeentry, +0x38 code, +0x60 p[], +0x88 sizecode, +0xa8
        // sizep; numparams/nups/is_vararg/flags em +7/+8/+9/+0xA (espelham a
        // ordem de serialização — conferir no log).
        for (i, pr) in chunk.protos.iter().enumerate() {
            let p = protos_base + i as u64 * 0xC0;
            self.alvo.escrever(p, &[0u8; 0xC0]).ok();
            // +3 = nups: o handler NEWCLOSURE (ord19) usa [proto+3] como
            // contagem de upvalues (loop CAPTURE + avanço de pc em 4*nups).
            self.alvo.escrever(p + 3, &[pr.nups]).ok();
            // +5 = maxstack byte: PREPVARARGS (0x35fef26) e o nil-fill da
            // retomada Lua (35fbd77) leem byte[proto+5]; deixar 0 dava
            // r15d=~0+esi (wraparound) -> grow/copy instável entre runs.
            self.alvo.escrever(p + 5, &[pr.maxstack]).ok();
            self.alvo.escrever(p + 6, &[pr.maxstack, pr.numparams, pr.nups, pr.is_vararg, pr.flags]).ok();
            let env = envs_base + i as u64 * 0x200;
            let ce = code_base + code_offs[i] as u64;
            self.alvo.escrever(p + 0x20, &env.to_le_bytes()).ok();
            self.alvo.escrever(p + 0x28, &ce.to_le_bytes()).ok();
            self.alvo.escrever(p + 0x38, &ce.to_le_bytes()).ok();
            let parr = parrs_base + i as u64 * 0x40;
            self.alvo.escrever(parr, &[0u8; 0x40]).ok();
            for (k, fi) in pr.filhos.iter().enumerate() {
                if k < 8 {
                    let pf = protos_base + *fi as u64 * 0xC0;
                    self.alvo.escrever(parr + k as u64 * 8, &pf.to_le_bytes()).ok();
                }
            }
            self.alvo.escrever(p + 0x60, &parr.to_le_bytes()).ok();
            self.alvo.escrever(p + 0x88, &(sizecode_words[i] as u32).to_le_bytes()).ok();
            self.alvo.escrever(p + 0xa8, &(pr.filhos.len() as u64).to_le_bytes()).ok();
            let hb = self.alvo.bytes(p, 0x20).unwrap_or_default();
            log.push(format!("runtime: proto[{i}] hdr[0..0x20]={}", hex(&hb)));
        }
        // patch da cadeia [[L+0x10]+0x48] -> flat (endereço); o populate de
        // flat[i]=Proto* acontece após o zeroing do ring (ver 8b').
        let p10 = self.alvo.u64_em(l + 0x10).unwrap_or(0);
        if p10 != 0 && self.alvo.dentro_do_processo(p10) {
            let old48 = self.alvo.u64_em(p10 + 0x48).unwrap_or(0);
            self.alvo.escrever(p10 + 0x48, &flat.to_le_bytes()).ok();
            log.push(format!(
                "runtime: NEWCLOSURE chain l+0x10={p10:#x} old+0x48={old48:#x} -> flat={flat:#x}"
            ));
        } else {
            log.push(format!(
                "runtime: NEWCLOSURE chain inválida l+0x10={p10:#x} (flat={flat:#x} sem patch)"
            ));
        }
        // O handler NEWCLOSURE (35fb374..37c) lê [[ci]+0x10]+0x48 — e
        // [ci+0x10] = &proto[pi] (frame do chunk principal), NÃO [L+0x10].
        // Sem este patch, rdx = lixo em proto[pi]+0x48 -> fault no flat[D].
        let p_pi = protos_base + pi as u64 * 0xC0 + 0x48;
        let old_pi48 = self.alvo.u64_em(p_pi).unwrap_or(0);
        self.alvo.escrever(p_pi, &flat.to_le_bytes()).ok();
        log.push(format!(
            "runtime: flat também em proto[{pi}]+0x48={p_pi:#x} (old={old_pi48:#x})"
        ));

        // ---- 8. grava o código
        self.alvo.escrever(code_base, &code_exec).map_err(|e| ErroMotor::Io(format!("code_exec: {e}")))?;
        let _ = std::fs::write("/tmp/code_exec.bin", &code_exec);
        log.push(format!("code_exec {} bytes -> /tmp/code_exec.bin", code_exec.len()));
        // Readback: o VM leu byte0==0 no primeiro dispatch mesmo com o dump
        // local dizendo 0x3a — confirma se a escrita chegou na arena.
        match self.alvo.bytes(code_base, 16) {
            Ok(rb) => log.push(format!("runtime: code readback @{code_base:#x}={}", hex(&rb))),
            Err(e) => log.push(format!("runtime: code readback @{code_base:#x} FALHOU: {e}")),
        }
        match self.alvo.bytes(ctab, 32) {
            Ok(rb) => log.push(format!("runtime: ctab[0] readback={}", hex(&rb))),
            Err(e) => log.push(format!("runtime: ctab[0] readback FALHOU: {e}")),
        }

        // ---- 8b. Continuação de RETURN (ord22 +0x35fbe52). Retorno normal
        // (tag != 8) -> tryfuncTM(2733c0f) -> resolver 271ac2b:
        //   rax = ci->func + tag*8 + 0x328;  rcx = [rax];
        //   flag(7391ce8)!=0 && [rcx+4]&2  ->  rax = [rcx+0x18] - 0x50;
        //   tryfuncTM exige [rax+0xc]==8 e copia 16B de rax para R_f[A];
        //   continuação: P = qword[rax] (closure); bit0([P+3])==0 -> caminho
        //   Lua: env=[P+0x18], maxstack=[P+5], proto=[P+0x18], pc de
        //   retomada=[proto+0x28], r10=CELL (=top_antes, patch em 35fc0d1).
        // Design universal: UMA closure cl_u (shape Lua, cab[4]|=2) cujo
        // pfake-0x50 carrega {cl_u, 0x0000000800000008}; todas as janelas
        // top+A*16+0x328 recebem &tv_u. pfake+0x28 = pc de retomada do
        // primeiro CALL para closure Lua (word seguinte ao CALL).
        // O RETURN final do main vira tailcall C-shape para um stub que
        // retorna -1 -> js 360068a -> saída limpa do loop de execução.
        let cell = tv_base + N_RESUME * 16;
        self.alvo.escrever(cell, &top_antes.to_le_bytes()).ok();
        // flags que portam o resolver/continuação
        self.salvaguarda(self.alvo.base + 0x7391ce8, 8);
        self.salvaguarda(self.alvo.base + 0x7392320, 8);
        let f_res = self.alvo.u64_em(self.alvo.base + 0x7391ce8).unwrap_or(0);
        if f_res == 0 {
            self.alvo
                .escrever(self.alvo.base + 0x7391ce8, &[1u8, 0, 0, 0, 0, 0, 0, 0])
                .ok();
        }
        self.alvo
            .escrever(self.alvo.base + 0x7392320, &[0u8; 8])
            .ok();
        let pr_main = &chunk.protos[pi];
        let env_main = envs_base + pi as u64 * 0x200;
        // pc de retomada: word seguinte ao primeiro CALL cujo registrador-fn
        // recebeu NEWCLOSURE (callee Lua). Fallback: após o último CALL.
        let lua_site = call_sites.iter().find(|&&(_, _, _, l)| l);
        let resume_pc = match lua_site {
            Some(&(pi_s, _, rw_s, _)) => code_base + code_offs[pi_s] as u64 + (rw_s as u64) * 4,
            None => code_base,
        };
        self.alvo
            .escrever(ring, &vec![0u8; 0x80000])
            .map_err(|e| ErroMotor::Io(format!("ring: {e}")))?;
        // populate flat[i]=Proto* DEPOIS do zeroing do ring (flat vive em
        // ring+0x6000, seria apagado pelo escrever acima).
        for i in 0..n_protos {
            let pf = protos_base + i as u64 * 0xC0;
            self.alvo.escrever(flat + i as u64 * 8, &pf.to_le_bytes()).ok();
        }
        self.alvo.escrever(ring + 0x30e0, &flat.to_le_bytes()).ok();
        // Const base ESTÁVEL do callee Lua para a re-entrada: o jogo clobbers
        // [proto+0x20] no meio do run (medido 0 durante f, envs_base depois).
        // A re-entrada (35fbda5) lê -0xa0 daqui em vez de [proto+0x20].
        // rich_z tem UM callee Lua (f=proto[0]) -> envs_base+0. Chunks com
        // múltiplos closures Lua precisam de base por call-site (TODO).
        self.alvo
            .escrever(ring + 0x3198, &envs_base.to_le_bytes())
            .ok();
        let pfake = al(ring + 0x80000, 0x40);
        // header -0x50: qword[cl_u] + dword tag==8 em -0x44 (check do
        // tryfuncTM) e tag 8 no low dword de R_f[A] (-0x48).
        let cl_u = sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_ALLOC_CLOSURE,
                [l, 0x20, 8, 0, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(format!("alloc cl_u: {e}")))?;
        let mut cab = self.alvo.bytes(cl_u, 8).unwrap_or_else(|_| vec![8, 0, 0, 0, 0, 0, 0, 0]);
        cab[0] = 8;
        cab[3] = 0; // shape Lua -> continuação via proto
        cab[4] |= 2; // gate do resolver ([rcx+4]&2)
        cab[5] = pr_main.maxstack;
        cab[6] = 0;
        self.alvo.escrever(cl_u, &cab).ok();
        let mut cauda = [0u8; 24];
        cauda[8..16].copy_from_slice(&desc.to_le_bytes());
        cauda[16..24].copy_from_slice(&pfake.to_le_bytes());
        self.alvo.escrever(cl_u + 8, &cauda).ok();
        // pfake: header de proto-resumo
        // O RETURN final do main salta pra rax=pfake-0x50 e EXECUTA aqui.
        // Antes gravava {cl_u, tag8} (dados) -> VM executava bytes do ponteiro
        // -> gpf em base+0xe0b3f0. Agora: stub C-shape real `mov eax,-1; ret`.
        // O RETURN tailcalla aqui, retorna -1, js 360068a -> saída limpa do
        // loop de execução. byte[0xc]==8 preserva o check do tryfuncTM.
        self.alvo.escrever(pfake - 0x50, &{
            let mut b = [0u8; 16];
            b[0] = 0xb8; b[1] = 0xff; b[2] = 0xff; b[3] = 0xff; b[4] = 0xff; // mov eax,-1
            b[5] = 0xc3; // ret
            b[6] = 0x90; b[7] = 0x90; b[8] = 0x90; b[9] = 0x90; b[10] = 0x90; b[11] = 0x90; // nop pad
            b[12] = 0x08; b[13] = 0; b[14] = 0; b[15] = 0; // [rax+0xc]==8 (tryfuncTM)
            b
        }.as_slice()).ok();
        self.alvo.escrever(pfake + 5, &[pr_main.maxstack]).ok();
        self.alvo.escrever(
            pfake + 6,
            &[pr_main.maxstack, pr_main.numparams, pr_main.nups, pr_main.is_vararg, pr_main.flags],
        )
        .ok();
        self.alvo.escrever(pfake + 0x20, &env_main.to_le_bytes()).ok();
        // Defesa do REPORTADOR DE ERRO do jogo (o crash pós-print em 0x35f6228):
        // quando o chunk levanta erro, o reportador anda ci->proto (o nosso
        // pfake) e lê [proto+0x30] como ponteiro da info de linha; estava 0 ->
        // `mov ecx,[rdx+0x14]` com rdx=0 -> segfault AT 0x14 (o endereço do
        // fault no dmesg é literalmente 14). Aponta para um buffer de zeros
        // legível no ring: linha 0 neutra, erro vira mensagem em vez de crash.
        let errbuf = ring + 0x12000;
        self.alvo.escrever(pfake + 0x30, &errbuf.to_le_bytes()).ok();
        if desc > 0x1000 {
            self.alvo.escrever(desc + 0x30, &errbuf.to_le_bytes()).ok();
        }
        // Rede mais ampla: o fault em 0x14 voltou mesmo com pfake/desc cobertos
        // -> há outro nó (closure, proto do arena). Cobre +0x30 de todos eles.
        for alvo in [cl_u + 0x30, protos_base + 0x30] {
            self.alvo.escrever(alvo, &errbuf.to_le_bytes()).ok();
        }
        log.push(format!("proto anti-crash: [pfake+0x30]=[desc+0x30]=[cl_u+0x30]=[protos+0x30]={errbuf:#x}"));
        self.alvo.escrever(pfake + 0x28, &resume_pc.to_le_bytes()).ok();
        self.alvo.escrever(pfake + 0x38, &resume_pc.to_le_bytes()).ok();
        // marcador de retomada: pfake+0x60 recebe r11 no dispatch (patch abaixo)
        self.alvo.escrever(pfake + 0x60, &[0u8; 8]).ok();
        // Re-encode 35fc103..35fc11c (26B): troca `mov %r14,%r12` (3B) por
        // `mov %r11,0x60(%rbx)` (4B) + 1B nop — marcador da retomada.
        let p103 = self.alvo.base + 0x35fc103;
        // jmp rel32 para 35fa105: disp = 0x35fa105 - (0x35fc112+5)
        let jmp_disp: i32 = (0x35fa105i32 - (0x35fc112i32 + 5)) as i32;
        let mut pb103: Vec<u8> = vec![
            0x48, 0x8b, 0x43, 0x20, // mov 0x20(%rbx),%rax
            0x48, 0x89, 0x85, 0x60, 0xff, 0xff, 0xff, // mov %rax,-0xa0(%rbp)
            0x4c, 0x8b, 0x5b, 0x28, // mov 0x28(%rbx),%r11
            0x4c, 0x89, 0x5b, 0x60, // mov %r11,0x60(%rbx)  <- marcador
            0xe9, // jmp rel32 -> 35fa105
        ];
        pb103.extend_from_slice(&jmp_disp.to_le_bytes());
        debug_assert!(pb103.len() <= 26);
        self.alvo
            .escrever(p103, &pb103)
            .map_err(|e| ErroMotor::Io(format!("patch 35fc103: {e}")))?;
        // Janelas com o endereço de cl_u DIRETO: o resolver lê rcx=[win] e
        // checa [rcx+4]&2 — em um TValue isso seria byte do ponteiro (bit
        // aleatório); em cl_u é cab[4]|=2 que gravamos. Depois rax=[cl_u+
        // 0x18]-0x50=pfake-0x50 -> tryfuncTM copia {cl_u,8} p/ R_f[A] e a
        // continuação Lua usa [cl_u+0x18]=pfake como proto de retomada.
        for &(_, a_s, _, _) in call_sites.iter() {
            let win = top_antes + a_s as u64 * 16 + 0x328;
            let mut buf = vec![0u8; 0x70];
            for q in 0..14 {
                buf[q * 8..q * 8 + 8].copy_from_slice(&cl_u.to_le_bytes());
            }
            self.alvo
                .escrever(win, &buf)
                .map_err(|e| ErroMotor::Io(format!("fill resume A={a_s}: {e}")))?;
        }
        // Trampolins de log na tabela VM2: ord 0x28 (RETURN) e 0xcf (CALL)
        // gravam o pc em slots do ring e saltam pro handler original.
        let tab_base = self.alvo.base + 0x6e8c3c0;
        let tramp_base = self.alvo.base + 0x6da9ec0;
        let dump_slots: Vec<String> = [0x28u64, 0xcc, 0xcf, 0xa0, 0xff, 0xf0, 0x3a, 0x93, 0xba]
            .iter()
            .map(|&s| {
                let v = self.alvo.u64_em(tab_base + s * 8).unwrap_or(0);
                let rel = v - self.alvo.base;
                format!("{s:#x}:{rel:#x}")
            })
            .collect();
        log.push(format!("VM2 slots: {}", dump_slots.join(" ")));
        let slots = [(0x28u8, ring + 0x2000, tramp_base), (0xcf, ring + 0x2008, tramp_base + 0x40)];
        // Alvos HARDCODEADOS (anchors medidos): ler a tabela no setup pega
        // valor já clobberado pelo lazy-fill do jogo (medido: 0xcf=0x3529f00
        // antes do run — o tramp saltava pra lá em vez de 0x35fbb54).
        let orig_fixed = [self.alvo.base + 0x35fbe52u64, self.alvo.base + 0x35fbb54u64];
        for (si, &(ord, slot, tramp)) in slots.iter().enumerate() {
            let orig = orig_fixed[si];
            // movabs rax,slot; mov %r11,(%rax); [CALL só] lea 4(%r11),%rdx;
            // mov %rdx,-0x90(%rbp)  (pc de continuação p/ o retorno de C-fn,
            // que em 35fbc94 lê -0x90 sem ninguém ter gravado); movabs rcx,
            // orig; jmp *rcx
            let mut tb: Vec<u8> = vec![0x48, 0xb8];
            tb.extend_from_slice(&slot.to_le_bytes());
            tb.extend_from_slice(&[0x4c, 0x89, 0x18]);
            if ord == 0xcf {
                tb.extend_from_slice(&[0x48, 0x8d, 0x53, 0x04]); // lea 0x4(%r11),%rdx
                tb.extend_from_slice(&[0x48, 0x89, 0x95, 0x70, 0xff, 0xff, 0xff]); // mov %rdx,-0x90(%rbp)
            }
            tb.extend_from_slice(&[0x48, 0xb9]);
            tb.extend_from_slice(&orig.to_le_bytes());
            tb.extend_from_slice(&[0xff, 0xe1]);
            self.alvo
                .escrever(tramp, &tb)
                .map_err(|e| ErroMotor::Io(format!("tramp {ord:#x}: {e}")))?;
            // slot da tabela VM2 (dados do jogo): snapshot antes de trocar.
            self.salvaguarda(tab_base + ord as u64 * 8, 8);
            self.alvo
                .escrever(tab_base + ord as u64 * 8, &tramp.to_le_bytes())
                .map_err(|e| ErroMotor::Io(format!("tab {ord:#x}: {e}")))?;
            log.push(format!(
                "tramp ord {ord:#x}: orig={orig:#x} tramp={tramp:#x} slot={slot:#x}"
            ));
        }
        // GUARD de auto-cura da tabela VM2: os threads Lua do próprio jogo
        // (lazy-fill compartilhado) sobrescrevem slots em plena execução —
        // medido: 0xcf virou 0x3529f00 entre o 1º e o 2º CALL do rich_z.
        // Patch no `jmp *(%rcx,%rax,8)` (35fa165, 3B) -> E9 p/ guard que,
        // por dispatch, confere os 9 slots críticos contra os valores
        // esperados (ring+0x3100..0x3148) e os restaura se clobberados.
        let guard_slots = [0x28u64, 0xcc, 0xcf, 0xa0, 0xff, 0xf0, 0x3a, 0x93, 0xba];
        // Valores esperados HARDCODEADOS: anchors medidos dos handlers.
        // Ler da tabela no setup pega valor já clobberado pelo lazy-fill
        // do jogo (medido: 0xcf=0x3529f00 antes mesmo do guard).
        let b = self.alvo.base;
        let expected_fixed = [
            tramp_base,                 // 0x28 RETURN -> tramp epi-log
            b + 0x35fa1fe,              // 0xcc LOADK
            tramp_base + 0x40,          // 0xcf CALL -> tramp stdcall+continuação
            b + 0x35fa232,              // 0xa0 MOVE
            b + 0x35fb358,              // 0xff NEWCLOSURE
            b + 0x35fe037,              // 0xf0 CONCAT
            b + 0x35fa25d,              // 0x3a GETGLOBAL
            b + 0x35fef04,              // 0x93 PREPVARARGS
            b + 0x35fb4d2,              // 0xba slowCALL
        ];
        let mut expected = [0u64; 9];
        for (k, &s) in guard_slots.iter().enumerate() {
            expected[k] = expected_fixed[k];
            self.alvo
                .escrever(ring + 0x3100 + k as u64 * 8, &expected[k].to_le_bytes())
                .ok();
        }
        // Tabela expected INDEXADA POR OPBYTE em ring+0x3200 (o guard
        // genérico lê expected[op] direto). 0 = slot não usado (deixa como
        // está). O jogo lazy-fill clobbers slots em plena execução (medido:
        // 0xcf E 0x28/RETURN viraram handlers errados entre dispatches).
        let exp_by_op = ring + 0x20000;
        self.alvo.escrever(exp_by_op, &[0u8; 0x800]).ok();
        for (k, &s) in guard_slots.iter().enumerate() {
            self.alvo
                .escrever(
                    exp_by_op + s as u64 * 8,
                    &expected_fixed[k].to_le_bytes(),
                )
                .ok();
        }
        // Guard GENÉRICO por opbyte — RELOCADO para a região anônima RWX do
        // ring (o slot do cave +0x4E0 tinha só 36B; a telemetria precisa de
        // mais). Chamado pelo fim do tramp_tr via E9 — rcx=tab_base e rax=op
        // byte já estabelecidos. rdx/r8/r9 são scratch (contrato já existente).
        // TELEMETRIA por dispatch: op, target resolvido, expected, current
        // (pré-reparo), contador, nº de reparos e pc — responde "para onde o
        // dispatch de um op foi" no caso "1 dispatch e silêncio".
        //   48 ba <exp_by_op>      movabs rdx,exp_by_op   (10B)
        //   4c 8b 04 c2            mov (%rdx,%rax,8),%r8 (4B) expected[op]
        //   4d 85 c0               test %r8,%r8          (3B)
        //   74 ..                  je done               (2B)
        //   4c 8b 0c c1            mov (%rcx,%rax,8),%r9 (4B) atual
        //   4d 39 c8               cmp %r9,%r8           (3B)
        //   74 ..                  je done               (2B)
        //   4c 89 04 c1            mov %r8,(%rcx,%rax,8) (4B) restaura
        //   [57 48 bf <gtel+0x28> 48 ff 07 5f]  incq reparos
        // done:
        //   [57 48 bf <gtel> 48 89 07 48 8b 14 c1 48 89 57 08
        //    4c 89 47 10 4c 89 4f 18 48 ff 47 20 4c 89 5f 30 5f]
        //   ff 24 c1               jmp *(%rcx,%rax,8)    (3B)
        let tramp_guard = ring + 0x10500;
        // Prova de que as ESCRITAS da tabela expected sobreviveram ao resto do
        // setup: lidas como artefatos no self-check (acima). Regressão medida:
        // no dispatch, expected[0x3a] já foi lido como ponteiro de heap do jogo
        // -> o guard "reparou" a tabela VM2 para lixo -> salto -> VM some.
        let exp28v = expected_fixed[0].to_le_bytes().to_vec();
        let exp3av = expected_fixed[6].to_le_bytes().to_vec();
        let gtel = ring + 0x21000; // op | target | exp | cur | count | repairs | pc (movido de 0x3A00)
        let mut tg: Vec<u8> = vec![0x48, 0xba];
        tg.extend_from_slice(&exp_by_op.to_le_bytes());
        tg.extend_from_slice(&[0x4d, 0x8b, 0x04, 0xc2]); // mov (%rdx,%rax,8),%r8
        tg.extend_from_slice(&[0x4d, 0x85, 0xc0]); // test %r8,%r8
        let je1 = tg.len();
        tg.extend_from_slice(&[0x74, 0x00]);
        // Defesa: só faz "reparo" se o esperado for um endereço plausível do
        // próprio .so ([base, base+0x6dad000)). Valor corrompido (hash,
        // ponteiro de heap, 0x2653181878 medido em 2 runs) NÃO é enforced —
        // a entrada correta da tabela VM2 permanece e o dispatch segue.
        tg.extend_from_slice(&[0x48, 0xba]);
        tg.extend_from_slice(&self.alvo.base.to_le_bytes());
        tg.extend_from_slice(&[0x49, 0x39, 0xd0]); // cmp %r8,%rdx (r8 - base)
        let jb1 = tg.len();
        tg.extend_from_slice(&[0x72, 0x00]); // jb skip (r8 < base)
        tg.extend_from_slice(&[0x48, 0xba]);
        tg.extend_from_slice(&(self.alvo.base + 0x6dad000).to_le_bytes());
        tg.extend_from_slice(&[0x49, 0x39, 0xd0]); // cmp %r8,%rdx (r8 - hi)
        let ja1 = tg.len();
        tg.extend_from_slice(&[0x77, 0x00]); // ja skip (r8 > hi)
        tg.extend_from_slice(&[0x4c, 0x8b, 0x0c, 0xc1]); // mov (%rcx,%rax,8),%r9
        tg.extend_from_slice(&[0x4d, 0x39, 0xc8]);
        let je2 = tg.len();
        tg.extend_from_slice(&[0x74, 0x00]);
        tg.extend_from_slice(&[0x4c, 0x89, 0x04, 0xc1]);
        tg.extend_from_slice(&[0x57]); // push %rdi
        tg.extend_from_slice(&[0x48, 0xbf]);
        tg.extend_from_slice(&(gtel + 0x28).to_le_bytes());
        tg.extend_from_slice(&[0x48, 0xff, 0x07]); // incq (%rdi) reparos
        tg.extend_from_slice(&[0x5f]); // pop %rdi
        let done_off = tg.len();
        tg.extend_from_slice(&[0x57]); // push %rdi
        tg.extend_from_slice(&[0x48, 0xbf]);
        tg.extend_from_slice(&gtel.to_le_bytes());
        tg.extend_from_slice(&[0x48, 0x89, 0x07]); // mov %rax,(%rdi) op
        tg.extend_from_slice(&[0x48, 0x8b, 0x14, 0xc1]); // mov (%rcx,%rax,8),%rdx
        tg.extend_from_slice(&[0x48, 0x89, 0x57, 0x08]); // target
        tg.extend_from_slice(&[0x4c, 0x89, 0x47, 0x10]); // exp
        tg.extend_from_slice(&[0x4c, 0x89, 0x4f, 0x18]); // cur
        tg.extend_from_slice(&[0x48, 0xff, 0x47, 0x20]); // incq count
        tg.extend_from_slice(&[0x4c, 0x89, 0x5f, 0x30]); // pc = r11
        tg.extend_from_slice(&[0x5f]); // pop %rdi
        tg.extend_from_slice(&[0xff, 0x24, 0xc1]);
        // je1/je2/jb1/ja1 saltam p/ done (telemetria). rel8 = done_off-(pos+2).
        tg[je1 + 1] = (done_off - (je1 + 2)) as u8;
        tg[je2 + 1] = (done_off - (je2 + 2)) as u8;
        tg[jb1 + 1] = (done_off - (jb1 + 2)) as u8;
        tg[ja1 + 1] = (done_off - (ja1 + 2)) as u8;
        self.alvo
            .escrever(tramp_guard, &tg)
            .map_err(|e| ErroMotor::Io(format!("tramp guard: {e}")))?;
        log.push(format!(
            "guard VM2 genérico: tramp={tramp_guard:#x} len={} gtel={gtel:#x} esperado[0x28]={e28:#x} esperado[0xcf]={ecf:#x}",
            tg.len(),
            e28 = expected_fixed[0],
            ecf = expected_fixed[2]
        ));
        // Trampolins de trace: (1) epílogo comum 35fa168 (`add $4,%r11;
        // lea 35fa105; jmp *rax`) — todo handler que avança pc+4 passa aqui;
        // grava o pc ANTES do add em ring+0x3000. (2) retomada Lua 35fbdb0
        // (r11 já = codeentry do filho) grava em ring+0x3008.
        let slot_epi = ring + 0x3000;
        let slot_re = ring + 0x3008;
        let tramp_epi = self.alvo.base + 0x6da9ec0 + 0x80;
        // re (21B) x lf (28B) em +0xD8/+0xE0 = sobreposição de 13B (o lf,
        // escrito depois, comia a cauda do re -> gpf no walk de CallInfo
        // 271ebed). Vai para a região anônima RWX do ring.
        let tramp_re = ring + 0x10200;
        // (1) E9 rel32 em 35fa168 -> tramp_epi
        let p_epi = self.alvo.base + 0x35fa168;
        let d_epi = (tramp_epi - (p_epi + 5)) as i32;
        let mut pe: Vec<u8> = vec![0xe9];
        pe.extend_from_slice(&d_epi.to_le_bytes());
        self.alvo
            .escrever(p_epi, &pe)
            .map_err(|e| ErroMotor::Io(format!("patch epi: {e}")))?;
        // tramp_epi: movabs rax,slot; mov %r11,(%rax); add $4,%r11; jmp 35fa105
        let mut te: Vec<u8> = vec![0x48, 0xb8];
        te.extend_from_slice(&slot_epi.to_le_bytes());
        te.extend_from_slice(&[0x4c, 0x89, 0x18]);
        te.extend_from_slice(&[0x49, 0x83, 0xc3, 0x04]);
        te.push(0xe9);
        te.extend_from_slice(
            &((self.alvo.base + 0x35fa105u64 - (tramp_epi + te.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_epi, &te)
            .map_err(|e| ErroMotor::Io(format!("tramp epi: {e}")))?;
        // (2) E9 rel32 em 35fbdb0 -> tramp_re
        let p_re = self.alvo.base + 0x35fbdb0;
        let d_re = (tramp_re - (p_re + 5)) as i32;
        let mut pr_: Vec<u8> = vec![0xe9];
        pr_.extend_from_slice(&d_re.to_le_bytes());
        self.alvo
            .escrever(p_re, &pr_)
            .map_err(|e| ErroMotor::Io(format!("patch re: {e}")))?;
        // tramp_re: movabs rax,slot; mov %r11,(%rax); mov %r15,%r12; jmp 35fa105
        let mut tr_: Vec<u8> = vec![0x48, 0xb8];
        tr_.extend_from_slice(&slot_re.to_le_bytes());
        tr_.extend_from_slice(&[0x4c, 0x89, 0x18]);
        tr_.extend_from_slice(&[0x4c, 0x89, 0xfd]);
        tr_.push(0xe9);
        tr_.extend_from_slice(
            &((self.alvo.base + 0x35fa105u64 - (tramp_re + tr_.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_re, &tr_)
            .map_err(|e| ErroMotor::Io(format!("tramp re: {e}")))?;
        log.push(format!(
            "trace: epi@{p_epi:#x}->tramp {tramp_epi:#x} slot {slot_epi:#x}; re@{p_re:#x}->tramp {tramp_re:#x} slot {slot_re:#x}"
        ));
        // Trace completo: patch em 35fa156 (table jump — TODA instrução
        // passa por aqui). Grava histórico de pcs em ring+0x4000 (256 slots)
        // + último pc (0x3038) + último byte0 (0x3040) + contador (0x3048).
        let slot_hist = ring + 0x4000;
        let slot_last = ring + 0x3038;
        let slot_b0 = ring + 0x3040;
        let slot_cnt = ring + 0x3048;
        let tramp_tr = self.alvo.base + 0x6da9ec0 + 0x1c0;
        let p_tr = self.alvo.base + 0x35fa156;
        // BISEÇÃO: restaura os bytes originais de 35fa156 (sem E9) — o
        // trampoline só roda se LUARIA_TR=1.
        let mut pe_tr: Vec<u8> = if std::env::var("LUARIA_TR_OFF").is_err() {
            let mut v = vec![0xe9];
            v.extend_from_slice(&((tramp_tr - (p_tr + 5)) as i32).to_le_bytes());
            v
        } else {
            vec![
                0x41, 0x0f, 0xb6, 0x03, // movzbl (%r11),%eax
                0x48, 0x8d, 0x0d, 0x5f, 0x22, 0x89, 0x03, // lea 6e8c3c0,%rcx
                0x4c, 0x8b, 0x6d, 0x80, // mov -0x80(%rbp),%r13
                0xff, 0x24, 0xc1, // jmp *(%rcx,%rax,8)
            ]
        };
        self.alvo
            .escrever(p_tr, &pe_tr)
            .map_err(|e| ErroMotor::Io(format!("patch tr: {e}")))?;
        let mut te_tr: Vec<u8> = Vec::new();
        // Marcador precoce: prova que o tramp chegou (antes de qualquer
        // outra store) em ring+0x3068.
        te_tr.extend_from_slice(&[0x48, 0xbb]); // movabs rbx,slot3068
        te_tr.extend_from_slice(&(ring + 0x3068).to_le_bytes());
        te_tr.extend_from_slice(&[0xff, 0x03]); // incq (%rbx)
        te_tr.extend_from_slice(&[0x48, 0xb9]); // movabs rcx,cnt
        te_tr.extend_from_slice(&slot_cnt.to_le_bytes());
        te_tr.extend_from_slice(&[0x48, 0x8b, 0x01]); // mov (%rcx),%rax
        te_tr.extend_from_slice(&[0x48, 0xff, 0xc0]); // inc %rax
        te_tr.extend_from_slice(&[0x48, 0x89, 0x01]); // mov %rax,(%rcx)
        te_tr.extend_from_slice(&[0x25, 0xff, 0x00, 0x00, 0x00]); // and $0xff,%eax
        te_tr.extend_from_slice(&[0xc1, 0xe0, 0x03]); // shl $3,%eax
        te_tr.extend_from_slice(&[0x48, 0xba]); // movabs rdx,hist
        te_tr.extend_from_slice(&slot_hist.to_le_bytes());
        te_tr.extend_from_slice(&[0x48, 0x01, 0xd0]); // add %rdx,%rax
        te_tr.extend_from_slice(&[0x4c, 0x89, 0x18]); // mov %r11,(%rax)  hist[i]=pc
        te_tr.extend_from_slice(&[0x48, 0xb9]); // movabs rcx,last
        te_tr.extend_from_slice(&slot_last.to_le_bytes());
        te_tr.extend_from_slice(&[0x4c, 0x89, 0x19]); // mov %r11,(%rcx)
        // Captura SEGURA (sem deref): [rbp-0xa0] (base do env somada a aux*16).
        // O deref de [r12+0x10] foi REMOVIDO — no primeiro dispatch r12 pode
        // ainda ser lixo; o tracer morria ali (b0 nunca gravado -> slot stale 0,
        // last_pc já gravado) e o VM saía cedo. Regressão da instrumentação.
        te_tr.extend_from_slice(&[0x48, 0x8b, 0x85, 0x60, 0xff, 0xff, 0xff]); // mov -0xa0(%rbp),%rax
        te_tr.extend_from_slice(&[0x48, 0xba]); // movabs rdx,slot_env_cb
        te_tr.extend_from_slice(&(ring + 0x3310).to_le_bytes());
        te_tr.extend_from_slice(&[0x48, 0x89, 0x02]); // mov %rax,(%rdx)
        te_tr.extend_from_slice(&[0x41, 0x0f, 0xb6, 0x03]); // movzbl (%r11),%eax
        te_tr.extend_from_slice(&[0x48, 0xba]); // movabs rdx,b0
        te_tr.extend_from_slice(&slot_b0.to_le_bytes());
        te_tr.extend_from_slice(&[0x48, 0x89, 0x02]); // mov %eax,(%rdx)
        te_tr.extend_from_slice(&[0x48, 0xb9]); // movabs rcx,tab_base
        te_tr.extend_from_slice(&tab_base.to_le_bytes());
        te_tr.extend_from_slice(&[0x4c, 0x8b, 0x6d, 0x80]); // mov -0x80(%rbp),%r13
        // Fim: E9 -> guard VM2 (restaura tab[0xcf] se clobberado e salta
        // p/ handler via jmp *(%rcx,%rax,8) no fim do guard).
        te_tr.push(0xe9);
        te_tr.extend_from_slice(
            &((tramp_guard - (tramp_tr + te_tr.len() as u64 + 4)) as i32).to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_tr, &te_tr)
            .map_err(|e| ErroMotor::Io(format!("tramp tr: {e}")))?;
        log.push(format!(
            "trace completo: p_tr={p_tr:#x} tramp={tramp_tr:#x} hist={slot_hist:#x} bytes={}",
            hex(&te_tr)
        ));
        // Marcador de entrada do prologo VM2 (35fa0a5): conta chamadas e
        // grava rdi=L em ring+0x3050/0x3058.
        let slot_pro = ring + 0x3050;
        let slot_l = ring + 0x3058;
        let tramp_pro = self.alvo.base + 0x6da9ec0 + 0x240;
        let p_pro = self.alvo.base + 0x35fa0a5;
        let mut pe_pro: Vec<u8> = vec![0xe9];
        pe_pro.extend_from_slice(&((tramp_pro - (p_pro + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_pro, &pe_pro)
            .map_err(|e| ErroMotor::Io(format!("patch pro: {e}")))?;
        let mut te_pro: Vec<u8> = vec![0x48, 0xb9];
        te_pro.extend_from_slice(&slot_pro.to_le_bytes());
        te_pro.extend_from_slice(&[0xff, 0x01]); // incq (%rcx)
        te_pro.extend_from_slice(&[0x48, 0xba]);
        te_pro.extend_from_slice(&slot_l.to_le_bytes());
        te_pro.extend_from_slice(&[0x48, 0x89, 0x3a]); // mov %rdi,(%rdx)
        // Replay fiel dos 5B destruídos pelo E9 (0x35fa0a5..0x35fa0a9):
        //   55          push %rbp
        //   48 89 e5    mov %rsp,%rbp
        //   41 57       push %r15   (só o 41 foi clobberado; o tramp o repõe)
        // retoma em 0x35fa0ab (push %r14, intacto). O replay antigo ia para
        // 0x35fa0a6 = meio do rel32 do E9 -> instruções lixo -> morte na entrada.
        te_pro.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x41, 0x57]);
        te_pro.push(0xe9);
        te_pro.extend_from_slice(
            &((self.alvo.base + 0x35fa0abu64 - (tramp_pro + te_pro.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_pro, &te_pro)
            .map_err(|e| ErroMotor::Io(format!("tramp pro: {e}")))?;
        // Marcador fim-do-prologo: 35fa0ff (`jmp *-0xd0(%rbp)`, 6B) -> E9
        // conta em ring+0x3060 e replaya o jmp (rbp-relativo, transportável).
        let slot_fimpro = ring + 0x3060;
        let tramp_fimpro = self.alvo.base + 0x6da9ec0 + 0x280;
        let p_fimpro = self.alvo.base + 0x35fa0ff;
        let mut pe_fp: Vec<u8> = vec![0xe9];
        pe_fp.extend_from_slice(&((tramp_fimpro - (p_fimpro + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_fimpro, &pe_fp)
            .map_err(|e| ErroMotor::Io(format!("patch fp: {e}")))?;
        let mut te_fp: Vec<u8> = vec![0x48, 0xb9];
        te_fp.extend_from_slice(&slot_fimpro.to_le_bytes());
        te_fp.extend_from_slice(&[0xff, 0x01]); // incq (%rcx)
        te_fp.extend_from_slice(&[0xff, 0xa5, 0x30, 0xff, 0xff, 0xff]); // jmp *-0xd0(%rbp)
        self.alvo
            .escrever(tramp_fimpro, &te_fp)
            .map_err(|e| ErroMotor::Io(format!("tramp fp: {e}")))?;
        // Marcador NEWCLOSURE: em 35fb3a8 (rax = closure recém-criada) grava
        // ponteiro em ring+0x3020 e byte3 (shape) em ring+0x3028.
        let slot_nc = ring + 0x3020;
        let slot_nc3 = ring + 0x3028;
        let tramp_nc = self.alvo.base + 0x6da9ec0 + 0x100;
        let p_nc = self.alvo.base + 0x35fb3a8;
        let mut pe_nc: Vec<u8> = vec![0xe9];
        pe_nc.extend_from_slice(&((tramp_nc - (p_nc + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc, &pe_nc)
            .map_err(|e| ErroMotor::Io(format!("patch nc: {e}")))?;
        let mut te_nc: Vec<u8> = vec![0x48, 0xb9];
        te_nc.extend_from_slice(&slot_nc.to_le_bytes());
        te_nc.extend_from_slice(&[0x48, 0x89, 0x01]); // mov %rax,(%rcx)
        te_nc.extend_from_slice(&[0x48, 0xba]);
        te_nc.extend_from_slice(&slot_nc3.to_le_bytes());
        te_nc.extend_from_slice(&[0x0f, 0xb6, 0x70, 0x03]); // movzbl 0x3(%rax),%esi
        te_nc.extend_from_slice(&[0x40, 0x88, 0x32]); // mov %sil,(%rdx)
        te_nc.extend_from_slice(&[0x48, 0x8b, 0x95, 0x68, 0xff, 0xff, 0xff]); // replay mov -0x98(%rbp),%rdx
        te_nc.push(0xe9);
        te_nc.extend_from_slice(
            &((self.alvo.base + 0x35fb3afu64 - (tramp_nc + te_nc.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc, &te_nc)
            .map_err(|e| ErroMotor::Io(format!("tramp nc: {e}")))?;
        // Marcador std-CALL frame-setup: em 35fbc06 grava fn=r15 em ring+0x3010
        // e replaya os 11B originais até o je 35fbd2b.
        let slot_fn = ring + 0x3010;
        let tramp_c06 = self.alvo.base + 0x6da9ec0 + 0x140;
        let p_c06 = self.alvo.base + 0x35fbc06;
        let mut pe_c06: Vec<u8> = vec![0xe9];
        pe_c06.extend_from_slice(&((tramp_c06 - (p_c06 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_c06, &pe_c06)
            .map_err(|e| ErroMotor::Io(format!("patch c06: {e}")))?;
        let mut te_c06: Vec<u8> = vec![0x48, 0xb9];
        te_c06.extend_from_slice(&slot_fn.to_le_bytes());
        te_c06.extend_from_slice(&[0x4c, 0x89, 0x39]); // mov %r15,(%rcx)
        te_c06.extend_from_slice(&[0x49, 0x89, 0x5e, 0x18]); // mov %rbx,0x18(%r14)
        te_c06.extend_from_slice(&[0x31, 0xc0]); // xor %eax,%eax
        te_c06.extend_from_slice(&[0x41, 0x80, 0x7f, 0x03, 0x00]); // cmpb $0,0x3(%r15)
        te_c06.push(0x0f);
        te_c06.push(0x84); // je rel32 -> 35fbd2b
        te_c06.extend_from_slice(
            &((self.alvo.base + 0x35fbd2bu64 - (tramp_c06 + te_c06.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        // bit0 SET (closure C, ex. print): o je NÃO é tomado e o original
        // continua em 35fbc17 (`mov %rax,0x10(%r14)`). Sem este e9 o tramp
        // caía nos bytes residuais do malloc_hook -> caminho caótico.
        te_c06.push(0xe9);
        te_c06.extend_from_slice(
            &((self.alvo.base + 0x35fbc17u64 - (tramp_c06 + te_c06.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_c06, &te_c06)
            .map_err(|e| ErroMotor::Io(format!("tramp c06: {e}")))?;
        // Marcador tryfuncTM entry: em 35fbe25 grava rbx=&R[A] em ring+0x3018.
        let slot_tne = ring + 0x3018;
        let tramp_tne = self.alvo.base + 0x6da9ec0 + 0x180;
        let p_tne = self.alvo.base + 0x35fbe25;
        let mut pe_tne: Vec<u8> = vec![0xe9];
        pe_tne.extend_from_slice(&((tramp_tne - (p_tne + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_tne, &pe_tne)
            .map_err(|e| ErroMotor::Io(format!("patch tne: {e}")))?;
        let mut te_tne: Vec<u8> = vec![0x48, 0xba];
        te_tne.extend_from_slice(&slot_tne.to_le_bytes());
        te_tne.extend_from_slice(&[0x48, 0x89, 0x1a]); // mov %rbx,(%rdx)
        te_tne.extend_from_slice(&[0x4c, 0x89, 0x58, 0x20]); // replay mov %r11,0x20(%rax)
        te_tne.push(0xe9);
        te_tne.extend_from_slice(
            &((self.alvo.base + 0x35fbe29u64 - (tramp_tne + te_tne.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_tne, &te_tne)
            .map_err(|e| ErroMotor::Io(format!("tramp tne: {e}")))?;
        // Marcador de RE-ENTRADA Lua (35fbda5, `mov %rcx,-0xa0(%rbp)` logo
        // após rcx=[proto+0x20]): grava rcx (=novo -0xa0, const base de f) e
        // r10 (=reg base [L+0x28]) em ring+0x3180/0x3188. É o ÚLTIMO valor
        // antes da morte de f -> isola se o crash do LOADK de f é const-base
        // (-0xa0=0 -> movups de null) ou reg-base (r10=0 -> write de null).
        // E9 em 35fbda5 (5B) destrói os 5 primeiros bytes do mov de 7B;
        // trampoline replaya o mov completo e volta a 35fbdac.
        let slot_re_cb = ring + 0x3180;
        let tramp_cb = self.alvo.base + 0x6da9ec0 + 0x360;
        let p_cb = self.alvo.base + 0x35fbda5;
        let mut pe_cb: Vec<u8> = vec![0xe9];
        pe_cb.extend_from_slice(&((tramp_cb - (p_cb + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_cb, &pe_cb)
            .map_err(|e| ErroMotor::Io(format!("patch re-entry cb: {e}")))?;
        // O jogo clobbers [proto+0x20] (const base) no meio do run (medido:
        // 0 durante a re-entrada de f, envs_base post-mortem). Forçamos
        // -0xa0 = ring+0x3198 (const base estável do callee Lua, gravada no
        // setup) em vez de [rax+0x20]. Logs: rcx(velho)/r10/rax em 0x3180+.
        let mut te_cb: Vec<u8> = vec![0x49, 0xb8];
        te_cb.extend_from_slice(&slot_re_cb.to_le_bytes()); // movabs r8,slot
        te_cb.extend_from_slice(&[0x4d, 0x89, 0x50, 0x08]); // mov %r10,0x8(%r8) (reg base)
        te_cb.extend_from_slice(&[0x49, 0x89, 0x40, 0x10]); // mov %rax,0x10(%r8) (proto=fn+0x18)
        te_cb.extend_from_slice(&[0x48, 0xb9]); // movabs rcx,ring+0x3198
        te_cb.extend_from_slice(&(ring + 0x3198).to_le_bytes());
        te_cb.extend_from_slice(&[0x48, 0x8b, 0x09]); // mov (%rcx),%rcx  = const base estável
        te_cb.extend_from_slice(&[0x49, 0x89, 0x08]); // mov %rcx,(%r8)  log FORÇADO em 0x3180
        te_cb.extend_from_slice(&[0x48, 0x89, 0x8d, 0x60, 0xff, 0xff, 0xff]); // mov %rcx,-0xa0(%rbp)
        te_cb.push(0xe9);
        te_cb.extend_from_slice(
            &((self.alvo.base + 0x35fbdacu64 - (tramp_cb + te_cb.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_cb, &te_cb)
            .map_err(|e| ErroMotor::Io(format!("tramp cb: {e}")))?;
        // Sonda -0xa0 logo APÓS a força (35fbdac, `mov 0x28(%rax),%r11`):
        // grava -0xa0(%rbp) em ring+0x31b8. Se = envs_base aqui mas 0 no
        // LOADK (lk2), a queda acontece no stub/dispatch. Trampoline em
        // AX+0x290 (espaço livre 0x290..0x300).
        let slot_probe = ring + 0x31b8;
        // Bloco livre AX 0x292..0x300 (tramp_fimpro termina 0x291, tramp_mid
        // começa 0x300): probe/res/tft empacotados sem sobrepor.
        // probe (39B) não cabe em 0x2d4: o ent (26B, escrito depois) em 0x2e0
        // sobrescrevia a cauda dele (primeiro_diff=12 no self-check) — e o
        // probe é justamente o tramp do re-entry do resolver (35fbdac), o
        // caminho que os runs que falham tomam após o miss do GETGLOBAL.
        let tramp_probe = ring + 0x10100;
        let p_probe = self.alvo.base + 0x35fbdac;
        let mut pe_probe: Vec<u8> = vec![0xe9];
        pe_probe.extend_from_slice(&((tramp_probe - (p_probe + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_probe, &pe_probe)
            .map_err(|e| ErroMotor::Io(format!("patch probe: {e}")))?;
        let stub_abs = self.alvo.base + 0x35fa105;
        let mut te_probe: Vec<u8> = vec![0x48, 0xb9]; // movabs rcx,slot
        te_probe.extend_from_slice(&slot_probe.to_le_bytes());
        te_probe.extend_from_slice(&[0x48, 0x8b, 0x95, 0x60, 0xff, 0xff, 0xff]); // mov -0xa0(%rbp),%rdx
        te_probe.extend_from_slice(&[0x48, 0x89, 0x11]); // mov %rdx,(%rcx)
        te_probe.extend_from_slice(&[0x4c, 0x8b, 0x58, 0x28]); // replay mov 0x28(%rax),%r11
        te_probe.extend_from_slice(&[0x4d, 0x89, 0xfc]); // mov %r15,%r12
        te_probe.extend_from_slice(&[0x48, 0xb8]); // movabs rax,stub
        te_probe.extend_from_slice(&stub_abs.to_le_bytes());
        te_probe.extend_from_slice(&[0xff, 0xe0]); // jmp *%rax
        self.alvo
            .escrever(tramp_probe, &te_probe)
            .map_err(|e| ErroMotor::Io(format!("tramp probe: {e}")))?;
        // tramp_ret removido (C-ret nunca dispara): 35fbc94 volta ao original
        // `mov -0x90(%rbp),%r11` e o espaço AX+0x380 fica livre.
        self.alvo
            .escrever(self.alvo.base + 0x35fbc94, &[0x4c, 0x8b, 0x9d, 0x70, 0xff, 0xff, 0xff])
            .map_err(|e| ErroMotor::Io(format!("revert ret: {e}")))?;
        // Marcador LOADK (35fa219, `mov -0xa0(%rbp),%rdx`): loga -0xa0/r10/pc
        // em ring+0x31a0/0x31a8/0x31b0. O ÚLTIMO com pc=code_base+0 é o LOADK
        // de f -> mostra se a const-base forçada chegou e se r10 é válido no
        // write. E9 destrói os 5 primeiros bytes do mov de 7B; tramp replaya.
        let slot_lk = ring + 0x31a0;
        let tramp_lk2 = self.alvo.base + 0x6da9ec0 + 0x390;
        let p_lk2 = self.alvo.base + 0x35fa219;
        let mut pe_lk2: Vec<u8> = vec![0xe9];
        pe_lk2.extend_from_slice(&((tramp_lk2 - (p_lk2 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_lk2, &pe_lk2)
            .map_err(|e| ErroMotor::Io(format!("patch lk2: {e}")))?;
        let mut te_lk2: Vec<u8> = vec![0x48, 0x8b, 0x95, 0x60, 0xff, 0xff, 0xff]; // replay mov -0xa0(%rbp),%rdx
        te_lk2.extend_from_slice(&[0x49, 0xb8]); // movabs r8,slot
        te_lk2.extend_from_slice(&slot_lk.to_le_bytes());
        te_lk2.extend_from_slice(&[0x49, 0x89, 0x10]); // mov %rdx,(%r8)  -0xa0 (reg=rdx->REX.R=0,rm=r8->REX.B=1)
        te_lk2.extend_from_slice(&[0x4d, 0x89, 0x50, 0x08]); // mov %r10,0x8(%r8) reg base
        te_lk2.extend_from_slice(&[0x4d, 0x89, 0x58, 0x10]); // mov %r11,0x10(%r8) pc
        te_lk2.push(0xe9);
        te_lk2.extend_from_slice(
            &((self.alvo.base + 0x35fa220u64 - (tramp_lk2 + te_lk2.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_lk2, &te_lk2)
            .map_err(|e| ErroMotor::Io(format!("tramp lk2: {e}")))?;
        // Marcador NEWCLOSURE interno: em 35fb389 (logo após rbx=flat[D])
        // grava r11 (pc) em ring+0x3088 e r12 em ring+0x3090 — bissecção
        // da morte dentro do handler (flat load vs newLclosure call).
        let slot_ncpc = ring + 0x3088;
        let slot_ncr12 = ring + 0x3090;
        // +0x440: nc5 (+0x400, 41B -> termina +0x429) não colide.
        let tramp_nc2 = self.alvo.base + 0x6da9ec0 + 0x440;
        let p_nc2 = self.alvo.base + 0x35fb389;
        let mut pe_nc2: Vec<u8> = vec![0xe9];
        pe_nc2.extend_from_slice(&((tramp_nc2 - (p_nc2 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc2, &pe_nc2)
            .map_err(|e| ErroMotor::Io(format!("patch nc2: {e}")))?;
        let mut te_nc2: Vec<u8> = vec![0x48, 0xba];
        te_nc2.extend_from_slice(&slot_ncpc.to_le_bytes());
        te_nc2.extend_from_slice(&[0x4c, 0x89, 0x1a]); // mov %r11,(%rdx)
        te_nc2.extend_from_slice(&[0x48, 0xba]);
        te_nc2.extend_from_slice(&slot_ncr12.to_le_bytes());
        te_nc2.extend_from_slice(&[0x49, 0x89, 0x22]); // mov %r12,(%rdx)
        // r12 = *[[ci+0x18]] vem 0 no frame sintético do motor -> o handler
        // lê [r12+0x10] (upvals arg de newLclosure) e SEGVa em [0x10].
        // Força r12 = ring+0x3fc0 (scratch zerado; [r12+0x10]=0 = upvals
        // NULL, ok com nups=0).
        te_nc2.extend_from_slice(&[0x48, 0xb8]);
        te_nc2.extend_from_slice(&(ring + 0x3fc0).to_le_bytes());
        te_nc2.extend_from_slice(&[0x4c, 0x89, 0xc2]); // mov %rax,%r12
        // Zera [r12+0x10] explicitamente (scratch pode não ser zeroado):
        // handler lê rdx=[r12+0x10] como arg upvals de newLclosure.
        te_nc2.extend_from_slice(&[0x48, 0xc7, 0x40, 0x10, 0x00, 0x00, 0x00, 0x00]);
        // Replay do instr original destruído pelo E9: mov %r11,-0x90(%rbp)
        // (7B em 35fb389..35fb38f). Sem isto o tramp saltava para 0x35fb389
        // = o próprio E9 -> loop infinito (motor travado em waitpid).
        te_nc2.extend_from_slice(&[0x4c, 0x89, 0x9d, 0x70, 0xff, 0xff, 0xff]);
        te_nc2.push(0xe9);
        // Retoma em 35fb390 (`mov %r11,0x20(%rcx)` = ci->savedpc).
        te_nc2.extend_from_slice(
            &((self.alvo.base + 0x35fb390u64 - (tramp_nc2 + te_nc2.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc2, &te_nc2)
            .map_err(|e| ErroMotor::Io(format!("tramp nc2: {e}")))?;
        // Bissecção fina do NEWCLOSURE. Layout original:
        //   35fb374: mov 0x8(%r13),%rcx   (4B)
        //   35fb378: mov 0x10(%rcx),%rdx  (4B)
        //   35fb37c: mov 0x48(%rdx),%rdx  (4B)
        //   35fb380: sar $0x10,%eax       (3B)
        //   35fb383: cltq                 (2B)
        // nc3 E9 em 35fb374 (5B -> 374..378): tramp grava ci em ring+0x3098,
        // replaya os dois movs, salta p/ 35fb37c. nc4 E9 em 35fb37c (5B ->
        // 37c..380): tramp grava [ci+0x10] em ring+0x30a0, replaya mov 0x48
        // + sar, salta p/ 35fb383 (cltq intacto). Sem sobreposição: nc3 usa
        // 374..378, gap morto 379..37b (rel32 do nc3), nc4 37c..380.
        let slot_ci = ring + 0x3098;
        let slot_obj = ring + 0x30a0;
        let tramp_nc3 = self.alvo.base + 0x6da9ec0 + 0x3c0;
        let p_nc3 = self.alvo.base + 0x35fb374;
        let mut pe_nc3: Vec<u8> = vec![0xe9];
        pe_nc3.extend_from_slice(&((tramp_nc3 - (p_nc3 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc3, &pe_nc3)
            .map_err(|e| ErroMotor::Io(format!("patch nc3: {e}")))?;
        let mut te_nc3: Vec<u8> = vec![0x48, 0xba];
        te_nc3.extend_from_slice(&slot_ci.to_le_bytes());
        te_nc3.extend_from_slice(&[0x48, 0x89, 0x0a]); // mov %rcx,(%rdx)
        te_nc3.extend_from_slice(&[0x49, 0x8b, 0x4d, 0x08]); // replay mov 0x8(%r13),%rcx
        te_nc3.extend_from_slice(&[0x48, 0x89, 0x0a]); // mov %rcx,(%rdx) (re-grava c/ valor novo)
        te_nc3.extend_from_slice(&[0x48, 0x8b, 0x51, 0x10]); // replay mov 0x10(%rcx),%rdx
        te_nc3.push(0xe9);
        te_nc3.extend_from_slice(
            &((self.alvo.base + 0x35fb37cu64 - (tramp_nc3 + te_nc3.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc3, &te_nc3)
            .map_err(|e| ErroMotor::Io(format!("tramp nc3: {e}")))?;
        let tramp_nc4 = self.alvo.base + 0x6da9ec0 + 0x3e0;
        let p_nc4 = self.alvo.base + 0x35fb37c;
        let mut pe_nc4: Vec<u8> = vec![0xe9];
        pe_nc4.extend_from_slice(&((tramp_nc4 - (p_nc4 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc4, &pe_nc4)
            .map_err(|e| ErroMotor::Io(format!("patch nc4: {e}")))?;
        // rax carrega word0 (o sar $0x10 em 35fb380 extrai D=word0>>16) —
        // NÃO clobberar rax aqui. Usa r8 como scratch p/ gravar [ci+0x10]
        // em slot_obj. Bug anterior: movabs rax,slot_obj destruía word0 ->
        // sar dava D lixo -> rbx=flat[lixo]=0 -> fault em movzbl 0x3(%rbx).
        let mut te_nc4: Vec<u8> = vec![0x49, 0xb8]; // movabs r8, slot_obj
        te_nc4.extend_from_slice(&slot_obj.to_le_bytes());
        te_nc4.extend_from_slice(&[0x49, 0x89, 0x10]); // mov %rdx,(%r8)
        // Cadeia original [[ci+0x10]+0x48] falha: [ci+0x10]=code_base+0x6c0
        // (não &proto[pi]) -> +0x48 lê bytes de código como ponteiro.
        // Carrega flat DIRETO (movabs) — array plano já preenchido em
        // flat[i]=protos_base+i*0xC0.
        te_nc4.extend_from_slice(&[0x48, 0xba]); // movabs rdx, flat
        te_nc4.extend_from_slice(&flat.to_le_bytes());
        te_nc4.extend_from_slice(&[0xc1, 0xf8, 0x10]); // sar $0x10,%eax (D=word0>>16)
        te_nc4.push(0xe9);
        te_nc4.extend_from_slice(
            &((self.alvo.base + 0x35fb383u64 - (tramp_nc4 + te_nc4.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc4, &te_nc4)
            .map_err(|e| ErroMotor::Io(format!("tramp nc4: {e}")))?;
        // Marcador na ENTRADA do handler NEWCLOSURE (35fb358): grava r11
        // (pc) em ring+0x30a8 e replaya os 2 primeiros instrs.
        let slot_ncent = ring + 0x30a8;
        let tramp_nc5 = self.alvo.base + 0x6da9ec0 + 0x400;
        let p_nc5 = self.alvo.base + 0x35fb358;
        let mut pe_nc5: Vec<u8> = vec![0xe9];
        pe_nc5.extend_from_slice(&((tramp_nc5 - (p_nc5 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc5, &pe_nc5)
            .map_err(|e| ErroMotor::Io(format!("patch nc5: {e}")))?;
        let mut te_nc5: Vec<u8> = vec![0x48, 0xb8];
        te_nc5.extend_from_slice(&slot_ncent.to_le_bytes());
        te_nc5.extend_from_slice(&[0x4c, 0x89, 0x38]); // mov %r15,(%rax)?? não: r11
        te_nc5.clear();
        te_nc5.extend_from_slice(&[0x48, 0xb8]);
        te_nc5.extend_from_slice(&slot_ncent.to_le_bytes());
        te_nc5.extend_from_slice(&[0x4c, 0x89, 0x18]); // mov %r11,(%rax)
        te_nc5.extend_from_slice(&[0x48, 0xba]); // movabs rdx,ring+0x30b0
        te_nc5.extend_from_slice(&(ring + 0x30b0).to_le_bytes());
        te_nc5.extend_from_slice(&[0x4c, 0x89, 0x2a]); // mov %r13,(%rdx)
        // Captura G: ring+0x30c8 guarda o G lido na ENTRADA do stdCALL
        // (35fbb58: rcx=[L+0x18], válido — o hook check dereferencia [G+0x690]).
        // Entre o stdCALL e o NEWCLOSURE alguém zera [L+0x18]; restauramos
        // antes do handler (newLclosure/alloc leem [L+0x18]).
        te_nc5.extend_from_slice(&[0x48, 0xba]);
        te_nc5.extend_from_slice(&(ring + 0x30c8).to_le_bytes());
        te_nc5.extend_from_slice(&[0x48, 0x8b, 0x3a]); // mov (%rdx),%rdi = G salvo
        te_nc5.extend_from_slice(&[0x49, 0x89, 0x7d, 0x18]); // mov %rdi,0x18(%r13)
        // replay mov %r10,-0x98(%rbp) — encoding correta 7B (4c 89 95
        // disp32=0xffffff68). O anterior (4c 89 55 98) codificava -0x68 e
        // deixava -0x98 com r10 stale -> restore pós-call errado.
        te_nc5.extend_from_slice(&[0x4c, 0x89, 0x95, 0x68, 0xff, 0xff, 0xff]);
        te_nc5.extend_from_slice(&[0x41, 0x8b, 0x03]); // replay mov (%r11),%eax
        te_nc5.push(0xe9);
        // Replay cobriu 35fb358..35fb361 (ambos os instrs); retoma em
        // 35fb362 (`add $0x4,%r11`) — não em 35fb35f (loop infinito).
        te_nc5.extend_from_slice(
            &((self.alvo.base + 0x35fb362u64 - (tramp_nc5 + te_nc5.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc5, &te_nc5)
            .map_err(|e| ErroMotor::Io(format!("tramp nc5: {e}")))?;
        // Marcador PÓS-alloc dentro de newLclosure: em 271ab1b (logo após
        // `call 35f52db` retornar; rax = objeto alocado) grava rax em
        // ring+0x30b8 e replaya mov 0x18(%r12),%rcx.
        let slot_nalloc = ring + 0x30b8;
        // nc2@0x440 tem 59B (termina 0x47b) -> nc6 sobe p/ 0x480.
        let tramp_nc6 = self.alvo.base + 0x6da9ec0 + 0x480;
        let p_nc6 = self.alvo.base + 0x271ab1b;
        let mut pe_nc6: Vec<u8> = vec![0xe9];
        pe_nc6.extend_from_slice(&((tramp_nc6 - (p_nc6 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc6, &pe_nc6)
            .map_err(|e| ErroMotor::Io(format!("patch nc6: {e}")))?;
        let mut te_nc6: Vec<u8> = vec![0x48, 0xb8];
        te_nc6.extend_from_slice(&slot_nalloc.to_le_bytes());
        te_nc6.extend_from_slice(&[0x48, 0x89, 0x02]); // mov %rax,(%rdx)?? rdx não definido
        te_nc6.clear();
        te_nc6.extend_from_slice(&[0x48, 0xba]);
        te_nc6.extend_from_slice(&slot_nalloc.to_le_bytes());
        te_nc6.extend_from_slice(&[0x48, 0x89, 0x02]); // mov %rax,(%rdx)
        te_nc6.extend_from_slice(&[0x49, 0x8b, 0x4c, 0x24, 0x18]); // replay mov 0x18(%r12),%rcx
        te_nc6.push(0xe9);
        te_nc6.extend_from_slice(
            &((self.alvo.base + 0x271ab20u64 - (tramp_nc6 + te_nc6.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc6, &te_nc6)
            .map_err(|e| ErroMotor::Io(format!("tramp nc6: {e}")))?;
        // Captura de G na entrada do stdCALL: 35fbb58 (`mov 0x18(%r13),%rcx`,
        // 4B) -> E9 p/ tramp que salva rcx=G em ring+0x30c8 e replaya.
        // nc6@0x480 tem 23B (termina 0x497) -> sc em 0x4a0.
        let tramp_sc = self.alvo.base + 0x6da9ec0 + 0x4a0;
        let p_sc = self.alvo.base + 0x35fbb58;
        let mut pe_sc: Vec<u8> = vec![0xe9];
        pe_sc.extend_from_slice(&((tramp_sc - (p_sc + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_sc, &pe_sc)
            .map_err(|e| ErroMotor::Io(format!("patch sc: {e}")))?;
        // E9 em 35fbb58 destrói o mov de 4B + byte0 do `mov 0x690(%rcx),%rcx`
        // (7B em 35fbb5c..35fbb62). Tramp: replaya o load de G, salva,
        // replaya o hook-load inteiro, salta p/ 35fbb63 (test %rcx,%rcx).
        let mut te_sc: Vec<u8> = vec![0x49, 0x8b, 0x4d, 0x18]; // mov 0x18(%r13),%rcx
        te_sc.extend_from_slice(&[0x48, 0xba]);
        te_sc.extend_from_slice(&(ring + 0x30c8).to_le_bytes());
        te_sc.extend_from_slice(&[0x48, 0x89, 0x0a]); // mov %rcx,(%rdx)
        te_sc.extend_from_slice(&[0x48, 0x8b, 0x89, 0x90, 0x06, 0x00, 0x00]); // mov 0x690(%rcx),%rcx
        te_sc.push(0xe9);
        te_sc.extend_from_slice(
            &((self.alvo.base + 0x35fbb63u64 - (tramp_sc + te_sc.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_sc, &te_sc)
            .map_err(|e| ErroMotor::Io(format!("tramp sc: {e}")))?;
        // Marcador na ENTRADA de newLclosure (271aae3): grava rdi(L) em
        // ring+0x30d0 e replaya push %rbp; mov %rsp,%rbp.
        // sc@0x4a0 tem 29B (termina 0x4bd) -> nc7 em 0x4c0.
        let tramp_nc7 = self.alvo.base + 0x6da9ec0 + 0x4c0;
        let p_nc7 = self.alvo.base + 0x271aae3;
        let mut pe_nc7: Vec<u8> = vec![0xe9];
        pe_nc7.extend_from_slice(&((tramp_nc7 - (p_nc7 + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nc7, &pe_nc7)
            .map_err(|e| ErroMotor::Io(format!("patch nc7: {e}")))?;
        // rdx = arg upvals de newLclosure -> usar rax como scratch.
        let mut te_nc7: Vec<u8> = vec![0x48, 0xb8];
        te_nc7.extend_from_slice(&(ring + 0x30d0).to_le_bytes());
        te_nc7.extend_from_slice(&[0x48, 0x89, 0x38]); // mov %rdi,(%rax)
        // E9 em 271aae3 destrói push rbp(1B)+mov rsp,rbp(3B)+byte0 de
        // push r15(271ae7). Tramp replaya os três e salta p/ 271aae9.
        te_nc7.extend_from_slice(&[0x55]); // replay push %rbp
        te_nc7.extend_from_slice(&[0x48, 0x89, 0xe5]); // replay mov %rsp,%rbp
        te_nc7.extend_from_slice(&[0x41, 0x57]); // replay push %r15
        te_nc7.push(0xe9);
        te_nc7.extend_from_slice(
            &((self.alvo.base + 0x271aae9u64 - (tramp_nc7 + te_nc7.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_nc7, &te_nc7)
            .map_err(|e| ErroMotor::Io(format!("tramp nc7: {e}")))?;
        // Marcador de retomada (35fbed2, fallthrough tag==8 pós-tryfuncTM):
        // grava [rsi] (r14=cl_u esperado) e rsi (dest) em ring+0x3158/0x3160.
        let tramp_lk = self.alvo.base + 0x6da9ec0 + 0x504;
        let p_lk = self.alvo.base + 0x35fbed2;
        let mut pe_lk: Vec<u8> = vec![0xe9];
        pe_lk.extend_from_slice(&((tramp_lk - (p_lk + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_lk, &pe_lk)
            .map_err(|e| ErroMotor::Io(format!("patch lk: {e}")))?;
        let mut te_lk: Vec<u8> = vec![0x48, 0xb9];
        te_lk.extend_from_slice(&(ring + 0x3158).to_le_bytes()); // movabs rcx,slot
        te_lk.extend_from_slice(&[0x48, 0x8b, 0x16]); // mov (%rsi),%rdx
        te_lk.extend_from_slice(&[0x48, 0x89, 0x11]); // mov %rdx,(%rcx)
        te_lk.extend_from_slice(&[0x48, 0x89, 0x71, 0x08]); // mov %rsi,0x8(%rcx)
        te_lk.extend_from_slice(&[0x4c, 0x8b, 0x36]); // replay mov (%rsi),%r14
        te_lk.push(0xe9);
        te_lk.extend_from_slice(
            &((self.alvo.base + 0x35fbed5u64 - (tramp_lk + te_lk.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_lk, &te_lk)
            .map_err(|e| ErroMotor::Io(format!("tramp lk: {e}")))?;
        let flg1 = self.alvo.u64_em(self.alvo.base + 0x7392320).unwrap_or(0);
        let flg2 = self.alvo.u64_em(self.alvo.base + 0x7391ce8).unwrap_or(0);
        log.push(format!(
            "flags: 0x7392320={flg1:#x} 0x7391ce8={flg2:#x}"
        ));
        // Zera os slots de hook: RETURN/CALL testam [ci->func+0x690] e o
        // dispatch testava [ci->func+0x668]. Lixo da pilha do jogo != 0 faz
        // o RETURN cair no caminho de hook (35fc154) em vez do tryfuncTM.
        // Cobre A=0..8 para +0x668/+0x690.
        let hookwin = top_antes + 0x660;
        self.alvo
            .escrever(hookwin, &vec![0u8; 0x140])
            .map_err(|e| ErroMotor::Io(format!("hookwin: {e}")))?;
        match self.alvo.bytes(code_base, 16) {
            Ok(rb) => log.push(format!(
                "runtime: code PRE-RESUME readback @{code_base:#x}={}",
                hex(&rb)
            )),
            Err(e) => log.push(format!("runtime: code PRE-RESUME readback FALHOU: {e}")),
        }
        let sites_dbg: Vec<String> = call_sites
            .iter()
            .enumerate()
            .map(|(k, &(pi_s, a_s, rw_s, l))| format!("s{k}:p{pi_s}/A{a_s}/rw{rw_s}/lua={l}"))
            .collect();
        log.push(format!(
            "resume: cl_u={cl_u:#x} pfake={pfake:#x} resume_pc={resume_pc:#x} env_main={env_main:#x} f_res={f_res} sites=[{}]",
            sites_dbg.join(" ")
        ));
        // ---- 8b'. HALT do RETURN final do main: R[7] = {cl_halt,8} com
        // bit0 shape=1 (C); tailcall chama o stub (mov eax,-1; ret) ->
        // js 360068a -> saída limpa. Stub na seção AX malloc_hook (RX).
        // O antigo 0x6db01f0 era RW-only (fora de LOAD1); instrução fetch
        // de lá dava SIGSEGV. Novo endereço dentro do RX: 0x6daa3e0
        // (tramps terminam 0x6daa3df, seção acaba 0x6daa3eb, 6B stub cabe).
        let stub_at = self.alvo.base + 0x6da9ec0 + 0x520;
        self.alvo
            .escrever(stub_at, &[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3])
            .map_err(|e| ErroMotor::Io(format!("stub halt: {e}")))?;
        let cl_halt = sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_ALLOC_CLOSURE,
                [l, 0x20, 8, 0, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(format!("alloc cl_halt: {e}")))?;
        let mut chab = self.alvo.bytes(cl_halt, 8).unwrap_or_else(|_| vec![8, 0, 0, 0, 0, 0, 0, 0]);
        chab[0] = 8;
        chab[3] = 1; // C-shape
        chab[5] = pr_main.maxstack;
        self.alvo.escrever(cl_halt, &chab).ok();
        self.alvo
            .escrever(cl_halt + 0x18, &stub_at.to_le_bytes())
            .ok();
        let mut t7 = [0u8; 16];
        t7[0..8].copy_from_slice(&cl_halt.to_le_bytes());
        t7[0xC..0x10].copy_from_slice(&8u32.to_le_bytes());
        self.alvo
            .escrever(top_antes + 0x70, &t7)
            .map_err(|e| ErroMotor::Io(format!("R7 halt: {e}")))?;
        log.push(format!(
            "halt: cl_halt={cl_halt:#x} stub={stub_at:#x} R7={:#x}",
            top_antes + 0x70
        ));
        // Retomada Lua: r10=[L+0x28] (35fc0d1 mov 0x28(%rcx),%r10, rcx=L).
        // O código original em 35fbf60 grava [L+0x28]=r12 (&R_f[A], base dos
        // regs do callee) — errado para o main. Patch de 19B (35fbf60..35fbf72,
        // sem tocar no movzbl 0x5(%r14) seguinte):
        //   mov -0x80(%rbp),%rax | mov CELL(%rip),%rcx | mov %rcx,0x28(%rax)
        //   | mov %rbx,0x20(%rax)
        // Perde `mov 0x10(%rax),%rsi; sub %rbx,%rsi` (grow check): rsi fica
        // = &R_f[A] (endereço alto) -> jg taken -> grow skipado, inofensivo.
        // r10=[L+0x28] deve ser &R[A_caller]=ci+0x18 (base dos regs do
        // frame), NÃO top_antes: CELL=top_antes colidia com o heap (flat)
        // -> GETGLOBAL escrevia R[0] em flat[0] (medido: flat[0]=lixo
        // ASCII após run). Patch dinâmico: rax=L; rcx=[rax+8]=ci;
        // [rax+0x28]=rcx+0x18; [rax+0x20]=rbx.
        let p60 = self.alvo.base + 0x35fbf60;
        // [L+0x28] deve ser CELL (=top_antes, base REAL dos regs do main) —
        // não ci+0x18 (que é &R_f[A], outro lugar). Bug anterior: encoding
        // `mov %rax,0x28(%rax)` com rax=ci+0x18 gravava [ci+0x40].
        //   movabs rcx,CELL | mov -0x80(%rbp),%rax | mov %rcx,0x28(%rax)
        //   | mov %rbx,0x20(%rax) | movzbl 0x5(%rsi),%eax (replay; rsi==r14
        //   no caminho tag!=8). 26B: 35fbf60..35fbf79; 35fbf7a (shl $4,%edx)
        //   segue intacto. O grow check compara rsi (heap) > maxstack*16 ->
        //   jg taken -> grow skipado (inofensivo, stack já dimensionado).
        let mut pb: Vec<u8> = vec![0x48, 0xb9];
        pb.extend_from_slice(&cell.to_le_bytes()); // movabs rcx,CELL
        pb.extend_from_slice(&[0x48, 0x8b, 0x45, 0x80]); // mov -0x80(%rbp),%rax (L)
        pb.extend_from_slice(&[0x48, 0x89, 0x48, 0x28]); // mov %rcx,0x28(%rax)
        pb.extend_from_slice(&[0x48, 0x89, 0x58, 0x20]); // mov %rbx,0x20(%rax)
        pb.extend_from_slice(&[0x0f, 0xb6, 0x46, 0x05]); // movzbl 0x5(%rsi),%eax
        debug_assert_eq!(pb.len(), 26);
        let orig = self.alvo.bytes(p60, 19).unwrap_or_default();
        self.alvo
            .escrever(p60, &pb)
            .map_err(|e| ErroMotor::Io(format!("patch 35fbf60: {e}")))?;
        log.push(format!(
            "patch +0x35fbf60 orig={} novo={} (CELL={cell:#x})",
            hex(&orig),
            hex(&pb)
        ));
        // Patch +0x35fc189 (caminho RETURN tag!=8): o resolver (271ac2b) lê
        // rcx=[rdi+0x18] e calcula rax=rcx+tag*8+0x328 -> janela do cl_u.
        // Original passava rdi=L ([L+0x18]=G -> janela em G+tag*8+0x328, longe
        // das janelas). Agora rdi=fake_ci com [fake+0x18]=top_antes+a_s*16
        // (base da janela da call-site Lua) -> rax=janela+tag*8, dentro dos
        // 0x70 bytes preenchidos com cl_u p/ todo tag 0..9.
        //   movabs rax,mark1; mov %r11,(%rax); mov %ecx,-0xb0(%rbp)
        //   | movabs rdi,fake_ci; mov %r11,-0x90(%rbp); mov %rsi,%r14; nop
        // 40B exatos: 35fc189..35fc1b0; 35fc1b1 = call tryfuncTM intacto.
        let ret_at = self.alvo.base + 0x35fc189;
        let mark1 = ring + 0x1000;
        let fake_ci = ring + 0x3150;
        let a_lua = lua_site.map(|&(_, a_l, _, _)| a_l).unwrap_or(0);
        // Nós da cadeia do reportador de erro: +0x10 (proto-ish) e +0x30 —
        // aponta para o buffer de zeros (evita o null-deref "segfault at 14"
        // em 0x35f6228 quando o jogo caminha a NOSSA estrutura).
        let _ = self.alvo.escrever(fake_ci + 0x10, &(ring + 0x12000).to_le_bytes());
        let _ = self.alvo.escrever(fake_ci + 0x30, &(ring + 0x12000).to_le_bytes());
        self.alvo
            .escrever(fake_ci + 0x18, &(top_antes + a_lua as u64 * 16).to_le_bytes())
            .ok();
        // tryfuncTM lê [r14+0x20] (r14=fake_ci) p/ o shift-loop de pilha:
        // com [fake_ci+0x20]=top_antes <= &R[A] o jbe pula o loop (sem escrita
        // em lixo) e só faz add $0x10 + writeback em scratch.
        self.alvo
            .escrever(fake_ci + 0x20, &top_antes.to_le_bytes())
            .ok();
        // Discriminação por pc: o código do nosso chunk vive em
        // [code_base, code_base+0x600) (protos_base=code_base+0x600); o RETURN
        // do jogo tem pc em outro lugar e DEVE seguir o caminho original.
        // Inline 77B em 35fc189..35fc1d5:
        //   off0:  save ecx | mov %r11,%rax | shr $0x14 | cmp $(code_base>>20)
        //   off18: jne game(off37) | off20: nosso -> jmp tramp_call (AX+0x00)
        //   off25: game: cmp $-1,%ecx | je skip(off37) | movl $-1,0x4(%r11)
        //   off37: skip: jmp tramp_call | off42: pad
        //   off45..76: pós-call ORIGINAL literal (35fc1b6..35fc1d5).
        // rdi/-0x90/r14/call ficam no tramp_call (r13=L e r8=pc+8 vivos lá).
        // Discriminador por pc (nosso chunk em [code_base,+0x600)):
        //   off0:  save ecx | mov %r11,%rax | shr $0x14 | cmp $(cb>>20),%eax
        //   off18: jne game(off32) | nosso fallthrough off20:
        //     movabs rdi,fake_ci | jmp short off40
        //   off32 (game): mov %r13,%rdi (L) | jmp short off40
        //   off40 (call-site 35fc1b1): jmp tramp_call@0x264 (tail compartilhado)
        // tramp_call@0x264 (20B): -0x90=r11 | r14=rsi | call tryfuncTM |
        //   jmp 35fc1b6. Sentinel movl $-1,0x4(%r11) descartado (risco baixo).
        let cb_hi = (code_base >> 20) as u32;
        let mut pb: Vec<u8> = vec![0x89, 0x8d, 0x50, 0xff, 0xff, 0xff]; // save ecx
        pb.extend_from_slice(&[0x4c, 0x89, 0xd8]); // mov %r11,%rax
        pb.extend_from_slice(&[0x48, 0xc1, 0xe8, 0x14]); // shr $0x14,%rax
        pb.push(0x3d);
        pb.extend_from_slice(&cb_hi.to_le_bytes()); // cmp $imm32,%eax
        pb.extend_from_slice(&[0x75, 0x10]); // jne -> off 32 (game)
        pb.extend_from_slice(&[0x48, 0xbf]); // movabs rdi,fake_ci (nosso)
        pb.extend_from_slice(&fake_ci.to_le_bytes());
        pb.push(0xeb); // jmp short -> off 40
        pb.push(0x08); // disp = 40 - 32 = 8
        // game off 32:
        pb.extend_from_slice(&[0x4c, 0x89, 0xef]); // mov %r13,%rdi (L)
        pb.push(0xeb); // jmp short -> off 40
        pb.push(0x03); // disp = 40 - 37 = 3
        while pb.len() < 40 {
            pb.push(0x90);
        }
        // tail compartilhado no call-site (off 40 = 35fc1b1):
        let tramp_call_at = self.alvo.base + 0x6da9ec0 + 0x264;
        pb.push(0xe9);
        let d_call: i32 = (tramp_call_at - (ret_at + pb.len() as u64 + 4)) as i32;
        pb.extend_from_slice(&d_call.to_le_bytes());
        debug_assert_eq!(pb.len(), 45);
        let orig = self.alvo.bytes(ret_at, 45).unwrap_or_default();
        self.alvo
            .escrever(ret_at, &pb)
            .map_err(|e| ErroMotor::Io(format!("patch return-copy: {e}")))?;
        log.push(format!(
            "patch +0x35fc189 ({}B) orig={} novo={}",
            pb.len(),
            hex(&orig),
            hex(&pb)
        ));
        // Marcadores do caminho de retomada Lua (RETURN tag!=8 -> tryfuncTM
        // -> 35fbed2 -> 35fc062 -> 35fbf35 -> 35fc0a2 -> 35fc103). Em
        // 35fc0a2 (`mov 0x18(%r14),%rbx`) gravamos r14 (deve ser cl_u) e
        // rbx (deve ser pfake) em ring+0x31c8/0x31d0. Tramp em AX+0x2c0.
        let slot_r14 = ring + 0x31c8;
        let tramp_res = self.alvo.base + 0x6da9ec0 + 0x292;
        let p_res = self.alvo.base + 0x35fc0a2;
        let mut pe_res: Vec<u8> = vec![0xe9];
        pe_res.extend_from_slice(&((tramp_res - (p_res + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_res, &pe_res)
            .map_err(|e| ErroMotor::Io(format!("patch res: {e}")))?;
        let mut te_res: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,slot
        te_res.extend_from_slice(&slot_r14.to_le_bytes());
        te_res.extend_from_slice(&[0x4c, 0x8b, 0x5e, 0x18]); // replay mov 0x18(%r14),%rbx
        te_res.extend_from_slice(&[0x4c, 0x89, 0xfa]); // mov %r14,(%rdx)  reg=r14(R),rm=rdx
        te_res.extend_from_slice(&[0x48, 0x89, 0x5a, 0x08]); // mov %rbx,0x8(%rdx)
        te_res.extend_from_slice(&[0x83, 0xf9, 0xff]); // replay cmp $0xffffffff,%ecx
        te_res.push(0xe9);
        te_res.extend_from_slice(
            &((self.alvo.base + 0x35fc0a7u64 - (tramp_res + te_res.len() as u64 + 4)) as i32)
                .to_le_bytes(),
        );
        self.alvo
            .escrever(tramp_res, &te_res)
            .map_err(|e| ErroMotor::Io(format!("tramp res: {e}")))?;
        // FORÇA rax=pfake-0x50 no tryfuncTM pós-resolver (2733c26). O resolver
        // (271ac2b) devolve ponteiro não-determinístico (flag 7391ce8 clobbered
        // pelo jogo -> caminho getstr/estático). Gravamos pfake-0x50 em
        // ring+0x31e0 no setup; o trampoline carrega rax daí, loga o tag em
        // ring+0x31e8, cmp $8 e segue sucesso(2733c2c)/erro(2733c5f).
        let slot_tft = ring + 0x31e0;
        self.alvo
            .escrever(slot_tft, &(pfake.wrapping_sub(0x50)).to_le_bytes())
            .ok();
        // Tramp em AX+0x2b0..0x300 (80B): discrimina por r14==fake_ci.
        //   off0:  movabs rcx,fake_ci | cmp %r14,%rcx | jne game_tail(off54)
        //   off19: movabs rdx,slot | mov (%rdx),%rax (FORÇADO) | log tag |
        //          cmp $8 | jne erro | jmp sucesso
        //   off54: game_tail: cmp $8,[rax+0xc] | jne erro | jmp sucesso
        // O tft (70B) não cabe mais no cave: em 0x2b0 ele invadia o probe
        // (0x2d4) e o ent (0x2e0, escrito DEPOIS) sobrescrevia a CAUDA do tft
        // (jne/jmp de continuação) com bytes cujos rel32 variam por run ->
        // flakiness (~1/3 de prints). Vai para a região anônima RWX do ring.
        let tramp_tft = ring + 0x10000;
        let p_tft = self.alvo.base + 0x2733c26;
        let mut pe_tft: Vec<u8> = vec![0xe9];
        pe_tft.extend_from_slice(&((tramp_tft - (p_tft + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_tft, &pe_tft)
            .map_err(|e| ErroMotor::Io(format!("patch tft: {e}")))?;
        // Gate por r14==fake_ci (revertido do experimento de flag): a força só
        // vale quando NÓS chamamos tryfuncTM (rdi/r14 = fake_ci, via
        // tramp_call); chamadas do PRÓPRIO jogo mantêm a semântica original.
        // O experimento de flag permanente não moveu a taxa (as falhas nunca
        // chegam a tryfuncTM) e arriscava sequestrar tryfuncTM do jogo.
        let mut te_tft: Vec<u8> = vec![0x48, 0xb9]; // movabs rcx,fake_ci
        te_tft.extend_from_slice(&fake_ci.to_le_bytes());
        te_tft.extend_from_slice(&[0x4c, 0x39, 0xf1]); // cmp %r14,%rcx
        te_tft.extend_from_slice(&[0x0f, 0x85]); // jne rel32 -> game_tail
        let jne_game: i32 = (tramp_tft + 54 - (tramp_tft + te_tft.len() as u64 + 4)) as i32;
        te_tft.extend_from_slice(&jne_game.to_le_bytes());
        te_tft.extend_from_slice(&[0x48, 0xba]); // movabs rdx,slot_tft
        te_tft.extend_from_slice(&slot_tft.to_le_bytes());
        te_tft.extend_from_slice(&[0x48, 0x8b, 0x02]); // mov (%rdx),%rax (FORÇADO)
        te_tft.extend_from_slice(&[0x0f, 0xb6, 0x48, 0x0c]); // movzbl 0xc(%rax),%ecx
        te_tft.extend_from_slice(&[0x89, 0x4a, 0x08]); // mov %ecx,0x8(%rdx) log tag
        te_tft.extend_from_slice(&[0x83, 0x78, 0x0c, 0x08]); // cmp $0x8,0xc(%rax)
        te_tft.extend_from_slice(&[0x0f, 0x85]); // jne -> erro
        let jne_tft: i32 =
            (self.alvo.base + 0x2733c5f - (tramp_tft + te_tft.len() as u64 + 4)) as i32;
        te_tft.extend_from_slice(&jne_tft.to_le_bytes());
        te_tft.push(0xe9); // jmp -> sucesso
        let cont_tft: i32 =
            (self.alvo.base + 0x2733c2cu64 - (tramp_tft + te_tft.len() as u64 + 4)) as i32;
        te_tft.extend_from_slice(&cont_tft.to_le_bytes());
        debug_assert_eq!(te_tft.len(), 54);
        // game_tail (off 54): semantics original — rax do resolver.
        te_tft.extend_from_slice(&[0x83, 0x78, 0x0c, 0x08]); // cmp $0x8,0xc(%rax)
        te_tft.extend_from_slice(&[0x0f, 0x85]); // jne -> erro
        let jne_g: i32 =
            (self.alvo.base + 0x2733c5f - (tramp_tft + te_tft.len() as u64 + 4)) as i32;
        te_tft.extend_from_slice(&jne_g.to_le_bytes());
        te_tft.push(0xe9); // jmp -> sucesso
        let cont_g: i32 =
            (self.alvo.base + 0x2733c2cu64 - (tramp_tft + te_tft.len() as u64 + 4)) as i32;
        te_tft.extend_from_slice(&cont_g.to_le_bytes());
        debug_assert_eq!(te_tft.len(), 69);
        self.alvo
            .escrever(tramp_tft, &te_tft)
            .map_err(|e| ErroMotor::Io(format!("tramp tft: {e}")))?;
        // ---- 8d. Marcadores do handler GETGLOBAL (35fa25d): o desfecho
        // "1 dispatch e silêncio" é indistinguível entre fast-hit, hit com
        // erro depois e miss+resolver. Aqui o hit (35fa2bb) e o miss
        // (35fa2cd) ganham contadores próprios; o miss ainda captura os
        // operandos do check (ci/ctx/desc/ctab/idx/mask/entry/tagv/key/tagk
        // e o valor da constante) para provar QUAL das três condições falhou.
        // Slots: contadores 0x3328/0x3330; bloco miss 0x3360..0x33d0;
        // bloco hit 0x33e0..0x33f0. Tramps na região anônima RWX (ring).
        let gh_hit_cnt = ring + 0x21038;
        let gh_miss_cnt = ring + 0x21040;
        let gh_mbuf = ring + 0x21060;
        let gh_hbuf = ring + 0x21100;
        let tramp_ghi = ring + 0x10300; // marcador do fast-hit
        let tramp_ghm = ring + 0x10400; // marcador do miss
        let p_ghi = self.alvo.base + 0x35fa2bb;
        let p_ghm = self.alvo.base + 0x35fa2cd;
        // HIT: substitui 5B (0f 10 06 0f 11) por jmp; o tramp replaya os dois
        // movups e volta a 35fa2c1. Só usa rax/rcx/rdx (push/pop).
        let mut tgh: Vec<u8> = vec![0x50, 0x51, 0x52]; // push rax/rcx/rdx
        tgh.extend_from_slice(&[0x48, 0xb9]);
        tgh.extend_from_slice(&gh_hbuf.to_le_bytes());
        tgh.extend_from_slice(&[0x4c, 0x89, 0x19]); // mov %r11,(%rcx) pc
        tgh.extend_from_slice(&[0x49, 0x8b, 0x13]); // mov (%r11),%rdx insn
        tgh.extend_from_slice(&[0x48, 0x89, 0x51, 0x08]); // mov %rdx,8(%rcx)
        tgh.extend_from_slice(&[0x48, 0xba]);
        tgh.extend_from_slice(&gh_hit_cnt.to_le_bytes());
        tgh.extend_from_slice(&[0x48, 0xff, 0x02]); // incq (%rdx)
        tgh.extend_from_slice(&[0x5a, 0x59, 0x58]); // pop rdx/rcx/rax
        tgh.extend_from_slice(&[0x0f, 0x10, 0x06]); // replay movups xmm0,(%rsi)
        tgh.extend_from_slice(&[0x0f, 0x11, 0x01]); // replay movups (%rcx),xmm0
        tgh.push(0xe9);
        let back_h: i32 =
            (self.alvo.base + 0x35fa2c1u64 - (tramp_ghi + tgh.len() as u64 + 4)) as i32;
        tgh.extend_from_slice(&back_h.to_le_bytes());
        self.alvo
            .escrever(tramp_ghi, &tgh)
            .map_err(|e| ErroMotor::Io(format!("tramp ghi: {e}")))?;
        let mut pe_h: Vec<u8> = vec![0xe9];
        pe_h.extend_from_slice(&((tramp_ghi - (p_ghi + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_ghi, &pe_h)
            .map_err(|e| ErroMotor::Io(format!("patch ghi: {e}")))?;
        // MISS: substitui 5B (48 8d 75 c0 48) por jmp; o tramp captura os
        // operandos, replaya `lea rsi,[rbp-0x40]` + `mov %rax,(%rsi)` e volta
        // a 35fa2d4 (rax do pop = desc, exigido pelo replay).
        let mut tgm: Vec<u8> = vec![0x50, 0x51, 0x52]; // push rax/rcx/rdx
        tgm.extend_from_slice(&[0x48, 0xb9]);
        tgm.extend_from_slice(&gh_mbuf.to_le_bytes());
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x60]); // constptr -> +0x60
        tgm.extend_from_slice(&[0x48, 0x8b, 0x02]); // mov (%rdx),%rax
        tgm.extend_from_slice(&[0x48, 0x89, 0x41, 0x68]); // constval -> +0x68
        tgm.extend_from_slice(&[0x4c, 0x89, 0x19]); // mov %r11,(%rcx) pc
        tgm.extend_from_slice(&[0x49, 0x8b, 0x13]); // mov (%r11),%rdx insn
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x08]);
        tgm.extend_from_slice(&[0x49, 0x8b, 0x55, 0x08]); // mov 8(%r13),%rdx = ci
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x10]);
        tgm.extend_from_slice(&[0x4c, 0x89, 0x61, 0x18]); // mov %r12,0x18(%rcx)
        tgm.extend_from_slice(&[0x49, 0x8b, 0x54, 0x24, 0x10]); // mov 0x10(%r12),%rdx = desc (SIB!)
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x20]);
        tgm.extend_from_slice(&[0x48, 0x8b, 0x42, 0x10]); // mov 0x10(%rdx),%rax = ctab
        tgm.extend_from_slice(&[0x48, 0x89, 0x41, 0x28]);
        tgm.extend_from_slice(&[0x0f, 0xb6, 0x42, 0x06]); // movzbl 6(%rdx),%eax mask
        tgm.extend_from_slice(&[0x48, 0x89, 0x41, 0x30]);
        tgm.extend_from_slice(&[0x89, 0xf8]); // mov %edi,%eax idx
        tgm.extend_from_slice(&[0x48, 0x89, 0x41, 0x38]);
        tgm.extend_from_slice(&[0x48, 0xc1, 0xe0, 0x05]); // shl $5,%rax
        tgm.extend_from_slice(&[0x48, 0x03, 0x41, 0x28]); // add ctab
        tgm.extend_from_slice(&[0x48, 0x89, 0x41, 0x40]); // entry -> +0x40
        tgm.extend_from_slice(&[0x8b, 0x50, 0x0c]); // mov 0xc(%rax),%edx tagv
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x48]);
        tgm.extend_from_slice(&[0x48, 0x8b, 0x50, 0x10]); // mov 0x10(%rax),%rdx key
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x50]);
        tgm.extend_from_slice(&[0x8b, 0x50, 0x1c]); // mov 0x1c(%rax),%edx tagk
        tgm.extend_from_slice(&[0x48, 0x89, 0x51, 0x58]);
        tgm.extend_from_slice(&[0x48, 0xba]);
        tgm.extend_from_slice(&gh_miss_cnt.to_le_bytes());
        tgm.extend_from_slice(&[0x48, 0xff, 0x02]); // incq (%rdx)
        tgm.extend_from_slice(&[0x5a, 0x59, 0x58]); // pop rdx/rcx/rax
        tgm.extend_from_slice(&[0x48, 0x8d, 0x75, 0xc0]); // replay lea
        tgm.extend_from_slice(&[0x48, 0x89, 0x06]); // replay mov %rax,(%rsi)
        tgm.push(0xe9);
        let back_m: i32 =
            (self.alvo.base + 0x35fa2d4u64 - (tramp_ghm + tgm.len() as u64 + 4)) as i32;
        tgm.extend_from_slice(&back_m.to_le_bytes());
        self.alvo
            .escrever(tramp_ghm, &tgm)
            .map_err(|e| ErroMotor::Io(format!("tramp ghm: {e}")))?;
        let mut pe_m: Vec<u8> = vec![0xe9];
        pe_m.extend_from_slice(&((tramp_ghm - (p_ghm + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_ghm, &pe_m)
            .map_err(|e| ErroMotor::Io(format!("patch ghm: {e}")))?;
        log.push(format!(
            "gh: hit@{p_ghi:#x}->{tramp_ghi:#x} miss@{p_ghm:#x}->{tramp_ghm:#x} cnt={gh_hit_cnt:#x}/{gh_miss_cnt:#x} fake_ci={fake_ci:#x}"
        ));
        log.push(format!("gh bytes hit={} miss={}", hex(&tgh), hex(&tgm)));
        // ---- 8e. GC stop via hook no alocador — DESLIGADO POR PADRÃO.
        // (a) o alocador 0x35f52db NÃO é chamado na janela (gc_hook_cnt=0);
        // (b) o campo inferido por padrão (+0x08) era de um PARSER, não do GC;
        // (c) os writes de "freeze" corromperam objetos vivos (GPF em libc).
        // Mantido atrás de LUARIA_GC_HOOK=1 só para investigação futura com
        // verificação de verdade (lua_gc real + GCISRUNNING).
        let gc_hook_slot = ring + 0x10B00; // último G visto + contador
        let tramp_gcfreeze = ring + 0x10A00;
        let p_aloc = self.alvo.base + 0x35f52db;
        if std::env::var("LUARIA_GC_HOOK").is_ok() {
        {
            let mut tg: Vec<u8> = vec![0x48, 0xb9];
            tg.extend_from_slice(&gc_hook_slot.to_le_bytes()); // movabs rcx,slot
            tg.extend_from_slice(&[0x48, 0x8b, 0x57, 0x18]); // mov 0x18(%rdi),%rdx = G
            tg.extend_from_slice(&[0x48, 0x85, 0xd2]); // test %rdx,%rdx
            tg.extend_from_slice(&[0x74, 0x00]); // je skip
            tg.extend_from_slice(&[0x48, 0x89, 0x11]); // mov %rdx,(%rcx)
            tg.extend_from_slice(&[0x48, 0xc7, 0x42, 0x08, 0xff, 0xff, 0xff, 0xff]); // [rdx+8]=-1
            tg.extend_from_slice(&[0x48, 0xff, 0x41, 0x08]); // incq 8(%rcx)
            let skip_at = tg.len();
            tg[18] = (skip_at - (18 + 2)) as u8; // rel8 do je (byte do rel8 = índice 18)
            // replay dos 5 bytes roubados do prologue: 55 48 89 e5 41
            tg.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x41]);
            tg.push(0xe9);
            let back: i32 =
                (self.alvo.base + 0x35f52e0u64 - (tramp_gcfreeze + tg.len() as u64 + 4)) as i32;
            tg.extend_from_slice(&back.to_le_bytes());
            self.alvo
                .escrever(tramp_gcfreeze, &tg)
                .map_err(|e| ErroMotor::Io(format!("tramp gcfreeze: {e}")))?;
            let mut pe: Vec<u8> = vec![0xe9];
            pe.extend_from_slice(&((tramp_gcfreeze - (p_aloc + 5)) as i32).to_le_bytes());
            self.alvo
                .escrever(p_aloc, &pe)
                .map_err(|e| ErroMotor::Io(format!("patch aloc: {e}")))?;
            log.push(format!(
                "GC hook: aloc@{p_aloc:#x}->{tramp_gcfreeze:#x} slot={gc_hook_slot:#x} ({}B)",
                tg.len()
            ));
        }
        }
        // Marcador na ENTRADA do tryfuncTM (2733c0f `push %rbp`): loga rsi
        // (TValue) em ring+0x31f8 e o tag [rsi+0xc] em ring+0x31f4 (bytes
        // livres: call_tft só usa 0x31f0..0x31f4). Tramp em AX+0x2e0
        // (livre 0x2e0..0x300). Replaya push %rbp e volta a 2733c10.
        let slot_ent = ring + 0x31f8;
        let tramp_ent = self.alvo.base + 0x6da9ec0 + 0x2e0;
        let p_ent = self.alvo.base + 0x2733c0f;
        // BISECT: entry marker desligado (rsi inválido do jogo -> segfault).
        let pe_on = false;
        if pe_on {
            let mut pe_ent: Vec<u8> = vec![0xe9];
            pe_ent.extend_from_slice(&((tramp_ent - (p_ent + 5)) as i32).to_le_bytes());
            self.alvo
                .escrever(p_ent, &pe_ent)
                .map_err(|e| ErroMotor::Io(format!("patch ent: {e}")))?;
        }
        let mut te_ent: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,slot_ent
        te_ent.extend_from_slice(&slot_ent.to_le_bytes());
        te_ent.extend_from_slice(&[0x48, 0x89, 0x32]); // mov %rsi,(%rdx)
        te_ent.extend_from_slice(&[0x0f, 0xb6, 0x4e, 0x0c]); // movzbl 0xc(%rsi),%ecx
        te_ent.extend_from_slice(&[0x89, 0x4a, 0xf4]); // mov %ecx,-0xc(%rdx) -> 0x31f4
        te_ent.push(0x55); // replay push %rbp
        te_ent.push(0xe9); // jmp rel32 -> 2733c10
        let back_ent: i32 =
            (self.alvo.base + 0x2733c10u64 - (tramp_ent + te_ent.len() as u64 + 4)) as i32;
        te_ent.extend_from_slice(&back_ent.to_le_bytes());
        debug_assert_eq!(te_ent.len(), 27);
        self.alvo
            .escrever(tramp_ent, &te_ent)
            .map_err(|e| ErroMotor::Io(format!("tramp ent: {e}")))?;
        // tramp_call@AX+0x264 (20B): -0x90=r11 | r14=rsi | call tryfuncTM |
        // jmp 35fc1b6. rdi já vem do inline (fake_ci nosso / L do jogo).
        let tramp_call = self.alvo.base + 0x6da9ec0 + 0x264;
        let mut te_call: Vec<u8> = vec![0x4c, 0x89, 0x9d, 0x70, 0xff, 0xff, 0xff]; // -0x90=r11
        te_call.extend_from_slice(&[0x49, 0x89, 0xf6]); // mov %rsi,%r14
        te_call.push(0xe8); // call rel32 -> tryfuncTM (2733c0f)
        let call_tft: i32 =
            (self.alvo.base + 0x2733c0fu64 - (tramp_call + te_call.len() as u64 + 4)) as i32;
        te_call.extend_from_slice(&call_tft.to_le_bytes());
        te_call.push(0xe9); // jmp rel32 -> 35fc1b6 (pós-call)
        let back_call: i32 =
            (self.alvo.base + 0x35fc1b6u64 - (tramp_call + te_call.len() as u64 + 4)) as i32;
        te_call.extend_from_slice(&back_call.to_le_bytes());
        debug_assert_eq!(te_call.len(), 20);
        self.alvo
            .escrever(tramp_call, &te_call)
            .map_err(|e| ErroMotor::Io(format!("tramp call: {e}")))?;
        // Marcador bit0-check em 35fbc84 (`mov 0x18(%r15),%rax` + je 35fbd6b):
        // loga r15 (closure chamada) em ring+0x3160. Força je -> 35fbd6b
        // (Lua re-entry) independentemente do bit0 real. Buraco AX+0x19..0x40.
        let slot_fs = ring + 0x3160;
        let tramp_fs = self.alvo.base + 0x6da9ec0 + 0x19;
        let p_fs = self.alvo.base + 0x35fbc84;
        let mut pe_fs: Vec<u8> = vec![0xe9];
        pe_fs.extend_from_slice(&((tramp_fs - (p_fs + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_fs, &pe_fs)
            .map_err(|e| ErroMotor::Io(format!("patch fs: {e}")))?;
        let mut te_fs: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,slot_fs
        te_fs.extend_from_slice(&slot_fs.to_le_bytes());
        te_fs.extend_from_slice(&[0x4c, 0x89, 0x3a]); // mov %r15,(%rdx)
        te_fs.extend_from_slice(&[0x49, 0x8b, 0x47, 0x18]); // replay mov 0x18(%r15),%rax
        te_fs.push(0x0f);
        te_fs.push(0x84); // je rel32 -> 35fbd6b
        let jfs: i32 =
            (self.alvo.base + 0x35fbd6bu64 - (tramp_fs + te_fs.len() as u64 + 4)) as i32;
        te_fs.extend_from_slice(&jfs.to_le_bytes());
        te_fs.push(0xe9); // jmp -> 35fbc8e (bit0!=0 original)
        let bfs: i32 =
            (self.alvo.base + 0x35fbc8eu64 - (tramp_fs + te_fs.len() as u64 + 4)) as i32;
        te_fs.extend_from_slice(&bfs.to_le_bytes());
        debug_assert_eq!(te_fs.len(), 28);
        self.alvo
            .escrever(tramp_fs, &te_fs)
            .map_err(|e| ErroMotor::Io(format!("tramp fs: {e}")))?;
        // Marcador nil-fill 35fbd73 (`mov 0x28(%r13),%r10`): loga rcx (fill
        // start = [L+0x20]) em ring+0x31d8 e rax (proto) em ring+0x3170,
        // replaya o load de r10 e volta a 35fbd77. Buraco AX+0x96..0xB9
        // (tramp_epi termina 0x96, tramp_re começa 0xC0).
        let slot_nf_rcx = ring + 0x31d8;
        let slot_nf_rax = ring + 0x3170;
        let tramp_nf = self.alvo.base + 0x6da9ec0 + 0x96;
        let p_nf = self.alvo.base + 0x35fbd73;
        let mut pe_nf: Vec<u8> = vec![0xe9];
        pe_nf.extend_from_slice(&((tramp_nf - (p_nf + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_nf, &pe_nf)
            .map_err(|e| ErroMotor::Io(format!("patch nf: {e}")))?;
        // Tramp ALL-IN-ONE em 35fbd73: força -0xa0 = [rax+0x20] (const base
        // PER-PROTO do callee Lua — cada proto tem seus próprios consts),
        // loga em ring+0x31b8, carrega r11=[rax+0x28] (code entry) e salta
        // pro stub 35fa105. rax = [r15+0x18] = proto do callee.
        let slot_nf_log = ring + 0x31b8; // probe_cb (reaproveita)
        let stub_abs = self.alvo.base + 0x35fa105;
        let mut te_nf: Vec<u8> = vec![0x48, 0x8b, 0x48, 0x20]; // mov 0x20(%rax),%rcx
        te_nf.extend_from_slice(&[0x48, 0x89, 0x8d, 0x60, 0xff, 0xff, 0xff]); // mov %rcx,-0xa0(%rbp)
        te_nf.extend_from_slice(&[0x48, 0xba]); // movabs rdx,slot_nf_log
        te_nf.extend_from_slice(&slot_nf_log.to_le_bytes());
        te_nf.extend_from_slice(&[0x48, 0x89, 0x0a]); // mov %rcx,(%rdx)  log
        te_nf.extend_from_slice(&[0x4c, 0x8b, 0x58, 0x28]); // mov 0x28(%rax),%r11
        te_nf.push(0xe9); // jmp stub
        let bnf: i32 = (stub_abs - (tramp_nf + te_nf.len() as u64 + 4)) as i32;
        te_nf.extend_from_slice(&bnf.to_le_bytes());
        debug_assert_eq!(te_nf.len(), 33);
        self.alvo
            .escrever(tramp_nf, &te_nf)
            .map_err(|e| ErroMotor::Io(format!("tramp nf: {e}")))?;
        // BISEÇÃO: força saída imediata do nil-fill loop. Original em
        // 35fbd81: `48 39 d1` (cmp %rdx,%rcx) + `73 0d` (jae 35fbd93) = 5B.
        // Substitui por jmp rel32 -> 35fbd93 (e9 0d 00 00 00). O fill é
        // pulado; se Z1/Z2 aparecerem, o loop com rcx stale era o assassino.
        self.alvo
            .escrever(self.alvo.base + 0x35fbd81, &[0xe9, 0x0d, 0x00, 0x00, 0x00])
            .map_err(|e| ErroMotor::Io(format!("patch fill-skip: {e}")))?;
        // BISEÇÃO 2: o hook G+0x690 desvia stdCALL pro caminho 35fbdf0
        // (call *%rcx + restart). NOPa o jne em 35fbb6d (`0f 85 7d 02 00 00`,
        // 6B) -> sempre cai no decode normal 35fbb73, sem hook.
        self.alvo
            .escrever(
                self.alvo.base + 0x35fbb6d,
                &[0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
            )
            .map_err(|e| ErroMotor::Io(format!("patch hook-nop: {e}")))?;
        // BISEÇÃO 3: RETURN handler tem hook check próprio em 35fbe60
        // (`0f 85 ee 02 00 00` jne -> 35fc154). NOPa -> sempre cai no
        // decode normal 35fbe66 e chega no tag-check/discriminator 35fc189.
        self.alvo
            .escrever(
                self.alvo.base + 0x35fbe60,
                &[0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
            )
            .map_err(|e| ErroMotor::Io(format!("patch ret-hook-nop: {e}")))?;
        // BISEÇÃO 4 REMOVIDA: forçar todo RETURN pelo caminho tag!=8 quebrou
        // os frames do jogo (tag==8 caía no resume machinery). Restaurado
        // o jne original em 35fbecc.
        // Marcador pós-nil-fill 35fbd93 (`cmpb $0,0x7(rax)`): prova que o
        // loop de fill terminou. Loga rax (proto) em ring+0x3178, replaya
        // cmpb+jne(->35fbd9d) e fallthrough(->35fbd99). Buraco AX+0xE0..0x100.
        let tramp_lf = self.alvo.base + 0x6da9ec0 + 0xe0;
        let p_lf = self.alvo.base + 0x35fbd93;
        let mut pe_lf: Vec<u8> = vec![0xe9];
        pe_lf.extend_from_slice(&((tramp_lf - (p_lf + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_lf, &pe_lf)
            .map_err(|e| ErroMotor::Io(format!("patch lf: {e}")))?;
        let mut te_lf: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,ring+0x3178
        te_lf.extend_from_slice(&(ring + 0x3178).to_le_bytes());
        te_lf.extend_from_slice(&[0x48, 0x89, 0x02]); // mov %rax,(%rdx)
        te_lf.extend_from_slice(&[0x80, 0x78, 0x07, 0x00]); // replay cmpb $0,0x7(%rax)
        te_lf.push(0x0f);
        te_lf.push(0x85); // jne rel32 -> 35fbd9d
        let jlf: i32 =
            (self.alvo.base + 0x35fbd9du64 - (tramp_lf + te_lf.len() as u64 + 4)) as i32;
        te_lf.extend_from_slice(&jlf.to_le_bytes());
        te_lf.push(0xe9); // jmp -> 35fbd99 (fallthrough)
        let flf: i32 =
            (self.alvo.base + 0x35fbd99u64 - (tramp_lf + te_lf.len() as u64 + 4)) as i32;
        te_lf.extend_from_slice(&flf.to_le_bytes());
        debug_assert_eq!(te_lf.len(), 28);
        self.alvo
            .escrever(tramp_lf, &te_lf)
            .map_err(|e| ErroMotor::Io(format!("tramp lf: {e}")))?;
        let slot_bd = ring + 0x3168;
        // Buraco AX+0x326..0x340 (26B exatos).
        let tramp_bd = self.alvo.base + 0x6da9ec0 + 0x326;
        let p_bd = self.alvo.base + 0x35fbd6b;
        let mut pe_bd: Vec<u8> = vec![0xe9];
        pe_bd.extend_from_slice(&((tramp_bd - (p_bd + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_bd, &pe_bd)
            .map_err(|e| ErroMotor::Io(format!("patch bd: {e}")))?;
        let mut te_bd: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,slot_bd
        te_bd.extend_from_slice(&slot_bd.to_le_bytes());
        te_bd.extend_from_slice(&[0x4c, 0x89, 0x3a]); // mov %r15,(%rdx)
        te_bd.extend_from_slice(&[0x4c, 0x8b, 0x6d, 0x80]); // replay mov -0x80(%rbp),%r13
        te_bd.extend_from_slice(&[0x49, 0x8b, 0x4d, 0x20]); // replay mov 0x20(%r13),%rcx
        te_bd.push(0xe9); // jmp 35fbd73
        let back_bd: i32 =
            (self.alvo.base + 0x35fbd73u64 - (tramp_bd + te_bd.len() as u64 + 4)) as i32;
        te_bd.extend_from_slice(&back_bd.to_le_bytes());
        debug_assert_eq!(te_bd.len(), 26);
        self.alvo
            .escrever(tramp_bd, &te_bd)
            .map_err(|e| ErroMotor::Io(format!("tramp bd: {e}")))?;
        // Marcador 35fbda1 (const-base load): replaya mov 0x20(%rax),%rcx
        // e volta a 35fbda5 (tramp_cb). Buraco AX+0x64..0x80 (28B; 0x40..0x64
        // é o tramp de dispatch do CALL, 0x32..0x48 colidia com ele).
        let slot_da = ring + 0x3178;
        let tramp_da = self.alvo.base + 0x6da9ec0 + 0x64;
        let p_da = self.alvo.base + 0x35fbda1;
        let mut pe_da: Vec<u8> = vec![0xe9];
        pe_da.extend_from_slice(&((tramp_da - (p_da + 5)) as i32).to_le_bytes());
        self.alvo
            .escrever(p_da, &pe_da)
            .map_err(|e| ErroMotor::Io(format!("patch da: {e}")))?;
        let mut te_da: Vec<u8> = vec![0x48, 0xba]; // movabs rdx,slot_da
        te_da.extend_from_slice(&slot_da.to_le_bytes());
        te_da.extend_from_slice(&[0x4c, 0x89, 0x02]); // mov %r8,(%rdx)
        te_da.extend_from_slice(&[0x48, 0x8b, 0x48, 0x20]); // replay mov 0x20(%rax),%rcx
        te_da.push(0xe9); // jmp 35fbda5 (tramp_cb)
        let bda: i32 =
            (self.alvo.base + 0x35fbda5u64 - (tramp_da + te_da.len() as u64 + 4)) as i32;
        te_da.extend_from_slice(&bda.to_le_bytes());
        debug_assert_eq!(te_da.len(), 21);
        self.alvo
            .escrever(tramp_da, &te_da)
            .map_err(|e| ErroMotor::Io(format!("tramp da: {e}")))?;
        // O jogo clobbers a flag 0x7391ce8 p/ 0 no meio do run -> o resolver
        // (271ac2b) cai no caminho getstr (271aca2/271aca7) e devolve um
        // TString* em vez de [cl_u+0x18]-0x50=pfake-0x50; tryfuncTM então vê
        // [rax+0xc]!=8 e sobe raise. Forçamos o caminho cl_u sempre: NOP no
        // `je 271aca2` de 271ac87 (74 19 -> 90 90). rcx=cl_u é sempre !=0,
        // então o `je` seguinte (271ac89 test rcx) não dispara.
        self.alvo
            .escrever(self.alvo.base + 0x271ac87, &[0x90, 0x90])
            .map_err(|e| ErroMotor::Io(format!("resolver flag nop: {e}")))?;

        // ---- 8c. Tracer de despacho. Stub em 0x35fa105 (dispatch entry):
        //   movabs rdx,RING; mov %r11,(%rdx); jmp 35fa156
        // grava o pc de cada instrução executada num ring de 64K entradas.
        // O hook-check original ([ci->func+0x668]) some — irrelevante aqui.
        // Ruído do VM do jogo é filtrado offline pelo intervalo do código.
        // (ring já alocado/zereado em 8b.)
        // Stub com filtro de intervalo (o VM do jogo dispara pelo mesmo
        // entry; sem filtro o ring vira ruído):
        //   movabs rdx,RING; movabs rcx,CB; mov rax,r11; sub rax,rcx;
        //   cmp rax,0x800; jae skip; mov [rdx],r11; jmp 35fa156
        let stub_at = self.alvo.base + 0x35fa105;
        let mut sb: Vec<u8> = vec![0x48, 0xba];
        sb.extend_from_slice(&ring.to_le_bytes());
        sb.extend_from_slice(&[0x48, 0xb9]);
        sb.extend_from_slice(&code_base.to_le_bytes());
        sb.extend_from_slice(&[0x4c, 0x89, 0xd8]); // mov %r11,%rax
        sb.extend_from_slice(&[0x48, 0x29, 0xc8]); // sub %rcx,%rax
        sb.extend_from_slice(&[0x48, 0x81, 0xf8, 0x00, 0x08, 0x00, 0x00]); // cmp $0x800,%rax
        sb.push(0x73);
        sb.push(0x03); // jae +3 -> pula o store
        sb.extend_from_slice(&[0x4c, 0x89, 0x1a]); // mov %r11,(%rdx)
        // jmp rel32 DIRETO ao tramp_tr (elimina a perna 0x35fa156/E9: o
        // stub executou e gravou ring+0, mas tramp_tr nunca contou — bisseção).
        // Stub = 43B (10+10+3+3+7+2+3+5; cmp 48 81 f8 imm32 = 7B):
        // jae em offsets 33..34 -> alvo 38 = e9; store 35..37; e9+rel32
        // 38..42; próximo IP = 0x35fa105+43 = 0x35fa130.
        // Bissecção: stub -> tramp_mid@AX+0x300 grava r11 direto em
        // ring+0x3070 e segue p/ tramp_tr.
        let tramp_mid = self.alvo.base + 0x6da9ec0 + 0x300;
        let slot_mid = ring + 0x3070;
        sb.push(0xe9);
        let d_stub = (tramp_mid - (self.alvo.base + 0x35fa130)) as i32;
        sb.extend_from_slice(&d_stub.to_le_bytes());
        let mut tm: Vec<u8> = vec![0x48, 0xb8];
        tm.extend_from_slice(&slot_mid.to_le_bytes());
        tm.extend_from_slice(&[0x48, 0x89, 0x18]); // mov %r11,(%rax)  pc
        // loga -0xa0 (const base) a CADA despacho em ring+0x3078 -> bisseção
        // de onde ele cai a 0 entre a re-entrada de f e o LOADK de f.
        tm.extend_from_slice(&[0x48, 0xb9]); // movabs rcx,ring+0x3078
        tm.extend_from_slice(&(ring + 0x3078).to_le_bytes());
        tm.extend_from_slice(&[0x48, 0x8b, 0x95, 0x60, 0xff, 0xff, 0xff]); // mov -0xa0(%rbp),%rdx
        tm.extend_from_slice(&[0x48, 0x89, 0x11]); // mov %rdx,(%rcx)  reg=rdx(010),rm=rcx(001)->modrm 0x11
        tm.push(0xe9);
        let d_mid = (self.alvo.base + 0x6da9ec0 + 0x1c0 - (tramp_mid + tm.len() as u64 + 4))
            .to_le_bytes();
        tm.extend_from_slice(&d_mid[..4]);
        self.alvo
            .escrever(tramp_mid, &tm)
            .map_err(|e| ErroMotor::Io(format!("tramp mid: {e}")))?;
        self.alvo
            .escrever(stub_at, &sb)
            .map_err(|e| ErroMotor::Io(format!("stub tracer: {e}")))?;
        let _ = std::fs::write(
            "/tmp/trace_meta.txt",
            format!("{ring:#x} {code_base:#x} {mark1:#x} {pfake:#x} {l:#x} {top_antes:#x}\n"),
        );
        log.push(format!(
            "tracer: ring={ring:#x} code_base={code_base:#x} stub={}",
            hex(&sb)
        ));
        // Self-check: os tramps do cave usam espaçamentos pequenos (0x24/0xC
        // etc.) e tramps grandes se sobrepõem (tft→probe→ent, re→lf).
        // 1) Prova ESTÁTICA de disjunção: para todo par (i,j), os intervalos
        //    [addr, addr+len) têm de ser disjuntos — a classe de bug que
        //    causou os flakes não sobrevive a esta conferência.
        // 2) Readback: compara cada buffer com o que está na memória e loga a
        //    primeira divergência (tramp sobrescrito em runtime).
        let artefatos: [(&str, u64, &Vec<u8>); 36] = [
            ("epi", tramp_epi, &te),
            ("re", tramp_re, &tr_),
            ("tr", tramp_tr, &te_tr),
            ("pro", tramp_pro, &te_pro),
            ("call", tramp_call, &te_call),
            ("fimpro", tramp_fimpro, &te_fp),
            ("nc", tramp_nc, &te_nc),
            ("c06", tramp_c06, &te_c06),
            ("tne", tramp_tne, &te_tne),
            ("cb", tramp_cb, &te_cb),
            ("probe", tramp_probe, &te_probe),
            ("lk2", tramp_lk2, &te_lk2),
            ("nc2", tramp_nc2, &te_nc2),
            ("nc3", tramp_nc3, &te_nc3),
            ("nc4", tramp_nc4, &te_nc4),
            ("nc5", tramp_nc5, &te_nc5),
            ("nc6", tramp_nc6, &te_nc6),
            ("sc", tramp_sc, &te_sc),
            ("nc7", tramp_nc7, &te_nc7),
            ("lk", tramp_lk, &te_lk),
            ("fs", tramp_fs, &te_fs),
            ("nf", tramp_nf, &te_nf),
            ("lf", tramp_lf, &te_lf),
            ("bd", tramp_bd, &te_bd),
            ("da", tramp_da, &te_da),
            ("res", tramp_res, &te_res),
            ("tft", tramp_tft, &te_tft),
            ("ent", tramp_ent, &te_ent),
            ("mid", tramp_mid, &tm),
            ("guard", tramp_guard, &tg),
            ("ghi", tramp_ghi, &tgh),
            ("ghm", tramp_ghm, &tgm),
            ("patch_ghi", p_ghi, &pe_h),
            ("patch_ghm", p_ghm, &pe_m),
            ("exp[0x28]", ring + 0x20140, &exp28v),
            ("exp[0x3a]", ring + 0x201D0, &exp3av),
        ];
        let mut sobrepostos = 0usize;
        for i in 0..artefatos.len() {
            for j in (i + 1)..artefatos.len() {
                let (ni, ai, li) = (artefatos[i].0, artefatos[i].1, artefatos[i].2.len() as u64);
                let (nj, aj, lj) = (artefatos[j].0, artefatos[j].1, artefatos[j].2.len() as u64);
                if ai < aj + lj && aj < ai + li {
                    sobrepostos += 1;
                    log.push(format!(
                        "tramp sobreposição: {ni}[{ai:#x}..{:#x}) x {nj}[{aj:#x}..{:#x})",
                        ai + li,
                        aj + lj
                    ));
                }
            }
        }
        log.push(format!(
            "tramp layout: {} artefatos, {} sobreposições",
            artefatos.len(),
            sobrepostos
        ));
        for (nome, addr, buf) in artefatos {
            match self.alvo.bytes(addr, buf.len()) {
                Ok(rb) => {
                    if rb == *buf {
                        log.push(format!("tramp {nome}: readback OK ({}B @{addr:#x})", buf.len()));
                    } else {
                        let pos = rb
                            .iter()
                            .zip(buf.iter())
                            .position(|(a, b)| a != b)
                            .unwrap_or(usize::MAX);
                        log.push(format!(
                            "tramp {nome}: CLOBBERED @{addr:#x} len={} primeiro_diff={pos} live={} esperado={}",
                            buf.len(),
                            hex(&rb[..rb.len().min(24)]),
                            hex(&buf[..buf.len().min(24)])
                        ));
                    }
                }
                Err(e) => log.push(format!("tramp {nome}: readback FALHOU: {e}")),
            }
        }
        {
            let e28 = self.alvo.u64_em(ring + 0x20140).unwrap_or(0);
            let e3a = self.alvo.u64_em(ring + 0x201D0).unwrap_or(0);
            let t3a = self
                .alvo
                .u64_em(self.alvo.base + 0x6e8c3c0 + 0x3a * 8)
                .unwrap_or(0);
            log.push(format!(
                "expchk1(pos-selfcheck): exp28={e28:#x} exp3a={e3a:#x} tab3a={t3a:#x}"
            ));
        }

        // ---- 9. closure principal -> desc/proto sintéticos; empilha em
        // top_antes como TValue {cl, 8}.
        let cl = sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_ALLOC_CLOSURE,
                [l, 0x20, 8, 0, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(format!("alloc closure: {e}")))?;
        let mut cab = self.alvo.bytes(cl, 8).unwrap_or_else(|_| vec![8, 0, 0, 0, 0, 0, 0, 0]);
        cab[0] = 8;
        // bit0=0 (forma LUA): quando uma função aninhada dá RETURN, o handler
        // ord22 (+0x35fbe52) chama tryfuncTM -> resolve a closure do frame pai
        // e continua por ela: bit0=1 faria `call *[cl+0x18]` = saltar para o
        // Proto como se fosse corpo C (morte silenciosa). Com bit0=0 a
        // continuação re-entra no proto do chunk principal no savedpc.
        cab[3] = 0;
        cab[4] = 0;
        cab[5] = pr.maxstack;
        cab[6] = 0;
        self.alvo.escrever(cl, &cab).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let proto_main = protos_base + pi as u64 * 0xC0;
        let mut cauda = [0u8; 24];
        cauda[8..16].copy_from_slice(&desc.to_le_bytes());
        cauda[16..24].copy_from_slice(&proto_main.to_le_bytes());
        self.alvo.escrever(cl + 8, &cauda).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let cand = top_antes;
        let mut tv = [0u8; 16];
        tv[0..8].copy_from_slice(&cl.to_le_bytes());
        tv[0xC..0x10].copy_from_slice(&8u32.to_le_bytes());
        self.alvo.escrever(cand, &tv).map_err(|e| ErroMotor::Io(e.to_string()))?;
        self.alvo
            .escrever(l + OFF_TOP, &(top_antes + 16).to_le_bytes())
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        log.push(format!(
            "runtime: closure={cl:#x} hdr={} desc={desc:#x} proto={proto_main:#x} ce={:#x} env={:#x}",
            hex(&self.alvo.bytes(cl, 8).unwrap_or_default()),
            code_base + code_offs[pi] as u64,
            envs_base + pi as u64 * 0x200
        ));
        Ok(cand)
    }
    /// Constrói a LClosure do chunk que o undump acabou de desserializar e a
    /// empilha em `L->top` como TValue (tt=8); devolve o endereço do TValue.
    ///
    /// O undump (0x271a0f8) é preload-only: escreve o resultado da
    /// desserialização (Proto* do chunk principal) em output+0x10 e um hash
    /// TString em output+0x18. A closure é montada à mão no padrão
    /// `luaF_newLclosure` do release/742 (lfunc.cpp):
    /// `luaM_newgco_(L, sizeLclosure(0)=0x20, LUA_TFUNCTION=8)` + campos
    /// isC/nupvalues/stacksize/preload/gclist/env/l.p.
    pub(crate) fn empilhar_closure(
        &self,
        sessao: &Sessao,
        l: u64,
        top_antes: u64,
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<u64, ErroMotor> {
        let globals = self.alvo.base + OFF_GLOBALS_UNDUMP;
        let out_ptr = self.alvo.u64_em(globals + 16).unwrap_or(0);
        if out_ptr == 0 {
            return Err(ErroMotor::Io(
                "o hook do undump não capturou o ponteiro de saída (instale com `luaria-cli hook-undump`)".into(),
            ));
        }
        // O undump copia o struct de desserialização depois de `rbx += 8`
        // (0x271a1e4), então o campo principal do struct (offset +0x10) cai em
        // out+0x18 — não em out+0x10, que fica com um campo zerado do struct.
        // Testamos os candidatos e pegamos o primeiro que for um ponteiro vivo
        // cujo code/p[] também apontem para dentro do processo.
        let outdump = self.alvo.bytes(out_ptr, 0x40).unwrap_or_else(|_| vec![0; 0x40]);
        log.push(format!("out[0..0x40]={}", hex(&outdump)));
        // Layout 3222 medido no undump (mesmo offsets que patchar_codigo usa):
        // code@+0x38, codeentry@+0x28, p[]@+0x60, sizecode@+0x88, sizep@+0xa8.
        // Validamos um candidato como Proto exigindo code@+0x38 ponteiro vivo
        // NÃO-nulo e sizecode@+0x88 plausível. Isso rejeita a string "=luaria"
        // (out+0x20), cujos bytes após o NUL são zero — o eh_proto antigo a
        // aceitava por permitir code==0 e levava a patchar um proto fake
        // (corrupção de heap no próximo GC).
        let eh_proto = |cand: u64| -> bool {
            if cand < 0x10_000 || !self.alvo.dentro_do_processo(cand) {
                return false;
            }
            let code = self.alvo.u64_em(cand + 0x38).unwrap_or(0);
            let sizecode = self.alvo.u32_em(cand + 0x88).unwrap_or(0);
            code != 0
                && self.alvo.dentro_do_processo(code)
                && (1..0x40_0000).contains(&sizecode)
        };
        let score_proto = |cand: u64| -> u32 {
            let code = self.alvo.u64_em(cand + 0x38).unwrap_or(0);
            let sizecode = self.alvo.u32_em(cand + 0x88).unwrap_or(0);
            let mut s = 0u32;
            if code != 0 && self.alvo.dentro_do_processo(code) {
                s += 4;
            }
            if (1..0x40_0000).contains(&sizecode) {
                s += 1;
            }
            s
        };
        let mut proto = 0u64;
        let mut proto_off = 0u64;
        let mut best = 0u32;
        // debug: despeja a captura do hook #2 (globals+40..0x70)
        let cap = self.alvo.bytes(globals + 40, 48).unwrap_or_else(|_| vec![0; 48]);
        log.push(format!("hook2 cap globals+40..0x70={}", hex(&cap)));
        // hook #3: obj (0x80), vtable (0x88), método virtual (0x90)
        let obj_c = self.alvo.u64_em(globals + 0x80).unwrap_or(0);
        let vt_c = self.alvo.u64_em(globals + 0x88).unwrap_or(0);
        let met_c = self.alvo.u64_em(globals + 0x90).unwrap_or(0);
        log.push(format!(
            "hook3 obj={obj_c:#x} vtable={vt_c:#x} method={met:#x}",
            met = met_c
        ));
        // despeja os bytes crus em rax (globals+40) e local[0] (globals+48)
        let rax_c = self.alvo.u64_em(globals + 40).unwrap_or(0);
        let l0_c = self.alvo.u64_em(globals + 48).unwrap_or(0);
        if rax_c != 0 {
            let d = self.alvo.bytes(rax_c, 0x80).unwrap_or_else(|_| vec![0; 0x80]);
            log.push(format!("  rax={rax_c:#x} bytes[0..0x80]={}", hex(&d)));
        }
        if l0_c != 0 {
            let d = self.alvo.bytes(l0_c, 0x80).unwrap_or_else(|_| vec![0; 0x80]);
            log.push(format!("  local0={l0_c:#x} bytes[0..0x80]={}", hex(&d)));
        }
        // hook #3: objeto desserializador (rdi pré-call) em globals+0x80.
        // Despeja o objeto, seu vtable ([obj]) e o método virtual em [vtable+8].
        let obj_c = self.alvo.u64_em(globals + 0x80).unwrap_or(0);
        if obj_c != 0 {
            let d = self.alvo.bytes(obj_c, 0x40).unwrap_or_else(|_| vec![0; 0x40]);
            let vt = self.alvo.u64_em(obj_c).unwrap_or(0);
            let m = self.alvo.u64_em(vt + 8).unwrap_or(0);
            log.push(format!(
                "  deser_obj={obj_c:#x} bytes[0..0x40]={} vtable={vt:#x} method[vt+8]={m:#x} (file off {:#x})",
                hex(&d),
                m.wrapping_sub(self.alvo.base)
            ));
            if vt != 0 {
                let dv = self.alvo.bytes(vt, 0x20).unwrap_or_else(|_| vec![0; 0x20]);
                log.push(format!("  vtable[0..0x20]={}", hex(&dv)));
            }
        }
        // Captura do hook #2 (25232c4): globals+40 = rax (Proto retornado pelo
        // método virtual), globals+48..0x68 = local da stack [rbp-0x38..rbp-0x28].
        for k in 0..4u64 {
            let cand = self.alvo.u64_em(globals + 40 + k * 8).unwrap_or(0);
            if cand != 0 {
                let code = self.alvo.u64_em(cand + 0x38).unwrap_or(0);
                let sizecode = self.alvo.u32_em(cand + 0x88).unwrap_or(0);
                log.push(format!(
                    "  cap globals+{:#04x} cand={cand:#x} code@+38={code:#x} sizecode@+88={sizecode:#x} dentro={}",
                    40 + k * 8,
                    self.alvo.dentro_do_processo(cand)
                ));
            }
            if eh_proto(cand) {
                let s = score_proto(cand) + 2; // prioridade ao hook direto
                log.push(format!(
                    "  cap globals+{:#04x} -> {cand:#x} score={s}",
                    40 + k * 8
                ));
                if s > best {
                    best = s;
                    proto = cand;
                    proto_off = 40 + k * 8;
                }
            }
        }
        // Varre todos os slots de 8 bytes de out[0..0x60]: o cache-pass do
        // FN_CARREGAR pode gravar o Proto em qualquer offset.
        for off in (0..0x60u64).step_by(8) {
            let cand = self.alvo.u64_em(out_ptr + off).unwrap_or(0);
            if eh_proto(cand) {
                let s = score_proto(cand);
                log.push(format!("  cand out+{off:#04x} -> {cand:#x} score={s}"));
                if s > best {
                    best = s;
                    proto = cand;
                    proto_off = off;
                }
            }
        }
        if proto == 0 {
            // Fallback do caminho result=1: o Proto desserializado fica no cache
            // por hash. base+0x744ec28 = ponteiro do array de slots (16B),
            // base+0x744ec40 = máscara XOR. Decodifica slot a slot e valida.
            let arr = self.alvo.u64_em(self.alvo.base + 0x744_ec28).unwrap_or(0);
            let msk = self.alvo.u64_em(self.alvo.base + 0x744_ec40).unwrap_or(0);
            if arr != 0
                && msk != 0
                && self.alvo.dentro_do_processo(arr)
                && self.alvo.dentro_do_processo(msk)
            {
                for i in 0..0x400u64 {
                    let a = self.alvo.u64_em(arr + i * 16).unwrap_or(0);
                    let m = self.alvo.u64_em(msk + i * 16).unwrap_or(0);
                    let cand = a ^ m;
                    if eh_proto(cand) {
                        let s = score_proto(cand);
                        log.push(format!(
                            "  cand cache[{i}] -> {cand:#x} (a={a:#x} ^ m={m:#x}) score={s}"
                        ));
                        if s > best {
                            best = s;
                            proto = cand;
                            proto_off = 0x744_ec28 + i * 16;
                        }
                    }
                }
            }
        }
        if proto == 0 {
            // Heap search: o Proto.code@+0x38 aponta pro bytecode. dados = out+0x28.
            // Varre a janela de heap em torno de rax (tabela de constantes capturada)
            // procurando um qword == dados; o objeto em (pos-0x38) é o Proto.
            let p18 = self.alvo.u64_em(out_ptr + 0x18).unwrap_or(0);
            let rax_c = self.alvo.u64_em(globals + 40).unwrap_or(0);
            let center = if p18 != 0 { p18 } else { rax_c };
            if center != 0 {
                let win = 0x20000u64;
                let start = center.saturating_sub(win);
                let blob = self.alvo.bytes(start, (win * 2) as usize).unwrap_or_default();
                let dmp = self.alvo.bytes(center, 0x80).unwrap_or_else(|_| vec![0; 0x80]);
                log.push(format!("  heap anchor {center:#x} bytes[0..0x80]={}", hex(&dmp)));
                let mut achados = 0u32;
                let esperados = self.ce_esperados.borrow();
                for off in (0..blob.len().saturating_sub(0xc0)).step_by(8) {
                    let cand = start + off as u64;
                    if eh_proto(cand) {
                        let code = self.alvo.u64_em(cand + 0x38).unwrap_or(0);
                        let sizecode = self.alvo.u32_em(cand + 0x88).unwrap_or(0);
                        let maxstack = self.alvo.bytes(cand + 0x06, 1).map(|b| b[0]).unwrap_or(0);
                        let cb = self.alvo.bytes(code, 16).unwrap_or_default();
                        let casa = esperados.iter().position(|e| cb.len() >= e.len() && cb[..e.len()] == **e);
                        let s = score_proto(cand) + 3 + if casa.is_some() { 10 } else { 0 };
                        log.push(format!(
                            "  heap proto @ {cand:#x} code={code:#x} sizecode={sizecode} maxstack={maxstack} code16={} casa={casa:?} score={s}",
                            hex(&cb)
                        ));
                        if s > best {
                            best = s;
                            proto = cand;
                            proto_off = 0xdead00;
                        }
                        achados += 1;
                        if achados >= 12 {
                            break;
                        }
                    }
                }
                log.push(format!(
                    "  heap scan {achados} candidatos window {start:#x}..{:#x}",
                    start + win * 2
                ));
            }
        }
        if proto == 0 {
            return Err(ErroMotor::Io(format!(
                "nenhum Proto plausível em out[0..0x60] nem no cache por hash (out[0..0x40]={})",
                hex(&outdump)
            )));
        }
        let hdr = self.alvo.bytes(proto, 8).unwrap_or_default();
        let sizecode = self.alvo.u32_em(proto + 0x88).unwrap_or(0);
        let maxstack = self.alvo.bytes(proto + 0x06, 1).map(|b| b[0]).unwrap_or(0);
        log.push(format!(
            "proto={proto:#x} (out+{proto_off:#x}) hdr={} sizecode={sizecode} maxstacksize={maxstack}",
            hex(&hdr)
        ));
        // env: compartilhada de uma closure existente na pilha (o NEWCLOSURE do
        // interpretador faz `kcl->env == cl->env ? kcl : nova(cl->env)`); fallback
        // é o campo L+0x18, que o próprio wrapper derefência.
        let mut env = self.alvo.u64_em(l + 0x18).unwrap_or(0);
        let stack = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        if stack != 0 {
            let mut achados = 0;
            let mut addr = top_antes.saturating_sub(0x200);
            while addr + 16 <= top_antes && achados < 4 {
                if let Ok(tt) = self.alvo.u32_em(addr + OFF_TT) {
                    if tt == TT_FUNCAO {
                        let val = self.alvo.u64_em(addr).unwrap_or(0);
                        if let Ok(cl) = self.alvo.bytes(val, 0x20) {
                            let e = u64::from_le_bytes(cl[0x10..0x18].try_into().unwrap());
                            log.push(format!(
                                "stack closure @{addr:#x}: val={val:#x} env={e:#x} cl[0..0x20]={}",
                                hex(&cl)
                            ));
                            if achados == 0 && e != 0 {
                                env = e;
                            }
                            achados += 1;
                        }
                    }
                }
                addr += 16;
            }
            log.push(format!("stack scan: {achados} closures (stack={stack:#x} top={top_antes:#x})"));
        }
        log.push(format!("env={env:#x}"));
        // luaM_newgco_(L, sizeLclosure(0)=0x20, LUA_TFUNCTION=8)
        let cl = sessao
            .chamar(
                &self.alvo,
                self.alvo.base + FN_ALLOC_CLOSURE,
                [l, 0x20, 8, 0, 0, 0],
                trap,
                0,
            )
            .map_err(|e| ErroMotor::Io(format!("alocador de closure: {e}")))?;
        if cl < 0x10_000 || !self.alvo.dentro_do_processo(cl) {
            return Err(ErroMotor::Io(format!("o alocador devolveu {cl:#x}")));
        }
        // Campos no layout do release/742 (lobject.h `Closure`): +0x00 tt (o
        // alocador/luaC_init já pôs marked/memcat — preservar), +0x03 isC=0,
        // +0x04 nupvalues=0, +0x05 stacksize=proto->maxstacksize, +0x06
        // preload=0, +0x08 gclist=0, +0x10 env, +0x18 l.p=proto.
        let mut cab = self.alvo.bytes(cl, 8).unwrap_or_else(|_| vec![8, 0, 0, 0, 0, 0, 0, 0]);
        cab[0] = TT_FUNCAO as u8;
        // byte3 bit0 SET: espelha o header medido da closure funcional do
        // hello3 (`08 04 00 01 ...`); com bit0 set o invoke cai no caminho
        // ungated 0x360711a (luaD_call) já provado na cadeia VM.
        cab[3] = 1;
        cab[4] = 0;
        cab[5] = maxstack;
        cab[6] = 0;
        self.alvo.escrever(cl, &cab).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let mut cauda = [0u8; 24];
        cauda[8..16].copy_from_slice(&env.to_le_bytes());
        cauda[16..24].copy_from_slice(&proto.to_le_bytes());
        self.alvo.escrever(cl + 8, &cauda).map_err(|e| ErroMotor::Io(e.to_string()))?;
        log.push(format!(
            "closure={cl:#x} hdr={}",
            hex(&self.alvo.bytes(cl, 8).unwrap_or_default())
        ));
        let cand = top_antes;
        let mut tv = [0u8; 16];
        tv[0..8].copy_from_slice(&cl.to_le_bytes());
        tv[0xC..0x10].copy_from_slice(&(TT_FUNCAO as u32).to_le_bytes());
        self.alvo.escrever(cand, &tv).map_err(|e| ErroMotor::Io(e.to_string()))?;
        self.alvo
            .escrever(l + OFF_TOP, &(top_antes + 16).to_le_bytes())
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        Ok(cand)
    }

    /// Reescreve as seções de código de todas as protos da closure.
    ///
    /// Layout medido no undump deste payload: `code` em
    /// `Proto+0x38`, `codeentry` em `Proto+0x28`, `p[]` em `Proto+0x60`,
    /// `sizecode` em `+0x88` e `sizep` em `+0xa8`.
    ///
    /// As filhas vêm na ordem do dump e o `p[]` guarda só as filhas diretas; o
    /// índice global de cada uma está no próprio chunk (`Proto::filhos`), então
    /// a descida usa esse índice — usar a posição dentro do `p[]` entregaria o
    /// código de outra proto assim que houvesse mais de uma filha.
    pub(crate) fn patchar_codigo(&self, f: u64, chunk: &[u8], caps_obj: Option<u64>, log: &mut Vec<String>) -> Result<(), ErroMotor> {
        let protos = crate::opcodes::percorrer(chunk)
            .map_err(|e| ErroMotor::Io(format!("chunk: {e}")))?;
        let principal = crate::opcodes::proto_principal(chunk).unwrap_or(0);
        let cl = self.alvo.u64_em(f).map_err(|e| ErroMotor::Io(e.to_string()))?;
        let raiz = self.alvo.u64_em(cl + 0x18).map_err(|e| ErroMotor::Io(e.to_string()))?;
        if !self.alvo.dentro_do_processo(raiz) {
            return Err(ErroMotor::Io(format!("main proto at {raiz:#x} is not a valid pointer")));
        }
        let mut pilha = vec![(principal, raiz, 0usize)];
        let mut feitos = vec![false; protos.len()];
        let mut total = 0usize;
        while let Some((indice, proto, profundidade)) = pilha.pop() {
            if indice >= protos.len() || feitos[indice] {
                continue;
            }
            if profundidade > MAX_PROFUNDIDADE {
                return Err(ErroMotor::Io(format!(
                    "proto {indice} na profundidade {profundidade}: limite {MAX_PROFUNDIDADE}"
                )));
            }
            if !self.alvo.dentro_do_processo(proto) {
                return Err(ErroMotor::Io(format!(
                    "proto {indice} at {proto:#x} outside the process ranges"
                )));
            }
            let Some(code) = chunk.get(protos[indice].codigo.clone()).map(|b| b.to_vec()) else { continue };
            // Layout do Proto do fork Roblox em release/742 (medido no payload 3222):
            // code @ +0x10, codeentry @ +0x20, p[] @ +0x18, sizecode @ +0x88, sizep @ +0x8c.
            for campo in [0x10u64, 0x20] {
                let destino = self.alvo.u64_em(proto + campo).unwrap_or(0);
                if self.alvo.gravavel(destino) {
                    self.alvo.escrever(destino, &code).map_err(|e| ErroMotor::Io(e.to_string()))?;
                }
            }
            feitos[indice] = true;
            total += 1;
            let sizep = self.alvo.u32_em(proto + 0x8c).unwrap_or(0) as usize;
            let p = self.alvo.u64_em(proto + 0x18).unwrap_or(0);
            // `sizecode`/`sizep` são u32 nesse Proto; ler 8 bytes pega o campo
            // vizinho e transforma o laço das filhas em lixo.
            let sizecode = self.alvo.u32_em(proto + 0x88).unwrap_or(0) as usize;
            if std::env::var("LUARIA_DIAG").is_ok() && sizecode != protos[indice].sizecode {
                for off in (0x00..0xc0u64).step_by(8) {
                    log.push(format!(
                        "  proto{indice}+{off:#04x} = {:#018x}",
                        self.alvo.u64_em(proto + off).unwrap_or(0)
                    ));
                }
            }
            if sizecode != protos[indice].sizecode {
                return Err(ErroMotor::Io(format!(
                    "proto {indice}: sizecode={sizecode} in process, {} in chunk (divergent layout)",
                    protos[indice].sizecode
                )));
            }
            // O sizecode conferir é a prova de que o layout do Proto bate.
            // NO 742: proto+0x20 É o codeentry — escrever a máscara de caps ali
            // cega o entry point. A elevação de caps fica atrás de LUARIA_CAPS=1
            // até medir onde o fork 742 guarda o objeto de capability.
            if let Some(obj) = caps_obj.filter(|_| std::env::var("LUARIA_CAPS").is_ok()) {
                let campo = proto + OFF_PROTO_CAPS;
                if self.alvo.gravavel(campo) {
                    self.alvo.escrever(campo, &obj.to_le_bytes()).map_err(|e| ErroMotor::Io(e.to_string()))?;
                } else {
                    return Err(ErroMotor::Io(format!(
                        "proto {indice}: capability field at {campo:#x} is not writable (diverging layout?)"
                    )));
                }
            }
            if sizep != protos[indice].filhos.len() {
                return Err(ErroMotor::Io(format!(
                    "proto {indice}: sizep={sizep} in process, {} in chunk (divergent layout)",
                    protos[indice].filhos.len()
                )));
            }
            if std::env::var("LUARIA_DIAG").is_ok() {
                for off in (0x80..0xc0u64).step_by(8) {
                    log.push(format!(
                        "  proto{indice}+{off:#04x} = {:#018x}",
                        self.alvo.u64_em(proto + off).unwrap_or(0)
                    ));
                }
            }
            if sizep == 0 {
                continue;
            }
            if !self.alvo.dentro_do_processo(p) {
                return Err(ErroMotor::Io(format!(
                    "proto {indice}: p[] at {p:#x} outside the process ranges"
                )));
            }
            // o `p[]` do processo segue a mesma ordem das filhas no chunk
            for (j, filha) in protos[indice].filhos.iter().enumerate() {
                if j >= sizep {
                    break;
                }
                let ponteiro = self.alvo.u64_em(p + j as u64 * 8).unwrap_or(0);
                if !self.alvo.dentro_do_processo(ponteiro) {
                    return Err(ErroMotor::Io(format!(
                        "proto {indice}: child {filha} (p[{j}]) at {ponteiro:#x} outside the process"
                    )));
                }
                pilha.push((*filha, ponteiro, profundidade + 1));
            }
        }
        if std::env::var("LUARIA_DIAG").is_ok() {
            log.push(format!("patch: {total} of {} protos (main {principal})", protos.len()));
        }
        if total != protos.len() {
            return Err(ErroMotor::Io(format!(
                "only {total} of {} protos were fixed; not running half-patched code",
                protos.len()
            )));
        }
        {
            let rg = self.ring.get();
            let e28 = self.alvo.u64_em(rg + 0x20140).unwrap_or(0);
            let e3a = self.alvo.u64_em(rg + 0x201D0).unwrap_or(0);
            let t3a = self
                .alvo
                .u64_em(self.alvo.base + 0x6e8c3c0 + 0x3a * 8)
                .unwrap_or(0);
            log.push(format!(
                "expchk2(end-setup): exp28={e28:#x} exp3a={e3a:#x} tab3a={t3a:#x}"
            ));
        }
        Ok(())
    }

    /// Empilha uma closure C por nativa logo acima da closure do chunk; viram args do chunk.
    /// A folga física foi checada em fase_remota (SLOTS_CARGA + QTD), então o
    /// lua_checkstack interno do pushcclosurek nunca realoca. Se mesmo assim a
    /// pilha mudar de endereço, o deslocamento garante o `func` certo.
    fn empilhar_nativas(
        &self,
        sessao: &Sessao,
        l: u64,
        func: u64,
        fns: &[u64],
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<u64, ErroMotor> {
        let stack = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        let top = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        let (stack_last, nc) = self.ler_folga(l, top);
        checar_folga(stack, top, stack_last, nc, fns.len() as u64 + 1)
            .map_err(|m| ErroMotor::Io(format!("no stack headroom for the natives: {m}")))?;
        let (off_func, off_top) = (func - stack, top - stack);
        for f in fns {
            // pushcclosurek(L, fn, debugname=0, nup=0, cont=0)
            sessao
                .chamar(&self.alvo, self.alvo.base + nativas::LUA_PUSHCCLOSUREK.va, [l, *f, 0, 0, 0, 0], trap, 0)
                .map_err(|e| ErroMotor::Io(e.to_string()))?;
        }
        let stack_novo = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        let top_novo = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        if stack_novo != stack {
            log.push(format!("stack reallocated during natives: {stack:#x} -> {stack_novo:#x}"));
        }
        if top_novo.wrapping_sub(stack_novo) != off_top + 16 * fns.len() as u64 {
            return Err(ErroMotor::Io(format!("unexpected top after natives: {top_novo:#x}")));
        }
        log.push(format!("nativas: {} closures C empilhadas", fns.len()));
        Ok(stack_novo + off_func)
    }

    /// Chama a closure carregada e registra o que ela devolveu.
    fn chamar_closure(
        &self,
        sessao: &Sessao,
        tid: i32,
        l: u64,
        func: u64,
        top_antes: u64,
        assinatura: &[u8],
        nativas: Option<[u64; nativas::QTD as usize]>,
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<(), ErroMotor> {
        let stack_antes = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        log.push(format!("closure at {func:#x}, value {:#x}", self.alvo.u64_em(func).unwrap_or(0)));
        // O campo `code` do Proto muda de lugar entre builds da Roblox. Em vez de
        // chutar offset, procura na closure e no Proto um ponteiro cujo conteúdo
        // seja o começo do chunk compilado. Custa 0x200 leituras: só com LUARIA_DIAG.
        if std::env::var("LUARIA_DIAG").is_ok() && !assinatura.is_empty() {
            if let Some(cl) = self.alvo.u64_em(func).ok().filter(|v| *v != 0) {
                let proto = self.alvo.u64_em(cl + 0x18).unwrap_or(0);
                for (rotulo, obj) in [("closure", cl), ("proto", proto)] {
                    if obj < 0x1000 {
                        continue;
                    }
                    for off in (0..0x100u64).step_by(8) {
                        let Some(p) = self.alvo.u64_em(obj + off).ok().filter(|v| *v > 0x1000) else { continue };
                        let igual = self.alvo.bytes(p, assinatura.len()).map(|b| b == assinatura).unwrap_or(false);
                        if igual {
                            log.push(format!("chunk loaded at {p:#x} ({rotulo}+{off:#x})"));
                        }
                    }
                }
            }
        }
        if let Ok(cl) = self.alvo.u64_em(func) {
            // cl = F (header da closure): [F+0x18]=Proto, [Proto+0x28]=codeentry.
            let proto = self.alvo.u64_em(cl + 0x18).unwrap_or(0);
            let hdr = self.alvo.bytes(cl, 0x20).unwrap_or_default();
            log.push(format!("closure hdr: {}", hex(&hdr)));
            if proto != 0 {
                let code = self.alvo.u64_em(proto + 0x28).unwrap_or(0);
                log.push(format!(
                    "proto={proto:#x} codeentry={code:#x} F+5={} P+6={} P+7={} env=[P+0x20]={:#x}",
                    self.alvo.bytes(cl + 5, 1).map(|b| b[0]).unwrap_or(0xff),
                    self.alvo.bytes(proto + 6, 1).map(|b| b[0]).unwrap_or(0xff),
                    self.alvo.bytes(proto + 7, 1).map(|b| b[0]).unwrap_or(0xff),
                    self.alvo.u64_em(proto + 0x20).unwrap_or(0),
                ));
                if code != 0 && self.alvo.dentro_do_processo(code) {
                    let ins = self.alvo.bytes(code, 32).unwrap_or_default();
                    log.push(format!("code[0..32]: {}", hex(&ins)));
                }
                // Conteúdo do env e do campo F+0x10 (upvalues?): o barrier de GC
                // em +0x2dff1aa falha com objecto todo-zero, então precisamos
                // saber qual destes é zero.
                let env = self.alvo.u64_em(proto + 0x20).unwrap_or(0);
                if env != 0 && self.alvo.dentro_do_processo(env) {
                    let b = self.alvo.bytes(env, 0x40).unwrap_or_default();
                    log.push(format!("env=[P+0x20]={env:#x} [0..0x40]={}", hex(&b)));
                    // O env/const array tem stride 16: {qword ptr, dword 0, dword
                    // tag}. O handler op-58 (GETGLOBAL) indexa por const_idx*16.
                    // Dumpa as primeiras entradas com a string inline em ptr+0x18.
                    for i in 0..24u64 {
                        let e = match self.alvo.u64_em(env + i * 16) {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let tag = self.alvo.u32_em(env + i * 16 + 12).unwrap_or(0xffff_ffff);
                        if e == 0 || !self.alvo.dentro_do_processo(e) {
                            log.push(format!("  const[{i}]={e:#x} tag={tag:#x} (invalido)"));
                            continue;
                        }
                        // Luau string: chars inline após o header; tentamos +0x18.
                        let s = self.alvo.bytes(e + 0x18, 12).unwrap_or_default();
                        let txt: String = s
                            .iter()
                            .map(|&c| if c.is_ascii_graphic() { c as char } else { '.' })
                            .collect();
                        let p18 = self.alvo.u64_em(e + 0x18).unwrap_or(0);
                        log.push(format!(
                            "  const[{i}]={e:#x} tag={tag:#x} +0x18={p18:#x} str=\"{txt}\""
                        ));
                    }
                }
                let f10 = self.alvo.u64_em(cl + 0x10).unwrap_or(0);
                if f10 != 0 && self.alvo.dentro_do_processo(f10) {
                    let b = self.alvo.bytes(f10, 0x40).unwrap_or_default();
                    log.push(format!("[F+0x10]={f10:#x} [0..0x40]={}", hex(&b)));
                }
                // Alvos de P+0x10/P+0x18 (sub-protos / array de constantes?):
                // um buraco aqui (ponteiro zero ou objecto zero) é o que o
                // traverse de GC em +0x2e71899 encontra.
                for off in [0x10u64, 0x18] {
                    let t = self.alvo.u64_em(proto + off).unwrap_or(0);
                    if t != 0 && self.alvo.dentro_do_processo(t) {
                        let b = self.alvo.bytes(t, 0x40).unwrap_or_default();
                        log.push(format!("[P+{off:#x}]={t:#x} -> {}", hex(&b)));
                    } else {
                        log.push(format!("[P+{off:#x}]={t:#x} (ZERO/invalido)"));
                    }
                }
            }
        }
        if std::env::var("LUARIA_SEM_EXEC").is_ok() {
            return Ok(());
        }
        let func = match nativas {
            Some(fns) => match self.empilhar_nativas(sessao, l, func, &fns, trap, log) {
                Ok(f) => f,
                Err(e) => {
                    self.restaurar_topo(l, top_antes, stack_antes, log);
                    return Err(e);
                }
            },
            None => func,
        };
        // Estratégias de chamada, escolhidas por LUARIA_EST (default 1):
        //   1 = corpo de luaD_call (precall + luaV_execute) — o caminho completo
        //   2 = luaD_call (entrada hookada, transparente com o freio desarmado)
        //   3 = luaD_precall + luaV_execute separados
        // Script ainda não começou: se faltar folga para o proto inteiro, devolve o
        // topo e erra aqui, sem entrar no luaD_precall que cresceria a pilha.
        let maxstack = self
            .alvo
            .u64_em(func)
            .ok()
            .and_then(|cl| self.alvo.bytes(cl + 5, 1).ok())
            .map_or(0, |b| u64::from(b[0]));
        let stack = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        let top = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        let (stack_last, nc) = self.ler_folga(l, top);
        let necessarios = maxstack + MARGEM_EXEC_SLOTS;
        match checar_folga(stack, top, stack_last, nc, necessarios) {
            Ok(livres) => log.push(format!("maxstack={maxstack} livres={livres} necessarios={necessarios}")),
            Err(m) => {
                self.restaurar_topo(l, top_antes, stack_antes, log);
                return Err(ErroMotor::Io(format!("no stack headroom to run (maxstack={maxstack}): {m}")));
            }
        }
        let estrategia = std::env::var("LUARIA_EST").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(1);
        log.push(format!("strategy {estrategia}"));
        // janela pré-run em torno do slot da closure (top_antes = onde o
        // TValue {cl,8} foi empilhado; regbase do VM deve ser ele):
        let w = top_antes.wrapping_sub(0x10);
        let b = self.alvo.bytes(w, 0x70).unwrap_or_default();
        log.push(format!("pre-run [top_antes-0x10..+0x70]={}", hex(&b)));
        // Diagnóstico RETURN-continuation: o handler ord22 chama
        // tryfuncTM -> 271ac2b lê &R[A_caller]+0x328+tag*8 (pilha acima do
        // topo) e, se zero, cai no objeto estático base+0x74a880. Dump dos
        // dois antes do run.
        if let Ok(s) = self.alvo.bytes(self.alvo.base + 0x74a880, 0x20) {
            log.push(format!("pre-run static 74a880={}", hex(&s)));
        }
        if let Ok(s) = self.alvo.bytes(top_antes.wrapping_add(0x300), 0x60) {
            log.push(format!("pre-run stack[top_antes+0x300..+0x360]={}", hex(&s)));
        }
        // Snapshot do frame dono da chamada remota. O worker volta a executar o
        // jogo assim que `fase_remota` solta as threads; se este estado ficar
        // apontando para o nosso frame sintético, ele morre em FN_EXECUTAR.
        let ci_antes = self.alvo.u64_em(l + 0x08).unwrap_or(0);
        let base_antes = self.alvo.u64_em(l + OFF_BASE).unwrap_or(0);
        let l_antes = self.alvo.bytes(l, 0x40).unwrap_or_default();
        let ci_dados_antes = if ci_antes != 0 {
            self.alvo.bytes(ci_antes, 0x30).unwrap_or_default()
        } else {
            Vec::new()
        };
        log.push(format!(
            "pre-call state: ci={ci_antes:#x} base={base_antes:#x} L[0..0x40]={} ci[0..0x30]={}",
            hex(&l_antes),
            hex(&ci_dados_antes)
        ));
        // Frame nativo do worker emprestado: captura rbp e o cache r12 do
        // loadsafe ANTES da execução para comparar depois (H2: nossos writes
        // atingem o frame nativo? H3: a pilha da VM se move durante o run?).
        let rbp_pre = regs_completos(tid).map(|r| r[4]).unwrap_or(0);
        let r12_pre = if rbp_pre > 0x1000 {
            self.alvo.u64_em(rbp_pre.wrapping_sub(0x158)).unwrap_or(0)
        } else {
            0
        };
        log.push(format!(
            "pre-call native: rbp={rbp_pre:#x} [rbp-0x158]={r12_pre:#x} stack_antes={stack_antes:#x}"
        ));
        // Dump cru do global_State (G=[L+0x18]) para caçar o switch de pausa do
        // GC: totalbytes em G+0x10, thresholds, estado incremental, stepmul.
        if std::env::var("LUARIA_DUMP_G").is_ok() {
            let g_pre = self.alvo.u64_em(l + 0x18).unwrap_or(0);
            if g_pre > 0x1000 {
                if let Ok(b) = self.alvo.bytes(g_pre, 0x800) {
                    for (i, chunk) in b.chunks(32).enumerate() {
                        log.push(format!(
                            "G+{:#05x}: {}",
                            i * 32,
                            chunk.iter().map(|x| format!("{x:02x}")).collect::<String>()
                        ));
                    }
                }
            }
        }
        // Snapshot do contexto de carga do loadsafe: [rbp-0x158] é o 1º argumento
        // do loadsafe (salvo em 3608650) e no crash 360a016 é recarregado como L
        // do newLclosure. É ponteiro interior não-alinhado para um buffer heap
        // referenciado só pelo frame nativo suspenso — invisível ao GC, que o
        // libera e reaproveita durante nosso carregar ([r12+0x20] vira bytes de
        // string). Copiamos 0x200 bytes ANTES do run e devolvemos DEPOIS dos
        // restores: o contexto revive mesmo se a memória foi realocada.
        let r12_snap = if r12_pre > 0x1000 && std::env::var("LUARIA_SNAP_R12").is_ok() {
            match self.alvo.bytes(r12_pre, 0x200) {
                Ok(b) => {
                    // Os primeiros 0x20 bytes dizem se o contexto já estava morto
                    // no pause: cursor +0x20 precisa ser ponteiro de heap plausível.
                    let head: String = b[..0x20.min(b.len())]
                        .iter()
                        .map(|x| format!("{x:02x}"))
                        .collect();
                    let cur = if b.len() >= 0x28 {
                        u64::from_le_bytes(b[0x20..0x28].try_into().unwrap())
                    } else {
                        0
                    };
                    log.push(format!(
                        "r12 ctx snapshot: {} bytes de {r12_pre:#x} head={head} cursor+0x20={cur:#x}",
                        b.len()
                    ));
                    Some(b)
                }
                Err(e) => {
                    log.push(format!("r12 ctx snapshot FALHOU: {e}"));
                    None
                }
            }
        } else {
            None
        };
        // Congelamento do GC na janela do empréstimo (receita Hydrogen): o
        // sign-gate do orçamento de categoria é saturado tornando totalbytes
        // profundamente negativo e cravando G+0x08=-1 (estado GC-idle observado
        // ao vivo). Sem ciclo de coleta no meio do carregar, o contexto de carga
        // do worker mid-loadsafe nunca é deslinkado — H1 morre na raiz.
        let gc_congelado: Option<Vec<(u64, u64)>> = if std::env::var("LUARIA_CONGELA_GC").is_ok() {
            // O freeze REAL agora é o hook no alocador (ver 'GC hook' no
            // setup): toda alocação cava `GCthreshold(G+0x08) = SIZE_MAX` no G
            // verdadeiro (rdi+0x18 do próprio alocador). Aqui só congelamos o G
            // do worker forçado (barato) e logamos o estado. O scanner por
            // impressão digital foi REMOVIDO: casava milhares de falsos
            // positivos e escrevia SIZE_MAX em memória alheia (hb17).
            let mut gs: Vec<u64> = Vec::new();
            let g_frz = self.alvo.u64_em(l + 0x18).unwrap_or(0);
            if g_frz > 0x1000 {
                gs.push(g_frz);
            }
            let mut congelados: Vec<(u64, u64)> = Vec::new();
            for g in gs {
                let s08 = self.alvo.u64_em(g + 0x08).unwrap_or(0);
                let s10 = self.alvo.u64_em(g + 0x10).unwrap_or(0);
                let _ = self.alvo.escrever(g + 0x08, &u64::MAX.to_le_bytes());
                log.push(format!(
                    "GC congelado: G={g:#x} GCthreshold {s08:#x}->-1 totalbytes={s10:#x}"
                ));
                congelados.push((g, s08));
            }
            if std::env::var("LUARIA_GC_DESCONGELA").is_ok() {
                None
            } else {
                Some(congelados)
            }
        } else {
            None
        };
        // Snapshot da janela da pilha que o frame sintético clobbera. O worker
        // dono do L estava interrompido no meio de loadsafe/VM — o cursor
        // [r12+0x20] e a CallInfo corrente vivem nesta faixa.
        let stack_win_ini = top_antes.wrapping_sub(0x10);
        let stack_win_len = 0x410usize; // cobre top_antes-0x10..+0x400
        let stack_win_antes = self.alvo.bytes(stack_win_ini, stack_win_len).unwrap_or_default();
        log.push(format!(
            "stack window [{stack_win_ini:#x}..+{stack_win_len:#x}] saved ({} bytes)",
            stack_win_antes.len()
        ));
        let ret = match self.executar_estrategia(sessao, estrategia, 0, l, func, trap, log) {
            Ok(v) => v,
            Err(e) => {
                // Dump do corpo C do print em runtime (código descompactado só
                // em memória; o arquivo estático tem zeros em base+0xd87000).
                if let Ok(code) = self.alvo.bytes(self.alvo.base + 0xd87000, 0x1000) {
                    let nz = code.iter().filter(|b| **b != 0).count();
                    log.push(format!("print-body dump (err): {} bytes não-zero -> /tmp/print_code.bin", nz));
                    let _ = std::fs::write("/tmp/print_code.bin", &code);
                    if code.len() >= 0xaa && code[0xa0] == 0x48 && code[0xa1] == 0xb8 {
                        let alvo_body = u64::from_le_bytes(code[0xa2..0xaa].try_into().unwrap());
                        match self.alvo.bytes(alvo_body, 0x800) {
                            Ok(body) => {
                                let _ = std::fs::write("/tmp/print_body.bin", &body);
                                log.push(format!("print-body real @{alvo_body:#x} -> /tmp/print_body.bin"));
                            }
                            Err(e) => log.push(format!("print-body real @{alvo_body:#x}: {e}")),
                        }
                    }
                }
                self.registrar_parada(tid, log);
                self.diagnostico_vm(l, log);
                self.restaurar_topo(l, top_antes, stack_antes, log);
                return Err(e);
            }
        };
        let top = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        log.push(format!("run ret={ret:#x}; top {top_antes:#x} -> {top:#x}"));
        // Dump do tracer de despacho: filtra o ring pelo intervalo do código
        // nosso e grava offsets relativos a code_base em /tmp/trace.txt.
        if let Ok(meta) = std::fs::read_to_string("/tmp/trace_meta.txt") {
            let mut it = meta.split_whitespace();
            let ring: u64 = it.next().map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)).unwrap_or(0);
            let cbase: u64 = it.next().map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)).unwrap_or(0);
            let mark1: u64 = it.next().map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)).unwrap_or(0);
            let pfk: u64 = it.next().map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0)).unwrap_or(0);
            if mark1 != 0 {
                let m = self.alvo.u64_em(mark1).unwrap_or(0);
                let p60 = self.alvo.u64_em(pfk + 0x60).unwrap_or(0);
                if pfk != 0 {
                    if let Ok(h) = self.alvo.bytes(pfk.wrapping_sub(0x50), 16) {
                        log.push(format!("pfake-0x50 hdr={} (esperado rax={:#x})", hex(&h), pfk - 0x50));
                    }
                }
                // Janela do resolver: top_antes+a_lua*16+0x328 deve ter cl_u.
                // top_antes vem do trace_meta (5º campo). Dump 0x70 bytes.
                {
                    let mut it2 = meta.split_whitespace();
                    let _r: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let _c: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let _m: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let _p: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let _l: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    let top_ant: u64 = it2.next().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
                    if top_ant != 0 {
                        if let Ok(w) = self.alvo.bytes(top_ant + 0x368, 0x70) {
                            log.push(format!("janela[top_antes+0x368]={}", hex(&w)));
                        }
                        // fake_ci=ring+0x3150; [fake_ci+0x18]=window base que o
                        // resolver lê. Deve ser top_antes+a_lua*16.
                        let fci = ring + 0x3150;
                        let wb = self.alvo.u64_em(fci + 0x18).unwrap_or(0);
                        log.push(format!("fake_ci+0x18(window base)={wb:#x} top_antes={top_ant:#x} delta={:#x}", wb.wrapping_sub(top_ant)));
                    }
                }
                let r28 = self.alvo.u64_em(ring + 0x2000).unwrap_or(0);
                let rcf = self.alvo.u64_em(ring + 0x2008).unwrap_or(0);
                let epi = self.alvo.u64_em(ring + 0x3000).unwrap_or(0);
                let re = self.alvo.u64_em(ring + 0x3008).unwrap_or(0);
                let fnp = self.alvo.u64_em(ring + 0x3010).unwrap_or(0);
                let tne = self.alvo.u64_em(ring + 0x3018).unwrap_or(0);
                let ncp = self.alvo.u64_em(ring + 0x3020).unwrap_or(0);
                let nc3 = self.alvo.u64_em(ring + 0x3028).unwrap_or(0);
                let cnt = self.alvo.u64_em(ring + 0x3048).unwrap_or(0);
                let lastpc = self.alvo.u64_em(ring + 0x3038).unwrap_or(0);
                let lastb0 = self.alvo.u64_em(ring + 0x3040).unwrap_or(0);
                let mut hist = String::new();
                for i in 1..=cnt.min(64) {
                    let pc = self.alvo.u64_em(ring + 0x4000 + i * 8).unwrap_or(0);
                    hist.push_str(&format!(" {i}:{:x}", pc.wrapping_sub(cbase)));
                }
                log.push(format!(
                    "trace: cnt={cnt} last_pc={lastpc:#x} last_b0={lastb0:#x} hist(rel){hist}"
                ));
                if let Ok(rb) = self.alvo.bytes(ring + 0x3000, 0x70) {
                    log.push(format!("ring[0x3000..0x3070]={}", hex(&rb)));
                }
                if let Ok(rb) = self.alvo.bytes(ring, 0x10) {
                    log.push(format!("ring[0x0..0x10]={}", hex(&rb)));
                }
                let m3068 = self.alvo.u64_em(ring + 0x3068).unwrap_or(0);
                let m3070 = self.alvo.u64_em(ring + 0x3070).unwrap_or(0);
                let cbody = self.alvo.u64_em(ring + 0x3078).unwrap_or(0);
                let cret = self.alvo.u64_em(ring + 0x3080).unwrap_or(0);
                let ncpc = self.alvo.u64_em(ring + 0x3088).unwrap_or(0);
                let ncr12 = self.alvo.u64_em(ring + 0x3090).unwrap_or(0);
                let ncci = self.alvo.u64_em(ring + 0x3098).unwrap_or(0);
                let ncobj = self.alvo.u64_em(ring + 0x30a0).unwrap_or(0);
                let ncent = self.alvo.u64_em(ring + 0x30a8).unwrap_or(0);
                let ncr13 = self.alvo.u64_em(ring + 0x30b0).unwrap_or(0);
                let nalloc = self.alvo.u64_em(ring + 0x30b8).unwrap_or(0);
                let lg18 = self.alvo.u64_em(ring + 0x30c8).unwrap_or(0);
                let nc7ent = self.alvo.u64_em(ring + 0x30d0).unwrap_or(0);
                let res_r14 = self.alvo.u64_em(ring + 0x3158).unwrap_or(0); // [rsi] na retomada
                let res_rsi = self.alvo.u64_em(ring + 0x3160).unwrap_or(0); // dest R_f[A]
                let lk_cb = self.alvo.u64_em(ring + 0x3180).unwrap_or(0); // -0xa0 na re-entrada de f
                let lk_r10 = self.alvo.u64_em(ring + 0x3188).unwrap_or(0); // r10 (reg base) na re-entrada
                let lk_proto = self.alvo.u64_em(ring + 0x3190).unwrap_or(0); // proto=fn+0x18 na re-entrada
                let probe_cb = self.alvo.u64_em(ring + 0x31b8).unwrap_or(0); // -0xa0 após força (35fbdac)
                let res_r14b = self.alvo.u64_em(ring + 0x31c8).unwrap_or(0); // r14 em 35fc0a2 (cl_u?)
                let res_rbxb = self.alvo.u64_em(ring + 0x31d0).unwrap_or(0); // rbx em 35fc0a2 (pfake?)
                let tft_rax = self.alvo.u64_em(ring + 0x31e0).unwrap_or(0); // rax no tryfuncTM pós-resolver
                let tft_tag = (self.alvo.u64_em(ring + 0x31e8).unwrap_or(0)) & 0xff; // tag [rax+0xc]
                let call_tft = self.alvo.u64_em(ring + 0x31f0).unwrap_or(0); // call-site tryfuncTM
                let fs_fn = self.alvo.u64_em(ring + 0x3160).unwrap_or(0); // fn @frame setup 35fbc17
                let bd_fn = self.alvo.u64_em(ring + 0x3168).unwrap_or(0); // fn @re-entry 35fbd6b
                let nf_rcx = self.alvo.u64_em(ring + 0x31d8).unwrap_or(0); // fill start @35fbd73
                let nf_rdx = self.alvo.u64_em(ring + 0x3170).unwrap_or(0); // limit r10+ss*16
                let lf_proto = self.alvo.u64_em(ring + 0x3178).unwrap_or(0); // pós-fill @35fbd93
                let tft_ent = self.alvo.u64_em(ring + 0x31f8).unwrap_or(0); // rsi @tryfuncTM entry
                let tft_ent_tag = (self.alvo.u64_em(ring + 0x31f4).unwrap_or(0)) & 0xff; // tag [rsi+0xc]
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x2b0, 40) {
                    log.push(format!("tramp_tft live={}", hex(&b)));
                }
                let lk2_cb = self.alvo.u64_em(ring + 0x31a0).unwrap_or(0); // -0xa0 no LOADK de f
                let lk2_r10 = self.alvo.u64_em(ring + 0x31a8).unwrap_or(0); // r10 no LOADK de f
                let lk2_pc = self.alvo.u64_em(ring + 0x31b0).unwrap_or(0); // pc no LOADK de f
                let flat_a = self.alvo.u64_em(ring + 0x30e0).unwrap_or(0);
                let fl0 = if flat_a != 0 { self.alvo.u64_em(flat_a).unwrap_or(0) } else { 0 };
                let fl1 = if flat_a != 0 { self.alvo.u64_em(flat_a + 8).unwrap_or(0) } else { 0 };
                // const base de f (proto[0]=fl0): proto+0x20 deve ser envs_base.
                let f_const = if fl0 != 0 { self.alvo.u64_em(fl0 + 0x20).unwrap_or(0) } else { 0 };
                // Dump do closure alocado + register file p/ ver se R[0]={cl,8}
                // e o header da closure estão certos após newLclosure.
                let lrun = self.alvo.u64_em(ring + 0x30b0).unwrap_or(0);
                let rbase = if lrun != 0 {
                    self.alvo.u64_em(lrun + 0x28).unwrap_or(0)
                } else {
                    0
                };
                if nalloc != 0 {
                    if let Ok(ch) = self.alvo.bytes(nalloc, 0x20) {
                        log.push(format!("closure hdr@{nalloc:#x}={}", hex(&ch)));
                    }
                }
                if rbase != 0 {
                    if let Ok(rr) = self.alvo.bytes(rbase, 8 * 16) {
                        log.push(format!("R[0..8]@{rbase:#x}={}", hex(&rr)));
                    }
                }
                let tab_ff = self
                    .alvo
                    .u64_em(self.alvo.base + 0x6e8c3c0 + 0xff * 8)
                    .unwrap_or(0);
                let tab_28 = self
                    .alvo
                    .u64_em(self.alvo.base + 0x6e8c3c0 + 0x28 * 8)
                    .unwrap_or(0);
                let tab_cc = self
                    .alvo
                    .u64_em(self.alvo.base + 0x6e8c3c0 + 0xcc * 8)
                    .unwrap_or(0);
                // Capturas do dispatch do GETGLOBAL (tramp_tr, slots 0x3300..0x3310)
                let cap_r12 = self.alvo.u64_em(ring + 0x3300).unwrap_or(0);
                let cap_d10 = self.alvo.u64_em(ring + 0x3308).unwrap_or(0);
                let cap_env = self.alvo.u64_em(ring + 0x3310).unwrap_or(0);
                // Marcadores do GETGLOBAL (tramps ghi/ghm): contadores + bloco
                // do miss (ordem: pc,insn,ci,ctx,desc,ctab,mask,idx,ent,tagv,
                // key,tagk,constptr,constval).
                let gh_hit = self.alvo.u64_em(ring + 0x21038).unwrap_or(0);
                let gh_miss = self.alvo.u64_em(ring + 0x21040).unwrap_or(0);
                let gh_mpc = self.alvo.u64_em(ring + 0x21060).unwrap_or(0);
                let gh_minsn = self.alvo.u64_em(ring + 0x21068).unwrap_or(0);
                let gh_mci = self.alvo.u64_em(ring + 0x21070).unwrap_or(0);
                let gh_mctx = self.alvo.u64_em(ring + 0x21078).unwrap_or(0);
                let gh_mdesc = self.alvo.u64_em(ring + 0x21080).unwrap_or(0);
                let gh_mctab = self.alvo.u64_em(ring + 0x21088).unwrap_or(0);
                let gh_mmask = self.alvo.u64_em(ring + 0x21090).unwrap_or(0);
                let gh_midx = self.alvo.u64_em(ring + 0x21098).unwrap_or(0);
                let gh_ment = self.alvo.u64_em(ring + 0x210A0).unwrap_or(0);
                let gh_mtagv = self.alvo.u64_em(ring + 0x210A8).unwrap_or(0);
                let gh_mkey = self.alvo.u64_em(ring + 0x210B0).unwrap_or(0);
                let gh_mtagk = self.alvo.u64_em(ring + 0x210B8).unwrap_or(0);
                let gh_mkptr = self.alvo.u64_em(ring + 0x210C0).unwrap_or(0);
                let gh_mkval = self.alvo.u64_em(ring + 0x210C8).unwrap_or(0);
                let gh_hpc = self.alvo.u64_em(ring + 0x21100).unwrap_or(0);
                // Telemetria do guard (gtel): para onde o último dispatch foi.
                let g_op = self.alvo.u64_em(ring + 0x21000).unwrap_or(0);
                let g_target = self.alvo.u64_em(ring + 0x21008).unwrap_or(0);
                let g_exp = self.alvo.u64_em(ring + 0x21010).unwrap_or(0);
                let g_cur = self.alvo.u64_em(ring + 0x21018).unwrap_or(0);
                let g_cnt = self.alvo.u64_em(ring + 0x21020).unwrap_or(0);
                let g_rep = self.alvo.u64_em(ring + 0x21028).unwrap_or(0);
                let g_pc = self.alvo.u64_em(ring + 0x21030).unwrap_or(0);
                let exp_3a = self.alvo.u64_em(ring + 0x201D0).unwrap_or(0);
                // Hook do alocador (GC stop preciso): último G congelado + nº.
                let gc_hook_last = self.alvo.u64_em(ring + 0x10B00).unwrap_or(0);
                let gc_hook_cnt = self.alvo.u64_em(ring + 0x10B08).unwrap_or(0);
                let tab_3a = self
                    .alvo
                    .u64_em(self.alvo.base + 0x6e8c3c0 + 0x3a * 8)
                    .unwrap_or(0);
                log.push(format!(
                    "tramp_mid pc (0x3070)={m3070:#x} tramp_tr precoce (0x3068): {m3068} C-body={cbody:#x} C-ret={cret:#x} nc_pc={ncpc:#x} nc_r12={ncr12:#x} nc_ci={ncci:#x} nc_obj={ncobj:#x} nc_ent={ncent:#x} nc_r13={ncr13:#x} nalloc={nalloc:#x} Gsalvo={lg18:#x} nc7ent={nc7ent:#x} res_r14([rsi])={res_r14:#x} res_rsi(dest)={res_rsi:#x} res_r14b(35fc0a2)={res_r14b:#x} res_rbxb(35fc0a2)={res_rbxb:#x} tft_rax={tft_rax:#x} tft_tag={tft_tag} call_tft={call_tft} tft_ent={tft_ent:#x} tft_ent_tag={tft_ent_tag} fs_fn={fs_fn:#x} bd_fn={bd_fn:#x} nf_rcx={nf_rcx:#x} nf_rdx={nf_rdx:#x} lf_proto={lf_proto:#x} lk_cb(-0xa0)={lk_cb:#x} probe_cb(-0xa0@35fbdac)={probe_cb:#x} lk_r10={lk_r10:#x} lk_proto(fn+0x18)={lk_proto:#x} f_proto+0x20={f_const:#x} lk2(-0xa0)={lk2_cb:#x} lk2(r10)={lk2_r10:#x} lk2(pc)={lk2_pc:#x} flat[0]={fl0:#x} flat[1]={fl1:#x} tab[0xff]={tab_ff:#x} tab[0x28]={tab_28:#x} tab[0xcc]={tab_cc:#x} cap_r12={cap_r12:#x} cap_d10={cap_d10:#x} cap_env={cap_env:#x} gh_hit={gh_hit} gh_miss={gh_miss} gh_m_pc={gh_mpc:#x} gh_m_insn={gh_minsn:#x} gh_m_ci={gh_mci:#x} gh_m_ctx={gh_mctx:#x} gh_m_desc={gh_mdesc:#x} gh_m_ctab={gh_mctab:#x} gh_m_mask={gh_mmask:#x} gh_m_idx={gh_midx:#x} gh_m_ent={gh_ment:#x} gh_m_tagv={gh_mtagv:#x} gh_m_key={gh_mkey:#x} gh_m_tagk={gh_mtagk:#x} gh_m_kptr={gh_mkptr:#x} gh_m_kval={gh_mkval:#x} gh_h_pc={gh_hpc:#x} g_op={g_op:#x} g_target={g_target:#x} g_exp={g_exp:#x} g_cur={g_cur:#x} g_cnt={g_cnt} g_rep={g_rep} g_pc={g_pc:#x} exp_3a={exp_3a:#x} tab_3a={tab_3a:#x} gc_hook_last={gc_hook_last:#x} gc_hook_cnt={gc_hook_cnt}"
                ));
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x300, 24) {
                    log.push(format!("AX+0x300 mid={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x240, 40) {
                    log.push(format!("AX+0x240 pro={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fa120, 24) {
                    log.push(format!("stub tail@35fa120={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x300, 40) {
                    log.push(format!("tramp_mid live={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x280, 0x90) {
                    log.push(format!("AX 0x280..0x310={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fbd73, 40) {
                    log.push(format!("35fbd73..40={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fbda1, 20) {
                    log.push(format!("35fbda1..20={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x96, 45) {
                    log.push(format!("tramp_nf={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fbda5, 24) {
                    log.push(format!("35fbda5..={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fc189, 44) {
                    log.push(format!("35fc189..={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x2733c0f, 24) {
                    log.push(format!("tryfuncTM..={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fb358, 0x68) {
                    log.push(format!("NEWCLOSURE handler live={}", hex(&b)));
                }
                let re_forced = self.alvo.u64_em(ring + 0x3198).unwrap_or(0);
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x360, 48) {
                    log.push(format!("re-entry tramp live={} ring3198(const base forçado)={re_forced:#x}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x271aae3, 8) {
                    log.push(format!("newLclosure entry live={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fb380, 0x30) {
                    log.push(format!("NC tail live={}", hex(&b)));
                }
                // AClosure do print: shape byte3, corpo em +0x18, e os
                // primeiros bytes do corpo (o call *[cl+0x18] do std CALL
                // pode estar SEGVando antes de qualquer output).
                if fnp != 0 {
                    if let Ok(b) = self.alvo.bytes(fnp, 32) {
                        log.push(format!("fn closure[+0..32]={}", hex(&b)));
                    }
                    let body = self.alvo.u64_em(fnp + 0x18).unwrap_or(0);
                    log.push(format!("fn+0x18 body={body:#x}"));
                    if body != 0 {
                        if let Ok(b) = self.alvo.bytes(body, 24) {
                            log.push(format!("body[0..24]={}", hex(&b)));
                        }
                        let rel = body.wrapping_sub(self.alvo.base);
                        log.push(format!("body rel=base{rel:#x}"));
                    }
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fa105, 45) {
                    log.push(format!("stub@35fa105={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x35fa156, 20) {
                    log.push(format!("disp@35fa156={}", hex(&b)));
                }
                if let Ok(b) = self.alvo.bytes(self.alvo.base + 0x6da9ec0 + 0x1c0, 80) {
                    log.push(format!("tramp_tr bytes={}", hex(&b)));
                }
                let fimpro = self.alvo.u64_em(ring + 0x3060).unwrap_or(0);
                log.push(format!("fim-prologo (jmp [rbp-0xd0]): {fimpro}"));
                let npro = self.alvo.u64_em(ring + 0x3050).unwrap_or(0);
                let lrun = self.alvo.u64_em(ring + 0x3058).unwrap_or(0);
                let b6 = if lrun != 0 {
                    self.alvo.u64_em(lrun + 6).unwrap_or(0xff) & 0xff
                } else {
                    0xff
                };
                log.push(format!("prologo: chamadas={npro} L={lrun:#x} [L+6]={b6:#x}"));
                if lrun != 0 {
                    let ci = self.alvo.u64_em(lrun + 8).unwrap_or(0);
                    let c20 = if ci != 0 { self.alvo.u64_em(ci + 0x20).unwrap_or(0) } else { 0 };
                    let c10 = if ci != 0 { self.alvo.u64_em(ci + 0x10).unwrap_or(0) } else { 0 };
                    let c18 = if ci != 0 { self.alvo.u64_em(ci + 0x18).unwrap_or(0) } else { 0 };
                    let l28 = self.alvo.u64_em(lrun + 0x28).unwrap_or(0);
                    let l20 = self.alvo.u64_em(lrun + 0x20).unwrap_or(0);
                    let l10 = self.alvo.u64_em(lrun + 0x10).unwrap_or(0);
                    let l18 = self.alvo.u64_em(lrun + 0x18).unwrap_or(0);
                    let g668 = if l18 != 0 {
                        self.alvo.u64_em(l18 + 0x668).unwrap_or(0xdead)
                    } else {
                        0xdead
                    };
                    log.push(format!(
                        "frame: ci={ci:#x} ci+0x20(savedpc)={c20:#x} ci+0x10={c10:#x} ci+0x18={c18:#x} L+0x28={l28:#x} L+0x20={l20:#x} L+0x10={l10:#x} L+0x18(G)={l18:#x} [G+0x668]={g668:#x}"
                    ));
                }
                log.push(format!(
                    "markers: return_tagneq8_pc={m:#x} resume_dispatch_pc={p60:#x} last_RETURN_pc={r28:#x} last_CALL_pc={rcf:#x} last_epi_pc={epi:#x} lua_reentry_pc={re:#x} stdcall_fn={fnp:#x} tryfuncTM_Ra={tne:#x} newclosure={ncp:#x} nc_byte3={nc3:#x}"
                ));
            }
            if ring != 0 && cbase != 0 {
                if let Ok(rb) = self.alvo.bytes(ring, 0x80000) {
                    let mut out = String::new();
                    let mut n = 0usize;
                    for i in 0..0x80000 / 8 {
                        let pc = u64::from_le_bytes(rb[i * 8..i * 8 + 8].try_into().unwrap());
                        if pc >= cbase && pc < cbase + 0x800 {
                            out.push_str(&format!("{:04x}\n", pc - cbase));
                            n += 1;
                        }
                    }
                    let _ = std::fs::write("/tmp/trace.txt", &out);
                    // Dump COMPLETO do ring pós-run: no setup o ring é zerado e
                    // só slots conhecidos são escritos — qualquer byte não-zero
                    // fora das regiões conhecidas = escrita selvagem (a classe
                    // que corrompe a tabela expected e mata o dispatch).
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let dump = format!("/tmp/ring_post_{ts}.bin");
                    let _ = std::fs::write(&dump, &rb);
                    log.push(format!("ring dump -> {dump}"));
                    log.push(format!("tracer: {n} pcs no intervalo de código -> /tmp/trace.txt"));
                }
            }
        }
        // Evidência pós-run: janela de registradores/pilha ao redor da base e
        // do topo antes da chamada — reg[0] deve ter o fn resolvido se o
        // fast-hit do GETGLOBAL disparou.
        {
            let st = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
            if st != 0 {
                let b = self.alvo.bytes(st, 0x80).unwrap_or_default();
                log.push(format!("pos-run stack[base..+0x80]={}", hex(&b)));
            }
            let w = top_antes.wrapping_sub(0x10);
            let b = self.alvo.bytes(w, 0x410).unwrap_or_default();
            log.push(format!("pos-run [top_antes-0x10..+0x400]={}", hex(&b)));
        }
        // Dump do corpo C do print em runtime: o arquivo estático tem zeros em
        // base+0xd87000 (código descompactado só em memória). Salva 4KB pra
        // desmontar com objdump -D -b binary e decodificar a iteração de args
        // e a renderização de tag 6 (string chars vs "table: 0xX").
        if let Ok(code) = self.alvo.bytes(self.alvo.base + 0xd87000, 0x1000) {
            let nz = code.iter().filter(|b| **b != 0).count();
            log.push(format!("print-body dump: {} bytes não-zero -> /tmp/print_code.bin", nz));
            let _ = std::fs::write("/tmp/print_code.bin", &code);
            // O trampolim termina em movabs rax,<alvo>; jmp *rax (offset 0xa0:
            // 48 b8 <imm64> ff e0). O alvo é o corpo REAL do print (região de
            // runtime). Segue o ponteiro e salva 2KB.
            if code.len() >= 0xaa && code[0xa0] == 0x48 && code[0xa1] == 0xb8 {
                let alvo_body = u64::from_le_bytes(code[0xa2..0xaa].try_into().unwrap());
                match self.alvo.bytes(alvo_body, 0x800) {
                    Ok(body) => {
                        let _ = std::fs::write("/tmp/print_body.bin", &body);
                        log.push(format!("print-body real @{alvo_body:#x} -> /tmp/print_body.bin"));
                    }
                    Err(e) => log.push(format!("print-body real @{alvo_body:#x}: {e}")),
                }
            }
        }
        // Em erro (ret=2=LUA_ERRRUN) o objecto de erro fica empilhado no topo
        // velho: varre a faixa e lê qualquer TString que aparecer.
        if ret == 2 {
            for p in (top_antes..top_antes + 0x40).step_by(16) {
                let val = self.alvo.u64_em(p).unwrap_or(0);
                let tt = self.alvo.u32_em(p + OFF_TT).unwrap_or(0xff);
                if tt == 6 {
                    if let Some(txt) = self.ler_tstring(val) {
                        log.push(format!("  erro[{:#x}]: string {txt:?}", p));
                    }
                }
            }
        }
        let ci_depois = self.alvo.u64_em(l + 0x08).unwrap_or(0);
        let base_depois = self.alvo.u64_em(l + OFF_BASE).unwrap_or(0);
        let l_depois = self.alvo.bytes(l, 0x40).unwrap_or_default();
        let ci_dados_depois = if ci_depois != 0 {
            self.alvo.bytes(ci_depois, 0x30).unwrap_or_default()
        } else {
            Vec::new()
        };
        log.push(format!(
            "post-call state: ci={ci_depois:#x} base={base_depois:#x} L[0..0x40]={} ci[0..0x30]={}",
            hex(&l_depois),
            hex(&ci_dados_depois)
        ));
        // luaD_call remoto deixou o frame SINTÉTICO ativo: medido em f9min,
        // ci avança 0x30 e ci->savedpc aponta para code_base; base avança 0x20.
        // Ao soltar o worker, FN_EXECUTAR segue esse frame e morre em 271eb65.
        // Devolve o CallInfo e a base de antes da chamada (com ajuste se a
        // pilha tiver sido realocada), assim como restaurar_topo faz para top.
        if ci_antes != 0 && ci_dados_antes.len() == 0x30 {
            if let Err(e) = self.alvo.escrever(ci_antes, &ci_dados_antes) {
                log.push(format!("failed to restore CallInfo: {e}"));
            }
            if let Err(e) = self.alvo.escrever(l + 0x08, &ci_antes.to_le_bytes()) {
                log.push(format!("failed to restore L->ci: {e}"));
            }
        }
        let stack_depois = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        if base_antes != 0 && stack_antes != 0 && stack_depois != 0 {
            let base_nova = stack_depois + base_antes.saturating_sub(stack_antes);
            if let Err(e) = self.alvo.escrever(l + OFF_BASE, &base_nova.to_le_bytes()) {
                log.push(format!("failed to restore L->base: {e}"));
            } else {
                log.push(format!(
                    "frame restored: ci {ci_depois:#x} -> {ci_antes:#x}; base {base_depois:#x} -> {base_nova:#x}"
                ));
            }
        }
        // Freeze permanente: NÃO restaura G+0x10 (totalbytes fica profundamente
        // negativo — o trigger de coleta nunca dispara de novo). Só restaura
        // G+0x08 (flag de ciclo em andamento). Memória vaza alguns MB por exec;
        // irrelevante pra uma sessão de jogo.
        if let Some(congelados) = gc_congelado {
            if std::env::var("LUARIA_GC_DESCONGELA").is_ok() {
                for (g, s08) in congelados.iter() {
                    let _ = self.alvo.escrever(*g + 0x08, &s08.to_le_bytes());
                }
                log.push(format!(
                    "GC descongelado: {} G (thresholds restaurados)",
                    congelados.len()
                ));
            } else {
                log.push(format!(
                    "GC freeze permanente: {} G (thresholds não restaurados; LUARIA_GC_DESCONGELA=1 restaura)",
                    congelados.len()
                ));
            }
        }
        // Restaura o lua_State INTEIRO: [L+0x10]/[L+0x18] contêm a cadeia de
        // CallInfo e o G; sem eles o worker retoma com ponteiros corrompidos
        // e morre em 271eb65 (null+0x14) ou 0x35f6228.
        if l_antes.len() >= 0x40 {
            if let Err(e) = self.alvo.escrever(l, &l_antes[..0x40]) {
                log.push(format!("failed to restore L header: {e}"));
            } else if let Ok(chk) = self.alvo.bytes(l, 8) {
                log.push(format!("L header restored: [0..8]={}", hex(&chk)));
            }
        }
        // Restaura a janela da pilha que o frame sintético clobberou — o cursor
        // [r12+0x20] do loadsafe interrompido do worker vive nesta faixa;
        // sem este restore o worker morre em 360a016.
        let stack_atual = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        if !stack_win_antes.is_empty() && stack_antes != 0 && stack_atual != 0 {
            let win_novo_ini = if stack_atual != stack_antes {
                stack_atual + stack_win_ini.saturating_sub(stack_antes)
            } else {
                stack_win_ini
            };
            if let Err(e) = self.alvo.escrever(win_novo_ini, &stack_win_antes) {
                log.push(format!("failed to restore stack window: {e}"));
            } else {
                log.push(format!(
                    "stack window [{stack_win_ini:#x}] restored at [{win_novo_ini:#x}] ({} bytes)",
                    stack_win_antes.len()
                ));
            }
        } else {
            log.push(format!(
                "stack window NOT restored: empty={} stack_antes={stack_antes:#x} stack_atual={stack_atual:#x}",
                stack_win_antes.is_empty()
            ));
        }
        // Revive o contexto de carga do loadsafe: devolve os 0x200 bytes do
        // buffer [rbp-0x158] como estavam no pause. Se o GC reaproveitou a
        // memória, sobrescreve o lixo por cima — o cursor +0x20 volta a ser
        // gravável e o newLclosure de 360a016 não morre.
        if let Some(b) = &r12_snap {
            if r12_pre > 0x1000 {
                match self.alvo.escrever(r12_pre, b) {
                    Ok(()) => log.push(format!(
                        "r12 ctx restaurado: {} bytes em {r12_pre:#x}",
                        b.len()
                    )),
                    Err(e) => log.push(format!("r12 ctx restore FALHOU: {e}")),
                }
            }
        }
        // Veredito H2 vs H3: a pilha da VM se moveu durante o run? O frame
        // nativo do loadsafe ([rbp-0x158] e [r12+0x20]) sobreviveu aos nossos
        // writes? Estado final é o que o worker retoma.
        if stack_depois != stack_antes && stack_depois != 0 {
            log.push(format!(
                "STACK MOVIDA no run: {stack_antes:#x} -> {stack_depois:#x} (realloc; l_antes writeback reponta o buffer velho)"
            ));
        }
        if rbp_pre > 0x1000 {
            let r12_pos = self.alvo.u64_em(rbp_pre.wrapping_sub(0x158)).unwrap_or(0);
            let campo = if r12_pos > 0x1000 {
                self.alvo.u64_em(r12_pos.wrapping_add(0x20)).unwrap_or(0xdead_dead)
            } else {
                0
            };
            log.push(format!(
                "post-call native: [rbp-0x158]={r12_pos:#x} (pre={r12_pre:#x}) [r12+0x20]={campo:#x}"
            ));
        }
        self.restaurar_topo(l, top_antes, stack_antes, log);
        for (i, p) in (func..func + 16 * 3).step_by(16).enumerate() {
            let val = self.alvo.u64_em(p).unwrap_or(0);
            let tt = self.alvo.u32_em(p + OFF_TT).unwrap_or(0xff);
            match tt {
                0 => log.push(format!("  retorno[{i}]: numero {}", f64::from_bits(val))),
                1 => log.push(format!("  retorno[{i}]: booleano {}", if val != 0 { "true" } else { "false" })),
                6 => {
                    if let Some(txt) = self.ler_tstring(val) {
                        log.push(format!("  retorno[{i}]: string {txt:?}"));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Devolve `L->top` ao valor de antes da carga.
    ///
    /// O `luaD_call` remoto deixa no topo a closure e os temporários do script.
    /// O `luaD_call` original do jogo (que o hook libera em seguida) empilharia
    /// por cima disso; a pilha cresce a cada execução e o cliente acaba
    /// morrendo no caminho de script dele (medido: SIGSEGV após ~5 execuções).
    /// O topo é a única coisa a restaurar: `ci`/`base` o próprio `luaD_call`
    /// devolve, e o valor da closure fica na memória abaixo do topo restaurado.
    pub(crate) fn restaurar_topo(&self, l: u64, top_antes: u64, stack_antes: u64, log: &mut Vec<String>) {
        let atual = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        // A pilha do Lua pode ser REALOCADA durante a chamada. Guardar o
        // endereço absoluto e devolvê-lo depois aponta para memória liberada —
        // era isso que derrubava o cliente logo após a primeira execução.
        // O que se preserva é o deslocamento em relação a `L->stack`.
        let stack = self.alvo.u64_em(l + OFF_STACK).unwrap_or(0);
        let novo = if stack_antes != 0 && stack != 0 {
            stack + top_antes.saturating_sub(stack_antes)
        } else {
            top_antes
        };
        if atual == novo {
            return;
        }
        if let Err(e) = self.alvo.escrever(l + OFF_TOP, &novo.to_le_bytes()) {
            log.push(format!("failed to restore the top: {e}"));
        } else {
            log.push(format!("top restored: {atual:#x} -> {novo:#x}"));
        }
    }

    pub(crate) fn registrar_parada(&self, tid: i32, log: &mut Vec<String>) {
        if let Ok((rip, rsp)) = regs_de(tid) {
            log.push(format!(
                "stopped at rip={rip:#x} (+{:#x} of payload) rsp={rsp:#x}",
                rip.saturating_sub(self.alvo.base)
            ));
        }
    }

    /// Estado da VM no momento da falha: ci, savedpc, primeiro opcode e o handler
    /// que a tabela de dispatch aponta para ele.
    fn diagnostico_vm(&self, l: u64, log: &mut Vec<String>) {
        // o VM (0x36007a3) lê a CI de [L+8]
        let ci = self.alvo.u64_em(l + 0x08).unwrap_or(0);
        let top = self.alvo.u64_em(l + OFF_TOP).unwrap_or(0);
        let base = self.alvo.u64_em(l + OFF_BASE).unwrap_or(0);
        let vm_sel = self.alvo.bytes(l + 6, 1).map(|b| b[0]).unwrap_or(0xff);
        log.push(format!("  vm: ci={ci:#x} base={base:#x} top={top:#x} [L+6]={vm_sel}"));
        if ci == 0 {
            return;
        }
        let pc = self.alvo.u64_em(ci + 0x20).unwrap_or(0);
        let proto_ci = self.alvo.u64_em(ci + 0x10).unwrap_or(0);
        let c_ci = self.alvo.u64_em(ci + 0x18).unwrap_or(0);
        log.push(format!("  ci: proto={proto_ci:#x} c={c_ci:#x} codeentry={pc:#x}"));
        if pc == 0 {
            return;
        }
        // tabela conforme [L+6]: ==0 -> VM1 (0x6e8cbc0), !=0 -> VM2 (0x6e8c3c0).
        // As duas têm 256 slots (byte de opcode = índice, instrução de 4 bytes).
        let tab = if vm_sel == 0 { 0x6e8cbc0u64 } else { 0x6e8c3c0u64 };
        let rotulo = if vm_sel == 0 { "VM1" } else { "VM2" };
        let handler_de = |t: u64, op: u64| self.alvo.u64_em(self.alvo.base + t + op * 8).unwrap_or(0);
        let insn = self.alvo.u32_em(pc).unwrap_or(0xffff_ffff);
        let op = (insn & 0xff) as u64;
        log.push(format!(
            "  first instruction {insn:#010x} (op {op}) handler({rotulo})={:#x}",
            handler_de(tab, op)
        ));
        // contagem cheia das duas tabelas: slots preenchidos (0..255)
        for (nome, t) in [("VM1", 0x6e8cbc0u64), ("VM2", 0x6e8c3c0u64)] {
            let cheios: Vec<u64> = (0..256u64).filter(|i| handler_de(t, *i) != 0).collect();
            log.push(format!("  tabela {nome} @{t:#x}: {} preenchidos: {cheios:?}", cheios.len()));
        }
        // Caminha o fluxo a partir do codeentry da CI (instruções fixas de 4
        // bytes) por 128 instruções, sem parar em handler nulo: o dump completo
        // do CE executável permite casar byte-a-byte com a seção serializada
        // (derivação da permutação serialized->executable do loadsafe).
        for i in 0..300u32 {
            let p = pc + i as u64 * 4;
            let insn = self.alvo.u32_em(p).unwrap_or(0xffff_ffff);
            let op = (insn & 0xff) as u64;
            let h = handler_de(tab, op);
            log.push(format!("  insn[{i}] @{p:#x}: {insn:#010x} op={op} handler={h:#x}"));
        }
    }

    pub(crate) fn executar_estrategia(
        &self,
        sessao: &Sessao,
        estrategia: u32,
        nresultados: u64,
        l: u64,
        func: u64,
        trap: u64,
        log: &mut Vec<String>,
    ) -> Result<u64, ErroMotor> {
        match estrategia {
            2 => sessao
                .chamar(&self.alvo, self.alvo.base + self.anchors.lua_d_call.unwrap_or(0), [l, func, nresultados, 0, 0, 0], trap, 0)
                .map_err(|e| ErroMotor::Io(e.to_string())),
            3 => {
                self.conferir_prologo(FN_PRECALL, &[0x55, 0x48, 0x89, 0xe5, 0x41, 0x57])?;
                let r = sessao
                    .chamar(&self.alvo, self.alvo.base + FN_PRECALL, [l, func, 0, 0, 0, 0], trap, 0)
                    .map_err(|e| ErroMotor::Io(e.to_string()))?;
                log.push(format!("precall ret={r}"));
                self.conferir_prologo(FN_EXECUTAR, &[0x80, 0x7f, 0x06, 0x00])?;
                sessao
                    .chamar(&self.alvo, self.alvo.base + FN_EXECUTAR, [l, 0, 0, 0, 0, 0], trap, 0)
                    .map_err(|e| ErroMotor::Io(e.to_string()))
            }
            _ => {
                self.conferir_prologo(FN_CORPO_CALL, &[0x55, 0x48, 0x89, 0xe5, 0x41, 0x57])?;
                sessao
                    .chamar(&self.alvo, self.alvo.base + FN_CORPO_CALL, [l, func, nresultados, 0, 0, 0], trap, 0)
                    .map_err(|e| ErroMotor::Io(e.to_string()))
            }
        }
    }

    /// Desarma a recusa de assinatura do `loadsafe` para chunks grandes.
    ///
    /// O site é a comparação com 1 logo depois do verificador.
    /// Com a constante trocada por 0x7f o desvio é sempre tomado, então o
    /// undump roda sem que o status "corrupted" derrube a carga. Só o compare
    /// muda: o verificador continua executando e nada mais no cliente depende
    /// do retorno dele (xref único, medido por payload).
    fn dispensar_verificacao(&self, log: &mut Vec<String>) -> Result<(), ErroMotor> {
        let site = self.alvo.base + SITE_VERIFICACAO;
        let atual = self.alvo.bytes(site, 4).map_err(|e| ErroMotor::Io(e.to_string()))?;
        if atual == BYTES_VERIFICACAO_PATCH {
            return Ok(());
        }
        if atual != BYTES_VERIFICACAO {
            return Err(ErroMotor::Io(format!(
                "verification site at +{SITE_VERIFICACAO:#x} does not match ({}); different payload",
                hex(&atual)
            )));
        }
        // uma escrita de 1 byte é atômica, mas parar as threads evita que uma
        // thread já dentro do compares veja o valor novo no meio da instrução
        let paradas = self.alvo.parar_com_guarda();
        let r = self.alvo.escrever(site + 2, &[0x7f]);
        drop(paradas);
        r.map_err(|e| ErroMotor::Io(e.to_string()))?;
        log.push("signature check skipped (chunk >= 280 bytes)".into());
        Ok(())
    }

    /// Confere o prólogo antes de chamar um endereço medido por payload: se o
    /// payload mudou, falha alto em vez de matar o cliente.
    fn conferir_prologo(&self, offset: u64, esperado: &[u8]) -> Result<(), ErroMotor> {
        let b = self
            .alvo
            .bytes(self.alvo.base + offset, esperado.len())
            .map_err(|e| ErroMotor::Io(e.to_string()))?;
        if b != esperado {
            return Err(ErroMotor::Io(format!(
                "prologue at +{offset:#x} does not match ({}), address measured in another payload",
                hex(&b)
            )));
        }
        Ok(())
    }

    /// A closure que o load empurrou: exatamente uma TValue acima do topo antigo,
    /// com tt de função (8, medido em runtime — fica em +0xc).
    fn closure_no_topo(&self, l: u64, top_antes: u64, log: &mut Vec<String>) -> Option<u64> {
        let top = self.alvo.u64_em(l + OFF_TOP).ok()?;
        log.push(format!("top after load: {top:#x} (before {top_antes:#x})"));
        if top != top_antes + 16 {
            log.push(format!("delta inesperado: {} slots", (top as i64 - top_antes as i64) / 16));
            return None;
        }
        let cand = top - 16;
        let tt = self.alvo.u32_em(cand + OFF_TT).ok()?;
        log.push(format!("TValue at {cand:#x}: value {:#x} tt={tt}", self.alvo.u64_em(cand).unwrap_or(0)));
        (tt == TT_FUNCAO).then_some(cand)
    }

    /// Lê uma `TString` de Lua (tt 6 no build medido): len em +0x14, dados em +0x18.
    fn ler_tstring(&self, ptr: u64) -> Option<String> {
        let len = self.alvo.u32_em(ptr + 0x14).ok()? as usize;
        if len == 0 || len > 4096 {
            return None;
        }
        let bytes = self.alvo.bytes(ptr + 0x18, len).ok()?;
        Some(String::from_utf8_lossy(&bytes).to_string())
    }

    /// A thread parada *dentro do laço de pausa* do stub. É a única que executa
    /// o bloco de spin (as demais saem na primeira checagem e pulam para `SPIN_FIM`), então
    /// é ela que segura os registradores da chamada freada.
    /// Quantos endereços de retorno do loadsafe (0x3608610..0x360a095) há na
    /// pilha nativa da thread — >0 = worker com carga de script em voo.
    fn n_loadsafe_frames(&self, r: &[u64; 27]) -> usize {
        let rbp = r[4];
        let rsp = r[19];
        if rbp < 0x1000 || rsp < 0x1000 || rsp >= rbp + 0x10_0000 {
            return 0;
        }
        let lo = self.alvo.base + 0x3608610;
        let hi = self.alvo.base + 0x360a095;
        let ini = rsp.wrapping_sub(0x10000);
        let fim = (rbp + 0x200).min(ini + 0x20000);
        let Ok(b) = self.alvo.bytes(ini, (fim - ini) as usize) else {
            return 0;
        };
        b.chunks_exact(8)
            .filter(|w| {
                let q = u64::from_le_bytes((*w).try_into().unwrap());
                q >= lo && q < hi
            })
            .count()
    }

    fn thread_em_pausa(&self, tids: &[i32], stub: u64) -> Option<i32> {
        for tid in tids {
            let Some(r) = regs_completos(*tid) else { continue };
            let Some(off) = r[16].checked_sub(stub) else { continue };
            if (crate::hook::SPIN_INICIO..crate::hook::SPIN_FIM).contains(&off) {
                return Some(*tid);
            }
        }
        None
    }
}

fn regs_completos(tid: i32) -> Option<[u64; 27]> {
    #[repr(C)]
    struct R {
        v: [u64; 27],
    }
    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    }
    let mut r = R { v: [0; 27] };
    let rc = unsafe { ptrace(12, tid, std::ptr::null_mut(), &mut r as *mut R as *mut u8) };
    (rc == 0).then_some(r.v)
}

fn regs_de(tid: i32) -> Result<(u64, u64), ()> {
    #[repr(C)]
    struct R {
        v: [u64; 27],
    }
    extern "C" {
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: *mut u8) -> i64;
    }
    let mut r = R { v: [0; 27] };
    unsafe {
        if ptrace(12, tid, std::ptr::null_mut(), &mut r as *mut R as *mut u8) != 0 {
            return Err(());
        }
    }
    Ok((r.v[16], r.v[19]))
}

const PROT_RW: u64 = 3;
const PROT_RWX: u64 = 7;

/// Cabeçalho do anel (MAGIC + VERSAO), o que o jogo confere antes de usar o anel.
fn cabecalho_anel() -> [u8; 12] {
    let mut c = [0u8; 12];
    c[..8].copy_from_slice(ponte_layout::MAGIC);
    c[8..].copy_from_slice(&ponte_layout::VERSAO.to_le_bytes());
    c
}

/// Os 8 parâmetros nativos ficam na MESMA linha do `function(` e o `, ...)` na do `end`,
/// senão `linha_do_usuario()` desloca. Args vêm de chamar_closure (empilhar_nativas).
fn embrulhar(corpo: &str) -> String {
    format!(
        "local __ok, __err = coroutine.resume(coroutine.create(function(__n_grm, __n_srm, __n_sro, __n_gk, __n_gu, __n_gg, __n_pe, __n_pr, __n_sk, __n_su, ...)\n{corpo}\nend), ...)\n\
         if not __ok then print(\"LUARIA_ERRO \" .. tostring(__err)) end\n"
    )
}

/// Trailer de 40 bytes do container do loader interno (0x271a370 do payload):
/// A@0, gap, B=A^0x946ac432@8, gap, C@16, 16 bytes de gap, D@36. A tem que ser
/// 0 (campo de offset de bytecode); C/D são checksums de byte (0 funciona).
pub(crate) fn trailer_container(a: u32, c: u32, d: u32) -> Vec<u8> {
    let magic: u32 = 0x946ac432;
    let b = a ^ magic;
    let mut tr = Vec::with_capacity(40);
    tr.extend_from_slice(&a.to_le_bytes());
    tr.extend_from_slice(&[0u8; 4]);
    tr.extend_from_slice(&b.to_le_bytes());
    tr.extend_from_slice(&[0u8; 4]);
    tr.extend_from_slice(&c.to_le_bytes());
    tr.extend_from_slice(&[0u8; 16]);
    tr.extend_from_slice(&d.to_le_bytes());
    tr
}

/// Compila o chunk para bytecode Luau (o caminho que o motor do jogo usa).
///
/// O binário vem de `LUARIA_LUAU_COMPILE`, de `~/.cache/luaria/luau-compile`, de
/// `tools/luau-compile` ou do PATH — nesta ordem. Precisa ser da **mesma release
/// do Luau** que a VM do cliente (release/735): o enum de opcodes muda entre
/// releases e só o mapa por nome sobrevive, então o compilador tem que falar a
/// mesma língua. `tools/luau.sh` monta esse binário.
pub fn compilar(fonte: &str) -> Result<Vec<u8>, String> {
    let exe = match std::env::var("LUARIA_LUAU_COMPILE") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            let cache = std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(".cache/luaria/luau-compile"))
                .unwrap_or_default();
            let local = PathBuf::from("tools/luau-compile");
            if cache.exists() {
                cache
            } else if local.exists() {
                local
            } else {
                PathBuf::from("luau-compile")
            }
        }
    };
    let arq = std::env::temp_dir().join(format!("luaria-{}.lua", std::process::id()));
    std::fs::write(&arq, fonte).map_err(|e| format!("{exe:?}: {e}"))?;
    // -O0 de propósito: com -O1+ o compilador emite FASTCALL1 para builtins
    // (`type`, etc.) e a VM do cliente executa o builtin errado (medido:
    // `type(x) == "table"` vira "attempt to index nil with 'table'").
    // Os FFlags abaixo sobem a versão do bytecode (fastpcall=14, costmodel=12,
    // callfeedback=11). A VM do cliente é a release/735 mas o *formato* que ela
    // aceita é o do release base: emitir 9 evita LOP_FASTPCALL/LOP_CALLFB e o
    // caminho de tipos mais novo. Ajustável por LUARIA_FFLAGS.
    let fflags = std::env::var("LUARIA_FFLAGS").unwrap_or_else(|_| {
        "LuauCompileFastpcall=false,LuauEmitCallFeedback=false,LuauBytecodeCostModel=false,LuauCompileEmitVectorDouble=false"
            .to_string()
    });
    let saida = std::process::Command::new(&exe)
        .args([
            "--binary",
            &format!("-O{}", std::env::var("LUARIA_LUAU_O").unwrap_or_else(|_| "0".into())),
            // -g0: sem lineinfo/debug no proto — o padding de CALL (2 palavras
            // extras por instrução) mudaria o sizecode e os deltas de linha
            // teriam que ser remendados junto.
            &format!("-g{}", std::env::var("LUARIA_LUAU_G").unwrap_or_else(|_| "0".into())),
            &format!("--fflags={fflags}"),
        ])
        .arg(&arq)
        .output()
        .map_err(|e| format!("{exe:?}: {e}"))?;
    let _ = std::fs::remove_file(&arq);
    if !saida.status.success() {
        return Err(String::from_utf8_lossy(&saida.stderr).trim().to_string());
    }
    if saida.stdout.is_empty() {
        return Err("compilador devolveu bytecode vazio".into());
    }
    Ok(saida.stdout)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn identidade_padrao_e_lixo_desligam() {
        assert_eq!(identidade_de(None), 8);
        assert_eq!(identidade_de(Some("abc")), 0);
        assert_eq!(identidade_de(Some("-1")), 0);
        assert_eq!(identidade_de(Some(" 8 ")), 8);
        assert_eq!(identidade_de(Some("0")), 0);
    }

    /// O slot do objeto de capability não pode pisar nos slots que o stub usa.
    #[test]
    fn embrulho_nao_desloca_linha_do_usuario() {
        let corpo = format!(
            "local __luaria_arquivos = {{}}\n{}\n{}__USUARIO__",
            crate::prelude::completo(),
            crate::prelude::ponte_globais("x")
        );
        let fonte = embrulhar(&corpo);
        assert!(fonte.contains("function(__n_grm, __n_srm, __n_sro, __n_gk, __n_gu, __n_gg, __n_pe, __n_pr, __n_sk, __n_su, ...)"));
        let linha = fonte.lines().position(|l| l.contains("__USUARIO__")).unwrap() + 1;
        assert_eq!(linha, linha_do_usuario());
    }

    #[test]
    fn embrulho_compila() {
        match compilar(&embrulhar("print(__n_grm, ...)")) {
            Err(e) if e.contains("os error 2") => eprintln!("luau-compile indisponível"),
            r => assert!(r.is_ok(), "{r:?}"),
        }
    }

    #[test]
    fn slot_de_caps_livre_no_stub() {
        use crate::hook::{OFF_ARGS, OFF_RETVAL};
        assert!(OFF_CAPS_OBJ >= OFF_RETVAL + 8 && OFF_CAPS_OBJ + 8 <= OFF_ARGS);
        assert!(OFF_REGIAO >= OFF_CAPS_OBJ + 8 && OFF_REGIAO + 8 <= OFF_ARGS);
        assert!(OFF_PONTE_PAGINA >= OFF_REGIAO + 8 && OFF_PONTE_ANEL + 8 <= OFF_NOME);
    }

    /// O prelude entra em todo chunk: se ele não compilar ou o parser de protos
    /// não der conta das funções aninhadas dele, nada roda.
    #[test]
    fn prelude_compila_e_parseia() {
        let fonte = format!(
            "local __luaria_arquivos = {{}}\n{}\n{}print(\"ok\")",
            crate::prelude::completo(),
            crate::prelude::ponte_globais("Settings = 1 print(Key)")
        );
        let b = match compilar(&fonte) {
            Ok(b) => b,
            // só pula sem o binário; erro de sintaxe no prelude tem que falhar
            Err(e) if e.contains("os error 2") => {
                eprintln!("luau-compile indisponível neste ambiente: {e}");
                return;
            }
            Err(e) => panic!("prelude não compila: {e}"),
        };
        // folga para o script do usuário e o instantâneo de arquivos na região de 2 MB
        assert!(b.len() < 400 * 1024, "bytecode do prelude = {} bytes", b.len());
        let code = crate::opcodes::code_section(&b, 0).expect("parser não achou o proto principal");
        assert!(!code.is_empty());
    }
}
