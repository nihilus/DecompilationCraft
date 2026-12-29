/*
 * DecompilationCraft Wine shim for native Windows IDA plugin DLLs.
 *
 * Build (MinGW-w64):
 *   x86_64-w64-mingw32-gcc -O2 -o build/ida64.exe shim.c
 *
 * The binary MUST be named after the host image the plugin imports
 * from - ida64.exe (EA64, default) or ida.exe (EA32, -DSHIM_EA32=1):
 * IDA plugin DLLs import their API functions from the IDA host image,
 * so the naming lets the Windows loader bind those imports to the
 * exports below (the same trick HexCraft's X-Tension shim relies on
 * for XWF_* exports).
 *
 * Protocol: see src/plugins/wine.rs. Lines in, lines out.
 *
 * The plugin_t layout is the IDA 9.x one (loader.hpp plugin_t,
 * HexRaysSA/ida-sdk v9.0.0-release:580; CASSERT sizeof==64 on x64):
 *   int version; int flags; plugmod_t *(*init)(void);
 *   void (*term)(void); bool (*run)(size_t);
 *   const char *comment, *help, *wanted_name, *wanted_hotkey;
 * The shim's older corpus layout (flags@0 ... run@56, no hotkey) is
 * detected in main() and normalized to this one. Native SDK plugins
 * export the PLUGIN data object; PLUGIN_ENTRY() is the other form.
 * Legacy plugins return an int from init() reinterpreted as a
 * pointer-sized value (0 = keep, -1 = unload); modern C++ plugmod
 * plugins return NULL/(plugmod_t*)2 (= PLUGIN_KEEP) or a plugmod_t
 * object whose vtable run()/dtor are dispatched directly (see the
 * plugmod section before main()).
 * Hex-Rays decompile callbacks ARE invoked with the real SDK
 * calling convention (see invoke_decompile_callback before main()):
 * the host `decompile` command and the decompile() export build a
 * REAL-layout cfunc_t (IDA SDK 9.5 hexrays.hpp field order; see
 * shim_build_cfunc before decompile()) and fire, in order,
 * hxe_print_func, hxe_func_printed, hxe_text_ready (or hxe_interr
 * on a failure/no-lines decompile), echoing/returning the host text
 * unless a callback returns nonzero or edits cfunc->sv (for
 * hxe_text_ready via the fabricated vdui_t's cfunc) - a replacement
 * at hxe_text_ready is honoured.
 * Event ids are hexrays_event_t values from hexrays.hpp
 * (ida-sdk-9x/src/include/hexrays.hpp:8545, also HexRaysSA/ida-sdk
 * gh). The real SDK callback is
 * hexrays_cb_t(ud, event, va_list) (hexrays.hpp:8817,
 * ssize_t idaapi (void*ud, hexrays_event_t, va_list)); this shim
 * invokes the stored callback through the MS x64 variadic call
 * shape cb(ud, event, ...) with the per-event SDK arguments as
 * actual extra arguments, so a callee doing va_start/va_arg after
 * its two named parameters reads them from the register save area
 * (r8/r9/stack) under both MSVC and MinGW x64 varargs.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* EA width: default EA64 (ea_t = unsigned long long, the historical
 * ida64.exe build, unchanged); -DSHIM_EA32=1 builds the EA32 variant
 * (ida.exe) with ea_t = uint32_t, as in IDA <=8.4 (both are x64 hosts).
 * Exported EA params/returns and fake-struct EA fields use shim_ea_t;
 * internal seed tables, wire parsing and qword values stay 64-bit. */
#if defined(SHIM_EA32) && SHIM_EA32
typedef uint32_t shim_ea_t;
#define SHIM_EA_BITS 32
#define SHIM_EXE_NAME "ida.exe"
#else
typedef unsigned long long shim_ea_t;
#define SHIM_EA_BITS 64
#define SHIM_EXE_NAME "ida64.exe"
#endif

/* cfunc_t is now built at the real IDA 9.5 SDK offsets (see
 * shim_build_cfunc before decompile(): entry_ea@0, mba@8, body@16,
 * sv@128/120, treeitems@160/152 EA64/EA32). The old fabricated
 * SHIM_CFUNC_TEXT_OFF/COUNT/LEN offsets (text ptr in the mba slot)
 * are gone; nothing reads the text pointer from cfunc+8 any more. */
/* Fabricated event offsets: id (int)@0, cfunc@8, ud@16, func ea@24
 * (shim_ea_t), func name ptr, cfunc ptr again, then the shim tail
 * success (int) / errcode (int). EA64 name@32, cfunc2@40, success@48;
 * EA32 name@28, cfunc2@36, success@44. The id is a real
 * hexrays_event_t value (hexrays.hpp enum, ENUM_SIZE(int)):
 * hxe_interr=11, hxe_print_func=13, hxe_func_printed=14,
 * hxe_text_ready=109 (the =100 UI block). No HT_* / failure-named
 * event exists in that header, so hxe_interr is the failure event. */
#define SHIM_CB_EVENT_NAME_OFF (24u + sizeof(shim_ea_t))
#define SHIM_CB_EVENT_CFUNC2_OFF (24u + sizeof(shim_ea_t) + sizeof(void *))
#define SHIM_CB_EVENT_ID_OFF 0u
#define SHIM_CB_EVENT_CFUNC_OFF 8u
#define SHIM_CB_EVENT_UD_OFF 16u
#define SHIM_CB_EVENT_EA_OFF 24u
/* Legacy cfunc text slots still written by decompile() and read by
 * shim_build_cfunc (text ptr / line count / byte len / event ptr /
 * ud after the ea at 0); restored compat defines (additive). */
#define SHIM_CFUNC_TEXT_OFF (sizeof(shim_ea_t))
#define SHIM_CFUNC_COUNT_OFF (SHIM_CFUNC_TEXT_OFF + sizeof(void *))
#define SHIM_CFUNC_LEN_OFF (SHIM_CFUNC_COUNT_OFF + sizeof(unsigned long long))
#define SHIM_CFUNC_EVENT_OFF (SHIM_CFUNC_LEN_OFF + sizeof(unsigned long long))
#define SHIM_CFUNC_UD_OFF (SHIM_CFUNC_EVENT_OFF + sizeof(void *))
#define SHIM_CB_EVENT_SUCCESS_OFF (SHIM_CB_EVENT_CFUNC2_OFF + sizeof(void *))
#define SHIM_CB_EVENT_ERRCODE_OFF (SHIM_CB_EVENT_SUCCESS_OFF + sizeof(int))
#define SHIM_HXE_INTERR 11
#define SHIM_HXE_PRINT_FUNC 13
#define SHIM_HXE_FUNC_PRINTED 14
#define SHIM_HXE_TEXT_READY 109

/* IDA 9.x plugin_t (loader.hpp v9.0.0-release:580-633; same order in
 * 9.1/9.2/main): version first, then flags, init/term/run, strings.
 * Offsets below are for x64 hosts (both shim variants are x64 PEs, so
 * pointer fields are 8 bytes in the EA32 build too). */
typedef struct plugin_t {
    int version;                  /* 0: IDP_INTERFACE_VERSION (900) */
    int flags;                    /* 4: PLUGIN_* bits */
    uintptr_t (__fastcall *init)(void); /* 8: legacy int or plugmod_t* */
    void (__fastcall *term)(void);/* 16 */
    int (__fastcall *run)(size_t);/* 24: bool(size_t) in SDK; ret ignored */
    const char *comment;          /* 32 */
    const char *help;             /* 40 */
    const char *wanted_name;      /* 48 */
    const char *wanted_hotkey;    /* 56 */
} plugin_t;
_Static_assert(sizeof(plugin_t) == 64, "IDA 9.x plugin_t is 64 bytes on x64");

/* Older shim-corpus layout (flags@0, version@32, no wanted_hotkey),
 * still used by sample/variant test plugins built to this shim's
 * documented layout. Detected and normalized in normalize_plugin(). */
typedef struct legacy_plugin_t {
    int flags;                    /* 0 */
    const char *comment;          /* 8 */
    const char *help;             /* 16 */
    const char *wanted_name;      /* 24 */
    int version;                  /* 32 */
    uintptr_t (__fastcall *init)(void); /* 40 */
    void (__fastcall *term)(void);/* 48 */
    void (__fastcall *run)(int);  /* 56 */
} legacy_plugin_t;
_Static_assert(sizeof(legacy_plugin_t) == 64, "legacy plugin_t is 64 bytes");

/* idaapi is __stdcall on Windows (pro.h); on x64 every convention is
 * the single Microsoft x64 one, so __fastcall typedefs match. */
typedef plugin_t *(__fastcall *plugin_entry_t)(void);

#define BADADDR_VALUE ((shim_ea_t)-1)
#define API_REPLY_BUFSIZE 8192

/* Defined with the plugmod helpers below main()'s call sites; the
 * name/segment aliases use it to never deref a guessed pointer. */
static int ptr_readable(const void *ptr, size_t len);

static void log_line(const char *tag, const char *text) {
    printf("%s %s\n", tag, text);
    fflush(stdout);
}

static int read_line(char *buf, size_t cap) {
    if (!fgets(buf, (int)cap, stdin)) return 0;
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return 1;
}

/* ---- Exported IDA API subset (bound by plugin imports) ----
 *
 * Approximations (verified where noted, otherwise documented):
 * - get_inf_attr() INF_* ids verified against Hex-Rays Docs
 *   "inf_attr | IDA 9.0sp1" (docs.hex-rays.com .../285) and the
 *   ida.hpp inftag_t mirror: INF_VERSION=0, INF_PROCNAME=1,
 *   INF_GENFLAGS=2, INF_LFLAGS=3, INF_BASEADDR=12,
 *   INF_START_IP=15, INF_START_EA=16, INF_MAIN=18, INF_MIN_EA=19,
 *   INF_MAX_EA=20, INF_OMIN_EA=21, INF_OMAX_EA=22, INF_IMAGEBASE=93.
 *   LFLG bits verified there too: LFLG_PC_FLAT=0x02, LFLG_64BIT=0x04,
 *   LFLG_MSF=0x20. Only dbinfo-seeded fields are answered from real
 *   seed data; INF_LFLAGS always sets LFLG_PC_FLAT (dbinfo has no
 *   16-bit distinction), INF_IMAGEBASE/INF_OMIN_EA/INF_OMAX_EA map
 *   to min/max_ea, everything else returns 0.
 * - get_func()/getseg() return one reused static fake struct each:
 *   func_t start_ea@0, end_ea@8, flags(u32)@16, rest zeroed;
 *   segment_t start_ea@0, end_ea@8, perm(u32)@16, rest zeroed.
 *   (EA32: the ea fields are 4 bytes - end_ea@4, flags/perm@8.)
 *   Real layouts are larger; fields beyond those are wrong/zero and
 *   the pointer is overwritten by the next get_func()/getseg() call.
 * - get_func_name(buf,bufsize,ea), get_name(buf,bufsize,ea) and
 *   get_cmt(buf,bufsize,ea,rpt) use the classic char* signatures from
 *   the task/sample plugin; IDA 9 qstring* overloads are NOT covered.
 * - get_segm_name(seg,buf,bufsize) looks the segment up by the u64
 *   at seg+0 (its start_ea) among seeded segments.
 * - set_name(ea,name[,flags])/set_name_ex(ea,name,flags)/
 *   set_func_name(ea,name) forward `api set_name <ea> <name...>`;
 *   set_cmt(ea,cmt,rpt) forwards
 *   `api set_cmt <ea> <repeat> <text...>`. Flags/repeat semantics
 *   beyond the forwarded repeat digit are not interpreted locally.
 * - get_item_size(ea) forwards `api insn_len <ea>` (fallback 4);
 *   next_head(ea[,maxea])/prev_head(ea[,minea]) forward
 *   `api next_head|prev_head <ea> 1` (extra arg ignored, as on x64
 *   a 1-arg caller simply leaves it undefined).
 * - print_insn_mnem(buf,ea) forwards `api insn_text <ea>`
 *   (`ok <mnemonic>\t<operands>`), copying at most 63 chars + NUL
 *   (caller buffer assumed >= 64 bytes, as in typical SDK usage).
 *   decode_insn(insn,ea) fetches the same text, stashes it for
 *   later print_insn_mnem(ea) calls, fills only offsets 0/8/16/24
 *   (EA32: 0/4/16/24 behind the 4-byte ea) of the caller's buffer
 *   (ea, size, mnemonic ptr, operands ptr into the static stash)
 *   and returns the forwarded insn_len.
 *   That is NOT a real insn_t ABI emulation.
 * - decompile(ea)/decompile_func(ea) forward
 *   `api decompile_text <ea>`: reply `ok <nlines> [<func_ea_hex>]`
 *   (func-ea token optional, old hosts omit it) followed by nlines
 *   lines read directly from stdin; each line may carry an optional
 *   `<ea_hex>\t` (or `-\t` = unknown) prefix, old hosts send raw
 *   text. Returns a real-layout cfunc_t (IDA 9.5 hexrays.hpp;
 *   shim_build_cfunc): entry_ea, mba (fabricated mba_t*), embedded
 *   body block, sv qvector<simpleline_t> of the host lines,
 *   treeitems qvector<citem_t*> (one cit_expr per line), empty
 *   user_* qmap blobs, CMAT_FINAL|CFS_TEXT state. Storage rotates
 *   8 slots (see builder). NULL on api failure / zero lines.
 * - get_screen_ea() returns the `cursor <eahex>` seed line if the
 *   host sent one, else BADADDR.
 * - Hex-Rays callback installers take (void* callback, void* ud),
 *   store both, return 1. The stored callback is invoked from the
 *   host `decompile` command and from decompile() (see
 *   invoke_decompile_callback) as a variadic MS x64 call
 *   cb(ud, event, ...) with the per-event SDK arguments (real
 *   hexrays_event_t ids: print_func/func_printed/text_ready, or
 *   interr on a miss) and a real-layout cfunc_t from
 *   shim_build_cfunc (callbacks edit cfunc->sv lines; for
 *   text_ready the argument is a fabricated vdui_t carrying the
 *   cfunc; see invoke_decompile_callback_one).
 * - callui(ui_screenea=11) writes the seeded cursor_ea through its
 *   ea_t* arg, so the SDK get_screen_ea() inline (kernwin.hpp:5374)
 *   works; the flat get_screen_ea() export below returns it directly.
 * - get_operand_type(ea,n)/get_operand_value(ea,n) parse the host
 *   `api insn_text` operand string shim-side (no new host verb):
 *   types are documented approximations (1=o_reg-like register,
 *   2=memory[...], 4=displacement-ish, 5=immediate, 7=near/label
 *   target, 0=void); values extract 0x/decimal/label-trailing-hex
 *   numbers, 0 for register operands. NOT real insn_t decoding.
 * - get_wide_byte/word/dword/qword(ea) assemble little-endian from
 *   the `api get_bytes` forwarding (0 on a short fetch). Always LE
 *   here, unlike get_word/get_dword/get_qword which honour the
 *   seeded db_isbe endianness.
 * - print_operand(buf,ea,n) splits the forwarded insn_text operands
 *   at top-level commas (op_token_at, no new host verb), copies
 *   operand n trimmed to min(len,63) chars + NUL, returns the copied
 *   length or 0.
 * - get_flags(ea) forwards `api get_flags <ea>` -> `ok <dec>`; on
 *   any non-ok/unparseable reply (old host without the verb) it
 *   falls back to insn_text success: 2048 if the insn is known,
 *   else 0. is_code(ea) = get_flags(ea) & 2048 (IDA FF_CODE 0x800);
 *   is_data(ea) = !is_code && get_item_size(ea) > 0 (get_item_size
 *   never returns 0 here - fallback 4 - so is_data is ~!is_code
 *   locally). Documented approximations, not real IDA item flags.
 * - init_hexrays_plugin(plugin,verbose) returns 1 so Hex-Rays
 *   plugins activate; term_hexrays_plugin() returns 0. Stored
 *   decompile callbacks ARE invoked from the host `decompile`
 *   command (invoke_decompile_callback, see header). get_hexdsp_ptr
 *   and get_hexdsp return the shim_hexdsp dispatcher function;
 *   see the hexcall_t code list at shim_hexdsp below.
 * - find_bytes(ea,pat,len) forwards `api search_bytes <ea> <hex>`
 *   -> `ok <addr_hex|BADADDR>` (exact bytes, from ea). The real
 *   find_binary/search_binary(start_ea,end_ea,pattern,radix,flags)
 *   parse the text pattern shim-side (radix 16: whitespace-separated
 *   two-hex-digit bytes, '?' nibble/byte wildcards, contiguous hex
 *   chunked in pairs; radix 2: 8-char 0/1/? bit tokens, MSB-aligned;
 *   any other radix -> BADADDR) into hex+mask and forward
 *   `api search_bytes_mask <origin_hex> <hex> <maskhex> <start_hex>
 *   <end_hex>` -> `ok <addr_hex|BADADDR>`. SEARCH_UP (flags&2)
 *   searches backward (the wire start/end order encodes the
 *   direction); other flags are ignored locally.
 * - typeinf.hpp P0/P1 flat ida_export helpers (the 171-name audit in
 *   ida_api_coverage.md / typeinf audit) are generated import
 *   resolvers; dstr_tinfo/tinfo_errstr are hand bodies returning "".
 *   No tinfo_t method semantics are emulated.
 * - get_func_flags(ea) returns 0x8 when ea is in (or at the start
 *   of) a seeded function, else 0. The 0x8 bit name is NOT verified
 *   against IDA headers in this tree; read it only as "seeded func".
 * - add_cref/add_dref (and _ex spellings), add_func/del_func and the
 *   other set/add/del generated bodies forward `api mutate`
 *   (see shim_mutate): the host records every mutation and applies
 *   xref/func/seg-range semantics where clear; the host's verdict
 *   drives the return, the generated default is the host-miss
 *   fallback.
 * - get_ea_name/get_global_name(buf,bufsize,ea) are buffer-style
 *   aliases of get_name (the shim's sample-plugin convention);
 *   get_segment_name(seg_or_ea,buf,bufsize) aliases get_segm_name by
 *   segment start or, for a non-pointer ea, by containing segment;
 *   get_bitness(ea) returns 64/32 from the seeded dbinfo bitness.
 * - get_name_ea(from,name) keeps the real IDA name->ea signature over
 *   the seeded sym table (already implemented); the ea->name
 *   copied-length lookup is get_name()/decompilationcraft_get_name().
 * - get_func_attr(ea,attr)/get_segm_attr(seg,attr) answer from the
 *   seeded func/seg tables (see their definitions for the attr ids
 *   and approximations; SEGATTR_NAME has no numeric answer, the name
 *   is served by get_segm_name()).
 * - jumpto(ea,seg) forwards `api jumpto <ea_hex>` (seg ignored),
 *   returning 1 on an `ok` reply. get_item_head(ea) asks the host
 *   head table via prev_head/next_head (fallback: ea itself).
 * - patch_byte/word/dword/qword/patch_bytes and the put_* spellings
 *   forward `api patch_bytes <ea_hex> <hexbytes>` (values encoded
 *   in the seeded db_isbe order, like get_word), returning 1 on a
 *   host `ok` reply else 0. create_byte/word/dword/qword and
 *   create_data/create_strlit/create_struct/create_align forward
 *   the same verb with zero bytes (len is an item count for
 *   create_word/dword/qword, a byte length for the others);
 *   create_insn zeroes get_item_size(ea) bytes; del_items forwards
 *   `api del_items <ea_hex> <flags_dec>` (n ignored: the host deletes
 *   the heads of the item at ea; 1 on a host `ok` other than `ok 0`).
 *   No real IDB item is created by create_*: the host receives only
 *   the byte patch.
 * - netnode_* flat resolvers keep an in-memory-only static table
 *   keyed by (node, tag) in the shim (see the netnode section);
 *   nothing is forwarded to or persisted by the host.
 * - typeinf til registry (new_til/get_til_by_name/get_til_name/
 *   load_til/free_til) and print_type() are in-memory-only
 *   approximations over a static shim-side registry / the seeded
 *   names; no .til file I/O and no real type printing (see below).
 */

static void vlog(const char *fmt, va_list ap) {
    char buf[2048];
    vsnprintf(buf, sizeof(buf), fmt, ap);
    log_line("log", buf);
}

__declspec(dllexport) void msg(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vlog(fmt, ap); va_end(ap);
}
__declspec(dllexport) void warning(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vlog(fmt, ap); va_end(ap);
}
__declspec(dllexport) void info(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vlog(fmt, ap); va_end(ap);
}
__declspec(dllexport) int qprintf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vlog(fmt, ap); va_end(ap);
    return 0;
}

__declspec(dllexport) int qsnprintf(char *buf, size_t bufsize, const char *fmt, ...) {
    va_list ap;
    int rc;
    if (!buf || bufsize == 0 || !fmt) return 0;
    va_start(ap, fmt);
    rc = vsnprintf(buf, bufsize, fmt, ap);
    va_end(ap);
    return rc;
}

__declspec(dllexport) char *qstrncpy(char *dst, const char *src, size_t size) {
    size_t len, copy;
    if (!dst) return NULL;
    if (size == 0) return dst;
    if (!src) {
        dst[0] = 0;
        return dst;
    }
    len = strlen(src);
    copy = len < size - 1 ? len : size - 1;
    memcpy(dst, src, copy);
    dst[copy] = 0;
    return dst;
}

/* ---- Seeded tables: names, funcs, segs, xrefs, dbinfo ---- */

typedef struct { unsigned long long addr; char *name; } sym_entry;
static sym_entry *syms = NULL;
static size_t nsyms = 0, symcap = 0;

typedef struct { unsigned long long start, end; char *name; } func_entry;
static func_entry *funcs = NULL;
static size_t nfuncs = 0, funccap = 0;

typedef struct { unsigned long long start, end; unsigned int perm; char *name; } seg_entry;
static seg_entry *segs = NULL;
static size_t nsegs = 0, segcap = 0;

typedef struct { unsigned long long from, to; int type; } xref_entry;
static xref_entry *xrefs = NULL;
static size_t nxrefs = 0, xrefcap = 0;

static int db_is64 = 0;
static int db_isbe = 0;
static unsigned long long db_min_ea = 0;
static unsigned long long db_max_ea = 0;
static unsigned long long db_entry_ea = 0;
static unsigned long long cursor_ea = BADADDR_VALUE;
/* Last til name created in the shim til registry (see til_create);
 * dstr_tinfo/tinfo_errstr and serialize_* report it when no seeded
 * name applies. */
static char shim_til_last_name[64];
static void shim_apply_inf_tag(unsigned long long tag, unsigned long long value) {
    switch (tag) {
    case 3: /* INF_LFLAGS */
        db_is64 = (value & 0x04u) != 0;
        db_isbe = (value & 0x20u) != 0;
        break;
    case 12: case 19: case 21: case 27: case 93:
        db_min_ea = value;
        break;
    case 20: case 22: case 28:
        db_max_ea = value;
        break;
    case 15: case 16: case 18:
        db_entry_ea = value;
        break;
    default:
        break;
    }
}
static void add_sym(unsigned long long addr, const char *name);

__declspec(dllexport) int decompilationcraft_get_name(char *buf, size_t bufsize, shim_ea_t ea) {
    if (!buf || bufsize == 0) return 0;
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].addr == ea) {
            size_t len = strlen(syms[i].name);
            size_t copy = len < bufsize - 1 ? len : bufsize - 1;
            memcpy(buf, syms[i].name, copy);
            buf[copy] = 0;
            return (int)copy;
        }
    }
    buf[0] = 0;
    return 0;
}
/* Plugins compiled against the IDA SDK import `get_name`; export it
 * under that name too (signature in sample plugin matches ours). */
__declspec(dllexport) int get_name(char *buf, size_t bufsize, shim_ea_t ea) {
    return decompilationcraft_get_name(buf, bufsize, ea);
}

static int copy_to_buf(char *buf, size_t bufsize, const char *text) {
    size_t len, copy;
    if (!buf || bufsize == 0) return 0;
    if (!text) text = "";
    len = strlen(text);
    copy = len < bufsize - 1 ? len : bufsize - 1;
    memcpy(buf, text, copy);
    buf[copy] = 0;
    return (int)copy;
}

__declspec(dllexport) int get_func_name(char *buf, size_t bufsize, shim_ea_t ea) {
    if (!buf || bufsize == 0) return 0;
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end) {
            copy_to_buf(buf, bufsize, funcs[i].name);
            return 1;
        }
    }
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start == ea) {
            copy_to_buf(buf, bufsize, funcs[i].name);
            return 1;
        }
    }
    buf[0] = 0;
    return 0;
}

typedef struct {
    shim_ea_t start_ea; /* 0 */
    shim_ea_t end_ea;   /* 8 (EA32: 4) */
    uint32_t flags;     /* 16 (EA32: 8) */
    unsigned char rest[232];
} fake_func_t;
static fake_func_t fake_func;

typedef struct {
    shim_ea_t start_ea; /* 0 */
    shim_ea_t end_ea;   /* 8 (EA32: 4) */
    uint32_t perm;      /* 16 (EA32: 8) */
    unsigned char rest[232];
} fake_seg_t;
static fake_seg_t fake_seg;

__declspec(dllexport) void *get_func(shim_ea_t ea) {
    func_entry *found = NULL;
    for (size_t i = 0; i < nfuncs && !found; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end) found = &funcs[i];
    }
    for (size_t i = 0; i < nfuncs && !found; i++) {
        if (funcs[i].start == ea) found = &funcs[i];
    }
    if (!found) return NULL;
    memset(&fake_func, 0, sizeof(fake_func));
    fake_func.start_ea = (shim_ea_t)found->start;
    fake_func.end_ea = (shim_ea_t)found->end;
    fake_func.flags = 0;
    return &fake_func;
}

__declspec(dllexport) void *getseg(shim_ea_t ea) {
    seg_entry *found = NULL;
    for (size_t i = 0; i < nsegs; i++) {
        if (segs[i].start <= ea && ea < segs[i].end) { found = &segs[i]; break; }
    }
    if (!found) return NULL;
    memset(&fake_seg, 0, sizeof(fake_seg));
    fake_seg.start_ea = (shim_ea_t)found->start;
    fake_seg.end_ea = (shim_ea_t)found->end;
    fake_seg.perm = found->perm;
    return &fake_seg;
}

/* Resolve a func_t* (its start_ea at offset 0) or a bare ea in a
 * seeded function to that function's start ea. */
static unsigned long long func_start_for_ptr_or_ea(void *p) {
    shim_ea_t start = 0;
    unsigned long long ea;
    size_t i;
    if (!p) return BADADDR_VALUE;
    if (ptr_readable(p, sizeof(start))) {
        memcpy(&start, p, sizeof(start));
        for (i = 0; i < nfuncs; i++) {
            if (funcs[i].start == start ||
                (funcs[i].start <= start && start < funcs[i].end))
                return funcs[i].start;
        }
    }
    ea = (unsigned long long)(uintptr_t)p;
    for (i = 0; i < nfuncs; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end) return funcs[i].start;
    }
    return BADADDR_VALUE;
}

__declspec(dllexport) int get_segm_name(void *seg, char *buf, size_t bufsize) {
    shim_ea_t start = 0;
    if (!buf || bufsize == 0 || !ptr_readable(buf, bufsize)) return 0;
    if (!seg) {
        buf[0] = 0;
        return 0;
    }
    if (ptr_readable(seg, sizeof(start))) {
        memcpy(&start, seg, sizeof(start));
        for (size_t i = 0; i < nsegs; i++) {
            if (segs[i].start == start) return copy_to_buf(buf, bufsize, segs[i].name);
        }
    } else {
        /* Not a segment_t*: treat the value itself as an ea. */
        start = (shim_ea_t)(uintptr_t)seg;
        for (size_t i = 0; i < nsegs; i++) {
            if (segs[i].start <= start && start < segs[i].end)
                return copy_to_buf(buf, bufsize, segs[i].name);
        }
    }
    buf[0] = 0;
    return 0;
}

/* Alias of get_segm_name accepting either a segment_t* or a bare ea
 * in the first argument (see header comment). */
__declspec(dllexport) int get_segment_name(void *seg_or_ea, char *buf, size_t bufsize) {
    return get_segm_name(seg_or_ea, buf, bufsize);
}

__declspec(dllexport) int get_inf_is_64bit(void) { return db_is64 ? 1 : 0; }
/* Shim approximation: 64/32 from seeded dbinfo; ea ignored (a no-arg
 * caller leaves it undefined, which is fine - it is never read). */
__declspec(dllexport) int get_bitness(shim_ea_t ea) { (void)ea; return db_is64 ? 64 : 32; }
__declspec(dllexport) int get_inf_is_be(void) { return db_isbe ? 1 : 0; }
__declspec(dllexport) shim_ea_t get_inf_min_ea(void) { return db_min_ea; }
__declspec(dllexport) shim_ea_t get_inf_max_ea(void) { return db_max_ea; }
__declspec(dllexport) shim_ea_t get_inf_start_ip(void) { return db_entry_ea; }

enum {
    SHIM_INF_LFLAGS = 3,
    SHIM_INF_START_IP = 15,
    SHIM_INF_START_EA = 16,
    SHIM_INF_MIN_EA = 19,
    SHIM_INF_MAX_EA = 20,
    SHIM_INF_OMIN_EA = 21,
    SHIM_INF_OMAX_EA = 22,
    SHIM_INF_IMAGEBASE = 93
};

__declspec(dllexport) shim_ea_t get_inf_attr(long long id) {
    switch (id) {
    case SHIM_INF_LFLAGS:
        return (long long)(0x02u | (db_is64 ? 0x04u : 0u) | (db_isbe ? 0x20u : 0u));
    case SHIM_INF_START_IP:
    case SHIM_INF_START_EA:
        return (long long)db_entry_ea;
    case SHIM_INF_MIN_EA:
    case SHIM_INF_OMIN_EA:
    case SHIM_INF_IMAGEBASE:
        return (long long)db_min_ea;
    case SHIM_INF_MAX_EA:
    case SHIM_INF_OMAX_EA:
        return (long long)db_max_ea;
    default:
        return 0;
    }
}

/* ---- Seeded xref iteration: cref = type != 0, dref = type == 0 ---- */

static unsigned long long xref_first(unsigned long long ea, int want_cref, int from_side) {
    for (size_t i = 0; i < nxrefs; i++) {
        if ((xrefs[i].type != 0) != want_cref) continue;
        if (from_side) {
            if (xrefs[i].from == ea) return xrefs[i].to;
        } else {
            if (xrefs[i].to == ea) return xrefs[i].from;
        }
    }
    return BADADDR_VALUE;
}

static unsigned long long xref_next(unsigned long long ea, unsigned long long cur,
                                    int want_cref, int from_side) {
    for (size_t i = 0; i < nxrefs; i++) {
        unsigned long long result;
        if ((xrefs[i].type != 0) != want_cref) continue;
        if (from_side) {
            if (xrefs[i].from != ea) continue;
            result = xrefs[i].to;
        } else {
            if (xrefs[i].to != ea) continue;
            result = xrefs[i].from;
        }
        if (result > cur) return result;
    }
    return BADADDR_VALUE;
}

__declspec(dllexport) shim_ea_t get_first_cref_from(shim_ea_t ea) { return xref_first(ea, 1, 1); }
__declspec(dllexport) shim_ea_t get_next_cref_from(shim_ea_t ea, shim_ea_t cur) { return xref_next(ea, cur, 1, 1); }
__declspec(dllexport) shim_ea_t get_first_cref_to(shim_ea_t ea) { return xref_first(ea, 1, 0); }
__declspec(dllexport) shim_ea_t get_next_cref_to(shim_ea_t ea, shim_ea_t cur) { return xref_next(ea, cur, 1, 0); }
__declspec(dllexport) shim_ea_t get_first_dref_from(shim_ea_t ea) { return xref_first(ea, 0, 1); }
__declspec(dllexport) shim_ea_t get_next_dref_from(shim_ea_t ea, shim_ea_t cur) { return xref_next(ea, cur, 0, 1); }
__declspec(dllexport) shim_ea_t get_first_dref_to(shim_ea_t ea) { return xref_first(ea, 0, 0); }
__declspec(dllexport) shim_ea_t get_next_dref_to(shim_ea_t ea, shim_ea_t cur) { return xref_next(ea, cur, 0, 0); }

/* ---- Synchronous forwarding to the host ----
 * reply_buf at every call site is API_REPLY_BUFSIZE bytes; the reply
 * line is `ok`, `ok <payload>`, or (host error) anything else, which
 * payload extraction below treats as the payload itself. */

static int api_roundtrip(const char *request, char *reply_buf) {
    printf("%s\n", request);
    fflush(stdout);
    return read_line(reply_buf, API_REPLY_BUFSIZE);
}

static const char *reply_payload(const char *line) {
    if (strncmp(line, "ok ", 3) == 0) return line + 3;
    if (strcmp(line, "ok") == 0) return line + 2;
    return line;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t fetch_bytes(void *buf, size_t size, unsigned long long ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *hex;
    size_t got = 0;
    int hi = -1;
    if (!buf || size == 0) return 0;
    snprintf(request, sizeof(request), "api get_bytes %llx %llu",
             ea, (unsigned long long)size);
    if (!api_roundtrip(request, reply)) return 0;
    hex = reply_payload(reply);
    for (size_t i = 0; hex[i] && got < size; i++) {
        int v = hex_value(hex[i]);
        if (v < 0) continue;
        if (hi < 0) {
            hi = v;
        } else {
            ((unsigned char *)buf)[got++] = (unsigned char)((hi << 4) | v);
            hi = -1;
        }
    }
    return got;
}

__declspec(dllexport) int get_bytes(void *buf, size_t size, shim_ea_t ea) {
    return (int)fetch_bytes(buf, size, ea);
}

__declspec(dllexport) unsigned char get_byte(shim_ea_t ea) {
    unsigned char b[1] = {0};
    if (fetch_bytes(b, sizeof(b), ea) < 1) return 0;
    return b[0];
}

__declspec(dllexport) unsigned short get_word(shim_ea_t ea) {
    unsigned char b[2] = {0, 0};
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    if (db_isbe) return (unsigned short)((b[0] << 8) | b[1]);
    return (unsigned short)(b[0] | (b[1] << 8));
}

__declspec(dllexport) uint32_t get_dword(shim_ea_t ea) {
    unsigned char b[4] = {0, 0, 0, 0};
    uint32_t v = 0;
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    if (db_isbe) {
        v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    } else {
        v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    }
    return v;
}

__declspec(dllexport) uint64_t get_qword(shim_ea_t ea) {
    unsigned char b[8] = {0};
    uint64_t v = 0;
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    if (db_isbe) {
        for (size_t i = 0; i < sizeof(b); i++) v = (v << 8) | b[i];
    } else {
        for (size_t i = sizeof(b); i-- > 0;) v = (v << 8) | b[i];
    }
    return v;
}

__declspec(dllexport) int ask_yn(const char *question, int defanswer) {
    char request[64];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    (void)question;
    snprintf(request, sizeof(request), "api ask_yn %d", defanswer);
    if (!api_roundtrip(request, reply)) return defanswer;
    payload = reply_payload(reply);
    if (strcmp(payload, "1") == 0) return 1;
    if (strcmp(payload, "0") == 0) return 0;
    return defanswer;
}

__declspec(dllexport) int ask_str(char *str, size_t str_size, const char *prompt) {
    char reply[API_REPLY_BUFSIZE];
    (void)prompt;
    if (!api_roundtrip("api ask_str", reply)) return 0;
    if (str && str_size > 0) copy_to_buf(str, str_size, reply_payload(reply));
    return 1;
}

__declspec(dllexport) int get_cmt(char *buf, size_t bufsize, shim_ea_t ea, int rpt) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    (void)rpt;
    snprintf(request, sizeof(request), "api get_cmt %llx", (unsigned long long)ea);
    if (!api_roundtrip(request, reply)) {
        if (buf && bufsize > 0) buf[0] = 0;
        return 0;
    }
    if (!buf || bufsize == 0) return 0;
    return copy_to_buf(buf, bufsize, reply_payload(reply));
}

/* ---- Host-forwarded core APIs (set_name/set_cmt/items/heads/insn/decompile) ---- */

static int reply_is_ok(const char *line) {
    return strncmp(line, "ok", 2) == 0 &&
           (line[2] == 0 || line[2] == ' ' || line[2] == '\t');
}

/* Generic host forwarding shared by the generated API bodies below.
 * Request: `api generic <funcname> <a1_hex> <a2_dec>`; reply:
 * `ok <dec> [<string to end of line>]`. Returns 1 with *out_dec set
 * (and *out_str pointing at a static buffer, valid until the next
 * call) when the reply carries a decimal token; 0 otherwise --
 * including bare `ok` from a host without the generic verb -- so
 * callers fall back to their documented default return. */
static int shim_generic(const char *name, unsigned long long a1,
                        unsigned long long a2, long long *out_dec,
                        const char **out_str) {
    static char generic_reply_str[256];
    char request[320];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    char *endp = NULL;
    long long v;
    snprintf(request, sizeof(request), "api generic %s %llx %llu",
             name, a1, a2);
    if (!api_roundtrip(request, reply)) return 0;
    if (!reply_is_ok(reply)) return 0;
    payload = reply_payload(reply);
    while (*payload == ' ' || *payload == '\t') payload++;
    v = strtoll(payload, &endp, 10);
    if (endp == payload) return 0;
    if (out_dec) *out_dec = v;
    payload = endp;
    while (*payload == ' ' || *payload == '\t') payload++;
    snprintf(generic_reply_str, sizeof(generic_reply_str), "%s", payload);
    if (out_str) *out_str = generic_reply_str;
    return 1;
}

/* Buffer-first variant of shim_generic for bodies whose first
 * argument is an output buffer: (buf, ea, ...) copies the reply
 * string into buf (at most 63 chars + NUL, or bufsize-1 when a2 is
 * the bufsize of the (buf, bufsize, ea) form) and returns the
 * copied length. When buf is not a readable buffer, the first
 * argument is treated as the (ea, ...) form, forwarded as a1, and
 * -1 is returned with *out_dec set on a host hit. */
static int shim_generic_buf(const char *name, char *buf, unsigned long long a2,
                            unsigned long long a3, long long *out_dec) {
    const char *str = NULL;
    unsigned long long ea = a2;
    unsigned long long cap = 64;
    int bufsize_first = (a3 > a2 && a2 >= 1 && a2 <= 4096);
    if (out_dec) *out_dec = 0;
    if (!buf) return -1;
    if (bufsize_first) {
        ea = a3;
        cap = a2;
    }
    if (!ptr_readable(buf, bufsize_first ? (size_t)cap : 1)) {
        (void)shim_generic(name, (unsigned long long)(uintptr_t)buf, a2,
                           out_dec, NULL);
        return -1;
    }
    if (ea == 0) return -1;
    if (!shim_generic(name, ea, cap, out_dec, &str)) return -1;
    {
        size_t limit = bufsize_first ? (size_t)(cap - 1) : 63;
        size_t len = str ? strlen(str) : 0;
        size_t copy = len < limit ? len : limit;
        memcpy(buf, str, copy);
        buf[copy] = 0;
        return (int)copy;
    }
}

/* Mutation forwarding shared by the generated set-, add- and del-
 * shaped bodies below. Request:
 * `api mutate <name> <a1_hex> <a2_dec> <a3_hex> [<text>]`, where
 * <text> is the first of a2/a3 that is a readable printable C
 * string (the string argument of the real signature), single-lined.
 * Reply: `ok <dec> [<string>]` like shim_generic. The host records
 * every mutation (pending_mutations, drained via take_mutations)
 * and applies the ones with clear semantics (renames, comments,
 * func/seg ranges, xref add/del) to its session tables; the
 * returned dec is the host's applied/recorded verdict. On a host
 * miss (no reply, bare/non-ok reply, no decimal) the caller falls
 * back to its documented default return. */
static const char *shim_mutate_text(unsigned long long a2, unsigned long long a3,
                                    char *buf, size_t cap) {
    unsigned long long cand[2];
    size_t i;
    cand[0] = a2;
    cand[1] = a3;
    for (i = 0; i < 2; i++) {
        const unsigned char *s = (const unsigned char *)(uintptr_t)cand[i];
        size_t len = 0;
        int ok = 1;
        if (cand[i] < 0x10000 || !ptr_readable(s, 1)) continue;
        while (len < cap - 1 && len < 200 && s[len]) {
            unsigned char c = s[len];
            if (c == '\n' || c == '\r') c = ' ';
            else if (c < ' ' || c == 127) { ok = 0; break; }
            buf[len] = (char)c;
            len++;
        }
        if (!ok || len == 0 || s[len] != 0) continue;
        buf[len] = 0;
        return buf;
    }
    return NULL;
}

static int shim_mutate(const char *name, unsigned long long a1,
                       unsigned long long a2, unsigned long long a3,
                       long long *out_dec, const char **out_str) {
    static char mutate_reply_str[256];
    char textbuf[256];
    char request[1024];
    char reply[API_REPLY_BUFSIZE];
    const char *text;
    const char *payload;
    char *endp = NULL;
    long long v;
    text = shim_mutate_text(a2, a3, textbuf, sizeof(textbuf));
    if (text) {
        snprintf(request, sizeof(request), "api mutate %s %llx %llu %llx %s",
                 name, a1, a2, a3, text);
    } else {
        snprintf(request, sizeof(request), "api mutate %s %llx %llu %llx",
                 name, a1, a2, a3);
    }
    if (!api_roundtrip(request, reply)) return 0;
    if (!reply_is_ok(reply)) return 0;
    payload = reply_payload(reply);
    while (*payload == ' ' || *payload == '\t') payload++;
    v = strtoll(payload, &endp, 10);
    if (endp == payload) return 0;
    if (out_dec) *out_dec = v;
    payload = endp;
    while (*payload == ' ' || *payload == '\t') payload++;
    snprintf(mutate_reply_str, sizeof(mutate_reply_str), "%s", payload);
    if (out_str) *out_str = mutate_reply_str;
    return 1;
}

static int eq_ignore_case_a(const char *a, const char *b) {
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static void record_local_name(unsigned long long ea, const char *name) {
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].addr == ea) {
            free(syms[i].name);
            syms[i].name = _strdup(name ? name : "");
            return;
        }
    }
    add_sym(ea, name ? name : "");
}

/* IDA: bool set_name(ea_t ea, const char *name, int flags).
 * 2-arg callers leave flags undefined; it is ignored either way. */
__declspec(dllexport) int set_name(shim_ea_t ea, const char *name, int flags) {
    char request[API_REPLY_BUFSIZE];
    char reply[API_REPLY_BUFSIZE];
    (void)flags;
    snprintf(request, sizeof(request), "api set_name %llx %s", (unsigned long long)ea, name ? name : "");
    if (!api_roundtrip(request, reply)) return 0;
    if (!reply_is_ok(reply)) return 0;
    record_local_name(ea, name ? name : "");
    return 1;
}

__declspec(dllexport) int set_name_ex(shim_ea_t ea, const char *name, int flags) {
    return set_name(ea, name, flags);
}

__declspec(dllexport) int set_func_name(shim_ea_t ea, const char *name) {
    return set_name(ea, name, 0);
}

/* IDA: bool set_cmt(ea_t ea, const char *cmt, int rpt). */
__declspec(dllexport) int set_cmt(shim_ea_t ea, const char *cmt, int rpt) {
    char request[API_REPLY_BUFSIZE];
    char reply[API_REPLY_BUFSIZE];
    snprintf(request, sizeof(request), "api set_cmt %llx %d %s",
             (unsigned long long)ea, rpt, cmt ? cmt : "");
    if (!api_roundtrip(request, reply)) return 0;
    return reply_is_ok(reply) ? 1 : 0;
}

static int fetch_insn_len(unsigned long long ea, int *out) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    long v;
    char *endp = NULL;
    snprintf(request, sizeof(request), "api insn_len %llx", ea);
    if (!api_roundtrip(request, reply)) return 0;
    payload = reply_payload(reply);
    v = strtol(payload, &endp, 10);
    if (endp == payload || v <= 0) return 0;
    *out = (int)v;
    return 1;
}

__declspec(dllexport) int get_item_size(shim_ea_t ea) {
    int size = 4;
    if (!fetch_insn_len(ea, &size) || size <= 0) return 4;
    return size;
}

static unsigned long long parse_ea_payload(const char *payload) {
    char *endp = NULL;
    unsigned long long v;
    while (*payload == ' ' || *payload == '\t') payload++;
    if (*payload == 0 || eq_ignore_case_a(payload, "BADADDR")) return BADADDR_VALUE;
    v = strtoull(payload, &endp, 16);
    if (endp == payload) return BADADDR_VALUE;
    return v;
}

static unsigned long long head_roundtrip(const char *verb, unsigned long long ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    snprintf(request, sizeof(request), "api %s %llx 1", verb, ea);
    if (!api_roundtrip(request, reply)) return BADADDR_VALUE;
    return parse_ea_payload(reply_payload(reply));
}

/* Second arg is the IDA 2-arg form's maxea/minea; ignored (and
 * undefined for 1-arg callers, which is fine on the MS x64 ABI). */
__declspec(dllexport) shim_ea_t next_head(shim_ea_t ea, shim_ea_t max_ea) {
    (void)max_ea;
    return head_roundtrip("next_head", ea);
}

__declspec(dllexport) shim_ea_t prev_head(shim_ea_t ea, shim_ea_t min_ea) {
    (void)min_ea;
    return head_roundtrip("prev_head", ea);
}

/* Last fetched insn text; decode_insn stashes here so a following
 * print_insn_mnem for the same ea needs no second round-trip. */
static char last_insn_mnem[256];
static char last_insn_ops[1024];
static unsigned long long last_insn_ea = BADADDR_VALUE;
static int last_insn_valid = 0;

static int fetch_insn_text(unsigned long long ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    const char *tab;
    size_t mnem_len, ops_len;
    snprintf(request, sizeof(request), "api insn_text %llx", ea);
    if (!api_roundtrip(request, reply)) return 0;
    if (strncmp(reply, "error", 5) == 0) return 0;
    payload = reply_payload(reply);
    tab = strchr(payload, '\t');
    mnem_len = tab ? (size_t)(tab - payload) : strlen(payload);
    if (mnem_len >= sizeof(last_insn_mnem)) mnem_len = sizeof(last_insn_mnem) - 1;
    memcpy(last_insn_mnem, payload, mnem_len);
    last_insn_mnem[mnem_len] = 0;
    if (tab) {
        ops_len = strlen(tab + 1);
        if (ops_len >= sizeof(last_insn_ops)) ops_len = sizeof(last_insn_ops) - 1;
        memcpy(last_insn_ops, tab + 1, ops_len);
        last_insn_ops[ops_len] = 0;
    } else {
        last_insn_ops[0] = 0;
    }
    last_insn_ea = ea;
    last_insn_valid = 1;
    return 1;
}

__declspec(dllexport) int print_insn_mnem(char *buf, shim_ea_t ea) {
    size_t len, copy;
    if (!buf) return 0;
    if (!last_insn_valid || last_insn_ea != ea) {
        if (!fetch_insn_text(ea)) {
            buf[0] = 0;
            return 0;
        }
    }
    len = strlen(last_insn_mnem);
    copy = len < 63 ? len : 63;
    memcpy(buf, last_insn_mnem, copy);
    buf[copy] = 0;
    return (int)copy;
}

/* Minimal fabricated insn layout written by decode_insn: only the
 * first 32 bytes of the caller's buffer are touched.
 *   offset 0:  ea (shim_ea_t)  offset 16: const char *mnemonic (stash)
 *   (EA32: ea is 4 bytes, so size@4, reserved@8; mnemonic/operands
 *   stay at 16/24 behind alignment padding)
 *   offset 8:  size (u32)      offset 24: const char *operands (stash)
 *  offset 12:  reserved (u32, 0)
 * This is an approximation, NOT the real insn_t ABI. */
typedef struct {
    shim_ea_t ea;
    unsigned int size;
    unsigned int reserved;
    const char *mnem;
    const char *ops;
} shim_fabricated_insn_t;

__declspec(dllexport) int decode_insn(void *insn, shim_ea_t ea) {
    int size = 4;
    (void)fetch_insn_text(ea);
    (void)fetch_insn_len(ea, &size);
    if (insn) {
        shim_fabricated_insn_t *fake = (shim_fabricated_insn_t *)insn;
        fake->ea = ea;
        fake->size = (unsigned int)size;
        fake->reserved = 0;
        fake->mnem = last_insn_mnem;
        fake->ops = last_insn_ops;
    }
    return size;
}

/* get_operand_type/get_operand_value: shim-side parse of the host
 * `api insn_text` operand string (last_insn_ops). Documented
 * approximations only: 0=void, 1=register, 2=memory "[...]",
 * 4=displacement-ish "reg+imm" without brackets, 5=immediate,
 * 7=bare label/near target. Values: first 0x hex, else a label's
 * trailing hex after '_', else a decimal integer; register
 * operands yield 0 (no register numbering is invented). */
static int op_is_digit(char c) { return c >= '0' && c <= '9'; }

static int starts_with_ci(const char *s, const char *prefix) {
    while (*prefix) {
        char a = *s, b = *prefix;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
        s++; prefix++;
    }
    return 1;
}

static int op_token_at(unsigned long long ea, int n, char *out, size_t outcap) {
    const char *p, *seg_start;
    int idx = 0, depth = 0;
    if (!out || outcap == 0 || n < 0) return 0;
    if (!last_insn_valid || last_insn_ea != ea) {
        if (!fetch_insn_text(ea)) return 0;
    }
    if (!last_insn_ops[0]) return 0;
    seg_start = last_insn_ops;
    for (p = last_insn_ops; ; p++) {
        char c = *p;
        if (c == '[' || c == '(') depth++;
        else if ((c == ']' || c == ')') && depth > 0) depth--;
        if ((c == ',' && depth == 0) || c == 0) {
            if (idx == n) {
                size_t len = (size_t)(p - seg_start);
                size_t copy = len < outcap - 1 ? len : outcap - 1;
                memcpy(out, seg_start, copy);
                out[copy] = 0;
                while (copy > 0 && (out[copy - 1] == ' ' || out[copy - 1] == '\t'))
                    out[--copy] = 0;
                return 1;
            }
            idx++;
            seg_start = p + 1;
            if (c == 0) break;
        }
        if (c == 0) break;
    }
    return 0;
}

static const char *op_skip_prefixes(const char *tok) {
    static const char *prefixes[] = {
        "xmmword ptr", "qword ptr", "tbyte ptr", "dword ptr",
        "far ptr", "word ptr", "byte ptr"
    };
    size_t i;
    while (*tok == ' ' || *tok == '\t') tok++;
    for (;;) {
        int stripped = 0;
        for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
            if (starts_with_ci(tok, prefixes[i])) {
                tok += strlen(prefixes[i]);
                while (*tok == ' ' || *tok == '\t') tok++;
                stripped = 1;
                break;
            }
        }
        if (!stripped) return tok;
    }
}

static int op_token_is_reg(const char *tok) {
    static const char *regs[] = {
        "al", "ah", "ax", "eax", "rax", "bl", "bh", "bx", "ebx", "rbx",
        "cl", "ch", "cx", "ecx", "rcx", "dl", "dh", "dx", "edx", "rdx",
        "sil", "si", "esi", "rsi", "dil", "di", "edi", "rdi",
        "spl", "sp", "esp", "rsp", "bpl", "bp", "ebp", "rbp",
        "rip", "eip", "ip", "cs", "ss", "ds", "es", "fs", "gs",
        "st", "st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7"
    };
    size_t i, len = strlen(tok), j;
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        if (eq_ignore_case_a(tok, regs[i])) return 1;
    }
    if (len >= 2 && (tok[0] == 'r' || tok[0] == 'R')) {
        j = 1;
        while (j < len && op_is_digit(tok[j])) j++;
        if (j > 1 && (j == len ||
            (j + 1 == len && (tok[j] == 'd' || tok[j] == 'w' || tok[j] == 'b' ||
                              tok[j] == 'D' || tok[j] == 'W' || tok[j] == 'B'))))
            return 1;
    }
    if (starts_with_ci(tok, "xmm") || starts_with_ci(tok, "ymm") ||
        starts_with_ci(tok, "zmm")) {
        j = 3;
        if (j >= len) return 0;
        while (j < len && op_is_digit(tok[j])) j++;
        return j == len;
    }
    return 0;
}

static int classify_op_token(const char *tok_in) {
    const char *tok = op_skip_prefixes(tok_in);
    const char *p;
    if (strchr(tok, '[')) return 2; /* o_mem approximation */
    if (!*tok) return 0;
    if (op_token_is_reg(tok)) return 1; /* o_reg */
    if (op_is_digit(tok[0]) ||
        ((tok[0] == '-' || tok[0] == '+') && op_is_digit(tok[1])))
        return 5; /* o_imm */
    for (p = tok; *p; p++) {
        if ((p[0] == '+' || p[0] == '-') && op_is_digit(p[1])) return 4;
    }
    if ((tok[0] >= 'a' && tok[0] <= 'z') || (tok[0] >= 'A' && tok[0] <= 'Z') ||
        tok[0] == '_' || tok[0] == '.')
        return 7; /* o_near/label approximation */
    for (p = tok; *p; p++) {
        if (op_is_digit(*p)) return 5;
    }
    return 0;
}

static unsigned long long op_token_value(const char *tok_in) {
    const char *tok = op_skip_prefixes(tok_in);
    const char *hex_lo = strstr(tok, "0x");
    const char *hex_hi = strstr(tok, "0X");
    const char *hex = NULL, *p, *us;
    if (hex_lo && hex_hi) hex = hex_lo < hex_hi ? hex_lo : hex_hi;
    else hex = hex_lo ? hex_lo : hex_hi;
    if (classify_op_token(tok_in) == 1) return 0;
    if (hex) {
        unsigned long long v = strtoull(hex + 2, NULL, 16);
        if (hex > tok && hex[-1] == '-' &&
            (hex - 1 == tok || hex[-2] == ' ' || hex[-2] == '\t' ||
             hex[-2] == '[' || hex[-2] == '(' || hex[-2] == '+'))
            return (unsigned long long)(-(long long)v);
        return v;
    }
    us = strrchr(tok, '_');
    if (us && us[1] && classify_op_token(tok_in) == 7) {
        const char *s = us + 1;
        int all_hex = 1, any_digit = 0;
        for (p = s; *p; p++) {
            if (hex_value(*p) < 0) { all_hex = 0; break; }
            if (op_is_digit(*p)) any_digit = 1;
        }
        if (all_hex && any_digit) return strtoull(s, NULL, 16);
    }
    for (p = tok; *p; p++) {
        if (*p == '-' && op_is_digit(p[1]) &&
            (p == tok || p[-1] == ' ' || p[-1] == '\t' || p[-1] == '[' ||
             p[-1] == '(' || p[-1] == '+'))
            return (unsigned long long)strtoll(p, NULL, 10);
        if (op_is_digit(*p) &&
            (p == tok || p[-1] == ' ' || p[-1] == '\t' || p[-1] == '[' ||
             p[-1] == '(' || p[-1] == '+' || p[-1] == '-'))
            return strtoull(p, NULL, 10);
    }
    return 0;
}

__declspec(dllexport) int get_operand_type(shim_ea_t ea, int n) {
    char tok[256];
    if (!op_token_at(ea, n, tok, sizeof(tok))) return 0;
    return classify_op_token(tok);
}

__declspec(dllexport) shim_ea_t get_operand_value(shim_ea_t ea, int n) {
    char tok[256];
    if (!op_token_at(ea, n, tok, sizeof(tok))) return 0;
    return op_token_value(tok);
}

/* print_operand(buf,ea,n): operand n of the forwarded insn_text,
 * split at top-level commas by op_token_at (no new host verb).
 * Copies the trimmed operand to buf, min(len,63) chars + NUL like
 * print_insn_mnem (caller buffer assumed >= 64 bytes); returns the
 * copied length, or 0 with buf="" on any failure. */
__declspec(dllexport) int print_operand(char *buf, shim_ea_t ea, int n) {
    char tok[256];
    const char *s;
    size_t len, copy;
    if (!buf) return 0;
    if (n < 0 || !op_token_at(ea, n, tok, sizeof(tok))) {
        buf[0] = 0;
        return 0;
    }
    s = tok;
    while (*s == ' ' || *s == '\t') s++;
    len = strlen(s);
    copy = len < 63 ? len : 63;
    memcpy(buf, s, copy);
    buf[copy] = 0;
    return (int)copy;
}

/* ---- CORE-tier seeded/host wrappers (bytes/funcs/segments) ----
 * Only where seeded tables or the existing get_bytes forwarding
 * suffice; everything else CORE is macro-stubbed further below. */
/* bytes.hpp width spellings via the get_bytes forwarding above. */
__declspec(dllexport) unsigned short get_16bit(shim_ea_t ea) { return get_word(ea); }
__declspec(dllexport) uint32_t get_32bit(shim_ea_t ea) { return get_dword(ea); }
__declspec(dllexport) uint64_t get_64bit(shim_ea_t ea) { return get_qword(ea); }
__declspec(dllexport) unsigned char get_octet(shim_ea_t ea) { return get_byte(ea); }
/* No pristine/original byte layer in the shim: alias current bytes. */
__declspec(dllexport) unsigned char get_original_byte(shim_ea_t ea) { return get_byte(ea); }
__declspec(dllexport) unsigned short get_original_word(shim_ea_t ea) { return get_word(ea); }
__declspec(dllexport) uint32_t get_original_dword(shim_ea_t ea) { return get_dword(ea); }
__declspec(dllexport) uint64_t get_original_qword(shim_ea_t ea) { return get_qword(ea); }
__declspec(dllexport) shim_ea_t get_data_elsize(shim_ea_t ea) {
    return (unsigned long long)get_item_size(ea);
}

/* funcs.hpp comments forward through get_cmt (buffer-style, guarded). */
__declspec(dllexport) int get_func_cmt(char *buf, size_t bufsize, shim_ea_t ea, int rpt) {
    if (!buf || bufsize == 0 || !ptr_readable(buf, bufsize)) return 0;
    return get_cmt(buf, bufsize, ea, rpt);
}
__declspec(dllexport) int get_func_cmt_ea(char *buf, size_t bufsize, shim_ea_t ea, int rpt) {
    return get_func_cmt(buf, bufsize, ea, rpt);
}

/* funcs.hpp seeded lookups. */
__declspec(dllexport) unsigned int get_func_flags(shim_ea_t ea) {
    for (size_t i = 0; i < nfuncs; i++) {
        if ((funcs[i].start <= ea && ea < funcs[i].end) || funcs[i].start == ea)
            return 0x8u; /* documented "seeded func" marker, name unverified */
    }
    return 0;
}
__declspec(dllexport) shim_ea_t get_func_start(shim_ea_t ea) {
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end) return funcs[i].start;
    }
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start == ea) return funcs[i].start;
    }
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_func_ea_by_num(size_t n) {
    return n < nfuncs ? funcs[n].start : BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_func_ea(shim_ea_t ea) {
    unsigned long long best = BADADDR_VALUE;
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start > ea && (best == BADADDR_VALUE || funcs[i].start < best))
            best = funcs[i].start;
    }
    return best;
}
__declspec(dllexport) shim_ea_t get_prev_func_ea(shim_ea_t ea) {
    unsigned long long best = 0;
    int found = 0;
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start < ea && (!found || funcs[i].start > best)) {
            best = funcs[i].start;
            found = 1;
        }
    }
    return found ? best : BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_function_addr(shim_ea_t ea) {
    return get_next_func_ea(ea);
}
__declspec(dllexport) shim_ea_t get_prev_function_addr(shim_ea_t ea) {
    return get_prev_func_ea(ea);
}
/* Chunks double as whole functions in the shim's seeded model. */
__declspec(dllexport) shim_ea_t get_fchunk_start(shim_ea_t ea) {
    return get_func_start(ea);
}
__declspec(dllexport) shim_ea_t get_fchunk_ea_by_num(size_t n) {
    return get_func_ea_by_num(n);
}
__declspec(dllexport) void *getn_fchunk(size_t n) {
    if (n >= nfuncs) return NULL;
    memset(&fake_func, 0, sizeof(fake_func));
    fake_func.start_ea = (shim_ea_t)funcs[n].start;
    fake_func.end_ea = (shim_ea_t)funcs[n].end;
    fake_func.flags = 0;
    return &fake_func;
}
__declspec(dllexport) shim_ea_t calc_func_size(shim_ea_t ea) {
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end)
            return funcs[i].end - funcs[i].start;
    }
    return 0;
}
__declspec(dllexport) shim_ea_t calc_func_size_ea(shim_ea_t ea) {
    return calc_func_size(ea);
}
__declspec(dllexport) int is_function_entry(shim_ea_t ea) {
    for (size_t i = 0; i < nfuncs; i++) {
        if (funcs[i].start == ea) return 1;
    }
    return 0;
}
/* get_func_attr(ea,attr) over the seeded func table (ea inside ==
 * start <= ea < end): attr 0 START -> start (BADADDR outside a
 * func), 1 END -> end (BADADDR outside), 4 FLAGS -> 0x8 when inside
 * (same unverified seeded-func marker as get_func_flags), 6 SIZE ->
 * end-start (0 outside); any other attr -> 0. */
__declspec(dllexport) shim_ea_t get_func_attr(shim_ea_t ea, int attr) {
    func_entry *found = NULL;
    size_t i;
    for (i = 0; i < nfuncs; i++) {
        if (funcs[i].start <= ea && ea < funcs[i].end) { found = &funcs[i]; break; }
    }
    switch (attr) {
    case 0: /* FUNCATTR_START */
        return found ? found->start : BADADDR_VALUE;
    case 1: /* FUNCATTR_END */
        return found ? found->end : BADADDR_VALUE;
    case 4: /* FUNCATTR_FLAGS */
        return found ? 0x8ULL : 0ULL;
    case 6: /* FUNCATTR_SIZE */
        return found ? found->end - found->start : 0ULL;
    default:
        return 0ULL;
    }
}

/* segment.hpp seeded lookups. */
static unsigned long long seg_start_for_ptr_or_ea(void *seg_or_ea) {
    shim_ea_t start = 0;
    unsigned long long ea;
    size_t i;
    if (!seg_or_ea) return BADADDR_VALUE;
    if (ptr_readable(seg_or_ea, sizeof(start))) {
        memcpy(&start, seg_or_ea, sizeof(start));
        for (i = 0; i < nsegs; i++) {
            if (segs[i].start == start) return start;
        }
        return BADADDR_VALUE;
    }
    ea = (unsigned long long)(uintptr_t)seg_or_ea;
    for (i = 0; i < nsegs; i++) {
        if (segs[i].start <= ea && ea < segs[i].end) return segs[i].start;
    }
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_segment_ea(void) {
    unsigned long long best = BADADDR_VALUE;
    for (size_t i = 0; i < nsegs; i++) {
        if (best == BADADDR_VALUE || segs[i].start < best) best = segs[i].start;
    }
    return best;
}
__declspec(dllexport) shim_ea_t get_last_segment_ea(void) {
    unsigned long long best = 0;
    int found = 0;
    for (size_t i = 0; i < nsegs; i++) {
        if (!found || segs[i].start > best) {
            best = segs[i].start;
            found = 1;
        }
    }
    return found ? best : BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_segment_ea(shim_ea_t ea) {
    unsigned long long best = BADADDR_VALUE;
    for (size_t i = 0; i < nsegs; i++) {
        if (segs[i].start > ea && (best == BADADDR_VALUE || segs[i].start < best))
            best = segs[i].start;
    }
    return best;
}
__declspec(dllexport) shim_ea_t get_prev_segment_ea(shim_ea_t ea) {
    unsigned long long best = 0;
    int found = 0;
    for (size_t i = 0; i < nsegs; i++) {
        if (segs[i].start < ea && (!found || segs[i].start > best)) {
            best = segs[i].start;
            found = 1;
        }
    }
    return found ? best : BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_segment_base(void *seg_or_ea) {
    return seg_start_for_ptr_or_ea(seg_or_ea);
}
__declspec(dllexport) shim_ea_t get_segment_ea(void *seg_or_ea) {
    return seg_start_for_ptr_or_ea(seg_or_ea);
}
__declspec(dllexport) shim_ea_t get_segment_ea_by_name(const char *name) {
    if (!name || !ptr_readable(name, 1)) return BADADDR_VALUE;
    for (size_t i = 0; i < nsegs; i++) {
        if (strcmp(segs[i].name, name) == 0) return segs[i].start;
    }
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_segment_ea_by_num(size_t n) {
    return n < nsegs ? segs[n].start : BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_segment_ea_by_sel(shim_ea_t sel) {
    long long dec = 0;
    if (shim_generic("get_segment_ea_by_sel", (unsigned long long)(sel), (unsigned long long)(0), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int set_segment_name(void *seg_or_ea, const char *name) {
    unsigned long long start;
    if (!name || !ptr_readable(name, 1)) return 0;
    start = seg_start_for_ptr_or_ea(seg_or_ea);
    if (start == BADADDR_VALUE) return 0;
    for (size_t i = 0; i < nsegs; i++) {
        if (segs[i].start == start) {
            free(segs[i].name);
            segs[i].name = _strdup(name);
            return segs[i].name ? 1 : 0;
        }
    }
    return 0;
}
/* get_segm_attr(seg,attr) over the seeded seg table; seg is a
 * segment_t* (read at +0 for its start_ea, like get_segm_name) or a
 * bare ea. Numeric attrs only: 0 START -> start(BADADDR if unknown),
 * 1 END -> end(BADADDR if unknown), 2 PERM -> seeded perm,
 * 8 TYPE -> 0 (no seg type is seeded), 12 BITNESS -> 1 when the
 * seeded dbinfo is 64-bit else 0 (shim approximation). Attr 13
 * NAME is a string in real IDA and has no numeric answer here:
 * use get_segm_name() for it; this fn returns 0 for it and for any
 * other attr. */
__declspec(dllexport) shim_ea_t get_segm_attr(void *seg, int attr) {
    unsigned long long start = seg_start_for_ptr_or_ea(seg);
    seg_entry *found = NULL;
    size_t i;
    if (start == BADADDR_VALUE) return (attr == 0 || attr == 1) ? BADADDR_VALUE : 0ULL;
    for (i = 0; i < nsegs; i++) {
        if (segs[i].start == start) { found = &segs[i]; break; }
    }
    if (!found) return (attr == 0 || attr == 1) ? BADADDR_VALUE : 0ULL;
    switch (attr) {
    case 0: /* SEGATTR_START */
        return found->start;
    case 1: /* SEGATTR_END */
        return found->end;
    case 2: /* SEGATTR_PERM */
        return (unsigned long long)found->perm;
    case 8: /* SEGATTR_TYPE */
        return 0ULL;
    case 12: /* SEGATTR_BITNESS */
        return db_is64 ? 1ULL : 0ULL;
    default: /* incl. 13 SEGATTR_NAME: see get_segm_name */
        return 0ULL;
    }
}

/* ---- Real-layout cfunc_t builder (IDA SDK 9.5, hexrays.hpp) ----
 * Transcribed from hexrays.hpp (IDA_SDK_VERSION 950,
 * /tmp/opencode/ida32-research/include, also HexRaysSA/ida-sdk
 * gh) and offsetof-verified by compiling that header:
 *   EA64: cfunc=192 entry_ea@0 mba@8 body@16 argidx@48 maturity@56
 *     user_labels@64 user_cmts@72 numforms@80 user_iflags@88
 *     user_unions@96 refcnt@104 statebits@108 eamap@112
 *     boundaries@120 sv@128 hdrlines@152 treeitems@160
 *     user_casts@184 reserved@192
 *   EA32: cfunc=184 entry_ea@0 mba@8 body@16 argidx@40 maturity@48
 *     user_labels@56 user_cmts@64 numforms@72 user_iflags@80
 *     user_unions@88 refcnt@96 statebits@100 eamap@104
 *     boundaries@112 sv@120 hdrlines@144 treeitems@152
 *     user_casts@176 reserved@184
 *   citem_t (:6852) {ea_t ea; ctype_t op; int label_num; mutable
 *     int index} = 24B EA64 / 16B EA32 (ea@0 op@8/4 label@12/8
 *     index@16/12); cinsn_t (:7291) adds one union ptr = 32/24B.
 *   qvector<T> (pro.h:2323) {T *array; size_t n, alloc} = 24B on
 *     this x64 host in BOTH variants (only ea_t fields shift).
 *   qstring (pro.h _qstring :3271) = qvector<char> {char *ptr;
 *     size_t n (len+1 incl. NUL), alloc}.
 *   strvec_t sv = qvector<simpleline_t> (kernwin.hpp:1768):
 *     simpleline_t {qstring line@0; color_t color(uchar)@24;
 *     bgcolor_t@28} = 32B stride both variants.
 *   ctree_items are citem_pointers_t = qvector<citem_t*>.
 * Single entry point shim_build_cfunc() is shared by decompile()
 * and the Hex-Rays callback filler (invoke_decompile_callback_one)
 * so the pending va_list-callback agent reuses one builder.
 * HONEST LIMITS (research report §1/§8, measured 7.6-9.5):
 * cfunc_t has NO vtable and NO virtual print() in any IDA
 * version (std::is_polymorphic == false; methods dispatch via
 * the HEXDSP table, decompile() returns cfuncptr_t by value in
 * C++). This shim therefore installs NO vptr anywhere in the
 * object: documented sizeof is 192B EA64 (184B <=9.3 without
 * user_casts; EA32 shim variant 184B) and every allocation is
 * over-allocated to 1024B zeroed (§8.3) so reserved[] tail
 * readers stay in bounds. The flat shim C ABI returns cfunc_t*
 * directly. mba points at the fabricated
 * mba_t from gen_microcode() (forward-declared below, defined
 * with the mba section). The user_* / eamap / boundaries /
 * user_casts fields are
 * zeroed 64-byte blobs (empty qmaps: valid non-NULL empty maps;
 * helper access goes through hexdsp stubs). lvars has no field
 * in cfunc_t (get_lvars() accessor): an empty qvector lives in
 * the slot, exposed by decompilationcraft_cfunc_lvars().
 * Storage: 8 rotating slots; reuse frees the slot's own lines
 * (callback-replaced line ptrs are leaked, never freed - their
 * ownership is unknown) and leaks the 1024B cfunc shell (§8.4
 * refcnt contract). A cfunc from 8 builds ago is invalid. */
__declspec(dllexport) void *gen_microcode(shim_ea_t ea);
enum {
    SHIM_CMAT_FINAL = 8, /* ctree_maturity_t CMAT_FINAL */
    SHIM_CFS_TEXT = 2,   /* CFS_TEXT: sv ready */
    SHIM_CIT_BLOCK = 71,
    SHIM_CIT_EXPR = 72
};
typedef struct { char *ptr; size_t n, alloc; } shim_qstr_t;
typedef struct { void *array; size_t n, alloc; } shim_cqvec_t;
typedef struct {
    shim_qstr_t line;
    unsigned char color;
    unsigned char pad_[3];
    int bgcolor;
} shim_simpleline_t;
typedef struct {
    shim_ea_t ea;
    int op;
    int label_num;
    int index;
} shim_citem_t;
typedef struct { shim_citem_t base; void *cblock; } shim_cinsn_t;
typedef struct {
    shim_ea_t entry_ea;
    void *mba;
    shim_cinsn_t body;
    shim_cqvec_t *argidx;
    int maturity;
    int pad_mat;
    void *user_labels, *user_cmts, *numforms, *user_iflags, *user_unions;
    int refcnt, statebits;
    void *eamap, *boundaries;
    shim_cqvec_t sv;
    int hdrlines;
    int pad_hdr;
    shim_cqvec_t treeitems;
    void *user_casts; /* 9.5 only; documented sizeof ends here */
} shim_cfunc_t;
typedef char shim_simpleline_ok[(sizeof(shim_simpleline_t) == 32) ? 1 : -1];
#if SHIM_EA_BITS == 64
typedef char shim_cfunc_off_ok[(offsetof(shim_cfunc_t, sv) == 128 &&
                                 offsetof(shim_cfunc_t, treeitems) == 160 &&
                                 offsetof(shim_cfunc_t, hdrlines) == 152 &&
                                 offsetof(shim_cfunc_t, body) == 16) ? 1 : -1];
typedef char shim_citem_off_ok[(sizeof(shim_citem_t) == 24 &&
                                 offsetof(shim_citem_t, op) == 8) ? 1 : -1];
#else
typedef char shim_cfunc_off_ok[(offsetof(shim_cfunc_t, sv) == 120 &&
                                 offsetof(shim_cfunc_t, treeitems) == 152 &&
                                 offsetof(shim_cfunc_t, hdrlines) == 144 &&
                                 offsetof(shim_cfunc_t, body) == 16) ? 1 : -1];
typedef char shim_citem_off_ok[(sizeof(shim_citem_t) == 16 &&
                                 offsetof(shim_citem_t, op) == 4) ? 1 : -1];
#endif
typedef struct {
    shim_cfunc_t *cf;
    shim_simpleline_t *sv_array;
    shim_qstr_t *sv_qstr; /* legacy 24B qstring mirror; sv.array exposed
                           * to plugins is sv_array (simpleline_t 32B) */
    void **tree_array;
    shim_cinsn_t *items;
    void **orig_ptrs;
    shim_cqvec_t argidx_vec;
    shim_cqvec_t lvars_vec;
    void *blobs[8]; /* labels, cmts, numforms, iflags, unions,
                       eamap, boundaries, casts */
    size_t nlines, cap;
} shim_cfunc_slot_t;
static shim_cfunc_slot_t shim_cfunc_slots[8];
static unsigned int shim_cfunc_next_slot;
static shim_cfunc_slot_t *shim_cfunc_slot_of(const void *cf) {
    unsigned int i;
    if (!cf) return NULL;
    for (i = 0; i < 8; i++) {
        if (shim_cfunc_slots[i].cf == cf) return &shim_cfunc_slots[i];
    }
    return NULL;
}
static void shim_cfunc_slot_clear(shim_cfunc_slot_t *s) {
    unsigned int j;
    size_t i;
    if (!s) return;
    if (s->sv_array && s->orig_ptrs) {
        for (i = 0; i < s->cap; i++) {
            if (s->sv_array[i].line.ptr &&
                s->sv_array[i].line.ptr == (char *)s->orig_ptrs[i])
                free(s->sv_array[i].line.ptr);
        }
    }
    free(s->sv_array);
    free(s->sv_qstr);
    free(s->tree_array);
    free(s->items);
    free(s->orig_ptrs);
    for (j = 0; j < 8; j++) free(s->blobs[j]);
    /* cf shell is LEAKED on rotation, never freed here: refcnt
     * contract (research §8.4) - the shim must not free a handed-
     * out cfunc except via the plugin release path, and the flat
     * shim ABI's lifetime is the documented 8-slot rotation. */
    memset(s, 0, sizeof(*s));
}
/* THE builder: one cfunc_t with SDK field offsets from host text
 * lines. line_eas[i] is the per-line ea (BADADDR_VALUE = none);
 * a NULL line_eas array means line 0 = ea, the rest BADADDR.
 * Lines are strdup'd into sv; one cit_expr item per line goes to
 * treeitems (the shim has no ctree, so items are per-line stubs,
 * not real ctree nodes - op/label/index fields are still exact). */
static shim_cfunc_t *shim_build_cfunc(unsigned long long ea,
                                      const char *const *lines,
                                      const unsigned long long *line_eas,
                                      size_t nlines) {
    shim_cfunc_slot_t *s = &shim_cfunc_slots[shim_cfunc_next_slot];
    shim_cfunc_t *cf;
    unsigned int j;
    size_t i, cap = nlines + 8;
    shim_cfunc_next_slot = (shim_cfunc_next_slot + 1) % 8;
    shim_cfunc_slot_clear(s);
    s->cap = cap;
    s->nlines = nlines;
    cf = (shim_cfunc_t *)calloc(1, 1024); /* §8.3: over-allocate */
    s->sv_array = (shim_simpleline_t *)calloc(cap, sizeof(*s->sv_array));
    s->sv_qstr = (shim_qstr_t *)calloc(cap, sizeof(*s->sv_qstr));
    s->tree_array = (void **)calloc(cap, sizeof(void *));
    s->items = (shim_cinsn_t *)calloc(cap, sizeof(*s->items));
    s->orig_ptrs = (void **)calloc(cap, sizeof(void *));
    if (!cf || !s->sv_array || !s->sv_qstr || !s->tree_array || !s->items || !s->orig_ptrs) {
        shim_cfunc_slot_clear(s);
        return NULL;
    }
    s->cf = cf;
    for (j = 0; j < 8; j++) s->blobs[j] = calloc(64, 1);
    cf->entry_ea = (shim_ea_t)ea;
    cf->mba = gen_microcode((shim_ea_t)ea);
    cf->body.base.ea = (shim_ea_t)ea;
    cf->body.base.op = SHIM_CIT_BLOCK;
    cf->body.base.label_num = -1;
    cf->body.base.index = -1;
    cf->body.cblock = NULL;
    cf->argidx = &s->argidx_vec;
    cf->maturity = SHIM_CMAT_FINAL;
    cf->user_labels = s->blobs[0];
    cf->user_cmts = s->blobs[1];
    cf->numforms = s->blobs[2];
    cf->user_iflags = s->blobs[3];
    cf->user_unions = s->blobs[4];
    cf->refcnt = 1;
    cf->statebits = SHIM_CFS_TEXT | 1; /* CFS_BOUNDS|CFS_TEXT: built */
    cf->eamap = s->blobs[5];
    cf->boundaries = s->blobs[6];
    for (i = 0; i < nlines; i++) {
        const char *t = (lines && lines[i]) ? lines[i] : "";
        char *copy = _strdup(t);
        shim_simpleline_t *sl = &s->sv_array[i];
        unsigned long long lea;
        if (!copy) copy = _strdup("");
        sl->line.ptr = copy;
        sl->line.n = copy ? strlen(copy) + 1 : 1;
        sl->line.alloc = sl->line.n;
        sl->color = 1;
        sl->bgcolor = -1;
        s->sv_qstr[i] = sl->line;
        s->orig_ptrs[i] = copy;
        lea = line_eas ? line_eas[i]
                       : (i == 0 ? ea : (unsigned long long)BADADDR_VALUE);
        s->items[i].base.ea = (shim_ea_t)lea;
        s->items[i].base.op = SHIM_CIT_EXPR;
        s->items[i].base.label_num = -1;
        s->items[i].base.index = (int)i;
        s->tree_array[i] = &s->items[i];
    }
    cf->sv.array = s->sv_array; /* strvec_t = qvector<simpleline_t>:
                                  * 32B stride (kernwin.hpp:1768-1782);
                                  * the 24B qstring mirror above is not
                                  * exposed (SDK950 plugins index sv[i]
                                  * at 32B - measured on vds1) */
    cf->sv.n = nlines;
    cf->sv.alloc = cap;
    cf->hdrlines = 0;
    cf->treeitems.array = s->tree_array;
    cf->treeitems.n = nlines;
    cf->treeitems.alloc = cap;
    cf->user_casts = s->blobs[7];
    return cf;
}
__declspec(dllexport) void *decompilationcraft_cfunc_lvars(void *cfunc) {
    shim_cfunc_slot_t *s = shim_cfunc_slot_of(cfunc);
    return s ? (void *)&s->lvars_vec : NULL;
}
/* Split '\n'-joined text into malloc'd lines (a trailing '\n' does
 * not yield a final empty line); join is the inverse with one
 * '\n' after every line. Shared by decompile() and the callback. */
static char **shim_split_lines(const char *text, size_t *out_n) {
    char **arr;
    size_t n = 0, cap = 8, len, start = 0, i;
    if (out_n) *out_n = 0;
    if (!text) text = "";
    len = strlen(text);
    arr = (char **)malloc(cap * sizeof(char *));
    if (!arr) return NULL;
    for (i = 0; i <= len; i++) {
        if (text[i] == '\n' || text[i] == 0) {
            size_t seg = i - start;
            if (text[i] == 0 && seg == 0 && i > 0) break;
            if (n == cap) {
                cap *= 2;
                arr = (char **)realloc(arr, cap * sizeof(char *));
                if (!arr) return NULL;
            }
            arr[n] = (char *)malloc(seg + 1);
            if (!arr[n]) return NULL;
            memcpy(arr[n], text + start, seg);
            arr[n][seg] = 0;
            n++;
            start = i + 1;
            if (text[i] == 0) break;
        }
    }
    if (out_n) *out_n = n;
    return arr;
}
static void shim_free_lines(char **lines, size_t n) {
    size_t i;
    if (!lines) return;
    for (i = 0; i < n; i++) free(lines[i]);
    free(lines);
}
static char *shim_join_lines(char *const *lines, size_t n) {
    char *out;
    size_t total = 0, used = 0, i;
    for (i = 0; i < n; i++) total += strlen(lines[i] ? lines[i] : "") + 1;
    out = (char *)malloc(total + 1);
    if (!out) return NULL;
    for (i = 0; i < n; i++) {
        const char *t = lines[i] ? lines[i] : "";
        size_t ll = strlen(t);
        memcpy(out + used, t, ll);
        used += ll;
        out[used++] = '\n';
    }
    out[used] = 0;
    return out;
}
/* Defined with the callback machinery before main(); decompile()
 * (below) fires the same event sequence for a plugin-initiated
 * decompile that the host `decompile` command fires. Returns a
 * malloc'd replacement text, or NULL (text unchanged / no callback). */
static char *shim_fire_decompile_events(const char *func_name,
                                        unsigned long long ea, int ea_valid,
                                        const char *text, int success,
                                        int errcode);

__declspec(dllexport) void *decompile(shim_ea_t ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    char *endp = NULL;
    long nlines_l, i;
    unsigned long long func_ea = (unsigned long long)ea;
    char **lines = NULL;
    unsigned long long *line_eas = NULL;
    size_t nlines = 0;
    snprintf(request, sizeof(request), "api decompile_text %llx", (unsigned long long)ea);
    printf("%s\n", request);
    fflush(stdout);
    if (!read_line(reply, sizeof(reply))) return NULL;
    if (!reply_is_ok(reply)) {
        (void)shim_fire_decompile_events(NULL, (unsigned long long)ea, 1, "", 0, 0);
        return NULL;
    }
    payload = reply_payload(reply);
    nlines_l = strtol(payload, &endp, 10);
    if (nlines_l < 0 || nlines_l > 100000) {
        (void)shim_fire_decompile_events(NULL, (unsigned long long)ea, 1, "", 0, 0);
        return NULL;
    }
    /* Optional func-ea hex token after the count (new hosts; old
     * hosts send bare `ok <n>` and strtol simply stops). */
    if (endp && endp != payload) {
        const char *p = endp;
        while (*p == ' ' || *p == '\t') p++;
        if (*p) {
            const char *q = p;
            int all_hex = 1;
            while (*q && hex_value(*q) >= 0) q++;
            if (q == p) all_hex = 0;
            if (all_hex && (*q == 0 || *q == ' ' || *q == '\t'))
                func_ea = strtoull(p, NULL, 16);
        }
    }
    nlines = (size_t)nlines_l;
    if (nlines == 0) {
        (void)shim_fire_decompile_events(NULL, func_ea, 1, "", 0, 0);
        return NULL;
    }
    lines = (char **)calloc(nlines, sizeof(char *));
    line_eas = (unsigned long long *)calloc(nlines, sizeof(unsigned long long));
    if (!lines || !line_eas) {
        free(lines);
        free(line_eas);
        return NULL;
    }
    for (i = 0; i < nlines_l; i++) {
        char dl[API_REPLY_BUFSIZE];
        char *tab;
        size_t pre, k;
        int is_hex = 1;
        if (!read_line(dl, sizeof(dl))) {
            shim_free_lines(lines, (size_t)i);
            free(line_eas);
            return NULL;
        }
        /* Optional per-line `<ea_hex>\t` / `-\t` prefix (new hosts);
         * a tab behind a 1-16 char all-hex (or "-") token is the
         * separator - raw text lines are untouched. */
        line_eas[i] = (i == 0) ? func_ea : (unsigned long long)BADADDR_VALUE;
        tab = strchr(dl, '\t');
        if (tab && tab > dl && (size_t)(tab - dl) <= 16) {
            pre = (size_t)(tab - dl);
            for (k = 0; k < pre; k++) {
                if (hex_value(dl[k]) < 0) { is_hex = 0; break; }
            }
            if (pre == 1 && dl[0] == '-') is_hex = 2;
            if (is_hex) {
                if (is_hex == 2) {
                    line_eas[i] = (unsigned long long)BADADDR_VALUE;
                } else {
                    char tok[17];
                    memcpy(tok, dl, pre);
                    tok[pre] = 0;
                    line_eas[i] = strtoull(tok, NULL, 16);
                }
                memmove(dl, tab + 1, strlen(tab + 1) + 1);
            }
        }
        lines[i] = _strdup(dl);
        if (!lines[i]) lines[i] = _strdup("");
    }
    {
        /* Fire print_func/func_printed/text_ready (stored callback,
         * if any) over the joined host text; a replacement text is
         * rebuilt into the returned cfunc (per-line eas survive by
         * index, BADADDR beyond the original count). */
        char *joined = shim_join_lines(lines, nlines);
        char *repl = joined ? shim_fire_decompile_events(NULL, func_ea, 1,
                                                         joined, 1, 0)
                            : NULL;
        shim_cfunc_t *cf;
        free(joined);
        if (repl) {
            size_t rn = 0, k;
            char **rlines = shim_split_lines(repl, &rn);
            unsigned long long *reas = NULL;
            if (rlines) reas = (unsigned long long *)calloc(rn ? rn : 1,
                                                            sizeof(unsigned long long));
            if (rlines && reas) {
                for (k = 0; k < rn; k++)
                    reas[k] = k < nlines ? line_eas[k]
                                         : (unsigned long long)BADADDR_VALUE;
                cf = shim_build_cfunc(func_ea, (const char *const *)rlines,
                                      reas, rn);
            } else {
                cf = shim_build_cfunc(func_ea, (const char *const *)lines,
                                      line_eas, nlines);
                /* untracked fallback: keep original lines */
            }
            free(reas);
            shim_free_lines(rlines, rn);
            free(repl);
            shim_free_lines(lines, nlines);
            free(line_eas);
            return cf;
        }
        cf = shim_build_cfunc(func_ea, (const char *const *)lines,
                              line_eas, nlines);
        shim_free_lines(lines, nlines);
        free(line_eas);
        return cf;
    }
}

__declspec(dllexport) void *decompile_func(shim_ea_t ea) {
    return decompile(ea);
}

/* ---- SDK 9.x C++ decompile() overloads (mangled exports) ----
 * SDK 9.5 hexrays.hpp:8327 declares
 *   cfuncptr_t decompile(const decomp_ranges_t &, hexrays_failure_t *, int)
 * but defines it inline (:14347) via HEXDSP(hx_decompile_) ->
 * get_hexdsp() (idp.hpp:2286), so SDK950-built plugins such as
 * vds1/hexrays_sample1 import get_hexdsp/get_eah, NOT this symbol
 * (verified: nm -u on the compiled sample). Non-inline 9.x builds
 * and TU-declared prototypes import the mangled name instead; the
 * exports below cover those. Itanium (MinGW-GCC) names, verified
 * 2026-12-30 by nm on a TU declaring both prototypes:
 *   _Z9decompileRK15decomp_ranges_tP17hexrays_failure_ti (9.5 hf*)
 *   _Z9decompileRK15decomp_ranges_tP7qstringi            (qstring*)
 * MSVC names (clang -target x86_64-windows-msvc, same TU):
 *   ?decompile@@YA?AV?$qrefcnt_t@Ucfunc_t@@@@AEBUdecomp_ranges_t@@PEAUhexrays_failure_t@@H@Z
 *   ?decompile@@YA?AV?$qrefcnt_t@Ucfunc_t@@@@AEBUdecomp_ranges_t@@PEAVqstring@@H@Z
 * are exported as aliases in msvc_decompile.def (linked into both
 * exes by build.sh; GAS rejects '?' asm labels but ld's def parser
 * accepts the quoted names - verified: alias RVAs equal the Itanium
 * exports' RVAs in objdump -p). SDK950 MSVC plugins inline through
 * get_hexdsp anyway; these cover non-inline/MSVC TU imports.
 * ABI: cfuncptr_t = qrefcnt_t<cfunc_t> (pro.h:3108) is ONE ptr
 * word (no control block) with a non-trivial copy/dtor, so MS x64
 * returns it by hidden pointer: rcx = ret slot, rdx = &dcr,
 * r8 = err, r9d = flags (verified in mingw-g++ and clang-msvc
 * caller disassembly). The C signatures below take void *ret
 * first and store the cfunc_t * there; NULL = failure (all-zero
 * smart ptr). Layouts (SDK 9.5): decomp_ranges_t (hexrays.hpp:
 * 5090) func_ea@0, ranges@8 (rangevec_t = qvector<range_t>
 * {array,n,alloc}, range.hpp:34 range_t {start_ea,end_ea});
 * start() = func_ea != BADADDR ? func_ea : ranges[0].start_ea.
 * hexrays_failure_t (:582) {int code@0; ea_t errea; qstring str
 * {ptr,n,alloc}}; codes MERR_INTERR=-1 / MERR_BADRANGES=-30
 * (enum :512). Flow is reused, not duplicated: decompile(ea)
 * above (api decompile_text roundtrip + callbacks +
 * shim_build_cfunc). Failure text is _strdup'd into the err
 * qstring {ptr,len+1,len+1} (malloc domain: the plugin frees
 * it via qfree/hexrays_free). refcnt is pinned high
 * on success: the builder sets 1, and a real qrefcnt_t caller's
 * sole-owner dtor would delref to 0 -> inline release() ->
 * delete this on a slot-owned cf; pinning makes caller inc/dec
 * harmless (slot rotation reclaims the storage).
 * Def note: ida64.def/ida32.def carry the two mangled names
 * above as manual lines; the regen regex captures the C names
 * (shim_decompile_sdk9_*) instead, so fix the def after regen. */
typedef struct {
    int code;
    shim_ea_t errea;
    shim_qstr_t str;
} shim_hf_t;
enum { SHIM_MERR_INTERR = -1, SHIM_MERR_BADRANGES = -30 };
static void shim_sdk9_set_err(void *err, int err_is_hf, int code,
                              shim_ea_t errea, const char *text) {
    shim_qstr_t *qs;
    char *copy;
    if (!err || !text) return;
    copy = _strdup(text);
    if (!copy) return;
    qs = err_is_hf ? &((shim_hf_t *)err)->str : (shim_qstr_t *)err;
    if (err_is_hf) {
        ((shim_hf_t *)err)->code = code;
        ((shim_hf_t *)err)->errea = errea;
    }
    qs->ptr = copy;
    qs->n = strlen(copy) + 1;
    qs->alloc = qs->n;
}
static void shim_decompile_sdk9_core(void *ret, const void *dcr_ptr,
                                     void *err, int flags, int err_is_hf) {
    shim_ea_t func_ea, ea;
    void *cf;
    (void)flags;
    if (ret) *(void **)ret = NULL;
    if (!ret || !dcr_ptr) {
        shim_sdk9_set_err(err, err_is_hf, SHIM_MERR_INTERR,
                          BADADDR_VALUE, "decompile: invalid arguments");
        (void)shim_fire_decompile_events(NULL, 0, 0, "", 0,
                                         SHIM_MERR_INTERR);
        return;
    }
    memcpy(&func_ea, dcr_ptr, sizeof(func_ea));
    if (func_ea != BADADDR_VALUE) {
        ea = func_ea;
    } else {
        /* rangevec_t at offset 8: {range_t *array; size_t n, alloc} */
        void *ranges = NULL;
        size_t nranges = 0;
        memcpy(&ranges, (const char *)dcr_ptr + 8, sizeof(ranges));
        memcpy(&nranges, (const char *)dcr_ptr + 8 + sizeof(void *),
               sizeof(nranges));
        if (!ranges || nranges == 0) {
            shim_sdk9_set_err(err, err_is_hf, SHIM_MERR_BADRANGES,
                              BADADDR_VALUE, "decompile: empty ranges");
            (void)shim_fire_decompile_events(NULL, 0, 0, "", 0,
                                             SHIM_MERR_BADRANGES);
            return;
        }
        memcpy(&ea, ranges, sizeof(ea));
    }
    cf = decompile(ea);
    if (!cf) {
        shim_sdk9_set_err(err, err_is_hf, SHIM_MERR_INTERR, ea,
                          "decompile: no pseudocode from host");
        return;
    }
    ((shim_cfunc_t *)cf)->refcnt = 0x3fffffff;
    *(void **)ret = cf;
}
__declspec(dllexport) void shim_decompile_sdk9_hf(void *ret, const void *dcr, void *hf, int flags) __asm__("_Z9decompileRK15decomp_ranges_tP17hexrays_failure_ti");
__declspec(dllexport) void shim_decompile_sdk9_hf(void *ret, const void *dcr, void *hf, int flags) {
    shim_decompile_sdk9_core(ret, dcr, hf, flags, 1);
}
__declspec(dllexport) void shim_decompile_sdk9_qs(void *ret, const void *dcr, void *err, int flags) __asm__("_Z9decompileRK15decomp_ranges_tP7qstringi");
__declspec(dllexport) void shim_decompile_sdk9_qs(void *ret, const void *dcr, void *err, int flags) {
    shim_decompile_sdk9_core(ret, dcr, err, flags, 0);
}

/* ---- mba_t microcode (real host-IR blocks; synthetic fallback) ----
 * Layouts transcribed from HexRaysSA/ida-sdk hexrays.hpp (main, fetched
 * 2026-12-30; /tmp/opencode/hexrays-sdk-layouts.md was absent):
 *   mba_t @5278: flags/flags2 (uint32)@0/4; mba_ranges_t mbr (ptr +
 *     rangevec_t, 32B; pro.h:2323 qvector<T>={T*;size_t n,alloc}=24B);
 *     entry_ea..first_epilog_ea (ea_t); qty/npurged/cc (int);
 *     tmpstk_size/frsize/frregs/fpd (sval_t); pfn_flags/retsize/
 *     shadow_args (int); fullsize/stacksize/inargoff/minstkref (sval_t);
 *     minstkref_ea (ea_t); minargref/spd_adjust (sval_t);
 *     gotoff_stkvars/restricted_memory/aliased_memory (ivlset_t =
 *     qvector<ivl_t> 24B, :2084); nodel_memory (mlist_t = rlist_t 16B
 *     {void*;size_t} bitset_t :1904 + ivlset 24B = 40B);
 *     consumed_argregs (rlist_t); maturity/reqmat (mba_maturity_t int,
 *     MMAT_ZERO=0..MMAT_LVARS=8 :4970); final_type (bool); idb_type
 *     (tinfo_t sole member typid_t u64 = 8B, typeinf.hpp:3123);
 *     idb_spoiled (qvector); spoiled_list (mlist_t); fti_flags (int);
 *     label (qstring=qvector<char> 24B, pro.h:3271); vars/argidx
 *     (qvectors); retvaridx (int); error_ea (ea_t); error_strarg
 *     (qstring); blocks (mblock_t*); natural (mblock_t**).
 *     EA64: entry=40 qty=64 maturity=312 blocks=520 natural=528.
 *     EA32 (ea/sval 4B, host ptrs 8B): qty=52 maturity=248 blocks=448.
 *   mblock_t @4420: virtual ~mblock_t() :4510 => vptr@0, nextb/prevb,
 *     flags (uint32 MBL_ bits), start/end (ea_t), head/tail (minsn_t*),
 *     mba (mba_t*), serial/type (int; BLT_NONE=0 :4398).
 *     EA64: nextb=8 flags=24 start=32 head=48 mba=64 serial=72.
 *     EA32: start=28 head=40 mba=56 serial=64.
 *   minsn_t @3791 (no vptr): opcode (mcode_t int; m_nop=0 :627),
 *     iprops (int), next/prev, ea (ea_t), l/r/d mop_t @2676 (16B:
 *     t mopt_t u8 mop_z=0 :2480, oprops u8, valnum u16, size int
 *     NOSIZE=-1, union ptr @8). minsn_t = 80B both variants.
 * HONEST LIMITS: blocks/minsn_ts are built from the host's
 * `api microcode` wire text (IR lowered host-side; see
 * shim_mba_build_from_wire below and encode_microcode in
 * src/plugins/mod.rs), capped at 64 blocks / 512 insns / 1536
 * mop_n cells per mba with a single synthetic m_nop fallback
 * block when the host has none for the ea. predset/succset
 * (intvec_t, pro.h:2949; hexrays.hpp:4478/4480) are populated
 * from the wire P/S fields (cap 8 edges per block); mblock flags
 * carry MBL_LIST and MBL_GOTO (explicit goto/jcnd targets only),
 * mblock type (BLT_*) is derived from wire S edges, start/end are
 * the BLOCK ea and the next block start (or last insn ea), and
 * mop_t::oprops carries OPROP_ABI on call-arg/retval operands.
 * Left zero (not inferred): MBL_PROP/MBL_DEAD/MBL_COMB/MBL_DMT64/
 * MBL_NORET/MBL_KEEP/MBL_CALL/MBL_BACKPROP/MBL_VALRANGES/MBL_TCAL,
 * the mlist fields past mblock type (dead_at_start, mustbuse,
 * maybuse, mustbdef, maybdef, dnu), maxbsp/minbstkref/minbargref,
 * minsn_t::iprops and all other oprops bits; no lvars or use-def
 * dataflow analysis. mop_S/mop_l/mop_a/mop_d/mop_f
 * operands are never produced (host variables are mop_r until
 * the LVARS stage IDA would run later). Storage: 4 rotating
 * static slots like the cfunc buffer - the mba from 4 calls ago
 * is overwritten, delete/free are no-ops, and fabricated objects
 * are recognised by exact slot-address identity, never by
 * dereferencing a foreign pointer. */
#if defined(SHIM_EA32) && SHIM_EA32
typedef int shim_sval_t;
#else
typedef long long shim_sval_t;
#endif
typedef struct { void *array; size_t n, alloc; } shim_qvec_t;
typedef struct { shim_qvec_t bag; } shim_ivlset_t;
typedef struct { void *bitmap; size_t high; } shim_bitset_t;
typedef struct { shim_bitset_t b; } shim_rlist_t;
typedef struct { shim_rlist_t reg; shim_ivlset_t mem; } shim_mlist_t;
typedef struct { void *pfn; shim_qvec_t ranges; } shim_mba_ranges_t;
typedef struct {
    uint32_t flags; uint32_t flags2;
    shim_mba_ranges_t mbr;
    shim_ea_t entry_ea, last_prolog_ea, first_epilog_ea;
    int qty, npurged, cc;
    shim_sval_t tmpstk_size, frsize, frregs, fpd;
    int pfn_flags, retsize, shadow_args;
    shim_sval_t fullsize, stacksize, inargoff, minstkref;
    shim_ea_t minstkref_ea;
    shim_sval_t minargref, spd_adjust;
    shim_ivlset_t gotoff_stkvars, restricted_memory, aliased_memory;
    shim_mlist_t nodel_memory;
    shim_rlist_t consumed_argregs;
    int maturity, reqmat;
    unsigned char final_type;
    uint64_t idb_type;
    shim_qvec_t idb_spoiled;
    shim_mlist_t spoiled_list;
    int fti_flags;
    shim_qvec_t label;
    shim_qvec_t vars;
    shim_qvec_t argidx;
    int retvaridx;
    shim_ea_t error_ea;
    shim_qvec_t error_strarg;
    void *blocks; void **natural;
    unsigned char reserved[512];
} shim_mba_t;
typedef struct {
    void *vptr;
    void *nextb, *prevb;
    uint32_t flags;
    shim_ea_t start, end;
    void *head, *tail;
    void *mba;
    int serial;
    int type;
    shim_mlist_t dead_at_start, mustbuse, maybuse, mustbdef, maybdef, dnu;
    shim_sval_t maxbsp, minbstkref, minbargref;
    shim_qvec_t predset, succset;
    unsigned char reserved[256];
} shim_mblock_t;
typedef struct { uint8_t t; uint8_t oprops; uint16_t valnum; int size; union { void *ptr; uint64_t u; } u; } shim_mop_t;
typedef struct { int opcode; int iprops; void *next, *prev; shim_ea_t ea; shim_mop_t l, r, d; } shim_minsn_t;
/* Real microcode storage (was one block + one insn): up to 64
 * blocks / 512 minsn_t insns / 1536 mop_n mnumber_t cells per
 * generated mba, in 4 rotating slots like the cfunc buffer.
 * mnumber_t cell: operand_locator_t {ea_t ea; int opnum;} then
 * `value`/`org_value` (hexrays.hpp:2594; EA64 value@16, EA32
 * value@8) - plugins read `value` through mop_t::nnn; the rest of
 * the cell is reserved/format space left zeroed. Block/insn
 * counts past the caps are dropped (documented truncation). */
#define SHIM_MBA_MAX_BLOCKS 64
#define SHIM_MBA_MAX_INSNS 512
#define SHIM_MBA_MAX_NUMS 1536
#define SHIM_MBA_MAX_EDGES 8
/* SDK 9.5 bit values: hexrays.hpp:4435/:4442/:4398-4406, :2693, :625. */
#define SHIM_MBL_GOTO    0x0004u
#define SHIM_MBL_LIST    0x0200u
#define SHIM_OPROP_ABI   0x40u
#define SHIM_MOP_R       1
#define SHIM_MOP_V       6
#define SHIM_MC_JCND     0x2Au
#define SHIM_MC_GOTO     0x37u
#define SHIM_MC_CALL     0x38u
#define SHIM_BLT_STOP    1
#define SHIM_BLT_0WAY    2
#define SHIM_BLT_1WAY    3
#define SHIM_BLT_2WAY    4
#define SHIM_BLT_NWAY    5
typedef struct { shim_ea_t ea; int opnum; uint64_t value; uint64_t org_value; unsigned char reserved[16]; } shim_mnumber_t;
typedef struct {
    unsigned char mba_buf[4096];
    shim_mblock_t blocks[SHIM_MBA_MAX_BLOCKS];
    shim_minsn_t insns[SHIM_MBA_MAX_INSNS];
    shim_mnumber_t nums[SHIM_MBA_MAX_NUMS];
    void *natural[SHIM_MBA_MAX_BLOCKS];
    int pred_edges[SHIM_MBA_MAX_BLOCKS][SHIM_MBA_MAX_EDGES];
    int succ_edges[SHIM_MBA_MAX_BLOCKS][SHIM_MBA_MAX_EDGES];
    int nblocks, ninsns, nnums;
} shim_mba_slot_t;
static shim_mba_slot_t shim_mba_slots[4];
static unsigned int shim_mba_next_slot;
typedef char shim_mba_size_ok[(sizeof(shim_mba_t) <= 4096 && sizeof(shim_minsn_t) == 80) ? 1 : -1];
static void shim_mblock_dtor_stub(void *self) { (void)self; }
/* All slots are the stub so both vtable bases (MSVC entry 0 via
 * &vt[2] as set below, GCC entry 0 at vt[2]) land on a no-op. */
static void *shim_mblock_vtable[4] = { shim_mblock_dtor_stub, shim_mblock_dtor_stub, shim_mblock_dtor_stub, shim_mblock_dtor_stub };
#define SHIM_MBA_INITIAL_FLAGS 0x47000401u /* INSGDL|NICE|CMBBLK|REFINE|PRCDEFS|VALNUM */
#define SHIM_MBA_PREOPT_BIT 0x00000200u
#define SHIM_MBA_CALLS_BIT 0x00001000u
#define SHIM_MBA_GLBOPT_BIT 0x00010000u
static shim_mba_t *shim_mba_ours(const void *p) {
    unsigned int i;
    if (!p) return NULL;
    for (i = 0; i < 4; i++) {
        if (p == shim_mba_slots[i].mba_buf) return (shim_mba_t *)shim_mba_slots[i].mba_buf;
    }
    return NULL;
}
static shim_mblock_t *shim_mblock_ours(const void *p) {
    unsigned int i;
    int j;
    if (!p) return NULL;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < SHIM_MBA_MAX_BLOCKS; j++) {
            if (p == &shim_mba_slots[i].blocks[j]) return &shim_mba_slots[i].blocks[j];
        }
    }
    return NULL;
}
static shim_minsn_t *shim_minsn_ours(const void *p) {
    unsigned int i;
    int j;
    if (!p) return NULL;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < SHIM_MBA_MAX_INSNS; j++) {
            if (p == &shim_mba_slots[i].insns[j]) return &shim_mba_slots[i].insns[j];
        }
    }
    return NULL;
}
/* Slot-owned mnumber_t cell for a mop_n operand pointer, or NULL
 * for a foreign/direct-encoded constant. */
static shim_mnumber_t *shim_mnumber_ours(const void *p) {
    unsigned int i;
    int j;
    if (!p) return NULL;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < SHIM_MBA_MAX_NUMS; j++) {
            if (p == &shim_mba_slots[i].nums[j]) return &shim_mba_slots[i].nums[j];
        }
    }
    return NULL;
}
static int shim_mba_advance(shim_mba_t *mba, int mat) {
    if (mat < mba->maturity) mat = mba->maturity; /* maturity cannot decrease */
    mba->maturity = mat;
    mba->reqmat = mat;
    if (mat >= 2) mba->flags |= SHIM_MBA_PREOPT_BIT;
    if (mat >= 4) mba->flags |= SHIM_MBA_CALLS_BIT;
    if (mat >= 7) mba->flags |= SHIM_MBA_GLBOPT_BIT;
    return 1;
}
/* ---- Microcode handler registration + invocation (SDK 9.5) ----
 * Flat counterparts of the hexdsp-dispatched installers in
 * hexrays.hpp: install_optinsn_handler(:2298)/remove_optinsn_handler
 * (:2301) take an optinsn_t*, install_optblock_handler(:2325)/
 * remove_optblock_handler(:2328) an optblock_t*. Single-slot storage
 * like the Hex-Rays callback: re-install replaces, remove succeeds
 * only on an exact pointer match, install returns 1 (the header
 * returns void/bool; the extra return value is inert on x64).
 * Invocation: gen_microcode() below calls the registered optinsn
 * handler once per synthetic instruction (optinsn_t::func returns
 * the number of changes made; the count is ignored here - the shim
 * keeps no use/def lists for the caller to mark dirty) and the
 * optblock handler once per synthetic block.
 * A registered pointer may be a C++ handler object or a plain C
 * function pointer (shim convention for C test plugins):
 *   object: vtable dispatch, dtor-first declaration order, so MSVC
 *     slot 1 ([dtor, func]) / Itanium slot 2 ([dtorC, dtorD, func]);
 *     ABI detected with the plugmod signatures (COL dword 0/1 vs a
 *     type_info name with a small offset-to-top), every read guarded
 *     by ptr_readable()/ptr_executable() (MinGW has no __try).
 *   plain: int fn(blk, ins, optflags, NULL) / int fn(blk, NULL),
 *     used only when the pointer is executable and no vtable
 *     signature resolves. optflags is always 0 (no OPTI_ bits). */
static int ptr_executable(const void *ptr);
static void *shim_optinsn_handler = NULL;
static void *shim_optblock_handler = NULL;
static int shim_opt_printable(const char *s) {
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 128; i++) {
        unsigned char c;
        if (!ptr_readable(s + i, 1)) return 0;
        c = (unsigned char)s[i];
        if (c == 0) return i > 0;
        if (c < 0x20 || c >= 0x7f) return 0;
    }
    return 0;
}
static void *shim_opt_resolve(void *obj) {
    void **vtbl = NULL;
    void *fn = NULL;
    int slot = 0;
    if (!obj || !ptr_readable(obj, sizeof(void *))) return NULL;
    memcpy(&vtbl, obj, sizeof(vtbl));
    if (!vtbl || !ptr_readable(vtbl - 2, 4 * sizeof(void *))) return NULL;
    {
        void *hidden = NULL;
        intptr_t off_top = 0;
        int offset_ok, ti_vtbl_ok = 0, name_ok = 0, col_ok = 0;
        memcpy(&off_top, &vtbl[-2], sizeof(off_top));
        memcpy(&hidden, &vtbl[-1], sizeof(hidden));
        offset_ok = (off_top == 0) ||
                    (off_top < 0 && off_top >= -(intptr_t)0x100000) ||
                    (off_top > 0 && off_top < (intptr_t)0x100000);
        if (hidden && ptr_readable(hidden, 2 * sizeof(void *))) {
            void *word0 = NULL, *word1 = NULL;
            memcpy(&word0, hidden, sizeof(word0));
            memcpy(&word1, (char *)hidden + sizeof(void *), sizeof(word1));
            ti_vtbl_ok = word0 && ptr_readable(word0, sizeof(void *));
            name_ok = shim_opt_printable((const char *)word1);
        }
        if (hidden && ptr_readable(hidden, sizeof(uint32_t))) {
            uint32_t sig = 0xffffffffu;
            memcpy(&sig, hidden, sizeof(sig));
            col_ok = (sig == 0 || sig == 1); /* MSVC COL signature */
        }
        if (name_ok && ti_vtbl_ok && offset_ok) slot = 2;      /* Itanium */
        else if (col_ok && !name_ok) slot = 1;                  /* MSVC */
        else if (name_ok && offset_ok) slot = 2;
    }
    if (!slot || !ptr_readable(&vtbl[slot], sizeof(void *))) return NULL;
    memcpy(&fn, &vtbl[slot], sizeof(fn));
    return (fn && ptr_executable(fn)) ? fn : NULL;
}
typedef int (__fastcall *shim_optinsn_plain_t)(void *, void *, int, void *);
typedef int (__fastcall *shim_optinsn_vfn_t)(void *, void *, void *, int);
typedef int (__fastcall *shim_optblock_plain_t)(void *, void *);
typedef int (__fastcall *shim_optblock_vfn_t)(void *, void *);
static int shim_call_optinsn(void *handler, void *blk, void *ins, int optflags) {
    void *fn = shim_opt_resolve(handler);
    if (fn) return ((shim_optinsn_vfn_t)fn)(handler, blk, ins, optflags);
    if (handler && ptr_executable(handler))
        return ((shim_optinsn_plain_t)handler)(blk, ins, optflags, NULL);
    printf("[shim] optinsn handler %p unresolved, skipped\n", handler);
    fflush(stdout);
    return 0;
}
static int shim_call_optblock(void *handler, void *blk) {
    void *fn = shim_opt_resolve(handler);
    if (fn) return ((shim_optblock_vfn_t)fn)(handler, blk);
    if (handler && ptr_executable(handler))
        return ((shim_optblock_plain_t)handler)(blk, NULL);
    printf("[shim] optblock handler %p unresolved, skipped\n", handler);
    fflush(stdout);
    return 0;
}
static void shim_invoke_opt_handlers(void *blk, void *ins) {
    if (shim_optinsn_handler)
        (void)shim_call_optinsn(shim_optinsn_handler, blk, ins, 0);
    if (shim_optblock_handler)
        (void)shim_call_optblock(shim_optblock_handler, blk);
}

/* ---- Real microcode build from host wire text ----
 * Request/response like decompile()'s api decompile_text roundtrip:
 *   shim -> "api microcode <ea_hex>"
 *   host -> "ok <nlines> [<func_ea_hex>]" + n lines
 *           "BLOCK <serial_dec> <ea_hex> [P<pred_serials>] [S<succ_serials>]"
 *           "INSN <ea_hex> <mcode_dec> <dst> <lhs> <rhs>"
 * P/S are optional additive fields on multi-block output (comma-
 * separated decimal wire serials, '-' for empty); older hosts omit
 * them and get empty predset/succset.
 * Operand tokens (host encoder: encode_microcode in
 * src/plugins/mod.rs): z = mop_z (size NOSIZE); r<regno>.<size> =
 * mop_r with mreg_t = plain int register number (hexrays.hpp:266
 * `typedef int mreg_t`; :2757 mop_t(mreg,size) stores r plain and
 * the size separately in mop.size); n<imm64_hex> = mop_n, union
 * ptr -> a slot mnumber_t cell (value at the SDK offset, see
 * shim_mnumber_t); m<ea_hex>.<size> = mop_v (global at
 * ea, union = ea narrowed to shim_ea_t). Token roles per opcode
 * follow the host table and land in minsn_t d/l/r respectively:
 * mov/ldc dst<-lhs; unops (neg/lnot/bnot) dst<-lhs;
 * binops (add/sub/mul/sdiv/smod/and/or/xor/shl/shr/sar/setcc)
 * dst<-lhs,rhs; ldx dst<-lhs(addr),rhs(off);
 * stx lhs=value, rhs=base, dst=offset (base-less: rhs is the m<ea>
 * mop_v, dst=z); call dst=ret, lhs=target (arg setup moves into
 * r300+i carry OPROP_ABI, as does a non-empty call ret);
 * goto lhs=block mop_v; jcnd lhs=condition, dst=block mop_v
 * (older hosts used rhs); ret lhs=returned value.
 * Returns 1 when >=1 BLOCK was built; the caller falls back to
 * the previous single synthetic m_nop block on ok 0 / a bare "ok"
 * (older hosts, generic stepwise drivers) / any parse failure. */
static int shim_mop_parse(shim_mba_slot_t *slot, const char *tok, shim_mop_t *mop, shim_ea_t ins_ea, int opnum) {
    char *end = NULL;
    memset(mop, 0, sizeof(*mop));
    mop->t = 0; /* mop_z */
    mop->size = -1; /* NOSIZE, as mop_t::zero() leaves it */
    if (!tok || !*tok) return -1;
    if (!strcmp(tok, "z")) return 0;
    if (tok[0] == 'r') {
        long regno = strtol(tok + 1, &end, 10);
        long sz = 8;
        if (end && *end == '.') sz = strtol(end + 1, NULL, 10);
        if (sz <= 0) sz = 8;
        mop->t = 1; /* mop_r */
        mop->size = (int)sz;
        mop->u.u = (uint64_t)(uint32_t)(int)regno; /* mreg_t: plain register number */
        return 0;
    }
    if (tok[0] == 'n') {
        unsigned long long v = strtoull(tok + 1, NULL, 16);
        mop->t = 2; /* mop_n */
        mop->size = 8;
        if (slot->nnums < SHIM_MBA_MAX_NUMS) {
            slot->nums[slot->nnums].ea = ins_ea;
            slot->nums[slot->nnums].opnum = opnum;
            slot->nums[slot->nnums].value = (uint64_t)v;
            slot->nums[slot->nnums].org_value = (uint64_t)v;
            mop->u.ptr = &slot->nums[slot->nnums];
            slot->nnums++;
        } else {
            mop->u.u = (uint64_t)v; /* direct fallback past the cap */
        }
        return 0;
    }
    if (tok[0] == 'm') {
        unsigned long long v = strtoull(tok + 1, &end, 16);
        long sz = 8;
        if (end && *end == '.') sz = strtol(end + 1, NULL, 10);
        if (sz <= 0) sz = 8;
        mop->t = 6; /* mop_v */
        mop->size = (int)sz;
        mop->u.u = (uint64_t)(shim_ea_t)v;
        return 0;
    }
    return -1;
}
static void shim_mba_parse_edges(shim_qvec_t *vec, int *buf, const char *tok, char tag)
{
    const char *p;
    int n = 0;
    vec->array = buf;
    vec->n = 0;
    vec->alloc = SHIM_MBA_MAX_EDGES;
    if (!tok || tok[0] != tag) return;
    p = tok + 1;
    while (*p && n < SHIM_MBA_MAX_EDGES) {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p) break;
        buf[n++] = (int)v;
        p = end;
        if (*p != ',') break;
        p++;
    }
    vec->n = (size_t)n;
}
static void shim_mba_filter_edges(shim_mba_slot_t *slot, shim_qvec_t *vec)
{
    int *a = (int *)vec->array;
    size_t i, w = 0;
    for (i = 0; i < vec->n && w < SHIM_MBA_MAX_EDGES; i++) {
        int s = a[i], j, ok = 0;
        for (j = 0; j < slot->nblocks; j++) {
            if (slot->blocks[j].serial == s) { ok = 1; break; }
        }
        if (!ok) continue;
        for (j = 0; j < (int)w; j++) {
            if (a[j] == s) { ok = 0; break; }
        }
        if (ok) a[w++] = s;
    }
    vec->n = w;
}
static int shim_mba_build_from_wire(shim_mba_slot_t *slot, shim_mba_t *mba, shim_ea_t ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    char *endp = NULL;
    long nlines_l, i;
    int cur = -1;
    int has_edges = 0;
    snprintf(request, sizeof(request), "api microcode %llx", (unsigned long long)ea);
    printf("%s\n", request);
    fflush(stdout);
    if (!read_line(reply, sizeof(reply))) return 0;
    if (!reply_is_ok(reply)) return 0;
    payload = reply_payload(reply);
    nlines_l = strtol(payload, &endp, 10);
    if (nlines_l <= 0 || nlines_l > 100000 || !endp || endp == payload) return 0;
    for (i = 0; i < nlines_l; i++) {
        char dl[API_REPLY_BUFSIZE];
        char t1[64], t2[64], t3[64], t4[64], t5[64], t6[64];
        int nt;
        if (!read_line(dl, sizeof(dl))) break;
        t1[0] = t2[0] = t3[0] = t4[0] = t5[0] = t6[0] = 0;
        nt = sscanf(dl, "%63s %63s %63s %63s %63s %63s", t1, t2, t3, t4, t5, t6);
        if (nt >= 3 && !strcmp(t1, "BLOCK")) {
            shim_mblock_t *blk;
            if (slot->nblocks >= SHIM_MBA_MAX_BLOCKS) { cur = -1; continue; }
            cur = slot->nblocks++;
            blk = &slot->blocks[cur];
            memset(blk, 0, sizeof(*blk));
            blk->vptr = &shim_mblock_vtable[2];
            blk->flags = SHIM_MBL_LIST; /* zeroed lists are ready/empty */
            blk->start = (shim_ea_t)strtoull(t3, NULL, 16);
            blk->end = blk->start;
            blk->head = NULL;
            blk->tail = NULL;
            blk->mba = mba;
            blk->serial = (int)strtol(t2, NULL, 10);
            blk->type = 0; /* BLT_NONE until wire P/S edges are present */
            shim_mba_parse_edges(&blk->predset, slot->pred_edges[cur], t4, 'P');
            shim_mba_parse_edges(&blk->succset, slot->succ_edges[cur], t5, 'S');
            if (t4[0] == 'P' || t5[0] == 'S') has_edges = 1;
            slot->natural[cur] = blk;
        } else if (nt >= 6 && !strcmp(t1, "INSN") && cur >= 0) {
            shim_mblock_t *blk = &slot->blocks[cur];
            shim_minsn_t *ins, *prev;
            if (slot->ninsns >= SHIM_MBA_MAX_INSNS) continue;
            ins = &slot->insns[slot->ninsns++];
            memset(ins, 0, sizeof(*ins));
            ins->opcode = (int)strtol(t3, NULL, 10);
            ins->ea = (shim_ea_t)strtoull(t2, NULL, 16);
            shim_mop_parse(slot, t4, &ins->d, ins->ea, 2);
            shim_mop_parse(slot, t5, &ins->l, ins->ea, 0);
            shim_mop_parse(slot, t6, &ins->r, ins->ea, 1);
            if (ins->opcode == 4 /* m_mov */ && ins->d.t == SHIM_MOP_R
                && ins->d.u.u >= 300 && ins->d.u.u < 316)
                ins->d.oprops |= SHIM_OPROP_ABI; /* call arg setup */
            else if (ins->opcode == (int)SHIM_MC_CALL && ins->d.t != 0)
                ins->d.oprops |= SHIM_OPROP_ABI; /* call return value */
            prev = (shim_minsn_t *)blk->tail;
            ins->prev = prev;
            if (prev) prev->next = ins; else blk->head = ins;
            blk->tail = ins;
            blk->end = ins->ea;
        }
    }
    if (slot->nblocks == 0) return 0;
    for (i = 0; i < slot->nblocks; i++) {
        shim_mblock_t *blk = &slot->blocks[i];
        shim_minsn_t *ins;
        blk->nextb = (i + 1 < slot->nblocks) ? &slot->blocks[i + 1] : NULL;
        blk->prevb = (i > 0) ? &slot->blocks[i - 1] : NULL;
        if (i + 1 < slot->nblocks)
            blk->end = slot->blocks[i + 1].start;
        shim_mba_filter_edges(slot, &blk->predset);
        shim_mba_filter_edges(slot, &blk->succset);
        if (blk->end < blk->start) blk->end = blk->start;
        for (ins = (shim_minsn_t *)blk->head; ins; ins = (shim_minsn_t *)ins->next) {
            shim_mop_t *tgt = NULL;
            if (ins->opcode == (int)SHIM_MC_GOTO && ins->l.t == SHIM_MOP_V)
                tgt = &ins->l;
            else if (ins->opcode == (int)SHIM_MC_JCND) {
                if (ins->d.t == SHIM_MOP_V) tgt = &ins->d;
                else if (ins->r.t == SHIM_MOP_V) tgt = &ins->r; /* older host wire */
            }
            if (tgt && (shim_ea_t)tgt->u.u == blk->start) {
                blk->flags |= SHIM_MBL_GOTO;
                break;
            }
        }
        if (has_edges) {
            if (blk->succset.n == 0)
                blk->type = (i + 1 == slot->nblocks) ? SHIM_BLT_STOP : SHIM_BLT_0WAY;
            else if (blk->succset.n == 1)
                blk->type = SHIM_BLT_1WAY;
            else if (blk->succset.n == 2)
                blk->type = SHIM_BLT_2WAY;
            else
                blk->type = SHIM_BLT_NWAY;
        } else if (i + 1 == slot->nblocks && blk->tail
                   && (((shim_minsn_t *)blk->tail)->opcode == 0x3A /* m_ret */
                       || ((shim_minsn_t *)blk->tail)->opcode == 0 /* m_nop */)) {
            blk->type = SHIM_BLT_STOP; /* SDK: last block is the exit block */
        }
    }
    return 1;
}

/* Shim convention: gen_microcode takes the target ea directly (the
 * SDK's ranges/hf/flags signature goes through hexdsp dispatch).
 * Builds real blocks/insns from the host's `api microcode` wire
 * text (see shim_mba_build_from_wire), falling back to one
 * synthetic m_nop block when the host has no microcode for ea.
 * Storage: 4 rotating slots; the mba from 4 calls ago is
 * overwritten, delete/free are no-ops. */
__declspec(dllexport) void *gen_microcode(shim_ea_t ea) {
    shim_mba_slot_t *slot = &shim_mba_slots[shim_mba_next_slot];
    shim_mba_t *mba = (shim_mba_t *)slot->mba_buf;
    int bi;
    shim_mba_next_slot = (shim_mba_next_slot + 1) % 4;
    memset(slot, 0, sizeof(*slot));
    mba->flags = SHIM_MBA_INITIAL_FLAGS;
    mba->flags2 = 0x3u; /* MBA2_LVARNAMES_OK|MBA2_LVARS_RENAMED */
    mba->entry_ea = ea;
    mba->last_prolog_ea = BADADDR_VALUE;
    mba->first_epilog_ea = BADADDR_VALUE;
    mba->npurged = -1;
    mba->maturity = 1; /* MMAT_GENERATED */
    mba->reqmat = 7;   /* MMAT_GLBOPT3, the SDK default */
    mba->retvaridx = -1;
    mba->error_ea = BADADDR_VALUE;
    if (!shim_mba_build_from_wire(slot, mba, ea)) {
        shim_mblock_t *blk = &slot->blocks[0];
        shim_minsn_t *ins = &slot->insns[0];
        slot->nblocks = 1;
        slot->ninsns = 1;
        slot->natural[0] = blk;
        blk->vptr = &shim_mblock_vtable[2];
        blk->flags = SHIM_MBL_LIST;
        blk->start = ea;
        blk->end = ea;
        blk->head = ins;
        blk->tail = ins;
        blk->mba = mba;
        blk->serial = 0;
        blk->type = SHIM_BLT_STOP; /* sole block, stops regularly */
        ins->opcode = 0; /* m_nop */
        ins->ea = ea;
        ins->l.size = -1;
        ins->r.size = -1;
        ins->d.size = -1;
    }
    mba->qty = slot->nblocks;
    mba->blocks = slot->nblocks ? &slot->blocks[0] : NULL;
    mba->natural = slot->natural;
    for (bi = 0; bi < slot->nblocks; bi++) {
        shim_mblock_t *blk = &slot->blocks[bi];
        shim_minsn_t *ins = (shim_minsn_t *)blk->head;
        while (ins) {
            if (shim_optinsn_handler)
                (void)shim_call_optinsn(shim_optinsn_handler, blk, ins, 0);
            ins = (shim_minsn_t *)ins->next;
        }
        if (shim_optblock_handler)
            (void)shim_call_optblock(shim_optblock_handler, blk);
    }
    return mba;
}
__declspec(dllexport) void *create_empty_mba(shim_ea_t ea) { return gen_microcode(ea); }
/* Returns 1 on success (shim convention). */
__declspec(dllexport) int m_to_maturity(void *mba_v, int mat) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    if (!mba) return 0;
    return shim_mba_advance(mba, mat);
}
/* Returns 0 (MERR_OK) on success, 1 on a foreign/NULL mba. */
__declspec(dllexport) int set_maturity(void *mba_v, int mat) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    if (!mba) return 1;
    shim_mba_advance(mba, mat);
    return 0;
}
__declspec(dllexport) int optimize_mba(void *mba_v) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    if (!mba) return 0;
    return shim_mba_advance(mba, 7); /* MMAT_GLBOPT3 */
}
/* No-op: slot rotation is the only reclamation (documented leak). */
__declspec(dllexport) int delete_mba(void *mba_v) { return shim_mba_ours(mba_v) ? 1 : 0; }
__declspec(dllexport) int free_mba(void *mba_v) { return delete_mba(mba_v); }
__declspec(dllexport) int mba_valid(void *mba_v) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    if (!mba) return 0;
    return (mba->qty >= 1 && mba->blocks && mba->natural && mba->natural[0] == mba->blocks) ? 1 : 0;
}
__declspec(dllexport) int mark_final_ready(void *mba_v) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    if (!mba) return 0;
    mba->final_type = 1;
    return shim_mba_advance(mba, 8); /* MMAT_LVARS */
}
/* Shim-convention block-list getters over the fabricated links. */
__declspec(dllexport) void *mb_first_block(void *mba_v) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    return mba ? mba->blocks : NULL;
}
__declspec(dllexport) void *mb_last_block(void *mba_v) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    shim_mblock_t *blk;
    if (!mba || !mba->blocks) return NULL;
    blk = (shim_mblock_t *)mba->blocks;
    while (blk->nextb) blk = (shim_mblock_t *)blk->nextb;
    return blk;
}
__declspec(dllexport) void *mb_next_block(void *blk_v) {
    shim_mblock_t *blk = shim_mblock_ours(blk_v);
    return blk ? blk->nextb : NULL;
}
__declspec(dllexport) void *mb_prev_block(void *blk_v) {
    shim_mblock_t *blk = shim_mblock_ours(blk_v);
    return blk ? blk->prevb : NULL;
}

/* ---- hexrays.hpp microcode free functions (SDK 9.5 audit) ----
 * Registration storage for the optinsn/optblock handlers invoked
 * from gen_microcode() above, plus the header's flat mcode/mreg
 * accessors as real bodies. mcode_t values are the hexrays.hpp:625
 * enum (m_nop=0x00 .. m_fdiv=0x48, m_max=0x49); the conditional
 * setX/jX groups run in parallel order (setnz..setle = 0x20..0x29,
 * jnz..jle = 0x2B..0x34), which the negate/swap/signed tables use.
 * HONEST LIMITS: reg2mreg/mreg2reg/get_mreg_name first forward
 * `api generic <name> ...` (the host has no such verb today, so the
 * documented fallbacks apply: identity mapping, empty name);
 * _mop_value/_minsn_value only answer mop_z/mop_n constants (the
 * l operand for _minsn_value); apply_ld_mcode records only the new
 * size (a flat body cannot wrap the operand in m_low/m_xds/...);
 * add/del_user_minsn and set_mop_udt are no-ops (no user-minsn or
 * UDT store in the shim). install_microcode_filter (the generated
 * mutate stub further down) and install_udc_filter stay untouched:
 * the _ex/asm_rewriter spellings below are legacy (pre-9.x SDK)
 * aliases kept importable for Hexext-era plugins, storage only -
 * no codegen_t pipeline exists here to invoke a filter through.
 * gen_microcode_ex is the legacy spelling of gen_microcode. */
__declspec(dllexport) int install_optinsn_handler(void *opt) {
    shim_optinsn_handler = opt;
    return 1;
}
__declspec(dllexport) int remove_optinsn_handler(void *opt) {
    if (!opt || shim_optinsn_handler != opt) return 0;
    shim_optinsn_handler = NULL;
    return 1;
}
__declspec(dllexport) int install_optblock_handler(void *opt) {
    shim_optblock_handler = opt;
    return 1;
}
__declspec(dllexport) int remove_optblock_handler(void *opt) {
    if (!opt || shim_optblock_handler != opt) return 0;
    shim_optblock_handler = NULL;
    return 1;
}
static void *shim_microcode_filter_ex = NULL;
static void *shim_asm_rewriter = NULL;
__declspec(dllexport) int install_microcode_filter_ex(void *filter, int install) {
    if (install) shim_microcode_filter_ex = filter;
    else if (shim_microcode_filter_ex == filter) shim_microcode_filter_ex = NULL;
    return 1;
}
__declspec(dllexport) int remove_microcode_filter(void *filter) {
    if (!filter || shim_microcode_filter_ex != filter) return 0;
    shim_microcode_filter_ex = NULL;
    return 1;
}
__declspec(dllexport) int install_asm_rewriter(void *rw) {
    shim_asm_rewriter = rw;
    return 1;
}
__declspec(dllexport) void *gen_microcode_ex(shim_ea_t ea, void *a2, void *a3, int flags) {
    (void)a2; (void)a3; (void)flags;
    return gen_microcode(ea);
}
/* Closing opcodes (hexrays.hpp:703): conditional jumps, jtbl, ijmp,
 * goto, ret; calls only when including_calls is set. */
__declspec(dllexport) int must_mcode_close_block(int mcode, int including_calls) {
    if (mcode >= 0x2A && mcode <= 0x37) return 1; /* jcnd..goto */
    if (mcode == 0x3A) return 1;                  /* m_ret */
    if (including_calls && (mcode == 0x38 || mcode == 0x39)) return 1;
    return 0;
}
/* Non-propagatable (hexrays.hpp:714): nop and the closing group
 * jcnd..ret (0x2A..0x3A); everything in range else propagates. */
__declspec(dllexport) int is_mcode_propagatable(int mcode) {
    if (mcode < 0 || mcode > 0x48) return 0;
    if (mcode == 0x00) return 0;                  /* m_nop */
    if (mcode >= 0x2A && mcode <= 0x3A) return 0;
    return 1;
}
static int shim_mcode_cond_base(int code, int *idx) {
    if (code >= 0x20 && code <= 0x29) { *idx = code - 0x20; return 0x20; }
    if (code >= 0x2B && code <= 0x34) { *idx = code - 0x2B; return 0x2B; }
    return 0;
}
/* Negation pairs over (nz,z,ae,b,a,be,g,ge,l,le): nz<->z, ae<->b,
 * a<->be, g<->le, ge<->l. sets/seto/setp/jcnd/other -> m_nop. */
__declspec(dllexport) int negate_mcode_relation(int code) {
    static const char neg_idx[10] = {1, 0, 3, 2, 5, 4, 9, 8, 7, 6};
    int idx = 0, base = shim_mcode_cond_base(code, &idx);
    return base ? base + neg_idx[idx] : 0;
}
/* Operand-swap mirrors (idx order as above): nz/z self, ae<->be,
 * b<->a, g<->l, ge<->le. Non-conditional -> m_nop. */
__declspec(dllexport) int swap_mcode_relation(int code) {
    static const char swp_idx[10] = {0, 1, 5, 4, 3, 2, 8, 9, 6, 7};
    int idx = 0, base = shim_mcode_cond_base(code, &idx);
    return base ? base + swp_idx[idx] : 0;
}
/* Unsigned->signed counterparts; identity when none exists. */
static const struct { int from, to; } shim_mcode_signed_map[] = {
    {0x0F, 0x10}, /* m_udiv -> m_sdiv */
    {0x11, 0x12}, /* m_umod -> m_smod */
    {0x09, 0x08}, /* m_xdu -> m_xds */
    {0x22, 0x27}, /* m_setae -> m_setge */
    {0x23, 0x28}, /* m_setb -> m_setl */
    {0x24, 0x26}, /* m_seta -> m_setg */
    {0x25, 0x29}, /* m_setbe -> m_setle */
    {0x2D, 0x32}, /* m_jae -> m_jge */
    {0x2E, 0x33}, /* m_jb -> m_jl */
    {0x2F, 0x31}, /* m_ja -> m_jg */
    {0x30, 0x34}, /* m_jbe -> m_jle */
};
__declspec(dllexport) int get_signed_mcode(int code) {
    size_t i;
    for (i = 0; i < sizeof(shim_mcode_signed_map) / sizeof(shim_mcode_signed_map[0]); i++)
        if (shim_mcode_signed_map[i].from == code) return shim_mcode_signed_map[i].to;
    return code;
}
__declspec(dllexport) int get_unsigned_mcode(int code) {
    size_t i;
    for (i = 0; i < sizeof(shim_mcode_signed_map) / sizeof(shim_mcode_signed_map[0]); i++)
        if (shim_mcode_signed_map[i].to == code) return shim_mcode_signed_map[i].from;
    return code;
}
/* Header inline forms (hexrays.hpp:817/:819). */
__declspec(dllexport) int is_signed_mcode(int code) { return get_unsigned_mcode(code) != code; }
__declspec(dllexport) int is_unsigned_mcode(int code) { return get_signed_mcode(code) != code; }
/* d is not modified by nop/stx, the jcnd..goto group (block refs),
 * ret or push; m_ext counts as modifying (header note, :825). */
__declspec(dllexport) int mcode_modifies_d(int mcode) {
    if (mcode < 0 || mcode > 0x48) return 0;
    if (mcode == 0x00 || mcode == 0x01) return 0; /* m_nop, m_stx */
    if (mcode >= 0x2A && mcode <= 0x37) return 0; /* jcnd..goto */
    if (mcode == 0x3A || mcode == 0x3B) return 0; /* m_ret, m_push */
    return 1;
}
/* mr_none = -1 (hexrays.hpp:833). No processor module in the shim:
 * forward to the host when it answers, else identity. */
__declspec(dllexport) int reg2mreg(int reg) {
    long long dec = 0;
    if (reg < 0) return -1;
    if (shim_generic("reg2mreg", (unsigned long long)(uint32_t)reg, 0, &dec, NULL))
        return (int)dec;
    return reg;
}
__declspec(dllexport) int mreg2reg(int mreg, size_t width) {
    long long dec = 0;
    (void)width;
    if (mreg < 0) return -1;
    if (shim_generic("mreg2reg", (unsigned long long)(uint32_t)mreg,
                     (unsigned long long)width, &dec, NULL))
        return (int)dec;
    return mreg;
}
/* out is a qstring (qvector<char>, 24B: ptr/n/alloc). The filled
 * buffer is leaked, like the other shim-owned qstrings. Returns
 * the printed width; 0 on the empty-name fallback. */
__declspec(dllexport) int get_mreg_name(void *out, int mreg, int width, void *ud) {
    char tmp[64];
    const char *str = NULL;
    long long dec = 0;
    size_t len;
    char *copy;
    shim_qvec_t *qs = (shim_qvec_t *)out;
    (void)width; (void)ud;
    tmp[0] = 0;
    if (shim_generic("get_mreg_name", (unsigned long long)(uint32_t)mreg, 0, &dec, &str) && str)
        snprintf(tmp, sizeof(tmp), "%s", str);
    if (!out || !ptr_readable(out, sizeof(*qs))) return 0;
    len = strlen(tmp);
    copy = (char *)malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, tmp, len + 1);
    qs->array = copy;
    qs->n = len + 1;
    qs->alloc = len + 1;
    return (int)len;
}
/* Only constant operands (mop_z/mop_n) have a value without an mba
 * context; register/stack/lvar operands report failure with *out=0. */
__declspec(dllexport) int _mop_value(long long *out, void *mop, void *vf) {
    shim_mop_t *m = (shim_mop_t *)mop;
    (void)vf;
    if (!out) return 0;
    *out = 0;
    if (!m || !ptr_readable(m, sizeof(*m))) return 0;
    if (m->t == 0) { /* mop_z */
        *out = (long long)m->u.u;
        return 1;
    }
    if (m->t == 2) { /* mop_n: union ptr -> mnumber_t value word */
        shim_mnumber_t *num = shim_mnumber_ours(m->u.ptr);
        *out = num ? (long long)num->value : (long long)m->u.u;
        return 1;
    }
    return 0;
}
/* Evaluates the l operand only (see _mop_value limits). */
__declspec(dllexport) int _minsn_value(long long *out, void *ins, void *vf) {
    shim_minsn_t *in = (shim_minsn_t *)ins;
    (void)vf;
    if (!in || !ptr_readable(in, sizeof(*in))) {
        if (out) *out = 0;
        return 0;
    }
    return _mop_value(out, &in->l, NULL);
}
__declspec(dllexport) void apply_ld_mcode(void *mop, int mcode, shim_ea_t ea, int newsize) {
    (void)mcode; (void)ea;
    if (mop && ptr_readable(mop, 8)) ((shim_mop_t *)mop)->size = newsize;
}
__declspec(dllexport) void vdump_mba(void *mba_v, int verify, const char *title, void *va) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    (void)va;
    printf("[shim] vdump_mba title=%s verify=%d mba=%s",
           title ? title : "", verify, mba ? "ours" : "foreign");
    if (mba)
        printf(" entry=%llx qty=%d maturity=%d",
               (unsigned long long)mba->entry_ea, mba->qty, mba->maturity);
    printf("\n");
    fflush(stdout);
}
/* No user-minsn store in the shim: add/del forward `api mutate`
 * (the host records the mutation; no minsn object is built) and
 * return the host verdict, falling back to 1/0 on a host miss.
 * The free (ea, uins, mat) and mba_t-method (uins, mat) overloads
 * share rcx/rdx/r8, so one flat body serves both callers. */
__declspec(dllexport) int add_user_minsn(void *a1, void *a2, int mmat) {
    long long dec = 0;
    if (shim_mutate("add_user_minsn", (unsigned long long)(uintptr_t)a1,
                    (unsigned long long)(uintptr_t)a2,
                    (unsigned long long)(unsigned int)mmat, &dec, NULL))
        return (int)dec;
    return 1;
}
__declspec(dllexport) int del_user_minsn(void *a1, void *a2, int a3) {
    long long dec = 0;
    if (shim_mutate("del_user_minsn", (unsigned long long)(uintptr_t)a1,
                    (unsigned long long)(uintptr_t)a2,
                    (unsigned long long)(unsigned int)a3, &dec, NULL))
        return (int)dec;
    return 0;
}
/* No mop/udt store in the shim: forward `api mutate` for the host
 * record and discard the verdict (void return). */
__declspec(dllexport) void set_mop_udt(void *m, void *mop, void *tif) {
    long long dec = 0;
    (void)shim_mutate("set_mop_udt", (unsigned long long)(uintptr_t)m,
                      (unsigned long long)(uintptr_t)mop,
                      (unsigned long long)(uintptr_t)tif, &dec, NULL);
}

/* Generated API bodies below: real definitions (host-forwarded
 * where the name heuristic applies, kind defaults otherwise).
 * On x64 Windows the MS ABI passes args in registers and the
 * caller owns stack cleanup, so the generic four-argument
 * signatures are safe for callers passing fewer arguments.
 * EA32: the four args are shim_ea_t, so a caller passing >2^32 in a
 * register is truncated at this boundary; args are widened to
 * unsigned long long only for the internal shim_generic wire call. */

static void *stored_decompile_callback = NULL;
static void *stored_decompile_user_data = NULL;

static int store_decompile_callback(void *callback, void *user_data) {
    stored_decompile_callback = callback;
    stored_decompile_user_data = user_data;
    return 1;
}

__declspec(dllexport) int install_hexrays_callback(void *callback, void *user_data) { return store_decompile_callback(callback, user_data); }
__declspec(dllexport) int install_decompile_callback(void *callback, void *user_data) { return store_decompile_callback(callback, user_data); }
__declspec(dllexport) int register_decompile_callback(void *callback, void *user_data) { return store_decompile_callback(callback, user_data); }
__declspec(dllexport) int add_decompiler_callback(void *callback, void *user_data) { return store_decompile_callback(callback, user_data); }
__declspec(dllexport) int hook_decompiler_callback(void *callback, void *user_data) { return store_decompile_callback(callback, user_data); }

/* Single microcode-filter slot for HEXDSP 199 (see shim_hexdsp):
 * stored on install, cleared on a matching uninstall, never invoked
 * (the shim's microcode is host-fabricated, no filter apply() runs). */
static void *stored_microcode_filter = NULL;

/* get_item_size implemented above (host-forwarded). */

/* print_insn_mnem implemented above (host-forwarded). */

/* next_head implemented above (host-forwarded). */

/* prev_head implemented above (host-forwarded). */

/* ---- Extended public API surface (stubs/aliases) ----
 * These exports exist so real IDA plugin DLLs resolve imports.  They
 * return safe defaults and do not mutate host state.  Grouped by the
 * SDK header that usually declares them.  Names that are already
 * implemented above are intentionally not repeated here. */

/* bytes.hpp / ida_bytes.hpp aliases */
__declspec(dllexport) unsigned char get_db_byte(shim_ea_t ea) { return get_byte(ea); }
__declspec(dllexport) unsigned short get_db_word(shim_ea_t ea) { return get_word(ea); }
__declspec(dllexport) uint32_t get_db_dword(shim_ea_t ea) { return get_dword(ea); }
__declspec(dllexport) uint64_t get_db_qword(shim_ea_t ea) { return get_qword(ea); }
__declspec(dllexport) int get_full_byte(shim_ea_t ea) { return (int)get_byte(ea); }
__declspec(dllexport) int get_full_word(shim_ea_t ea) { return (int)get_word(ea); }
__declspec(dllexport) uint32_t get_full_dword(shim_ea_t ea) { return get_dword(ea); }
__declspec(dllexport) uint64_t get_full_qword(shim_ea_t ea) { return get_qword(ea); }
/* get_wide_*: little-endian assembly from the forwarded bytes
 * (fetch_bytes), 0 on a short fetch. Always LE here, unlike
 * get_word/get_dword/get_qword which honour seeded db_isbe. */
__declspec(dllexport) unsigned char get_wide_byte(shim_ea_t ea) {
    unsigned char b[1] = {0};
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    return b[0];
}
__declspec(dllexport) unsigned short get_wide_word(shim_ea_t ea) {
    unsigned char b[2] = {0, 0};
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    return (unsigned short)((unsigned short)b[0] | ((unsigned short)b[1] << 8));
}
__declspec(dllexport) uint32_t get_wide_dword(shim_ea_t ea) {
    unsigned char b[4] = {0, 0, 0, 0};
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
__declspec(dllexport) uint64_t get_wide_qword(shim_ea_t ea) {
    unsigned char b[8] = {0};
    uint64_t v = 0;
    size_t i;
    if (fetch_bytes(b, sizeof(b), ea) < sizeof(b)) return 0;
    for (i = sizeof(b); i-- > 0;) v = (v << 8) | b[i];
    return v;
}
/* Forward one byte patch to the host: `api patch_bytes <ea_hex>
 * <hexbytes>`, 1 on a host `ok` reply else 0 (also 0 for a NULL /
 * unreadable buffer, a zero size, or an allocation failure). The
 * host applies the bytes to its snapshot; no local copy is kept. */
static int shim_forward_patch_bytes(unsigned long long ea, const void *buf, size_t size) {
    static const char hexdigits[] = "0123456789abcdef";
    const unsigned char *p = (const unsigned char *)buf;
    char reply[API_REPLY_BUFSIZE];
    char *request;
    size_t cap, pos, i;
    int ok;
    if (!buf || size == 0) return 0;
    if (!ptr_readable(buf, size)) return 0;
    if (size > (size_t)-1 / 2 - 64) return 0;
    cap = 32 + 2 * size + 1;
    request = (char *)malloc(cap);
    if (!request) return 0;
    pos = (size_t)snprintf(request, cap, "api patch_bytes %llx ", ea);
    for (i = 0; i < size; i++) {
        request[pos++] = hexdigits[p[i] >> 4];
        request[pos++] = hexdigits[p[i] & 15];
    }
    request[pos] = 0;
    ok = api_roundtrip(request, reply) && reply_is_ok(reply);
    free(request);
    return ok ? 1 : 0;
}

/* Encode v in size bytes (seeded db_isbe order, like get_word) and
 * forward it as a patch_bytes request. */
static int shim_forward_patch_value(unsigned long long ea, uint64_t v, size_t size) {
    unsigned char b[8] = {0};
    size_t i;
    if (size == 0 || size > sizeof(b)) return 0;
    if (db_isbe) {
        for (i = 0; i < size; i++) b[i] = (unsigned char)(v >> (8 * (size - 1 - i)));
    } else {
        for (i = 0; i < size; i++) b[i] = (unsigned char)(v >> (8 * i));
    }
    return shim_forward_patch_bytes(ea, b, size);
}

__declspec(dllexport) int patch_byte(shim_ea_t ea, int v) { return shim_forward_patch_value(ea, (uint64_t)(uint32_t)v, 1); }
__declspec(dllexport) int patch_word(shim_ea_t ea, int v) { return shim_forward_patch_value(ea, (uint64_t)(uint16_t)v, 2); }
__declspec(dllexport) int patch_dword(shim_ea_t ea, uint32_t v) { return shim_forward_patch_value(ea, (uint64_t)v, 4); }
__declspec(dllexport) int patch_qword(shim_ea_t ea, uint64_t v) { return shim_forward_patch_value(ea, v, 8); }
__declspec(dllexport) int patch_bytes(shim_ea_t ea, const void *buf, size_t size) { return shim_forward_patch_bytes(ea, buf, size); }
/* put_* spellings forward the same host patch verb as patch_*. */
__declspec(dllexport) int put_byte(shim_ea_t ea, int v) { return shim_forward_patch_value(ea, (uint64_t)(uint32_t)v, 1); }
__declspec(dllexport) int put_word(shim_ea_t ea, int v) { return shim_forward_patch_value(ea, (uint64_t)(uint16_t)v, 2); }
__declspec(dllexport) int put_dword(shim_ea_t ea, uint32_t v) { return shim_forward_patch_value(ea, (uint64_t)v, 4); }
__declspec(dllexport) int put_qword(shim_ea_t ea, uint64_t v) { return shim_forward_patch_value(ea, v, 8); }
__declspec(dllexport) int put_bytes(shim_ea_t ea, const void *buf, size_t size) { return shim_forward_patch_bytes(ea, buf, size); }
/* Seeded: ea is loaded iff a seeded segment contains it. */
__declspec(dllexport) int is_loaded(shim_ea_t ea) {
    size_t i;
    for (i = 0; i < nsegs; i++) {
        if ((unsigned long long)segs[i].start <= (unsigned long long)ea &&
            (unsigned long long)ea < (unsigned long long)segs[i].end)
            return 1;
    }
    return 0;
}
/* get_flags forwards `api get_flags <ea>` -> `ok <dec>`. On any
 * non-ok/unparseable reply (old host without the verb) fall back to
 * insn_text success: 2048 (IDA FF_CODE 0x800) if known, else 0. */
__declspec(dllexport) shim_ea_t get_flags(shim_ea_t ea) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    char *endp = NULL;
    long long v;
    snprintf(request, sizeof(request), "api get_flags %llx", (unsigned long long)ea);
    if (api_roundtrip(request, reply) && reply_is_ok(reply)) {
        payload = reply_payload(reply);
        v = strtoll(payload, &endp, 0);
        if (endp != payload) return (unsigned long long)v;
    }
    return fetch_insn_text(ea) ? 2048ULL : 0ULL;
}
__declspec(dllexport) shim_ea_t get_full_flags(shim_ea_t ea) { return get_flags(ea); }
__declspec(dllexport) int is_code(shim_ea_t ea) { return (get_flags(ea) & 2048ULL) != 0; }
__declspec(dllexport) int is_data(shim_ea_t ea) { return !is_code(ea) && get_item_size(ea) > 0; }

/* ---- Real-plugin linkage gap fills (SDK 9 signatures) ---- */
static int shim_netnode_exists(unsigned long long node);
static void shim_netnode_register(unsigned long long node);

__declspec(dllexport) unsigned int get_aflags(shim_ea_t ea) {
    return (unsigned int)get_flags(ea);
}

__declspec(dllexport) int getinf_flag(long long tag, unsigned int flag) {
    long long dec = 0;
    if (shim_generic("getinf_flag", (unsigned long long)tag,
                     (unsigned long long)flag, &dec, NULL))
        return dec != 0;
    return 0;
}

__declspec(dllexport) unsigned int get_str_type(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("get_str_type", (unsigned long long)ea, 0, &dec, NULL))
        return (unsigned int)dec;
    return 0;
}

/* Event listeners are accepted but never fired: the shim has no
 * listener registry (the Hex-Rays callback gap). */
__declspec(dllexport) int hook_event_listener(int hook_type, void *cb,
                                              const void *owner, int hkcb_flags) {
    (void)hook_type; (void)cb; (void)owner; (void)hkcb_flags;
    return 1;
}

__declspec(dllexport) int unhook_event_listener(int hook_type, void *cb) {
    (void)hook_type; (void)cb;
    return 1;
}

__declspec(dllexport) void remove_event_listener(void *cb) { (void)cb; }

__declspec(dllexport) int netnode_check(void *node, const char *name, size_t namlen, int create) {
    unsigned long long id = (unsigned long long)(uintptr_t)node;
    (void)name; (void)namlen;
    if (shim_netnode_exists(id)) return 1;
    if (create) { shim_netnode_register(id); return 1; }
    return 0;
}

__declspec(dllexport) void mark_builtin_widgets(unsigned __int128 mask, int dirty) {
    (void)mask; (void)dirty; /* headless: no widgets to redraw */
}

__declspec(dllexport) void interr(int code) {
    msg("INTERNAL ERROR: interr(%d)\n", code);
    abort();
}

__declspec(dllexport) long long str2reg(const char *regname) {
    (void)regname;
    return -1; /* no processor module in the shim to resolve names */
}

static int shim_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

__declspec(dllexport) const char *stristr(const char *s1, const char *s2) {
    const char *p, *a, *b;
    if (!s1 || !s2) return NULL;
    if (!*s2) return s1;
    for (p = s1; *p; p++) {
        a = p; b = s2;
        while (*a && *b &&
               shim_tolower((unsigned char)*a) == shim_tolower((unsigned char)*b)) {
            a++; b++;
        }
        if (!*b) return p;
    }
    return NULL;
}

/* ieee_realcvt: fpvalue_t is 16 bytes holding an IEEE754 double in
 * little-endian words. swt low 3 bits select the size (0=2B half,
 * 1=4B float, 3=8B double, 4=10B/5=12B long double), bit 3 (8)
 * selects store, 0x80 (FPVAL_FORCE_LE) forces little-endian. */
static unsigned long long shim_rd_raw(const unsigned char *p, int n, int le) {
    unsigned long long v = 0;
    int i;
    if (le) { for (i = n - 1; i >= 0; i--) v = (v << 8) | p[i]; }
    else { for (i = 0; i < n; i++) v = (v << 8) | p[i]; }
    return v;
}

static void shim_wr_raw(unsigned char *p, unsigned long long v, int n, int le) {
    int i;
    if (le) { for (i = 0; i < n; i++) { p[i] = (unsigned char)v; v >>= 8; } }
    else { for (i = n - 1; i >= 0; i--) { p[i] = (unsigned char)v; v >>= 8; } }
}

static unsigned long long shim_rd_le(const unsigned char *p, int n) {
    return shim_rd_raw(p, n, 1);
}

static void shim_wr_le(unsigned char *p, unsigned long long v, int n) {
    shim_wr_raw(p, v, n, 1);
}

static unsigned long long shim_half_to_double_bits(unsigned short h) {
    unsigned long long sign = (unsigned long long)(h >> 15) << 63;
    int exp = (h >> 10) & 0x1f;
    unsigned int frac = h & 0x3ff;
    if (exp == 31)
        return sign | 0x7ff0000000000000ULL | (frac ? (1ULL << 51) : 0);
    if (exp == 0) {
        int e;
        if (!frac) return sign;
        e = -14;
        while ((frac & 0x400) == 0) { frac <<= 1; e--; }
        return sign | ((unsigned long long)(e + 1023) << 52) |
               ((unsigned long long)(frac & 0x3ff) << 42);
    }
    return sign | ((unsigned long long)(exp - 15 + 1023) << 52) |
           ((unsigned long long)frac << 42);
}

static unsigned long long shim_f32_to_double_bits(unsigned int x) {
    unsigned long long sign = (unsigned long long)(x >> 31) << 63;
    int exp = (int)((x >> 23) & 0xff);
    unsigned int frac = x & 0x7fffff;
    if (exp == 255)
        return sign | 0x7ff0000000000000ULL | ((unsigned long long)frac << 29);
    if (exp == 0) {
        int e;
        if (!frac) return sign;
        e = -126;
        while ((frac & 0x800000) == 0) { frac <<= 1; e--; }
        return sign | ((unsigned long long)(e + 1023) << 52) |
               ((unsigned long long)(frac & 0x7fffff) << 29);
    }
    return sign | ((unsigned long long)(exp - 127 + 1023) << 52) |
           ((unsigned long long)frac << 29);
}

static unsigned short shim_f32_to_f16(float f) {
    union { float f; unsigned int u; } cv;
    unsigned int bits, sign, frac;
    int exp;
    cv.f = f;
    bits = cv.u;
    sign = (bits >> 16) & 0x8000u;
    exp = (int)((bits >> 23) & 0xff) - 112;
    frac = bits & 0x7fffff;
    if (exp >= 31) return (unsigned short)(sign | 0x7c00u | (frac ? 0x200u : 0u));
    if (exp <= 0) {
        unsigned int m;
        if (exp < -10) return (unsigned short)sign;
        m = (frac | 0x800000u) >> (14 - exp);
        return (unsigned short)(sign | m);
    }
    {
        unsigned int m = frac >> 13;
        unsigned int rem = frac & 0x1fff;
        if (rem > 0x1000 || (rem == 0x1000 && (m & 1))) m++;
        if (m == 0x400) { m = 0; exp++; if (exp >= 31) return (unsigned short)(sign | 0x7c00u); }
        return (unsigned short)(sign | ((unsigned int)exp << 10) | m);
    }
}

static unsigned long long shim_fp80_to_double_bits(const unsigned char *p) {
    unsigned long long mant = shim_rd_le(p, 8);
    unsigned int se = (unsigned int)shim_rd_le(p + 8, 2);
    unsigned long long sign = (unsigned long long)(se >> 15) << 63;
    int exp = (int)(se & 0x7fff);
    if (exp == 0x7fff)
        return sign | 0x7ff0000000000000ULL |
               (mant != 0x8000000000000000ULL ? (1ULL << 51) : 0);
    if (exp == 0) return sign; /* zero/subnormal: below double range */
    {
        int e64 = exp - 16383 + 1023;
        unsigned long long frac;
        if (e64 >= 0x7ff) return sign | 0x7ff0000000000000ULL;
        if (e64 <= 0) return sign;
        frac = (mant & 0x7fffffffffffffffULL) >> 11;
        return sign | ((unsigned long long)e64 << 52) | frac;
    }
}

static void shim_double_to_fp80(unsigned long long bits, unsigned char *p, int *range) {
    unsigned long long sign = (bits >> 63) & 1;
    int exp = (int)((bits >> 52) & 0x7ff);
    unsigned long long frac = bits & 0xfffffffffffffULL;
    unsigned long long mant;
    unsigned int se;
    *range = 0;
    if (exp == 0x7ff) {
        mant = frac ? 0xc000000000000000ULL : 0x8000000000000000ULL;
        se = (unsigned int)((sign << 15) | 0x7fff);
    } else if (exp == 0) {
        mant = 0; se = (unsigned int)(sign << 15);
        if (frac) *range = 1; /* double subnormal stored as zero */
    } else {
        mant = 0x8000000000000000ULL | (frac << 11);
        se = (unsigned int)((sign << 15) | (unsigned int)(exp - 1023 + 16383));
    }
    shim_wr_le(p, mant, 8);
    shim_wr_le(p + 8, se, 2);
}

__declspec(dllexport) int ieee_realcvt(void *m, void *out, unsigned short swt) {
    int store = (swt & 8) != 0;
    int code = swt & 7;
    int le = (swt & 0x80) != 0 || !db_isbe;
    int nbytes;
    union { double d; unsigned long long u; } cv;
    if (!m || !out) return -3;
    switch (code) {
    case 0: nbytes = 2; break;
    case 1: nbytes = 4; break;
    case 3: nbytes = 8; break;
    case 4: nbytes = 10; break;
    case 5: nbytes = 12; break;
    default: return -1;
    }
    (void)nbytes;
    if (!store) {
        unsigned long long bits;
        const unsigned char *p = (const unsigned char *)m;
        switch (code) {
        case 0:
            bits = shim_half_to_double_bits((unsigned short)shim_rd_raw(p, 2, le));
            break;
        case 1:
            bits = shim_f32_to_double_bits((unsigned int)shim_rd_raw(p, 4, le));
            break;
        case 3:
            bits = shim_rd_raw(p, 8, le);
            break;
        default: {
            unsigned char tmp[10];
            int i;
            if (le) { memcpy(tmp, p, 10); }
            else { for (i = 0; i < 10; i++) tmp[i] = p[9 - i]; }
            bits = shim_fp80_to_double_bits(tmp);
            break;
        }
        }
        shim_wr_le((unsigned char *)out, bits, 8);
        return 1;
    }
    {
        unsigned long long bits = shim_rd_le((const unsigned char *)out, 8);
        int range = 0;
        unsigned char *p = (unsigned char *)m;
        cv.u = bits;
        switch (code) {
        case 0: {
            union { float f; unsigned int u; } cf;
            unsigned short h;
            cf.f = (float)cv.d;
            h = shim_f32_to_f16(cf.f);
            if ((h & 0x7c00) == 0x7c00 && (h & 0x3ff) == 0 &&
                ((bits >> 52) & 0x7ff) != 0x7ff)
                range = 1;
            shim_wr_raw(p, h, 2, le);
            break;
        }
        case 1: {
            union { float f; unsigned int u; } cf;
            cf.f = (float)cv.d;
            if (((cf.u >> 23) & 0xff) == 0xff && ((bits >> 52) & 0x7ff) != 0x7ff)
                range = 1;
            shim_wr_raw(p, cf.u, 4, le);
            break;
        }
        case 3:
            shim_wr_raw(p, bits, 8, le);
            break;
        default: {
            unsigned char tmp[10];
            int i;
            shim_double_to_fp80(bits, tmp, &range);
            if (le) {
                memcpy(p, tmp, 10);
                if (code == 5) memset(p + 10, 0, 2);
            } else {
                if (code == 5) memset(p, 0, 2);
                for (i = 0; i < 10; i++) p[(code == 5 ? 2 : 0) + i] = tmp[9 - i];
            }
            break;
        }
        }
        return range ? -2 : 1;
    }
}
__declspec(dllexport) int is_unknown(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("is_unknown", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_head(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("is_head", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_tail(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("is_tail", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_align(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("is_align", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_any_name(shim_ea_t ea) {
    long long dec = 0;
    const char *str = NULL;
    if (shim_generic("has_any_name", (unsigned long long)(ea), (unsigned long long)(0), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int has_user_name(shim_ea_t ea) {
    long long dec = 0;
    const char *str = NULL;
    if (shim_generic("has_user_name", (unsigned long long)(ea), (unsigned long long)(0), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int has_cmt(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("has_cmt", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_xref(shim_ea_t ea) {
    long long dec = 0;
    if (shim_generic("has_xref", (unsigned long long)(ea), (unsigned long long)(0), &dec, NULL)) return (int)dec;
    return 0;
}
/* End of the item containing ea: its head (same host head-table
 * walk as get_item_head below) plus the forwarded item size. */
__declspec(dllexport) shim_ea_t get_item_end(shim_ea_t ea) {
    shim_ea_t head = ea;
    unsigned long long prev = head_roundtrip("prev_head", ea);
    if (prev != BADADDR_VALUE) {
        unsigned long long nxt = head_roundtrip("next_head", prev);
        head = (shim_ea_t)(nxt == (unsigned long long)ea ? (unsigned long long)ea : prev);
    }
    return (shim_ea_t)((unsigned long long)head + (unsigned long long)get_item_size(head));
}
/* Head of the item containing ea, via the host head table:
 * prev_head(ea) is the last head strictly before ea; if there is
 * none, ea itself is the answer (first head, or unknown host - the
 * documented fallback). Otherwise next_head(prev) == ea iff ea is
 * itself a head; else the item head is prev. */
__declspec(dllexport) shim_ea_t get_item_head(shim_ea_t ea) {
    unsigned long long prev = head_roundtrip("prev_head", ea);
    unsigned long long next;
    if (prev == BADADDR_VALUE) return ea;
    next = head_roundtrip("next_head", prev);
    return next == ea ? ea : prev;
}
/* Next/prev item address: the next/prev head strictly greater/less
 * than ea in the host head table (same head_roundtrip walk as
 * get_item_head/get_item_end above; there is no shim-local heads
 * table, heads live host-side). Exact-head input yields the
 * following head, mid-item input the next head after ea (prev: its
 * own head); BADADDR when there is none. Limitation: the shim has
 * no per-byte flag table, so tail bytes of a multi-byte item are
 * skipped (stock IDA next_addr walks flagged bytes incl. tails). */
__declspec(dllexport) shim_ea_t next_addr(shim_ea_t ea) {
    if (ea == BADADDR_VALUE) return BADADDR_VALUE;
    return (shim_ea_t)head_roundtrip("next_head", ea);
}
__declspec(dllexport) shim_ea_t prev_addr(shim_ea_t ea) {
    if (ea == 0 || ea == BADADDR_VALUE) return BADADDR_VALUE;
    return (shim_ea_t)head_roundtrip("prev_head", ea);
}
/* create_* item creation has no host verb: forward `api
 * patch_bytes <ea_hex> <zeros>` for the item's byte size and return
 * its ok as 1/0. The host patches zero bytes; no IDB item type is
 * created. len is an item count for create_word/dword/qword (total
 * len*width bytes) and a byte length for create_byte/create_data/
 * create_strlit/create_struct/create_align; flags/tid/strtype/
 * alignment are ignored locally. A zero total size returns 0. */
static int shim_forward_zero_bytes(unsigned long long ea, size_t size) {
    unsigned char *zeros;
    int ok;
    if (size == 0) return 0;
    zeros = (unsigned char *)calloc(size, 1);
    if (!zeros) return 0;
    ok = shim_forward_patch_bytes(ea, zeros, size);
    free(zeros);
    return ok;
}

static int shim_create_sized(unsigned long long ea, size_t count, size_t width) {
    if (count == 0 || width == 0 || count > (size_t)-1 / width) return 0;
    return shim_forward_zero_bytes(ea, count * width);
}

__declspec(dllexport) int create_insn(shim_ea_t ea) { return shim_forward_zero_bytes(ea, (size_t)get_item_size(ea)); }
/* del_items(ea,flags,n): forward `api del_items <ea_hex> <flags_dec>`.
 * The host removes the session heads of the item containing ea
 * (range [item_head, item_end)) and replies `ok 1`/`ok 0`. n is
 * ignored on the wire (single-item deletion); flags are forwarded
 * verbatim and not interpreted locally. Returns 1 on a host `ok`
 * reply other than `ok 0`, else 0. */
__declspec(dllexport) int del_items(shim_ea_t ea, int flags, size_t n) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    const char *payload;
    (void)n;
    snprintf(request, sizeof(request), "api del_items %llx %d", (unsigned long long)ea, flags);
    if (!api_roundtrip(request, reply) || !reply_is_ok(reply)) return 0;
    payload = reply_payload(reply);
    while (*payload == ' ' || *payload == '\t') payload++;
    return strcmp(payload, "0") == 0 ? 0 : 1;
}
__declspec(dllexport) int create_data(shim_ea_t ea, int flags, size_t size, int tid) { (void)flags; (void)tid; return shim_forward_zero_bytes(ea, size); }
__declspec(dllexport) int create_byte(shim_ea_t ea, size_t len) { return shim_create_sized(ea, len, 1); }
__declspec(dllexport) int create_word(shim_ea_t ea, size_t len) { return shim_create_sized(ea, len, 2); }
__declspec(dllexport) int create_dword(shim_ea_t ea, size_t len) { return shim_create_sized(ea, len, 4); }
__declspec(dllexport) int create_qword(shim_ea_t ea, size_t len) { return shim_create_sized(ea, len, 8); }
__declspec(dllexport) int create_strlit(shim_ea_t ea, size_t len, int strtype) { (void)strtype; return shim_forward_zero_bytes(ea, len); }
__declspec(dllexport) int create_struct(shim_ea_t ea, size_t size, int tid) { (void)tid; return shim_forward_zero_bytes(ea, size); }
__declspec(dllexport) int create_align(shim_ea_t ea, size_t len, int alignment) { (void)alignment; return shim_forward_zero_bytes(ea, len); }
__declspec(dllexport) int get_item_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_item_flag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_item_refinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_item_refinfo", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
/* set_name/set_cmt/set_func_name implemented above (host-forwarded). */
__declspec(dllexport) int force_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("force_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_global_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_global_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_cmt_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cmt_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = func_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("set_func_cmt", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_func_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = func_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("del_func_cmt", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_name_value(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_name_value", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
/* Buffer-style aliases of get_name (shim sample-plugin convention);
 * ptr_readable guards a guessed/wrong-order buffer pointer. */
__declspec(dllexport) int get_ea_name(char *buf, size_t bufsize, shim_ea_t ea) {
    if (!buf || bufsize == 0 || !ptr_readable(buf, bufsize)) return 0;
    return get_name(buf, bufsize, ea);
}
__declspec(dllexport) int get_global_name(char *buf, size_t bufsize, shim_ea_t ea) {
    if (!buf || bufsize == 0 || !ptr_readable(buf, bufsize)) return 0;
    return get_name(buf, bufsize, ea);
}
__declspec(dllexport) int get_name_base_ea(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_name_base_ea", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
/* Sample-convention next/prev named ea over the seeded syms[]
 * table (the generic verb only ever replied dec=0 here). The
 * ea travels in the pointer return register, as before. */
__declspec(dllexport) void * get_next_name_ea(shim_ea_t ea) {
    unsigned long long best = BADADDR_VALUE;
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].addr > (unsigned long long)ea &&
            (best == BADADDR_VALUE || syms[i].addr < best))
            best = syms[i].addr;
    }
    return best == BADADDR_VALUE ? NULL : (void *)(uintptr_t)best;
}
__declspec(dllexport) void * get_prev_name_ea(shim_ea_t ea) {
    unsigned long long best = 0;
    int found = 0;
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].addr < (unsigned long long)ea && (!found || syms[i].addr > best)) {
            best = syms[i].addr;
            found = 1;
        }
    }
    return found ? (void *)(uintptr_t)best : NULL;
}
__declspec(dllexport) int get_name_color(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_name_color", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int set_name_color(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_name_color", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}

/* name.hpp */
__declspec(dllexport) size_t get_nlist_size(void) { return nsyms; }
__declspec(dllexport) shim_ea_t get_nlist_ea(size_t idx) { return idx < nsyms ? syms[idx].addr : BADADDR_VALUE; }
__declspec(dllexport) const char *get_nlist_name(size_t idx) { return idx < nsyms ? syms[idx].name : ""; }
__declspec(dllexport) int get_nlist_idx(shim_ea_t ea) {
    for (size_t i = 0; i < nsyms; i++) { if (syms[i].addr == ea) return (int)i; }
    return -1;
}
__declspec(dllexport) int is_public_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_public_name", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_public(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_public", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_non_public(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_non_public", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_weak(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_weak", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_non_weak(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_non_weak", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int hide_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("hide_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int show_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("show_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_debug_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_debug_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) shim_ea_t get_debug_name_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_debug_name_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_name_ea_simple(const char *name) {
    if (!name) return BADADDR_VALUE;
    for (size_t i = 0; i < nsyms; i++) { if (strcmp(syms[i].name, name) == 0) return syms[i].addr; }
    return BADADDR_VALUE;
}
/* Real IDA signature: name -> ea by exact match in the seeded sym
 * table (from ignored). The reverse ea -> name copied-length lookup
 * is get_name()/decompilationcraft_get_name() above; there is no
 * separate buffer-style get_name_ea in IDA. */
__declspec(dllexport) shim_ea_t get_name_ea(shim_ea_t from, const char *name) {
    (void)from;
    return get_name_ea_simple(name);
}

/* funcs.hpp */
__declspec(dllexport) int add_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_start(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_start", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_end", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reanalyze_function(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("reanalyze_function", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
/* func_t* getters (funcs.hpp, deprecated in favour of the *_ea
 * forms): delegate to the seeded ea helpers + get_func(), which
 * fills the fake_func struct. The generic verb returned the
 * function's start ea as a pointer value, which no caller can
 * dereference. Chunks double as whole functions here (see
 * get_fchunk_start). */
__declspec(dllexport) void * get_func_chunk(shim_ea_t ea) {
    return get_func(ea);
}
__declspec(dllexport) void * get_next_func(shim_ea_t ea) {
    shim_ea_t next = get_next_func_ea(ea);
    return next == BADADDR_VALUE ? NULL : get_func(next);
}
__declspec(dllexport) void * get_prev_func(shim_ea_t ea) {
    shim_ea_t prev = get_prev_func_ea(ea);
    return prev == BADADDR_VALUE ? NULL : get_func(prev);
}
__declspec(dllexport) void * getn_func(size_t n) {
    return n < nfuncs ? get_func((shim_ea_t)funcs[n].start) : NULL;
}
__declspec(dllexport) int get_func_qty(void) {
    return (int)nfuncs;
}
__declspec(dllexport) int get_func_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
/* get_func_cmt: seeded/forwarded impl in the CORE block below. */
__declspec(dllexport) int func_contains(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_contains", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_func_entry(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_func_entry", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_func_tail(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_func_tail", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_ranges(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_ranges", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_bitmap(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_bitmap", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_thunk_func_target(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_thunk_func_target", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fchunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fchunk", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fchunk_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fchunk_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fchunk_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_fchunk_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fchunk_referer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fchunk_referer", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_func_tail(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_func_tail", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int remove_func_tail(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_func_tail", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tail_owner(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tail_owner", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_tail_iterator_set(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_tail_iterator_set", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_parent_iterator_set(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_parent_iterator_set", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_does_return(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_does_return", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_noret_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_noret_insn", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int read_regargs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("read_regargs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_regarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_regarg", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plan_to_apply_idasgn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("plan_to_apply_idasgn", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_idasgn_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_idasgn_to", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_name_by_frame(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_func_name_by_frame", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_func_name_if_jumpfunc(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_func_name_if_jumpfunc", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}

/* segment.hpp */
/* segment_t* getters (segment.hpp, deprecated in favour of the
 * *_ea forms): delegate to the seeded ea helpers + getseg(),
 * which fills the fake_seg struct. Selectors are not seeded, so
 * get_segm_by_sel matches sel as the segment index. */
__declspec(dllexport) int get_segm_qty(void) {
    return (int)nsegs;
}
__declspec(dllexport) void * getnseg(int n) {
    return n >= 0 && (size_t)n < nsegs ? getseg((shim_ea_t)segs[n].start) : NULL;
}
__declspec(dllexport) void * get_segm_by_sel(shim_ea_t sel) {
    return sel < (shim_ea_t)nsegs ? getseg((shim_ea_t)segs[sel].start) : NULL;
}
__declspec(dllexport) void *get_segm_by_name(const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < nsegs; i++) {
        if (strcmp(segs[i].name, name) == 0) {
            memset(&fake_seg, 0, sizeof(fake_seg));
            fake_seg.start_ea = segs[i].start;
            fake_seg.end_ea = segs[i].end;
            fake_seg.perm = segs[i].perm;
            return &fake_seg;
        }
    }
    return NULL;
}
__declspec(dllexport) void * get_next_seg(shim_ea_t ea) {
    shim_ea_t next = get_next_segment_ea(ea);
    return next == BADADDR_VALUE ? NULL : getseg(next);
}
__declspec(dllexport) void * get_prev_seg(shim_ea_t ea) {
    shim_ea_t prev = get_prev_segment_ea(ea);
    return prev == BADADDR_VALUE ? NULL : getseg(prev);
}
__declspec(dllexport) void * get_first_seg(void) {
    shim_ea_t first = get_first_segment_ea();
    return first == BADADDR_VALUE ? NULL : getseg(first);
}
__declspec(dllexport) void * get_last_seg(void) {
    shim_ea_t last = get_last_segment_ea();
    return last == BADADDR_VALUE ? NULL : getseg(last);
}
__declspec(dllexport) int add_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_segm_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_segm_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = seg_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("set_segm_name", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_class(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_class", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_addressing(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_addressing", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_base(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_base", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_start(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_start", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_end", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int move_segm_start(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("move_segm_start", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int move_segm_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("move_segm_end", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int move_segm_strerror(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("move_segm_strerror", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int change_segment_status(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("change_segment_status", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int take_memory_snapshot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("take_memory_snapshot", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_miniidb(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_miniidb", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_translations(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_translations", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segm_class(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segm_class", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segm_base(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segm_base", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segm_para(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segm_para", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int segm_addressing(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("segm_addressing", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = seg_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("set_segment_cmt", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segm_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segm_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_defsr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_defsr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_defsr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_defsr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int rebase_program(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("rebase_program", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* nalt.hpp: get_imagebase() == getinf(INF_IMAGEBASE); the shim
 * maps INF_IMAGEBASE to the seeded min_ea (see get_inf_attr). */
__declspec(dllexport) shim_ea_t get_imagebase(void) {
    return (shim_ea_t)db_min_ea;
}

/* ua.hpp / ida_ua.hpp */
__declspec(dllexport) int create_insn_and_xrefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_insn_and_xrefs", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ua_mnem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("ua_mnem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int ua_outop(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ua_outop", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_mnem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("out_mnem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int out_one_operand(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_one_operand", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_imm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_imm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_register(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_register", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_symbol(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_symbol", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_value", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int construct_macro(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("construct_macro", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* decode_insn implemented above (host-forwarded). */
__declspec(dllexport) int decode_prev_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("decode_prev_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int decode_preceding_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("decode_preceding_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int can_decode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("can_decode", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* print_operand implemented above (insn_text operand split). */
__declspec(dllexport) int get_dtype_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_dtype_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* xref.hpp / ida_xref.hpp */
/* success_t: forwards `api mutate` (host records the xref) */
__declspec(dllexport) int add_cref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_cref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int del_cref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_cref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
/* success_t: forwards `api mutate` (host records the xref) */
__declspec(dllexport) int add_dref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_dref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int del_dref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_dref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int xrefblk_t_first_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("xrefblk_t_first_from", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int xrefblk_t_next_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("xrefblk_t_next_from", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int xrefblk_t_first_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("xrefblk_t_first_to", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int xrefblk_t_next_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("xrefblk_t_next_to", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_external_refs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_external_refs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_switch_xrefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_switch_xrefs", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_switch_cases(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_switch_cases", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_switch_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_switch_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_switch_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_switch_info", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_switch_parent(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_switch_parent", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* search.hpp */
/* find_bytes(ea,pat,len): shim spelling for byte-pattern search,
 * forwards `api search_bytes <ea_hex> <hexbytes>` ->
 * `ok <addr_hex|BADADDR>` (BADADDR on no reply/empty pattern).
 * find_binary/search_binary below use the masked verb instead. */
__declspec(dllexport) shim_ea_t find_bytes(shim_ea_t ea, const unsigned char *pat, size_t len) {
    static const char hexd[] = "0123456789abcdef";
    char reply[API_REPLY_BUFSIZE];
    char *request;
    size_t cap, i, used;
    unsigned long long result;
    if (!pat || len == 0) return BADADDR_VALUE;
    cap = 64 + len * 2 + 1;
    request = (char *)malloc(cap);
    if (!request) return BADADDR_VALUE;
    used = (size_t)snprintf(request, cap, "api search_bytes %llx ", (unsigned long long)ea);
    if (used >= cap) { free(request); return BADADDR_VALUE; }
    for (i = 0; i < len; i++) {
        request[used++] = hexd[(pat[i] >> 4) & 0xf];
        request[used++] = hexd[pat[i] & 0xf];
    }
    request[used] = 0;
    if (!api_roundtrip(request, reply)) { free(request); return BADADDR_VALUE; }
    free(request);
    result = parse_ea_payload(reply_payload(reply));
    return result;
}
__declspec(dllexport) shim_ea_t find_unknown(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_unknown", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_defined(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_defined", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_code(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_code", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_data", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_not_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_not_func", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_imm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_imm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_text(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_text", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
/* find_binary/search_binary(start_ea,end_ea,pattern,radix,flags):
 * parse the IDA text pattern shim-side into bytes+mask and forward
 * `api search_bytes_mask <origin_hex> <hex> <maskhex> <start_hex>
 * <end_hex>` -> `ok <addr_hex|BADADDR>` (BADADDR on no reply, an
 * empty/oversized (>4096 bytes) or unparseable pattern, a radix
 * other than 16/2, or a non-readable pattern pointer).
 * Conversion: radix 16 tokens are whitespace-separated; a 2-char
 * token is one byte (hex digit = value nibble, '?' = wildcard
 * nibble: "4?" -> mask 0xf0, "??" -> mask 0x00), a longer token is
 * chunked into 2-char bytes, a lone trailing char is a low-nibble
 * byte ("?" alone is a whole-byte wildcard). Radix 2 tokens are
 * 0/1/? bit strings chunked in 8s and MSB-aligned ("1011????" ->
 * value 0xb0, mask 0xf0; a short final chunk is MSB-aligned).
 * Direction: SEARCH_UP (flags&2) searches backward from start_ea;
 * the wire start/end order encodes it (forward: start=start_ea,
 * end=end_ea; up: start=start_ea, end=end_ea with start>end), and
 * the origin (first candidate) is start_ea in both cases. A
 * BADADDR end_ea means unbounded in the forward direction. Other
 * flags (SEARCH_NEXT etc.) are ignored: the caller passes the next
 * start_ea explicitly. */
static unsigned long long shim_search_binary(unsigned long long start_ea,
                                             unsigned long long end_ea,
                                             const char *pattern, int radix,
                                             int flags) {
    static const char hexd[] = "0123456789abcdef";
    const size_t pattern_max = 4096;
    unsigned char *pat = NULL, *mask = NULL;
    char *request = NULL;
    char reply[API_REPLY_BUFSIZE];
    size_t count = 0, cap, used, i;
    unsigned long long origin, wire_start, wire_end, result;
    const char *p;
    int up;
    if (!pattern || !ptr_readable(pattern, 1)) return BADADDR_VALUE;
    if (radix != 16 && radix != 2) return BADADDR_VALUE;
    up = (flags & 2) != 0; /* SEARCH_UP */
    if (up && (end_ea == BADADDR_VALUE || start_ea == BADADDR_VALUE))
        return BADADDR_VALUE;
    pat = (unsigned char *)malloc(pattern_max);
    mask = (unsigned char *)malloc(pattern_max);
    if (!pat || !mask) goto fail;
    p = pattern;
    while (*p) {
        const char *tok;
        size_t toklen, j;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        toklen = (size_t)(p - tok);
        j = 0;
        while (j < toklen) {
            unsigned char byte = 0, m = 0;
            size_t chunk, k;
            if (radix == 16) {
                chunk = toklen - j >= 2 ? 2 : 1;
                for (k = 0; k < chunk; k++) {
                    char c = tok[j + k];
                    int shift = chunk == 2 ? 4 * (int)(1 - k) : 0;
                    int hv;
                    if (c == '?') continue;
                    hv = hex_value(c);
                    if (hv < 0) goto fail;
                    byte = (unsigned char)(byte | (unsigned char)(hv << shift));
                    m = (unsigned char)(m | (unsigned char)(0xf << shift));
                }
            } else {
                chunk = toklen - j >= 8 ? 8 : toklen - j;
                for (k = 0; k < chunk; k++) {
                    char c = tok[j + k];
                    int bit = 7 - (int)k;
                    if (c == '?') continue;
                    if (c != '0' && c != '1') goto fail;
                    if (c == '1') byte = (unsigned char)(byte | (unsigned char)(1 << bit));
                    m = (unsigned char)(m | (unsigned char)(1 << bit));
                }
            }
            if (count >= pattern_max) goto fail;
            pat[count] = byte;
            mask[count] = m;
            count++;
            j += chunk;
        }
    }
    if (count == 0) goto fail;
    origin = start_ea;
    wire_start = start_ea;
    wire_end = end_ea;
    if (up && start_ea < end_ea) {
        /* SEARCH_UP with (low,high) argument order: search down
         * from the high end. */
        origin = end_ea;
        wire_start = end_ea;
        wire_end = start_ea;
    }
    cap = 96 + count * 4 + 1;
    request = (char *)malloc(cap);
    if (!request) goto fail;
    used = (size_t)snprintf(request, cap, "api search_bytes_mask %llx ", origin);
    if (used >= cap) goto fail;
    for (i = 0; i < count; i++) {
        request[used++] = hexd[(pat[i] >> 4) & 0xf];
        request[used++] = hexd[pat[i] & 0xf];
    }
    request[used++] = ' ';
    for (i = 0; i < count; i++) {
        request[used++] = hexd[(mask[i] >> 4) & 0xf];
        request[used++] = hexd[mask[i] & 0xf];
    }
    used += (size_t)snprintf(request + used, cap - used, " %llx %llx",
                             wire_start, wire_end);
    if (used >= cap) goto fail;
    request[cap - 1] = 0;
    if (!api_roundtrip(request, reply)) {
        free(pat);
        free(mask);
        free(request);
        return BADADDR_VALUE;
    }
    result = parse_ea_payload(reply_payload(reply));
    free(pat);
    free(mask);
    free(request);
    return result;
fail:
    free(pat);
    free(mask);
    free(request);
    return BADADDR_VALUE;
}

__declspec(dllexport) shim_ea_t find_binary(shim_ea_t start_ea, shim_ea_t end_ea, const char *pattern, int radix, int flags) {
    return shim_search_binary(start_ea, end_ea, pattern, radix, flags);
}
__declspec(dllexport) shim_ea_t search_binary(shim_ea_t start_ea, shim_ea_t end_ea, const char *pattern, int radix, int flags) {
    return shim_search_binary(start_ea, end_ea, pattern, radix, flags);
}
__declspec(dllexport) shim_ea_t find_reg_access(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_reg_access", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_suspop(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_suspop", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_error(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_error", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_notype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_notype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t bin_search(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("bin_search", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}

/* lines.hpp */
__declspec(dllexport) int generate_disasm_line(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("generate_disasm_line", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
/* lines.hpp color tags: COLOR_ON(1)/COLOR_OFF(2) are followed by one
 * color-code byte (COLOR_ADDR 0x28 also carries 2*sizeof(ea_t) hex
 * digits), COLOR_INV(4) stands alone, COLOR_ESC(3) quotes the next
 * byte as visible text. Returns the pointer past one tag at p, or p
 * itself when *p is not a tag (p[0] must be readable, NUL stops). */
static const char *shim_tag_skip_one(const char *p) {
    unsigned char c = (unsigned char)*p;
    if (c == 1 || c == 2) {
        if (!p[1]) return p + 1;
        if (c == 1 && (unsigned char)p[1] == 0x28) {
            const char *q = p + 2;
            size_t i;
            for (i = 0; i < 2 * sizeof(shim_ea_t) && q[i]; i++) {}
            return q + i;
        }
        return p + 2;
    }
    if (c == 4) return p + 1;
    return p;
}
static int shim_tag_is_tag(const char *p) {
    unsigned char c = (unsigned char)*p;
    return c == 1 || c == 2 || c == 4;
}
__declspec(dllexport) int tag_remove(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    /* Real lines.hpp:408 signature tag_remove(qstring*, const char *,
     * int): a1/a2 arrive as ea-sized pointer values. Strip IDA tags
     * (shim_tag_skip_one) and assign the qstring in the
     * {ptr,n,alloc} layout (n/alloc count the NUL); the generic
     * forward below cannot fill a caller qstring, so it stays only
     * as the fallback for unreadable arguments. */
    if (a1 && a2 && ptr_readable((const void *)(uintptr_t)a1, sizeof(shim_qstr_t)) &&
        ptr_readable((const void *)(uintptr_t)a2, 1)) {
        const char *p = (const char *)(uintptr_t)a2;
        shim_qstr_t *qs = (shim_qstr_t *)(uintptr_t)a1;
        char *out = (char *)malloc(strlen(p) + 1);
        size_t n = 0;
        (void)a3;
        if (out) {
            while (*p) {
                if ((unsigned char)*p == 3 && p[1]) { out[n++] = p[1]; p += 2; continue; }
                if (shim_tag_is_tag(p)) { p = shim_tag_skip_one(p); continue; }
                out[n++] = *p++;
            }
            out[n] = 0;
            qs->ptr = out;
            qs->n = n + 1;
            qs->alloc = qs->n;
            return (int)n;
        }
    }
    if (shim_generic("tag_remove", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* lines.hpp:399 tag_strlen: visible length of a tagged line, -1 on
 * error (NULL/unreadable). Local string walk (see shim_tag_skip_one);
 * the host generic verb cannot see the caller's buffer. */
__declspec(dllexport) long long tag_strlen(const char *line) {
    const char *p = line;
    long long n = 0;
    if (!p || !ptr_readable(p, 1)) return -1;
    while (*p) {
        if ((unsigned char)*p == 3 && p[1]) { n++; p += 2; continue; }
        if (shim_tag_is_tag(p)) { p = shim_tag_skip_one(p); continue; }
        n++;
        p++;
    }
    return n;
}
/* lines.hpp:379 tag_skipcodes: pointer past all leading color codes. */
__declspec(dllexport) const char *tag_skipcodes(const char *line) {
    const char *p = line;
    if (!p || !ptr_readable(p, 1)) return p;
    while (*p && shim_tag_is_tag(p)) p = shim_tag_skip_one(p);
    return p;
}
/* lines.hpp:372 tag_advance: cnt visible positions right (tags are
 * free); stops at the terminating NUL. */
__declspec(dllexport) const char *tag_advance(const char *line, int cnt) {
    const char *p = line;
    if (!p || !ptr_readable(p, 1) || cnt <= 0) return p;
    while (*p && cnt > 0) {
        if ((unsigned char)*p == 3 && p[1]) { p += 2; cnt--; continue; }
        if (shim_tag_is_tag(p)) { p = shim_tag_skip_one(p); continue; }
        p++;
        cnt--;
    }
    return p;
}
__declspec(dllexport) int get_color_tag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_color_tag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_addr_tag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_addr_tag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gl_comm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("gl_comm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gl_xrefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("gl_xrefs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_sourcefile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_sourcefile", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_source_linnum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_source_linnum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_sourcefile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_sourcefile", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_sourcefile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_sourcefile", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_source_linnum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_source_linnum", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int install_user_defined_prefix(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("install_user_defined_prefix", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}

/* kernwin.hpp */
__declspec(dllexport) shim_ea_t get_screen_ea(void) { return cursor_ea; }
__declspec(dllexport) void * get_current_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_current_viewer", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
/* jumpto(ea,seg): forward `api jumpto <ea_hex>`; seg (the optional
 * IDA segment_t*) is ignored, as is its absence for 1-arg callers.
 * Returns 1 on an `ok` reply, else 0. */
__declspec(dllexport) int jumpto(shim_ea_t ea, void *seg) {
    char request[128];
    char reply[API_REPLY_BUFSIZE];
    (void)seg;
    snprintf(request, sizeof(request), "api jumpto %llx", (unsigned long long)ea);
    if (!api_roundtrip(request, reply)) return 0;
    return reply_is_ok(reply) ? 1 : 0;
}
__declspec(dllexport) int umsg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("umsg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_long(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_long", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_addr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_seg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_buttons(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_buttons", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_func", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_chooser(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_chooser", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_chooser(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_chooser", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_chooser_obj(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_chooser_obj", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_choose(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_choose", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_refresh(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_refresh", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_close(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_close", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_url(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_url", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* Real IDA exports callui as DATA, a function-pointer variable
 * (kernwin.hpp: ida_export_data (idaapi*callui)(what,...), dllimport
 * on Windows), not a function: SDK inlines such as msg() load
 * __imp_callui and call through the variable, so a function export
 * makes them call through this function's machine-code bytes.
 * Export the variable, as IDA does. ui_msg(23) args are
 * (format, va_list) per vmsg()/msg(); ui_broadcast(7) with
 * HEXRAYS_API_MAGIC must reply (magic >> 32) per
 * init_hexrays_plugin() in hexrays.hpp. ui_screenea(11) writes the
 * seeded cursor_ea through its ea_t* arg (get_screen_ea() inline).
 * Other codes return 0. */
typedef union shim_callui_ret {
    unsigned char cnd;
    char i8;
    int i;
    short i16;
    int32_t i32;
    unsigned char u8;
    unsigned short u16;
    uint32_t u32;
    char *cptr;
    void *vptr;
    intptr_t ssize;
} shim_callui_ret_t;
typedef shim_callui_ret_t (*shim_callui_fn_t)(int what, ...);
#define SHIM_UI_BROADCAST 7
#define SHIM_UI_SCREENEA 11
#define SHIM_UI_MSG 23
#define SHIM_HEXRAYS_API_MAGIC ((int64_t)0x00DEC0DE00000005LL)
static shim_callui_ret_t shim_callui_dispatch(int what, ...) {
    shim_callui_ret_t ret;
    va_list ap;
    memset(&ret, 0, sizeof(ret));
    va_start(ap, what);
    if (what == SHIM_UI_MSG) {
        const char *fmt = va_arg(ap, const char *);
        va_list inner = va_arg(ap, va_list);
        char buf[2048];
        int rc;
        if (!fmt) { va_end(ap); return ret; }
        rc = vsnprintf(buf, sizeof(buf), fmt, inner);
        log_line("log", buf);
        ret.i = rc > 0 ? rc : 0;
    } else if (what == SHIM_UI_BROADCAST) {
        int64_t magic = va_arg(ap, int64_t);
        if (magic == SHIM_HEXRAYS_API_MAGIC) ret.i = (int)(magic >> 32);
    } else if (what == SHIM_UI_SCREENEA) {
        shim_ea_t *out = va_arg(ap, shim_ea_t *);
        shim_ea_t ea = (shim_ea_t)cursor_ea;
        if (out) memcpy(out, &ea, sizeof(ea));
    }
    va_end(ap);
    return ret;
}
__declspec(dllexport) shim_callui_fn_t callui = shim_callui_dispatch;
__declspec(dllexport) int take_database_snapshot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("take_database_snapshot", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int restore_database_snapshot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("restore_database_snapshot", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_current_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_current_widget", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void * get_widget_vdui(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_widget_vdui", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) int get_widget_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_widget_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_widget", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int activate_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("activate_widget", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int display_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("display_widget", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_widget", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_code_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_code_viewer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_empty_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_empty_widget", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_widget_pos(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_widget_pos", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_widget_title(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_widget_title", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_viewer_place_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_viewer_place_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_viewer_user_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_viewer_user_data", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int refresh_idaview_anyway(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("refresh_idaview_anyway", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int refresh_choosers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("refresh_choosers", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int display_copyright_warning(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("display_copyright_warning", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int beep(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("beep", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clear_refresh_request(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("clear_refresh_request", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int execute_ui_requests(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("execute_ui_requests", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_curline(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_curline", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_cursor(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cursor", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_selection(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_selection", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int read_selection(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("read_selection", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* is_idaq(): running under the IDA Qt GUI. This headless shim is
 * not IDAQt, so deterministically 0 (GUI plugins bail out on it,
 * as ugraph/qwindow do); the generic forward answered from a
 * garbage a1 the 0-arg caller never sets. */
__declspec(dllexport) int is_idaq(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return 0;
}
__declspec(dllexport) int str2ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long ea;
    (void)a3;
    (void)a4;
    if (a1 != 0 && ptr_readable((const void *)(uintptr_t)a1, 1)) {
        ea = get_name_ea_simple((const char *)(uintptr_t)a1);
        if (ea != BADADDR_VALUE) return (int)ea;
    }
    if (shim_generic("str2ea", a1, a2, &dec, NULL) && dec != 0) return (int)dec;
    return 0;
}
__declspec(dllexport) int ea2str(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    char *buf = (char *)(uintptr_t)a2;
    long long dec = 0;
    int n;
    (void)a3;
    (void)a4;
    if (buf && ptr_readable(buf, 1)) {
        n = decompilationcraft_get_name(buf, 64, a1);
        if (n > 0) return n;
    }
    if (shim_generic("ea2str", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int register_action(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("register_action", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unregister_action(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("unregister_action", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int attach_action_to_menu(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("attach_action_to_menu", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int attach_action_to_toolbar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("attach_action_to_toolbar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int attach_action_to_popup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("attach_action_to_popup", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int detach_action_from_menu(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_action_from_menu", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int detach_action_from_toolbar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_action_from_toolbar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int detach_action_from_popup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_action_from_popup", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_state(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_state", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_label(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_label", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_icon(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_icon", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_tooltip(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_tooltip", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_shortcut(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_shortcut", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_action_checked(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_action_checked", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int process_ui_action(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("process_ui_action", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_refresh(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_refresh", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int show_wait_box(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("show_wait_box", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int hide_wait_box(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("hide_wait_box", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int replace_wait_box(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("replace_wait_box", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int wasBreak(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("wasBreak", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int user_cancelled(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("user_cancelled", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_ida_state(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_ida_state", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int may_create_stkvars(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("may_create_stkvars", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int may_trace_sp(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("may_trace_sp", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}

/* loader.hpp */
__declspec(dllexport) int gen_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_file", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_binary_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_binary_file", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int file2base(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("file2base", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int base2file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("base2file", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mem2base(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("mem2base", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reload_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reload_file", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_basic_file_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_basic_file_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_file_type_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_file_type_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_fileregion_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fileregion_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fileregion_offset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fileregion_offset", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_path", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_path", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_root_filename(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_root_filename", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_input_file_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_input_file_path", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_plugin_options(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_plugin_options", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int build_snapshot_tree(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("build_snapshot_tree", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int flush_buffers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("flush_buffers", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_trusted_idb(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_trusted_idb", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int save_database(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("save_database", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int extract_module_from_archive(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("extract_module_from_archive", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}

/* idp.hpp:2276-2281 (SDK 9.5): get_ph()->processor_t*, get_ash()->asm_t*,
 * get_eah()->ea_helper_t*, all idaman = EXTERNC (pro.h:301), i.e. plain C
 * names. 9.x plugmod_t's modctx_t ctor binds PH/ASH/EAH references, so a
 * NULL/0 return binds them to null; return static objects instead. The
 * ph/ash buffers are zeroed fakes sized to the larger header variant
 * (processor_t 144B/104B x86, asm_t 416B/212B, idp.hpp CASSERTs); no field
 * in them is meaningful, except processor_t::id: processor_t begins
 * { int32 version; int32 id; uint32 flag; uint32 flag2; ... } (idp.hpp
 * processor_t, no vtable), so id is at offset 4 and is seeded from the
 * host `phid <plfm>` verb before init (PLFM_* ids, idp.hpp:459ff; the
 * zeroed default is PLFM_386). PPC-gated plugins (e.g. GekkoHR's
 * `PH.id != PLFM_PPC` init check) read exactly this field. */
static unsigned char shim_ph_buf[144];
static unsigned char shim_ash_buf[416];
typedef struct {
    int version;
    int id;
    unsigned int flag;
    unsigned int flag2;
} shim_processor_head_t;
_Static_assert(offsetof(shim_processor_head_t, id) == 4, "processor_t::id off");
static void shim_seed_ph_id(int id) {
    ((shim_processor_head_t *)shim_ph_buf)->id = id;
}
__declspec(dllexport) void *get_ph(void) { return shim_ph_buf; }
__declspec(dllexport) int get_idp_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_idp_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) void *get_ash(void) { return shim_ash_buf; }
/* ea_helper_t (ida.hpp:1197-1300): EA64 mask32@0, mask64@8, mask@16,
 * ea_size@24, enabled@28 with pre-setup() defaults mask=mask64,
 * ea_size=8, enabled=true; EA32 mask@0 (=mask32), ea_size@4 (=sizeof(ea_t)).
 * Inline methods (trunc_ea etc.) read these fields, so init them for real. */
typedef struct {
#if SHIM_EA_BITS == 64
    unsigned long long mask32, mask64, mask;
    int ea_size;
    unsigned char enabled, pad_[3];
#else
    shim_ea_t mask;
    int ea_size;
#endif
} shim_ea_helper_t;
#if SHIM_EA_BITS == 64
_Static_assert(sizeof(shim_ea_helper_t) == 32, "ea_helper_t EA64 size");
_Static_assert(offsetof(shim_ea_helper_t, mask) == 16, "ea_helper_t mask off");
_Static_assert(offsetof(shim_ea_helper_t, ea_size) == 24, "ea_helper_t ea_size off");
_Static_assert(offsetof(shim_ea_helper_t, enabled) == 28, "ea_helper_t enabled off");
static shim_ea_helper_t shim_eah = { 0xFFFFFFFFULL, ~0ULL, ~0ULL, 8, 1, {0, 0, 0} };
#else
_Static_assert(sizeof(shim_ea_helper_t) == 8, "ea_helper_t EA32 size");
static shim_ea_helper_t shim_eah = { 0xFFFFFFFFu, 4 };
#endif
__declspec(dllexport) void *get_eah(void) { return &shim_eah; }
__declspec(dllexport) int is_align_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_align_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
/* Next/prev non-tail address (bytes.hpp): in the host head-table
 * model a head is exactly a non-tail address, so this is the
 * next/prev head strictly greater/less than ea (BADADDR at the
 * ends) -- same walk and limitation as next_addr/prev_addr in
 * the unexplored-gap case. GekkoHR imports prev_not_tail. */
__declspec(dllexport) shim_ea_t next_not_tail(shim_ea_t ea) {
    if (ea == BADADDR_VALUE) return BADADDR_VALUE;
    return (shim_ea_t)head_roundtrip("next_head", ea);
}
__declspec(dllexport) shim_ea_t prev_not_tail(shim_ea_t ea) {
    if (ea == 0 || ea == BADADDR_VALUE) return BADADDR_VALUE;
    return (shim_ea_t)head_roundtrip("prev_head", ea);
}
__declspec(dllexport) int set_processor_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_processor_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_target_assembler(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_target_assembler", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_reg_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_reg_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int parse_reg_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("parse_reg_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_idainfo_by_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idainfo_by_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_reg_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_reg_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delay_slot_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("delay_slot_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_call_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_call_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_ret_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_ret_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_indirect_jump_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_indirect_jump_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_basic_block_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_basic_block_end", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_default_dataseg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_default_dataseg", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_default_dataseg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_default_dataseg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_asm_inc_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_asm_inc_file", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_asm_or_lst(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_asm_or_lst", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int assemble(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("assemble", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hexdump_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hexdump_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* typeinf.hpp */
__declspec(dllexport) int get_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_callee_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_callee_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_cdecl(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_cdecl", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int guess_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("guess_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_op_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_op_tinfo", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_op_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_op_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int parse_decl(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("parse_decl", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int parse_decls(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("parse_decls", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int print_tinfo(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_tinfo", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_named_type(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_named_type", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_named_type64(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_named_type64", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int set_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_named_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_named_type64(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_named_type64", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_named_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_numbered_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_numbered_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int alloc_type_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("alloc_type_ordinal", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_ordinal_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ordinal_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ordinal_count(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ordinal_count", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_numbered_type_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_numbered_type_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int import_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("import_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int idc_parse_decl(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("idc_parse_decl", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idati(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idati", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idainfo_by_type_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_idainfo_by_type_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int tinfo_t_get_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_named_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_get_stock(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_stock", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_realtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_realtype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_serialize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    char *dst = (char *)(uintptr_t)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    if (!dst || !ptr_readable(dst, 1)) return 0;
    {
                const char *nm = shim_til_last_name[0] ? shim_til_last_name : "";
                size_t i;
                for (i = 0; i < nsyms && !nm[0]; i++) {
                    if (syms[i].addr == cursor_ea) nm = syms[i].name;
                }
                if (!nm[0]) nm = "void";
        return copy_to_buf(dst, 64, nm);
    }
}
__declspec(dllexport) int tinfo_t_deserialize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("tinfo_t_deserialize", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_create_simple_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_create_simple_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_is_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_func", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_struct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_is_struct", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_is_union(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_union", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_enum", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_ptr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_array(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_array", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_size", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_type_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_type_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_copy(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_copy", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}

/* typeinf.hpp P0 flat ida_export helpers (171-name audit: adding
 * these backs the inline tinfo_t methods of real C++ plugins, which
 * import the flat helpers, not tinfo_t_* method spellings - no new
 * tinfo_t_* bodies are invented here). Generated INT0-default bodies unless noted;
 * dstr_tinfo/tinfo_errstr return "" (plugins may %s-print them). */
__declspec(dllexport) int detach_tinfo_t(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_tinfo_t", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clear_tinfo_t(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("clear_tinfo_t", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int verify_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("verify_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_details(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_details", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_pdata(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_pdata", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_property(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_property", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_property4(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_property4", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tinfo_property(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tinfo_property", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tinfo_property4(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tinfo_property4", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int serialize_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    char *dst = (char *)(uintptr_t)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    if (!dst || !ptr_readable(dst, 1)) return 0;
    {
                const char *nm = shim_til_last_name[0] ? shim_til_last_name : "";
                size_t i;
                for (i = 0; i < nsyms && !nm[0]; i++) {
                    if (syms[i].addr == cursor_ea) nm = syms[i].name;
                }
                if (!nm[0]) nm = "void";
        return copy_to_buf(dst, 64, nm);
    }
}
__declspec(dllexport) int deserialize_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("deserialize_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_tinfo_udt_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_tinfo_udt_member", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* No type library in the shim: reports the seeded name at the
 * cursor, else the last til name created in the shim registry. */
__declspec(dllexport) const char *dstr_tinfo(void) {
    static char buf[128];
    const char *nm = "";
    size_t i;
    for (i = 0; i < nsyms; i++) {
        if (syms[i].addr == cursor_ea) nm = syms[i].name;
    }
    if (!nm[0]) nm = shim_til_last_name;
    (void)copy_to_buf(buf, sizeof(buf), nm);
    return buf;
}
__declspec(dllexport) int visit_subtypes(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("visit_subtypes", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int compare_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("compare_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lexcompare_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lexcompare_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_stock_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_stock_tinfo", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_attr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_attr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tinfo_attr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tinfo_attr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_tinfo_attr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_tinfo_attr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_attrs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_attrs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tinfo_attrs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tinfo_attrs", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int score_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("score_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int save_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("save_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_tinfo_covered(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_tinfo_covered", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int name_requires_qualifier(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("name_requires_qualifier", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_get_innermost_udm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_get_innermost_udm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_udm_by_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_udm_by_tid", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_edm_by_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_edm_by_tid", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_type_by_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_type_by_tid", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_tid", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_by_edm_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_tinfo_by_edm_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_frame_var(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_var", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_get_func_frame(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_get_func_frame", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_get_func_frame_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_get_func_frame_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t__build_anon_type_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t__build_anon_type_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t__create_tuple(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t__create_tuple", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* print_type(buf,bufsize,ea): NOT real type printing. Copies the
 * seeded name at ea (the class/function name the host seeded, as-is,
 * no demangling) to buf and returns the copied length, or 0 with
 * buf="" when ea has no seeded name. */
__declspec(dllexport) int print_type(char *buf, size_t bufsize, shim_ea_t ea) {
    if (!buf || bufsize == 0 || !ptr_readable(buf, bufsize)) return 0;
    return decompilationcraft_get_name(buf, bufsize, ea);
}

/* typeinf til registry, in-memory-only shim approximation: a static
 * array of name tokens (no .til file is read or written, and the
 * registry dies with the shim process). A "til" handed to plugins is
 * a pointer to one registry slot, { char name[64]; int in_use; };
 * there is no real til_t layout behind it. Names are truncated to
 * 63 chars. new_til(name,way) always takes a fresh slot (way/flags
 * ignored); load_til(name,flags) is get-or-create by name;
 * get_til_by_name(name) returns the first live slot with that name
 * or NULL; get_til_name(til,buf) copies the slot name into a caller
 * buffer assumed >= 64 bytes (shim buffer convention like
 * print_insn_mnem) and returns the copied length; free_til(til)
 * clears the slot and returns 0. get_til_by_number is not exported
 * (it is not in ida64.def) and is intentionally not invented here. */
#define SHIM_TIL_MAX 64
typedef struct { char name[64]; int in_use; } shim_til_entry;
static shim_til_entry shim_til_registry[SHIM_TIL_MAX];

static shim_til_entry *til_slot_at(void *til) {
    uintptr_t p = (uintptr_t)til;
    uintptr_t base = (uintptr_t)shim_til_registry;
    uintptr_t end = base + sizeof(shim_til_registry);
    if (!til || p < base || p >= end) return NULL;
    if ((p - base) % sizeof(shim_til_entry) != 0) return NULL;
    return (shim_til_entry *)til;
}

static shim_til_entry *til_find_live(const char *name) {
    size_t i;
    if (!name || !ptr_readable(name, 1)) return NULL;
    for (i = 0; i < SHIM_TIL_MAX; i++) {
        if (shim_til_registry[i].in_use && strcmp(shim_til_registry[i].name, name) == 0)
            return &shim_til_registry[i];
    }
    return NULL;
}

static shim_til_entry *til_create(const char *name) {
    size_t i;
    if (!name || !ptr_readable(name, 1)) return NULL;
    for (i = 0; i < SHIM_TIL_MAX; i++) {
        if (!shim_til_registry[i].in_use) {
            shim_til_entry *slot = &shim_til_registry[i];
            snprintf(slot->name, sizeof(slot->name), "%s", name);
            snprintf(shim_til_last_name, sizeof(shim_til_last_name), "%s", name);
            slot->in_use = 1;
            return slot;
        }
    }
    return NULL;
}

__declspec(dllexport) void *new_til(const char *name, int way) {
    (void)way;
    return til_create(name);
}
__declspec(dllexport) void *get_til_by_name(const char *name) {
    return til_find_live(name);
}
__declspec(dllexport) int get_til_name(void *til, char *buf) {
    shim_til_entry *slot = til_slot_at(til);
    if (!buf) return 0;
    if (!slot || !slot->in_use) {
        buf[0] = 0;
        return 0;
    }
    return copy_to_buf(buf, 64, slot->name);
}
__declspec(dllexport) void *load_til(const char *name, int flags) {
    shim_til_entry *slot = til_find_live(name);
    (void)flags;
    return slot ? (void *)slot : (void *)til_create(name);
}
__declspec(dllexport) void * load_til_header(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    const char *nm = NULL;
    shim_til_entry *slot;
    (void)a3;
    (void)a4;
    if (a2 != 0 && ptr_readable((const void *)(uintptr_t)a2, 1) &&
        ((const char *)(uintptr_t)a2)[0] != 0)
        nm = (const char *)(uintptr_t)a2;
    else if (a1 != 0 && ptr_readable((const void *)(uintptr_t)a1, 1) &&
             ((const char *)(uintptr_t)a1)[0] != 0)
        nm = (const char *)(uintptr_t)a1;
    if (!nm) return NULL;
    slot = til_find_live(nm);
    return slot ? (void *)slot : (void *)til_create(nm);
}
__declspec(dllexport) int free_til(void *til) {
    shim_til_entry *slot = til_slot_at(til);
    if (slot) {
        slot->name[0] = 0;
        slot->in_use = 0;
    }
    return 0;
}
__declspec(dllexport) int store_til(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (!til_slot_at((void *)(uintptr_t)a1)) return 0;
    (void)shim_mutate("store_til", a1, a2, a3, &dec, NULL);
    return 1;
}
__declspec(dllexport) int add_base_tils(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_base_tils", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int first_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("first_named_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int next_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("next_named_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_named_type_tid(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_named_type_tid", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_tid_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_tid_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_tid_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tid_ordinal", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int copy_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("copy_named_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int apply_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_named_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int alloc_type_ordinals(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("alloc_type_ordinals", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_ordinal_limit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ordinal_limit", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_numbered_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_numbered_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enable_numbered_types(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enable_numbered_types", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_type_alias(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_type_alias", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_alias_target(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_alias_target", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tinfo_by_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tinfo_by_flags", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_realtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_realtype", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int resolve_typedef(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("resolve_typedef", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int remove_tinfo_pointer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_tinfo_pointer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_vftable_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_vftable_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
/* No type library in the shim: reports the last til name created
 * in the shim registry, else the seeded name at the cursor. */
__declspec(dllexport) const char *tinfo_errstr(void) {
    static char buf[128];
    const char *nm = shim_til_last_name;
    size_t i;
    if (!nm[0]) {
        nm = "";
        for (i = 0; i < nsyms; i++) {
            if (syms[i].addr == cursor_ea) nm = syms[i].name;
        }
    }
    (void)copy_to_buf(buf, sizeof(buf), nm);
    return buf;
}

/* typeinf.hpp P1 flat ida_export helpers (171-name audit remainder:
 * G1b/G2/G3 remainders plus the rest of G4/G5; tinfo_errstr and
 * get_vftable_ea were already added with the P0 block above).
 * Generated INT0-default bodies unless noted: retrieve_custom_argloc/get_custom_callcnv
 * return pointers in the SDK, so PTR0-default bodies (NULL). */
__declspec(dllexport) int value_repr_t__from_opinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("value_repr_t__from_opinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int value_repr_t__print_(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("value_repr_t__print_", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int value_repr_t__parse_value_repr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("value_repr_t__parse_value_repr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int udt_type_data_t__find_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("udt_type_data_t__find_member", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int udt_type_data_t__get_best_fit_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("udt_type_data_t__get_best_fit_member", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int udt_type_data_t__deduplicate_members(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("udt_type_data_t__deduplicate_members", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int udt_type_data_t__build_autoname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("udt_type_data_t__build_autoname", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int udm_t__compare_with(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("udm_t__compare_with", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enum_type_data_t__get_max_serial(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("enum_type_data_t__get_max_serial", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int enum_type_data_t__set_value_repr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enum_type_data_t__set_value_repr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enum_type_data_t__get_value_repr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("enum_type_data_t__get_value_repr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int sort_til(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a2;
    (void)a3;
    (void)a4;
    return til_slot_at((void *)(uintptr_t)a1) ? 1 : 0;
}
__declspec(dllexport) int compact_til(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a2;
    (void)a3;
    (void)a4;
    return til_slot_at((void *)(uintptr_t)a1) ? 1 : 0;
}
__declspec(dllexport) int add_til(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_til", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_til(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_til", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int decorate_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("decorate_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int gen_decorate_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_decorate_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_numbered_type_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_numbered_type_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_ordinal_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_ordinal_name", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int compact_numbered_types(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("compact_numbered_types", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_choosable(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_choosable", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_type_choosable(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_type_choosable", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_vftable_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_vftable_ordinal", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_vftable_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_vftable_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_argloc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int extract_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("extract_argloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_scalar_bt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_scalar_bt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int copy_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("copy_argloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cleanup_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("cleanup_argloc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int compare_arglocs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("compare_arglocs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int install_custom_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("install_custom_argloc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int remove_custom_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_custom_argloc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void * retrieve_custom_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("retrieve_custom_argloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) int verify_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("verify_argloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int optimize_argloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("optimize_argloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int print_argloc(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_argloc", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int for_all_arglocs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("for_all_arglocs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_stkarg_area_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_stkarg_area_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int register_custom_callcnv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("register_custom_callcnv", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unregister_custom_callcnv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("unregister_custom_callcnv", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void * get_custom_callcnv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_callcnv", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) int find_custom_callcnv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_custom_callcnv", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_callcnvs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_callcnvs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_compilers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_compilers", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_abi_opts(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_abi_opts", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int remove_abi_opts(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_abi_opts", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_abi_opt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_abi_opt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_compiler_string(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_compiler_string", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int switch_to_rust(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("switch_to_rust", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int h2ti(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("h2ti", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_arg_addrs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_arg_addrs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int guess_func_cc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("guess_func_cc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int dump_func_type_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("dump_func_type_data", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int calc_retloc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_retloc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_arglocs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_arglocs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_varglocs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_varglocs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_has_stkframe_hole(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_has_stkframe_hole", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lower_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("lower_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int replace_ordinal_typerefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("replace_ordinal_typerefs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int resolve_field_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("resolve_field_path", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idainfo_by_udm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idainfo_by_udm", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int visit_stroff_udms(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("visit_stroff_udms", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int unpack_idcobj_from_idb(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("unpack_idcobj_from_idb", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unpack_idcobj_from_bv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("unpack_idcobj_from_bv", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int pack_idcobj_to_idb(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("pack_idcobj_to_idb", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int pack_idcobj_to_bv(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("pack_idcobj_to_bv", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int format_cdata(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("format_cdata", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int print_cdata(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_cdata", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int calc_number_of_children(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_number_of_children", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member_expr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member_expr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int visit_edms(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("visit_edms", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_local_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_local_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_local_tinfo_and_delta(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_local_tinfo_and_delta", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int build_anon_type_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("build_anon_type_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}

/* auto.hpp */
__declspec(dllexport) int auto_wait(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_wait", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_is_ok(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_is_ok", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plan_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("plan_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plan_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("plan_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_mark_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_mark_range", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_unmark(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_unmark", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_mark(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_mark", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_make_code(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_make_code", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_make_proc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_make_proc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reanalyze_callers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("reanalyze_callers", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int revert_ida_decisions(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("revert_ida_decisions", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_apply_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("auto_apply_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int auto_apply_tail(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_apply_tail", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int auto_postpone_analysis(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("auto_postpone_analysis", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enable_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enable_auto", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int show_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("show_auto", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_auto_state(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_auto_state", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_ida_state_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_ida_state_auto", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_auto_enabled(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_auto_enabled", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* hexrays.hpp / hexdsp.hpp */
/* Return 1 so Hex-Rays plugins activate (their init checks this);
 * stored decompile callbacks are invoked from the host `decompile`
 * command via invoke_decompile_callback (see header/main). */
__declspec(dllexport) int init_hexrays_plugin(void *plugin, int verbose) {
    (void)plugin;
    (void)verbose;
    return 1;
}
__declspec(dllexport) int term_hexrays_plugin(void) { return 0; }
/* hexdsp_t is ONE dispatcher function void*(int, ...), not a table
 * (idp.hpp:2285, hexrays.hpp:9418): get_hexdsp() returns its address and
 * HEXDSP(code, ...) calls it with an enum hexcall_t code (694 entries,
 * hexrays.hpp:9421-10117). Only these SDK 9.5 codes are implemented;
 * every other code returns NULL (documented gap):
 *   560 hx_cfunc_t_get_pseudocode (hexrays.hpp:9983, used at :14283):
 *     HEXDSP(code, this) -> (strvec_t *)&this->sv, the lines filled by
 *     shim_build_cfunc() for fabricated cfuncs.
 *   129/130 hx_hexrays_alloc/free (9552-53): malloc/free, so the inline
 *     hexrays_alloc (hexrays.hpp:11441) works in plugin code.
 *   435 hx_get_hexrays_version (hexrays.hpp:9858, inline at :13454):
 *     static fabricated "9.5" (vds1 init prints it; real IDA returns
 *     its own build string, which the shim has no source for).
 *   436 hx_open_pseudocode (hexrays.hpp:9859, inline at :13467):
 *     (ea, flags) -> NULL. Headless: there is no pseudocode widget
 *     to open, and NULL is the SDK's failed/no-window result
 *     (hexrays.hpp:6327). The real caller seen in stepwise logs
 *     (CrowdDetox PLUGIN_run) discards the return value.
 *   566 hx_decompile (9.x, mba_ranges_t) / 656 hx_decompile_ (9.5,
 *     decomp_ranges_t): the SDK950 inline decompile() overloads
 *     (hexrays.hpp:14341/14347) - both routed through
 *     shim_decompile_sdk9_core(), the 566 form normalizing
 *     pfn->start_ea into the func_ea word. (Pre-9.x code was 505.)
 *   567 hx_gen_microcode / 657 hx_gen_microcode_ (layouts report §5):
 *     (ranges, hf, retlist, flags, reqmat) -> fabricated mba from
 *     gen_microcode(first ea), NULL+hf on empty ranges.
 *   568 hx_create_cfunc: (mba) -> shim_build_cfunc shell owning mba.
 *   574/575 hx_install/remove_hexrays_callback: the stored-callback
 *     slot used by the flat exports; returns travel as (size_t)1/0.
 *   199 hx_install_microcode_filter (hexrays.hpp:9622, inline at
 *     :11907): (filter, install) -> single stored slot (see
 *     stored_microcode_filter), returns (size_t)1/0 like 574/575.
 *     Never invoked: gen_microcode is host-fabricated, so a
 *     filter's match()/apply() cannot run here. GekkoHR calls this
 *     at init/term and discards the result.
 *   200 hx_udc_filter_t_cleanup (hexrays.hpp:9623, inline at :11914,
 *     ~udc_filter_t at :1882): (this) clears type info in this->udc
 *     (:1794); that udc member is not modeled here, so only a matching
 *     stored_microcode_filter slot is cleared (defensive: the SDK
 *     sample unregisters via 199 before destruction). Void wrapper
 *     discards the (size_t)1/0 result, like 199.
 *   201 hx_udc_filter_t_init (hexrays.hpp:9624, inline at :11920):
 *     (this, decl) parses decl into this->udc; not modeled, returns
 *     (size_t)0 so callers taking the SDK sample's !ok branch disable
 *     the filter gracefully instead of using an empty udc.
 *   202 hx_udc_filter_t_apply (hexrays.hpp:9625, inline at :11926):
 *     (this, cdg) -> match()+convert_to_user_call on the parsed udc;
 *     not modeled, returns MERR_INSN (-2, :517) so a caller falls
 *     back to standard generation (:1863) instead of MERR_OK falsely
 *     claiming microcode was generated. Never reached via shim
 *     gen_microcode (host-fabricated, see 199).
 * Unknown codes return NULL and are logged once per call site
 * ("hexdsp-unknown <code>") so stepwise plugin drives name the gap.
 * 9.5 numbering only: 7.6 codes differ (get_pseudocode=501 there) and
 * collide, so a 7.6-built plugin must not call this dispatcher. */
#define SHIM_HX_HEXRAYS_ALLOC 129
#define SHIM_HX_HEXRAYS_FREE 130
#define SHIM_HX_GET_HEXRAYS_VERSION 435
#define SHIM_HX_OPEN_PSEUDOCODE 436
#define SHIM_HX_CFUNC_GET_PSEUDOCODE 560
#define SHIM_HX_DECOMPILE 566
#define SHIM_HX_GEN_MICROCODE 567
#define SHIM_HX_CREATE_CFUNC 568
#define SHIM_HX_INSTALL_MICROCODE_FILTER 199
#define SHIM_HX_UDC_FILTER_T_CLEANUP 200
#define SHIM_HX_UDC_FILTER_T_INIT 201
#define SHIM_HX_UDC_FILTER_T_APPLY 202
#define SHIM_HX_MERR_INSN (-2)
#define SHIM_HX_INSTALL_CB 574
#define SHIM_HX_REMOVE_CB 575
#define SHIM_HX_DECOMPILE_ 656
#define SHIM_HX_GEN_MICROCODE_ 657
/* First ea of mba_ranges_t {pfn@0, rangevec@8} (ea_based=0) or
 * decomp_ranges_t {func_ea@0, rangevec@8} (ea_based=1); BADADDR if
 * neither pfn/func_ea nor ranges[0] is present. rangevec_t =
 * qvector<range_t> {array,n,alloc}, range_t {start_ea,end_ea}. */
static shim_ea_t shim_ranges_first_ea(const void *rs, int ea_based) {
    void *arr = NULL;
    size_t n = 0;
    shim_ea_t ea;
    if (!rs) return BADADDR_VALUE;
    if (ea_based) {
        memcpy(&ea, rs, sizeof(ea));
        if (ea != BADADDR_VALUE) return ea;
    } else {
        void *pfn = NULL;
        memcpy(&pfn, rs, sizeof(pfn));
        if (pfn) return *(const shim_ea_t *)pfn;
    }
    memcpy(&arr, (const char *)rs + sizeof(void *), sizeof(arr));
    memcpy(&n, (const char *)rs + 2 * sizeof(void *), sizeof(n));
    if (!arr || !n) return BADADDR_VALUE;
    return *(const shim_ea_t *)arr;
}
static void *shim_hexdsp(int code, ...) {
    va_list ap;
    void *r = NULL;
    va_start(ap, code);
    switch (code) {
    case SHIM_HX_CFUNC_GET_PSEUDOCODE: {
        void *self = va_arg(ap, void *);
        if (self) r = &((shim_cfunc_t *)self)->sv;
        break;
    }
    case SHIM_HX_DECOMPILE_: {
        const void *dcr = va_arg(ap, const void *);
        void *hf = va_arg(ap, void *);
        int flags = va_arg(ap, int);
        void *cf = NULL;
        shim_decompile_sdk9_core(&cf, dcr, hf, flags, 1);
        r = cf;
        break;
    }
    case SHIM_HX_DECOMPILE: {
        const void *mbr = va_arg(ap, const void *);
        void *hf = va_arg(ap, void *);
        int flags = va_arg(ap, int);
        void *cf = NULL;
        if (!mbr) {
            shim_decompile_sdk9_core(&cf, NULL, hf, flags, 1);
        } else {
            /* mba_ranges_t {func_t *pfn@0, rangevec@8}: rewrite word 0
             * to pfn->start_ea (or BADADDR) so the decomp_ranges_t
             * reader in the core handles both layouts. */
            char tmp[32];
            void *pfn = *(void *const *)mbr;
            shim_ea_t ea0 = pfn ? *(shim_ea_t *)pfn : BADADDR_VALUE;
            memcpy(tmp, mbr, sizeof(tmp));
            memcpy(tmp, &ea0, sizeof(ea0));
            shim_decompile_sdk9_core(&cf, tmp, hf, flags, 1);
        }
        r = cf;
        break;
    }
    case SHIM_HX_GET_HEXRAYS_VERSION:
        r = (void *)"9.5";
        break;
    case SHIM_HX_OPEN_PSEUDOCODE:
        (void)va_arg(ap, shim_ea_t); /* ea */
        (void)va_arg(ap, int);       /* OPF_ flags */
        r = NULL; /* headless: no pseudocode window to open */
        break;
    case SHIM_HX_HEXRAYS_ALLOC:
        r = malloc(va_arg(ap, size_t));
        break;
    case SHIM_HX_HEXRAYS_FREE:
        free(va_arg(ap, void *));
        break;
    case SHIM_HX_GEN_MICROCODE:
    case SHIM_HX_GEN_MICROCODE_: {
        const void *rs = va_arg(ap, const void *);
        void *hf = va_arg(ap, void *);
        shim_ea_t ea = shim_ranges_first_ea(rs, code == SHIM_HX_GEN_MICROCODE_);
        (void)va_arg(ap, void *); /* retlist */
        (void)va_arg(ap, int);    /* decomp_flags */
        (void)va_arg(ap, int);    /* reqmat */
        if (ea == BADADDR_VALUE) {
            shim_sdk9_set_err(hf, 1, SHIM_MERR_INTERR, BADADDR_VALUE,
                              "gen_microcode: empty ranges");
            break;
        }
        r = gen_microcode(ea);
        break;
    }
    case SHIM_HX_CREATE_CFUNC: {
        void *mba = va_arg(ap, void *);
        shim_ea_t ea = BADADDR_VALUE;
        shim_cfunc_t *cf = NULL;
        if (mba) {
            shim_mba_t *ours = shim_mba_ours(mba);
            if (ours) {
                ea = ours->entry_ea;
            } else {
                /* mba_t entry_ea @40 (flags/flags2 @0/4, mbr 32B @8) */
                memcpy(&ea, (const char *)mba + 40, sizeof(ea));
            }
            cf = shim_build_cfunc((unsigned long long)ea, NULL, NULL, 0);
            if (cf) {
                cf->mba = mba; /* create_cfunc takes ownership */
                cf->refcnt = 0x3fffffff; /* pinned, as decompile core */
            }
        }
        r = cf;
        break;
    }
    case SHIM_HX_INSTALL_CB: {
        stored_decompile_callback = va_arg(ap, void *);
        stored_decompile_user_data = va_arg(ap, void *);
        r = (void *)(size_t)1;
        break;
    }
    case SHIM_HX_REMOVE_CB: {
        void *cb = va_arg(ap, void *);
        (void)va_arg(ap, void *);
        if (stored_decompile_callback && stored_decompile_callback == cb) {
            stored_decompile_callback = NULL;
            stored_decompile_user_data = NULL;
            r = (void *)(size_t)1;
        }
        break;
    }
    case SHIM_HX_INSTALL_MICROCODE_FILTER: {
        void *filter = va_arg(ap, void *);
        int install = va_arg(ap, int);
        if (install) {
            if (filter) {
                stored_microcode_filter = filter;
                r = (void *)(size_t)1;
            }
        } else if (stored_microcode_filter && stored_microcode_filter == filter) {
            stored_microcode_filter = NULL;
            r = (void *)(size_t)1;
        }
        break;
    }
    case SHIM_HX_UDC_FILTER_T_CLEANUP: {
        void *self = va_arg(ap, void *);
        if (self && stored_microcode_filter == self) {
            stored_microcode_filter = NULL;
            r = (void *)(size_t)1;
        }
        break;
    }
    case SHIM_HX_UDC_FILTER_T_INIT: {
        (void)va_arg(ap, void *);       /* this */
        (void)va_arg(ap, const char *); /* decl */
        r = NULL; /* (size_t)0: decl->udc parse not modeled (see above) */
        break;
    }
    case SHIM_HX_UDC_FILTER_T_APPLY: {
        (void)va_arg(ap, void *); /* this */
        (void)va_arg(ap, void *); /* codegen_t & */
        r = (void *)(size_t)SHIM_HX_MERR_INSN;
        break;
    }
    default: {
        char b[48];
        snprintf(b, sizeof(b), "%d", code);
        log_line("hexdsp-unknown", b);
        break;
    }
    }
    va_end(ap);
    return r;
}
__declspec(dllexport) void *get_hexdsp(void) { return (void *)shim_hexdsp; }
/* Shim-local alias under its previous name; same dispatcher. */
__declspec(dllexport) void *get_hexdsp_ptr(void) { return (void *)shim_hexdsp; }
__declspec(dllexport) int remove_hexrays_callback(void *callback, void *user_data) {
    (void)user_data;
    if (stored_decompile_callback && stored_decompile_callback == callback) {
        stored_decompile_callback = NULL;
        stored_decompile_user_data = NULL;
        return 1;
    }
    return 0;
}
/* decompile_func implemented above (alias of decompile). */
__declspec(dllexport) int decompile_many(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("decompile_many", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clear_cached_cfuncs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("clear_cached_cfuncs", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hexrays_version(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hexrays_version", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_pseudocode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_pseudocode", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_pseudocode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_pseudocode", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_widget_vdui_compat(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_widget_vdui_compat", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_get_cfunc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_get_cfunc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_refresh_view(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_refresh_view", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_refresh_ctext(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("vdui_t_refresh_ctext", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int vdui_t_switch_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_switch_to", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_get_current_item(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_get_current_item", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int install_microcode_filter(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("install_microcode_filter", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int install_udc_filter(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("install_udc_filter", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_udm_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_udm_tid", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int udm_t_serialize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("udm_t_serialize", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int udm_t_deserialize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("udm_t_deserialize", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_get_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_pseudocode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_get_pseudocode", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_refresh_func_ctext(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("cfunc_t_refresh_func_ctext", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int cfunc_t_save_user_labels(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_save_user_labels", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_save_user_cmts(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_save_user_cmts", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_save_user_numforms(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_save_user_numforms", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_save_user_iflags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_save_user_iflags", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_save_user_unions(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_save_user_unions", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfuncptr_t_get(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfuncptr_t_get", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void *mba_t_get_mblock(void *mba_v, shim_ea_t n, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (mba) return (mba->qty > 0 && n < (shim_ea_t)mba->qty && mba->natural) ? mba->natural[n] : NULL;
    if (shim_generic("mba_t_get_mblock", (unsigned long long)(uintptr_t)mba_v, (unsigned long long)n, &dec, NULL)) return (void *)(uintptr_t)dec;
    return NULL;
}
__declspec(dllexport) void *mbl_array_t_get_block(void *mba_v, shim_ea_t n, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours(mba_v);
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (mba) return (mba->qty > 0 && n < (shim_ea_t)mba->qty && mba->natural) ? mba->natural[n] : NULL;
    if (shim_generic("mbl_array_t_get_block", (unsigned long long)(uintptr_t)mba_v, (unsigned long long)n, &dec, NULL)) return (void *)(uintptr_t)dec;
    return NULL;
}
__declspec(dllexport) int mblock_t_get_pred(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mblock_t *blk = shim_mblock_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (blk) {
        if (blk->predset.array && a2 < (shim_ea_t)blk->predset.n)
            return ((int *)blk->predset.array)[a2];
        return 0;
    }
    if (shim_generic("mblock_t_get_pred", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mblock_t_get_succ(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mblock_t *blk = shim_mblock_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (blk) {
        if (blk->succset.array && a2 < (shim_ea_t)blk->succset.n)
            return ((int *)blk->succset.array)[a2];
        return 0;
    }
    if (shim_generic("mblock_t_get_succ", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int hexrays_failure_t_desc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("hexrays_failure_t_desc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int hexdsp_t_decompile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("hexdsp_t_decompile", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}

/* ida.hpp / pro.h / idp general */
__declspec(dllexport) int get_inf_version(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_inf_version", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_inf_attr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_inf_attr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) {
        if (dec) shim_apply_inf_tag((unsigned long long)a1, (unsigned long long)a2);
        return (int)dec;
    }
    return 0;
}
__declspec(dllexport) int get_processor_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_processor_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_input_file_md5(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_input_file_md5", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int retrieve_input_file_md5(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("retrieve_input_file_md5", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int retrieve_input_file_sha256(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("retrieve_input_file_sha256", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_root_filename_len(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_root_filename_len", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) shim_ea_t get_imagebase_addr(void) {
    return get_imagebase();
}
__declspec(dllexport) int is_32bit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_32bit", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_64bit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_64bit", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_be(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_be", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_32bit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_32bit", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_64bit_exactly(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_64bit_exactly", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_be(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_be", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_dll(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_dll", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_min_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_min_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_max_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_max_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_start_ip(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_start_ip", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_start_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_start_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_imagebase(void) {
    return get_imagebase();
}
__declspec(dllexport) int inf_get_procname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_procname", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_genflags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_genflags", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_lflags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_lflags", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_appname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_appname", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_set_appname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("inf_set_appname", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_version(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_version", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_processor_type_idp(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_processor_type_idp", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void * get_inf_structure(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_inf_structure", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) shim_ea_t getinf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getinf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) int setinf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("setinf", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) {
        if (dec) shim_apply_inf_tag((unsigned long long)a1, (unsigned long long)a2);
        return (int)dec;
    }
    return 0;
}

/* dbg.hpp */
__declspec(dllexport) int dbg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("dbg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_step_into(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_step_into", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_step_over(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_step_over", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_run_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_run_to", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_continue_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_continue_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_suspend_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_suspend_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_exit_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_exit_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int request_detach_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("request_detach_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int run_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("run_to", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int run_requests(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("run_requests", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int wait_for_next_event(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("wait_for_next_event", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_process_state(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_process_state", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_reg_val(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_reg_val", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_reg_val(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_reg_val", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_bpt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_bpt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enable_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enable_bpt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int check_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("check_bpt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_bpt_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bpt_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int getn_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getn_bpt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bpt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_bpt_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bpt_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_bpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_bpt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int continue_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("continue_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int suspend_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("suspend_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int step_into(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("step_into", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int step_over(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("step_over", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int step_until_ret(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("step_until_ret", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int attach_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("attach_process", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int detach_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_process", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int start_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("start_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int exit_process(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("exit_process", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dbg_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_dbg_byte", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int read_dbg_memory(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("read_dbg_memory", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int write_dbg_memory(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("write_dbg_memory", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int invalidate_dbgmem_contents(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("invalidate_dbgmem_contents", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int invalidate_dbgmem_config(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("invalidate_dbgmem_config", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_debugger_on(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_debugger_on", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_debugger_memory(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_debugger_memory", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_debugger_busy(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_debugger_busy", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_process_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_process_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* entry.hpp */
__declspec(dllexport) int get_entry_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_entry_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_entry(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_entry", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_entry_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_entry_ordinal", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_entry(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_entry", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return 0;
}
__declspec(dllexport) int get_entry_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_entry_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int rename_entry(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("rename_entry", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_entry_forwarder(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_entry_forwarder", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_entry_forwarder(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_entry_forwarder", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* fixup.hpp */
__declspec(dllexport) int get_fixup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fixup", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int exists_fixup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("exists_fixup", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_fixup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_fixup", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_fixup(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_fixup", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_first_fixup_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_fixup_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_fixup_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fixup_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_prev_fixup_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_fixup_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fixups(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fixups", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fixup_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fixup_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* frame.hpp */
__declspec(dllexport) int get_frame(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_frame_part(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_part", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_frame_lvar_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_lvar_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_frame_retsize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_retsize", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_frame_args_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_args_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_frame_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_spd(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_spd", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_effective_spd(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_effective_spd", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_sp_delta(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_sp_delta", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_frame(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_frame", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_frame(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_frame", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_frame_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_frame_size", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_fpd(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_fpd", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int define_stkvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("define_stkvar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int build_stkvar_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("build_stkvar_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int calc_stkvar_struc_offset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("calc_stkvar_struc_offset", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int free_regvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("free_regvar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_regvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_regvar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_auto_stkpnt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_auto_stkpnt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_stkpnt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_stkpnt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_stkpnt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_stkpnt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_min_spd_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_min_spd_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* nalt.hpp / netnode: in-memory-only local state (documented).
 * The host protocol has no netnode verb, so these flat resolvers
 * keep a static shim-side table keyed by (node, tag) within a
 * family namespace (alt/sup/hash/val/blob), in fixed static arrays
 * lost at exit; nothing is forwarded to or persisted by the host.
 * Shim argument convention for the flat (a1,a2,a3,a4) signatures:
 * a1=node id, a2=tag/index (read as its bit pattern, so a string
 * tag keys by address), a3=value for setters -- a readable char*
 * is copied as the string value, any other a3 is stored as the
 * numeric value -- and a3/a4=buffer/bufsize for the buffer getters
 * (supstr/hashstr/valstr/getblob, and supval/hashval/altval when
 * a3 is a readable buffer; a bufsize outside 1..4096 is treated as
 * the classic 64-byte buffer). Getters copy the stored string (""
 * when only a number was stored) and return the copied length;
 * with no readable buffer they return the stored number (or the
 * string length). Setters return 1 when stored (registering the
 * node implicitly), deletes return 1 iff an entry existed, and
 * netnode_kill removes a whole node. netnode_start/end return the
 * smallest/largest registered node id (0 when none), netnode_index
 * the registration position of a node (-1 when absent), and
 * netnode_valobj reports whether a VAL entry exists (no value-
 * object model). Binary blobs are stored as text: embedded
 * NULs truncate. */
#define SHIM_NETNODE_MAX 256
enum { SHIM_NN_ALT = 1, SHIM_NN_SUP = 2, SHIM_NN_HASH = 3, SHIM_NN_VAL = 4, SHIM_NN_BLOB = 5 };
typedef struct { unsigned long long node; unsigned long long tag; int fam; char *str; unsigned long long num; int used; } shim_netnode_entry_t;
static shim_netnode_entry_t shim_netnodes[SHIM_NETNODE_MAX];
static unsigned long long shim_netnode_ids[SHIM_NETNODE_MAX];
static size_t shim_netnode_nids = 0;

static shim_netnode_entry_t *shim_netnode_find(unsigned long long node, unsigned long long tag, int fam) {
    size_t i;
    for (i = 0; i < SHIM_NETNODE_MAX; i++) {
        if (shim_netnodes[i].used && shim_netnodes[i].node == node &&
            shim_netnodes[i].tag == tag && shim_netnodes[i].fam == fam)
            return &shim_netnodes[i];
    }
    return NULL;
}

static void shim_netnode_register(unsigned long long node) {
    size_t i;
    for (i = 0; i < shim_netnode_nids; i++) {
        if (shim_netnode_ids[i] == node) return;
    }
    if (shim_netnode_nids < SHIM_NETNODE_MAX) shim_netnode_ids[shim_netnode_nids++] = node;
}

static int shim_netnode_exists(unsigned long long node) {
    size_t i;
    for (i = 0; i < shim_netnode_nids; i++) {
        if (shim_netnode_ids[i] == node) return 1;
    }
    for (i = 0; i < SHIM_NETNODE_MAX; i++) {
        if (shim_netnodes[i].used && shim_netnodes[i].node == node) return 1;
    }
    return 0;
}

static int shim_netnode_put(unsigned long long node, unsigned long long tag, int fam, unsigned long long value) {
    shim_netnode_entry_t *entry = shim_netnode_find(node, tag, fam);
    size_t i;
    if (!entry) {
        for (i = 0; i < SHIM_NETNODE_MAX; i++) {
            if (!shim_netnodes[i].used) { entry = &shim_netnodes[i]; break; }
        }
    }
    if (!entry) return 0;
    free(entry->str);
    entry->str = NULL;
    entry->node = node;
    entry->tag = tag;
    entry->fam = fam;
    entry->num = value;
    entry->used = 1;
    if (value != 0 && ptr_readable((const void *)(uintptr_t)value, 1)) {
        entry->str = _strdup((const char *)(uintptr_t)value);
        if (entry->str) entry->num = (unsigned long long)strlen(entry->str);
    }
    shim_netnode_register(node);
    return 1;
}

static int shim_netnode_del(unsigned long long node, unsigned long long tag, int fam) {
    shim_netnode_entry_t *entry = shim_netnode_find(node, tag, fam);
    if (!entry) return 0;
    free(entry->str);
    memset(entry, 0, sizeof(*entry));
    return 1;
}

static int shim_netnode_get(unsigned long long node, unsigned long long tag, int fam,
                            unsigned long long bufaddr, unsigned long long bufsize) {
    shim_netnode_entry_t *entry = shim_netnode_find(node, tag, fam);
    char *buf = (char *)(uintptr_t)bufaddr;
    size_t cap;
    if (!entry) {
        if (bufaddr != 0 && ptr_readable(buf, 1)) {
            cap = (bufsize >= 1 && bufsize <= 4096) ? (size_t)bufsize : 64;
            if (ptr_readable(buf, cap)) (void)copy_to_buf(buf, cap, "");
        }
        return 0;
    }
    if (bufaddr != 0 && ptr_readable(buf, 1)) {
        cap = (bufsize >= 1 && bufsize <= 4096) ? (size_t)bufsize : 64;
        if (!ptr_readable(buf, cap)) return 0;
        return copy_to_buf(buf, cap, entry->str ? entry->str : "");
    }
    return entry->str ? (int)strlen(entry->str) : (int)entry->num;
}

__declspec(dllexport) int netnode_exist(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a2;
    (void)a3;
    (void)a4;
    return shim_netnode_exists(a1) ? 1 : 0;
}
__declspec(dllexport) int netnode_create(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a2;
    (void)a3;
    (void)a4;
    if (shim_netnode_exists(a1)) return 1;
    if (shim_netnode_nids >= SHIM_NETNODE_MAX) return 0;
    shim_netnode_ids[shim_netnode_nids++] = a1;
    return 1;
}
__declspec(dllexport) int netnode_kill(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    size_t i;
    int existed = shim_netnode_exists(a1);
    (void)a2;
    (void)a3;
    (void)a4;
    for (i = 0; i < SHIM_NETNODE_MAX; i++) {
        if (shim_netnodes[i].used && shim_netnodes[i].node == a1) {
            free(shim_netnodes[i].str);
            memset(&shim_netnodes[i], 0, sizeof(shim_netnodes[i]));
        }
    }
    for (i = 0; i < shim_netnode_nids; i++) {
        if (shim_netnode_ids[i] == a1) {
            shim_netnode_nids--;
            if (i < shim_netnode_nids)
                memmove(&shim_netnode_ids[i], &shim_netnode_ids[i + 1],
                        (shim_netnode_nids - i) * sizeof(shim_netnode_ids[0]));
            break;
        }
    }
    return existed ? 1 : 0;
}
__declspec(dllexport) int netnode_start(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    unsigned long long best = 0;
    size_t i;
    int have = 0;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    for (i = 0; i < shim_netnode_nids; i++) {
        if (!have || shim_netnode_ids[i] < best) best = shim_netnode_ids[i];
        have = 1;
    }
    return have ? (int)best : 0;
}
__declspec(dllexport) int netnode_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    unsigned long long best = 0;
    size_t i;
    int have = 0;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    for (i = 0; i < shim_netnode_nids; i++) {
        if (!have || shim_netnode_ids[i] > best) best = shim_netnode_ids[i];
        have = 1;
    }
    return have ? (int)best : 0;
}
__declspec(dllexport) int netnode_index(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    size_t i;
    (void)a2;
    (void)a3;
    (void)a4;
    for (i = 0; i < shim_netnode_nids; i++) {
        if (shim_netnode_ids[i] == a1) return (int)i;
    }
    return -1;
}
__declspec(dllexport) int netnode_altval(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_ALT, a3, a4);
}
__declspec(dllexport) int netnode_altset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a4;
    return shim_netnode_put(a1, a2, SHIM_NN_ALT, a3);
}
__declspec(dllexport) int netnode_altdel(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    return shim_netnode_del(a1, a2, SHIM_NN_ALT);
}
__declspec(dllexport) int netnode_supval(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_SUP, a3, a4);
}
__declspec(dllexport) int netnode_supset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a4;
    return shim_netnode_put(a1, a2, SHIM_NN_SUP, a3);
}
__declspec(dllexport) int netnode_supdel(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    return shim_netnode_del(a1, a2, SHIM_NN_SUP);
}
__declspec(dllexport) int netnode_supstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_SUP, a3, a4);
}
__declspec(dllexport) int netnode_hashval(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_HASH, a3, a4);
}
__declspec(dllexport) int netnode_hashset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a4;
    return shim_netnode_put(a1, a2, SHIM_NN_HASH, a3);
}
__declspec(dllexport) int netnode_hashdel(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    return shim_netnode_del(a1, a2, SHIM_NN_HASH);
}
__declspec(dllexport) int netnode_hashstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_HASH, a3, a4);
}
__declspec(dllexport) int netnode_blobsize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_netnode_entry_t *entry;
    (void)a3;
    (void)a4;
    entry = shim_netnode_find(a1, a2, SHIM_NN_BLOB);
    if (!entry) return 0;
    return entry->str ? (int)strlen(entry->str) : (int)entry->num;
}
__declspec(dllexport) int netnode_getblob(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_BLOB, a3, a4);
}
__declspec(dllexport) int netnode_setblob(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a4; /* text-only storage: a4 (blob size) is not applied */
    return shim_netnode_put(a1, a2, SHIM_NN_BLOB, a3);
}
__declspec(dllexport) int netnode_delblob(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    return shim_netnode_del(a1, a2, SHIM_NN_BLOB);
}
__declspec(dllexport) int netnode_valobj(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a2;
    (void)a3;
    (void)a4;
    return shim_netnode_find(a1, 0, SHIM_NN_VAL) ? 1 : 0;
}
__declspec(dllexport) int netnode_set(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a4;
    return shim_netnode_put(a1, a2, SHIM_NN_VAL, a3);
}
__declspec(dllexport) int netnode_delvalue(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    return shim_netnode_del(a1, a2, SHIM_NN_VAL);
}
__declspec(dllexport) int netnode_rename(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a3;
    (void)a4;
    if (a2 == 0 || !ptr_readable((const void *)(uintptr_t)a2, 1)) return 0;
    return shim_netnode_put(a1, 0, SHIM_NN_VAL, a2);
}
__declspec(dllexport) int netnode_get_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_netnode_entry_t *entry;
    char *buf = (char *)(uintptr_t)a2;
    size_t cap;
    (void)a4;
    if (a2 == 0 || !ptr_readable(buf, 1)) return 0;
    cap = (a3 >= 1 && a3 <= 4096) ? (size_t)a3 : 64;
    if (!ptr_readable(buf, cap)) return 0;
    entry = shim_netnode_find(a1, 0, SHIM_NN_VAL);
    return copy_to_buf(buf, cap, entry && entry->str ? entry->str : "");
}
__declspec(dllexport) int netnode_valstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    return shim_netnode_get(a1, a2, SHIM_NN_VAL, a3, a4);
}
__declspec(dllexport) int get_import_module_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_import_module_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_import_module_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_import_module_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int enum_import_names(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("enum_import_names", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int switch_info_t_get_jtable_element_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("switch_info_t_get_jtable_element_size", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_switch_info_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_switch_info_ex", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}

/* gdl/graph: headless: no graph UI in the Wine shim. The viewer
 * creators (create_graph_viewer/new_graph_viewer) and viewer_get_gli
 * return NULL (callers must treat NULL as "no viewer") and the
 * flow-chart generators below return 0. No fabricated non-NULL
 * viewer handle is returned: the real graph_viewer_t layout is not
 * emulated here, so a fake handle would pass NULL checks and then
 * be misread by callers. The (void) casts on the generated
 * parameters keep the unused-parameter warning quiet. */
__declspec(dllexport) void *create_graph_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return NULL;
}
__declspec(dllexport) void *viewer_get_gli(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return NULL;
}
__declspec(dllexport) int gen_flow_graph(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_flow_graph", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_simple_call_chart(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_simple_call_chart", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_complex_call_chart(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_complex_call_chart", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void *new_graph_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return NULL;
}

/* registry/idp helpers */
__declspec(dllexport) int reg_read_string(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("reg_read_string", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int reg_write_string(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("reg_write_string", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int reg_read_int(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_read_int", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_write_int(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_write_int", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_read_binary(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_read_binary", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_write_binary(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_write_binary", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_delete_subkey(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_delete_subkey", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_delete_tree(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_delete_tree", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_update_strlist(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("reg_update_strlist", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int reg_delete(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_delete", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_subkey_exists(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_subkey_exists", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reg_exists(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("reg_exists", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ida_subdirs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ida_subdirs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int getsysfile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getsysfile", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int idadir(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("idadir", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}

/* misc/ida common */
__declspec(dllexport) int get_input_file_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_input_file_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idb_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idb_path", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_root_filename_cstr(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_root_filename_cstr", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int is_miniidb_ida(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_miniidb_ida", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cleanup_appcall(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("cleanup_appcall", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int init_database(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("init_database", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_database(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_database", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_database(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_database", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_database_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_database_flag", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_database_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_database_flag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_root_filename(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_root_filename", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_elapsed_secs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_elapsed_secs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enable_console_messages(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enable_console_messages", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_screen_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_screen_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) {
        if (dec) cursor_ea = (shim_ea_t)a1;
        return (int)dec;
    }
    return 0;
}
__declspec(dllexport) int get_screen_ea_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_screen_ea_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_min_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_min_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_max_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_max_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int getinf_buf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getinf_buf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int call_nav_colorizer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("call_nav_colorizer", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}


/* ---- Additional public API names (bulk stubs) ---- */
__declspec(dllexport) int get_inf_structure_size(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_inf_structure_size", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int is_database_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_database_flag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_database_flag_bits(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_database_flag_bits", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clr_database_flag_bits(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("clr_database_flag_bits", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_abi_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("inf_get_abi_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_baseaddr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_baseaddr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) int inf_get_cc_id(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_cc_id", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_cc_size_i(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_cc_size_i", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_cc_size_b(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_cc_size_b", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_cc_size_e(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_cc_size_e", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_strtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("inf_get_strtype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_privrange_start_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_privrange_start_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t inf_get_privrange_end_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_privrange_end_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (shim_ea_t)dec;
    return 0;
}
__declspec(dllexport) int inf_get_af(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_af", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_af2(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_af2", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_asmtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("inf_get_asmtype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int inf_get_demnames(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_demnames", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_filetype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("inf_get_filetype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int inf_get_lflags_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_lflags_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_stt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_stt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_get_specsegs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_specsegs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_64bit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_64bit", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_32bit_exactly(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_32bit_exactly", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_wide_high_byte_first(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_wide_high_byte_first", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_graph_view(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_graph_view", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_snapshot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_snapshot", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_kernel_mode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_kernel_mode", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_like_binary(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_like_binary", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_should_create_stkvars(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_should_create_stkvars", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_should_trace_sp(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_should_trace_sp", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_use_allasm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_use_allasm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_xref_fncoff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_xref_fncoff", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_xref_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_xref_func", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_xref_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_xref_seg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_xref_tmarks(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_xref_tmarks", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_xref_valstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_xref_valstr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_basic_blocks(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_basic_blocks", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_comments(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_comments", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_repeatables(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_repeatables", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_auto", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_defines(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_defines", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_suspicious(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_suspicious", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_show_line_pref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_show_line_pref", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_is_auto_enabled(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_is_auto_enabled", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inf_set_auto_enabled(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("inf_set_auto_enabled", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_kernel_version(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_kernel_version", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_msg_inited(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_msg_inited", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int under_debugger(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("under_debugger", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_library_version(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_library_version", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ida_notepad_text(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ida_notepad_text", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_ida_notepad_text(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_ida_notepad_text", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
/* is_mapped (bytes.hpp: "ea present in the program"): seeded-seg
 * containment, the same local test is_loaded already applies --
 * no host round-trip. */
__declspec(dllexport) int is_mapped(shim_ea_t ea) {
    return is_loaded(ea);
}
__declspec(dllexport) int is_loaded_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_loaded_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_item_size_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_item_size_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_item_end_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_item_end_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_item_head_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_item_head_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_same_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_same_func", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int can_place32(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("can_place32", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_max_align(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_max_align", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_min_align(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_min_align", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_def_align(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_def_align", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_max_strlit_length(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_max_strlit_length", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_strlit_contents(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_strlit_contents", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_any_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_any_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_struc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_struc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_struc(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struc_id(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_id", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struc_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struc_size(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_size", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struc_idx(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_idx", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struc_qty(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_qty", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_member_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_member_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_member_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_member_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_member_struc(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_member_struc", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_member_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_member_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_sptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_sptr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_best_fit_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_best_fit_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_struc_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_struc_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_struc_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_struc_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_member_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_member_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_member_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_member_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_member_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_member_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_varsize_item(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_varsize_item", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_struct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_struct", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_value", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_defarg0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_defarg0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_defarg1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_defarg1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_off0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_off0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_off1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_off1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_char0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_char0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_char1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_char1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_numop0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_numop0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_numop1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_numop1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_seg0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_seg0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_seg1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_seg1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stroff0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stroff0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stroff1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stroff1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stkvar0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stkvar0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stkvar1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stkvar1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_enum0(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_enum0", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_enum1(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_enum1", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_plain_offset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_plain_offset", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_offset(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_offset", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_offset_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_offset_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_seg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_num", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_char(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_char", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_dec(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_dec", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_hex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_hex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_oct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_oct", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_bin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_bin", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_flt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_flt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_stroff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("op_stroff", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int op_stkvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_stkvar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_enum", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_reg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_reg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clr_op_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("clr_op_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int toggle_sign(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("toggle_sign", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int toggle_bnot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("toggle_bnot", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int toggle_invsign(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("toggle_invsign", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int leading_zero_important(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("leading_zero_important", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_abits(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_abits", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_abits(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_abits", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_byte_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_byte_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_word_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_word_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dword_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_dword_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_qword_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_qword_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_oword_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_oword_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tbyte_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tbyte_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_float_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_float_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_double_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_double_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_pack_real_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_pack_real_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_default_radix(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_default_radix", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_default_radix(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_default_radix", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_radix(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_radix", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_invsign(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_invsign", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_bnot(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_bnot", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_lzero(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_lzero", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int noType(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("noType", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int is_func_locked(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_func_locked", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lock_func_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("lock_func_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unlock_func_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("unlock_func_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_colored_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_colored_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_short_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_short_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_long_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_long_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_demangled_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_demangled_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_colored_demangled_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_colored_demangled_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_colored_long_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_colored_long_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_colored_short_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_colored_short_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int demangle_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("demangle_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int demangle(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("demangle", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cleanup_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("cleanup_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int validate_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("validate_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int is_valid_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_valid_name", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_ident(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_ident", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_visible_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_visible_name", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_uname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_uname", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int extract_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("extract_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int hide_strlit_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("hide_strlit_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int show_strlit_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("show_strlit_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_debug_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_debug_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_debug_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_debug_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_debug_names(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_debug_names", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_debug_name_ea_r(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_debug_name_ea_r", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int add_dummy_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_dummy_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_dummy_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_dummy_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_auto", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int make_name_user(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_name_user", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_visible_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_visible_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int calc_gtn_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_gtn_flags", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_struct_fields(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_struct_fields", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ea_name_ea(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_ea_name_ea", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int reorder_dummy_names(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("reorder_dummy_names", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int is_name_defined_locally(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_name_defined_locally", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_in_nlist(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_in_nlist", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_in_ilist(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_in_ilist", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_short_name_bad(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_short_name_bad", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
/* get_func_attr: seeded impl in the CORE block above. */
__declspec(dllexport) int set_func_attr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_attr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
/* get_func_flags: seeded impl in CORE block */
__declspec(dllexport) int set_func_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_flags", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clear_func_struct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("clear_func_struct", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_ranges_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_ranges_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_prev_func_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_func_addr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_func_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_func_addr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_func_bounds(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_func_bounds", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_func_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_func_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_parent_iterator_set_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("func_parent_iterator_set_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_tail_iterator_set_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("func_tail_iterator_set_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_tail_iterator_set_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("func_tail_iterator_set_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_parent_iterator_set_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("func_parent_iterator_set_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_same_func_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_same_func_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_visible_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_visible_func", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_visible_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_visible_func", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_finally_visible_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_finally_visible_func", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_chunknum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_chunknum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int remove_func_tail_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_func_tail_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int append_func_tail_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_func_tail_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_cmt_rpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = func_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("set_func_cmt_rpt", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_cmt_rpt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_cmt_rpt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_end_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_end_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int allocate_defargs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("allocate_defargs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int free_regarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("free_regarg", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_contains_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_contains_addr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_bitness(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_bitness", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_bits_u16(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_bits_u16", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_does_return_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_does_return_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int reanalyze_noret_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("reanalyze_noret_flag", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_name_if_jumpfunc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_name_if_jumpfunc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_func_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_func_end", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_cmt_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_cmt_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_cmt_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_cmt_ex", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int segtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("segtype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_segm_by_sel_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segm_by_sel_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_visible_segm_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_visible_segm_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_segm_name_buf(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_segm_name_buf", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int set_segm_name_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    unsigned long long start;
    (void)a4;
    start = seg_start_for_ptr_or_ea((void *)(uintptr_t)a1);
    if (start == BADADDR_VALUE) start = (unsigned long long)a1;
    if (shim_mutate("set_segm_name_ex", start, (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_class_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_class_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_group_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_group_selector", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_group_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_group_selector", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int sel2ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("sel2ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ea2sel(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ea2sel", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_free_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_free_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_selector", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_selector", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int sel2para(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("sel2para", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int setup_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("setup_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_segment_translation(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_segment_translation", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_segment_translations(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_segment_translations", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_end_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_end_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_start_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_start_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segm_base_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segm_base_addr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_alignment(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_alignment", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_alignment(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_alignment", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_combination(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_combination", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_combination(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_combination", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_spec_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_spec_segm", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_spec_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_spec_ea", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_visible_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_visible_segm", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_visible_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_visible_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lock_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("lock_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_segm_locked(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_segm_locked", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segm_by_name_ex(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_segm_by_name_ex", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_defsr_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_defsr_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_finally_visible_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_finally_visible_segm", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int print_insn_mnem_buf(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_insn_mnem_buf", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int print_operand_buf(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_operand_buf", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int ua_outop2(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ua_outop2", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ua_stkvar2(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ua_stkvar2", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int construct_macro2(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("construct_macro2", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_outctx(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_outctx", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_out_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_out_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_out_mnem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("outctx_t_out_mnem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int outctx_t_out_operand(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_out_operand", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_flush_outbuf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_flush_outbuf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_term_outctx(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_term_outctx", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_make_line(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_make_line", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int outctx_t_gen_printf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("outctx_t_gen_printf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int init_output_buffer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("init_output_buffer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int term_output_buffer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("term_output_buffer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int MakeLine(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("MakeLine", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_output_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_output_ptr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_output_curline(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_output_curline", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int OutMnem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("OutMnem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int OutChar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("OutChar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int OutLine(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("OutLine", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_snprintf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_snprintf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_symbol_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_symbol_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int out_long(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("out_long", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dtype_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_dtype_flag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dtype_by_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_dtype_by_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_floating_dtype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_floating_dtype", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_insn_here(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_insn_here", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int decode_insn_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("decode_insn_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_call(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_call", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_call_ind(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_call_ind", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_ret(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_ret", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_macro(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_macro", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_64bit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_64bit", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_is_canon_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_is_canon_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_has_prev_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_has_prev_byte", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_get_canon_feature(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_get_canon_feature", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_t_get_canon_mnem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("insn_t_get_canon_mnem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_lookback(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_lookback", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int xrefchar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("xrefchar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_dref_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_dref_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_cref_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_cref_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int del_dref_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_dref_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_cref_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_cref_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_switch_table(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_switch_table", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_switch_cases_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_switch_cases_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_cref_shift(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cref_shift", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dref_shift(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_dref_shift", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int has_insn_feature(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_insn_feature", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int free_switch_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("free_switch_info", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_switch(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_switch", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_jtable_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_jtable_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_elt_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_generic("get_elt_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_jump_table_target(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_jump_table_target", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int find_switch_references(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_switch_references", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int msg_clear(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("msg_clear", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int say_line(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("say_line", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int warning_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("warning_auto", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int nomem(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("nomem", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vwarning(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vwarning", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vinfo", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int info_auto(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("info_auto", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_cursor_pos(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cursor_pos", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_curplace(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_curplace", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int jumpto_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("jumpto_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int jumpto_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("jumpto_addr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
/* ui_* and ask_*_q flat resolvers: no UI exists in the Wine shim, so
 * these keep their documented real-body 0 defaults (no host
 * forwarding; jumpto() above is the forwarded cursor spelling). */
__declspec(dllexport) int ui_jump(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ui_jump", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_yn_q(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_yn_q", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_file", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_buttons_q(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_buttons_q", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_text(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("ask_text", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int ask_str_def(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("ask_str_def", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int ask_long_def(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_long_def", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_addr_def(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_addr_def", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ask_form(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ask_form", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_form(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_form", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_form(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_form", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_named_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("choose_named_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int choose_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_enum", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_srch(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_srch", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_struc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("choose_struc", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int open_tform(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_tform", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_tform(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_tform", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int switchto_tform(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("switchto_tform", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_current_tform(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_current_tform", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_custom_icon(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_custom_icon", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int free_custom_icon(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("free_custom_icon", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_dock_pos(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_dock_pos", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_dock_pos(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_dock_pos", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_menu(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_menu", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delete_menu(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("delete_menu", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_toolbar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_toolbar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delete_toolbar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("delete_toolbar", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_tform(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_tform", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int open_pseudocode_view(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("open_pseudocode_view", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_pseudocode_view(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_pseudocode_view", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_opnum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_opnum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int view_range_refresh(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("view_range_refresh", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int refresh_view(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("refresh_view", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_viewer_place(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_viewer_place", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int jumpto_custom_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("jumpto_custom_viewer", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_custom_viewer_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_custom_viewer_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_custom_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_custom_viewer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int close_viewer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("close_viewer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_viewer_place(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_viewer_place", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int linearray_t_beginning(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("linearray_t_beginning", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int linearray_t_ending(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("linearray_t_ending", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int linearray_t_set_place(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("linearray_t_set_place", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int simpleline_place_t_get_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("simpleline_place_t_get_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clr_cancelled(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("clr_cancelled", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_refresh_requested(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_refresh_requested", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int show_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("show_addr", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int process_pending_ui_messages(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("process_pending_ui_messages", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int execute_sync(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("execute_sync", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int execute(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("execute", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delete_menu_item(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("delete_menu_item", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int process_ui_action_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("process_ui_action_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ea_viewer_history_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ea_viewer_history_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_idb_event(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_idb_event", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_chooser_widget(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_chooser_widget", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_view_renderer_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_view_renderer_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_kernel_version_64(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_kernel_version_64", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_exe_file(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_exe_file", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_file_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_file_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_and_run_plugin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_and_run_plugin", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int run_plugin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("run_plugin", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_plugin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_plugin", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unload_plugin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("unload_plugin", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_plugin_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_plugin_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int invoke_plugin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("invoke_plugin", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int dbg_appcall(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("dbg_appcall", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fileregions_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fileregions_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_fileregion_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fileregion_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plugin_t_run(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("plugin_t_run", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plugin_t_init(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("plugin_t_init", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int plugin_t_term(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("plugin_t_term", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_database_ext(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_database_ext", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_ida_library(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_ida_library", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_database_loaded(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_database_loaded", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int flush_buffers_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("flush_buffers_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_ids_module(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_ids_module", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_archive_path(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_archive_path", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int build_loaders_list(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("build_loaders_list", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int load_loader_module(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("load_loader_module", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ids_filename(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_ids_filename", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int tinfo_t_get_realtype_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_realtype_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_get_size_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_size_ex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_ordinal", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_typedef(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_is_typedef", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_is_forward_decl(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_forward_decl", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_const(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_const", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_volatile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_volatile", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_complex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_complex", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_varstruct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_varstruct", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_udt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_udt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_floating(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_floating", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_integral(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_integral", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_arithmetic(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_arithmetic", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_scalar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_scalar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_void(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_void", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_bool(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_bool", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_char(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_char", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_int(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_int", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_uint(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_uint", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_unknown(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_unknown", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_bitfield(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_bitfield", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_type_by_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_type_by_tid", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_get_tid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_tid", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_final_element(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_final_element", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_array_element(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_array_element", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_ptrarr_object(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_ptrarr_object", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_pointed_object(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_pointed_object", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_nargs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_nargs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_rettype(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("tinfo_t_get_rettype", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int tinfo_t_get_arg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_arg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_remove_ptr_or_array(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_remove_ptr_or_array", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_clr_const_volatile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_clr_const_volatile", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_udt_nmembers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_udt_nmembers", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_find_udm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_find_udm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_udm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_udm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_pvoid(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_pvoid", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_is_paf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_is_paf", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tinfo_t_get_sign(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_get_sign", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_type_ordinal(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_type_ordinal", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_type_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_type_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int read_tinfo_bitfield_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("read_tinfo_bitfield_value", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int write_tinfo_bitfield_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("write_tinfo_bitfield_value", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_udm_by_fullname(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_udm_by_fullname", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int calc_tinfo_gaps(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_tinfo_gaps", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int remove_pointer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_pointer", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int copy_tinfo_t(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("copy_tinfo_t", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_tinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_tinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_once_tinfo_and_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_once_tinfo_and_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int apply_tinfo_to_stkarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_tinfo_to_stkarg", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int print_decls(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_decls", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int deref_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("deref_ptr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_type_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_type_flags", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_const(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_const", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_volatile(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_volatile", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_void(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_void", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_unknown(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_unknown", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_ptr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_complex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_complex", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_struct(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_struct", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_union(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_union", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_enum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_arithmetic(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_arithmetic", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_floating(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_floating", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_integral(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_integral", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_int(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_int", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_char(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_char", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_bool(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_bool", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_array(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_array", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_func", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_compiler_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_compiler_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_compiler_abbr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_compiler_abbr", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_abi_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_abi_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int set_abi_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_abi_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int default_compiler(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("default_compiler", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_compiler(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_compiler", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_compiler_id(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_compiler_id", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_type_sue(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_type_sue", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hexrays_version_string(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_hexrays_version_string", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int is_hexrays_func(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_hexrays_func", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mark_cfunc_dirty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("mark_cfunc_dirty", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clear_cached_cfunc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("clear_cached_cfunc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int decompile_snippet(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("decompile_snippet", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_ctree_root(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_ctree_root", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ctree_item_t_get_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("ctree_item_t_get_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cexpr_t_is_call(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cexpr_t_is_call", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int citem_t_is_expr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("citem_t_is_expr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int citem_t_get_opname(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("citem_t_get_opname", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_lvars(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_get_lvars", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_warnings(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_get_warnings", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_pseudocode_text(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("cfunc_t_get_pseudocode_text", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int cfunc_t_user_cmts_begin(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_user_cmts_begin", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_user_cmts_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_user_cmts_end", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_remove_unused_labels(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_remove_unused_labels", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_get_user_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfunc_t_get_user_cmt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int cfunc_t_set_user_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("cfunc_t_set_user_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_t_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("lvar_t_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int lvar_t_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("lvar_t_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int lvar_t_location(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_t_location", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_t_width(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_t_width", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_t_is_stk_var(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_t_is_stk_var", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_t_is_reg_var(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_t_is_reg_var", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_t_is_arg_var(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_t_is_arg_var", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_ctree_to_disasm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_ctree_to_disasm", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int vdui_t_get_func_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("vdui_t_get_func_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ui_set_call_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("ui_set_call_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int ui_get_udc_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("ui_get_udc_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int negated_relation(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("negated_relation", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int swap_relation(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("swap_relation", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int inverse_relation(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inverse_relation", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void *microcode_t_get_mba(void *blk_v, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mblock_t *blk = shim_mblock_ours(blk_v);
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (shim_mba_ours(blk_v)) return blk_v;
    if (blk) return blk->mba;
    if (shim_generic("microcode_t_get_mba", (unsigned long long)(uintptr_t)blk_v, (unsigned long long)a2, &dec, NULL)) return (void *)(uintptr_t)dec;
    return NULL;
}
__declspec(dllexport) int minsn_t_is_call(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("minsn_t_is_call", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int minsn_t_is_ret(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("minsn_t_is_ret", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int minsn_t_is_jmp(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("minsn_t_is_jmp", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_verify(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mba_ours((const void *)(uintptr_t)a1)) return 1; /* fabricated stub: consistent by construction */
    if (shim_generic("mba_t_verify", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_build_graph(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (mba) {
        /* Types were derived from wire P/S edges in shim_mba_build_from_wire. */
        (void)shim_mblock_ours(mba->blocks);
        return 0; /* MERR_OK */
    }
    if (shim_generic("mba_t_build_graph", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_dump(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mba_ours((const void *)(uintptr_t)a1)) return 0; /* stub: no dump file */
    if (shim_generic("mba_t_dump", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_mark_chains_dirty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mba_ours((const void *)(uintptr_t)a1)) return 0; /* no chains in the stub */
    if (shim_generic("mba_t_mark_chains_dirty", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_term(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (mba) {
        mba->maturity = 0; /* MMAT_ZERO; storage stays (slot rotation) */
        return 0;
    }
    if (shim_generic("mba_t_term", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_optimize_local(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (mba) {
        shim_mba_advance(mba, 3); /* MMAT_LOCOPT */
        return 0; /* number of changes: none */
    }
    if (shim_generic("mba_t_optimize_local", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int mba_t_optimize_global(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    shim_mba_t *mba = shim_mba_ours((const void *)(uintptr_t)a1);
    long long dec = 0;
    (void)a4;
    if (mba) {
        shim_mba_advance(mba, 7); /* MMAT_GLBOPT3 */
        return 0; /* MERR_OK */
    }
    if (shim_generic("mba_t_optimize_global", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qstring_c_str(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("qstring_c_str", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int qstring_length(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_length", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qstring_clear(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_clear", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qstring_resize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_resize", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qstring_append(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_append", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_first_fixup_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_fixup_seg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_fixup_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fixup_seg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int contains_fixups(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("contains_fixups", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int fixup_data_t_get_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("fixup_data_t_get_value", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_struc_frame(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struc_frame", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_frame_member_by_id(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_frame_member_by_id", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_funcarg_off(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_funcarg_off", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int lvar_off_to_frame_off(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("lvar_off_to_frame_off", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_by_frame(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_by_frame", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_frame_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_frame_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_frame_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_frame_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_frame_member_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_frame_member_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int rename_frame_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("rename_frame_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_special_frame_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_special_frame_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_funcarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_funcarg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int frame_off_args(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("frame_off_args", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int frame_off_retaddr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("frame_off_retaddr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int frame_off_savregs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("frame_off_savregs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int frame_off_lvars(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("frame_off_lvars", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_entry(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_entry", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
/* Allocator family (pro.h:821-824): plain malloc domain, uninitialized
 * like IDA's qalloc. Shim-side qstring/qvector buffers are malloc'd, so
 * plugin-inline qvector code realloc'ing/freeing them through these
 * exports (layouts report §7 single-allocator rule) stays consistent. */
__declspec(dllexport) void qfree(void *ptr) { free(ptr); }
__declspec(dllexport) void *qalloc(size_t size) { return malloc(size); }
__declspec(dllexport) void *qrealloc(void *ptr, size_t size) { return realloc(ptr, size); }
__declspec(dllexport) void *qcalloc(size_t nitems, size_t itemsize) { return calloc(nitems, itemsize); }
__declspec(dllexport) void *xrealloc(void *ptr, size_t size) { return realloc(ptr, size); }
/* pro.h:825: char *qstrdup(const char *), malloc domain like qalloc
 * above (callers qfree() the result); NULL in -> NULL out. */
__declspec(dllexport) char *qstrdup(const char *str) {
    return str ? _strdup(str) : NULL;
}
/* pro.h qstrlen/qstrcmp: pure string computes over caller buffers
 * the host generic verb cannot see (it forwarded pointer values as
 * addresses and always answered 0). NULL/unreadable -> 0 (qstrlen)
 * resp. strcmp treats NULL as "" (qstrcmp/qstricmp differ from the
 * SDK inline, which would crash; guarded like qstrdup above). */
static const char *shim_qstr_or_empty(unsigned long long p) {
    const char *s = (const char *)(uintptr_t)p;
    return (s && ptr_readable(s, 1)) ? s : "";
}
__declspec(dllexport) size_t qstrlen(const char *s) {
    if (!s || !ptr_readable(s, 1)) return 0;
    return strlen(s);
}
__declspec(dllexport) int qstrcmp(const char *s1, const char *s2) {
    return strcmp(shim_qstr_or_empty((unsigned long long)(uintptr_t)s1),
                  shim_qstr_or_empty((unsigned long long)(uintptr_t)s2));
}
__declspec(dllexport) int qstricmp(const char *s1, const char *s2) {
    const char *a = shim_qstr_or_empty((unsigned long long)(uintptr_t)s1);
    const char *b = shim_qstr_or_empty((unsigned long long)(uintptr_t)s2);
    while (*a && *b) {
        int ca = (*a >= 'A' && *a <= 'Z') ? *a + 32 : (unsigned char)*a;
        int cb = (*b >= 'A' && *b <= 'Z') ? *b + 32 : (unsigned char)*b;
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}
/* Legacy qmem* (no SDK 9x declaration): caller-buffer computes
 * with the traditional (dst, src, n) shapes, guarded by
 * ptr_readable so a wrong-order call cannot fault the shim. */
__declspec(dllexport) void *qmemcpy(void *dst, const void *src, size_t n) {
    if (!dst || !src || !ptr_readable(dst, n) || !ptr_readable(src, n)) return NULL;
    return memcpy(dst, src, n);
}
__declspec(dllexport) void *qmemset(void *dst, int c, size_t n) {
    if (!dst || !ptr_readable(dst, n)) return NULL;
    return memset(dst, c, n);
}
__declspec(dllexport) void *qmemmove(void *dst, const void *src, size_t n) {
    if (!dst || !src || !ptr_readable(dst, n) || !ptr_readable(src, n)) return NULL;
    return memmove(dst, src, n);
}
__declspec(dllexport) char *qstpncpy(char *dst, const char *src, size_t dstsize) {
    size_t i = 0;
    if (!dst || !src || dstsize == 0 || !ptr_readable(dst, dstsize) || !ptr_readable(src, 1))
        return dst;
    while (i + 1 < dstsize && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
    return dst + i;
}
__declspec(dllexport) int qvsnprintf(char *buffer, size_t n, const char *format, va_list va) {
    if (!format || (buffer && !ptr_readable(buffer, n))) return -1;
    return vsnprintf(buffer, n, format, va);
}
__declspec(dllexport) int qsnprintf_ascii(char *buffer, size_t n, const char *format, ...) {
    va_list ap;
    int rc;
    if (!format || (buffer && !ptr_readable(buffer, n))) return -1;
    va_start(ap, format);
    rc = vsnprintf(buffer, n, format, ap);
    va_end(ap);
    return rc;
}
__declspec(dllexport) int qerrcode(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qerrcode", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qexit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qexit", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_qerrno(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_qerrno", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_qerrno(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_qerrno", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int qstrerror(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstrerror", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tag_remove_cstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tag_remove_cstr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int tag_addr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tag_addr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_prefix_color(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_prefix_color", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_bg_color(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_bg_color", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_tag_color(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tag_color", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int skip_utf8(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("skip_utf8", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int str2user(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("str2user", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int user2str(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("user2str", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int parse_json(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("parse_json", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int serialize_json(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("serialize_json", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int gen_use_arg_tinfos(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("gen_use_arg_tinfos", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_c_cpp_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("calc_c_cpp_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
/* pro.h:2211: realloc vec->array to cnt elements, vec->alloc = cnt. */
__declspec(dllexport) void *qvector_reserve(void *vec, void *old, size_t cnt, size_t elsize) {
    shim_cqvec_t *v = (shim_cqvec_t *)vec;
    void *np = NULL;
    (void)old;
    if (!v || !elsize || cnt > ((size_t)-1) / elsize) return NULL;
    np = realloc(v->array, cnt * elsize);
    if (np) v->alloc = cnt;
    return np;
}
__declspec(dllexport) int qvector_resize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qvector_resize", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int begin_type_updating(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("begin_type_updating", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int end_type_updating(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("end_type_updating", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int begin_type_updating_utterly(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("begin_type_updating_utterly", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int validate_idb_names(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("validate_idb_names", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int get_bytes_and_mask(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bytes_and_mask", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_bytes_with_mask(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bytes_with_mask", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_strlit_contents_utf8(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_strlit_contents_utf8", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_utf8_contents(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_utf8_contents", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_enum_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_enum_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_width(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_width", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_flag", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member_by_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_enum_member_by_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_enum_member_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member_enum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member_bmask(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member_bmask", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_member_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_enum_member_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_enum_member_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_member_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int getn_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getn_enum", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_idx(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_idx", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_enum", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_enum", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_flag", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_bf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_bf", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_width(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_width", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_enum_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_enum_member", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_member_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_member_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_enum_member_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_enum_member_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_bmask_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_bmask_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_bmask_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_bmask_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_bmask_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_bmask_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_bmask_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_bmask_cmt", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_bf(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_bf", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_enum_id(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_enum_id", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_enum_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_prev_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_enum_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int for_all_enum_members(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("for_all_enum_members", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int choose_enum_by_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("choose_enum_by_value", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_first_serial_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_serial_enum_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_last_serial_enum_member(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_last_serial_enum_member", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_first_seg_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_seg_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_seg_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_seg_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_defsr_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_defsr_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t inf_get_main_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("inf_get_main_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_cref_to_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_cref_to_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_cref_to_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_cref_to_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_cref_from_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_cref_from_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_cref_from_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_cref_from_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_dref_to_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_dref_to_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_dref_to_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_dref_to_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_dref_from_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_dref_from_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_dref_from_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_dref_from_ex", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_fcref_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_fcref_from", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_fcref_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fcref_from", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_first_fcref_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_fcref_to", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_next_fcref_to(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fcref_to", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_fcref_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fcref_qty", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_cref_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cref_qty", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_dref_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_dref_qty", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) void * get_next_func_addr_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_func_addr_ptr", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * getseg_ex(shim_ea_t ea) {
    return getseg(ea);
}
__declspec(dllexport) void * get_func_ex(shim_ea_t ea) {
    return get_func(ea);
}
__declspec(dllexport) void * getnseg_ex(int n) {
    return getnseg(n);
}
__declspec(dllexport) void * get_idati_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idati_ptr", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * get_qerrno_ptr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_qerrno_ptr", a1, a2, &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * qnew(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qnew", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
/* pro.h:2194-2201: qalloc/qrealloc, abort on failure (a C shim cannot
 * throw the SDK's C++ exception compatibly; abort() is the documented
 * "or_throw" contract here). Uninitialized, like qalloc. */
__declspec(dllexport) void *qalloc_or_throw(size_t size) {
    void *p = malloc(size);
    if (!p) abort();
    return p;
}
__declspec(dllexport) void *qrealloc_or_throw(void *ptr, size_t size) {
    void *p = realloc(ptr, size);
    if (!p) abort();
    return p;
}
__declspec(dllexport) void * netnode_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    unsigned long long id = a1;
    (void)a2;
    (void)a3;
    (void)a4;
    if (id == 0) {
        id = 1;
        while (shim_netnode_exists(id)) id++;
    }
    shim_netnode_register(id);
    return (void *)(uintptr_t)id;
}
__declspec(dllexport) void * simpleline_place_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("simpleline_place_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * qstring_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * qstring_from_cstr(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("qstring_from_cstr", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * tinfo_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("tinfo_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * udm_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("udm_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * udt_type_data_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("udt_type_data_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * func_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * opinfo_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("opinfo_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * insn_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * op_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * cfuncptr_t_new(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("cfuncptr_t_new", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}

/* ---- CORE tier (ida-api-gaps.txt) remaining names: macro stubs ----
 * Safe defaults only (1 for add_* success_t no-ops, BADADDR for
 * *_ea/find_/next_/prev_, NULL for getn_*, else 0/false). No host
 * state is mutated; seeded/host-backed CORE names are implemented
 * in the CORE block above (get_16bit/32bit/64bit, segment/func
 * ea lookups, get_func_flags/get_func_cmt, operands, names). */
__declspec(dllexport) int get_cp_validity(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_cp_validity", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_current_idasgn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_current_idasgn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_data_format", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_data_formats(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_data_formats", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_data_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_data_type", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_custom_data_types(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_custom_data_types", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_data_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_data_value", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_debug_names(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_debug_names", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_fchunk_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_fchunk_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_first_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_hidden_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_first_hidden_range_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_first_hidden_range_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_flags_by_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_flags_by_size", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_flags_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_flags_ex", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_forced_operand(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_forced_operand", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_func_bitness_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_bitness_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t get_func_chunknum_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_chunknum_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_func_entry_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_entry_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_entry_info_by_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_entry_info_by_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_func_ranges_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_ranges_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_func_regarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_regarg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_regarg_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_regarg_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_regargs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_regargs", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_tail_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_tail_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_tail_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_tail_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_func_tails(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_func_tails", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hidden_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hidden_range_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hidden_range_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hidden_range_info_by_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hidden_range_info_by_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hidden_range_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hidden_range_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_hidden_range_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_hidden_range_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idasgn_desc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idasgn_desc", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idasgn_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idasgn_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_idasgn_title(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_idasgn_title", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_immvals(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_immvals", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_last_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_last_hidden_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_last_hidden_range_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_last_hidden_range_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_manual_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_manual_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_mapping(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_mapping", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_mappings_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_mappings_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_name_expr(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_name_expr", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_next_fchunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fchunk", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_next_fchunk_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fchunk_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_next_fchunk_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_fchunk_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_next_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_hidden_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_next_hidden_range_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_next_hidden_range_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_nice_colored_name(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_nice_colored_name", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_opinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_opinfo", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_possible_item_varsize(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_possible_item_varsize", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_predef_insn_cmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_predef_insn_cmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_prev_fchunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_fchunk", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_prev_fchunk_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_fchunk_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_prev_fchunk_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_fchunk_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_prev_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_hidden_range", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_prev_hidden_range_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_prev_hidden_range_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_segment_class(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_class", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t get_segment_cmt_by_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_cmt_by_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int get_segment_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_info", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_info_by_num(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_info_by_num", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_para(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_para", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_segment_translations(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_segment_translations", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_selector_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_selector_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_spoiled_reg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_spoiled_reg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_stroff_path(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_stroff_path", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_struct_operand(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("get_struct_operand", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int get_tail_owner(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tail_owner", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tail_referer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tail_referer", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tail_referer_qty(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tail_referer_qty", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_tail_referers(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_tail_referers", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int get_zero_ranges(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("get_zero_ranges", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_cp_validity(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_cp_validity", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_debug_names(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_debug_names", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_forced_operand(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_forced_operand", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t set_func_cmt_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_cmt_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int set_func_entry_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_entry_info", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_func_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_func_flag", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_function_name_if_jumpfunc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_function_name_if_jumpfunc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_immd(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_immd", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_lzero(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_lzero", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_manual_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_manual_insn", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_op_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_op_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_opinfo(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_opinfo", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int set_segment_addressing(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_addressing", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t set_segment_base_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_base_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int set_segment_class(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_class", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t set_segment_cmt_by_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_cmt_by_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int set_segment_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_segment_info", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t set_tail_owner_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_tail_owner_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t set_visible_func_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_visible_func_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int set_visible_segment(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("set_visible_segment", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int can_define_item(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("can_define_item", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t has_external_refs_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_external_refs_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int has_jump_or_flow_xref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("has_jump_or_flow_xref", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_attached_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_attached_custom_data_format", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_char(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_char", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_custfmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_custfmt", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_defarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_defarg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_enum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_enum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_fltnum(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_fltnum", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_forced_operand(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_forced_operand", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t is_func_locked_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_func_locked_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int is_function_tail(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_function_tail", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_manual(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_manual", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_manual_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_manual_insn", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t is_name_defined_locally_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_name_defined_locally_ea", a1, a2, &dec, NULL)) return (unsigned long long)dec;
    return BADADDR_VALUE;
}
__declspec(dllexport) int is_numop(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_numop", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_off(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_off", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_same_fchunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_same_fchunk", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_same_segment(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_same_segment", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_seg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_seg", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_segment_locked(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_segment_locked", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stkvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stkvar", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_stroff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_stroff", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_suspop(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_suspop", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_valid_cp(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_valid_cp", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_valid_typename(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_valid_typename", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int is_weak_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a3;
    (void)a4;
    if (a1 != 0 && shim_generic("is_weak_name", a1, a2, &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int add_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_byte", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_dword(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_dword", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_func_regarg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_func_regarg", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_function_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_function_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_hidden_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_mapping(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_mapping", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_qword(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_qword", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_segment_ex(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_segment_ex", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int add_word(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("add_word", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int calc_dataseg(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_dataseg", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_idasgn_state(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_idasgn_state", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_max_item_end(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_max_item_end", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int calc_thunk_function_target(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("calc_thunk_function_target", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_16bit_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_16bit_data", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_32bit_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_32bit_data", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int create_xrefs_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("create_xrefs_from", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_hidden_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_idasgn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_idasgn", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_mapping(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_mapping", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int del_value(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("del_value", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delete_all_xrefs_from(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("delete_all_xrefs_from", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int delete_switch_table(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("delete_switch_table", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t find_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_byte", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_byter(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_byter", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_custom_data_format", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_custom_data_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_custom_data_type", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_free_chunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_free_chunk", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t find_function_bounds(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("find_function_bounds", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t next_chunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("next_chunk", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t next_that(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("next_that", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t next_visea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("next_visea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t prev_chunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("prev_chunk", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t prev_that(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("prev_that", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t prev_visea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("prev_visea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int print_fpval(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_fpval", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int print_strlit_type(char *buf, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    int n;
    (void)a4;
    n = shim_generic_buf("print_strlit_type", buf, a2, a3, &dec);
    return n >= 0 ? n : (int)dec;
}
__declspec(dllexport) int adjust_segment_diff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("adjust_segment_diff", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t adjust_segment_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("adjust_segment_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int allocate_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("allocate_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t append_func_tail_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("append_func_tail_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int apply_startup_sig(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("apply_startup_sig", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int attach_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("attach_custom_data_format", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t change_segment_status_by_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("change_segment_status_by_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int change_storage_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("change_storage_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int chunk_size(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("chunk_size", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int chunk_start(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("chunk_start", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int clr_lzero(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("clr_lzero", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int correct_address(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("correct_address", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int detach_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("detach_custom_data_format", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int determine_rtl(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("determine_rtl", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int disable_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("disable_flags", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t dummy_name_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("dummy_name_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int enable_flags(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("enable_flags", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int enumerate_segments_with_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("enumerate_segments_with_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t enumerate_segments_with_selector_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("enumerate_segments_with_selector_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int enumerate_selectors(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("enumerate_selectors", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int equal_bytes(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("equal_bytes", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int format_charlit(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("format_charlit", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_item_iterator_decode_preceding_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_item_iterator_decode_preceding_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_item_iterator_decode_prev_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_item_iterator_decode_prev_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_item_iterator_next(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_item_iterator_next", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_item_iterator_prev(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_item_iterator_prev", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int func_item_iterator_succ(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("func_item_iterator_succ", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_item_iterator_decode_preceding_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_item_iterator_decode_preceding_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_item_iterator_decode_prev_insn(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_item_iterator_decode_prev_insn", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_item_iterator_next(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_item_iterator_next", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_item_iterator_prev(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_item_iterator_prev", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_item_iterator_succ(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_item_iterator_succ", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_first(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_first", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_last(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_last", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_next(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_next", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_parent(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_parent", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_prev(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_prev", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_parent_iterator_set(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_parent_iterator_set", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_chunk(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_chunk", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_first(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_first", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_last(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_last", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_main(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_main", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_next(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_next", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_prev(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_prev", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int function_tail_iterator_set(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("function_tail_iterator_set", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t function_tail_iterator_set_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("function_tail_iterator_set_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int function_tail_iterator_set_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("function_tail_iterator_set_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) void * getn_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getn_hidden_range", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) void * getn_selector(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("getn_selector", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (void *)dec;
    return NULL;
}
__declspec(dllexport) int insn_add_cref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("insn_add_cref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int insn_add_dref(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("insn_add_dref", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int insn_add_off_drefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("insn_add_off_drefs", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 1;
}
__declspec(dllexport) int insn_create_op_data(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_create_op_data", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_create_stkvar(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_create_stkvar", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_get_next_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_get_next_byte", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_get_next_dword(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_get_next_dword", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_get_next_qword(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_get_next_qword", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int insn_get_next_word(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("insn_get_next_word", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int iterate_func_chunks(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("iterate_func_chunks", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t iterate_func_chunks_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("iterate_func_chunks_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t lock_func_range_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("lock_func_range_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) shim_ea_t lock_segment_by_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("lock_segment_by_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int make_listing_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("make_listing_name", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t map_code_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("map_code_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int move_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("move_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int move_segment(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("move_segment", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int nbits(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("nbits", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int num_flag(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("num_flag", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_adds_xrefs(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_adds_xrefs", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int op_based_stroff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("op_based_stroff", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int op_custfmt(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("op_custfmt", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int parse_binpat_str(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("parse_binpat_str", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) shim_ea_t reanalyze_function_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("reanalyze_function_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int rebuild_nlist(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("rebuild_nlist", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int regarg_t__compare(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("regarg_t__compare", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int register_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("register_custom_data_format", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int register_custom_data_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("register_custom_data_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t remove_func_tail_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("remove_func_tail_ea", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int revert_byte(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("revert_byte", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int segm_adjust_diff(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("segm_adjust_diff", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) shim_ea_t segm_adjust_ea(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("segm_adjust_ea", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (dec == 0 ? BADADDR_VALUE : (unsigned long long)dec);
    return BADADDR_VALUE;
}
__declspec(dllexport) int segment_info_t__visible_name(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    const char *str = NULL;
    if (shim_generic("segment_info_t__visible_name", (unsigned long long)(a1), (unsigned long long)(a2), &dec, &str)) return (dec != 0 || !str) ? (int)dec : (int)strlen(str);
    return 0;
}
__declspec(dllexport) int std_out_segm_footer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("std_out_segm_footer", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int std_out_segment_footer(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("std_out_segment_footer", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int try_to_add_libfunc(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("try_to_add_libfunc", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unregister_custom_data_format(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("unregister_custom_data_format", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int unregister_custom_data_type(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("unregister_custom_data_type", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_hidden_range(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_hidden_range", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_hidden_range_info(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_hidden_range_info", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int update_segm(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_mutate("update_segm", (unsigned long long)(a1), (unsigned long long)(a2), (unsigned long long)(a3), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int use_mapping(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("use_mapping", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
__declspec(dllexport) int visit_patched_bytes(shim_ea_t a1, shim_ea_t a2, shim_ea_t a3, shim_ea_t a4) {
    long long dec = 0;
    (void)a4;
    if (shim_generic("visit_patched_bytes", (unsigned long long)(a1), (unsigned long long)(a2), &dec, NULL)) return (int)dec;
    return 0;
}
static void add_sym(unsigned long long addr, const char *name) {
    if (nsyms == symcap) {
        symcap = symcap ? symcap * 2 : 1024;
        syms = (sym_entry *)realloc(syms, symcap * sizeof(sym_entry));
        if (!syms) exit(3);
    }
    syms[nsyms].addr = addr;
    syms[nsyms].name = _strdup(name);
    nsyms++;
}

static void seed_func(unsigned long long start, unsigned long long end, const char *name) {
    if (nfuncs == funccap) {
        funccap = funccap ? funccap * 2 : 256;
        funcs = (func_entry *)realloc(funcs, funccap * sizeof(func_entry));
        if (!funcs) exit(3);
    }
    funcs[nfuncs].start = start;
    funcs[nfuncs].end = end;
    funcs[nfuncs].name = _strdup(name ? name : "");
    nfuncs++;
}

static void add_seg(unsigned long long start, unsigned long long end,
                    unsigned int perm, const char *name) {
    if (nsegs == segcap) {
        segcap = segcap ? segcap * 2 : 64;
        segs = (seg_entry *)realloc(segs, segcap * sizeof(seg_entry));
        if (!segs) exit(3);
    }
    segs[nsegs].start = start;
    segs[nsegs].end = end;
    segs[nsegs].perm = perm;
    segs[nsegs].name = _strdup(name ? name : "");
    nsegs++;
}

static void add_xref(unsigned long long from, unsigned long long to, int type) {
    if (nxrefs == xrefcap) {
        xrefcap = xrefcap ? xrefcap * 2 : 1024;
        xrefs = (xref_entry *)realloc(xrefs, xrefcap * sizeof(xref_entry));
        if (!xrefs) exit(3);
    }
    xrefs[nxrefs].from = from;
    xrefs[nxrefs].to = to;
    xrefs[nxrefs].type = type;
    nxrefs++;
}

/* ---- C++ plugmod_t dispatch ----
 * Modern plugins: plugin_t.init() returns a plugmod_t* instead of a
 * legacy int status. NULL and (plugmod_t*)2 (PLUGIN_KEEP) mean "keep
 * the legacy term/run pointers"; any other plausible pointer is a
 * heap/static object whose virtual run() must be called for `run`
 * and whose deleting destructor must run for `term` (the legacy
 * plugin_t term/run slots are then ignored, as in real IDA).
 *
 * Vtable layouts (vtbl = *(void ***)obj); slots follow declaration
 * order. IDA 9.x idp.hpp plugmod_t (v9.0.0-release:2125-2143)
 * declares virtual run(size_t) BEFORE virtual ~plugmod_t(), so
 * header-built objects are:
 *   Itanium: vtbl[-2]=offset-to-top (0 or small), vtbl[-1]=type_info*,
 *     vtbl[0]=run, vtbl[1]=complete dtor, vtbl[2]=deleting dtor.
 *   MSVC: vtbl[-1]=COL* (dword@COL = 0 on x86 / 1 on x64),
 *     vtbl[0]=run, vtbl[1]=scalar deleting dtor.
 * Legacy corpus plugins (old plugin_t layout) declare the dtor
 * first, permuting both layouts ([complete,deleting,run] /
 * [scalar-deleting,run]); g_plugmod_header_order, set from the
 * detected plugin_t layout, selects the permutation. Slot orders
 * verified against MinGW-GCC 13 (Itanium) and Clang's Microsoft ABI
 * vtable emission for both declaration orders.
 * Every pointer read is preceded by a VirtualQuery readability check
 * (MinGW has no __try/__except); on any doubt we log via the normal
 * `log [shim] ...` line (the host collects these into init/run logs)
 * and fall back to the legacy function pointers instead of calling
 * through a guessed slot. */

static void *g_plugmod = NULL;

enum {
    PLUGMOD_ABI_UNKNOWN = 0,
    PLUGMOD_ABI_ITANIUM = 1,
    PLUGMOD_ABI_MSVC = 2
};
static int g_plugmod_abi = PLUGMOD_ABI_UNKNOWN;
/* 1 when the plugin uses the IDA 9.x plugin_t layout (header-order
 * plugmod vtables above); 0 for legacy-corpus layout. */
static int g_plugmod_header_order = 1;
static int g_plugin_layout_9x = 1;

static void shim_log(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    log_line("log", buf);
}

/* 1 if [ptr, ptr+len) lies entirely in committed, readable pages.
 * Callers must use this (not a bare deref) for plugin-supplied data;
 * it is the MinGW substitute for a __try guard. */
static int ptr_readable(const void *ptr, size_t len) {
    const unsigned char *p = (const unsigned char *)ptr;
    const unsigned char *end;
    MEMORY_BASIC_INFORMATION mbi;
    if (!p || len == 0) return 0;
    end = p + (len - 1);
    if (end < p) return 0;
    while (p <= end) {
        const unsigned char *region_end;
        DWORD prot;
        if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        prot = mbi.Protect & ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
        if (prot != PAGE_READONLY && prot != PAGE_READWRITE &&
            prot != PAGE_WRITECOPY && prot != PAGE_EXECUTE_READ &&
            prot != PAGE_EXECUTE_READWRITE && prot != PAGE_EXECUTE_WRITECOPY)
            return 0;
        region_end = (const unsigned char *)mbi.BaseAddress + mbi.RegionSize;
        if (region_end <= p) return 0;
        p = region_end;
    }
    return 1;
}

static int ptr_executable(const void *ptr) {
    MEMORY_BASIC_INFORMATION mbi;
    DWORD prot;
    if (!ptr) return 0;
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    prot = mbi.Protect & ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    return prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
           prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
}

static int str_is_printable(const char *s) {
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 128; i++) {
        unsigned char c;
        if (!ptr_readable(s + i, 1)) return 0;
        c = (unsigned char)s[i];
        if (c == 0) return i > 0;
        if (c < 0x20 || c >= 0x7f) return 0;
    }
    return 0;
}

/* plugin_t layout detection/normalization. A 9.x struct is only
 * accepted when every field is plausible under that layout (version
 * in IDP_INTERFACE_VERSION range, flags within PLUGIN_* bits
 * (loader.hpp: 0x0001..0x0100 plus PLUGIN_SCRIPTED 0x8000), init
 * non-NULL executable, term/run NULL-or-executable, strings
 * NULL-or-printable) and the legacy reading is not also plausible;
 * anything else keeps the legacy corpus interpretation (the
 * pre-fix behaviour), copied into g_plugnorm. */
static plugin_t g_plugnorm;

static int raw_str_ok(const char *s) {
    size_t i;
    if (!s) return 1;
    for (i = 0; i < 128; i++) {
        unsigned char c;
        if (!ptr_readable(s + i, 1)) return 0;
        c = (unsigned char)s[i];
        if (c == 0) return 1;
        if (c < 0x20 || c >= 0x7f) return 0;
    }
    return 0;
}

static int raw_fn_ok(uintptr_t fn) {
    return !fn || ptr_executable((const void *)fn);
}

static int raw_flags_ok(int flags) {
    return (flags & ~0x81ff) == 0;
}

static plugin_t *normalize_plugin(plugin_t *plug) {
    plugin_t cand9;
    legacy_plugin_t cand_old;
    int ok9, ok_old;
    if (!plug || !ptr_readable(plug, sizeof(plugin_t))) {
        g_plugin_layout_9x = 0;
        g_plugmod_header_order = 0;
        return plug;
    }
    memcpy(&cand9, plug, sizeof(cand9));
    memcpy(&cand_old, plug, sizeof(cand_old));
    ok9 = cand9.version >= 100 && cand9.version <= 9999 &&
          raw_flags_ok(cand9.flags) && cand9.init != NULL &&
          raw_fn_ok((uintptr_t)cand9.init) &&
          raw_fn_ok((uintptr_t)cand9.term) &&
          raw_fn_ok((uintptr_t)cand9.run) &&
          raw_str_ok(cand9.comment) && raw_str_ok(cand9.help) &&
          raw_str_ok(cand9.wanted_name) &&
          raw_str_ok(cand9.wanted_hotkey);
    ok_old = raw_flags_ok(cand_old.flags) &&
             cand_old.version >= 0 && cand_old.version <= 9999 &&
             raw_fn_ok((uintptr_t)cand_old.init) &&
             raw_fn_ok((uintptr_t)cand_old.term) &&
             raw_fn_ok((uintptr_t)cand_old.run) &&
             raw_str_ok(cand_old.comment) && raw_str_ok(cand_old.help) &&
             raw_str_ok(cand_old.wanted_name);
    if (ok9 && !ok_old) {
        g_plugin_layout_9x = 1;
        g_plugmod_header_order = 1;
        return plug;
    }
    /* Legacy corpus (or undetermined: pre-fix interpretation). The
     * run pointer is copied as bytes: on x64 both signatures pass
     * the argument in rcx and the shim ignores run's return. */
    g_plugin_layout_9x = 0;
    g_plugmod_header_order = 0;
    memset(&g_plugnorm, 0, sizeof(g_plugnorm));
    g_plugnorm.version = cand_old.version;
    g_plugnorm.flags = cand_old.flags;
    g_plugnorm.init = cand_old.init;
    g_plugnorm.term = cand_old.term;
    memcpy(&g_plugnorm.run, &cand_old.run, sizeof(g_plugnorm.run));
    g_plugnorm.comment = cand_old.comment;
    g_plugnorm.help = cand_old.help;
    g_plugnorm.wanted_name = cand_old.wanted_name;
    g_plugnorm.wanted_hotkey = NULL;
    return &g_plugnorm;
}

static void **plugmod_vtbl(void *obj) {
    void **vtbl = NULL;
    if (!obj || !ptr_readable(obj, sizeof(void *))) return NULL;
    memcpy(&vtbl, obj, sizeof(vtbl));
    return vtbl;
}

static int plugmod_slot_ok(void **vtbl, int index, void **out_fn) {
    void *fn = NULL;
    if (!vtbl || !ptr_readable(vtbl + index, sizeof(void *))) {
        shim_log("[shim] plugmod vtbl[%d] unreadable (vtbl=%p)", index, (void *)vtbl);
        return 0;
    }
    memcpy(&fn, &vtbl[index], sizeof(fn));
    if (!fn || !ptr_executable(fn)) {
        shim_log("[shim] plugmod vtbl[%d]=%p not executable", index, fn);
        return 0;
    }
    *out_fn = fn;
    return 1;
}

static int detect_plugmod_abi(void *obj) {
    void **vtbl = plugmod_vtbl(obj);
    void *hidden = NULL;       /* vtbl[-1]: type_info* or COL* */
    intptr_t off_top = 0;      /* vtbl[-2], Itanium only */
    int offset_ok = 0, ti_vtbl_ok = 0, itanium_name_ok = 0;
    int col_sig_ok = 0, msvc_typedesc_ok = 0;
    uint32_t col_sig = 0xffffffffu;

    if (!vtbl) {
        shim_log("[shim] plugmod obj=%p unreadable vptr", obj);
        return PLUGMOD_ABI_UNKNOWN;
    }
    /* Both layouts need vtbl[-1]; Itanium also needs vtbl[-2], and
     * slots 0..2 readability is checked again at dispatch time. This
     * readability of vtbl[-2] is the "plausible" precondition for the
     * MSVC signature test below; its *value* being a small
     * offset-to-top is separately the Itanium signal. */
    if (!ptr_readable(vtbl - 2, 4 * sizeof(void *))) {
        shim_log("[shim] plugmod vtbl=%p: vtbl[-2..1] unreadable", (void *)vtbl);
        return PLUGMOD_ABI_UNKNOWN;
    }
    memcpy(&off_top, &vtbl[-2], sizeof(off_top));
    memcpy(&hidden, &vtbl[-1], sizeof(hidden));
    offset_ok = (off_top == 0) ||
                (off_top < 0 && off_top >= -(intptr_t)0x100000) ||
                (off_top > 0 && off_top < (intptr_t)0x100000);

    if (hidden && ptr_readable(hidden, 2 * sizeof(void *))) {
        void *word0 = NULL, *word1 = NULL;
        memcpy(&word0, hidden, sizeof(word0));
        memcpy(&word1, (char *)hidden + sizeof(void *), sizeof(word1));
        /* Itanium: word0 is a (__class_)type_info vtable pointer,
         * word1 is the mangled name (printable, e.g. "6MyPlug"). */
        ti_vtbl_ok = word0 && ptr_readable(word0, sizeof(void *));
        itanium_name_ok = word1 && str_is_printable((const char *)word1);
    }
    if (hidden && ptr_readable(hidden, sizeof(uint32_t))) {
        void *td = NULL;
        memcpy(&col_sig, hidden, sizeof(col_sig));
        /* MSVC COL signature: 0 (x86) / 1 (x64) as the first dword. */
        col_sig_ok = (col_sig == 0 || col_sig == 1);
        /* Extra MSVC plausibility: COL+16 is the TypeDescriptor* and
         * its name[] (after vftable+spare pointers) is printable. */
        if (col_sig_ok && ptr_readable((char *)hidden + 16, sizeof(void *))) {
            memcpy(&td, (char *)hidden + 16, sizeof(td));
            if (td && ptr_readable(td, 2 * sizeof(void *)))
                msvc_typedesc_ok = str_is_printable((char *)td + 2 * sizeof(void *));
        }
    }

    shim_log("[shim] plugmod obj=%p vtbl=%p off_top=%ld hidden=%p col_sig=%u "
             "itanium_name=%d ti_vtbl=%d offset_ok=%d msvc_typedesc=%d",
             obj, (void *)vtbl, (long)off_top, hidden, (unsigned)col_sig,
             itanium_name_ok, ti_vtbl_ok, offset_ok, msvc_typedesc_ok);

    /* Strong Itanium signature wins: a fabricated COL dword 0/1 from
     * the low half of a type_info vtable pointer must not override a
     * printable type name + readable type_info vtable + small
     * offset-to-top. */
    if (itanium_name_ok && ti_vtbl_ok && offset_ok)
        return PLUGMOD_ABI_ITANIUM;
    /* Spec rule: COL dword 0/1 with a readable/plausible vtbl[-2]
     * and no Itanium type_info signature -> MSVC. */
    if (col_sig_ok && !itanium_name_ok)
        return PLUGMOD_ABI_MSVC;
    if (col_sig_ok && msvc_typedesc_ok)
        return PLUGMOD_ABI_MSVC;
    if (itanium_name_ok && offset_ok)
        return PLUGMOD_ABI_ITANIUM;

    shim_log("[shim] plugmod ABI undetermined for obj=%p, not dispatching guessed slots", obj);
    return PLUGMOD_ABI_UNKNOWN;
}

static int plugmod_ensure_abi(void) {
    if (!g_plugmod) return PLUGMOD_ABI_UNKNOWN;
    if (g_plugmod_abi == PLUGMOD_ABI_UNKNOWN)
        g_plugmod_abi = detect_plugmod_abi(g_plugmod);
    return g_plugmod_abi;
}

typedef int (__fastcall *plugmod_run_fn)(void *self, size_t arg);
typedef void (__fastcall *plugmod_deleting_dtor_fn)(void *self);
typedef void (__fastcall *plugmod_scalar_deleting_fn)(void *self, unsigned int flags);

/* Returns 1 if the plugmod run() was invoked, 0 to fall back to the
 * legacy plugin_t.run pointer (no object, or ABI/slot in doubt). */
static int plugmod_run(size_t arg) {
    int abi;
    void **vtbl;
    void *fn = NULL;
    if (!g_plugmod) return 0;
    abi = plugmod_ensure_abi();
    if (abi == PLUGMOD_ABI_UNKNOWN) {
        shim_log("[shim] plugmod run: ABI unknown, falling back to legacy run");
        return 0;
    }
    vtbl = plugmod_vtbl(g_plugmod);
    if (!vtbl) {
        shim_log("[shim] plugmod run: unreadable vptr, falling back to legacy run");
        return 0;
    }
    /* Header order: run is slot 0 in both ABIs. Legacy corpus
     * (dtor declared first): MSVC slot 1, Itanium slot 2. */
    {
        int slot = (abi == PLUGMOD_ABI_MSVC)
                       ? (g_plugmod_header_order ? 0 : 1)
                       : (g_plugmod_header_order ? 0 : 2);
        if (!plugmod_slot_ok(vtbl, slot, &fn)) return 0;
        shim_log("[shim] plugmod run abi=%s fn=%p arg=%llu",
                 abi == PLUGMOD_ABI_MSVC ? "msvc" : "itanium", fn,
                 (unsigned long long)arg);
        ((plugmod_run_fn)fn)(g_plugmod, arg);
    }
    return 1;
}

/* Returns 1 if the deleting destructor ran (object freed, legacy
 * plugin_t.term must NOT also be called), 0 to fall back to it. */
static int plugmod_term(void) {
    int abi;
    void **vtbl;
    void *fn = NULL;
    if (!g_plugmod) return 0;
    abi = plugmod_ensure_abi();
    if (abi == PLUGMOD_ABI_UNKNOWN) {
        shim_log("[shim] plugmod term: ABI unknown, leaking object, falling back to legacy term");
        g_plugmod = NULL;
        g_plugmod_abi = PLUGMOD_ABI_UNKNOWN;
        return 0;
    }
    vtbl = plugmod_vtbl(g_plugmod);
    /* Header order deleting-dtor slot: MSVC 1 (scalar deleting),
     * Itanium 2 (deleting). Legacy corpus: MSVC 0, Itanium 1. */
    if (!vtbl || !plugmod_slot_ok(vtbl,
            abi == PLUGMOD_ABI_MSVC ? (g_plugmod_header_order ? 1 : 0)
                                    : (g_plugmod_header_order ? 2 : 1),
            &fn)) {
        shim_log("[shim] plugmod term: bad vtable/slot, leaking object, falling back to legacy term");
        g_plugmod = NULL;
        g_plugmod_abi = PLUGMOD_ABI_UNKNOWN;
        return 0;
    }
    if (abi == PLUGMOD_ABI_MSVC) {
        shim_log("[shim] plugmod term abi=msvc scalar-deleting fn=%p flags=1", fn);
        ((plugmod_scalar_deleting_fn)fn)(g_plugmod, 1);
    } else {
        shim_log("[shim] plugmod term abi=itanium deleting-dtor fn=%p", fn);
        ((plugmod_deleting_dtor_fn)fn)(g_plugmod);
    }
    g_plugmod = NULL;
    g_plugmod_abi = PLUGMOD_ABI_UNKNOWN;
    return 1;
}

/* ---- Hex-Rays decompile callback invocation (SDK variadic ABI) ----
 * Fired from the host `decompile` command in main() and from the
 * decompile() export when one of the five callback installers
 * stored a callback. Real SDK type (hexrays.hpp:8817):
 *   typedef ssize_t idaapi hexrays_cb_t(void *ud,
 *                                       hexrays_event_t event,
 *                                       va_list va);
 * This shim invokes the stored callback through the MS x64
 * variadic call shape
 *   long long cb(void *ud, int event, ...)
 * passing the per-event SDK arguments (hexrays.hpp:8545ff) as
 * actual extra arguments, so a callee that va_start()s after its
 * two named parameters and then va_arg()s reads them from the
 * register save area (r8, r9, then the stack overflow area) -
 * the same layout MSVC and MinGW x64 varargs callees use:
 *   hxe_print_func (13):  va_arg(cfunc_t*), va_arg(vc_printer_t*)
 *   hxe_func_printed (14): va_arg(cfunc_t*)
 *   hxe_text_ready (109): va_arg(vdui_t*)
 *   hxe_interr (11):      va_arg(int)  (the errcode)
 * The cfunc is the REAL IDA 9.5 cfunc_t from shim_build_cfunc()
 * (entry_ea,
 *     mba fabricated-mba*, embedded body, sv qvector<simpleline_t>
 *     with one line per text line - callbacks edit sv entries in
 *     place or append within its spare capacity - treeitems, empty
 *     user_* qmap blobs, CMAT_FINAL|CFS_TEXT). Per-event cfuncs go
 *     through the 8-slot rotation; the text threading below loses
 *     per-line eas between events (line 0 = func ea, rest BADADDR).
 * Event ids are real hexrays_event_t values (hexrays.hpp:8545):
 * a successful decompile fires hxe_print_func (13, printing ctree/
 * generating text) then hxe_func_printed (14, text generated, may
 * modify text) then hxe_text_ready (109, decompiled text ready, may
 * modify text) - threaded: a replacement from an earlier event is
 * the text seen by the next, so a text_ready replacement is the
 * final text. A miss (no lines) fires only hxe_interr (11, internal
 * error) with success=0; the header defines no HT_* failure event.
 * Replacement rule per event: a malloc'd '\n'-terminated text when
 * the callback returned nonzero OR its sv lines differ from the
 * input text (read back with bounded-readable checks); NULL - and
 * any unreadable/corrupt sv - means "keep the current text". */
typedef long long (__fastcall *shim_decompile_cb_fn)(void *ud, int event, ...);
                                               /* (variadic: per-event args follow event) */
/* Fabricated hxe_print_func vc_printer_t* argument: zeroed buffer,
 * no layout claimed beyond non-NULL. */
static unsigned char shim_cb_vcprinter[256];
/* Fabricated hxe_text_ready vdui_t* argument (vdui_t, x64 host both
 * variants: flags int@0, view_idx int@4, ct@8, toplevel@16, mba@24,
 * cfuncptr_t cfunc@32). Only flags and the cfunc slot are filled. */
static unsigned char shim_cb_vdui[256];
static char shim_cb_funcname[512];

static void shim_cb_put_ptr(unsigned char *buf, size_t off, const void *p) {
    memcpy(buf + off, &p, sizeof(p));
}

static void shim_cb_put_ea(unsigned char *buf, size_t off, shim_ea_t v) {
    memcpy(buf + off, &v, sizeof(v));
}

static void shim_cb_put_i32(unsigned char *buf, size_t off, int v) {
    memcpy(buf + off, &v, sizeof(v));
}

static int cstr_bounded_readable(const char *s, size_t maxlen) {
    size_t i = 0;
    if (!s || maxlen == 0) return 0;
    while (i < maxlen) {
        size_t chunk = maxlen - i, j;
        if (chunk > 256) chunk = 256;
        if (!ptr_readable(s + i, chunk)) {
            for (j = 0; j < chunk; j++) {
                if (!ptr_readable(s + i + j, 1)) return 0;
                if (s[i + j] == 0) return 1;
            }
            return 0;
        }
        for (j = 0; j < chunk; j++) {
            if (s[i + j] == 0) return 1;
        }
        i += chunk;
    }
    return 0;
}

static char *invoke_decompile_callback_one(const char *func_name,
                                           unsigned long long ea, int ea_valid,
                                           const char *text, int event_id,
                                           int success, int errcode) {
    shim_decompile_cb_fn cb;
    void *ud;
    int ret;
    char **lines = NULL;
    size_t nlines = 0, i, sn;
    char *orig_join = NULL, *cand = NULL;
    shim_cfunc_t *cf = NULL;
    shim_simpleline_t *sv_arr = NULL;
    if (!stored_decompile_callback) return NULL;
    cb = (shim_decompile_cb_fn)stored_decompile_callback;
    if (!ptr_readable((const void *)cb, 1) || !ptr_executable((const void *)cb)) {
        shim_log("[shim] decompile callback %p not executable, skipping", (const void *)cb);
        return NULL;
    }
    ud = stored_decompile_user_data;
    if (!func_name) func_name = "";
    if (!ea_valid) ea = 0;
    if (!text) text = "";
    snprintf(shim_cb_funcname, sizeof(shim_cb_funcname), "%s", func_name);
    if (!shim_cb_funcname[0]) {
        for (i = 0; i < nfuncs; i++) {
            if (funcs[i].name && funcs[i].start == ea) {
                snprintf(shim_cb_funcname, sizeof(shim_cb_funcname), "%s", funcs[i].name);
                break;
            }
        }
    } else if (!ea_valid) {
        for (i = 0; i < nfuncs; i++) {
            if (funcs[i].name && strcmp(funcs[i].name, func_name) == 0) { ea = funcs[i].start; break; }
        }
    }
    lines = shim_split_lines(text, &nlines);
    if (!lines) return NULL;
    cf = shim_build_cfunc(ea, (const char *const *)lines, NULL, nlines);
    orig_join = shim_join_lines(lines, nlines);
    shim_free_lines(lines, nlines);
    if (!cf || !orig_join) { free(orig_join); return NULL; }
    memset(shim_cb_vcprinter, 0, sizeof(shim_cb_vcprinter));
    memset(shim_cb_vdui, 0, sizeof(shim_cb_vdui));
    {
        int vdui_flags = 3; /* VDUI_VISIBLE|VDUI_VALID */
        shim_cb_put_i32(shim_cb_vdui, 0, vdui_flags);
        shim_cb_put_ptr(shim_cb_vdui, 24, cf->mba);
        shim_cb_put_ptr(shim_cb_vdui, 32, cf);
    }
    shim_log("[shim] invoking decompile callback event=%d success=%d cb=%p ud=%p ea=%llx lines=%llu",
             event_id, success, (const void *)cb, ud, ea,
             (unsigned long long)nlines);
    /* Variadic call: per-event SDK args as extra arguments (see
     * header comment). For hxe_text_ready the sv read-back below
     * still applies: the callback reaches the same cf through
     * vdui->cfunc@32 and edits its sv lines in place. */
    switch (event_id) {
    case SHIM_HXE_PRINT_FUNC:
        ret = (int)cb(ud, event_id, (void *)cf, (void *)shim_cb_vcprinter);
        break;
    case SHIM_HXE_FUNC_PRINTED:
        ret = (int)cb(ud, event_id, (void *)cf);
        break;
    case SHIM_HXE_TEXT_READY:
        ret = (int)cb(ud, event_id, (void *)shim_cb_vdui);
        break;
    case SHIM_HXE_INTERR:
        ret = (int)cb(ud, event_id, errcode);
        break;
    default:
        ret = (int)cb(ud, event_id, (void *)cf);
        break;
    }
    /* Read the (possibly edited) sv back, bounded: the callback may
     * have replaced line ptrs or appended within spare capacity. */
    sn = cf->sv.n;
    sv_arr = (shim_simpleline_t *)cf->sv.array; /* simpleline_t[32B] stride */
    if (sn > cf->sv.alloc || sn > 100000 || !sv_arr ||
        !ptr_readable(sv_arr, sn * sizeof(*sv_arr))) {
        free(orig_join);
        return NULL;
    }
    {
        size_t total = 0, used = 0;
        for (i = 0; i < sn; i++) {
            const char *t = sv_arr[i].line.ptr ? sv_arr[i].line.ptr : "";
            if (!sv_arr[i].line.ptr ||
                !cstr_bounded_readable(t, 65536)) {
                free(orig_join);
                return NULL;
            }
            total += strlen(t) + 1;
        }
        cand = (char *)malloc(total + 2);
        if (!cand) { free(orig_join); return NULL; }
        for (i = 0; i < sn; i++) {
            const char *t = sv_arr[i].line.ptr;
            size_t ll = strlen(t);
            memcpy(cand + used, t, ll);
            used += ll;
            cand[used++] = '\n';
        }
        cand[used] = 0;
        if (ret == 0 && strcmp(cand, orig_join) == 0) {
            free(cand);
            free(orig_join);
            return NULL;
        }
        if (used == 0) {
            free(cand);
            free(orig_join);
            return _strdup("\n");
        }
        shim_log("[shim] decompile callback event=%d ret=%d replacement %llu bytes",
                 event_id, ret, (unsigned long long)used);
        free(orig_join);
        return cand;
    }
}

static char *shim_fire_decompile_events(const char *func_name,
                                        unsigned long long ea, int ea_valid,
                                        const char *text, int success,
                                        int errcode) {
    static int shim_cb_in_progress = 0;
    static const int shim_cb_events[] = {SHIM_HXE_PRINT_FUNC, SHIM_HXE_FUNC_PRINTED,
                                         SHIM_HXE_TEXT_READY};
    char *cur;
    int changed = 0;
    size_t i;
    if (!stored_decompile_callback) return NULL;
    if (shim_cb_in_progress) return NULL;
    shim_cb_in_progress = 1;
    if (!success || !text || !text[0]) {
        free(invoke_decompile_callback_one(func_name, ea, ea_valid, "",
                                           SHIM_HXE_INTERR, 0, errcode));
        shim_cb_in_progress = 0;
        return NULL;
    }
    cur = (char *)malloc(strlen(text) + 2);
    if (!cur) {
        shim_cb_in_progress = 0;
        return NULL;
    }
    strcpy(cur, text);
    for (i = 0; i < sizeof(shim_cb_events) / sizeof(shim_cb_events[0]); i++) {
        char *repl = invoke_decompile_callback_one(func_name, ea, ea_valid, cur,
                                                   shim_cb_events[i], 1, 0);
        if (repl) {
            free(cur);
            cur = repl;
            changed = 1;
        }
    }
    shim_cb_in_progress = 0;
    if (changed) return cur;
    free(cur);
    return NULL;
}

static char *invoke_decompile_callback(const char *func_name, const char *host_lines) {
    int ok = host_lines && host_lines[0];
    return shim_fire_decompile_events(func_name, 0, 0,
                                      host_lines ? host_lines : "", ok, 0);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        printf("error usage: %s <plugin.dll>\n", SHIM_EXE_NAME);
        return 2;
    }
    HMODULE mod = LoadLibraryA(argv[1]);
    if (!mod) {
        printf("error load-failed %lu\n", (unsigned long)GetLastError());
        return 2;
    }
    plugin_entry_t entry = (plugin_entry_t)GetProcAddress(mod, "PLUGIN_ENTRY");
    plugin_t *plug = NULL;
    int via_plugin_data = 0;
    if (entry) {
        plug = entry();
        if (!plug) {
            printf("error PLUGIN_ENTRY returned NULL\n");
            return 2;
        }
    } else {
        /* IDA 9.x C++ SDK plugins export the plugin_t PLUGIN data
         * object itself (loader.hpp: idaman ida_module_data
         * plugin_t PLUGIN) instead of a PLUGIN_ENTRY() function. */
        plug = (plugin_t *)GetProcAddress(mod, "PLUGIN");
        if (!plug) {
            printf("error PLUGIN_ENTRY not found\n");
            return 2;
        }
        via_plugin_data = 1;
    }
    plug = normalize_plugin(plug);
    printf("ready\t%d\t%d\t%s\n", plug->flags, plug->version,
           plug->wanted_name ? plug->wanted_name : "");
    fflush(stdout);
    shim_log("[shim] plugin_t layout=%s plugmod_header_order=%d via_plugin_data=%d",
             g_plugin_layout_9x ? "ida9x" : "legacy", g_plugmod_header_order,
             via_plugin_data);

    char line[8192];
    while (read_line(line, sizeof(line))) {
        if (strncmp(line, "dbinfo ", 7) == 0) {
            int is64 = 0, isbe = 0;
            unsigned long long min_ea = 0, max_ea = 0, entry_ea = 0;
            if (sscanf(line + 7, "%d %d %llx %llx %llx", &is64, &isbe,
                       &min_ea, &max_ea, &entry_ea) == 5) {
                db_is64 = is64;
                db_isbe = isbe;
                db_min_ea = min_ea;
                db_max_ea = max_ea;
                db_entry_ea = entry_ea;
            }
        } else if (strncmp(line, "phid ", 5) == 0) {
            /* Host-seeded PLFM_* processor id -> PH.id (offset 4). */
            shim_seed_ph_id((int)strtol(line + 5, NULL, 10));
        } else if (strncmp(line, "cursor ", 7) == 0) {
            if (eq_ignore_case_a(line + 7, "BADADDR")) {
                cursor_ea = BADADDR_VALUE;
            } else {
                cursor_ea = strtoull(line + 7, NULL, 16);
            }
        } else if (strncmp(line, "seg ", 4) == 0) {
            char *p = line + 4;
            char *endp = NULL;
            unsigned long long start = strtoull(p, &endp, 16);
            unsigned long long end = 0;
            long perm = 0;
            if (endp && endp != p) {
                p = endp;
                end = strtoull(p, &endp, 16);
                if (endp && endp != p) {
                    p = endp;
                    perm = strtol(p, &endp, 10);
                    if (endp) {
                        p = endp;
                        while (*p == ' ' || *p == '\t') p++;
                        add_seg(start, end, (unsigned int)perm, p);
                    }
                }
            }
        } else if (strncmp(line, "xref ", 5) == 0) {
            unsigned long long from = 0, to = 0;
            int type = 0;
            if (sscanf(line + 5, "%llx %llx %d", &from, &to, &type) == 3) {
                add_xref(from, to, type);
            }
        } else if (strncmp(line, "func ", 5) == 0) {
            char *p = line + 5;
            char *endp = NULL;
            unsigned long long start = strtoull(p, &endp, 16);
            unsigned long long end = 0;
            if (endp && endp != p) {
                p = endp;
                end = strtoull(p, &endp, 16);
                if (endp && endp != p) {
                    p = endp;
                    while (*p == ' ' || *p == '\t') p++;
                    seed_func(start, end, p);
                }
            }
        } else if (strncmp(line, "names ", 6) == 0) {
            long n = atol(line + 6);
            for (long i = 0; i < n; i++) {
                char nl[8192];
                if (!read_line(nl, sizeof(nl))) break;
                unsigned long long a = strtoull(nl, NULL, 16);
                char *sp = strchr(nl, ' ');
                if (sp) add_sym(a, sp + 1);
            }
            printf("names-ok %ld\n", n);
        } else if (strcmp(line, "init") == 0) {
            uintptr_t ret = plug->init ? plug->init() : 0;
            int keep;
            g_plugmod = NULL;
            g_plugmod_abi = PLUGMOD_ABI_UNKNOWN;
            if (ret == (uintptr_t)-1 || ret == (uintptr_t)0xffffffffu) {
                /* (uintptr_t)-1 is the plugmod-era unload value; the
                 * zero-extended 0xffffffff is the same legacy int -1
                 * returned by an old-style int init(). */
                keep = 0;
                shim_log("[shim] plugmod init unload ret=%p", (void *)ret);
            } else if (ret > (uintptr_t)0x10000) {
                keep = 1;
                g_plugmod = (void *)ret;
                g_plugmod_abi = detect_plugmod_abi(g_plugmod);
                shim_log("[shim] plugmod object stored obj=%p abi=%d",
                         g_plugmod, g_plugmod_abi);
            } else {
                /* 0 (legacy PLUGIN_OK), 2 (PLUGIN_KEEP sentinel) and
                 * any other small value (e.g. 1): keep, no object. */
                keep = 1;
                shim_log("[shim] plugmod init keep (no object) ret=%p", (void *)ret);
            }
            printf("init-result %d\n", keep ? 0 : -1);
        } else if (strncmp(line, "run ", 4) == 0) {
            int arg = atoi(line + 4);
            if (!plugmod_run((size_t)arg) && plug->run) plug->run(arg);
            printf("ran\n");
        } else if (strncmp(line, "decompile ", 10) == 0) {
            /* Invoke a stored Hex-Rays callback (if any) BEFORE
             * echoing; it may replace the lines via cfunc->sv. With no
             * callback (or a NULL return) the host lines echo back
             * unchanged, exactly as before. */
            char *buffer = NULL;
            char *modified;
            size_t bcap = 0, blen = 0;
            for (;;) {
                char dl[8192];
                if (!read_line(dl, sizeof(dl))) break;
                if (strcmp(dl, ".") == 0) break;
                size_t need = blen + strlen(dl) + 2;
                if (need > bcap) {
                    bcap = need * 2 + 1024;
                    buffer = (char *)realloc(buffer, bcap);
                }
                blen += sprintf(buffer + blen, "%s\n", dl);
            }
            modified = invoke_decompile_callback(line + 10, buffer ? buffer : "");
            printf("decompile-lines\n");
            if (modified) fputs(modified, stdout);
            else if (buffer) fputs(buffer, stdout);
            printf("decompile-done\n");
            free(modified);
            free(buffer);
        } else if (strcmp(line, "term") == 0) {
            if (!plugmod_term() && plug->term) plug->term();
            printf("termed\n");
            fflush(stdout);
        } else if (strcmp(line, "quit") == 0) {
            break;
        } else {
            printf("error unknown-command\n");
        }
        fflush(stdout);
    }
    return 0;
}
