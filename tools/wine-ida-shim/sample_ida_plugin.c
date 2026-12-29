/*
 * Sample native IDA plugin DLL for the Wine shim.
 *
 * Build (after building the shim as build/ida64.exe):
 *   x86_64-w64-mingw32-gcc -O2 -shared -o sample_ida_plugin.dll \
 *     sample_ida_plugin.c build/ida64.exe
 *
 * Linking against ida64.exe makes the plugin import `msg`/`get_name`
 * from the module named ida64.exe, which is exactly how real IDA
 * plugins bind - the shim binary must therefore be named ida64.exe.
 *
 * Run it through the host:  decompilation-craft --load-plugin sample_ida_plugin.dll
 * (under Wine on Linux/macOS, natively on Windows).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

__declspec(dllimport) void msg(const char *fmt, ...);
__declspec(dllimport) int get_name(char *buf, size_t bufsize, unsigned long long ea);

typedef struct plugin_t {
    int flags;
    const char *comment;
    const char *help;
    const char *wanted_name;
    int version;
    int (__fastcall *init)(void);
    void (__fastcall *term)(void);
    void (__fastcall *run)(int);
} plugin_t;

static int sample_init(void) {
    char name[256];
    name[0] = 0;
    /* The shim seeds a name table from the host database at 0x401180
     * when the demo database is open; tolerate its absence. */
    get_name(name, sizeof(name), 0x401180ULL);
    if (name[0]) {
        msg("sample-ida-plugin init: host knows 0x401180 as %s", name);
    } else {
        msg("sample-ida-plugin init (no symbol for 0x401180)");
    }
    return 0; /* PLUGIN_OK: stay loaded */
}

static void sample_run(int arg) {
    msg("sample-ida-plugin run arg=%d", arg);
}

static void sample_term(void) {
}

static plugin_t plug = {
    0, /* flags */
    "Sample IDA plugin for the DecompilationCraft Wine shim",
    "Demonstrates PLUGIN_ENTRY + msg()/get_name() through the shim",
    "sample-ida-plugin",
    1, /* version */
    sample_init,
    sample_term,
    sample_run,
};

__declspec(dllexport) plugin_t *PLUGIN_ENTRY(void) {
    return &plug;
}
