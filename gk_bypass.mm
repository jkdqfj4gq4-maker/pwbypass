// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// MSHookFunction on real prologue (+4 past B #1 stub) + in-process crash handler
// since LiveContainer swallows .ips files.

#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <signal.h>
#include <execinfo.h>
#include <mach-o/dyld.h>

extern "C" void MSHookFunction(void *symbol, void *replace, void **result);

// ── log ───────────────────────────────────────────────────────────────────────
static int g_log = -1;

static void logline(const char *fmt, ...) {
    if (g_log < 0) return;
    char b[2048]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

// ── crash handler ─────────────────────────────────────────────────────────────
static void crash_handler(int sig, siginfo_t *info, void *ctx) {
    logline("[gk_bypass] CRASH sig=%d fault_addr=%p\n", sig, info->si_addr);
    void *frames[32];
    int count = backtrace(frames, 32);
    char **syms = backtrace_symbols(frames, count);
    if (syms) {
        for (int i = 0; i < count; i++)
            logline("[gk_bypass] frame[%02d] %s\n", i, syms[i]);
        free(syms);
    }
    // re-raise so LiveContainer still sees the signal
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_crash_handler(void) {
    struct sigaction sa = {};
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGILL,  &sa, NULL);
}

// ── typedefs from GameKitWrapper-Swift.h ─────────────────────────────────────
typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, NSError * _Nonnull * _Nonnull errorPtr);

static void (*orig_SetAuthenticateHandler)(int64_t, GKW_OnAuthenticate, GKW_OnAuthenticateError) = NULL;
static bool (*orig_GetIsAuthenticated)(void * _Nonnull * _Nonnull) = NULL;

// ── replacements ──────────────────────────────────────────────────────────────
static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_OnAuthenticate onAuthenticate,
    GKW_OnAuthenticateError onAuthenticateError
) {
    logline("[gk_bypass] SetAuthenticateHandler hooked — taskId=%lld\n", (long long)taskId);
    NSLog(@"[gk_bypass] SetAuthenticateHandler hooked taskId=%lld", (long long)taskId);
    if (onAuthenticate) {
        // NULL playerPtr = guest / no GC account
        onAuthenticate(taskId, NULL);
    }
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    logline("[gk_bypass] GetIsAuthenticated hooked — returning YES\n");
    return true;
}

// ── GKW image slide ───────────────────────────────────────────────────────────
// vmoffsets from export trie of the uploaded GKW binary:
//   _GKLocalPlayer_SetAuthenticateHandler = 0x18518
//   real prologue                         = 0x1851c  (+4, past B #1 stub)
//   _GKLocalPlayer_GetIsAuthenticated     = 0x18c34
static const uintptr_t kSetHandler_vmoffset      = 0x18518;
static const uintptr_t kSetHandler_prologue_skip = 4;
static const uintptr_t kGetIsAuth_vmoffset       = 0x18c34;

static uintptr_t get_gkw_slide(void) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "GameKitWrapper")) {
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            logline("[gk_bypass] GKW image[%u] slide=%p path=%s\n", i, (void*)slide, name);
            return (uintptr_t)slide;
        }
    }
    return 0;
}

// ── constructor ───────────────────────────────────────────────────────────────
__attribute__((constructor))
static void init(void) {
    // crash handler first — before anything else can go wrong
    install_crash_handler();

    // open log
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs) {
            NSString *lp = [docs stringByAppendingPathComponent:@"gk_bypass.txt"];
            g_log = open(lp.fileSystemRepresentation, O_WRONLY|O_CREAT|O_TRUNC, 0644);
        }
    }
    logline("[gk_bypass] loaded pid=%d\n", (int)getpid());
    NSLog(@"[gk_bypass] loaded");

    uintptr_t slide = get_gkw_slide();
    if (!slide) {
        logline("[gk_bypass] ERROR: GameKitWrapper not found in dyld image list\n");
        AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
        return;
    }

    void *set_target = (void *)(slide + kSetHandler_vmoffset + kSetHandler_prologue_skip);
    void *get_target = (void *)(slide + kGetIsAuth_vmoffset);

    logline("[gk_bypass] hook targets: set=%p get=%p\n", set_target, get_target);

    // ── byte dump — shows Substrate exactly what it's trampolining ────────────
    {
        uint8_t *p = (uint8_t *)set_target;
        char hex[128]; int pos = 0;
        for (int i = 0; i < 32; i++)
            pos += snprintf(hex+pos, sizeof(hex)-pos, "%02x ", p[i]);
        logline("[gk_bypass] bytes at set_target (+4): %s\n", hex);
        NSLog(@"[gk_bypass] bytes at set_target: %s", hex);
    }
    {
        uint8_t *p = (uint8_t *)get_target;
        char hex[128]; int pos = 0;
        for (int i = 0; i < 32; i++)
            pos += snprintf(hex+pos, sizeof(hex)-pos, "%02x ", p[i]);
        logline("[gk_bypass] bytes at get_target: %s\n", hex);
        NSLog(@"[gk_bypass] bytes at get_target: %s", hex);
    }

    // ── hook ──────────────────────────────────────────────────────────────────
    MSHookFunction(set_target,
                   (void *)hooked_SetAuthenticateHandler,
                   (void **)&orig_SetAuthenticateHandler);
    logline("[gk_bypass] MSHookFunction SetAuthenticateHandler orig=%p\n", orig_SetAuthenticateHandler);

    MSHookFunction(get_target,
                   (void *)hooked_GetIsAuthenticated,
                   (void **)&orig_GetIsAuthenticated);
    logline("[gk_bypass] MSHookFunction GetIsAuthenticated orig=%p\n", orig_GetIsAuthenticated);

    if (orig_SetAuthenticateHandler) {
        NSLog(@"[gk_bypass] SetAuthenticateHandler hooked orig=%p", orig_SetAuthenticateHandler);
    } else {
        NSLog(@"[gk_bypass] WARNING: SetAuthenticateHandler orig still NULL");
        logline("[gk_bypass] WARNING: Substrate still returned NULL for SetAuthenticateHandler orig\n");
    }

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
