// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// MSHookFunction on the real function prologue (vmoffset+4), skipping the
// leading B #1 alignment stub that breaks Substrate's trampoline.

#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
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

// ── compute GKW image slide at runtime ───────────────────────────────────────
// vmoffsets confirmed from export trie:
//   _GKLocalPlayer_SetAuthenticateHandler = 0x18518  (but real prologue at +4 = 0x1851c)
//   _GKLocalPlayer_GetIsAuthenticated     = 0x18c34
static const uintptr_t kSetHandler_vmoffset      = 0x18518;
static const uintptr_t kSetHandler_prologue_skip = 4;       // skip the leading B #1 stub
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
        logline("[gk_bypass] ERROR: GameKitWrapper image not found in dyld list\n");
        AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
        return;
    }

    // Hook SetAuthenticateHandler at the real prologue (skip 4-byte B #1 stub)
    void *set_target = (void *)(slide + kSetHandler_vmoffset + kSetHandler_prologue_skip);
    void *get_target = (void *)(slide + kGetIsAuth_vmoffset);

    logline("[gk_bypass] hook targets: set=%p get=%p\n", set_target, get_target);

    MSHookFunction(set_target,
                   (void *)hooked_SetAuthenticateHandler,
                   (void **)&orig_SetAuthenticateHandler);
    logline("[gk_bypass] MSHookFunction SetAuthenticateHandler orig=%p\n", orig_SetAuthenticateHandler);

    MSHookFunction(get_target,
                   (void *)hooked_GetIsAuthenticated,
                   (void **)&orig_GetIsAuthenticated);
    logline("[gk_bypass] MSHookFunction GetIsAuthenticated orig=%p\n", orig_GetIsAuthenticated);

    if (orig_SetAuthenticateHandler) {
        NSLog(@"[gk_bypass] SetAuthenticateHandler hooked, orig=%p", orig_SetAuthenticateHandler);
    } else {
        NSLog(@"[gk_bypass] WARNING: SetAuthenticateHandler orig still NULL");
        logline("[gk_bypass] WARNING: Substrate still returned NULL for SetAuthenticateHandler orig\n");
    }

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
