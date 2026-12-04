// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// Uses MSHookFunction (CydiaSubstrate) — required because both PW and GKW use
// LC_DYLD_CHAINED_FIXUPS; fishhook's GOT scan cannot see those slots.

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

// ── Substrate ─────────────────────────────────────────────────────────────────
// Already loaded by LiveContainer/TweakLoader — just declare what we need
extern "C" void MSHookFunction(void *symbol, void *replace, void **result);

// ── log file ──────────────────────────────────────────────────────────────────
static int g_log = -1;

static void logline(const char *fmt, ...) {
    if (g_log < 0) return;
    char b[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

// ── typedefs from GameKitWrapper-Swift.h ─────────────────────────────────────
typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, NSError * _Nonnull * _Nonnull errorPtr);

// ── originals ─────────────────────────────────────────────────────────────────
static void (*orig_SetAuthenticateHandler)(int64_t, GKW_OnAuthenticate, GKW_OnAuthenticateError) = NULL;
static bool (*orig_GetIsAuthenticated)(void * _Nonnull * _Nonnull) = NULL;

// ── replacements ──────────────────────────────────────────────────────────────
static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_OnAuthenticate onAuthenticate,
    GKW_OnAuthenticateError onAuthenticateError
) {
    logline("[gk_bypass] SetAuthenticateHandler called — taskId=%lld, firing onAuthenticate(NULL)\n",
            (long long)taskId);
    NSLog(@"[gk_bypass] SetAuthenticateHandler called — taskId=%lld", (long long)taskId);
    if (onAuthenticate) {
        // NULL playerPtr = guest / no GC account — game proceeds without sign-in UI
        onAuthenticate(taskId, NULL);
    }
    // original intentionally NOT called
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    logline("[gk_bypass] GetIsAuthenticated called — returning YES\n");
    return true;
}

// ── constructor ───────────────────────────────────────────────────────────────
__attribute__((constructor))
static void init(void) {
    // open log
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs) {
            NSString *logpath = [docs stringByAppendingPathComponent:@"gk_bypass.txt"];
            g_log = open(logpath.fileSystemRepresentation,
                         O_WRONLY | O_CREAT | O_TRUNC, 0644);
        }
    }

    logline("[gk_bypass] loaded pid=%d\n", (int)getpid());
    NSLog(@"[gk_bypass] loaded");

    // ── resolve symbols via dlsym against GKW image ──────────────────────────
    // RTLD_DEFAULT searches all loaded images — GKW is already loaded before us
    void *sym_set = dlsym(RTLD_DEFAULT, "GKLocalPlayer_SetAuthenticateHandler");
    void *sym_get = dlsym(RTLD_DEFAULT, "GKLocalPlayer_GetIsAuthenticated");

    logline("[gk_bypass] dlsym SetAuthenticateHandler = %p\n", sym_set);
    logline("[gk_bypass] dlsym GetIsAuthenticated     = %p\n", sym_get);

    if (!sym_set || !sym_get) {
        // Try opening GKW handle explicitly as fallback
        const char *gkw_path =
            "/private/var/mobile/Containers/Data/Application/"
            "E6E95FC6-8828-44E4-9A65-AA777E85A796/Documents/Applications/"
            "com.kukouri.portalworlds.app/Frameworks/GameKitWrapper.framework/GameKitWrapper";
        void *handle = dlopen(gkw_path, RTLD_NOLOAD | RTLD_NOW);
        logline("[gk_bypass] dlopen(NOLOAD) handle=%p\n", handle);
        if (handle) {
            if (!sym_set) sym_set = dlsym(handle, "GKLocalPlayer_SetAuthenticateHandler");
            if (!sym_get) sym_get = dlsym(handle, "GKLocalPlayer_GetIsAuthenticated");
            logline("[gk_bypass] after handle dlsym: set=%p get=%p\n", sym_set, sym_get);
        }
    }

    // ── hook with MSHookFunction ──────────────────────────────────────────────
    if (sym_set) {
        MSHookFunction(sym_set,
                       (void *)hooked_SetAuthenticateHandler,
                       (void **)&orig_SetAuthenticateHandler);
        logline("[gk_bypass] MSHookFunction SetAuthenticateHandler — orig=%p\n",
                orig_SetAuthenticateHandler);
        NSLog(@"[gk_bypass] hooked SetAuthenticateHandler, orig=%p", orig_SetAuthenticateHandler);
    } else {
        logline("[gk_bypass] ERROR: could not resolve GKLocalPlayer_SetAuthenticateHandler\n");
        NSLog(@"[gk_bypass] ERROR: SetAuthenticateHandler symbol not found");
    }

    if (sym_get) {
        MSHookFunction(sym_get,
                       (void *)hooked_GetIsAuthenticated,
                       (void **)&orig_GetIsAuthenticated);
        logline("[gk_bypass] MSHookFunction GetIsAuthenticated — orig=%p\n",
                orig_GetIsAuthenticated);
    }

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
