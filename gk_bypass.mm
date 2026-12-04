// gk_bypass.mm
// GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated bypass
// Pattern: direct clone of bully_redirect init style — sync rebind in constructor,
// log file in Documents, vibrate on load to confirm injection.

#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include "fishhook.h"

// ── log file (same pattern as bully_redirect) ─────────────────────────────────

static int g_log = -1;

static void logline(const char *fmt, ...) {
    if (g_log < 0) return;
    char b[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

// ── typedefs ─────────────────────────────────────────────────────────────────

typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, void * _Nonnull * _Nonnull errorPtr);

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
        onAuthenticate(taskId, NULL);
    }
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    logline("[gk_bypass] GetIsAuthenticated called — returning YES\n");
    NSLog(@"[gk_bypass] GetIsAuthenticated called — returning YES");
    return true;
}

// ── constructor ───────────────────────────────────────────────────────────────

__attribute__((constructor))
static void init(void) {
    // ── open log file, same as bully_redirect ────────────────────────────────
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

    // ── log every loaded image so we can see if GKW is even present ──────────
    uint32_t count = _dyld_image_count();
    logline("[gk_bypass] dyld image count=%u\n", count);
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name) logline("  image[%u] %s\n", i, name);
    }

    // ── sync rebind — same call site pattern as bully_redirect ───────────────
    struct rebinding bindings[] = {
        {
            "GKLocalPlayer_SetAuthenticateHandler",
            (void *)hooked_SetAuthenticateHandler,
            (void **)&orig_SetAuthenticateHandler
        },
        {
            "GKLocalPlayer_GetIsAuthenticated",
            (void *)hooked_GetIsAuthenticated,
            (void **)&orig_GetIsAuthenticated
        },
    };

    rebind_symbols(bindings, 2);

    if (orig_SetAuthenticateHandler != NULL) {
        logline("[gk_bypass] hooks installed — orig_SetAuthenticateHandler=%p\n",
                orig_SetAuthenticateHandler);
        NSLog(@"[gk_bypass] hooks installed");
    } else {
        logline("[gk_bypass] WARNING: orig_SetAuthenticateHandler still NULL after rebind\n");
        logline("[gk_bypass] GKW may not be loaded yet or symbol name is different\n");
        NSLog(@"[gk_bypass] WARNING: hooks not installed — symbol not in GOT");
    }

    // ── vibrate to confirm dylib executed (same as bully_redirect) ───────────
    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
