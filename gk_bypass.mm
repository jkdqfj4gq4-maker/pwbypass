// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// via fishhook GOT rebinding, installed synchronously on GameKitWrapper image load.

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <mach-o/dyld.h>
#include <string.h>
#include "fishhook.h"

typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, void * _Nonnull * _Nonnull errorPtr);

static void (*orig_SetAuthenticateHandler)(int64_t, GKW_OnAuthenticate, GKW_OnAuthenticateError) = NULL;
static bool (*orig_GetIsAuthenticated)(void * _Nonnull * _Nonnull) = NULL;

static int g_hooked = 0;

// ── replacements ──────────────────────────────────────────────────────────────

static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_OnAuthenticate onAuthenticate,
    GKW_OnAuthenticateError onAuthenticateError
) {
    NSLog(@"[gk_bypass] SetAuthenticateHandler hooked — taskId=%lld, firing onAuthenticate(NULL)",
          (long long)taskId);
    if (onAuthenticate) {
        onAuthenticate(taskId, NULL);
    }
    // original intentionally not called — we own this entirely
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    NSLog(@"[gk_bypass] GetIsAuthenticated hooked — returning YES");
    return true;
}

// ── dyld image callback ───────────────────────────────────────────────────────

static void image_added(const struct mach_header *mh, intptr_t slide) {
    if (g_hooked) return;

    // Dl_info on the header gives us the image path
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return;
    if (!strstr(info.dli_fname, "GameKitWrapper")) return;

    NSLog(@"[gk_bypass] GameKitWrapper image detected: %s", info.dli_fname);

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
        g_hooked = 1;
        NSLog(@"[gk_bypass] hooks installed — orig_SetAuthenticateHandler=%p", orig_SetAuthenticateHandler);
    } else {
        NSLog(@"[gk_bypass] WARNING: rebind_symbols ran but orig is still NULL — symbol not in GOT");
    }
}

// ── constructor ───────────────────────────────────────────────────────────────

__attribute__((constructor))
static void init(void) {
    NSLog(@"[gk_bypass] loaded — registering dyld image callback");
    // _dyld_register_func_for_add_image fires immediately for every already-loaded
    // image, then again each time a new one loads — covers both early and late GKW load
    _dyld_register_func_for_add_image(image_added);
}
