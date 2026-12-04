// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// in GameKitWrapper.framework using fishhook GOT rebinding.
// Works inside LiveContainer — no DYLD_INTERPOSE dependency.

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include "fishhook.h"

// ── typedefs matching GameKitWrapper-Swift.h exactly ─────────────────────────

typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, void * _Nonnull * _Nonnull errorPtr);
typedef bool (*GKW_GetIsAuthenticated_fn)(void * _Nonnull * _Nonnull pointer);

// ── original function pointers (populated by fishhook) ───────────────────────

static void (*orig_SetAuthenticateHandler)(int64_t, GKW_OnAuthenticate, GKW_OnAuthenticateError) = NULL;
static bool (*orig_GetIsAuthenticated)(void * _Nonnull * _Nonnull) = NULL;

// ── replacements ─────────────────────────────────────────────────────────────

static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_OnAuthenticate onAuthenticate,
    GKW_OnAuthenticateError onAuthenticateError
) {
    NSLog(@"[gk_bypass] SetAuthenticateHandler hooked — taskId=%lld, firing onAuthenticate(NULL)", (long long)taskId);
    if (onAuthenticate) {
        // null playerPtr = no GC account / guest — game should proceed without sign-in UI
        onAuthenticate(taskId, NULL);
    }
    // original is intentionally NOT called — we replace it entirely
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    NSLog(@"[gk_bypass] GetIsAuthenticated hooked — returning YES");
    return true;
}

// ── fishhook install with retry ───────────────────────────────────────────────
// GameKitWrapper loads after us — poll until its symbols appear in the GOT

static void try_hook(void) {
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
}

static void poll_hook(void) {
    // Check every 200ms for up to 10 seconds — covers late GKW load
    for (int i = 0; i < 50; i++) {
        try_hook();
        if (orig_SetAuthenticateHandler != NULL) {
            NSLog(@"[gk_bypass] hooks installed after %d poll(s)", i + 1);
            return;
        }
        usleep(200000);
    }
    NSLog(@"[gk_bypass] WARNING: GKLocalPlayer_SetAuthenticateHandler never appeared in GOT — GameKitWrapper may not be loaded");
}

__attribute__((constructor))
static void init(void) {
    NSLog(@"[gk_bypass] loaded");

    // Run poll on a background thread so we don't block the main thread / dyld
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        poll_hook();
    });
}
