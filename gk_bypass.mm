// gk_bypass.mm
// GameKitWrapper GKLocalPlayer_SetAuthenticateHandler bypass
// Fires onAuthenticate immediately with null player — skips Game Center sign-in UI
// GKLocalPlayer_GetIsAuthenticated spoofed to return YES

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>

typedef void (*GKW_AuthenticateHandler)(int64_t taskId, void* _Nullable playerPtr);
typedef void (*GKW_AuthenticateErrorHandler)(int64_t taskId, void* _Nonnull* _Nonnull errorPtr);

static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_AuthenticateHandler onAuthenticate,
    GKW_AuthenticateErrorHandler onAuthenticateError
) {
    NSLog(@"[gk_bypass] SetAuthenticateHandler intercepted, taskId=%lld", (long long)taskId);
    if (onAuthenticate) {
        onAuthenticate(taskId, NULL);
    }
}

static bool hooked_GetIsAuthenticated(void** pointer) {
    return true;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void* replacement; const void* replacee; } \
    _interpose_##_replacee \
    __attribute__((section("__DATA,__interpose"))) = { \
        (const void*)(unsigned long)&_replacement, \
        (const void*)(unsigned long)&_replacee \
    };

extern "C" void GKLocalPlayer_SetAuthenticateHandler(int64_t, void*, void*);
extern "C" bool GKLocalPlayer_GetIsAuthenticated(void**);

DYLD_INTERPOSE(hooked_SetAuthenticateHandler, GKLocalPlayer_SetAuthenticateHandler)
DYLD_INTERPOSE(hooked_GetIsAuthenticated,     GKLocalPlayer_GetIsAuthenticated)

__attribute__((constructor))
static void init() {
    NSLog(@"[gk_bypass] loaded — GKW auth hooks active");
}
