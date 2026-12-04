// gk_bypass.mm
// Both bypasses now go through ObjC method swizzling only — no executable
// page is ever written, so there is no W^X/codesigning kill to worry about.
// GetIsAuthenticated is NOT hooked directly: confirmed from GameKitWrapper's
// symbol table that GKLocalPlayer_GetIsAuthenticated(pointer:) delegates to
// -[GKLocalPlayer isAuthenticated] via objc_msgSend, so swizzling that one
// ObjC getter covers both the Swift C-export and any direct ObjC caller.

#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <GameKit/GameKit.h>
#import <objc/runtime.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <execinfo.h>
#include <string.h>

// ── log ───────────────────────────────────────────────────────────────────
static int g_log = -1;

static void logline(const char *fmt, ...) {
    if (g_log < 0) return;
    char b[2048]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

// ── crash handler (kept; harmless now, but won't catch a codesigning kill) ──
static void crash_handler(int sig, siginfo_t *info, void *ctx) {
    logline("[gk_bypass] CRASH sig=%d fault_addr=%p\n", sig, info->si_addr);
    void *frames[32];
    int count = backtrace(frames, 32);
    char **syms = backtrace_symbols(frames, count);
    if (syms) {
        for (int i = 0; i < count; i++) logline("[gk_bypass] frame[%02d] %s\n", i, syms[i]);
        free(syms);
    }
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

// ── swizzle 1: -setAuthenticateHandler: (unchanged, already confirmed working) ──
static void (*orig_setAuthenticateHandler)(id, SEL, id) = NULL;

static void swizzled_setAuthenticateHandler(id self, SEL _cmd, id handler) {
    logline("[gk_bypass] swizzled setAuthenticateHandler: self=%p handler=%p\n",
            (void *)self, (void *)handler);
    NSLog(@"[gk_bypass] swizzled setAuthenticateHandler self=%p", (void *)self);

    // Handler type: void (^)(GKPlayer * _Nullable, UIViewController * _Nullable,
    //                        void (^ _Nullable)(NSError * _Nullable))
    if (handler) {
        void (^block)(id, id, id) = (__bridge void (^)(id, id, id))(__bridge void *)handler;
        block(nil, nil, nil);  // no player, no sheet, no error — skips sign-in UI
        logline("[gk_bypass] handler block fired with (nil, nil, nil)\n");
    }
    // original intentionally not called
}

// ── swizzle 2: -isAuthenticated (NEW — this is what actually backs
//    GKLocalPlayer_GetIsAuthenticated, per the objc_msgSend$isAuthenticated
//    stub found in GameKitWrapper's symbol table) ──────────────────────────
static BOOL (*orig_isAuthenticated)(id, SEL) = NULL;

static BOOL swizzled_isAuthenticated(id self, SEL _cmd) {
    logline("[gk_bypass] swizzled isAuthenticated self=%p -> YES\n", (void *)self);
    return YES;
    // orig_isAuthenticated is kept in case you want a real/debug readback later;
    // intentionally not called here.
}

static void install_objc_swizzle(void) {
    Class cls = objc_getClass("GKLocalPlayer");
    if (!cls) {
        logline("[gk_bypass] swizzle: GKLocalPlayer class not found\n");
        NSLog(@"[gk_bypass] swizzle: GKLocalPlayer not found");
        return;
    }

    // setAuthenticateHandler:
    {
        SEL sel = NSSelectorFromString(@"setAuthenticateHandler:");
        Method m = class_getInstanceMethod(cls, sel);
        if (m) {
            orig_setAuthenticateHandler = (void (*)(id, SEL, id))method_getImplementation(m);
            method_setImplementation(m, (IMP)swizzled_setAuthenticateHandler);
            logline("[gk_bypass] swizzle: setAuthenticateHandler: replaced, orig=%p\n",
                    (void *)orig_setAuthenticateHandler);
        } else {
            logline("[gk_bypass] swizzle: setAuthenticateHandler: method not found\n");
        }
    }

    // isAuthenticated — the actual target
    {
        SEL sel = NSSelectorFromString(@"isAuthenticated");
        Method m = class_getInstanceMethod(cls, sel);
        if (m) {
            orig_isAuthenticated = (BOOL (*)(id, SEL))method_getImplementation(m);
            method_setImplementation(m, (IMP)swizzled_isAuthenticated);
            logline("[gk_bypass] swizzle: isAuthenticated replaced, orig=%p\n",
                    (void *)orig_isAuthenticated);
        } else {
            // If this ever fires, GKLocalPlayer no longer exposes isAuthenticated
            // as a plain ObjC method in this SDK version and GetIsAuthenticated's
            // internal call path needs re-checking from a fresh symbol dump.
            logline("[gk_bypass] swizzle: isAuthenticated method NOT FOUND — unverified for this build\n");
        }
    }
}

// ── constructor ──────────────────────────────────────────────────────────
__attribute__((constructor))
static void init(void) {
    install_crash_handler();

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

    install_objc_swizzle();

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
