// gk_bypass.mm
//
// Three ObjC method swizzles, all page-free (method_setImplementation only
// rewrites a pointer in a class's method list, never an executable page, so
// none of this needs JIT/jailbreak and none of it triggers the W^X kill the
// earlier MSHookFunction/vmoffset approach hit).
//
// 1) -[GKLocalPlayer setAuthenticateHandler:]  — fires the handler block with
//    (nil, nil, nil) immediately, so no sign-in sheet is ever requested.
// 2) -[GKLocalPlayer isAuthenticated]          — forced YES. Confirmed from
//    GameKitWrapper's symbol table that GKLocalPlayer_GetIsAuthenticated(
//    pointer:) delegates to this getter via objc_msgSend, so hooking it here
//    covers that Swift C-export too.
// 3) -[UIViewController presentViewController:animated:completion:]  — safety
//    net. Suppresses presentation of anything whose class is GameKit-prefixed
//    ("GK..."), in case (1) loses a race with GameKitWrapper's own init or
//    with an early SetAuthenticateHandler call from the game and a real
//    sign-in VC gets created before swizzle #1 is installed.
//
// UNVERIFIED: whether the sign-in prompt you're still seeing is a GK*-
// prefixed UIViewController at all, versus a system-level (SpringBoard/gamed)
// alert that no in-process hook can reach. Swizzle #3 logs the class name of
// everything presented so the next run's gk_bypass.txt will show which case
// this is — read that log before assuming this patch fixed it.

#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <GameKit/GameKit.h>
#import <UIKit/UIKit.h>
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

// ── crash handler ─────────────────────────────────────────────────────────
// Kept for anything unrelated to codesigning (null derefs, etc). It will NOT
// catch a kernel codesigning kill from an executable-page write — that is not
// delivered as a catchable signal. None of the three swizzles below write to
// a code page, so this handler should stay quiet with this patch.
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

// ── swizzle 1: -setAuthenticateHandler: ──────────────────────────────────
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

// ── swizzle 2: -isAuthenticated ──────────────────────────────────────────
static BOOL (*orig_isAuthenticated)(id, SEL) = NULL;

static BOOL swizzled_isAuthenticated(id self, SEL _cmd) {
    logline("[gk_bypass] swizzled isAuthenticated self=%p -> YES\n", (void *)self);
    return YES;
    // orig_isAuthenticated kept for a possible debug readback later;
    // intentionally not called here.
}

// ── swizzle 3: -presentViewController:animated:completion: (safety net) ──
static void (*orig_presentViewController)(id, SEL, UIViewController *, BOOL, void (^)(void)) = NULL;

static void swizzled_presentViewController(id self, SEL _cmd,
                                            UIViewController *vcToPresent,
                                            BOOL animated,
                                            void (^completion)(void)) {
    NSString *cls = NSStringFromClass([vcToPresent class]);
    logline("[gk_bypass] presentViewController: class=%s\n", cls.UTF8String);
    NSLog(@"[gk_bypass] presentViewController: class=%@", cls);

    // GameKit's private sign-in/UI classes are prefixed "GK". Anything else
    // (the game's own UI) passes through untouched.
    if ([cls hasPrefix:@"GK"]) {
        logline("[gk_bypass] suppressed presentation of %s\n", cls.UTF8String);
        if (completion) completion();  // don't leave the caller's flow hanging
        return;  // never actually shown
    }

    orig_presentViewController(self, _cmd, vcToPresent, animated, completion);
}

// ── install ───────────────────────────────────────────────────────────────
static void install_objc_swizzle(void) {
    // GKLocalPlayer: setAuthenticateHandler: and isAuthenticated
    Class gkCls = objc_getClass("GKLocalPlayer");
    if (!gkCls) {
        logline("[gk_bypass] swizzle: GKLocalPlayer class not found\n");
        NSLog(@"[gk_bypass] swizzle: GKLocalPlayer not found");
    } else {
        {
            SEL sel = NSSelectorFromString(@"setAuthenticateHandler:");
            Method m = class_getInstanceMethod(gkCls, sel);
            if (m) {
                orig_setAuthenticateHandler = (void (*)(id, SEL, id))method_getImplementation(m);
                method_setImplementation(m, (IMP)swizzled_setAuthenticateHandler);
                logline("[gk_bypass] swizzle: setAuthenticateHandler: replaced, orig=%p\n",
                        (void *)orig_setAuthenticateHandler);
            } else {
                logline("[gk_bypass] swizzle: setAuthenticateHandler: method not found\n");
            }
        }
        {
            SEL sel = NSSelectorFromString(@"isAuthenticated");
            Method m = class_getInstanceMethod(gkCls, sel);
            if (m) {
                orig_isAuthenticated = (BOOL (*)(id, SEL))method_getImplementation(m);
                method_setImplementation(m, (IMP)swizzled_isAuthenticated);
                logline("[gk_bypass] swizzle: isAuthenticated replaced, orig=%p\n",
                        (void *)orig_isAuthenticated);
            } else {
                // If this ever fires, GKLocalPlayer no longer exposes isAuthenticated
                // as a plain ObjC method in this SDK and GetIsAuthenticated's internal
                // call path needs re-checking from a fresh symbol dump.
                logline("[gk_bypass] swizzle: isAuthenticated method NOT FOUND — unverified for this build\n");
            }
        }
    }

    // UIViewController: presentViewController:animated:completion: (safety net)
    {
        Class uivcCls = objc_getClass("UIViewController");
        SEL sel = @selector(presentViewController:animated:completion:);
        Method m = class_getInstanceMethod(uivcCls, sel);
        if (m) {
            orig_presentViewController = (void (*)(id, SEL, UIViewController *, BOOL, void (^)(void)))
                method_getImplementation(m);
            method_setImplementation(m, (IMP)swizzled_presentViewController);
            logline("[gk_bypass] swizzle: presentViewController: replaced, orig=%p\n",
                    (void *)orig_presentViewController);
        } else {
            logline("[gk_bypass] swizzle: presentViewController: method not found\n");
        }
    }
}

// ── constructor ───────────────────────────────────────────────────────────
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
