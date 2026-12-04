// gk_bypass.mm
// SetAuthenticateHandler: ObjC method swizzle — avoids touching executable pages
// entirely, sidesteps LiveContainer's CoW/JIT guard problem.
// GetIsAuthenticated: MSHookFunction (confirmed working, orig non-null).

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
#include <dlfcn.h>
#include <signal.h>
#include <execinfo.h>
#include <string.h>
#include <mach/mach.h>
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

// ── typedefs ──────────────────────────────────────────────────────────────────
typedef void (*GKW_OnAuthenticate)(int64_t taskId, void * _Nullable playerPtr);
typedef void (*GKW_OnAuthenticateError)(int64_t taskId, NSError * _Nonnull * _Nonnull errorPtr);

static bool (*orig_GetIsAuthenticated)(void * _Nonnull * _Nonnull) = NULL;

// ── ObjC swizzle: GKLocalPlayer setAuthenticateHandler: ──────────────────────
// The C shim is a thin wrapper — the game almost certainly drives this through
// the ObjC method. Swizzling replaces the IMP in the class vtable, no page
// permissions needed, no CoW issue.
static void (*orig_setAuthenticateHandler)(id, SEL, id) = NULL;

static void swizzled_setAuthenticateHandler(id self, SEL _cmd, id handler) {
    const char *probe = "[gk_bypass] OBJC_PROBE setAuthenticateHandler:\n";
    write(g_log, probe, 48);
    logline("[gk_bypass] swizzled setAuthenticateHandler: self=%p handler=%p\n",
            (void *)self, (void *)handler);
    NSLog(@"[gk_bypass] swizzled setAuthenticateHandler self=%p", (void *)self);

    // Fire the handler block immediately with nil player = no sign-in sheet
    // Handler type: void (^)(GKPlayer * _Nullable, UIViewController * _Nullable,
    //                        void (^ _Nullable)(NSError * _Nullable))
    // We call it with (nil, nil, nil) — game sees no player, no VC, no error block
    if (handler) {
        void (^block)(id, id, id) = (__bridge void (^)(id, id, id))(__bridge void *)handler;
        block(nil, nil, nil);
        logline("[gk_bypass] handler block fired with (nil, nil, nil)\n");
    }
    // original intentionally NOT called — skips the GC sign-in sheet entirely
}

static void install_objc_swizzle(void) {
    Class cls = objc_getClass("GKLocalPlayer");
    if (!cls) {
        logline("[gk_bypass] swizzle: GKLocalPlayer class not found\n");
        NSLog(@"[gk_bypass] swizzle: GKLocalPlayer not found");
        return;
    }

    SEL sel = NSSelectorFromString(@"setAuthenticateHandler:");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        logline("[gk_bypass] swizzle: setAuthenticateHandler: method not found\n");
        NSLog(@"[gk_bypass] swizzle: method not found");
        return;
    }

    orig_setAuthenticateHandler = (void (*)(id, SEL, id))method_getImplementation(m);
    method_setImplementation(m, (IMP)swizzled_setAuthenticateHandler);

    logline("[gk_bypass] swizzle: setAuthenticateHandler: replaced, orig IMP=%p\n",
            (void *)orig_setAuthenticateHandler);
    NSLog(@"[gk_bypass] swizzle: setAuthenticateHandler: installed orig=%p",
          (void *)orig_setAuthenticateHandler);
}

// ── GetIsAuthenticated: MSHookFunction ───────────────────────────────────────
static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    logline("[gk_bypass] GetIsAuthenticated fired — returning YES\n");
    return true;
}

// ── vmoffset for GetIsAuthenticated (export trie, uploaded GKW binary) ────────
static const uintptr_t kGetIsAuth_vmoffset = 0x18c34;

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

    // ── ObjC swizzle for SetAuthenticateHandler ───────────────────────────────
    install_objc_swizzle();

    // ── MSHookFunction for GetIsAuthenticated ─────────────────────────────────
    uintptr_t slide = get_gkw_slide();
    if (slide) {
        void *get_target = (void *)(slide + kGetIsAuth_vmoffset);
        logline("[gk_bypass] get_target=%p\n", get_target);
        MSHookFunction(get_target,
                       (void *)hooked_GetIsAuthenticated,
                       (void **)&orig_GetIsAuthenticated);
        logline("[gk_bypass] MSHookFunction GetIsAuthenticated orig=%p\n",
                orig_GetIsAuthenticated);
    } else {
        logline("[gk_bypass] ERROR: GKW slide not found, GetIsAuthenticated not hooked\n");
    }

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
