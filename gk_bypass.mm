// gk_bypass.mm
// Bypasses GKLocalPlayer_SetAuthenticateHandler + GKLocalPlayer_GetIsAuthenticated
// SetAuthenticateHandler: manual B-patch (Substrate can't trampoline this slot
// under LiveContainer's code-signing model).
// GetIsAuthenticated: MSHookFunction (works fine).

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
#include <string.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>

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

// ── replacements ──────────────────────────────────────────────────────────────
static void hooked_SetAuthenticateHandler(
    int64_t taskId,
    GKW_OnAuthenticate onAuthenticate,
    GKW_OnAuthenticateError onAuthenticateError
) {
    // raw write — first thing, before anything else can fault
    const char *probe = "[gk_bypass] HOOK_PROBE\n";
    write(g_log, probe, 23);

    logline("[gk_bypass] SetAuthenticateHandler fired — taskId=%lld\n", (long long)taskId);
    NSLog(@"[gk_bypass] SetAuthenticateHandler fired taskId=%lld", (long long)taskId);
    if (onAuthenticate) {
        onAuthenticate(taskId, NULL);   // NULL = no GC account, skip sign-in sheet
    }
}

static bool hooked_GetIsAuthenticated(void * _Nonnull * _Nonnull pointer) {
    logline("[gk_bypass] GetIsAuthenticated fired — returning YES\n");
    return true;
}

// ── vmoffsets (export trie of uploaded GKW binary) ───────────────────────────
//   _GKLocalPlayer_SetAuthenticateHandler = 0x18518
//   real prologue (+4, past B #1 stub)    = 0x1851c  ← patch site
//   _GKLocalPlayer_GetIsAuthenticated     = 0x18c34
static const uintptr_t kSetHandler_vmoffset      = 0x18518;
static const uintptr_t kSetHandler_prologue_skip = 4;
static const uintptr_t kGetIsAuth_vmoffset       = 0x18c34;

// ── manual B-patch ────────────────────────────────────────────────────────────
static bool patch_branch(void *patch_site, void *target_fn) {
    uintptr_t src = (uintptr_t)patch_site;
    uintptr_t dst = (uintptr_t)target_fn;
    int64_t delta = (int64_t)(dst - src);

    if (delta > 0x7FFFFFFll || delta < -0x8000000ll) {
        logline("[gk_bypass] patch_branch: delta %lld out of B range\n", (long long)delta);
        return false;
    }

    uint32_t insn = (uint32_t)(0x14000000u | (uint32_t)((delta >> 2) & 0x03FFFFFFu));
    logline("[gk_bypass] patch_branch: site=%p target=%p delta=%lld insn=0x%08x\n",
            patch_site, target_fn, (long long)delta, insn);

    mach_port_t task = mach_task_self();
    uintptr_t page   = src & ~(uintptr_t)(PAGE_SIZE - 1);

    kern_return_t kr = vm_protect(task, page, PAGE_SIZE, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        logline("[gk_bypass] vm_protect RW failed: %d\n", kr);
        return false;
    }

    kr = vm_write(task, src, (vm_offset_t)&insn, sizeof(insn));
    if (kr != KERN_SUCCESS) {
        logline("[gk_bypass] vm_write failed: %d\n", kr);
        vm_protect(task, page, PAGE_SIZE, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
        return false;
    }

    kr = vm_protect(task, page, PAGE_SIZE, FALSE,
                    VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS)
        logline("[gk_bypass] vm_protect RX restore failed: %d\n", kr);

    sys_icache_invalidate((void *)src, sizeof(insn));
    logline("[gk_bypass] patch_branch: success\n");
    return true;
}

// ── GKW slide ─────────────────────────────────────────────────────────────────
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

    uintptr_t slide = get_gkw_slide();
    if (!slide) {
        logline("[gk_bypass] ERROR: GameKitWrapper not found in dyld image list\n");
        AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
        return;
    }

    void *set_target = (void *)(slide + kSetHandler_vmoffset + kSetHandler_prologue_skip);
    void *get_target = (void *)(slide + kGetIsAuth_vmoffset);

    logline("[gk_bypass] hook targets: set=%p get=%p\n", set_target, get_target);

    // ── SetAuthenticateHandler: manual B-patch ────────────────────────────────
    bool set_ok = patch_branch(set_target, (void *)hooked_SetAuthenticateHandler);
    logline("[gk_bypass] SetAuthenticateHandler patch: %s\n", set_ok ? "OK" : "FAILED");

    // verify the instruction actually survived — if this reads back as ff 03 02 d1
    // the page was restored under us and we need a different approach
    uint32_t written = 0;
    memcpy(&written, set_target, 4);
    logline("[gk_bypass] verify patch read-back: 0x%08x\n", written);

    if (!set_ok)
        NSLog(@"[gk_bypass] ERROR: SetAuthenticateHandler patch failed");
    else
        NSLog(@"[gk_bypass] SetAuthenticateHandler patched OK, read-back=0x%08x", written);

    // ── GetIsAuthenticated: MSHookFunction (works fine here) ──────────────────
    MSHookFunction(get_target,
                   (void *)hooked_GetIsAuthenticated,
                   (void **)&orig_GetIsAuthenticated);
    logline("[gk_bypass] MSHookFunction GetIsAuthenticated orig=%p\n", orig_GetIsAuthenticated);

    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("[gk_bypass] init complete\n");
}
