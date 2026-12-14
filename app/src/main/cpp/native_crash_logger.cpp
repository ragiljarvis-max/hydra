// Native crash logger for HYDRA.
//
// Why this exists: the Rust (slipstream) and Go (libgojni) tunnel code can die
// with SIGSEGV or SIGABRT. A Java UncaughtExceptionHandler never runs for those,
// so the app vanished with no crash file and an empty in-app log — the exact
// symptom users reported.
//
// This installs a signal handler that writes a report to disk and then chains to
// the previous handler (the Android debuggerd one), so the tombstone still gets
// written and the runtime still aborts.
//
// Signal handlers may only call async-signal-safe functions. write(2), open(2)
// and close(2) are safe; malloc, printf and most of the C library are not, so
// the address is converted to hex by hand into a stack buffer.

#include <jni.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

namespace {

constexpr int kMaxPath = 512;

char g_private_path[kMaxPath];   // filesDir/crash/native-crash.txt
char g_external_path[kMaxPath];  // Android/data/<pkg>/files/crash/native-crash.txt

struct sigaction g_prev_segv;
struct sigaction g_prev_abrt;
struct sigaction g_prev_bus;
struct sigaction g_prev_ill;
struct sigaction g_prev_fpe;

// Hand-rolled, because snprintf is not async-signal-safe.
int append_str(char* dst, int pos, int cap, const char* s) {
    while (*s && pos < cap - 1) dst[pos++] = *s++;
    return pos;
}

int append_hex64(char* dst, int pos, int cap, uintptr_t v) {
    pos = append_str(dst, pos, cap, "0x");
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        int nib = static_cast<int>((v >> shift) & 0xF);
        if (nib == 0 && !started && shift != 0) continue;
        started = true;
        if (pos < cap - 1) dst[pos++] = static_cast<char>(nib < 10 ? '0' + nib : 'a' + nib - 10);
    }
    return pos;
}

int append_dec(char* dst, int pos, int cap, long v) {
    char tmp[24];
    int n = 0;
    bool neg = v < 0;
    unsigned long u = neg ? static_cast<unsigned long>(-v) : static_cast<unsigned long>(v);
    do { tmp[n++] = static_cast<char>('0' + (u % 10)); u /= 10; } while (u && n < 24);
    if (neg && pos < cap - 1) dst[pos++] = '-';
    while (n > 0 && pos < cap - 1) dst[pos++] = tmp[--n];
    return pos;
}

void write_all(int fd, const char* buf, int len) {
    int off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, static_cast<size_t>(len - off));
        if (w <= 0) break;
        off += static_cast<int>(w);
    }
}

void save_report(const char* path, const char* path2, int sig, void* info, void* uc) {
    char buf[1024];
    int pos = 0;
    pos = append_str(buf, pos, sizeof(buf), "==== HYDRA NATIVE CRASH ====\n");
    pos = append_str(buf, pos, sizeof(buf), "signal    : ");
    switch (sig) {
        case SIGSEGV: pos = append_str(buf, pos, sizeof(buf), "SIGSEGV"); break;
        case SIGABRT: pos = append_str(buf, pos, sizeof(buf), "SIGABRT"); break;
        case SIGBUS:  pos = append_str(buf, pos, sizeof(buf), "SIGBUS"); break;
        case SIGILL:  pos = append_str(buf, pos, sizeof(buf), "SIGILL"); break;
        case SIGFPE:  pos = append_str(buf, pos, sizeof(buf), "SIGFPE"); break;
        default:      pos = append_dec(buf, pos, sizeof(buf), sig); break;
    }
    pos = append_str(buf, pos, sizeof(buf), "\n");

    // Fault address from siginfo_t, when the kernel supplied one.
    if (info != nullptr) {
        const siginfo_t* si = static_cast<const siginfo_t*>(info);
        pos = append_str(buf, pos, sizeof(buf), "fault addr: ");
        pos = append_hex64(buf, pos, sizeof(buf), reinterpret_cast<uintptr_t>(si->si_addr));
        pos = append_str(buf, pos, sizeof(buf), "\n");
    }

#if defined(__aarch64__)
    if (uc != nullptr) {
        const ucontext_t* c = static_cast<const ucontext_t*>(uc);
        pos = append_str(buf, pos, sizeof(buf), "pc        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.pc));
        pos = append_str(buf, pos, sizeof(buf), "\nlr        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.regs[30]));
        pos = append_str(buf, pos, sizeof(buf), "\nsp        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.sp));
        pos = append_str(buf, pos, sizeof(buf), "\n");
        static const char* kNames[29] = {
            "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13",
            "x14","x15","x16","x17","x18","x19","x20","x21","x22","x23","x24","x25",
            "x26","x27","x28"
        };
        for (int i = 0; i < 29; ++i) {
            pos = append_str(buf, pos, sizeof(buf), kNames[i]);
            pos = append_str(buf, pos, sizeof(buf), "        : ");
            pos = append_hex64(buf, pos, sizeof(buf),
                               static_cast<uintptr_t>(c->uc_mcontext.regs[i]));
            pos = append_str(buf, pos, sizeof(buf), "\n");
        }
    }
#elif defined(__arm__)
    if (uc != nullptr) {
        const ucontext_t* c = static_cast<const ucontext_t*>(uc);
        pos = append_str(buf, pos, sizeof(buf), "pc        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.arm_pc));
        pos = append_str(buf, pos, sizeof(buf), "\nlr        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.arm_lr));
        pos = append_str(buf, pos, sizeof(buf), "\nsp        : ");
        pos = append_hex64(buf, pos, sizeof(buf), static_cast<uintptr_t>(c->uc_mcontext.arm_sp));
        pos = append_str(buf, pos, sizeof(buf), "\n");
    }
#elif defined(__x86_64__)
    if (uc != nullptr) {
        const ucontext_t* c = static_cast<const ucontext_t*>(uc);
        pos = append_str(buf, pos, sizeof(buf), "rip       : ");
        pos = append_hex64(buf, pos, sizeof(buf),
                           static_cast<uintptr_t>(c->uc_mcontext.gregs[REG_RIP]));
        pos = append_str(buf, pos, sizeof(buf), "\nrsp       : ");
        pos = append_hex64(buf, pos, sizeof(buf),
                           static_cast<uintptr_t>(c->uc_mcontext.gregs[REG_RSP]));
        pos = append_str(buf, pos, sizeof(buf), "\n");
    }
#endif
    pos = append_str(buf, pos, sizeof(buf),
                     "note      : a native crash cannot unwind a Java stack; "
                     "check logcat for the tombstone if available.\n");

    for (int i = 0; i < 2; ++i) {
        const char* p = (i == 0) ? path : path2;
        if (p == nullptr || p[0] == '\0') continue;
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            write_all(fd, buf, pos);
            fsync(fd);
            close(fd);
        }
    }
}

void chain(const struct sigaction* prev, int sig, siginfo_t* info, void* uc) {
    if (prev->sa_flags & SA_SIGINFO) {
        if (prev->sa_sigaction != nullptr) prev->sa_sigaction(sig, info, uc);
    } else if (prev->sa_handler == SIG_DFL || prev->sa_handler == SIG_IGN) {
        // Restore the default and re-raise so the runtime dies the way it would
        // have without us, leaving the tombstone intact.
        signal(sig, SIG_DFL);
        raise(sig);
    } else if (prev->sa_handler != nullptr) {
        prev->sa_handler(sig);
    }
}

void handler(int sig, siginfo_t* info, void* uc) {
    save_report(g_private_path, g_external_path, sig, info, uc);
    const struct sigaction* prev = nullptr;
    switch (sig) {
        case SIGSEGV: prev = &g_prev_segv; break;
        case SIGABRT: prev = &g_prev_abrt; break;
        case SIGBUS:  prev = &g_prev_bus; break;
        case SIGILL:  prev = &g_prev_ill; break;
        case SIGFPE:  prev = &g_prev_fpe; break;
        default: break;
    }
    if (prev != nullptr) chain(prev, sig, info, uc);
    signal(sig, SIG_DFL);
    raise(sig);
}

void install_one(int sig, struct sigaction* prev) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    // An alt stack larger than SIGSTKSZ: the handler is small but runs on a
    // stack overflow, which is a real cause here (deep recursion in native code).
    static char alt_stack[SIGSTKSZ * 4];
    stack_t ss;
    ss.ss_sp = alt_stack;
    ss.ss_size = sizeof(alt_stack);
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);
    sigaction(sig, &sa, prev);
}

void copy_str(char* dst, const char* src, int cap) {
    if (src == nullptr) { dst[0] = '\0'; return; }
    strncpy(dst, src, static_cast<size_t>(cap - 1));
    dst[cap - 1] = '\0';
}

}  // namespace

extern "C" JNIEXPORT void JNICALL
Java_net_hydra_tunnel_util_NativeCrashLogger_install(
    JNIEnv* env, jobject /*thiz*/, jstring privatePath, jstring externalPath) {
    if (privatePath != nullptr) {
        const char* p = env->GetStringUTFChars(privatePath, nullptr);
        if (p != nullptr) { copy_str(g_private_path, p, kMaxPath); env->ReleaseStringUTFChars(privatePath, p); }
    }
    if (externalPath != nullptr) {
        const char* p = env->GetStringUTFChars(externalPath, nullptr);
        if (p != nullptr) { copy_str(g_external_path, p, kMaxPath); env->ReleaseStringUTFChars(externalPath, p); }
    }

    // SIGABRT matters most for Go: an unrecovered panic calls abort().
    install_one(SIGSEGV, &g_prev_segv);
    install_one(SIGABRT, &g_prev_abrt);
    install_one(SIGBUS, &g_prev_bus);
    install_one(SIGILL, &g_prev_ill);
    install_one(SIGFPE, &g_prev_fpe);
}
