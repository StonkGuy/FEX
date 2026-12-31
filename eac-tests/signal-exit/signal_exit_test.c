// SPDX-License-Identifier: MIT
//
// Regression test: a thread can exit while other threads send it signals.
//
// Wine's NtSuspendThread and NtGetContextThread send SIGUSR1 to threads that may be exiting. Linux runs no handler once exit has
// started. FEX freed the thread's signal stack and state with signals still deliverable, so its handler ran on freed memory and the
// process died by SIGSEGV.
//
// Build: eac-tests/signal-exit/build.sh [clang]   (x86-64 binary, run it under FEX)
// Run:   ./signal_exit_test   (exit status = 0 on PASS)

#if !defined(__x86_64__)
#error "x86-64 only: the test executes x86 instructions"
#endif

typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

static inline i64 sc6(i64 nr, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
  i64 ret;
  register i64 r10 __asm__("r10") = d;
  register i64 r8 __asm__("r8") = e;
  register i64 r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return ret;
}
enum { SYS_write = 1, SYS_rt_sigaction = 13, SYS_getpid = 39, SYS_clock_gettime = 228, SYS_exit_group = 231, SYS_tgkill = 234 };
enum { SIGILL = 4, SIGUSR1 = 10, SA_SIGINFO = 4, SA_RESTORER = 0x04000000 };
struct ksigaction { void* handler; u64 flags; void* restorer; u64 mask; };
__attribute__((naked, used)) static void restore_rt(void) { __asm__ volatile("mov $15, %eax\n syscall\n"); }

static void out(const char* s) { u64 n = 0; while (s[n]) ++n; sc6(SYS_write, 1, (i64)s, n, 0, 0, 0); }
static void outdec(u64 v) { char b[21]; int i = 20; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }
static u64 now_ns(void) { u64 ts[2]; sc6(SYS_clock_gettime, 1, (i64)ts, 0, 0, 0, 0); return ts[0] * 1000000000UL + ts[1]; }
static void action(int sig, void* handler) {
  struct ksigaction sa = {handler, SA_SIGINFO | SA_RESTORER, (void*)restore_rt, 0};
  sc6(SYS_rt_sigaction, sig, (i64)&sa, 0, 8, 0, 0);
}

// clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_PARENT_SETTID |
//       CLONE_CHILD_CLEARTID): the thread runs thread_main and exits
i64 spawn(void* top, volatile u32* tid);
__asm__(".text\n.globl spawn\nspawn:\n mov %rsi, %rdx\n mov %rsi, %r10\n mov %rdi, %rsi\n mov $0x350f00, %edi\n xor %r8d, %r8d\n"
        " mov $56, %eax\n syscall\n test %rax, %rax\n jnz 1f\n xor %ebp, %ebp\n call thread_main\n"
        " xor %edi, %edi\n mov $60, %eax\n syscall\n1: ret\n");

static unsigned char stack[65536] __attribute__((aligned(16)));
static volatile u32 tid;
static volatile u64 handled;

static void on_usr1(void) { __atomic_add_fetch(&handled, 1, __ATOMIC_RELAXED); }
__attribute__((used)) static void thread_main(void) {}

__attribute__((used, noreturn)) static void run(void) {
  const i64 pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  u64 threads = 0, sent = 0;
  action(SIGUSR1, (void*)on_usr1);
  const u64 end = now_ns() + 5000000000UL;
  while (now_ns() < end) {
    const i64 id = spawn(stack + sizeof(stack), &tid);
    if (id < 0) {
      out("clone failed\nRESULT: FAIL\n");
      sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
    }
    ++threads;
    // Until the thread is gone; its stack is free once tid is cleared.
    while (sc6(SYS_tgkill, pid, id, SIGUSR1, 0, 0, 0) == 0) ++sent;
    while (tid) __asm__ volatile("pause");
  }
  out("threads "); outdec(threads); out(", signals sent "); outdec(sent); out(", handled "); outdec(handled);
  out("\nRESULT: PASS\n");
  for (;;) sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}

__attribute__((naked, noreturn, used)) void _start(void) { __asm__ volatile("xor %ebp, %ebp\n and $-16, %rsp\n call run\n"); }
