// SPDX-License-Identifier: MIT
//
// Regression test: a signal that arrives while an instruction faults sees, and returns to, the live registers.
//
// A thread changes its registers and executes ud2 in a loop; the SIGILL handler skips it. Another thread sends it SIGUSR1 all the
// time. Both handlers and the loop check that the registers belong together.
//
// FEX raises the SIGILL from a stub that first writes the guest registers to memory. A SIGUSR1 during that got the registers of an
// earlier point, and returning from its handler made them the thread's.
//
// Build: eac-tests/signal-fault/build.sh [clang]   (x86-64 binary, run it under FEX)
// Run:   ./signal_fault_test   (exit status = 0 on PASS)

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

enum { GREGS_OFF = 40, R12 = 4, R13 = 5, R14 = 6, R15 = 7, RIP = 16 };
static unsigned char stack[65536] __attribute__((aligned(16)));
static volatile u32 tid;
static volatile u64 stop, bad_ill, bad_usr1, bad_loop, faults, signals;
__attribute__((used)) volatile u64 current; // the loop's counter, written before the ud2
extern char loop_begin[], loop_end[];

// r12 is the counter; the others follow it in one instruction each, before the ud2. Registers of an earlier iteration belong
// together too, so the counter is compared with memory.
static int consistent(const i64* gregs) { return gregs[R12] == (i64)current && gregs[R13] == ~gregs[R12] && gregs[R14] == gregs[R12] + 7 && gregs[R15] == gregs[R12] * 8; }
static void on_ill(int sig, void* info, char* ucontext) {
  i64* gregs = (i64*)(ucontext + GREGS_OFF);
  ++faults;
  bad_ill += !consistent(gregs);
  gregs[RIP] += 2;
}
static void on_usr1(int sig, void* info, char* ucontext) {
  const i64* gregs = (const i64*)(ucontext + GREGS_OFF);
  ++signals;
  // Only at the ud2 are all four registers set.
  if ((char*)gregs[RIP] == loop_begin) bad_usr1 += !consistent(gregs);
}

__attribute__((used)) static void thread_main(void) {
  u64 bad = 0;
  __asm__ volatile("xor %%r12d, %%r12d\n"
                   "1: inc %%r12\n mov %%r12, %%r13\n not %%r13\n lea 7(%%r12), %%r14\n lea (,%%r12,8), %%r15\n"
                   " mov %%r12, current(%%rip)\n"
                   "loop_begin: ud2\nloop_end:\n"
                   " cmp %%r12, current(%%rip)\n jne 2f\n"
                   " mov %%r12, %%rax\n not %%rax\n cmp %%rax, %%r13\n jne 2f\n"
                   " lea 7(%%r12), %%rax\n cmp %%rax, %%r14\n jne 2f\n"
                   " lea (,%%r12,8), %%rax\n cmp %%rax, %%r15\n je 3f\n"
                   "2: incq %[bad]\n"
                   "3: cmpq $0, %[stop]\n je 1b\n"
                   : [bad] "+m"(bad)
                   : [stop] "m"(stop)
                   : "rax", "r12", "r13", "r14", "r15", "cc", "memory");
  bad_loop = bad;
}

__attribute__((used, noreturn)) static void run(void) {
  const i64 pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
  action(SIGILL, (void*)on_ill);
  action(SIGUSR1, (void*)on_usr1);
  const i64 id = spawn(stack + sizeof(stack), &tid);
  if (id < 0) {
    out("clone failed\nRESULT: FAIL\n");
    sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
  }
  const u64 end = now_ns() + 8000000000UL;
  while (now_ns() < end) sc6(SYS_tgkill, pid, id, SIGUSR1, 0, 0, 0);
  stop = 1;
  while (tid) __asm__ volatile("pause");
  const int fail = !faults || !signals || bad_ill || bad_usr1 || bad_loop;
  out("faults "); outdec(faults); out(", signals "); outdec(signals); out("; wrong registers in the SIGILL handler "); outdec(bad_ill);
  out(", in the SIGUSR1 handler "); outdec(bad_usr1); out(", in the loop "); outdec(bad_loop);
  out(fail ? "\nRESULT: FAIL\n" : "\nRESULT: PASS\n");
  for (;;) sc6(SYS_exit_group, fail, 0, 0, 0, 0, 0);
}

__attribute__((naked, noreturn, used)) void _start(void) { __asm__ volatile("xor %ebp, %ebp\n and $-16, %rsp\n call run\n"); }
