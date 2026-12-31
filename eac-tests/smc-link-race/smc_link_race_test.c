// SPDX-License-Identifier: MIT
//
// Regression test: a call that is executed for the first time while another thread rewrites its target runs the new code
// from then on.
//
// Each round has a caller nobody has executed yet, "call target; ret", and a target on a page of its own,
// "mov eax, OLD; ret". The main thread calls the caller while a second thread changes OLD to NEW. That first call may
// return either value. When the write is done, the main thread serializes and calls again: now only NEW is right.
//
// A translator that links the call to the translated target has to do it under the lock that invalidations take. FEX
// released it between compiling the target and linking to it. A write in between dropped the target, the caller was
// linked to the dropped code, and as nothing knew about that link, the old code ran until the caller was invalidated.
//
// Build: eac-tests/smc-link-race/build.sh [clang]   (x86-64 binary, run it under FEX)
// Run:   ./smc_link_race_test   (exit status = 0 on PASS)

#if !defined(__x86_64__)
#error "x86-64 only: the test executes x86 instructions"
#endif

typedef unsigned char u8;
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
enum { SYS_write = 1, SYS_mmap = 9, SYS_munmap = 11, SYS_clock_gettime = 228, SYS_exit_group = 231, SYS_exit = 60 };
enum { ROUNDS = 1024, STRIDE = 64, PAGE = 4096, OLD = 1, NEW = 2 };

static void out(const char* s) { u64 n = 0; while (s[n]) ++n; sc6(SYS_write, 1, (i64)s, n, 0, 0, 0); }
static void outdec(u64 v) { char b[21]; int i = 20; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }
static u64 now_ns(void) { u64 ts[2]; sc6(SYS_clock_gettime, 1, (i64)ts, 0, 0, 0, 0); return ts[0] * 1000000000UL + ts[1]; }

static u8 stack[65536] __attribute__((aligned(16)));
static u8* volatile target;
static volatile u64 begin, done, delay_ns;

__attribute__((used, noreturn)) static void writer(void) {
  for (u64 round = 1;; ++round) {
    while (begin != round) __asm__ volatile("pause");
    const u64 until = now_ns() + delay_ns;
    while (now_ns() < until) {}
    *(volatile u32*)(target + 1) = NEW;
    done = round;
  }
}

// clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)
i64 spawn(void* top);
__asm__(".text\n.globl spawn\nspawn:\n mov %rdi, %rsi\n mov $0x50f00, %edi\n xor %edx, %edx\n xor %r10d, %r10d\n xor %r8d, %r8d\n"
        " mov $56, %eax\n syscall\n test %rax, %rax\n jnz 1f\n xor %ebp, %ebp\n call writer\n1: ret\n");

static void serialize(void) {
  u32 a = 0, b, c = 0, d;
  __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)::"memory");
}

__attribute__((used, noreturn)) static void run(void) {
  u64 rounds = 0, first_old = 0, stale = 0, seed = 0x9e3779b97f4a7c15UL;
  if (spawn(stack + sizeof(stack)) < 0) {
    out("clone failed\nRESULT: FAIL\n");
    sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
  }

  const u64 size = ROUNDS * PAGE + ROUNDS * STRIDE;
  const u64 end = now_ns() + 10000000000UL;
  while (now_ns() < end) {
    u8* targets = (u8*)sc6(SYS_mmap, 0, size, 7, 0x22, -1, 0);
    if ((i64)targets < 0) {
      out("mmap failed\nRESULT: FAIL\n");
      sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
    }
    u8* callers = targets + ROUNDS * PAGE;
    for (u64 i = 0; i < ROUNDS; ++i) {
      u8* t = targets + i * PAGE;
      t[0] = 0xb8; // mov eax, OLD
      *(u32*)(t + 1) = OLD;
      t[5] = 0xc3;
      u8* c = callers + i * STRIDE;
      c[0] = 0xe8; // call target
      *(u32*)(c + 1) = (u32)(t - (c + 5));
      c[5] = 0xc3;
    }

    for (u64 i = 0; i < ROUNDS; ++i) {
      u32 (*caller)(void) = (u32 (*)(void))(callers + i * STRIDE);
      seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
      delay_ns = seed % 150000;
      target = targets + i * PAGE;
      begin = ++rounds;
      first_old += caller() == OLD;
      while (done != rounds) __asm__ volatile("pause");
      serialize();
      stale += caller() != NEW;
    }
    sc6(SYS_munmap, (i64)targets, size, 0, 0, 0, 0);
  }

  out("rounds "); outdec(rounds);
  out(", first call before the write "); outdec(first_old);
  out(", old code after the write "); outdec(stale);
  out(stale ? "\nRESULT: FAIL\n" : "\nRESULT: PASS\n");
  for (;;) sc6(SYS_exit_group, stale != 0, 0, 0, 0, 0, 0);
}

__attribute__((naked, noreturn, used)) void _start(void) { __asm__ volatile("xor %ebp, %ebp\n and $-16, %rsp\n call run\n"); }
