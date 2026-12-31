// SPDX-License-Identifier: MIT
//
// Regression test for a 16-bit LOCK CMPXCHG whose operand crosses a 16-byte boundary.
//
// Arm64 has no single atomic for such an operand, so FEX compares and stores its two bytes one after the other. When
// another thread changed the upper byte between FEX's load and its compare-exchange of that byte, FEX returned the
// expected value although nothing was stored: the guest saw ZF = 1 and lost its update.
//
// One thread flips the upper byte with plain stores and never touches the lower one. The main thread is the only one to
// change the lower byte: after each CMPXCHG that reports success, the lower byte must be the one it asked for.
//
// Build: eac-tests/cas16-split/build.sh [clang]   (x86-64 binary, run it under FEX)
// Run:   ./cas16_split_test   (exit status = 0 on PASS)

#if !defined(__x86_64__)
#error "x86-64 only: the test uses x86 instructions"
#endif

typedef unsigned char u8;
typedef unsigned short u16;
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
enum { SYS_write = 1, SYS_clock_gettime = 228, SYS_exit_group = 231, SYS_exit = 60 };

static void puts_(const char* s) {
  u64 n = 0;
  while (s[n]) ++n;
  sc6(SYS_write, 1, (i64)s, n, 0, 0, 0);
}
static void putu(u64 v) {
  char b[24];
  int i = 23;
  b[i] = 0;
  do { b[--i] = '0' + v % 10; v /= 10; } while (v);
  puts_(b + i);
}

static u8 buffer[64] __attribute__((aligned(64)));
static volatile int stop, running;
static u8 stack[65536] __attribute__((aligned(16)));

__attribute__((used, noreturn)) static void flipper(void) {
  volatile u8* upper = &buffer[16];
  running = 1;
  while (!stop) {
    *upper = 0xAA;
    *upper = 0x55;
  }
  for (;;) sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
}

// clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)
i64 spawn(void* top);
__asm__(".text\n.globl spawn\nspawn:\n mov %rdi, %rsi\n mov $0x50f00, %edi\n xor %edx, %edx\n xor %r10d, %r10d\n xor %r8d, %r8d\n"
        " mov $56, %eax\n syscall\n test %rax, %rax\n jnz 1f\n xor %ebp, %ebp\n call flipper\n1: ret\n");

static u64 now_ms(void) {
  struct { i64 s, ns; } t;
  sc6(SYS_clock_gettime, 1, (i64)&t, 0, 0, 0, 0);
  return t.s * 1000 + t.ns / 1000000;
}

__attribute__((used, noreturn)) static void run(void) {
  u16* word = (u16*)&buffer[15];
  volatile u8* lower = &buffer[15];
  u64 stored = 0, failed = 0, lost = 0;
  if (spawn(stack + sizeof(stack)) < 0) {
    puts_("clone failed\nRESULT: FAIL\n");
    sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
  }
  while (!running) __asm__ volatile("pause");

  const u64 end = now_ms() + 3000;
  while (now_ms() < end) {
    for (int i = 0; i < 1000; ++i) {
      u16 expected = *(volatile u16*)word;
      const u16 desired = (u16)(expected ^ 1);
      u8 ok;
      __asm__ volatile("lock cmpxchgw %3, %1\n sete %0" : "=q"(ok), "+m"(*word), "+a"(expected) : "r"(desired) : "cc");
      if (!ok) {
        ++failed;
      } else {
        ++stored;
        lost += *lower != (u8)desired;
      }
    }
  }
  stop = 1;

  puts_("stored "); putu(stored);
  puts_(", failed "); putu(failed);
  puts_(", reported as stored but lost "); putu(lost);
  puts_("\n");
  const int pass = stored != 0 && lost == 0;
  puts_(pass ? "RESULT: PASS\n" : "RESULT: FAIL\n");
  for (;;) sc6(SYS_exit_group, !pass, 0, 0, 0, 0, 0);
}

__attribute__((naked, noreturn, used)) void _start(void) { __asm__ volatile("xor %ebp, %ebp\n and $-16, %rsp\n call run\n"); }
