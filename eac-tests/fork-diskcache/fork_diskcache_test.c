// SPDX-License-Identifier: MIT
//
// Regression guard: a process that forks while FEX's disk cache is storing compiled code must not leave the child
// hung. FEX forks with a raw clone that keeps only the forking thread; the disk cache's writer thread does not exist
// in the child, and a child that still reads or writes the cache can wait forever on state that thread owned (a
// hung child sleeping on a futex was seen live in Wine's process start-up, and VRChat intermittently stopped before
// joining a world). Upstream FEX-Emu 90ef268d ("DiskCache: Disable on fork") turns the cache off in the child.
//
// A chain of LEVELS processes: each level runs a function no earlier level ran (so FEX compiles a new block from the
// binary and queues it for the disk cache), then forks; the child carries the chain on and the parent waits for it.
// The program holds no lock of its own across fork, so on hardware every level finishes. The race needs a denser
// fork rate than this test reaches, so it is a guard (it must keep completing), not a reproducer.
//
// The binary is x86-64 only. Run it under FEX with FEX_DISKCACHE=1, and on a real x86-64 Linux for the reference.
// Build: eac-tests/fork-diskcache/build.sh [clang]
// Run:   ./fork_diskcache_test   (exit status = number of failed checks)

#if !defined(__x86_64__)
#error "x86-64 only: the test executes x86 instructions"
#endif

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
#define sc1(n, a) sc6(n, (i64)(a), 0, 0, 0, 0, 0)
#define sc2(n, a, b) sc6(n, (i64)(a), (i64)(b), 0, 0, 0, 0)
#define sc4(n, a, b, c, d) sc6(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)
enum { SYS_write = 1, SYS_nanosleep = 35, SYS_fork = 57, SYS_exit = 60, SYS_wait4 = 61, SYS_kill = 62, SYS_exit_group = 231 };
enum { SIGKILL = 9, WNOHANG = 1 };
enum { LEVELS = 256, LEVEL_TIMEOUT_MS = 20000 };

static void out(const char* s) { u64 n = 0; while (s[n]) ++n; sc6(SYS_write, 1, (i64)s, (i64)n, 0, 0, 0); }
static void outdec(u64 v) { char b[21]; int i = 20; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }

// LEVELS distinct functions in the binary's text: each is a block no other level executes
#define F(n) __attribute__((noinline)) static u64 f##n(u64 x) { __asm__ volatile("" : "+r"(x)); return (x * (2 * n + 1)) ^ (x >> (n % 7 + 1)) ^ n; }
#define F4(n) F(n##0) F(n##1) F(n##2) F(n##3)
#define F16(n) F4(n##0) F4(n##1) F4(n##2) F4(n##3)
#define F64(n) F16(n##0) F16(n##1) F16(n##2) F16(n##3)
F64(10) F64(11) F64(12) F64(13)
#define R(n) f##n,
#define R4(n) R(n##0) R(n##1) R(n##2) R(n##3)
#define R16(n) R4(n##0) R4(n##1) R4(n##2) R4(n##3)
#define R64(n) R16(n##0) R16(n##1) R16(n##2) R16(n##3)
static u64 (*const fns[LEVELS])(u64) = { R64(10) R64(11) R64(12) R64(13) };

// Waits for the child; 0 = exited with status 0, 1 = failed below, 2 = hung (killed after LEVEL_TIMEOUT_MS).
static int reap(i64 pid) {
  for (int ms = 0; ms < LEVEL_TIMEOUT_MS; ms += 5) {
    int status = 0;
    i64 r = sc4(SYS_wait4, pid, &status, WNOHANG, 0);
    if (r == pid) return (status & 0x7f) == 0 && ((status >> 8) & 0xff) == 0 ? 0 : 1;
    if (r < 0) return 1;
    u64 ts[2] = {0, 5000000};
    sc2(SYS_nanosleep, ts, 0);
  }
  sc2(SYS_kill, pid, SIGKILL);
  sc4(SYS_wait4, pid, 0, 0, 0);
  return 2;
}

__attribute__((used)) void main_c(void) {
  volatile u64 sink = 0;
  for (int level = 0; level < LEVELS; ++level) {
    sink += fns[level](level + 1);
    i64 pid = sc1(SYS_fork, 0);
    if (pid < 0) { out("FAIL: fork at level "); outdec(level); out("\nRESULT: FAIL\n"); sc1(SYS_exit_group, 1); }
    if (pid == 0) continue; // the child carries the chain on
    int r = reap(pid);
    if (level) sc1(SYS_exit_group, r ? 1 : 0); // inner levels pass the verdict up
    out("PASS: setup\n");
    if (r == 2) out("FAIL: a forked child hung (killed after 20 s)\n");
    else if (r) out("FAIL: a forked child failed\n");
    else out("PASS: every fork level completed and was reaped\n");
    out(r ? "RESULT: FAIL\n" : "RESULT: PASS\n");
    sc1(SYS_exit_group, r ? 1 : 0);
  }
  sc1(SYS_exit_group, sink == 0xdead ? 1 : 0); // the last child
}

__asm__(".text\n.globl _start\n_start:\n  and $-16, %rsp\n  call main_c\n  hlt\n");
