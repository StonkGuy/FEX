// SPDX-License-Identifier: MIT
//
// Regression test: mapping an empty file must not touch it.
//
// Linux lets a program map more than the file holds (Wayland and Wine clients map a memfd and size it afterwards); only an
// access past the end raises SIGBUS. FEX looks for an ELF header at the start of a new file mapping when a code cache is on.
// Before the fix it read the mapping even if the file was empty: the SIGBUS hit FEX itself while it held its VMA lock.
//
// Expected: PASS on x86-64 Linux. Under FEX before the fix (FEX_DISKCACHE=1) the program dies in the mmap.
// Build: eac-tests/mmap-empty-file/build.sh [clang]   (x86-64 binary, run it under FEX)
// Run:   FEX_DISKCACHE=1 ./mmap_empty_file_test

typedef long i64;
typedef unsigned long u64;

static inline i64 sc6(i64 nr, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
  i64 ret;
  register i64 r10 __asm__("r10") = d;
  register i64 r8 __asm__("r8") = e;
  register i64 r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return ret;
}
enum { SYS_write = 1, SYS_mmap = 9, SYS_munmap = 11, SYS_ftruncate = 77, SYS_exit_group = 231, SYS_memfd_create = 319 };
enum { PROT_READ = 1, PROT_WRITE = 2, MAP_SHARED = 1 };

static void out(const char* s) {
  u64 n = 0;
  while (s[n]) ++n;
  sc6(SYS_write, 1, (i64)s, n, 0, 0, 0);
}
static int failures;
static void check(int ok, const char* what) {
  out(ok ? "PASS: " : "FAIL: "); out(what); out("\n");
  if (!ok) ++failures;
}

__attribute__((used)) static void entry_c(void) {
  i64 fd = sc6(SYS_memfd_create, (i64)"mmap-empty-file", 0, 0, 0, 0, 0);  // mode 0777: FEX takes it for a possible executable
  volatile char* p = (volatile char*)sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  check(fd >= 0 && (u64)p < -4096UL, "an empty file can be mapped");
  if (!failures) {
    check(sc6(SYS_ftruncate, fd, 4096, 0, 0, 0, 0) == 0, "the file grows");
    p[0] = 42;
    check(p[0] == 42, "the mapping works once the file has grown");
    check(sc6(SYS_munmap, (i64)p, 4096, 0, 0, 0, 0) == 0, "it can be unmapped");
  }
  out(failures ? "RESULT: FAIL\n" : "RESULT: PASS\n");
  sc6(SYS_exit_group, failures, 0, 0, 0, 0, 0);
}
__attribute__((naked, used)) void _start(void) { __asm__ volatile("and $-16, %rsp\n call entry_c\n"); }
