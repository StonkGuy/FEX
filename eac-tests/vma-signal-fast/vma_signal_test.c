// SPDX-License-Identifier: MIT
//
// Regression test for Opt 1 (VMA/SMC invalidation elision, READ_IMPLIES_EXEC, GuestMprotect/GuestMmap races)
// and Opt 2 (SignalDelegator RequiredSignalsMask, CurrentHostSignalMask, CheckForPendingSignals, sigsuspend).
// Freestanding static x86-64 program using raw Linux syscalls.

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;

static inline i64 sc1(i64 nr, i64 a) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a) : "rcx", "r11", "memory");
  return ret;
}

static inline i64 sc3(i64 nr, i64 a, i64 b, i64 c) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return ret;
}

static inline i64 sc4(i64 nr, i64 a, i64 b, i64 c, i64 d) {
  i64 ret;
  register i64 r10 __asm__("r10") = d;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
  return ret;
}

static inline i64 sc6(i64 nr, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
  i64 ret;
  register i64 r10 __asm__("r10") = d;
  register i64 r8 __asm__("r8") = e;
  register i64 r9 __asm__("r9") = f;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
  return ret;
}

enum {
  SYS_read = 0,
  SYS_write = 1,
  SYS_open = 2,
  SYS_close = 3,
  SYS_mmap = 9,
  SYS_mprotect = 10,
  SYS_munmap = 11,
  SYS_rt_sigaction = 13,
  SYS_rt_sigprocmask = 14,
  SYS_pipe = 22,
  SYS_nanosleep = 35,
  SYS_getpid = 39,
  SYS_rt_sigsuspend = 130,
  SYS_personality = 135,
  SYS_gettid = 186,
  SYS_exit_group = 231,
  SYS_tgkill = 234,
  SYS_signalfd4 = 289,
};

enum {
  PROT_NONE = 0,
  PROT_READ = 1,
  PROT_WRITE = 2,
  PROT_EXEC = 4,
};

enum {
  MAP_PRIVATE = 0x02,
  MAP_FIXED = 0x10,
  MAP_ANONYMOUS = 0x20,
  MAP_FIXED_NOREPLACE = 0x100000,
};

enum {
  SIGUSR1 = 10,
  SIGSEGV = 11,
  SIGUSR2 = 12,
};

enum {
  SIG_BLOCK = 0,
  SIG_UNBLOCK = 1,
  SIG_SETMASK = 2,
};

#define SA_SIGINFO 0x4
#define SA_RESTORER 0x04000000
#define READ_IMPLIES_EXEC 0x0400000U
#define SFD_NONBLOCK 0x800
#define CLONE_THREAD_FLAGS 0x10f00UL
#define BIT(s) (1UL << ((s) - 1))

struct ksigaction {
  void* handler;
  u64 flags;
  void* restorer;
  u64 mask;
};

struct timespec {
  i64 tv_sec;
  i64 tv_nsec;
};

static u64 slen(const char* s) {
  u64 n = 0;
  while (s[n]) {
    ++n;
  }
  return n;
}
static void out(const char* s) { sc3(SYS_write, 1, (i64)s, (i64)slen(s)); }
static void out_hex(u64 v) {
  char buf[19];
  buf[0] = '0';
  buf[1] = 'x';
  for (int i = 0; i < 16; ++i) {
    u64 d = (v >> ((15 - i) * 4)) & 0xfU;
    buf[2 + i] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
  }
  buf[18] = 0;
  out(buf);
}
static int failures;
static void check(int ok, const char* what) {
  out(ok ? "PASS: " : "FAIL: ");
  out(what);
  out("\n");
  if (!ok) {
    ++failures;
  }
}

__attribute__((naked, used)) static void restore_rt(void) {
  __asm__ volatile("mov $15, %eax\n syscall\n");
}

extern i64 clone_thread(u64 flags, void* stacktop, void (*fn)(void));
__asm__(".text\n.balign 16\n.globl clone_thread\nclone_thread:\n"
        "  mov %rdx, %r9\n"
        "  xor %edx, %edx\n"
        "  xor %r10d, %r10d\n"
        "  xor %r8d, %r8d\n"
        "  mov $56, %eax\n"
        "  syscall\n"
        "  test %rax, %rax\n"
        "  jnz 1f\n"
        "  xor %ebp, %ebp\n"
        "  call *%r9\n"
        "  mov $60, %eax\n"
        "  xor %edi, %edi\n"
        "  syscall\n"
        "1:\n  ret\n");

static void* x_mmap(void* addr, u64 len, int prot, int flags) {
  return (void*)sc6(SYS_mmap, (i64)addr, (i64)len, prot, flags, -1, 0);
}
static int x_mprotect(void* addr, u64 len, int prot) {
  return (int)sc3(SYS_mprotect, (i64)addr, (i64)len, prot);
}
static int x_munmap(void* addr, u64 len) {
  return (int)sc3(SYS_munmap, (i64)addr, (i64)len, 0);
}
static u64 getmask(void) {
  u64 m = 0;
  sc4(SYS_rt_sigprocmask, SIG_BLOCK, 0, (i64)&m, 8);
  return m;
}
static void setmask(int how, u64 set) { sc4(SYS_rt_sigprocmask, how, (i64)&set, 0, 8); }
static void raise_self(int sig) {
  sc4(SYS_tgkill, sc3(SYS_getpid, 0, 0, 0), sc3(SYS_gettid, 0, 0, 0), sig, 0);
}
static void install(int sig, void* h, u64 flags, u64 sa_mask) {
  struct ksigaction a = {h, flags | SA_SIGINFO | SA_RESTORER, (void*)restore_rt, sa_mask};
  sc4(SYS_rt_sigaction, sig, (i64)&a, 0, 8);
}
static void sleep_us(i64 us) {
  struct timespec ts = {0, us * 1000};
  sc3(SYS_nanosleep, (i64)&ts, 0, 0);
}

static int read_kernel_sigblk(u64* out_mask) {
  char buf[4096];
  i64 fd;
  do {
    fd = sc3(SYS_open, (i64)"/proc/self/status", 0, 0);
  } while (fd == -4);
  if (fd < 0) {
    return (int)fd;
  }
  u64 total = 0;
  while (total < sizeof(buf) - 1) {
    i64 n = sc3(SYS_read, fd, (i64)(buf + total), (i64)(sizeof(buf) - 1 - total));
    if (n == -4) {
      continue;
    }
    if (n < 0) {
      sc1(SYS_close, fd);
      return (int)n;
    }
    if (n == 0) {
      break;
    }
    total += (u64)n;
  }
  sc1(SYS_close, fd);
  if (total == 0) {
    return -1;
  }
  buf[total] = 0;
  const char key[] = "SigBlk:";
  for (char* p = buf; *p;) {
    char* eol = p;
    while (*eol && *eol != '\n') {
      ++eol;
    }
    int match = (eol - p) >= 7;
    for (int i = 0; match && i < 7; ++i) {
      if (p[i] != key[i]) {
        match = 0;
      }
    }
    if (match) {
      char* v = p + 7;
      while (v < eol && (*v == ' ' || *v == '\t')) {
        ++v;
      }
      u64 val = 0;
      int digits = 0;
      while (v < eol) {
        char c = *v++;
        u64 d;
        if (c >= '0' && c <= '9') {
          d = (u64)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
          d = (u64)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
          d = (u64)(c - 'A' + 10);
        } else {
          break;
        }
        val = (val << 4) | d;
        ++digits;
      }
      if (digits > 0) {
        *out_mask = val;
        return 0;
      }
      return -1;
    }
    p = *eol ? eol + 1 : eol;
  }
  return -1;
}

// Writes `mov eax, imm32; ret` into page.
static void emit_ret_imm(volatile u8* p, u32 imm) {
  p[0] = 0xb8;
  p[1] = (u8)(imm & 0xff);
  p[2] = (u8)((imm >> 8) & 0xff);
  p[3] = (u8)((imm >> 16) & 0xff);
  p[4] = (u8)((imm >> 24) & 0xff);
  p[5] = 0xc3;
}

__attribute__((noinline)) static u32 ret_zero_fallback(void) { return 0; }

typedef u32 (*fn_u32)(void);

static volatile int sigusr1_cnt, sigusr2_cnt, sigsegv_cnt;
static volatile int uc_mode; // 1 = set SIGUSR2, 2 = clear SIGUSR2
static volatile u64 fault_map_page;
static volatile u32 fault_map_imm;
static volatile int fault_straddle;

static void h_sigusr1(int sig, void* info, void* uc) {
  (void)sig;
  (void)info;
  __atomic_fetch_add(&sigusr1_cnt, 1, __ATOMIC_RELAXED);
  if (uc_mode == 1) {
    *(volatile u64*)((char*)uc + 296) |= BIT(SIGUSR2);
  } else if (uc_mode == 2) {
    *(volatile u64*)((char*)uc + 296) &= ~BIT(SIGUSR2);
  }
}

static void h_sigusr2(int sig, void* info, void* uc) {
  (void)sig;
  (void)info;
  (void)uc;
  __atomic_fetch_add(&sigusr2_cnt, 1, __ATOMIC_RELAXED);
}

static void h_sigsegv(int sig, void* info, void* uc) {
  (void)sig;
  (void)info;
  __atomic_fetch_add(&sigsegv_cnt, 1, __ATOMIC_RELAXED);
  u64 target = fault_map_page;
  if (target) {
    void* p = x_mmap((void*)target, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED);
    if ((i64)p == (i64)target) {
      if (fault_straddle) {
        volatile u64* imm = (volatile u64*)target;
        *imm = (u64)fault_map_imm;
        ((volatile u8*)target)[8] = 0xc3; // ret
      } else {
        emit_ret_imm((volatile u8*)target, fault_map_imm);
      }
    }
    fault_map_page = 0;
  } else if (sigsegv_cnt > 1) {
    // Abort any stale-BreakOp infinite retry cleanly so the failure is reported immediately.
    *(volatile u64*)((char*)uc + 168) = (u64)ret_zero_fallback;
  }
}

static void test_vma_invalidation(void) {
  install(SIGSEGV, (void*)h_sigsegv, 0, 0);

  // 1. Non-exec mprotect/munmap/mmap churn (should elide invalidation cleanly).
  u8* data = (u8*)x_mmap(0, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
  check((i64)data > 0, "data mmap succeeded");
  data[0] = 0x5a;
  for (int i = 0; i < 64; ++i) {
    x_mprotect(data, 4096, PROT_READ);
    x_mprotect(data, 4096, PROT_NONE);
    x_mprotect(data, 4096, PROT_READ | PROT_WRITE);
  }
  check(data[0] == 0x5a, "non-exec mprotect churn preserves data");
  check(x_mprotect(data, 0, PROT_EXEC) == 0, "mprotect len==0 succeeds");
  x_munmap(data, 4 * 4096);

  // 2. Exact overlap + VMA split Strategies 1, 2, 3, 4 on executable pages.
  u8* code = (u8*)x_mmap(0, 4 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS);
  check((i64)code > 0, "code mmap(4 pages RWX) succeeded");
  emit_ret_imm(code + 0 * 4096, 1);
  emit_ret_imm(code + 1 * 4096, 2);
  emit_ret_imm(code + 2 * 4096, 3);
  emit_ret_imm(code + 3 * 4096, 4);
  check(((fn_u32)(code + 0 * 4096))() == 1 && ((fn_u32)(code + 1 * 4096))() == 2 &&
          ((fn_u32)(code + 2 * 4096))() == 3 && ((fn_u32)(code + 3 * 4096))() == 4,
        "initial JIT execution on all 4 pages");

  // Strategy 3: middle split [page1]
  x_mprotect(code + 1 * 4096, 4096, PROT_READ | PROT_WRITE);
  emit_ret_imm(code + 1 * 4096, 22);
  x_mprotect(code + 1 * 4096, 4096, PROT_READ | PROT_EXEC);
  check(((fn_u32)(code + 1 * 4096))() == 22, "mprotect strategy 3 (middle split) invalidates old code");

  // Strategy 2: base-matching prefix split [page0]
  x_mprotect(code + 0 * 4096, 4096, PROT_READ | PROT_WRITE);
  emit_ret_imm(code + 0 * 4096, 11);
  x_mprotect(code + 0 * 4096, 4096, PROT_READ | PROT_EXEC);
  check(((fn_u32)(code + 0 * 4096))() == 11, "mprotect strategy 2 (prefix split) invalidates old code");

  // Strategy 4: multi-VMA spanning mprotect across non-exec page0 + exec page1 + exec prefix of [page2, page3)
  x_mprotect(code + 0 * 4096, 4096, PROT_READ | PROT_WRITE);
  check(((fn_u32)(code + 1 * 4096))() == 22 && ((fn_u32)(code + 2 * 4096))() == 3, "pre-warm page1 and page2");
  x_mprotect(code + 0 * 4096, 3 * 4096, PROT_READ | PROT_WRITE);
  emit_ret_imm(code + 1 * 4096, 222);
  emit_ret_imm(code + 2 * 4096, 333);
  x_mprotect(code + 0 * 4096, 3 * 4096, PROT_READ | PROT_EXEC);
  check(((fn_u32)(code + 1 * 4096))() == 222 && ((fn_u32)(code + 2 * 4096))() == 333,
        "mprotect strategy 4 (multi-VMA span) invalidates exec subranges");

  // 3. MAP_FIXED overwrite of executable VMA.
  void* ov = x_mmap(code + 1 * 4096, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED);
  check(ov == code + 1 * 4096, "MAP_FIXED overwrite succeeded");
  emit_ret_imm(code + 1 * 4096, 999);
  check(((fn_u32)(code + 1 * 4096))() == 999, "MAP_FIXED overwrite invalidated old JIT block");

  // 4. munmap followed by remap at same address.
  x_munmap(code, 4 * 4096);
  u8* code2 = (u8*)x_mmap(code, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE);
  check(code2 == code, "remap at munmapped address succeeded");
  emit_ret_imm(code2, 777);
  check(((fn_u32)code2)() == 777, "munmap invalidated old JIT block before remap");
  x_munmap(code2, 4096);

  // 5. Blocker 1: mmap(MAP_FIXED, PROT_EXEC) after cached BreakOp(SIGSEGV) on unmapped / RW / straddled pages.
  u8* region = (u8*)x_mmap(0, 3 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS);
  check((i64)region > 0, "reserved 3-page guard region");
  u8* p0 = region;
  u8* p1 = region + 4096;
  u8* p2 = region + 2 * 4096;

  // (a) Unmapped page -> SIGSEGV caches BreakOp -> mmap(MAP_FIXED, PROT_EXEC) -> rt_sigreturn must execute!
  x_munmap(p1, 4096);
  sigsegv_cnt = 0;
  fault_map_page = (u64)p1;
  fault_map_imm = 1001;
  fault_straddle = 0;
  u32 r_unmapped = ((fn_u32)p1)();
  check(sigsegv_cnt == 1 && r_unmapped == 1001, "mmap(MAP_FIXED, PROT_EXEC) invalidates cached BreakOp on unmapped page");

  // (b) PROT_RW page -> SIGSEGV caches BreakOp -> mmap(MAP_FIXED, PROT_EXEC) -> rt_sigreturn must execute!
  x_mprotect(p2, 4096, PROT_READ | PROT_WRITE);
  sigsegv_cnt = 0;
  fault_map_page = (u64)p2;
  fault_map_imm = 1002;
  fault_straddle = 0;
  u32 r_rw = ((fn_u32)p2)();
  check(sigsegv_cnt == 1 && r_rw == 1002, "mmap(MAP_FIXED, PROT_EXEC) invalidates cached BreakOp on PROT_RW page");

  // (c) Cross-page straddling `mov rax, imm64; ret` from p0+4094 across unmapped p1 -> mmap(MAP_FIXED, PROT_EXEC) p1.
  x_mprotect(p0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
  x_munmap(p1, 4096);
  p0[4094] = 0x48;
  p0[4095] = 0xb8;
  sigsegv_cnt = 0;
  fault_map_page = (u64)p1;
  fault_map_imm = 1003;
  fault_straddle = 1;
  u32 r_straddle = ((fn_u32)(p0 + 4094))();
  check(sigsegv_cnt == 1 && r_straddle == 1003,
        "mmap(MAP_FIXED, PROT_EXEC) invalidates cached PARTIAL_DECODE on straddled page");
  x_munmap(region, 3 * 4096);

  // 6. READ_IMPLIES_EXEC personality tracking for mmap, mprotect, and munmap.
  i64 old_p = sc3(SYS_personality, ~0U, 0, 0);
  sc3(SYS_personality, (u32)old_p | READ_IMPLIES_EXEC, 0, 0);
  u8* rie = (u8*)x_mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
  check((i64)rie > 0, "READ_IMPLIES_EXEC mmap(PROT_RW) succeeded");
  emit_ret_imm(rie, 123);
  check(((fn_u32)rie)() == 123, "READ_IMPLIES_EXEC executes PROT_READ|PROT_WRITE mapping");

  x_mprotect(rie, 4096, PROT_NONE);
  x_mprotect(rie, 4096, PROT_READ | PROT_WRITE);
  emit_ret_imm(rie, 456);
  x_mprotect(rie, 4096, PROT_READ);
  check(((fn_u32)rie)() == 456, "READ_IMPLIES_EXEC mprotect(PROT_READ) invalidates & executes");

  x_munmap(rie, 4096);
  u8* rie2 = (u8*)x_mmap(rie, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE);
  check(rie2 == rie, "READ_IMPLIES_EXEC remap succeeded");
  emit_ret_imm(rie2, 789);
  check(((fn_u32)rie2)() == 789, "READ_IMPLIES_EXEC munmap invalidated old JIT block");
  x_munmap(rie2, 4096);
  sc3(SYS_personality, (u32)old_p, 0, 0);

  // 7. File-backed mmap/munmap exercises MappedResource + HasForceTSO==false path cleanly.
  i64 exe_fd = sc3(SYS_open, (i64)"/proc/self/exe", 0, 0);
  check(exe_fd >= 0, "open /proc/self/exe succeeded");
  if (exe_fd >= 0) {
    void* fm = (void*)sc6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE, exe_fd, 0);
    check((i64)fm > 0 && x_munmap(fm, 4096) == 0, "file-backed mmap/munmap succeeded");
    sc1(SYS_close, exe_fd);
  }
}

static volatile i64 target_tid;
static volatile int blast_started;
static volatile int blast_stop;
static volatile int blast_done;
static u64 blast_stack[8192] __attribute__((aligned(16)));
static u64 blast_stack2[8192] __attribute__((aligned(16)));
static u64 blast_stack3[8192] __attribute__((aligned(16)));

static void usr1_blaster(void) {
  i64 pid = sc1(SYS_getpid, 0);
  i64 tid = target_tid;
  __atomic_store_n(&blast_started, 1, __ATOMIC_RELEASE);
  u32 n = 0;
  while (!__atomic_load_n(&blast_stop, __ATOMIC_ACQUIRE)) {
    sc4(SYS_tgkill, pid, tid, SIGUSR1, 0);
    // Pause briefly every burst so the target thread can retire past rt_sigreturn
    // rather than livelocking on back-to-back pending SIGUSR1 deliveries.
    if ((++n & 7U) == 0) {
      sleep_us(20);
    }
  }
  __atomic_store_n(&blast_done, 1, __ATOMIC_RELEASE);
}

static volatile u8* race_page_a;
static volatile int mprotect_started;
static volatile int mprotect_stop;
static volatile int mprotect_done;
static u64 mprotect_stack[8192] __attribute__((aligned(16)));

static void mprotect_toggler(void) {
  void* p = (void*)race_page_a;
  __atomic_store_n(&mprotect_started, 1, __ATOMIC_RELEASE);
  while (!__atomic_load_n(&mprotect_stop, __ATOMIC_ACQUIRE)) {
    x_mprotect(p, 4096, PROT_NONE);
    x_mprotect(p, 4096, PROT_READ | PROT_EXEC);
  }
  __atomic_store_n(&mprotect_done, 1, __ATOMIC_RELEASE);
}

static void test_mprotect_smc_race(void) {
  // Blocker 4: concurrent mprotect(..., PROT_EXEC) vs SMC HandleSegfault + kernel read() PrepareGuestBufferForKernelWrite.
  u8* page_a = (u8*)x_mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS);
  u8* pages_b = (u8*)x_mmap(0, 16 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS);
  int pfd[2] = {-1, -1};
  check((i64)page_a > 0 && (i64)pages_b > 0 && sc1(SYS_pipe, (i64)pfd) == 0, "mprotect race setup succeeded");
  for (int i = 0; i < 16; ++i) {
    emit_ret_imm(pages_b + i * 4096, (u32)(i + 1));
  }

  race_page_a = page_a;
  mprotect_started = 0;
  mprotect_stop = 0;
  mprotect_done = 0;
  i64 cpid = clone_thread(CLONE_THREAD_FLAGS, &mprotect_stack[8192], mprotect_toggler);
  check(cpid > 0, "spawned mprotect_toggler thread");
  if (cpid > 0) {
    while (!__atomic_load_n(&mprotect_started, __ATOMIC_ACQUIRE)) {
      sleep_us(50);
    }

    sigsegv_cnt = 0;
    u8 byte = 0x42;
    for (int i = 0; i < 1500; ++i) {
      int idx = i & 15;
      ((fn_u32)(pages_b + idx * 4096))();
      pages_b[idx * 4096 + 64] = (u8)i; // triggers SMC HandleSegfault on cold pages
      sc3(SYS_write, pfd[1], (i64)&byte, 1);
      sc3(SYS_read, pfd[0], (i64)(pages_b + idx * 4096 + 256), 1); // triggers PrepareGuestBufferForKernelWrite
    }

    __atomic_store_n(&mprotect_stop, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&mprotect_done, __ATOMIC_ACQUIRE)) {
      sleep_us(100);
    }
    check(sigsegv_cnt == 0, "concurrent mprotect(PROT_EXEC) vs SMC/read completed with zero deadlocks or guest faults");
  }
  sc1(SYS_close, pfd[0]);
  sc1(SYS_close, pfd[1]);
  x_munmap(page_a, 4096);
  x_munmap(pages_b, 16 * 4096);
}

static void test_signal_fastpaths(void) {
  install(SIGUSR1, (void*)h_sigusr1, 0, 0);
  install(SIGUSR2, (void*)h_sigusr2, 0, 0);
  install(SIGSEGV, (void*)h_sigsegv, 0, 0);

  u64 kblk = 0;

  // 1. No-op rt_sigprocmask elision maintains accurate guest & kernel mask.
  setmask(SIG_SETMASK, BIT(SIGUSR1));
  setmask(SIG_BLOCK, 0);
  setmask(SIG_BLOCK, BIT(SIGUSR1));
  setmask(SIG_UNBLOCK, 0);
  setmask(SIG_UNBLOCK, BIT(SIGUSR2));
  setmask(SIG_SETMASK, BIT(SIGUSR1));
  check(getmask() == BIT(SIGUSR1) && read_kernel_sigblk(&kblk) == 0 && (kblk & (BIT(SIGUSR1) | BIT(SIGUSR2))) == BIT(SIGUSR1),
        "no-op rt_sigprocmask roundtrips keep exact guest & kernel SigBlk");
  setmask(SIG_SETMASK, 0);

  // 2. Blocking required signal (SIGSEGV) + CheckForPendingSignals guard.
  sigsegv_cnt = 0;
  setmask(SIG_BLOCK, BIT(SIGSEGV));
  check((getmask() & BIT(SIGSEGV)) != 0, "SIGSEGV appears blocked in guest mask");
  raise_self(SIGSEGV);
  check(sigsegv_cnt == 0, "blocked tgkill(SIGSEGV) stays pending");
  setmask(SIG_BLOCK, BIT(SIGUSR1));
  check(sigsegv_cnt == 0, "SIG_BLOCK does not flush pending SIGSEGV");
  (void)getmask();
  check(sigsegv_cnt == 0, "query-only rt_sigprocmask does not flush pending SIGSEGV");
  setmask(SIG_UNBLOCK, BIT(SIGUSR1));
  check(sigsegv_cnt == 0, "unblocking unrelated signal does not flush pending SIGSEGV");
  setmask(SIG_UNBLOCK, BIT(SIGSEGV));
  check(sigsegv_cnt == 1, "unblocking SIGSEGV flushes pending SIGSEGV");

  // 3a. Handler adds SIGUSR2 to uc_sigmask -> kernel SigBlk & signalfd reflect blocked SIGUSR2.
  sigusr1_cnt = sigusr2_cnt = 0;
  uc_mode = 1;
  setmask(SIG_SETMASK, 0);
  raise_self(SIGUSR1);
  check(sigusr1_cnt == 1 && (getmask() & BIT(SIGUSR2)) != 0 && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) != 0,
        "uc_sigmask addition honoured in both guest & kernel SigBlk");
  raise_self(SIGUSR2);
  check(sigusr2_cnt == 0, "SIGUSR2 stays blocked in host kernel after uc_sigmask update");
  setmask(SIG_SETMASK, 0);
  check(sigusr2_cnt == 1 && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "SIGUSR2 delivered and unblocked cleanly");

  // 3b. Handler clears SIGUSR2 from uc_sigmask -> guest & host both unblocked even if next setmask is 0.
  sigusr1_cnt = sigusr2_cnt = 0;
  uc_mode = 2;
  setmask(SIG_SETMASK, BIT(SIGUSR2));
  raise_self(SIGUSR1);
  check(sigusr1_cnt == 1 && (getmask() & BIT(SIGUSR2)) == 0 && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "uc_sigmask clear honoured in both guest & kernel SigBlk");
  setmask(SIG_SETMASK, 0);
  raise_self(SIGUSR2);
  check(sigusr2_cnt == 1, "SIGUSR2 unblocked in host kernel after uc_sigmask clear + SETMASK 0");

  // 4. Blocker 3: rt_sigsuspend matches Linux sigmask_to_save() semantics when woken by uc_sigmask-editing handler.
  // 4a. Normal handler (uc_mode=0): restores pre-suspend mask in both guest & kernel SigBlk.
  uc_mode = 0;
  sigusr1_cnt = 0;
  setmask(SIG_SETMASK, BIT(SIGUSR1));
  raise_self(SIGUSR1);
  check(sigusr1_cnt == 0, "SIGUSR1 blocked before sigsuspend");
  u64 empty = 0;
  sc4(SYS_rt_sigsuspend, (i64)&empty, 8, 0, 0);
  check(sigusr1_cnt == 1 && getmask() == BIT(SIGUSR1) && read_kernel_sigblk(&kblk) == 0 &&
          (kblk & (BIT(SIGUSR1) | BIT(SIGUSR2))) == BIT(SIGUSR1),
        "sigsuspend restores pre-suspend mask in both guest & kernel SigBlk");

  // 4b. Waking handler adds SIGUSR2 to uc_sigmask -> kept blocked in both guest & kernel SigBlk on return.
  uc_mode = 1;
  sigusr1_cnt = 0;
  sigusr2_cnt = 0;
  raise_self(SIGUSR1);
  sc4(SYS_rt_sigsuspend, (i64)&empty, 8, 0, 0);
  check(sigusr1_cnt == 1 && getmask() == (BIT(SIGUSR1) | BIT(SIGUSR2)) && read_kernel_sigblk(&kblk) == 0 &&
          (kblk & (BIT(SIGUSR1) | BIT(SIGUSR2))) == (BIT(SIGUSR1) | BIT(SIGUSR2)),
        "sigsuspend woken by uc_sigmask-adding handler keeps BIT(SIGUSR2) in guest & kernel SigBlk");
  raise_self(SIGUSR2);
  check(sigusr2_cnt == 0, "SIGUSR2 stays blocked in host kernel after sigsuspend uc_sigmask add");
  setmask(SIG_SETMASK, BIT(SIGUSR1));
  check(sigusr2_cnt == 1 && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "SIGUSR2 delivered once unblocked post-sigsuspend");

  // 4c. Waking handler clears SIGUSR2 from uc_sigmask when pre-suspend had SIGUSR1|SIGUSR2 -> unblocked on return.
  uc_mode = 2;
  sigusr1_cnt = 0;
  sigusr2_cnt = 0;
  setmask(SIG_SETMASK, BIT(SIGUSR1) | BIT(SIGUSR2));
  raise_self(SIGUSR1);
  sc4(SYS_rt_sigsuspend, (i64)&empty, 8, 0, 0);
  check(sigusr1_cnt == 1 && getmask() == BIT(SIGUSR1) && read_kernel_sigblk(&kblk) == 0 &&
          (kblk & (BIT(SIGUSR1) | BIT(SIGUSR2))) == BIT(SIGUSR1),
        "sigsuspend woken by uc_sigmask-clearing handler clears BIT(SIGUSR2) in guest & kernel SigBlk");
  raise_self(SIGUSR2);
  check(sigusr2_cnt == 1, "SIGUSR2 delivered immediately after sigsuspend uc_sigmask clear");

  // signalfd check confirming real kernel signal queue agrees with CurrentHostSignalMask.
  u64 usr1_mask = BIT(SIGUSR1);
  i64 sfd = sc4(SYS_signalfd4, -1, (i64)&usr1_mask, 8, SFD_NONBLOCK);
  check(sfd >= 0, "signalfd4 created");
  if (sfd >= 0) {
    u8 siginfo_buf[128];
    raise_self(SIGUSR1);
    i64 rn = sc3(SYS_read, sfd, (i64)siginfo_buf, sizeof(siginfo_buf));
    check(rn == 128 && *(u32*)siginfo_buf == SIGUSR1, "signalfd reads kernel-queued blocked SIGUSR1 after sigsuspend");
    sc1(SYS_close, sfd);
  }
  setmask(SIG_SETMASK, 0);

  // 5. Blocker 2: async SIGUSR1 nesting inside host-handled SMC SIGSEGV whose guest handler has sa_mask={SIGUSR2}.
  // Use 64 distinct pages (below SMCHotPageFaults threshold) across 4 rounds = 256 host-handled SMC SIGSEGVs.
  install(SIGSEGV, (void*)h_sigsegv, 0, BIT(SIGUSR2));
  u8* smc_pages = (u8*)x_mmap(0, 64 * 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS);
  check((i64)smc_pages > 0, "allocated 64 SMC pages");
  for (int i = 0; i < 64; ++i) {
    emit_ret_imm(smc_pages + i * 4096, (u32)i);
  }

  uc_mode = 0;
  sigsegv_cnt = 0;
  sigusr1_cnt = 0;
  sigusr2_cnt = 0;
  setmask(SIG_SETMASK, 0);
  target_tid = sc1(SYS_gettid, 0);
  blast_started = 0;
  blast_stop = 0;
  blast_done = 0;
  i64 btid = clone_thread(CLONE_THREAD_FLAGS, &blast_stack[8192], usr1_blaster);
  check(btid > 0, "spawned usr1_blaster thread for SMC SIGSEGV nesting test");
  if (btid > 0) {
    while (!__atomic_load_n(&blast_started, __ATOMIC_ACQUIRE)) {
      sleep_us(50);
    }

    for (int r = 0; r < 8; ++r) {
      for (int i = 0; i < 64; ++i) {
        ((fn_u32)(smc_pages + i * 4096))();
        smc_pages[i * 4096 + 64] = (u8)(r + i);
      }
    }
    for (int w = 0; w < 2000 && __atomic_load_n(&sigusr1_cnt, __ATOMIC_RELAXED) == 0; ++w) {
      sleep_us(50);
    }
    __atomic_store_n(&blast_stop, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&blast_done, __ATOMIC_ACQUIRE)) {
      sleep_us(100);
    }
    check(sigsegv_cnt == 0 && sigusr1_cnt > 0, "SIGUSR1 nested with SMC SIGSEGV handled cleanly");
  }
  check(read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "kernel SigBlk does not retain SIGSEGV sa_mask after nested SIGUSR1");
  setmask(SIG_BLOCK, BIT(SIGUSR2));
  check(read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) != 0,
        "subsequent rt_sigprocmask(SIG_BLOCK, SIGUSR2) is NOT elided after nested host SIGSEGV");
  setmask(SIG_SETMASK, 0);

  // Also test UpdateHostThunk clearing stale HostAction.sa_mask bits on re-install.
  install(SIGSEGV, (void*)h_sigsegv, 0, 0);
  sigusr2_cnt = 0;
  setmask(SIG_BLOCK, BIT(SIGUSR2));
  setmask(SIG_SETMASK, 0);
  check(read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "UpdateHostThunk cleared prior SIGUSR2 from HostAction.sa_mask");
  x_munmap(smc_pages, 64 * 4096);

  // 6. Blocker 3 part 2: GuestSigProcMask vs concurrent async SIGUSR1 editing uc_sigmask.
  uc_mode = 1;
  blast_started = 0;
  blast_stop = 0;
  blast_done = 0;
  i64 btid2 = clone_thread(CLONE_THREAD_FLAGS, &blast_stack2[8192], usr1_blaster);
  check(btid2 > 0, "spawned usr1_blaster thread for GuestSigProcMask race test");
  int desync = 0;
  if (btid2 > 0) {
    while (!__atomic_load_n(&blast_started, __ATOMIC_ACQUIRE)) {
      sleep_us(50);
    }
    for (int i = 0; i < 400; ++i) {
      setmask(SIG_SETMASK, 0);
      u64 g1 = getmask();
      u64 kb = 0;
      int rc = read_kernel_sigblk(&kb);
      if (rc == 0) {
        u64 g2 = getmask();
        if (g1 == g2 && (g1 & BIT(SIGUSR2)) != (kb & BIT(SIGUSR2))) {
          out("FAIL-DETAIL test6 i=");
          out_hex((u64)i);
          out(" rc=");
          out_hex((u64)(i64)rc);
          out(" kb=");
          out_hex(kb);
          out("\n");
          desync = 1;
          break;
        }
      } else {
        out("FAIL-DETAIL test6 i=");
        out_hex((u64)i);
        out(" rc=");
        out_hex((u64)(i64)rc);
        out(" kb=");
        out_hex(kb);
        out("\n");
        desync = 1;
        break;
      }
    }
    __atomic_store_n(&blast_stop, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&blast_done, __ATOMIC_ACQUIRE)) {
      sleep_us(100);
    }
  }
  uc_mode = 0;
  setmask(SIG_SETMASK, 0);
  check(!desync && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "GuestSigProcMask vs uc_sigmask-editing signal handler never desyncs kernel SigBlk");
  setmask(SIG_BLOCK, BIT(SIGUSR2));
  check(read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) != 0,
        "SIG_BLOCK post-race accurately blocks SIGUSR2 in kernel SigBlk");
  setmask(SIG_SETMASK, 0);

  // 7. Nested async SIGUSR1 inside HandleSIGILL (rt_sigreturn of SIGUSR2):
  // FinishHostHandled must compute CurrentHostSignalMask from UContext->uc_sigmask (0), not pre-sigreturn BIT(SIGUSR2).
  uc_mode = 0;
  sigusr1_cnt = 0;
  sigusr2_cnt = 0;
  blast_started = 0;
  blast_stop = 0;
  blast_done = 0;
  setmask(SIG_SETMASK, 0);
  i64 btid3 = clone_thread(CLONE_THREAD_FLAGS, &blast_stack3[8192], usr1_blaster);
  check(btid3 > 0, "spawned usr1_blaster thread for HandleSIGILL nesting test");
  int sigill_desync = 0;
  if (btid3 > 0) {
    while (!__atomic_load_n(&blast_started, __ATOMIC_ACQUIRE)) {
      sleep_us(50);
    }
    for (int i = 0; i < 2000; ++i) {
      raise_self(SIGUSR2);
      setmask(SIG_BLOCK, BIT(SIGUSR2));
      u64 kb = 0;
      int rc = read_kernel_sigblk(&kb);
      if (rc != 0 || (kb & BIT(SIGUSR2)) == 0) {
        out("FAIL-DETAIL test7(block) i=");
        out_hex((u64)i);
        out(" rc=");
        out_hex((u64)(i64)rc);
        out(" kb=");
        out_hex(kb);
        out("\n");
        sigill_desync = 1;
        break;
      }
      setmask(SIG_UNBLOCK, BIT(SIGUSR2));
      kb = 0;
      rc = read_kernel_sigblk(&kb);
      if (rc != 0 || (kb & BIT(SIGUSR2)) != 0) {
        out("FAIL-DETAIL test7(unblock) i=");
        out_hex((u64)i);
        out(" rc=");
        out_hex((u64)(i64)rc);
        out(" kb=");
        out_hex(kb);
        out("\n");
        sigill_desync = 1;
        break;
      }
    }
    __atomic_store_n(&blast_stop, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&blast_done, __ATOMIC_ACQUIRE)) {
      sleep_us(100);
    }
  }
  setmask(SIG_SETMASK, 0);
  check(!sigill_desync && sigusr2_cnt > 0 && read_kernel_sigblk(&kblk) == 0 && (kblk & BIT(SIGUSR2)) == 0,
        "SIGUSR1 nesting inside SIGUSR2 rt_sigreturn never causes SIG_BLOCK(SIGUSR2) elision");
}

__attribute__((used)) static void entry_c(void) {
  test_vma_invalidation();
  test_mprotect_smc_race();
  test_signal_fastpaths();
  out(failures ? "RESULT: FAIL\n" : "RESULT: PASS\n");
  sc1(SYS_exit_group, failures);
}

__attribute__((naked, used)) void _start(void) {
  __asm__ volatile("and $-16, %rsp\n call entry_c\n");
}
