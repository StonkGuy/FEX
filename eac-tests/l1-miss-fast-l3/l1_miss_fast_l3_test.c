// SPDX-License-Identifier: MIT
//
// End-to-end test for Dispatcher::NoBlock preserve_all fast L3 lookup + SignalDelegator fast-exit handling.
// Exercises alternating L1-aliasing indirect branches (StubA ^ StubB == 1 << 20), verifying:
//   1. All GPRs, XMM0..XMM15, and EFLAGS (CF, PF, AF, ZF, SF, OF) survive L1-miss -> L3 hit transitions.
//   2. Concurrent SIGALRM / tgkill SIGUSR1 storms deliver deferred signals across FastLookupInterruptFaultAddress
//      and restore full live register state across rt_sigreturn without clobbering or UAF.
//   3. Multi-threaded L1-miss fast-L3 execution under concurrent munmap cache invalidation & CodeInvalidationMutex contention.
// Freestanding static x86-64 program using raw Linux syscalls.

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned __int128 u128;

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
  SYS_write = 1,
  SYS_mmap = 9,
  SYS_munmap = 11,
  SYS_rt_sigaction = 13,
  SYS_nanosleep = 35,
  SYS_setitimer = 38,
  SYS_getpid = 39,
  SYS_exit = 60,
  SYS_gettid = 186,
  SYS_futex = 202,
  SYS_exit_group = 231,
  SYS_tgkill = 234,
};

enum { PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4 };
enum { MAP_PRIVATE = 0x02, MAP_ANONYMOUS = 0x20 };
enum { SIGUSR1 = 10, SIGALRM = 14, ITIMER_REAL = 0 };
enum { FUTEX_WAIT = 0, FUTEX_WAKE = 1 };

#define SA_SIGINFO 0x4
#define SA_RESTORER 0x04000000
#define CLONE_VM 0x00000100UL
#define CLONE_FS 0x00000200UL
#define CLONE_FILES 0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD 0x00010000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID 0x01000000UL

struct ksigaction {
  void* handler;
  u64 flags;
  void* restorer;
  u64 mask;
};

struct itimerval {
  struct {
    i64 tv_sec;
    i64 tv_usec;
  } it_interval, it_value;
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
static void out(const char* s) { (void)sc3(SYS_write, 1, (i64)s, (i64)slen(s)); }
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

static volatile u64 sigalrm_count;
static volatile u64 sigusr1_count;

// Clobber volatile XMM/GPRs and flags inside the signal handler to verify kernel/FEX frame restore.
__attribute__((used)) void sig_alrm_c(int sig, void* si, void* uc) {
  (void)sig;
  (void)si;
  (void)uc;
  __atomic_add_fetch(&sigalrm_count, 1, __ATOMIC_RELAXED);
}

__attribute__((used)) void sig_usr1_c(int sig, void* si, void* uc) {
  (void)sig;
  (void)si;
  (void)uc;
  __atomic_add_fetch(&sigusr1_count, 1, __ATOMIC_RELAXED);
}

extern void halrm_tramp(void);
extern void husr1_tramp(void);
extern void probe_fast_l3_pair(void* stubA, void* stubB, u64* out_eflags, u64* out_gprs, u128* out_xmms);
extern i64 clone_thread_tid(u64 flags, void* stacktop, void (*fn)(void*), void* arg, u32* ctid);

__attribute__((used)) const u64 kExpectedGPRs[16] = {
  0ULL, // filled dynamically with stubA
  0x1111222233334444ULL, // rcx
  0x2222333344445555ULL, // rdx
  0x3333444455556666ULL, // rbx
  0ULL, // rsp (not compared)
  0x5555666677778888ULL, // rbp
  0x6666777788889999ULL, // rsi
  0x777788889999aaaaULL, // rdi
  0x88889999aaaabbbbULL, // r8
  0x9999aaaabbbbccccULL, // r9
  0xaaaabbbbccccddddULL, // r10
  0ULL, // r11 = stubB
  0xccccddddeeeeffffULL, // r12
  0xddddeeeeffff0001ULL, // r13
  0xeeeeffff00011112ULL, // r14
  0xffff000111122223ULL, // r15
};

#define U128_C(lo, hi) (((u128)(hi) << 64) | (u128)(lo))
__attribute__((used, aligned(16))) const u128 kCanaryXMM[16] = {
  U128_C(0x0101020203030404ULL, 0xf1f1f2f2f3f3f4f4ULL),
  U128_C(0x1111222233334444ULL, 0xe1e1e2e2e3e3e4e4ULL),
  U128_C(0x2121323243435454ULL, 0xd1d1e2e2f3f30404ULL),
  U128_C(0x3131424253536464ULL, 0xc1c1d2d2e3e3f4f4ULL),
  U128_C(0x4141525263637474ULL, 0xb1b1c2c2d3d3e4e4ULL),
  U128_C(0x5151626273738484ULL, 0xa1a1b2b2c3c3d4d4ULL),
  U128_C(0x6161727283839494ULL, 0x9191a2a2b3b3c4c4ULL),
  U128_C(0x717182829393a4a4ULL, 0x81819292a3a3b4b4ULL),
  U128_C(0x0123456789abcdefULL, 0xfedcba9876543210ULL),
  U128_C(0x123456789abcdef0ULL, 0xedcba9876543210fULL),
  U128_C(0x23456789abcdef01ULL, 0xdcba9876543210feULL),
  U128_C(0x3456789abcdef012ULL, 0xcba9876543210fedULL),
  U128_C(0x456789abcdef0123ULL, 0xba9876543210fedcULL),
  U128_C(0x56789abcdef01234ULL, 0xa9876543210fedcbULL),
  U128_C(0x6789abcdef012345ULL, 0x9876543210fedcbaULL),
  U128_C(0x789abcdef0123456ULL, 0x876543210fedcba9ULL),
};
#undef U128_C

__asm__(
  ".text\n"
  ".balign 16\n"
  ".globl halrm_tramp\n"
  "halrm_tramp:\n"
  "  sub $8, %rsp\n"
  "  call sig_alrm_c\n"
  "  pcmpeqd %xmm0, %xmm0\n"
  "  pxor %xmm7, %xmm7\n"
  "  pcmpeqd %xmm8, %xmm8\n"
  "  pxor %xmm15, %xmm15\n"
  "  mov $0xdeadbeef, %eax\n"
  "  xor %ecx, %ecx\n"
  "  add $8, %rsp\n"
  "  ret\n"

  ".balign 16\n"
  ".globl husr1_tramp\n"
  "husr1_tramp:\n"
  "  sub $8, %rsp\n"
  "  call sig_usr1_c\n"
  "  pcmpeqd %xmm1, %xmm1\n"
  "  pxor %xmm9, %xmm9\n"
  "  mov $0xbeefcafe, %eax\n"
  "  add $8, %rsp\n"
  "  ret\n"

  // void probe_fast_l3_pair(void* stubA, void* stubB, u64* out_eflags, u64* out_gprs, u128* out_xmms)
  ".balign 16\n"
  ".globl probe_fast_l3_pair\n"
  "probe_fast_l3_pair:\n"
  "  push %rbx\n"
  "  push %rbp\n"
  "  push %r12\n"
  "  push %r13\n"
  "  push %r14\n"
  "  push %r15\n"
  "  push %r8\n"    // out_xmms
  "  push %rcx\n"   // out_gprs
  "  push %rdx\n"   // out_eflags
  "  mov %rdi, %rax\n"
  "  mov %rsi, %r11\n"
  "  mov kExpectedGPRs+8(%rip), %rcx\n"
  "  mov kExpectedGPRs+16(%rip), %rdx\n"
  "  mov kExpectedGPRs+24(%rip), %rbx\n"
  "  mov kExpectedGPRs+40(%rip), %rbp\n"
  "  mov kExpectedGPRs+48(%rip), %rsi\n"
  "  mov kExpectedGPRs+56(%rip), %rdi\n"
  "  mov kExpectedGPRs+64(%rip), %r8\n"
  "  mov kExpectedGPRs+72(%rip), %r9\n"
  "  mov kExpectedGPRs+80(%rip), %r10\n"
  "  mov kExpectedGPRs+96(%rip), %r12\n"
  "  mov kExpectedGPRs+104(%rip), %r13\n"
  "  mov kExpectedGPRs+112(%rip), %r14\n"
  "  mov kExpectedGPRs+120(%rip), %r15\n"
  "  movdqu kCanaryXMM+0(%rip), %xmm0\n"
  "  movdqu kCanaryXMM+16(%rip), %xmm1\n"
  "  movdqu kCanaryXMM+32(%rip), %xmm2\n"
  "  movdqu kCanaryXMM+48(%rip), %xmm3\n"
  "  movdqu kCanaryXMM+64(%rip), %xmm4\n"
  "  movdqu kCanaryXMM+80(%rip), %xmm5\n"
  "  movdqu kCanaryXMM+96(%rip), %xmm6\n"
  "  movdqu kCanaryXMM+112(%rip), %xmm7\n"
  "  movdqu kCanaryXMM+128(%rip), %xmm8\n"
  "  movdqu kCanaryXMM+144(%rip), %xmm9\n"
  "  movdqu kCanaryXMM+160(%rip), %xmm10\n"
  "  movdqu kCanaryXMM+176(%rip), %xmm11\n"
  "  movdqu kCanaryXMM+192(%rip), %xmm12\n"
  "  movdqu kCanaryXMM+208(%rip), %xmm13\n"
  "  movdqu kCanaryXMM+224(%rip), %xmm14\n"
  "  movdqu kCanaryXMM+240(%rip), %xmm15\n"
  "  pushq $0x857\n" // CF=1, PF=1, AF=1, ZF=1, SF=0, OF=1
  "  popfq\n"
  "  call *%rax\n"
  "  call *%r11\n"
  "  pushfq\n"
  "  push %rax\n"
  "  mov 24(%rsp), %rax\n" // out_gprs
  "  mov %rcx, 8(%rax)\n"
  "  mov %rdx, 16(%rax)\n"
  "  mov %rbx, 24(%rax)\n"
  "  mov %rbp, 40(%rax)\n"
  "  mov %rsi, 48(%rax)\n"
  "  mov %rdi, 56(%rax)\n"
  "  mov %r8,  64(%rax)\n"
  "  mov %r9,  72(%rax)\n"
  "  mov %r10, 80(%rax)\n"
  "  mov %r11, 88(%rax)\n"
  "  mov %r12, 96(%rax)\n"
  "  mov %r13, 104(%rax)\n"
  "  mov %r14, 112(%rax)\n"
  "  mov %r15, 120(%rax)\n"
  "  pop %rcx\n"
  "  mov %rcx, 0(%rax)\n" // post-call rax
  "  pop %rcx\n"          // post-call eflags
  "  pop %rdx\n"          // out_eflags
  "  mov %rcx, (%rdx)\n"
  "  add $8, %rsp\n"      // skip out_gprs
  "  pop %rax\n"          // out_xmms
  "  movdqu %xmm0, 0(%rax)\n"
  "  movdqu %xmm1, 16(%rax)\n"
  "  movdqu %xmm2, 32(%rax)\n"
  "  movdqu %xmm3, 48(%rax)\n"
  "  movdqu %xmm4, 64(%rax)\n"
  "  movdqu %xmm5, 80(%rax)\n"
  "  movdqu %xmm6, 96(%rax)\n"
  "  movdqu %xmm7, 112(%rax)\n"
  "  movdqu %xmm8, 128(%rax)\n"
  "  movdqu %xmm9, 144(%rax)\n"
  "  movdqu %xmm10, 160(%rax)\n"
  "  movdqu %xmm11, 176(%rax)\n"
  "  movdqu %xmm12, 192(%rax)\n"
  "  movdqu %xmm13, 208(%rax)\n"
  "  movdqu %xmm14, 224(%rax)\n"
  "  movdqu %xmm15, 240(%rax)\n"
  "  pop %r15\n"
  "  pop %r14\n"
  "  pop %r13\n"
  "  pop %r12\n"
  "  pop %rbp\n"
  "  pop %rbx\n"
  "  ret\n"

  // i64 clone_thread_tid(u64 flags, void* stacktop, void (*fn)(void*), void* arg, u32* ctid)
  // On Linux x86-64: syscall clone(rdi=flags, rsi=stack, rdx=ptid, r10=ctid, r8=tls)
  ".balign 16\n"
  ".globl clone_thread_tid\n"
  "clone_thread_tid:\n"
  "  sub $16, %rsi\n"
  "  mov %rcx, (%rsi)\n"   // arg at [newsp + 0]
  "  mov %rdx, 8(%rsi)\n"  // fn at [newsp + 8]
  "  mov %r8, %r10\n"      // ctid
  "  xor %edx, %edx\n"
  "  xor %r8d, %r8d\n"
  "  mov $56, %eax\n"
  "  syscall\n"
  "  test %rax, %rax\n"
  "  jnz 1f\n"
  "  xor %ebp, %ebp\n"
  "  pop %rdi\n"
  "  pop %rax\n"
  "  call *%rax\n"
  "  mov $60, %eax\n"
  "  xor %edi, %edi\n"
  "  syscall\n"
  "1:\n  ret\n"
);

static void install(int sig, void* h) {
  struct ksigaction a = {h, SA_SIGINFO | SA_RESTORER, (void*)restore_rt, 0};
  (void)sc4(SYS_rt_sigaction, sig, (i64)&a, 0, 8);
}

static int verify_probe(void* stubA, void* stubB, const char* label) {
  u64 eflags = 0;
  u64 gprs[16];
  u128 xmms[16];
  probe_fast_l3_pair(stubA, stubB, &eflags, gprs, xmms);

  if ((eflags & 0x8d5ULL) != 0x855ULL) {
    out("FAIL ");
    out(label);
    out(" eflags=");
    out_hex(eflags);
    out("\n");
    return 0;
  }
  if (gprs[0] != (u64)stubA || gprs[11] != (u64)stubB) {
    out("FAIL ");
    out(label);
    out(" stub reg mismatch\n");
    return 0;
  }
  for (int i = 1; i < 16; ++i) {
    if (i == 4 || i == 11) {
      continue;
    }
    if (gprs[i] != kExpectedGPRs[i]) {
      out("FAIL ");
      out(label);
      out(" gpr mismatch\n");
      return 0;
    }
  }
  for (int i = 0; i < 16; ++i) {
    if (xmms[i] != kCanaryXMM[i]) {
      out("FAIL ");
      out(label);
      out(" xmm mismatch\n");
      return 0;
    }
  }
  return 1;
}

struct child_args {
  void* stubA;
  void* stubB;
  volatile u32 tid;
  volatile u32 done;
  volatile u32 ok;
};

static void child_worker(void* raw) {
  struct child_args* a = (struct child_args*)raw;
  __atomic_store_n(&a->tid, (u32)sc1(SYS_gettid, 0), __ATOMIC_RELEASE);
  int all_ok = 1;
  for (int i = 0; i < 5000000; ++i) {
    if (!verify_probe(a->stubA, a->stubB, "child")) {
      all_ok = 0;
      break;
    }
    if (i >= 8000 && __atomic_load_n(&sigusr1_count, __ATOMIC_RELAXED) >= 10) {
      break;
    }
  }
  __atomic_store_n(&a->ok, (u32)all_ok, __ATOMIC_RELEASE);
  __atomic_store_n(&a->done, 1, __ATOMIC_RELEASE);
}

__attribute__((used)) static void entry_c(void) {
  u64 map_len = 0x400000ULL;
  u8* region = (u8*)sc6(SYS_mmap, 0, (i64)map_len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((i64)region < 0) {
    out("FAIL: mmap region\nRESULT: FAIL\n");
    sc1(SYS_exit_group, 1);
  }

  // Align a 2 MiB base and flip ((1 << 20) | (1 << 7)) so (Addr ^ (Addr >> 13)) & Mask
  // collides in L1 across all dynamic L1 cache sizes (8K..1M, max Mask 0xFFFFF).
  u8* base = (u8*)(((u64)region + 0x1FFFFFULL) & ~0x1FFFFFULL);
  u8* stubA = base + 0x1000;
  u8* stubB = base + 0x101080;
  // Use both as plain ret so both `call *stubA` and `call *stubB` enter NoBlock -> LookupExistingBlockFast.
  stubA[0] = 0xC3;
  stubB[0] = 0xC3;

  // Also test chained indirect jump: stubC (`jmp *%r11` -> stubD `ret`, colliding under XOR L1 hash).
  u8* stubC = base + 0x2000;
  u8* stubD = base + 0x102080;
  stubC[0] = 0x41;
  stubC[1] = 0xFF;
  stubC[2] = 0xE3; // jmp *%r11
  stubD[0] = 0xC3;

  // 1. Quiet L1-conflict fast L3 hit preservation.
  int quiet_ok = 1;
  for (int i = 0; i < 10000; ++i) {
    if (!verify_probe(stubA, stubB, "quiet_ret") || !verify_probe(stubC, stubD, "quiet_chain")) {
      quiet_ok = 0;
      break;
    }
  }
  check(quiet_ok, "l1_conflict_fast_l3_regs_xmm_eflags");

  // 2. Concurrent ITIMER_REAL SIGALRM deferred-signal storm over L1-conflict fast L3 hits.
  install(SIGALRM, (void*)halrm_tramp);
  struct itimerval tv = {{0, 100}, {0, 100}};
  (void)sc3(SYS_setitimer, ITIMER_REAL, (i64)&tv, 0);

  int storm_ok = 1;
  for (int i = 0; i < 5000000; ++i) {
    if (!verify_probe(stubA, stubB, "sigalrm")) {
      storm_ok = 0;
      break;
    }
    if (i >= 5000 && __atomic_load_n(&sigalrm_count, __ATOMIC_RELAXED) >= 30) {
      break;
    }
  }
  struct itimerval off = {{0, 0}, {0, 0}};
  (void)sc3(SYS_setitimer, ITIMER_REAL, (i64)&off, 0);
  check(storm_ok && __atomic_load_n(&sigalrm_count, __ATOMIC_RELAXED) >= 20, "sigalrm_storm_fast_l3_exit_spill");

  // 3. Multi-threaded L1-miss fast-L3 execution under concurrent tgkill SIGUSR1 + munmap invalidation.
  install(SIGUSR1, (void*)husr1_tramp);
  u8* cstack = (u8*)sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check((i64)cstack > 0, "mmap_child_stack");
  if ((i64)cstack > 0) {
    u32 ctid = 1;
    struct child_args args = {stubA, stubB, 0, 0, 0};
    u64 clone_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    i64 cr = clone_thread_tid(clone_flags, cstack + 65536, child_worker, &args, &ctid);
    check(cr > 0, "clone_worker_started");
    if (cr > 0) {
      while (__atomic_load_n(&args.tid, __ATOMIC_ACQUIRE) == 0) {
      }
      i64 pid = sc1(SYS_getpid, 0);
      while (__atomic_load_n(&args.done, __ATOMIC_ACQUIRE) == 0) {
        u32 tid = __atomic_load_n(&args.tid, __ATOMIC_ACQUIRE);
        (void)sc4(SYS_tgkill, pid, (i64)tid, SIGUSR1, 0);
        // Repeatedly map/exec/munmap a scratch page to contend CodeInvalidationMutex and InvalidateRange.
        u8* scratch = (u8*)sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((i64)scratch > 0) {
          scratch[0] = 0xC3;
          ((void (*)(void))scratch)();
          (void)sc3(SYS_munmap, (i64)scratch, 4096, 0);
        }
        struct timespec ts = {0, 20000};
        (void)sc3(SYS_nanosleep, (i64)&ts, 0, 0);
      }
      u32 cur;
      while ((cur = __atomic_load_n(&ctid, __ATOMIC_ACQUIRE)) != 0) {
        (void)sc4(SYS_futex, (i64)&ctid, FUTEX_WAIT, (i64)cur, 0);
      }

      check(args.ok == 1, "child_fast_l3_under_tgkill_and_invalidation");
      check(__atomic_load_n(&sigusr1_count, __ATOMIC_RELAXED) > 0, "child_received_sigusr1");
    }

    (void)sc3(SYS_munmap, (i64)cstack, 65536, 0);
  }
  (void)sc3(SYS_munmap, (i64)region, (i64)map_len, 0);

  out(failures == 0 ? "RESULT: PASS\n" : "RESULT: FAIL\n");
  sc1(SYS_exit_group, failures ? 1 : 0);
}

__attribute__((naked, used)) void _start(void) {
  __asm__ volatile("and $-16, %rsp\n call entry_c\n");
}
