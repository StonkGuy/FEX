// SPDX-License-Identifier: MIT
//
// Regression test for cross-instruction push/pop coalescing across a guard-page boundary.
//
// x86 contract: each guest instruction is atomic with respect to faults. When two consecutive `pop` or `push`
// instructions straddle a page boundary where the first access is valid and the second falls into a PROT_NONE guard
// page, the first instruction must complete (updating RSP by +/-8) and the fault must be reported at the second
// instruction (`uc_mcontext.rip == code + 1`, `uc_mcontext.rsp == rsp0 +/- 8`).
//
// FEX's ConstrainedRAPass used to merge adjacent `OP_PUSH` or `OP_POP` ops even across `OP_GUESTOPCODE`, fusing two
// guest instructions into a single ARM64 `stp [x_rsp, #-16]!` / `ldp [x_rsp], #16`. When the second half hit a
// PROT_NONE guard page, the whole pair faulted with `rip` attributed to the first instruction and `rsp == rsp0`.
//
// Build: eac-tests/push-pop-fault/build.sh [clang] [output]
// Run:   ./push_pop_fault_test   (exit status = number of failed checks; prints RESULT: PASS/FAIL)

typedef unsigned long u64;
typedef long i64;

static inline i64 sc1(i64 nr, i64 a) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a) : "rcx", "r11", "memory");
  return ret;
}
static inline i64 sc2(i64 nr, i64 a, i64 b) {
  i64 ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a), "S"(b) : "rcx", "r11", "memory");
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

#define SYS_write 1
#define SYS_mmap 9
#define SYS_mprotect 10
#define SYS_munmap 11
#define SYS_rt_sigaction 13
#define SYS_fork 57
#define SYS_wait4 61
#define SYS_sigaltstack 131
#define SYS_exit_group 231

#define SIGSEGV 11
#define SA_SIGINFO 4
#define SA_RESTORER 0x04000000
#define SA_ONSTACK 0x08000000

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4

#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

#define PAGE_SIZE 4096
#define ALTSTACK_SIZE 65536

#define SENTINEL_RAX 0x1122334455667788ULL
#define SENTINEL_RBX 0x99aabbccddeeff00ULL

typedef struct {
  u64 r8, r9, r10, r11, r12, r13, r14, r15;
  u64 rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags;
  unsigned short cs, gs, fs, ss;
  u64 err, trapno, oldmask, cr2, fpstate;
  u64 reserved[8];
} sigctx_t;

typedef struct {
  u64 uc_flags;
  void *uc_link;
  u64 ss_sp;
  int ss_flags;
  unsigned int pad;
  u64 ss_size;
  sigctx_t uc_mcontext;
  u64 uc_sigmask;
} ucontext_t;

typedef struct {
  void *handler;
  u64 sa_flags;
  void *sa_restorer;
  u64 sa_mask;
} sigaction_t;

typedef struct {
  void *ss_sp;
  int ss_flags;
  unsigned int pad;
  u64 ss_size;
} stack_t;

_Static_assert(__builtin_offsetof(ucontext_t, uc_mcontext.rax) == 144, "ucontext rax slot");
_Static_assert(__builtin_offsetof(ucontext_t, uc_mcontext.rsp) == 160, "ucontext rsp slot");
_Static_assert(__builtin_offsetof(ucontext_t, uc_mcontext.rip) == 168, "ucontext rip slot");
_Static_assert(sizeof(stack_t) == 24, "stack_t size");

static int failures;

static long slen(const char *s) {
  long n = 0;
  while (s[n]) {
    n++;
  }
  return n;
}
static void out(const char *s) { sc3(SYS_write, 1, (i64)s, slen(s)); }
static void out_hex(u64 v) {
  char b[19];
  b[0] = '0';
  b[1] = 'x';
  for (int i = 0; i < 16; i++) {
    int nib = (int)((v >> (60 - 4 * i)) & 15);
    b[2 + i] = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
  }
  b[18] = '\n';
  sc3(SYS_write, 1, (i64)b, 19);
}
static void check(int ok, const char *what) {
  if (!ok) {
    failures++;
    out("FAIL: ");
  } else {
    out("ok:   ");
  }
  out(what);
  out("\n");
}

#define SLOT_SIG 0
#define SLOT_RSP 1
#define SLOT_RIP 2
#define SLOT_RAX 3
#define SLOT_MEM 4

static volatile u64 *shared;
static volatile u64 watch_addr;

static void handler(int sig, void *info, void *uctx) {
  ucontext_t *uc = (ucontext_t *)uctx;
  (void)info;
  shared[SLOT_SIG] = (u64)sig;
  shared[SLOT_RSP] = uc->uc_mcontext.rsp;
  shared[SLOT_RIP] = uc->uc_mcontext.rip;
  shared[SLOT_RAX] = uc->uc_mcontext.rax;
  if (watch_addr) {
    shared[SLOT_MEM] = *(volatile u64 *)watch_addr;
  }
  sc1(SYS_exit_group, 0);
  for (;;) {}
}

__asm__(
  ".text\n"
  ".globl push_pop_fault_restorer\n"
  "push_pop_fault_restorer:\n"
  "  mov $15, %eax\n"
  "  syscall\n");

extern void push_pop_fault_restorer(void);

static void setup_signal_stack_and_handler(void) {
  void *alt = (void *)sc6(SYS_mmap, 0, ALTSTACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((long)alt < 0) {
    sc1(SYS_exit_group, 2);
  }
  stack_t ss;
  ss.ss_sp = alt;
  ss.ss_flags = 0;
  ss.pad = 0;
  ss.ss_size = ALTSTACK_SIZE;
  if (sc2(SYS_sigaltstack, (i64)&ss, 0) < 0) {
    sc1(SYS_exit_group, 2);
  }

  sigaction_t sa;
  sa.handler = (void *)handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTORER | SA_ONSTACK;
  sa.sa_restorer = (void *)push_pop_fault_restorer;
  sa.sa_mask = 0;
  if (sc4(SYS_rt_sigaction, SIGSEGV, (i64)&sa, 0, 8) < 0) {
    sc1(SYS_exit_group, 2);
  }
}

static unsigned char *alloc_code_page(const unsigned char *bytes, int n) {
  unsigned char *page = (unsigned char *)sc6(SYS_mmap, 0, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((long)page < 0) {
    return 0;
  }
  for (int i = 0; i < n; i++) {
    page[i] = bytes[i];
  }
  return page;
}

static void reset_shared(void) {
  for (int i = 0; i < 5; i++) {
    shared[i] = 0;
  }
  watch_addr = 0;
}

// pop %rax ; pop %rbx ; ud2
static const unsigned char pop_bytes[4] = {0x58, 0x5b, 0x0f, 0x0b};
// push %rax ; push %rbx ; ud2
static const unsigned char push_bytes[4] = {0x50, 0x53, 0x0f, 0x0b};

static void test_pop_straddle(void) {
  unsigned char *code = alloc_code_page(pop_bytes, sizeof(pop_bytes));
  unsigned char *stack = (unsigned char *)sc6(SYS_mmap, 0, 2 * PAGE_SIZE, PROT_READ | PROT_WRITE,
                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (!code || (long)stack < 0) {
    check(0, "pop: mmap code/stack");
    return;
  }
  if (sc3(SYS_mprotect, (i64)(stack + PAGE_SIZE), PAGE_SIZE, PROT_NONE) < 0) {
    check(0, "pop: mprotect guard page");
    return;
  }

  const u64 rsp0 = (u64)(stack + PAGE_SIZE - 8);
  *(volatile u64 *)rsp0 = SENTINEL_RAX;
  reset_shared();

  i64 pid = sc2(SYS_fork, 0, 0);
  if (pid == 0) {
    setup_signal_stack_and_handler();
    register u64 r_rsp __asm__("rcx") = rsp0;
    register u64 r_code __asm__("rdx") = (u64)code;
    __asm__ volatile(
      "mov %0, %%rsp\n"
      "jmp *%1\n"
      :
      : "r"(r_rsp), "r"(r_code)
      : "memory");
    for (;;) {}
  }
  if (pid < 0) {
    check(0, "pop: fork");
    return;
  }
  int status = -1;
  sc4(SYS_wait4, pid, (i64)&status, 0, 0);

  out("  pop code:      "); out_hex((u64)code);
  out("  pop fault rip: "); out_hex(shared[SLOT_RIP]);
  out("  pop rsp0:      "); out_hex(rsp0);
  out("  pop fault rsp: "); out_hex(shared[SLOT_RSP]);

  check(shared[SLOT_SIG] == SIGSEGV && status == 0, "pop %rax; pop %rbx: faults with SIGSEGV");
  check(shared[SLOT_RIP] == (u64)(code + 1), "pop %rax; pop %rbx: uc_mcontext.rip is 2nd insn");
  check(shared[SLOT_RSP] == rsp0 + 8, "pop %rax; pop %rbx: uc_mcontext.rsp == rsp0 + 8");
  check(shared[SLOT_RAX] == SENTINEL_RAX, "pop %rax; pop %rbx: 1st pop updated %rax");

  sc2(SYS_munmap, (i64)code, PAGE_SIZE);
  sc2(SYS_munmap, (i64)stack, 2 * PAGE_SIZE);
}

static void test_push_straddle(void) {
  unsigned char *code = alloc_code_page(push_bytes, sizeof(push_bytes));
  unsigned char *stack = (unsigned char *)sc6(SYS_mmap, 0, 2 * PAGE_SIZE, PROT_READ | PROT_WRITE,
                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (!code || (long)stack < 0) {
    check(0, "push: mmap code/stack");
    return;
  }
  if (sc3(SYS_mprotect, (i64)stack, PAGE_SIZE, PROT_NONE) < 0) {
    check(0, "push: mprotect guard page");
    return;
  }

  const u64 rsp0 = (u64)(stack + PAGE_SIZE + 8);
  *(volatile u64 *)(stack + PAGE_SIZE) = 0;
  reset_shared();
  watch_addr = (u64)(stack + PAGE_SIZE);

  i64 pid = sc2(SYS_fork, 0, 0);
  if (pid == 0) {
    setup_signal_stack_and_handler();
    register u64 r_rax __asm__("rax") = SENTINEL_RAX;
    register u64 r_rbx __asm__("rbx") = SENTINEL_RBX;
    register u64 r_rsp __asm__("rcx") = rsp0;
    register u64 r_code __asm__("rdx") = (u64)code;
    __asm__ volatile(
      "mov %2, %%rsp\n"
      "jmp *%3\n"
      :
      : "r"(r_rax), "r"(r_rbx), "r"(r_rsp), "r"(r_code)
      : "memory");
    for (;;) {}
  }
  if (pid < 0) {
    check(0, "push: fork");
    return;
  }
  int status = -1;
  sc4(SYS_wait4, pid, (i64)&status, 0, 0);

  out("  push code:      "); out_hex((u64)code);
  out("  push fault rip: "); out_hex(shared[SLOT_RIP]);
  out("  push rsp0:      "); out_hex(rsp0);
  out("  push fault rsp: "); out_hex(shared[SLOT_RSP]);

  check(shared[SLOT_SIG] == SIGSEGV && status == 0, "push %rax; push %rbx: faults with SIGSEGV");
  check(shared[SLOT_RIP] == (u64)(code + 1), "push %rax; push %rbx: uc_mcontext.rip is 2nd insn");
  check(shared[SLOT_RSP] == rsp0 - 8, "push %rax; push %rbx: uc_mcontext.rsp == rsp0 - 8");
  check(shared[SLOT_MEM] == SENTINEL_RAX, "push %rax; push %rbx: 1st push committed to stack");

  sc2(SYS_munmap, (i64)code, PAGE_SIZE);
  sc2(SYS_munmap, (i64)stack, 2 * PAGE_SIZE);
}

__attribute__((noreturn, used)) void entry(void) {
  out("push-pop-fault: guard-page straddling push/pop fault attribution\n");

  shared = (volatile u64 *)sc6(SYS_mmap, 0, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if ((long)shared < 0) {
    out("FAIL: shared mmap\n");
    sc1(SYS_exit_group, 1);
    for (;;) {}
  }

  test_pop_straddle();
  test_push_straddle();

  out(failures ? "RESULT: FAIL\n" : "RESULT: PASS\n");
  sc1(SYS_exit_group, failures);
  for (;;) {}
}

__attribute__((naked, used)) void _start(void) { __asm__ volatile("and $-16, %rsp\n call entry\n"); }
