// SPDX-License-Identifier: MIT
#include "LinuxSyscalls/Syscalls.h"

#include <FEXCore/Utils/FaultSafeRead.h>

namespace FEX::HLE::FaultSafeUserMemAccess {
#ifdef ARCHITECTURE_arm64
__attribute__((naked)) size_t CopyFromUser(void* Dest, const void* Src, size_t Size) {
  __asm volatile(R"(
  .globl CopyFromUser_Begin
  CopyFromUser_Begin:
    cmp x2, 8;
    b.lo 2f;

  1:
    ldr x3, [x1], 8; // <- Can fault.
    str x3, [x0], 8;
    sub x2, x2, 8;
    cmp x2, 8;
    b.hs 1b;

  2:
    cbz x2, 4f;

  3:
    ldrb w3, [x1], 1; // <- Can fault.
    strb w3, [x0], 1;
    sub x2, x2, 1;
    cbnz x2, 3b;

  .globl CopyFromUser_End
  CopyFromUser_End:
  4:
    mov x0, 0;
    ret;
  )" ::
                   : "memory");
}

__attribute__((naked)) size_t CopyToUser(void* Dest, const void* Src, size_t Size) {
  __asm volatile(R"(
  .globl CopyToUser_Begin
  CopyToUser_Begin:
    cmp x2, 8;
    b.lo 2f;

  1:
    ldr x3, [x1], 8;
    str x3, [x0], 8; // <- Can fault.
    sub x2, x2, 8;
    cmp x2, 8;
    b.hs 1b;

  2:
    cbz x2, 4f;

  3:
    ldrb w3, [x1], 1;
    strb w3, [x0], 1; // <- Can fault.
    sub x2, x2, 1;
    cbnz x2, 3b;

  .globl CopyToUser_End
  CopyToUser_End:
  4:
    mov x0, 0;
    ret;
  )" ::
                   : "memory");
}

__attribute__((naked)) static size_t StringReadableImpl(const char* Src) {
  __asm volatile(R"(
  1:
  .globl StringReadable_FaultInst
  StringReadable_FaultInst:
    ldrb w1, [x0], 1; // <- This line can fault.
    cbnz w1, 1b;
    mov x0, 0;
    ret;
  )" ::
                   : "memory");
}

bool IsStringReadable(const char* Src) {
  return Src == nullptr || StringReadableImpl(Src) == 0;
}

extern "C" uint64_t StringReadable_FaultInst;
void* const StringReadable_FaultLocation = &StringReadable_FaultInst;

extern "C" const uint8_t CopyFromUser_Begin[];
extern "C" const uint8_t CopyFromUser_End[];

extern "C" const uint8_t CopyToUser_Begin[];
extern "C" const uint8_t CopyToUser_End[];

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED && defined(ARCHITECTURE_arm64)
__attribute__((naked)) static bool VerifyIsReadableImpl(const void* Src, size_t Size) {
  __asm volatile(R"(
  // Early exit if size is zero.
  cbz x1, 2f;

  1:
  .globl UserReadable_FaultInst
  UserReadable_FaultInst:
  ldrb wzr, [x0], 1; // <- This line can fault.
  sub x1, x1, 1;
  cbnz x1, 1b;

  2:
  mov x0, 1;
  ret;
  )" ::
                   : "memory");
}

__attribute__((naked)) static bool VerifyIsOnlyWritable(void* Src, size_t Size) {
  __asm volatile(R"(
  // Early exit if size is zero.
  cbz x1, 2f;

  1:
  ldrb w2, [x0];
  .globl UserWritable_FaultInst
  UserWritable_FaultInst:
  strb w2, [x0], 1; // <- This line can fault.

  sub x1, x1, 1;
  cbnz x1, 1b;

  2:
  mov x0, 1;
  ret;
  )" ::
                   : "memory");
}

__attribute__((naked)) static bool VerifyIsStringReadableMaxSizeImpl(const char* Src, size_t MaxSize) {
  __asm volatile(R"(
  1:
  cbz x1, 2f;

  .globl UserStringReadable_FaultInst
  UserStringReadable_FaultInst:
  ldrb w2, [x0], 1; //< This line can fault.
  sub x1, x1, 1;
  cbnz x2, 1b;

  2:
  mov x0, 1;
  ret;
  )" ::
                   : "memory");
}

void VerifyIsReadable(const void* Src, size_t Size) {
  LOGMAN_THROW_A_FMT(VerifyIsReadableImpl(Src, Size), "EFAULT needs readable!");
}

void VerifyIsStringReadable(const char* Src) {
  LOGMAN_THROW_A_FMT(VerifyIsStringReadableMaxSizeImpl(Src, ~0ULL), "EFAULT needs string readable!");
}

void VerifyIsStringReadableMaxSize(const char* Src, size_t MaxSize) {
  LOGMAN_THROW_A_FMT(VerifyIsStringReadableMaxSizeImpl(Src, MaxSize), "EFAULT needs string readable!");
}

void VerifyIsReadableOrNull(const void* Src, size_t Size) {
  if (Src == nullptr) {
    return;
  }

  LOGMAN_THROW_A_FMT(VerifyIsReadableImpl(Src, Size), "EFAULT needs readable!");
}

void VerifyIsWritable(void* Src, size_t Size) {
  ///< Checking if writable needs to check if readable first.
  VerifyIsReadable(Src, Size);

  LOGMAN_THROW_A_FMT(VerifyIsOnlyWritable(Src, Size), "EFAULT needs writable!");
}

void VerifyIsWritableOrNull(void* Src, size_t Size) {
  if (Src == nullptr) {
    return;
  }

  ///< Checking if writable needs to check if readable first.
  VerifyIsReadable(Src, Size);
  LOGMAN_THROW_A_FMT(VerifyIsOnlyWritable(Src, Size), "EFAULT needs writable!");
}

extern "C" uint64_t UserReadable_FaultInst;
void* const UserReadable_FaultLocation = &UserReadable_FaultInst;

extern "C" uint64_t UserWritable_FaultInst;
void* const UserWritable_FaultLocation = &UserWritable_FaultInst;

extern "C" uint64_t UserStringReadable_FaultInst;
void* const UserStringReadable_FaultLocation = &UserStringReadable_FaultInst;
#endif

bool IsFaultLocation(uint64_t PC) {
  bool IsMemcpyFault = false;
  IsMemcpyFault |= PC >= reinterpret_cast<uintptr_t>(CopyToUser_Begin) && PC < reinterpret_cast<uintptr_t>(CopyToUser_End);
  IsMemcpyFault |= PC >= reinterpret_cast<uintptr_t>(CopyFromUser_Begin) && PC < reinterpret_cast<uintptr_t>(CopyFromUser_End);
  IsMemcpyFault |= reinterpret_cast<void*>(PC) == StringReadable_FaultLocation;
  // The frontend reading guest code that another guest thread revoked (FEXCore::Utils::FaultSafeRead).
  IsMemcpyFault |= FEXCore::Utils::FaultSafeRead::IsFaultLocation(PC);
#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED && defined(ARCHITECTURE_arm64)
  IsMemcpyFault |= reinterpret_cast<void*>(PC) == UserReadable_FaultLocation;
  IsMemcpyFault |= reinterpret_cast<void*>(PC) == UserWritable_FaultLocation;
  IsMemcpyFault |= reinterpret_cast<void*>(PC) == UserStringReadable_FaultLocation;
#endif
  return IsMemcpyFault;
}

#else
size_t CopyFromUser(void* Dest, const void* Src, size_t Size) {
  memcpy(Dest, Src, Size);
  return Size;
}

size_t CopyToUser(void* Dest, const void* Src, size_t Size) {
  memcpy(Dest, Src, Size);
  return Size;
}

bool IsStringReadable(const char* Src) {
  return true;
}

bool IsFaultLocation(uint64_t PC) {
  return false;
}
#endif
} // namespace FEX::HLE::FaultSafeUserMemAccess
