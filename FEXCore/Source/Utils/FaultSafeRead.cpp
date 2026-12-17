// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/FaultSafeRead.h>

#include <cstring>

namespace FEXCore::Utils::FaultSafeRead {
#if defined(ARCHITECTURE_arm64) && !defined(_WIN32)
// Returns 0 when every byte was copied. When a load faults, the frontend's SIGSEGV handler returns from here with
// a non-zero x0 (see IsFaultLocation). Only x0-x3 are touched so lr (x30) and sp remain intact for fault return.
__attribute__((naked)) static size_t CopyImpl(void* Dest, const void* Src, size_t Size) {
  __asm volatile(R"(
  .globl FEXCore_FaultSafeRead_Begin
  FEXCore_FaultSafeRead_Begin:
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

  .globl FEXCore_FaultSafeRead_End
  FEXCore_FaultSafeRead_End:
  4:
    mov x0, 0;
    ret;
  )" ::
                   : "memory");
}

extern "C" const uint8_t FEXCore_FaultSafeRead_Begin[];
extern "C" const uint8_t FEXCore_FaultSafeRead_End[];

bool Copy(void* Dest, const void* Src, size_t Size) {
  return CopyImpl(Dest, Src, Size) == 0;
}

bool IsFaultLocation(uint64_t PC) {
  return PC >= reinterpret_cast<uintptr_t>(FEXCore_FaultSafeRead_Begin) &&
         PC < reinterpret_cast<uintptr_t>(FEXCore_FaultSafeRead_End);
}
#else
bool Copy(void* Dest, const void* Src, size_t Size) {
  memcpy(Dest, Src, Size);
  return true;
}

bool IsFaultLocation(uint64_t PC) {
  return false;
}
#endif
} // namespace FEXCore::Utils::FaultSafeRead
