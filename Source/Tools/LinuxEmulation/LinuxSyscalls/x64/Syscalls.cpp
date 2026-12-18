// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/PtraceEmu.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x64/SyscallsEnum.h"

#include <FEXCore/HLE/SyscallHandler.h>

namespace FEX::HLE::x64 {

x64SyscallHandler::x64SyscallHandler(FEXCore::Context::Context* ctx, FEX::HLE::SignalDelegator* _SignalDelegation, FEX::HLE::ThunkHandler* ThunkHandler)
  : SyscallHandler {ctx, _SignalDelegation, ThunkHandler} {
  FastSyscallMap.fill(-1);
  RegisterSyscallHandlers();

#if defined(ARCHITECTURE_arm64) && !defined(DEBUG_STRACE)
  // Verified pure 1:1 passthrough syscalls with no FEX-side state, FD, VMA, or SMC write hooks.
  FastSyscallMap[SYSCALL_x64_lseek] = SYSCALL_DEF(lseek);
  FastSyscallMap[SYSCALL_x64_ioctl] = SYSCALL_DEF(ioctl);
  FastSyscallMap[SYSCALL_x64_writev] = SYSCALL_DEF(writev);
  FastSyscallMap[SYSCALL_x64_sched_yield] = SYSCALL_DEF(sched_yield);
  FastSyscallMap[SYSCALL_x64_nanosleep] = SYSCALL_DEF(nanosleep);
  FastSyscallMap[SYSCALL_x64_getpid] = SYSCALL_DEF(getpid);
  FastSyscallMap[SYSCALL_x64_sendto] = SYSCALL_DEF(sendto);
  FastSyscallMap[SYSCALL_x64_sendmsg] = SYSCALL_DEF(sendmsg);
  FastSyscallMap[SYSCALL_x64_setsockopt] = SYSCALL_DEF(setsockopt);
  FastSyscallMap[SYSCALL_x64_fsync] = SYSCALL_DEF(fsync);
  FastSyscallMap[SYSCALL_x64_fdatasync] = SYSCALL_DEF(fdatasync);
  FastSyscallMap[SYSCALL_x64_gettid] = SYSCALL_DEF(gettid);
  FastSyscallMap[SYSCALL_x64_futex] = SYSCALL_DEF(futex);
  FastSyscallMap[SYSCALL_x64_clock_nanosleep] = SYSCALL_DEF(clock_nanosleep);
  FastSyscallMap[SYSCALL_x64_ppoll] = SYSCALL_DEF(ppoll);
  FastSyscallMap[SYSCALL_x64_eventfd2] = SYSCALL_DEF(eventfd2);
  if (IsHostKernelVersionAtLeast(5, 16, 0)) {
    FastSyscallMap[SYSCALL_x64_futex_waitv] = SYSCALL_DEF(futex_waitv);
  }
#endif
}

FEXCore::HLE::SyscallHandler::FastSyscallInfo x64SyscallHandler::GetFastSyscallInfo() const {
#if defined(ARCHITECTURE_arm64) && !defined(DEBUG_STRACE)
  return {
    .SyscallMap = FastSyscallMap.data(),
    .SyscallMapSize = FastSyscallMap.size(),
    .PtraceStatePtr = reinterpret_cast<const void* const*>(&FEX::HLE::PtraceEmu::CurrentState),
    .PtraceSyscallStopsOffset = FEX::HLE::PtraceEmu::SharedStateSyscallStopsOffset,
    .PtraceAttachedOffset = FEX::HLE::PtraceEmu::SharedStateAttachedOffset,
    .PtraceFlushLenOffset = FEX::HLE::PtraceEmu::SharedStateFlushLenOffset,
  };
#else
  return {};
#endif
}

void x64SyscallHandler::RegisterSyscallHandlers() {
  FEX::HLE::RegisterEpoll(this);
  FEX::HLE::RegisterFD(this);
  FEX::HLE::RegisterFS(this);
  FEX::HLE::RegisterInfo(this);
  FEX::HLE::RegisterIO(this);
  FEX::HLE::RegisterMemory(this);
  FEX::HLE::RegisterSignals(this);
  FEX::HLE::RegisterThread(this);
  FEX::HLE::RegisterTimer(this);
  FEX::HLE::RegisterNotImplemented(this);
  FEX::HLE::RegisterStubs(this);

  // 64bit specific
  FEX::HLE::x64::RegisterEpoll(this);
  FEX::HLE::x64::RegisterFD(this);
  FEX::HLE::x64::RegisterInfo(this);
  FEX::HLE::x64::RegisterMemory(this);
  FEX::HLE::x64::RegisterSemaphore(this);
  FEX::HLE::x64::RegisterSignals(this);
  FEX::HLE::x64::RegisterThread(this);
  FEX::HLE::x64::RegisterTime(this);
  FEX::HLE::x64::RegisterNotImplemented(this);
  FEX::HLE::x64::RegisterPassthrough(this);

  // x86-64 has a gap of syscalls in the range of [335, 424) where there aren't any
  // These are defined that these must return -ENOSYS
  // This allows x86-64 to start using the common syscall numbers
  // Fill the gap to ensure that FEX doesn't assert
  constexpr int SYSCALL_GAP_BEGIN = 335;
  constexpr int SYSCALL_GAP_END = 424;

  const SyscallFunctionDefinition InvalidSyscall {
    .Ptr = reinterpret_cast<void*>(&UnimplementedSyscall),
    .NumArgs = 0,
#ifdef DEBUG_STRACE
    .StraceFmt = "Invalid",
#endif
  };
  std::fill(Definitions.begin() + SYSCALL_GAP_BEGIN, Definitions.begin() + SYSCALL_GAP_END, InvalidSyscall);

#if PRINT_MISSING_SYSCALLS
  for (auto& Syscall : SyscallNames) {
    if (Definitions[Syscall.first].Ptr == reinterpret_cast<void*>(&UnimplementedSyscall)) {
      LogMan::Msg::DFmt("Unimplemented syscall: {}", Syscall.second);
    }
  }
#endif
}

fextl::unique_ptr<FEX::HLE::SyscallHandler>
CreateHandler(FEXCore::Context::Context* ctx, FEX::HLE::SignalDelegator* _SignalDelegation, FEX::HLE::ThunkHandler* ThunkHandler) {
  return fextl::make_unique<x64SyscallHandler>(ctx, _SignalDelegation, ThunkHandler);
}
} // namespace FEX::HLE::x64
