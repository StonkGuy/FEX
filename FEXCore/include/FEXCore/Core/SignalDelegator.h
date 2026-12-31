// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <csignal>

namespace FEXCore {
namespace Core {
  struct InternalThreadState;

  enum SignalNumber {
#ifndef _WIN32
    FAULT_SIGSEGV = SIGSEGV,
    FAULT_SIGTRAP = SIGTRAP,
    FAULT_SIGILL = SIGILL,
#else
    FAULT_SIGSEGV = 11,
    FAULT_SIGTRAP = 5,
    FAULT_SIGILL = 4,
#endif
  };
} // namespace Core

struct SignalDelegatorConfig {
  using SRAIndexMapping = std::array<uint8_t, 16>;

  // Dispatcher information
  uint64_t DispatcherBegin;
  uint64_t DispatcherEnd;

  // Dispatcher entrypoint.
  uint64_t AbsoluteLoopTopAddress {};
  uint64_t AbsoluteLoopTopAddressFillSRA {};

  // Signal return pointers.
  uint64_t SignalHandlerReturnAddress {};
  uint64_t SignalHandlerReturnAddressRT {};

  // Pause handlers.
  uint64_t PauseReturnInstruction {};
  uint64_t ThreadPauseHandlerAddressSpillSRA {};
  uint64_t ThreadPauseHandlerAddress {};

  // Stop handlers.
  uint64_t ThreadStopHandlerAddressSpillSRA;
  uint64_t ThreadStopHandlerAddress {};

  // Where the guest signal stubs (SIGILL, SIGTRAP, SIGSEGV) spill the static registers before they trap: [begin, end) each. Until a
  // stub's spill ends, the guest registers are in the host registers, as in JIT code.
  std::array<std::array<uint64_t, 2>, 3> GuestSignalSpillRanges {};

  // Inclusive start (l_Done) and exclusive end (after trailing br(TMP1)) of Dispatcher's fast L3 lookup exit,
  // plus the miss-path branch back to l_Done, where all SRA registers remain live.
  uint64_t FastLookupInterruptFaultAddress {};
  uint64_t FastLookupInterruptFaultEnd {};
  uint64_t FastLookupMissBranchAddress {};
  uint64_t AbsoluteLoopTopAddressEnd {};
  uint64_t AbsoluteLoopTopFillSRAInterruptFault {};
  uint64_t ExitFunctionLinkerFaultAddress {};
  uint64_t ExitFunctionLinkerFaultEnd {};
  uint64_t CompileSingleStepFaultAddress {};
  uint64_t CompileSingleStepFaultEnd {};
  uint64_t PostSyscallL1LookupAddress {};
  uint64_t PostSyscallL1LookupEnd {};
  uint64_t DispatcherF64HelpersBegin {};
  uint64_t DispatcherF64HelpersEnd {};
  uint64_t FastSyscallBegin {};
  uint64_t FastSyscallEnd {};
  uint64_t FastSyscallNZCVSpilledBegin {};
  uint64_t FastSyscallNZCVSpilledEnd {};
  uint64_t SlowSyscallNZCVRestoreBegin {};
  uint64_t SlowSyscallNZCVRestoreEnd {};
  uint64_t SlowSyscallSpillBegin {};
  uint64_t SlowSyscallSpillEnd {};

  // SRA information.
  uint16_t SRAGPRCount;
  uint16_t SRAFPRCount;

  // SRA index mapping.
  SRAIndexMapping SRAGPRMapping;
  SRAIndexMapping SRAFPRMapping;
};

class SignalDelegator {
public:
  virtual ~SignalDelegator() = default;

  void SetConfig(const SignalDelegatorConfig& Config) {
    this->Config = Config;
  }

  const SignalDelegatorConfig& GetConfig() const {
    return Config;
  }

  virtual uintptr_t GetThunkCallbackRET() const {
    return 0;
  }

protected:
  SignalDelegatorConfig Config;
};
} // namespace FEXCore
