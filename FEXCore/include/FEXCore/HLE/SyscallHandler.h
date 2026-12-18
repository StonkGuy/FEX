// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>

#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/string.h>

namespace FEXCore::Context {
class Context;
}

namespace FEXCore::Core {
struct InternalThreadState;
struct CpuStateFrame;
} // namespace FEXCore::Core

namespace FEXCore::HLE {
struct ExecutableRangeInfo {
  uint64_t Base;
  uint64_t Size;
  bool Writable;
};

struct ExecutableRangeAndSection {
  ExecutableRangeInfo Range {};
  std::optional<ExecutableFileSectionInfo> FileSection;
};

class SyscallHandler;
class SourcecodeResolver;

class SyscallHandler {
public:
  virtual ~SyscallHandler() = default;

  virtual void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) = 0;

  virtual void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}

  /**
   * @brief Pages that keep faulting on SMC write-protection (code and frequently written data sharing a page).
   *
   * The frontend stops write-protecting such a page and the JIT instead verifies the code of every instruction
   * translated from it (a CRC check before the instruction runs), exactly like SMCChecks=full but only for these pages.
   */
  virtual bool IsSMCHotPage(uint64_t Address) {
    return false;
  }
  virtual void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}
  virtual void MarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) = 0;
  virtual std::optional<ExecutableFileSectionInfo> LookupExecutableFileSection(Core::InternalThreadState* Thread, uint64_t GuestAddr) = 0;
  virtual ExecutableRangeAndSection QueryExecutableRangeAndFileSection(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) {
    return {QueryGuestExecutableRange(Thread, Address), LookupExecutableFileSection(Thread, Address)};
  }

  virtual void PreCompile() {}

  virtual SourcecodeResolver* GetSourcecodeResolver() {
    return nullptr;
  }

  struct FastSyscallInfo {
    const int16_t* SyscallMap {};
    size_t SyscallMapSize {};
    const void* const* PtraceStatePtr {};
    uint16_t PtraceSyscallStopsOffset {};
    uint16_t PtraceAttachedOffset {};
    uint16_t PtraceFlushLenOffset {};
  };

  virtual FastSyscallInfo GetFastSyscallInfo() const {
    return {};
  }

  virtual void SleepThread(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame) {}
};
} // namespace FEXCore::HLE
