// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|ThreadManager
desc: Frontend thread management
$end_info$
*/

#pragma once

#include "Common/SHMStats.h"

#include "LinuxSyscalls/Types.h"
#include "LinuxSyscalls/x32/IoctlEmulation.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/Utils/InterruptableConditionVariable.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/TypeDefines.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <sys/stat.h>

#include <signal.h>
#include <linux/seccomp.h>

namespace FEX::HLE {
class SignalDelegator;
class SyscallHandler;
struct SeccompFilterInfo;

enum class SignalEvent : uint32_t {
  Nothing, // If the guest uses our signal we need to know it was errant on our end
  Pause,
  Stop,
  Return,
  ReturnRT,
};

struct ThreadStateObject : public FEXCore::Allocator::FEXAllocOperators {
  struct DeferredSignalState {
    siginfo_t Info;
    int Signal;
    uint64_t SigMask;
  };

  FEXCore::Core::InternalThreadState* Thread;

  struct {
    uint32_t parent_tid;
    uint32_t PID;
    std::atomic<uint32_t> TID;
    int32_t* set_child_tid {0};
    int32_t* clear_child_tid {0};
    uint64_t robust_list_head {0};
  } ThreadInfo {};

  struct {
    SignalDelegator* Delegator {};

    void* AltStackPtr {};
    // Set when the thread left the guest (exit) while running on AltStackPtr: the stack could not be released under
    // itself and is released once the thread is back on its own stack (ReleaseDeferredTLSState).
    bool AltStackReleaseDeferred {};
    stack_t GuestAltStack {
      .ss_sp = nullptr,
      .ss_flags = SS_DISABLE, // By default the guest alt stack is disabled
      .ss_size = 0,
    };
    // This is the thread's current signal mask
    FEX::HLE::GuestSAMask CurrentSignalMask {};
    // Cached host kernel signal mask for eliding no-op rt_sigprocmask syscalls
    uint64_t CurrentHostSignalMask {};
    // Pre-trap host kernel signal mask saved across QueueSynchronousTrapSignal until HandleDispatcherGuestSignal consumes it.
    uint64_t TrapSavedHostMask {};
    bool CurrentHostSignalMaskValid {};
    bool PendingSigSuspendRestore {};
    bool HostReturnMaskInvalid {};
    bool HasTrapSavedHostMask {};
    // Deferred signal frame base index whose Top.SigMask must be overridden when DeferGuard exits.
    size_t DeferredHostMaskOverrideBase {std::numeric_limits<size_t>::max()};
    // The mask prior to a suspend
    FEX::HLE::GuestSAMask PreviousSuspendMask {};

    uint64_t PendingSignals {};

    // Queue of thread local signal frames that have been deferred.
    // Async signals aren't guaranteed to be delivered in any particular order, but FEX treats them as FILO.
    std::atomic<FEX::HLE::SignalEvent> DeferredPauseEvent {FEX::HLE::SignalEvent::Nothing};
    fextl::vector<DeferredSignalState> DeferredSignalFrames;
  } SignalInfo {};

  // Seccomp thread specific data.
  uint32_t SeccompMode {SECCOMP_MODE_DISABLED};
  fextl::vector<FEX::HLE::SeccompFilterInfo*> Filters {};

  // Set to the address just past the syscall instruction when a SECCOMP_RET_TRAP has been queued for that syscall,
  // zero otherwise. The next guest signal frame is entered with this address in its ucontext, the way Linux reports a
  // seccomp trap for the instruction following the syscall. It is consumed by HandleDispatcherGuestSignal and
  // deliberately differs from the CpuStateFrame's RIP at trap time (the syscall instruction itself), which is what
  // makes rt_sigreturn take the path that restores the guest handler's registers. See the SECCOMP_RET_TRAP handling
  // in SeccompEmulator for the Linux semantics this reproduces.
  uint64_t SeccompTrapRIP {};

  // Syscall User Dispatch state (prctl(PR_SET_SYSCALL_USER_DISPATCH)). Emulated rather than passed to the host kernel, whose
  // dispatch would apply to FEX's own syscalls. Per thread like Linux: not inherited by clone or fork, gone after execve.
  struct {
    uint64_t Offset;
    uint64_t Length;
    uint64_t Selector;
    bool Enabled;
  } SyscallUserDispatch {};

  // Host stack pointer that guest code currently runs at when it is not the dispatcher's own level: a guest signal handler
  // entered from the C++ half of a syscall runs below that handler's frames. 0 means ReturningStackLocation. Lets rt_sigreturn
  // drop abandoned syscall-handler frames instead of leaking them.
  uint64_t JITStackSP {};

  // Guest frames of the synchronous SIGSYS of trapped syscalls (seccomp or Syscall User Dispatch) whose handler has not
  // done rt_sigreturn yet, newest last. A handler may never return: it can switch to another context instead (Wine and
  // Windows code do this for NtContinue). Linux keeps nothing besides the guest frame, but FEX keeps the frame's host
  // state on the host stack, so delivery uses this to find frames the guest has abandoned and reuse their host stack.
  struct TrapSignalFrame {
    uint64_t GuestFrame;   ///< guest RSP the handler was entered with (the frame lies at and above it)
    uint64_t GuestRSP;     ///< guest RSP of the code that made the trapped syscall
    uint64_t JITStackSP;   ///< JITStackSP of that code (the host stack level it ran at)
    uint64_t ContextBackup; ///< host address of the frame's ContextBackup
  };
  static constexpr size_t MaxTrapSignalFrames = 16;
  TrapSignalFrame TrapSignalFrames[MaxTrapSignalFrames] {};
  size_t TrapSignalFrameCount {};

  // personality emulation.
  uint32_t persona {};

  FEXCore::Core::NonMovableUniquePtr<FEXCore::Threads::Thread> ExecutionThread;

  // Thread signaling information
  std::atomic<SignalEvent> SignalReason {SignalEvent::Nothing};

  // Thread pause handling
  std::atomic_bool ThreadSleeping {false};
  FEXCore::InterruptableConditionVariable ThreadPaused;

  // GDB signal information
  struct GdbInfoStruct {
    int Signal {};
  };
  std::optional<GdbInfoStruct> GdbInfo;

  int StatusCode {};

  struct CallRetStackInfo {
    uint64_t AllocationBase;
    uint64_t AllocationEnd;
    uint64_t DefaultLocation;
  };

  CallRetStackInfo GetCallRetStackInfo() {
    uint64_t Base = reinterpret_cast<uint64_t>(Thread->CallRetStackBase);
    // Leave some room from the base for the default location to allow for underflows without constant exceptions
    return {Base - FEXCore::Utils::FEX_PAGE_SIZE, Base + FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE + FEXCore::Utils::FEX_PAGE_SIZE,
            Base + FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE / 4};
  }

  // GDT and LDT tracking
  FEXCore::Core::CPUState::gdt_segment gdt[32] {};
  size_t ldt_entry_count {};
  FEXCore::Core::CPUState::gdt_segment* ldt_entries {};

  // 32-bit FD cache for DRM handlers.
  fextl::unique_ptr<x32::DRMLRUCacheFDCache> DRMLRUCache {};
};

class ThreadManager final {
public:

  ThreadManager(FEXCore::Context::Context* CTX, FEX::HLE::SignalDelegator* SignalDelegation)
    : CTX {CTX}
    , SignalDelegation {SignalDelegation} {}

  ~ThreadManager();

  class StatAlloc final : public FEX::SHMStats::StatAllocBase {
  public:
    StatAlloc();

    void LockBeforeFork();
    void UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child);

    void CleanupForExit();

    FEXCore::SHMStats::ThreadStats* AllocateSlot(uint32_t TID);
    void DeallocateSlot(FEXCore::SHMStats::ThreadStats* AllocatedSlot);

  private:
    void Initialize();

    uint32_t FrontendAllocateSlots(uint32_t NewSize) override;
    FEX_CONFIG_OPT(ProfileStats, PROFILESTATS);
    FEX_CONFIG_OPT(Is64BitMode, IS64BIT_MODE);

    constexpr static int USER_PERMS = S_IRWXU | S_IRWXG | S_IRWXO;
    FEXCore::ForkableUniqueMutex StatMutex;
  };

  void CleanupForExit() {
    Stat.CleanupForExit();
  }

  /**
   * @brief Sets the calling thread's signal mask to the one provided
   *
   * @param Mask The new 64-bit signal mask to set
   *
   * @return The previous signal mask
   */
  static uint64_t SetSignalMask(uint64_t Mask);
  static void SetThreadName(const char* name);

  ///< Returns the ThreadStateObject from a CpuStateFrame object.
  static inline FEX::HLE::ThreadStateObject* GetStateObjectFromCPUState(FEXCore::Core::CpuStateFrame* Frame) {
    return static_cast<FEX::HLE::ThreadStateObject*>(Frame->Thread->FrontendPtr);
  }

  static inline FEX::HLE::ThreadStateObject* GetStateObjectFromFEXCoreThread(FEXCore::Core::InternalThreadState* Thread) {
    return static_cast<FEX::HLE::ThreadStateObject*>(Thread->FrontendPtr);
  }

  ///< The ThreadStateObject of the calling thread (null before the frontend registers it). Lets code without a
  ///< CpuStateFrame - e.g. the synthesized /proc/<pid>/status - read the calling thread's emulated state.
  static FEX::HLE::ThreadStateObject* GetCurrentThreadObject();
  static void SetCurrentThreadObject(FEX::HLE::ThreadStateObject* Thread);

  FEX_CONFIG_OPT(EnableCPUIDFaulting, ENABLECPUIDFAULTING);

  FEX::HLE::ThreadStateObject* CreateThread(const FEXCore::Core::CPUState* NewThreadState = nullptr, uint64_t ParentTID = 0,
                                            FEX::HLE::ThreadStateObject* InheritThread = nullptr);
  void TrackThread(FEX::HLE::ThreadStateObject* Thread) {
    std::lock_guard lk(ThreadCreationMutex);
    Threads.emplace_back(Thread);
  }

  void DestroyThread(FEX::HLE::ThreadStateObject* Thread, bool NeedsTLSUninstall = false);
  void StopThread(FEX::HLE::ThreadStateObject* Thread);
  void UnpauseThread(FEX::HLE::ThreadStateObject* Thread);

  void Pause();
  void Run();
  void Step();
  void Stop(bool IgnoreCurrentThread = false);

  void WaitForIdle();
  void WaitForIdleWithTimeout();
  void WaitForThreadsToRun();

  void SleepThread(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame);

  void LockBeforeFork();
  void UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child);

  void IncrementIdleRefCount() {
    ++IdleWaitRefCount;
  }

  void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* CallingThread, uint64_t Start, uint64_t Length) {
    InvalidationStats Stats(CallingThread);
    std::lock_guard lk(ThreadCreationMutex);

    // Potential deferred since Thread might not be valid.
    // Thread object isn't valid very early in frontend's initialization.
    // To be more optimal the frontend should provide this code with a valid Thread object earlier.
    auto CodeInvalidationlk = FEXCore::GuardSignalDeferringSectionWithFallback(CTX->GetCodeInvalidationMutex(), CallingThread);
    const auto InvalResult = CTX->InvalidateCodeBuffersCodeRange(Start, Length);
    if (InvalResult.FoundCode) {
      for (auto& Thread : Threads) {
        CTX->InvalidateThreadCachedCodeRange(Thread->Thread, Start, Length, InvalResult);
      }
    } else {
      // No code buffer had translated code in the range, so no thread's lookup cache can refer to it. Do not visit
      // every thread (a process with ~200 threads calls this for every mmap/munmap/mprotect): invalidate the
      // per-thread executable-range caches lazily instead.
      CTX->InvalidateExecutableRangeCaches();
    }
  }

  void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* CallingThread, uint64_t Start, uint64_t Length,
                                FEXCore::Context::CodeRangeInvalidationFn after_callback) {
    InvalidationStats Stats(CallingThread);
    std::lock_guard lk(ThreadCreationMutex);

    // Potential deferred since Thread might not be valid.
    // Thread object isn't valid very early in frontend's initialization.
    // To be more optimal the frontend should provide this code with a valid Thread object earlier.
    auto CodeInvalidationlk = FEXCore::GuardSignalDeferringSectionWithFallback(CTX->GetCodeInvalidationMutex(), CallingThread);
    const auto InvalResult = CTX->InvalidateCodeBuffersCodeRange(Start, Length);
    if (InvalResult.FoundCode) {
      for (auto& Thread : Threads) {
        CTX->InvalidateThreadCachedCodeRange(Thread->Thread, Start, Length, InvalResult);
      }
    } else {
      CTX->InvalidateExecutableRangeCaches();
    }

    // Callback while holding the locks.
    after_callback(Start, Length);
  }

  // Caller must hold ThreadCreationMutex and CTX->GetCodeInvalidationMutex() (unique) across the operation.
  void InvalidateGuestCodeRangeLocked(FEXCore::Core::InternalThreadState* CallingThread, uint64_t Start, uint64_t Length) {
    InvalidationStats Stats(CallingThread);
    const auto InvalResult = CTX->InvalidateCodeBuffersCodeRange(Start, Length);
    if (InvalResult.FoundCode) {
      for (auto& Thread : Threads) {
        CTX->InvalidateThreadCachedCodeRange(Thread->Thread, Start, Length, InvalResult);
      }
    } else {
      CTX->InvalidateExecutableRangeCaches();
    }
  }

  FEXCore::ForkableUniqueMutex& GetThreadCreationMutex() {
    return ThreadCreationMutex;
  }

  const fextl::vector<FEX::HLE::ThreadStateObject*>* GetThreads() const {
    return &Threads;
  }

private:
  // Accounts one code-range invalidation (count and cycles) to the calling thread's live stats.
  struct InvalidationStats {
    explicit InvalidationStats(FEXCore::Core::InternalThreadState* Thread)
      : Thread {Thread}
      , Begin {Thread && Thread->ThreadStats ? FEXCore::SHMStats::GetCycleCounter() : 0} {}
    ~InvalidationStats() {
      if (Thread && Thread->ThreadStats) {
        Thread->ThreadStats->AccumulatedInvalidationCount += 1;
        Thread->ThreadStats->AccumulatedInvalidationTime += FEXCore::SHMStats::GetCycleCounter() - Begin;
      }
    }
    FEXCore::Core::InternalThreadState* Thread;
    uint64_t Begin;
  };

  StatAlloc Stat;
  FEXCore::Context::Context* CTX;
  FEX::HLE::SignalDelegator* SignalDelegation;

  FEXCore::ForkableUniqueMutex ThreadCreationMutex;
  fextl::vector<FEX::HLE::ThreadStateObject*> Threads;

  // Thread idling support.
  bool Running {};
  std::mutex IdleWaitMutex;
  std::condition_variable IdleWaitCV;
  std::atomic<uint32_t> IdleWaitRefCount {};

  void HandleThreadDeletion(FEX::HLE::ThreadStateObject* Thread, bool NeedsTLSUninstall = false);
  void NotifyPause();
  FEX_CONFIG_OPT(ProfileStats, PROFILESTATS);
  FEX_CONFIG_OPT(Is64BitMode, IS64BIT_MODE);
};

} // namespace FEX::HLE
