// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|common
desc: Handles host -> host and host -> guest signal routing, emulates procmask & co
$end_info$
*/

#include "LinuxSyscalls/SignalDelegator.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/PtraceEmu.h"
#include "LinuxSyscalls/SignalTrace.h"

#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/MathUtils.h>
#include <FEXCore/Utils/FPState.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXHeaderUtils/Syscalls.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstring>
#include <functional>
#include <limits>
#include <linux/futex.h>
#include <syscall.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <unistd.h>
#include <utility>

// For older build environments
#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

namespace FEX::HLE {
#ifdef ARCHITECTURE_x86_64
__attribute__((naked)) static void sigrestore() {
  __asm volatile("syscall;" ::"a"(0xF) : "memory");
}
#endif

constexpr static uint32_t X86_MINSIGSTKSZ = 2048;

static FEX::HLE::ThreadStateObject* GetThreadFromAltStack(const stack_t& alt_stack) {
  // The thread object lives just before the alt-stack begin.
  FEX::HLE::ThreadStateObject* ThreadObject {};
  memcpy(&ThreadObject, reinterpret_cast<void*>(reinterpret_cast<uint64_t>(alt_stack.ss_sp) - 8), sizeof(void*));
  return ThreadObject;
}

static void SignalHandlerThunk(int Signal, siginfo_t* Info, void* UContext) {
  ucontext_t* _context = (ucontext_t*)UContext;
  auto ThreadObject = GetThreadFromAltStack(_context->uc_stack);
  FEXCORE_PROFILE_ACCUMULATION(ThreadObject->Thread, AccumulatedSignalTime);
  ThreadObject->SignalInfo.Delegator->HandleSignal(ThreadObject, Signal, Info, UContext);
}

/**
 * @name Signal frame setup
 * @{ */

void SignalDelegator::HandleSignal(FEX::HLE::ThreadStateObject* Thread, int Signal, void* Info, void* UContext) {
  // Let the host take first stab at handling the signal
  if (!Thread) {
    LogMan::Msg::AFmt("Thread {} has received a signal and hasn't registered itself with the delegate! Programming error!",
                      FHU::Syscalls::gettid());
  } else {
    const bool PrevHostReturnMaskInvalid = Thread->SignalInfo.HostReturnMaskInvalid;
    Thread->SignalInfo.HostReturnMaskInvalid = false;

    auto FinishHostHandled = [this, Thread, UContext, PrevHostReturnMaskInvalid]() {
      const bool Invalid = Thread->SignalInfo.HostReturnMaskInvalid;
      Thread->SignalInfo.HostReturnMaskInvalid = PrevHostReturnMaskInvalid;
      uint64_t ReturnHostMask {};
      memcpy(&ReturnHostMask, &static_cast<const ucontext_t*>(UContext)->uc_sigmask, sizeof(uint64_t));
      const uint64_t ExpectedHostMask =
        Thread->SignalInfo.CurrentSignalMask.Val & ~RequiredSignalsMask.load(std::memory_order_relaxed);
      Thread->SignalInfo.CurrentHostSignalMask = ReturnHostMask;
      Thread->SignalInfo.CurrentHostSignalMaskValid = !Invalid && SignalMaskFix() && (ReturnHostMask == ExpectedHostMask);
    };

    SignalHandler& Handler = HostHandlers[Signal];
    for (auto& HandlerFunc : Handler.Handlers) {
      if (HandlerFunc(Thread->Thread, Signal, Info, UContext)) {
        FinishHostHandled();
        // If the host handler handled the fault then we can continue now
        return;
      }
    }

    if (Handler.FrontendHandler && Handler.FrontendHandler(Thread->Thread, Signal, Info, UContext)) {
      FinishHostHandled();
      return;
    }

    Thread->SignalInfo.HostReturnMaskInvalid = PrevHostReturnMaskInvalid;

    // Now let the frontend handle the signal
    // It's clearly a guest signal and this ends up being an OS specific issue
    HandleGuestSignal(Thread, Signal, Info, UContext);
  }
}

void SignalDelegator::RegisterHostSignalHandler(int Signal, HostSignalDelegatorFunction Func, bool Required) {
  SetHostSignalHandler(Signal, std::move(Func));
  FrontendRegisterHostSignalHandler(Signal, Required);
}

void SignalDelegator::SpillSRA(FEXCore::Core::InternalThreadState* Thread, void* ucontext, uint32_t IgnoreMask, bool RestoreRIP,
                               bool NZCVAlreadySpilled) {
#ifdef ARCHITECTURE_arm64
  if (RestoreRIP) {
    Thread->CurrentFrame->State.rip = CTX->RestoreRIPFromHostPC(Thread, ArchHelpers::Context::GetPc(ucontext));
  }

  for (size_t i = 0; i < Config.SRAGPRCount; i++) {
    const uint8_t SRAIdxMap = Config.SRAGPRMapping[i];
    if (IgnoreMask & (1U << SRAIdxMap)) {
      // Skip this one, it's already spilled
      continue;
    }
    Thread->CurrentFrame->State.gregs[i] = ArchHelpers::Context::GetArmReg(ucontext, SRAIdxMap);
  }

  if (SupportsAVX && SupportsSVE256) {
    // TODO: This doesn't save the upper 128-bits of the 256-bit registers.
    // This needs to be implemented still.
    for (size_t i = 0; i < Config.SRAFPRCount; i++) {
      auto FPR = ArchHelpers::Context::GetArmFPR(ucontext, Config.SRAFPRMapping[i]);
      memcpy(&Thread->CurrentFrame->State.xmm.avx.data[i][0], &FPR, sizeof(__uint128_t));
    }
  } else {
    for (size_t i = 0; i < Config.SRAFPRCount; i++) {
      auto FPR = ArchHelpers::Context::GetArmFPR(ucontext, Config.SRAFPRMapping[i]);
      memcpy(&Thread->CurrentFrame->State.xmm.sse.data[i][0], &FPR, sizeof(__uint128_t));
    }
  }

  uint64_t PState = ArchHelpers::Context::GetArmPState(ucontext);
  if (NZCVAlreadySpilled) {
    uint32_t SavedNZCV {};
    memcpy(&SavedNZCV, &Thread->CurrentFrame->State.flags[FEXCore::X86State::RFLAG_NZCV_LOC], sizeof(SavedNZCV));
    PState = (PState & ~0xF0000000ULL) | SavedNZCV;
  }
  uint32_t EFlags = CTX->ReconstructCompactedEFLAGS(Thread, true, ArchHelpers::Context::GetArmGPRs(ucontext), PState);
  CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);
#endif
}

ArchHelpers::Context::ContextBackup* SignalDelegator::StoreThreadState(FEXCore::Core::InternalThreadState* Thread, int Signal, void* ucontext) {
  // We can end up getting a signal at any point in our host state
  // Jump to a handler that saves all state so we can safely return
  uint64_t OldSP = ArchHelpers::Context::GetSp(ucontext);
  uintptr_t NewSP = OldSP;

  size_t StackOffset = sizeof(ArchHelpers::Context::ContextBackup);

  // We need to back up behind the host's red zone
  // We do this on the guest side as well
  // (does nothing on arm hosts)
  NewSP -= ArchHelpers::Context::ContextBackup::RedZoneSize;

  NewSP -= StackOffset;
  NewSP = FEXCore::AlignDown(NewSP, 16);

  auto Context = reinterpret_cast<ArchHelpers::Context::ContextBackup*>(NewSP);
  ArchHelpers::Context::BackupContext(ucontext, Context);

  // Retain the action pointer so we can see it when we return
  Context->Signal = Signal;

  // Save guest state
  // We can't guarantee if registers are in context or host GPRs
  // So we need to save everything
  memcpy(&Context->GuestState, &Thread->CurrentFrame->State, sizeof(FEXCore::Core::CPUState));

  // Set the new SP
  ArchHelpers::Context::SetSp(ucontext, NewSP);

  Context->Flags = 0;
  Context->FPStateLocation = 0;
  Context->UContextLocation = 0;
  Context->SigInfoLocation = 0;
  Context->InSyscallInfo = 0;
  Context->ClearedSyscallInfo = 0;
  Context->GuestSignalMask = 0;
  Context->SeccompTrapRIP = 0;
  Context->SavedJITStackSP = 0;

  // Store fault to top status and then reset it
  Context->FaultToTopAndGeneratedException = Thread->CurrentFrame->SynchronousFaultData.FaultToTopAndGeneratedException;
  Thread->CurrentFrame->SynchronousFaultData.FaultToTopAndGeneratedException = false;

  return Context;
}

static void CheckForPendingSignals(const FEX::HLE::ThreadStateObject* Thread);

void SignalDelegator::RestoreThreadState(FEXCore::Core::InternalThreadState* Thread, void* ucontext, RestoreType Type) {
  uint64_t OldSP {};
  if (Type == RestoreType::TYPE_PAUSE) [[unlikely]] {
    OldSP = ArchHelpers::Context::GetSp(ucontext);
  } else {
    // Some fun introspection here.
    // We store a pointer to our host-stack on the guest stack.
    // We need to inspect the guest state coming in, so we can get our host stack back.
    uint64_t GuestSP = Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP];

    if (Is64BitMode) {
      // Signal frame layout on stack needs to be as follows
      // void* ReturnPointer
      // ucontext_t
      // siginfo_t
      // FP state
      // Host stack location

      GuestSP += sizeof(FEXCore::x86_64::ucontext_t);
      GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86_64::ucontext_t));

      GuestSP += sizeof(siginfo_t);
      GuestSP = FEXCore::AlignUp(GuestSP, alignof(siginfo_t));

      if (SupportsAVX) {
        GuestSP += sizeof(FEXCore::x86_64::xstate);
        GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86_64::xstate));
      } else {
        GuestSP += sizeof(FEXCore::x86_64::_libc_fpstate);
        GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86_64::_libc_fpstate));
      }
    } else {
      if (Type == RestoreType::TYPE_NONREALTIME) {
        // Signal frame layout on stack needs to be as follows
        // SigFrame_i32
        // FPState
        // Host stack location

        // Remove the 4-byte pretcode /AND/ a legacy argument that is ignored.
        GuestSP += sizeof(SigFrame_i32) - 8;
        GuestSP = FEXCore::AlignUp(GuestSP, alignof(SigFrame_i32));

        if (SupportsAVX) {
          GuestSP += sizeof(FEXCore::x86::xstate);
          GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86::xstate));
        } else {
          GuestSP += sizeof(FEXCore::x86::_libc_fpstate);
          GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86::_libc_fpstate));
        }
      } else {
        // Signal frame layout on stack needs to be as follows
        // RTSigFrame_i32
        // FPState
        // Host stack location

        // Remove the 4-byte pretcode.
        GuestSP += sizeof(RTSigFrame_i32) - 4;
        GuestSP = FEXCore::AlignUp(GuestSP, alignof(RTSigFrame_i32));

        if (SupportsAVX) {
          GuestSP += sizeof(FEXCore::x86::xstate);
          GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86::xstate));
        } else {
          GuestSP += sizeof(FEXCore::x86::_libc_fpstate);
          GuestSP = FEXCore::AlignUp(GuestSP, alignof(FEXCore::x86::_libc_fpstate));
        }
      }
    }

    OldSP = *reinterpret_cast<uint64_t*>(GuestSP);
  }

  uintptr_t NewSP = OldSP;
  auto Context = reinterpret_cast<ArchHelpers::Context::ContextBackup*>(NewSP);

  if (Type != RestoreType::TYPE_PAUSE) {
    // A trap frame that returns is no longer outstanding, nor is any newer one (those were abandoned).
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
    for (size_t i = ThreadObject->TrapSignalFrameCount; i > 0; --i) {
      if (ThreadObject->TrapSignalFrames[i - 1].ContextBackup == NewSP) {
        ThreadObject->TrapSignalFrameCount = i - 1;
        break;
      }
    }
  }

  // Restore host state
  ArchHelpers::Context::RestoreContext(ucontext, Context);
  // Put back the InSyscallInfo of the interrupted code. The current value belongs to the rt_sigreturn syscall op, whose
  // epilogue that clears it never runs: execution resumes at the interrupted host PC instead. Left in place, the next
  // signal in JIT code would skip spilling the live static registers (RSP included) and build its frame from stale state.
  // A guest that changed the RIP goes back to the dispatcher instead; RestoreFrame_* then overrides this.
  Thread->CurrentFrame->InSyscallInfo = (Context->Flags & ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_SYSCALLINFO_CLEARED) ?
                                          Context->ClearedSyscallInfo :
                                          Context->InSyscallInfo;

  {
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
    SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::SigReturn, 0, Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP],
                  Context->GuestSignalMask);
    if (Type != RestoreType::TYPE_PAUSE && SignalMaskFix()) {
      // The guest handler is done: the guest-visible mask goes back to what the handler left in the frame's uc_sigmask,
      // which is what Linux installs (signal_64.c rt_sigreturn reads frame->uc.uc_sigmask and calls set_current_blocked
      // before restoring the context). For an untouched frame that is the interrupted mask sigmask_to_save() wrote on
      // delivery, i.e. Context->GuestSignalMask; a handler that saved or rewrote uc_sigmask gets its value honoured.
      // The ia32 frames use a different layout, so only the 64-bit path takes the field; anything that became unmasked
      // and was only recorded as pending is raised again either way.
      uint64_t NewGuestMask = Context->GuestSignalMask;
      if (Is64BitMode && Context->UContextLocation) {
        auto* GuestUContext = reinterpret_cast<FEXCore::x86_64::ucontext_t*>(Context->UContextLocation);
        // set_current_blocked() drops SIGKILL and SIGSTOP from whatever the frame holds: they can never be blocked.
        NewGuestMask = GuestUContext->uc_sigmask.val[0] & ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
      }
      ThreadObject->SignalInfo.CurrentSignalMask.Val = NewGuestMask;
      const uint64_t RequiredMask = RequiredSignalsMask.load(std::memory_order_relaxed);
      const uint64_t ExpectedHostMask = NewGuestMask & ~RequiredMask;
      if (NewGuestMask != Context->GuestSignalMask) {
        memcpy(&ArchHelpers::Context::GetUContext(ucontext)->uc_sigmask, &ExpectedHostMask, sizeof(uint64_t));
        for (auto& Deferred : ThreadObject->SignalInfo.DeferredSignalFrames) {
          Deferred.SigMask = ExpectedHostMask;
        }
      } else {
        // Handler did not edit uc_sigmask: preserve Context->sa_mask (e.g. if an async signal interrupted a host handler).
        const uint64_t RestoredHostMask = Context->sa_mask & ~RequiredMask;
        if (RestoredHostMask != Context->sa_mask) {
          memcpy(&ArchHelpers::Context::GetUContext(ucontext)->uc_sigmask, &RestoredHostMask, sizeof(uint64_t));
        }
      }
      // Keep the cached host mask invalidated while CheckForPendingSignals and RestoreFrame_* run;
      // HandleSignal::FinishHostHandled() finalizes it directly from UContext->uc_sigmask right before rt_sigreturn.
      ThreadObject->SignalInfo.CurrentHostSignalMaskValid = false;
      CheckForPendingSignals(ThreadObject);
    } else {
      ThreadObject->SignalInfo.CurrentHostSignalMask = Context->sa_mask;
      ThreadObject->SignalInfo.CurrentHostSignalMaskValid = false;
      ThreadObject->SignalInfo.HostReturnMaskInvalid = true;
    }
  }

  FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->JITStackSP = Context->SavedJITStackSP;

  // Reset the guest state
  memcpy(&Thread->CurrentFrame->State, &Context->GuestState, sizeof(FEXCore::Core::CPUState));

  if (Type == RestoreType::TYPE_PAUSE &&
      (Context->Flags & ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_EXIT)) {
    // Pause was taken in a live-SRA dispatch exit / lookup loop where TMP1/TMP2/TMP4 may hold a
    // pre-pause HostPtr invalidated while paused. Re-enter via AbsoluteLoopTopAddressFillSRA.
    ArchHelpers::Context::SetPc(ucontext, Config.AbsoluteLoopTopAddressFillSRA);
    ArchHelpers::Context::SetFillSRASingleInst(
      ucontext, (Context->Flags & ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_SINGLE_INST) != 0);
    ArchHelpers::Context::SetState(ucontext, reinterpret_cast<uint64_t>(Thread->CurrentFrame));
  }

  if (Context->UContextLocation) {
    auto Frame = Thread->CurrentFrame;

    if (Context->Flags & ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_INJIT) {
      // XXX: Unsupported since it needs state reconstruction
      // If we are in the JIT then SRA might need to be restored to values from the context
      // We can't currently support this since it might result in tearing without real state reconstruction
    }

    if (Is64BitMode) {
      RestoreFrame_x64(Thread, Context, Frame, ucontext);
    } else {
      if (Type == RestoreType::TYPE_NONREALTIME) {
        RestoreFrame_ia32(Thread, Context, Frame, ucontext);
      } else {
        RestoreRTFrame_ia32(Thread, Context, Frame, ucontext);
      }
    }
  }
}

bool SignalDelegator::HandleDispatcherGuestSignal(FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext,
                                                  GuestSigAction* GuestAction, stack_t* GuestStack) {
  auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);

  // The synchronous SIGSYS of a trapped syscall is raised from the C++ half of the syscall handler. Those frames are never
  // resumed: rt_sigreturn of a trap frame always goes back to the dispatcher at the stack level the guest code ran at
  // (RestoreFrame_*). So the frame is built at that level rather than below them, and when the guest has left the handler of
  // an earlier trap without rt_sigreturn (its stack pointer is back above that handler's frame and at or above where that
  // trap was taken, e.g. a handler that switches context like NtContinue), that frame's host stack is reused too. Without
  // this every such trap leaks a few KiB of host stack, until the thread runs out of memory.
  const int SigSysCode = Signal == SIGSYS ? static_cast<siginfo_t*>(info)->si_code : 0;
  const bool IsTrapSignal = (SigSysCode == 1 /* SYS_SECCOMP */ || SigSysCode == 2 /* SYS_USER_DISPATCH */) && ThreadObject->SeccompTrapRIP &&
                            !CTX->IsAddressInCodeBuffer(Thread, ArchHelpers::Context::GetPc(ucontext));
  if (IsTrapSignal) {
    const uint64_t GuestRSP = Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP];
    while (ThreadObject->TrapSignalFrameCount) {
      const auto& Abandoned = ThreadObject->TrapSignalFrames[ThreadObject->TrapSignalFrameCount - 1];
      if (GuestRSP <= Abandoned.GuestFrame || GuestRSP < Abandoned.GuestRSP) {
        break;
      }
      ThreadObject->JITStackSP = Abandoned.JITStackSP;
      --ThreadObject->TrapSignalFrameCount;
      --Thread->CurrentFrame->SignalHandlerRefCounter;
    }
    const uint64_t Level = ThreadObject->JITStackSP ? ThreadObject->JITStackSP : Thread->CurrentFrame->ReturningStackLocation;
    const uint64_t CurSP = ArchHelpers::Context::GetSp(ucontext);
    const uint64_t AltBase = reinterpret_cast<uint64_t>(ThreadObject->SignalInfo.AltStackPtr);
    const bool OnAltStack = AltBase != 0 && CurSP >= AltBase && CurSP < AltBase + static_cast<uint64_t>(SIGSTKSZ) * 16;
    if (OnAltStack || Level > CurSP) {
      ArchHelpers::Context::SetSp(ucontext, Level);
    }
  }

  const uint64_t EntryPC = ArchHelpers::Context::GetPc(ucontext);
  const bool FromFastLookupExit = IsAddressInFastLookupExit(EntryPC) || IsAddressInLiveDispatcherLoop(EntryPC);
  const bool FromSyscallTrampoline = IsAddressInSyscallTrampoline(EntryPC);
  const bool FromDispatchEntry = IsAddressInFillSRADispatchEntry(EntryPC);
  const bool FromSingleStepDispatch =
    IsAddressInCompileSingleStepExit(EntryPC) || (FromDispatchEntry && ArchHelpers::Context::GetArmReg(ucontext, 1) != 0);
  if (FromFastLookupExit) {
    // Faulted or trapped in Dispatcher's fast L3 lookup exit ([l_Done, br) or l_Miss trailing b(&l_Done)).
    // Async signals before the DeferredSignalRefCount store remain deferred; deferred delivery on the fault check
    // and synchronous faults/traps here have live SRA registers and State.rip already holds the target guest RIP.
    SpillSRA(Thread, ucontext, 0, /*RestoreRIP=*/false);
  } else if (FromSyscallTrampoline) {
    // Interrupted inside the Dispatcher syscall trampoline before all SRA registers were spilled (or inside
    // fast-path svc #0 with InSyscallInfo == 0x0130). Spill remaining live SRA registers and preserve State.rip.
    SpillSRA(Thread, ucontext, Thread->CurrentFrame->InSyscallInfo & 0xFFFF, /*RestoreRIP=*/false,
             IsAddressInFastSyscallNZCVSpilled(EntryPC));
#ifdef ARCHITECTURE_arm64
    Thread->CurrentFrame->State.callret_sp = ArchHelpers::Context::GetArmReg(ucontext, 25);
#endif
  }

  auto ContextBackup = StoreThreadState(Thread, Signal, ucontext);
  if (FromFastLookupExit || FromDispatchEntry) {
    ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_EXIT;
  }
  if (FromSingleStepDispatch) {
    ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_SINGLE_INST;
  }
  if (IsAddressInDispatcher(EntryPC)) {
    ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_IN_DISPATCHER;
  }
  if (IsTrapSignal && ThreadObject->SignalInfo.HasTrapSavedHostMask) {
    ContextBackup->sa_mask = ThreadObject->SignalInfo.TrapSavedHostMask;
    ThreadObject->SignalInfo.HasTrapSavedHostMask = false;
  }
  // Remember the guest-visible mask of the interrupted code: rt_sigreturn puts it back (SignalMaskFix).
  // Matches Linux sigmask_to_save(): if waking from rt_sigsuspend, consume TIF_RESTORE_SIGMASK so the frame
  // saves the pre-suspend mask and handler uc_sigmask edits survive rt_sigsuspend return.
  if (ThreadObject->SignalInfo.PendingSigSuspendRestore) {
    ContextBackup->GuestSignalMask = ThreadObject->SignalInfo.PreviousSuspendMask.Val;
    ContextBackup->sa_mask =
      ThreadObject->SignalInfo.PreviousSuspendMask.Val & ~RequiredSignalsMask.load(std::memory_order_relaxed);
    ThreadObject->SignalInfo.PendingSigSuspendRestore = false;
  } else {
    ContextBackup->GuestSignalMask = ThreadObject->SignalInfo.CurrentSignalMask.Val;
  }

  // A SECCOMP_RET_TRAP SIGSYS reports the instruction *after* the trapped syscall, so present the handler with that
  // address in its ucontext (Linux does the same). The frame's RIP, and therefore OriginalRIP, is still the `syscall`
  // itself. rt_sigreturn of a frame with SeccompTrapRIP set always takes the path that restores the handler's registers
  // and resumes at the ucontext RIP (RestoreFrame_*), never the one that resets to the interrupted state, which would
  // re-enter the abandoned syscall handler: also when the handler moves rip back onto the `syscall` to retry it (Wine's
  // native-syscall path for EAC). See SeccompEmulator for the kernel semantics.
  // Only the trap's own SIGSYS (seccomp or Syscall User Dispatch) takes it: an asynchronous signal that arrives
  // between the filter deciding to trap and the SIGSYS being delivered must see the interrupted state (RIP at the
  // `syscall`), otherwise its handler returns past the syscall and the trap is skipped without its SIGSYS ever
  // reaching the guest.
  if (SigSysCode == 1 /* SYS_SECCOMP */ || SigSysCode == 2 /* SYS_USER_DISPATCH */) {
    ContextBackup->SeccompTrapRIP = ThreadObject->SeccompTrapRIP;
    ThreadObject->SeccompTrapRIP = 0;
  }
  ContextBackup->SavedJITStackSP = ThreadObject->JITStackSP;

  auto Frame = Thread->CurrentFrame;

  // Ref count our faults
  // We use this to track if it is safe to clear cache
  ++Thread->CurrentFrame->SignalHandlerRefCounter;

  uint64_t OldPC = ArchHelpers::Context::GetPc(ucontext);
  // A block raising a guest SIGILL/SIGTRAP/SIGSEGV branches to a dispatcher stub that spills the static registers and then traps.
  // Until that spill ends the frame holds the registers of the last spill (an earlier signal's return, say) and the live ones are
  // still in the host registers, as in JIT code: take them from there. The block has stored the RIP already.
  const bool InGuestSignalSpill = std::ranges::any_of(
    Config.GuestSignalSpillRanges, [OldPC](const auto& Range) { return OldPC >= Range[0] && OldPC < Range[1]; });
  const bool WasInJIT = InGuestSignalSpill || CTX->IsAddressInCodeBuffer(Thread, OldPC);

  // Spill the SRA regardless of signal handler type
  // We are going to be returning to the top of the dispatcher which will fill again
  // Otherwise we might load garbage
  if (WasInJIT) {
    uint32_t IgnoreMask {};
#ifdef ARCHITECTURE_arm64
    if (Frame->InSyscallInfo != 0) {
      // We are in a syscall, this means we are in a weird register state
      // We need to spill SRA but only some of it, since some values have already been spilled
      // Lower 16 bits tells us which registers are already spilled to the context
      // So we ignore spilling those ones
      IgnoreMask = Frame->InSyscallInfo & 0xFFFF;
    } else {
      // We must spill everything
      IgnoreMask = 0;
    }
#endif

    // We are in jit, SRA must be spilled
    SpillSRA(Thread, ucontext, IgnoreMask, /*RestoreRIP=*/!InGuestSignalSpill);

    ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_INJIT;

    // We are leaving the syscall information behind. Make sure to store the previous state.
    ContextBackup->InSyscallInfo = Thread->CurrentFrame->InSyscallInfo;
    Thread->CurrentFrame->InSyscallInfo = 0;
  } else {
    // The guest handler runs below the interrupted C++ frames; that is the stack level the guest runs at until it returns.
    ThreadObject->JITStackSP = ArchHelpers::Context::GetSp(ucontext);

    // Interrupted outside of JIT code, typically in the C++ half of a syscall handler, where InSyscallInfo still says that all
    // registers are spilled. The guest handler is going to run JIT code with live registers, so it must not inherit that: an SMC
    // fault or a nested signal before the handler's own first syscall would skip spilling every register (the spill mask is
    // InSyscallInfo & 0xFFFF) and the redispatch would reload stale values from the frame. rt_sigreturn puts it back, because the
    // interrupted syscall handler continues and a signal can still arrive while the syscall op refills the registers.
    if (Thread->CurrentFrame->InSyscallInfo != 0) {
      ContextBackup->ClearedSyscallInfo = Thread->CurrentFrame->InSyscallInfo;
      ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_SYSCALLINFO_CLEARED;
      Thread->CurrentFrame->InSyscallInfo = 0;
    }

    if (!IsAddressInDispatcher(OldPC)) {
      // This is likely to cause issues but in some cases it isn't fatal
      // This can also happen if we have put a signal on hold, then we just reenabled the signal
      // So we are in the syscall handler
      // Only throw a log message in this case
      if constexpr (false) {
        // XXX: Messages in the signal handler can cause us to crash
        LogMan::Msg::EFmt("Signals in dispatcher have unsynchronized context");
      }
    }
  }

  uint64_t OldGuestSP = Frame->State.gregs[FEXCore::X86State::REG_RSP];
  uint64_t NewGuestSP = OldGuestSP;

  // altstack is only used if the signal handler was setup with SA_ONSTACK
  if (GuestAction->sa_flags & SA_ONSTACK) {
    // Additionally the altstack is only used if the enabled (SS_DISABLE flag is not set)
    if (!(GuestStack->ss_flags & SS_DISABLE)) {
      // If our guest is already inside of the alternative stack
      // Then that means we are hitting recursive signals and we need to walk back the stack correctly
      uint64_t AltStackBase = reinterpret_cast<uint64_t>(GuestStack->ss_sp);
      uint64_t AltStackEnd = AltStackBase + GuestStack->ss_size;
      if (OldGuestSP >= AltStackBase && OldGuestSP <= AltStackEnd) {
        // We are already in the alt stack, the rest of the code will handle adjusting this
      } else {
        NewGuestSP = AltStackEnd;
      }
    }
  }

  // siginfo_t
  siginfo_t* HostSigInfo = reinterpret_cast<siginfo_t*>(info);

  ContextBackup->OriginalRIP = Thread->CurrentFrame->State.rip;
  uint32_t eflags = CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);

  if (Is64BitMode) {
    NewGuestSP = SetupFrame_x64(Thread, ContextBackup, Frame, Signal, HostSigInfo, ucontext, GuestAction, GuestStack, NewGuestSP, eflags);
    if (IsTrapSignal && ThreadObject->TrapSignalFrameCount < ThreadObject->MaxTrapSignalFrames) {
      ThreadObject->TrapSignalFrames[ThreadObject->TrapSignalFrameCount++] = {
        .GuestFrame = NewGuestSP,
        .GuestRSP = OldGuestSP,
        .JITStackSP = ContextBackup->SavedJITStackSP,
        .ContextBackup = reinterpret_cast<uint64_t>(ContextBackup),
      };
    }
  } else {
    const bool SigInfoFrame = (GuestAction->sa_flags & SA_SIGINFO) == SA_SIGINFO;
    if (SigInfoFrame) {
      NewGuestSP = SetupRTFrame_ia32(Thread, ContextBackup, Frame, Signal, HostSigInfo, ucontext, GuestAction, GuestStack, NewGuestSP, eflags);
    } else {
      NewGuestSP = SetupFrame_ia32(Thread, ContextBackup, Frame, Signal, HostSigInfo, ucontext, GuestAction, GuestStack, NewGuestSP, eflags);
    }
  }

  Frame->State.rip = reinterpret_cast<uint64_t>(GuestAction->sigaction_handler.sigaction);
  Frame->State.gregs[FEXCore::X86State::REG_RSP] = NewGuestSP;

  // Linux clears DF, RF, and TF flags on signal.
  Frame->State.flags[FEXCore::X86State::RFLAG_DF_RAW_LOC] = 1;
  Frame->State.flags[FEXCore::X86State::RFLAG_RF_LOC] = 0;
  Frame->State.flags[FEXCore::X86State::RFLAG_TF_RAW_LOC] = 0;

  // Linux resets the CS and SS registers on signal handler.
  // This way signal handlers always go back to their original operating mode.
  // Doesn't matter for 32-bit processes as they can only be 32-bit, but does
  // matter for 64-bit processes as they could have potentially installed a 32-bit code segment.
  Frame->State.cs_idx = Is64BitMode ? FEXCore::Core::CPUState::DEFAULT_USER_CS_SEL : FEXCore::Core::CPUState::DEFAULT_USER32_CS_SEL;
  Frame->State.ss_idx = FEXCore::Core::CPUState::DEFAULT_USER_DS_SEL;
  Frame->State.cs_cached = Frame->State.CalculateGDTBase(*Frame->State.GetSegmentFromIndex(Frame->State, Frame->State.cs_idx));
  Frame->State.ss_cached = Frame->State.CalculateGDTBase(*Frame->State.GetSegmentFromIndex(Frame->State, Frame->State.ss_idx));
  if (!Is64BitMode) {
    // The handler of a 32-bit process also starts with the flat segment in DS and ES. FS and GS stay as they are.
    Frame->State.ds_idx = Frame->State.es_idx = Frame->State.ss_idx;
    Frame->State.ds_cached = Frame->State.es_cached = Frame->State.ss_cached;
  }

  // The guest starts its signal frame with a zero initialized FPU
  // Set that up now. Little bit costly but it's a requirement
  // This state will be restored on rt_sigreturn
  memset(Frame->State.xmm.avx.data, 0, sizeof(Frame->State.xmm));
  memset(Frame->State.mm, 0, sizeof(Frame->State.mm));
  Frame->State.FCW = 0x37F;
  Frame->State.AbridgedFTW = 0;

  // Set the new PC
  ArchHelpers::Context::SetPc(ucontext, Config.AbsoluteLoopTopAddressFillSRA);
  ArchHelpers::Context::SetFillSRASingleInst(ucontext, false);
  // Set our state register to point to our guest thread data
  ArchHelpers::Context::SetState(ucontext, reinterpret_cast<uint64_t>(Frame));

  if (GuestAction->sa_flags & SA_RESETHAND) {

    {
      // If SA_RESETHAND is set, then the signal handler is immediately reset to SIG_DFL.
      std::lock_guard lk(GuestDelegatorMutex);
      GuestAction->sigaction_handler.handler = SIG_DFL;
      if (Signal >= 1 && Signal <= static_cast<int>(MAX_SIGNALS)) {
        GuestIgnoredMask.fetch_and(~(1ULL << (Signal - 1)), std::memory_order_release);
      }
    }

    // If this signal is not required by FEX then we can fully uninstall the host handler as well.
    if (HostHandlers[Signal].Required.load(std::memory_order_relaxed) != true) {
      UninstallHostHandler(Signal);
    }
  }

  return true;
}

bool SignalDelegator::HandleSIGILL(FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) {
  if (ArchHelpers::Context::GetPc(ucontext) == Config.SignalHandlerReturnAddress ||
      ArchHelpers::Context::GetPc(ucontext) == Config.SignalHandlerReturnAddressRT) {
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
    RestoreThreadState(Thread, ucontext,
                       ArchHelpers::Context::GetPc(ucontext) == Config.SignalHandlerReturnAddressRT ? RestoreType::TYPE_REALTIME :
                                                                                                      RestoreType::TYPE_NONREALTIME);

    // Ref count our faults
    // We use this to track if it is safe to clear cache
    --Thread->CurrentFrame->SignalHandlerRefCounter;

    if (!ThreadObject->SignalInfo.DeferredSignalFrames.empty() ||
        ThreadObject->SignalInfo.DeferredPauseEvent.load(std::memory_order_relaxed) != SignalEvent::Nothing) {
      // If we have more deferred frames or a deferred pause to process then mprotect back to PROT_NONE.
      mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);
    }
    return true;
  }

  if (ArchHelpers::Context::GetPc(ucontext) == Config.PauseReturnInstruction) {
    auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
    RestoreThreadState(Thread, ucontext, RestoreType::TYPE_PAUSE);

    // Ref count our faults
    // We use this to track if it is safe to clear cache
    --Thread->CurrentFrame->SignalHandlerRefCounter;

    if (!ThreadObject->SignalInfo.DeferredSignalFrames.empty() ||
        ThreadObject->SignalInfo.DeferredPauseEvent.load(std::memory_order_relaxed) != SignalEvent::Nothing) {
      mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);
    }
    return true;
  }

  return false;
}

bool SignalDelegator::HandleSignalPause(FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) {
  auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
  const SignalEvent SignalReason = ThreadObject->SignalReason.exchange(SignalEvent::Nothing, std::memory_order_acq_rel);
  return HandleSignalPauseEvent(Thread, Signal, info, ucontext, SignalReason);
}

bool SignalDelegator::HandleSignalPauseEvent(FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext,
                                             SignalEvent SignalReason) {
  auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
  auto Frame = Thread->CurrentFrame;

  if (SignalReason == SignalEvent::Pause || SignalReason == SignalEvent::Stop) {
    if (Frame->State.DeferredSignalRefCount.Load() != 0) {
      // Thread is inside a deferred-signal C++/lookup section (including FastLookupMissBranchAddress
      // or EmitSignalGuardExit before the InterruptFaultPage write): defer the pause/stop to the fault
      // check on exit so we never clobber locks or half-spilled SRA state.
      if (SignalReason == SignalEvent::Stop) {
        ThreadObject->SignalInfo.DeferredPauseEvent.store(SignalEvent::Stop, std::memory_order_release);
      } else {
        SignalEvent Expected = ThreadObject->SignalInfo.DeferredPauseEvent.load(std::memory_order_relaxed);
        while (Expected != SignalEvent::Stop &&
               !ThreadObject->SignalInfo.DeferredPauseEvent.compare_exchange_weak(
                 Expected, SignalReason, std::memory_order_release, std::memory_order_relaxed)) {
        }
      }
      mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);
      return true;
    }

    const uint64_t OldPC = ArchHelpers::Context::GetPc(ucontext);
    const bool InJIT = CTX->IsAddressInCodeBuffer(Thread, OldPC);
    const bool InLiveDispatch = IsAddressInFastLookupExit(OldPC) || IsAddressInLiveDispatcherLoop(OldPC);
    const bool InSyscallTrampoline = IsAddressInSyscallTrampoline(OldPC);
    const bool FromDispatchEntry = IsAddressInFillSRADispatchEntry(OldPC);
    const bool FromSingleStepDispatch =
      IsAddressInCompileSingleStepExit(OldPC) || (FromDispatchEntry && ArchHelpers::Context::GetArmReg(ucontext, 1) != 0);
    const bool InF64Helper = IsAddressInDispatcherF64Helpers(OldPC);
    const bool NeedSpillSRA = InJIT || InLiveDispatch || InF64Helper;

    if (SignalReason == SignalEvent::Pause) {
      if (InLiveDispatch || InSyscallTrampoline) {
        // Spill live SRA into Frame->State before StoreThreadState captures GuestState, preserving
        // Frame->State.rip and any registers already spilled per InSyscallInfo (e.g. 0x0130).
        SpillSRA(Thread, ucontext, InSyscallTrampoline ? (Frame->InSyscallInfo & 0xFFFF) : 0, /*RestoreRIP=*/false,
                 IsAddressInFastSyscallNZCVSpilled(OldPC));
#ifdef ARCHITECTURE_arm64
        Frame->State.callret_sp = ArchHelpers::Context::GetArmReg(ucontext, 25);
#endif
      }
      auto* ContextBackup = StoreThreadState(Thread, Signal, ucontext);
      if (InLiveDispatch) {
        ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_EXIT;
      }
      if (InSyscallTrampoline && Frame->InSyscallInfo != 0) {
        ContextBackup->InSyscallInfo = Frame->InSyscallInfo;
      }
      if (FromSingleStepDispatch) {
        ContextBackup->Flags |= ArchHelpers::Context::ContextFlags::CONTEXT_FLAG_DISPATCH_SINGLE_INST;
      }
#ifdef ARCHITECTURE_arm64
      if (!NeedSpillSRA && InSyscallTrampoline) {
        // Skipping ThreadPauseHandlerAddressSpillSRA skips SpillStaticRegs; clear AFP bits after StoreThreadState.
        ArchHelpers::Context::ClearArmFPCR_AFP(ucontext);
      }
#endif
      ArchHelpers::Context::SetPc(ucontext,
                                  NeedSpillSRA ? Config.ThreadPauseHandlerAddressSpillSRA : Config.ThreadPauseHandlerAddress);
      ArchHelpers::Context::SetState(ucontext, reinterpret_cast<uint64_t>(Frame));
      ++Thread->CurrentFrame->SignalHandlerRefCounter;
      return true;
    }

    // SignalEvent::Stop: spill remaining live SRA (if in trampoline) and clear AFP before jumping to stop handler.
    if (InLiveDispatch || InSyscallTrampoline) {
      SpillSRA(Thread, ucontext, InSyscallTrampoline ? (Frame->InSyscallInfo & 0xFFFF) : 0, /*RestoreRIP=*/false,
               IsAddressInFastSyscallNZCVSpilled(OldPC));
#ifdef ARCHITECTURE_arm64
      Frame->State.callret_sp = ArchHelpers::Context::GetArmReg(ucontext, 25);
#endif
    }
#ifdef ARCHITECTURE_arm64
    if (!NeedSpillSRA && InSyscallTrampoline) {
      ArchHelpers::Context::ClearArmFPCR_AFP(ucontext);
    }
#endif
    ArchHelpers::Context::SetSp(ucontext, Frame->ReturningStackLocation);
    Thread->CurrentFrame->SignalHandlerRefCounter = 0;
    ArchHelpers::Context::SetState(ucontext, reinterpret_cast<uint64_t>(Frame));
    ArchHelpers::Context::SetPc(ucontext, NeedSpillSRA ? Config.ThreadStopHandlerAddressSpillSRA : Config.ThreadStopHandlerAddress);
    if (ThreadObject->ThreadSleeping) {
      FEX::HLE::_SyscallHandler->TM.IncrementIdleRefCount();
    }
    return true;
  }

  if (SignalReason == SignalEvent::Return || SignalReason == SignalEvent::ReturnRT) {
    RestoreThreadState(Thread, ucontext, SignalReason == SignalEvent::ReturnRT ? RestoreType::TYPE_REALTIME : RestoreType::TYPE_NONREALTIME);

    // Ref count our faults
    // We use this to track if it is safe to clear cache
    --Thread->CurrentFrame->SignalHandlerRefCounter;

    if (!ThreadObject->SignalInfo.DeferredSignalFrames.empty() ||
        ThreadObject->SignalInfo.DeferredPauseEvent.load(std::memory_order_relaxed) != SignalEvent::Nothing) {
      mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);
    }
    return true;
  }
  return false;
}

void SignalDelegator::SignalThread(FEXCore::Core::InternalThreadState* Thread, SignalEvent Event) {
  auto ThreadObject = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread);
  if (Event == SignalEvent::Stop) {
    ThreadObject->SignalReason.store(SignalEvent::Stop, std::memory_order_release);
  } else {
    SignalEvent Expected = ThreadObject->SignalReason.load(std::memory_order_relaxed);
    while (Expected != SignalEvent::Stop &&
           !ThreadObject->SignalReason.compare_exchange_weak(
             Expected, Event, std::memory_order_release, std::memory_order_relaxed)) {
    }
  }
  FHU::Syscalls::tgkill(ThreadObject->ThreadInfo.PID, ThreadObject->ThreadInfo.TID, SignalDelegator::SIGNAL_FOR_PAUSE);
}

/**  @} */

static bool IsAsyncSignal(const siginfo_t* Info, int Signal) {
  if (Info->si_code <= SI_USER) {
    // If the signal is not from the kernel then it is always async.
    // This is because synchronous signals can be sent through tgkill,sigqueue and other methods.
    // SI_USER == 0 and all negative si_code values come from the user.
    return true;
  } else {
    // If the signal is from the kernel then it is async only if it isn't an explicit synchronous signal.
    switch (Signal) {
    // These are all synchronous signals.
    case SIGBUS:
    case SIGFPE:
    case SIGILL:
    case SIGSEGV:
    case SIGTRAP: return false;
    default: break;
    }
  }

  // Everything else is async and can be deferred.
  return true;
}

uint64_t SignalDelegator::GetNewSigMask(int Signal) const {
  const SignalHandler& Handler = HostHandlers[Signal];
  // Set up a new mask based on this signals signal mask
  uint64_t NewMask = Handler.GuestAction.sa_mask.Val;

  // If NODEFER then the new signal mask includes this signal
  if (!(Handler.GuestAction.sa_flags & SA_NODEFER)) {
    NewMask |= (1ULL << (Signal - 1));
  }

  // Stop masking our required signals or unmaskable signals (SIGKILL/SIGSTOP)
  NewMask &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) | RequiredSignalsMask.load(std::memory_order_relaxed));

  return NewMask;
}

bool SignalDelegator::HandleFrontendSIGSEGV(FEXCore::Core::InternalThreadState* Thread, int Signal, void* Info, void* UContext) {
  auto SigInfo = *static_cast<siginfo_t*>(Info);

  if (FaultSafeUserMemAccess::TryHandleSafeFault(Signal, SigInfo, UContext)) {
    // A syscall handler touched a bad application pointer through a fault-safe accessor: it returns EFAULT.
    return true;
  }

#ifdef ARCHITECTURE_arm64
  if (Signal == SIGSEGV && SigInfo.si_code == SEGV_ACCERR && Thread->JITGuardPage &&
      SigInfo.si_addr >= reinterpret_cast<void*>(Thread->JITGuardPage) &&
      SigInfo.si_addr < reinterpret_cast<void*>(Thread->JITGuardPage + FEXCore::Utils::FEX_PAGE_SIZE)) {
    FEXCore::UncheckedLongJump::ManuallyLoadJumpBuf(Thread->RestartJump, Thread->JITGuardOverflowArgument,
                                                    ArchHelpers::Context::GetArmGPRs(UContext), ArchHelpers::Context::GetArmFPRs(UContext),
                                                    ArchHelpers::Context::GetArmPc(UContext));
    return true;
  }
#endif

  // If this fault is in the main thread stack guard region, we should try to grow the main thread stack.
  if (SigInfo.si_code == SEGV_ACCERR && FEXCore::Allocator::TryGrowMainThreadStack(reinterpret_cast<uintptr_t>(SigInfo.si_addr))) {
    return true;
  }

  return false;
}

void SignalDelegator::HandleGuestSignal(FEX::HLE::ThreadStateObject* ThreadObject, int Signal, void* Info, void* UContext) {
  auto Thread = ThreadObject->Thread;
  ucontext_t* _context = (ucontext_t*)UContext;

  if (PtraceEmu::TryGuestSignalStop(Thread->CurrentFrame, Signal)) {
    // A ptrace tracer was shown this guest int3/fault as a signal-delivery stop and suppressed it: resume the guest
    // at the (possibly rewritten) register state instead of delivering the signal.
    if (Signal == SIGSYS && ThreadObject->SignalInfo.HasTrapSavedHostMask) {
      const uint64_t RestoredHostMask =
        ThreadObject->SignalInfo.TrapSavedHostMask & ~RequiredSignalsMask.load(std::memory_order_relaxed);
      memcpy(&_context->uc_sigmask, &RestoredHostMask, sizeof(uint64_t));
      ThreadObject->SignalInfo.HasTrapSavedHostMask = false;
      ThreadObject->SeccompTrapRIP = 0;
      ThreadObject->SignalInfo.CurrentHostSignalMask = RestoredHostMask;
      ThreadObject->SignalInfo.CurrentHostSignalMaskValid = SignalMaskFix();
    }
    const uint64_t PC = ArchHelpers::Context::GetPc(UContext);
    if (!CTX->IsAddressInCodeBuffer(Thread, PC) && !IsAddressInDispatcher(PC)) {
      ArchHelpers::Context::SetSp(
        UContext, ThreadObject->JITStackSP ? ThreadObject->JITStackSP : Thread->CurrentFrame->ReturningStackLocation);
    }
    Thread->CurrentFrame->InSyscallInfo = 0;
    Thread->CurrentFrame->SynchronousFaultData.FaultToTopAndGeneratedException = false;
    ArchHelpers::Context::SetPc(UContext, Config.AbsoluteLoopTopAddressFillSRA);
    ArchHelpers::Context::SetFillSRASingleInst(UContext, false);
    ArchHelpers::Context::SetState(UContext, reinterpret_cast<uint64_t>(Thread->CurrentFrame));
    return;
  }

  auto SigInfo = *static_cast<siginfo_t*>(Info);
  const bool MaskFix = SignalMaskFix();
  bool FromDeferredFault = false;

  auto MustDeferSignal = (Thread->CurrentFrame->State.DeferredSignalRefCount.Load() != 0);
  SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::HostArrive, Signal, ThreadObject->SignalInfo.CurrentSignalMask.Val,
                (static_cast<uint64_t>(MustDeferSignal) << 32) | static_cast<uint32_t>(SigInfo.si_code));
  if (Signal == SIGSEGV && SigInfo.si_code == SEGV_ACCERR && SigInfo.si_addr == reinterpret_cast<void*>(&Thread->InterruptFaultPage)) {
    if (!MustDeferSignal) {
      // We just reached the end of the outermost signal-deferring section and faulted to check for pending signals.
      mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_READ | PROT_WRITE);

      const auto PendingPause =
        ThreadObject->SignalInfo.DeferredPauseEvent.exchange(SignalEvent::Nothing, std::memory_order_acq_rel);
      if (PendingPause != SignalEvent::Nothing) {
        HandleSignalPauseEvent(Thread, SIGNAL_FOR_PAUSE, Info, UContext, PendingPause);
        return;
      }

      FromDeferredFault = true;
      bool FoundDeliverable = false;
      while (!ThreadObject->SignalInfo.DeferredSignalFrames.empty()) {
        const auto Top = ThreadObject->SignalInfo.DeferredSignalFrames.back();
        Signal = Top.Signal;
        SigInfo = Top.Info;
        uint64_t RestoredHostMask = Top.SigMask;
        const size_t OverrideBase = ThreadObject->SignalInfo.DeferredHostMaskOverrideBase;
        if (OverrideBase < ThreadObject->SignalInfo.DeferredSignalFrames.size()) {
          RestoredHostMask =
            ThreadObject->SignalInfo.CurrentSignalMask.Val & ~RequiredSignalsMask.load(std::memory_order_relaxed);
          for (size_t i = OverrideBase; i < ThreadObject->SignalInfo.DeferredSignalFrames.size(); ++i) {
            ThreadObject->SignalInfo.DeferredSignalFrames[i].SigMask = RestoredHostMask;
          }
          ThreadObject->SignalInfo.DeferredHostMaskOverrideBase = std::numeric_limits<size_t>::max();
        }
        memcpy(&_context->uc_sigmask, &RestoredHostMask, sizeof(uint64_t));
        ThreadObject->SignalInfo.CurrentHostSignalMask = RestoredHostMask;
        ThreadObject->SignalInfo.CurrentHostSignalMaskValid = MaskFix;
        ThreadObject->SignalInfo.DeferredSignalFrames.pop_back();

        if ((ThreadObject->SignalInfo.CurrentSignalMask.Val & (1ULL << (Signal - 1))) && IsAsyncSignal(&SigInfo, Signal)) {
          ThreadObject->SignalInfo.PendingSignals |= 1ULL << (Signal - 1);
          SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::Masked, Signal, ThreadObject->SignalInfo.CurrentSignalMask.Val,
                        ThreadObject->SignalInfo.PendingSignals);
          continue;
        }

        const SignalHandler& CandidateHandler = HostHandlers[Signal];
        ThreadObject->SignalInfo.PendingSignals &= ~(1ULL << (Signal - 1));
        if (CandidateHandler.GuestAction.sigaction_handler.handler == SIG_IGN ||
            (CandidateHandler.GuestAction.sigaction_handler.handler == SIG_DFL &&
             CandidateHandler.DefaultBehaviour == DEFAULT_IGNORE &&
             !(CandidateHandler.OldAction.sa_flags & SA_SIGINFO) &&
             (CandidateHandler.OldAction.handler == SIG_IGN || CandidateHandler.OldAction.handler == SIG_DFL))) {
          continue;
        }

        FoundDeliverable = true;
        break;
      }

      if (!FoundDeliverable) {
        // No deliverable deferred signals remain; keep the fault page RW and resume execution.
        memcpy(&ThreadObject->SignalInfo.CurrentHostSignalMask, &_context->uc_sigmask, sizeof(uint64_t));
        ThreadObject->SignalInfo.CurrentHostSignalMaskValid = MaskFix;
        return;
      }
    } else {
#ifdef ARCHITECTURE_arm64
      // If RefCount != 0 then that means we hit an access with nested signal-deferring sections.
      // Increment the PC past the `str zr, [x1]` to continue code execution until we reach the outermost section.
      ArchHelpers::Context::SetPc(UContext, ArchHelpers::Context::GetPc(UContext) + 4);
      return;
#else
      // X86 should always be doing a refcount compare and branch since we can't guarantee instruction size.
      // ARM64 just always does the access to reduce branching overhead.
      ERROR_AND_DIE_FMT("X86 shouldn't hit this InterruptFaultPage");
#endif
    }
  } else if (IsAsyncSignal(&SigInfo, Signal) && MustDeferSignal) {
    // If the signal is asynchronous (as determined by si_code) and FEX is in a state of needing
    // to defer the signal, then add the signal to the thread's signal queue.
    LOGMAN_THROW_A_FMT(ThreadObject->SignalInfo.DeferredSignalFrames.size() != ThreadObject->SignalInfo.DeferredSignalFrames.capacity(),
                       "Deferred signals vector hit "
                       "capacity size. This will "
                       "likely crash! Asserting now!");

    // Peek into sigset_t implementation details, extracting the __val member for glibc and __bits for musl
    auto& [sigmask_val] = _context->uc_sigmask;
    static_assert(sizeof(sigmask_val[0]) == sizeof(uint64_t), "Unknown sigset_t layout");

    ThreadObject->SignalInfo.DeferredSignalFrames.emplace_back(ThreadStateObject::DeferredSignalState {
      .Info = SigInfo,
      .Signal = Signal,
      .SigMask = sigmask_val[0],
    });

    // Update our host signal mask so we don't hit race conditions with signals
    sigmask_val[0] = GetNewSigMask(Signal);
    ThreadObject->SignalInfo.CurrentHostSignalMask = sigmask_val[0];
    ThreadObject->SignalInfo.CurrentHostSignalMaskValid = false;

    SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::Deferred, Signal, 0, 0);

    // Now update the faulting page permissions so it will fault on write.
    mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);

    // Postpone the remainder of signal handling logic until we process the SIGSEGV triggered by writing to InterruptFaultPage.
    return;
  }

  // Check for masked signals (non-deferred path)
  if (!FromDeferredFault && (ThreadObject->SignalInfo.CurrentSignalMask.Val & (1ULL << (Signal - 1))) && IsAsyncSignal(&SigInfo, Signal)) {
    // This signal is masked, must defer until the guest updates the signal mask.
    // Add it to the pending signal list
    ThreadObject->SignalInfo.PendingSignals |= 1ULL << (Signal - 1);
    SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::Masked, Signal, ThreadObject->SignalInfo.CurrentSignalMask.Val, ThreadObject->SignalInfo.PendingSignals);
    memcpy(&ThreadObject->SignalInfo.CurrentHostSignalMask, &_context->uc_sigmask, sizeof(uint64_t));
    ThreadObject->SignalInfo.CurrentHostSignalMaskValid = MaskFix;
    return;
  }

  // Let the host take first stab at handling the signal
  SignalHandler& Handler = HostHandlers[Signal];

  // Remove the pending signal
  ThreadObject->SignalInfo.PendingSignals &= ~(1ULL << (Signal - 1));

  // We have an emulation thread pointer, we can now modify its state
  if (Handler.GuestAction.sigaction_handler.handler == SIG_DFL) {
    if (Handler.DefaultBehaviour == DEFAULT_TERM || Handler.DefaultBehaviour == DEFAULT_COREDUMP) {
      // Let the signal fall through to the unhandled path
      // This way the parent process can know it died correctly
    }
  } else if (Handler.GuestAction.sigaction_handler.handler == SIG_IGN) {
    memcpy(&ThreadObject->SignalInfo.CurrentHostSignalMask, &_context->uc_sigmask, sizeof(uint64_t));
    ThreadObject->SignalInfo.CurrentHostSignalMaskValid = MaskFix;
    return;
  } else {
    if (Handler.GuestHandler &&
        Handler.GuestHandler(Thread, Signal, &SigInfo, UContext, &Handler.GuestAction, &ThreadObject->SignalInfo.GuestAltStack)) {
      uint64_t NewMask = GetNewSigMask(Signal);
      if (MaskFix) {
        // Linux blocks (interrupted mask | sa_mask | the signal itself unless SA_NODEFER) while the handler runs, and the guest sees
        // exactly that when it reads or restores the mask; rt_sigreturn puts the interrupted mask back (RestoreThreadState).
        uint64_t GuestNew = ThreadObject->SignalInfo.CurrentSignalMask.Val | Handler.GuestAction.sa_mask.Val;
        if (!(Handler.GuestAction.sa_flags & SA_NODEFER)) {
          GuestNew |= 1ULL << (Signal - 1);
        }
        GuestNew &= ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
        ThreadObject->SignalInfo.CurrentSignalMask.Val = GuestNew;
        NewMask = GuestNew & ~RequiredSignalsMask.load(std::memory_order_relaxed); // never mask our required signals at the host level
      }
      SigTrace::Log(ThreadObject->ThreadInfo.TID, SigTrace::Delivered, Signal, reinterpret_cast<uint64_t>(Handler.GuestAction.sigaction_handler.sigaction), NewMask);

      // Update our host signal mask so we don't hit race conditions with signals
      // This allows us to maintain the expected signal mask through the guest signal handling and then all the way back again
      memcpy(&_context->uc_sigmask, &NewMask, sizeof(uint64_t));
      ThreadObject->SignalInfo.CurrentHostSignalMask = NewMask;
      ThreadObject->SignalInfo.CurrentHostSignalMaskValid = MaskFix;

      // We handled this signal, continue running
      return;
    }
    ERROR_AND_DIE_FMT("Unhandled guest exception");
  }

  // Unhandled crash
  // Call back in to the previous handler
  if (Handler.OldAction.sa_flags & SA_SIGINFO) {
    Handler.OldAction.sigaction(Signal, &SigInfo, UContext);
  } else if (Handler.OldAction.handler == SIG_IGN || (Handler.OldAction.handler == SIG_DFL && Handler.DefaultBehaviour == DEFAULT_IGNORE)) {
    // Do nothing
  } else if (Handler.OldAction.handler == SIG_DFL && (Handler.DefaultBehaviour == DEFAULT_COREDUMP || Handler.DefaultBehaviour == DEFAULT_TERM)) {
    CTX->FlushAndCloseCodeMap();

#ifndef FEX_DISABLE_TELEMETRY
    // In the case of signals that cause coredump or terminate, save telemetry early.
    // FEX is hard crashing at this point and won't hit regular shutdown routines.
    // Add the signal to the crash mask.
    FEXCORE_TELEMETRY_OR(TYPE_CRASH_MASK, (1ULL << Signal));
    if (Signal == SIGSEGV && reinterpret_cast<uint64_t>(SigInfo.si_addr) >= SyscallHandler::TASK_MAX_64BIT) {
      // Tried accessing invalid non-canonical x86-64 address.
      FEXCORE_TELEMETRY_SET(TYPE_UNHANDLED_NONCANONICAL_ADDRESS, 1);
    }
    SaveTelemetry();
#endif

    FEX::HLE::_SyscallHandler->TM.CleanupForExit();

    // Reassign back to DFL and crash
    signal(Signal, SIG_DFL);
    if (SigInfo.si_code != SI_KERNEL) {
      // If the signal wasn't sent by the kernel then we need to reraise it.
      // This is necessary since returning from this signal handler now might just continue executing.
      // eg: If sent from tgkill then the signal gets dropped and returns.
      FHU::Syscalls::tgkill(::getpid(), FHU::Syscalls::gettid(), Signal);
    }
  } else {
    Handler.OldAction.handler(Signal);
  }

  if (FromDeferredFault && !ThreadObject->SignalInfo.DeferredSignalFrames.empty()) {
    mprotect(reinterpret_cast<void*>(&Thread->InterruptFaultPage), sizeof(Thread->InterruptFaultPage), PROT_NONE);
  }
}

void SignalDelegator::SaveTelemetry() {
#ifndef FEX_DISABLE_TELEMETRY
  if (!ApplicationName.empty()) {
    FEXCore::Telemetry::Shutdown(ApplicationName);
  }
#endif
}

bool SignalDelegator::InstallHostThunk(int Signal) {
  SignalHandler& SignalHandler = HostHandlers[Signal];
  // If the host thunk is already installed for this, just return
  if (SignalHandler.Installed) {
    return false;
  }

  // Default flags for us
  SignalHandler.HostAction.sa_flags = SA_SIGINFO | SA_ONSTACK;

  bool Result = UpdateHostThunk(Signal);

  SignalHandler.Installed = Result;
  return Result;
}

bool SignalDelegator::UpdateHostThunk(int Signal) {
  SignalHandler& SignalHandler = HostHandlers[Signal];

  // Now install the thunk handler
  SignalHandler.HostAction.sigaction = SignalHandlerThunk;

  auto CheckAndAddFlags = [](uint64_t HostFlags, uint64_t GuestFlags, uint64_t Flags) {
    // If any of the flags don't match then update to the newest set
    if ((HostFlags ^ GuestFlags) & Flags) {
      // Remove all the flags from the host that we are testing for
      HostFlags &= ~Flags;
      // Copy over the guest flags being set
      HostFlags |= GuestFlags & Flags;
    }

    return HostFlags;
  };

  // Don't allow the guest to override flags for
  // SA_SIGINFO : Host always needs SA_SIGINFO
  // SA_ONSTACK : Host always needs the altstack
  // SA_RESETHAND : We don't support one shot handlers
  // SA_RESTORER : We always need our host side restorer on x86-64, Couldn't use guest restorer anyway
  SignalHandler.HostAction.sa_flags = CheckAndAddFlags(SignalHandler.HostAction.sa_flags, SignalHandler.GuestAction.sa_flags,
                                                       SA_NOCLDSTOP | SA_NOCLDWAIT | SA_NODEFER | SA_RESTART);

#ifdef ARCHITECTURE_x86_64
#define SA_RESTORER 0x04000000
  SignalHandler.HostAction.sa_flags |= SA_RESTORER;
  SignalHandler.HostAction.restorer = sigrestore;
#endif

  // Mask all non-required maskable signals across SignalHandlerThunk execution so async signals cannot preempt
  // host signal frame setup/teardown. Keep Required signals (e.g. SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIG63) unmasked;
  // rt_sigreturn restores the guest-exact uc_sigmask prepared by HandleGuestSignal or RestoreThreadState.
  SignalHandler.HostAction.sa_mask =
    ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) | RequiredSignalsMask.load(std::memory_order_relaxed));

  // Check for SIG_IGN
  if (SignalHandler.GuestAction.sigaction_handler.handler == SIG_IGN && HostHandlers[Signal].Required.load(std::memory_order_relaxed) == false) {
    // We are ignoring this signal on the guest
    // Which means we need to ignore it on the host as well
    SignalHandler.HostAction.handler = SIG_IGN;
  }

  // Check for SIG_DFL
  if (SignalHandler.GuestAction.sigaction_handler.handler == SIG_DFL && HostHandlers[Signal].Required.load(std::memory_order_relaxed) == false) {
    // Default handler on guest and default handler on host
    // With coredump and terminate then expect fireworks, but that is what the guest wants
    SignalHandler.HostAction.handler = SIG_DFL;
  }

  // Only update the old action if we haven't ever been installed
  const int Result =
    ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.HostAction, SignalHandler.Installed ? nullptr : &SignalHandler.OldAction, 8);
  if (Result < 0) {
    // Signal 32 and 33 are consumed by glibc. We don't handle this atm
    LogMan::Msg::AFmt("Failed to install host signal thunk for signal {}: {}", Signal, strerror(errno));
    return false;
  }

  return true;
}

void SignalDelegator::UninstallHostHandler(int Signal) {
  SignalHandler& SignalHandler = HostHandlers[Signal];

  ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.OldAction, nullptr, 8);
}

void SignalDelegator::ForceGuestSigSegv(uint64_t BadSP) {
  // Log once, with the address that could not be used. This is the signal-frame equivalent of the "signals in
  // dispatcher" log: an unusual condition worth one line, not a message per delivery.
  static std::atomic<bool> Logged {false};
  if (!Logged.exchange(true, std::memory_order_relaxed)) {
    LogMan::Msg::EFmt("Cannot write the guest signal frame at stack pointer 0x{:x}; forcing SIGSEGV "
                      "(Linux force_sigsegv). The guest stack pointer is not a live, writable mapping.",
                      BadSP);
  }

  // The guest handler must not run, and the disposition must not be re-read as the guest's action: otherwise the
  // re-raised SIGSEGV would re-enter SetupFrame_x64 with the same bad SP. force_sigsegv resets to SIG_DFL first.
  SignalHandler& Handler = HostHandlers[SIGSEGV];
  Handler.GuestAction.sigaction_handler.handler = SIG_DFL;
  GuestIgnoredMask.fetch_and(~(1ULL << (SIGSEGV - 1)), std::memory_order_release);
  Handler.OldAction.handler = SIG_DFL;
  ::signal(SIGSEGV, SIG_DFL);

  CTX->FlushAndCloseCodeMap();
  FEX::HLE::_SyscallHandler->TM.CleanupForExit();

  // Now die from SIGSEGV itself, so the parent sees a signal death (WTERMSIG == SIGSEGV), exactly as Linux reports
  // force_sigsegv. The host disposition is SIG_DFL, so raise() cannot re-enter FEX. When the guest signal being set up
  // is itself a SIGSEGV we are inside FEX's host SIGSEGV handler, where the kernel blocks SIGSEGV: unblock it, as
  // force_sigsegv does, or the raise would stay pending and only this thread would exit.
  uint64_t SegvMask = 1ULL << (SIGSEGV - 1);
  ::syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &SegvMask, nullptr, 8);
  ::raise(SIGSEGV);

  // Unreachable barring a blocked SIGSEGV: nothing has set up a guest frame to return into.
  ::syscall(SYS_exit, 128 + SIGSEGV);
  FEX_UNREACHABLE;
}

void SignalDelegator::QueueSignal(pid_t tgid, pid_t tid, int Signal, siginfo_t* info, bool IgnoreMask) {
  bool WasIgnored {};
  bool WasMasked {};
  SignalHandler& SignalHandler = HostHandlers[Signal];
  if (SignalHandler.GuestAction.sigaction_handler.handler == SIG_IGN && IgnoreMask) {
    ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.OldAction, nullptr, 8);
    WasIgnored = true;
  }

  // Get the current host signal mask
  uint64_t ThreadSignalMask {};
  const uint64_t SignalMask = 1ULL << (Signal - 1);
  ::syscall(SYS_rt_sigprocmask, 0, nullptr, &ThreadSignalMask, 8);
  if (ThreadSignalMask & SignalMask) {
    WasMasked = true;

    // Signal currently masked, unmask
    ThreadSignalMask &= ~SignalMask;
    ::syscall(SYS_rt_sigprocmask, 0, &ThreadSignalMask, &ThreadSignalMask, 8);
  }

  ::syscall(SYSCALL_DEF(rt_tgsigqueueinfo), tgid, tid, Signal, info);

  if (WasMasked) {
    // Mask again
    ::syscall(SYS_rt_sigprocmask, 0, &ThreadSignalMask, nullptr, 8);
  }

  if (WasIgnored) {
    // Ignore again
    ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.HostAction, nullptr, 8);
  }
}

void SignalDelegator::QueueSynchronousTrapSignal(FEX::HLE::ThreadStateObject* Thread, int Signal, siginfo_t* Info, uint64_t PostSyscallRIP) {
  // Linux raises the trap with force_sig_info(): a SIGSYS the thread blocks or ignores is reset to SIG_DFL and
  // unblocked, so the process dies from it rather than continuing with the signal pending.
  PrepareForcedGuestSignal(Thread, Signal);

  // Block all non-required maskable signals except `Signal` while publishing SeccompTrapRIP and queueing the trap so an
  // async signal cannot arrive first and race with trap delivery.
  const uint64_t SignalMask = 1ULL << (Signal - 1);
  const uint64_t TrapMask =
    ~(SignalMask | (1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)) | RequiredSignalsMask.load(std::memory_order_relaxed));
  uint64_t SavedHostMask {};
  ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &TrapMask, &SavedHostMask, 8);

  Thread->SeccompTrapRIP = PostSyscallRIP;
  Thread->SignalInfo.TrapSavedHostMask = SavedHostMask & ~SignalMask;
  Thread->SignalInfo.HasTrapSavedHostMask = true;
  std::atomic_signal_fence(std::memory_order_seq_cst);

  bool WasIgnored {};
  SignalHandler& SignalHandler = HostHandlers[Signal];
  if ((GuestIgnoredMask.load(std::memory_order_acquire) & SignalMask) && !SignalHandler.Required.load(std::memory_order_relaxed)) {
    ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.OldAction, nullptr, 8);
    WasIgnored = true;
  }

  const pid_t TGID = Thread->ThreadInfo.PID ? static_cast<pid_t>(Thread->ThreadInfo.PID) : ::getpid();
  const pid_t TID = Thread->ThreadInfo.TID ? static_cast<pid_t>(Thread->ThreadInfo.TID) : FHU::Syscalls::gettid();
  ::syscall(SYSCALL_DEF(rt_tgsigqueueinfo), TGID, TID, Signal, Info);

  // Reached only if rt_tgsigqueueinfo returned without dispatching into HandleDispatcherGuestSignal.
  if (WasIgnored) {
    ::syscall(SYS_rt_sigaction, Signal, &SignalHandler.HostAction, nullptr, 8);
  }
  Thread->SignalInfo.HasTrapSavedHostMask = false;
  Thread->SeccompTrapRIP = 0;
  Thread->SignalInfo.CurrentHostSignalMaskValid = false;
  ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &SavedHostMask, nullptr, 8);
}

void SignalDelegator::PrepareForcedGuestSignal(FEX::HLE::ThreadStateObject* Thread, int Signal) {
  if (Signal <= 0 || Signal > static_cast<int>(MAX_SIGNALS)) {
    return;
  }

  const uint64_t SignalMask = 1ULL << (Signal - 1);
  const bool Blocked = (Thread->SignalInfo.CurrentSignalMask.Val & SignalMask) != 0;
  const bool MaybeIgnored = (GuestIgnoredMask.load(std::memory_order_acquire) & SignalMask) != 0;

  if (!Blocked && !MaybeIgnored) [[likely]] {
    return;
  }

  GuestSigAction Action {};
  RegisterGuestSignalHandler(Signal, nullptr, &Action);
  if (Blocked || Action.sigaction_handler.handler == SIG_IGN) {
    // force_sig_info_to_task(): a forced signal that is blocked or ignored gets the default disposition and is unblocked.
    Action.sigaction_handler.handler = SIG_DFL;
    RegisterGuestSignalHandler(Signal, &Action, nullptr);
  }
  if (Blocked) {
    GuestSigProcMask(Thread, SIG_UNBLOCK, &SignalMask, nullptr);
  }
}

SignalDelegator::SignalDelegator(FEXCore::Context::Context* _CTX, const std::string_view ApplicationName, bool SupportsAVX, bool SupportsSVE256)
  : CTX {_CTX}
  , ApplicationName {ApplicationName}
  , SupportsAVX {SupportsAVX}
  , SupportsSVE256 {SupportsSVE256} {
  if (SignalTrace()) {
    SigTrace::Init();
  }

  // Signal zero isn't real
  HostHandlers[0].Installed = true;

  // We can't capture SIGKILL or SIGSTOP
  HostHandlers[SIGKILL].Installed = true;
  HostHandlers[SIGSTOP].Installed = true;

  if (HalfBarrierTSOEnabled()) {
    UnalignedHandlerType = FEXCore::ArchHelpers::Arm64::UnalignedHandlerType::HalfBarrier;
  } else {
    UnalignedHandlerType = FEXCore::ArchHelpers::Arm64::UnalignedHandlerType::NonAtomic;
  }

  // Most signals default to termination
  // These ones are slightly different
  static constexpr std::array<std::pair<int, SignalDelegator::DefaultBehaviourType>, 14> SignalDefaultBehaviours = {{
    {SIGQUIT, DEFAULT_COREDUMP},
    {SIGILL, DEFAULT_COREDUMP},
    {SIGTRAP, DEFAULT_COREDUMP},
    {SIGABRT, DEFAULT_COREDUMP},
    {SIGBUS, DEFAULT_COREDUMP},
    {SIGFPE, DEFAULT_COREDUMP},
    {SIGSEGV, DEFAULT_COREDUMP},
    {SIGCHLD, DEFAULT_IGNORE},
    {SIGCONT, DEFAULT_IGNORE},
    {SIGURG, DEFAULT_IGNORE},
    {SIGXCPU, DEFAULT_COREDUMP},
    {SIGXFSZ, DEFAULT_COREDUMP},
    {SIGSYS, DEFAULT_COREDUMP},
    {SIGWINCH, DEFAULT_IGNORE},
  }};

  for (const auto& [Signal, Behaviour] : SignalDefaultBehaviours) {
    HostHandlers[Signal].DefaultBehaviour = Behaviour;
  }

  // Register frontend SIGILL handler for forced assertion.
  RegisterFrontendHostSignalHandler(
    SIGILL,
    [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) -> bool {
      ucontext_t* _context = (ucontext_t*)ucontext;
      auto& mcontext = _context->uc_mcontext;
      uint64_t PC {};
#ifdef ARCHITECTURE_arm64
      PC = mcontext.pc;
#else
      PC = mcontext.gregs[REG_RIP];
#endif
      if (PC == reinterpret_cast<uint64_t>(&FEXCore::Assert::ForcedAssert)) {
        // This is a host side assert. Don't deliver this to the guest
        // We want to actually break here
        FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator->UninstallHostHandler(Signal);
        return true;
      }
      return false;
    },
    true);

  const auto PauseHandler = [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) -> bool {
    return FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator->HandleSignalPause(Thread, Signal, info, ucontext);
  };

  const auto GuestSignalHandler = [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext,
                                     GuestSigAction* GuestAction, stack_t* GuestStack) -> bool {
    return FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator->HandleDispatcherGuestSignal(
      Thread, Signal, info, ucontext, GuestAction, GuestStack);
  };

  const auto SigillHandler = [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) -> bool {
    return FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator->HandleSIGILL(Thread, Signal, info, ucontext);
  };

  const auto SigsegvHandler = [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* info, void* ucontext) -> bool {
    return FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator->HandleFrontendSIGSEGV(Thread, Signal,
                                                                                                                         info, ucontext);
  };

  // Register SIGILL signal handler.
  RegisterHostSignalHandler(SIGILL, SigillHandler, true);
  RegisterHostSignalHandler(SIGSEGV, SigsegvHandler, true);

#ifdef ARCHITECTURE_arm64
  // Register SIGBUS signal handler.
  const auto SigbusHandler = [](FEXCore::Core::InternalThreadState* Thread, int Signal, void* _info, void* ucontext) -> bool {
    const auto PC = ArchHelpers::Context::GetPc(ucontext);
    if (!Thread->CTX->IsAddressInCodeBuffer(Thread, PC)) {
      // Wasn't a sigbus in JIT code
      return false;
    }
    siginfo_t* info = reinterpret_cast<siginfo_t*>(_info);

    if (info->si_code != BUS_ADRALN) {
      // This only handles alignment problems
      return false;
    }

    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSIGBUSCount, 1);
    const auto Delegator = FEX::HLE::ThreadManager::GetStateObjectFromFEXCoreThread(Thread)->SignalInfo.Delegator;
    const auto Result = FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess(Thread, Delegator->GetUnalignedHandlerType(), PC,
                                                                           ArchHelpers::Context::GetArmGPRs(ucontext));
    ArchHelpers::Context::SetPc(ucontext, PC + Result.value_or(0));
    return Result.has_value();
  };

  RegisterHostSignalHandler(SIGBUS, SigbusHandler, true);
#endif
  // Register pause signal handler.
  RegisterHostSignalHandler(SignalDelegator::SIGNAL_FOR_PAUSE, PauseHandler, true);

  // Guest signal handlers.
  for (uint32_t Signal = 0; Signal <= SignalDelegator::MAX_SIGNALS; ++Signal) {
    RegisterHostSignalHandlerForGuest(Signal, GuestSignalHandler);
  }
}

SignalDelegator::~SignalDelegator() {
  for (int i = 0; i < MAX_SIGNALS; ++i) {
    if (i == 0 || i == SIGKILL || i == SIGSTOP || !HostHandlers[i].Installed) {
      continue;
    }
    ::syscall(SYS_rt_sigaction, i, &HostHandlers[i].OldAction, nullptr, 8);
    HostHandlers[i].Installed = false;
  }
}

void SignalDelegator::RegisterTLSState(FEX::HLE::ThreadStateObject* Thread) {
  FEXCore::Allocator::RegisterTLSData(Thread->Thread);

  Thread->SignalInfo.Delegator = this;

  // Set up our signal alternative stack
  // This is per thread rather than per signal
  Thread->SignalInfo.AltStackPtr = FEXCore::Allocator::mmap(nullptr, SIGSTKSZ * 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  FEXCore::Allocator::VirtualName("FEXMem_Misc", reinterpret_cast<void*>(Thread->SignalInfo.AltStackPtr), SIGSTKSZ * 16);
  stack_t altstack {};
  altstack.ss_sp = reinterpret_cast<void*>(reinterpret_cast<uint64_t>(Thread->SignalInfo.AltStackPtr) + 8);
  altstack.ss_size = SIGSTKSZ * 16 - 8;
  altstack.ss_flags = 0;
  LOGMAN_THROW_A_FMT(!!altstack.ss_sp, "Couldn't allocate stack pointer");

  // Copy the thread object to the start of the alt-stack
  memcpy(Thread->SignalInfo.AltStackPtr, &Thread, sizeof(void*));

  // Protect the first page of the alt-stack for overflow protection.
  mprotect(Thread->SignalInfo.AltStackPtr, FEXCore::Utils::FEX_PAGE_SIZE, PROT_READ);

  // Register the alt stack
  const int Result = sigaltstack(&altstack, nullptr);
  if (Result == -1) {
    LogMan::Msg::EFmt("Failed to install alternative signal stack {}", strerror(errno));
  }

  // Get the current host signal mask
  ::syscall(SYS_rt_sigprocmask, 0, nullptr, &Thread->SignalInfo.CurrentHostSignalMask, 8);
  Thread->SignalInfo.CurrentHostSignalMaskValid = true;
  Thread->SignalInfo.CurrentSignalMask.Val = Thread->SignalInfo.CurrentHostSignalMask;

  if (Thread->Thread) {
    // Reserve a small amount of deferred signal frames. Usually the stack won't be utilized beyond
    // 1 or 2 signals but add a few more just in case.
    Thread->SignalInfo.DeferredSignalFrames.reserve(8);
  }
}

void SignalDelegator::ReleaseAltStack(FEX::HLE::ThreadStateObject* Thread) {
  // Uninstall the alt stack before unmapping it, so a signal arriving in between is not delivered onto unmapped memory.
  stack_t altstack {};
  altstack.ss_flags = SS_DISABLE;
  const int Result = sigaltstack(&altstack, nullptr);
  if (Result == -1) {
    LogMan::Msg::EFmt("Failed to uninstall alternative signal stack {}", strerror(errno));
  }

  FEXCore::Allocator::munmap(Thread->SignalInfo.AltStackPtr, SIGSTKSZ * 16);
  Thread->SignalInfo.AltStackPtr = nullptr;
  Thread->SignalInfo.AltStackReleaseDeferred = false;
}

void SignalDelegator::UninstallTLSState(FEX::HLE::ThreadStateObject* Thread) {
  // A guest thread can leave from inside a signal handler that FEX runs on this alt stack: Wine terminates another
  // thread with SIGQUIT, and when that thread is inside a trapped syscall its handler calls exit() right there. Unmapping
  // the stack we are standing on faults on the next stack access and kills the process, so in that case keep it and
  // release it once the thread is back on its own stack.
  stack_t Current {};
  if (sigaltstack(nullptr, &Current) == 0 && (Current.ss_flags & SS_ONSTACK)) {
    Thread->SignalInfo.AltStackReleaseDeferred = true;
  } else {
    ReleaseAltStack(Thread);
  }

  FEXCore::Allocator::UninstallTLSData(Thread->Thread);
}

void SignalDelegator::ReleaseDeferredTLSState(FEX::HLE::ThreadStateObject* Thread) {
  if (Thread->SignalInfo.AltStackReleaseDeferred) {
    ReleaseAltStack(Thread);
  }
}

void SignalDelegator::UpdateRequiredSignalsMask(int Signal, bool Required) {
  if (Signal >= 1 && Signal <= static_cast<int>(MAX_SIGNALS) && Signal != SIGKILL && Signal != SIGSTOP) {
    const uint64_t Bit = 1ULL << (Signal - 1);
    const uint64_t OldMask = RequiredSignalsMask.load(std::memory_order_relaxed);
    const uint64_t NewMask = Required ? (OldMask | Bit) : (OldMask & ~Bit);
    if (NewMask != OldMask) {
      RequiredSignalsMask.store(NewMask, std::memory_order_relaxed);
      // Refresh already-installed host thunks so none of them mask a newly-required signal.
      for (int i = 1; i <= static_cast<int>(MAX_SIGNALS); ++i) {
        if (i != Signal && i != SIGKILL && i != SIGSTOP && HostHandlers[i].Installed) {
          UpdateHostThunk(i);
        }
      }
    }
  }
}

void SignalDelegator::FrontendRegisterHostSignalHandler(int Signal, bool Required) {
  if (Signal < 0 || Signal > static_cast<int>(MAX_SIGNALS)) {
    return;
  }

  // Linux signal handlers are per-process rather than per thread
  // Multiple threads could be calling in to this
  // Acquire GuestDelegatorMutex before HostDelegatorMutex to match CheckXIDHandler() lock order.
  std::lock_guard lk(GuestDelegatorMutex);
  std::lock_guard lk2(HostDelegatorMutex);
  const bool WasRequired = HostHandlers[Signal].Required.exchange(Required, std::memory_order_relaxed);
  UpdateRequiredSignalsMask(Signal, Required);
  if (!InstallHostThunk(Signal) && WasRequired != Required && Signal >= 1 && Signal != SIGKILL && Signal != SIGSTOP) {
    UpdateHostThunk(Signal);
  }
}

void SignalDelegator::FrontendRegisterFrontendHostSignalHandler(int Signal, bool Required) {
  FrontendRegisterHostSignalHandler(Signal, Required);
}

void SignalDelegator::RegisterHostSignalHandlerForGuest(int Signal, FEX::HLE::HostSignalDelegatorFunctionForGuest Func) {
  std::lock_guard lk(HostDelegatorMutex);
  HostHandlers[Signal].GuestHandler = std::move(Func);
}

void SignalDelegator::RegisterFrontendHostSignalHandler(int Signal, HostSignalDelegatorFunction Func, bool Required) {
  SetFrontendHostSignalHandler(Signal, std::move(Func));
  FrontendRegisterFrontendHostSignalHandler(Signal, Required);
}

uint64_t SignalDelegator::RegisterGuestSignalHandler(int Signal, const GuestSigAction* Action, GuestSigAction* OldAction) {
  std::lock_guard lk(GuestDelegatorMutex);

  // Invalid signal specified
  if (Signal > MAX_SIGNALS) {
    return -EINVAL;
  }

  // If we have an old signal set then give it back
  if (OldAction) {
    *OldAction = HostHandlers[Signal].GuestAction;
  }

  // Now assign the new action
  if (Action) {
    // These signal dispositions can't be changed on Linux
    if (Signal == SIGKILL || Signal == SIGSTOP) {
      return -EINVAL;
    }

    HostHandlers[Signal].GuestAction = *Action;
    if (Signal >= 1 && Signal <= static_cast<int>(MAX_SIGNALS)) {
      const uint64_t Bit = 1ULL << (Signal - 1);
      if (Action->sigaction_handler.handler == SIG_IGN) {
        GuestIgnoredMask.fetch_or(Bit, std::memory_order_release);
      } else {
        GuestIgnoredMask.fetch_and(~Bit, std::memory_order_release);
      }
    }
    // Only attempt to install a new thunk handler if we were installing a new guest action
    if (!InstallHostThunk(Signal)) {
      UpdateHostThunk(Signal);
    }
  }

  return 0;
}

void SignalDelegator::CheckXIDHandler() {
  std::lock_guard lk(GuestDelegatorMutex);
  std::lock_guard lk2(HostDelegatorMutex);

  constexpr size_t SIGNAL_SETXID = 33;

  kernel_sigaction CurrentAction {};

  // Only update the old action if we haven't ever been installed
  const int Result = ::syscall(SYS_rt_sigaction, SIGNAL_SETXID, nullptr, &CurrentAction, 8);
  if (Result < 0) {
    LogMan::Msg::AFmt("Failed to get status of XID signal");
    return;
  }

  SignalHandler& HostHandler = HostHandlers[SIGNAL_SETXID];
  if (CurrentAction.handler != HostHandler.HostAction.handler) {
    // GLIBC overwrote our XID handler, reinstate our handler
    const int Result = ::syscall(SYS_rt_sigaction, SIGNAL_SETXID, &HostHandler.HostAction, nullptr, 8);
    if (Result < 0) {
      LogMan::Msg::AFmt("Failed to reinstate our XID signal handler {}", strerror(errno));
    }
  }
}

uint64_t SignalDelegator::RegisterGuestSigAltStack(FEX::HLE::ThreadStateObject* Thread, const stack_t* ss, stack_t* old_ss) {
  bool UsingAltStack {};
  uint64_t AltStackBase = reinterpret_cast<uint64_t>(Thread->SignalInfo.GuestAltStack.ss_sp);
  uint64_t AltStackEnd = AltStackBase + Thread->SignalInfo.GuestAltStack.ss_size;
  uint64_t GuestSP = Thread->Thread->CurrentFrame->State.gregs[FEXCore::X86State::REG_RSP];

  if (!(Thread->SignalInfo.GuestAltStack.ss_flags & SS_DISABLE) && GuestSP >= AltStackBase && GuestSP <= AltStackEnd) {
    UsingAltStack = true;
  }

  // If we have an old signal set then give it back
  if (old_ss) {
    *old_ss = Thread->SignalInfo.GuestAltStack;

    if (UsingAltStack) {
      // We are currently operating on the alt stack
      // Let the guest know
      old_ss->ss_flags |= SS_ONSTACK;
    } else {
      old_ss->ss_flags |= SS_DISABLE;
    }
  }

  // Now assign the new action
  if (ss) {
    // If we tried setting the alt stack while we are using it then throw an error
    if (UsingAltStack) {
      return -EPERM;
    }

    // We need to check for invalid flags
    // The only flag that can be passed is SS_AUTODISARM and SS_DISABLE
    if ((ss->ss_flags & ~SS_ONSTACK) & // SS_ONSTACK is ignored
        ~(SS_AUTODISARM | SS_DISABLE)) {
      // A flag remained that isn't one of the supported ones?
      return -EINVAL;
    }

    if (ss->ss_flags & SS_DISABLE) {
      // If SS_DISABLE Is specified then the rest of the details are ignored
      Thread->SignalInfo.GuestAltStack = *ss;
      return 0;
    }

    // stack size needs to be at least X86_MINSIGSTKSZ
    if (ss->ss_size < X86_MINSIGSTKSZ) {
      return -ENOMEM;
    }

    Thread->SignalInfo.GuestAltStack = *ss;
  }

  return 0;
}

static void CheckForPendingSignals(const FEX::HLE::ThreadStateObject* Thread) {
  // Do we have any pending signals that became unmasked?
  if ((~Thread->SignalInfo.CurrentSignalMask.Val & Thread->SignalInfo.PendingSignals) != 0) {
    for (int i = 0; i < 64; ++i) {
      if ((~Thread->SignalInfo.CurrentSignalMask.Val & Thread->SignalInfo.PendingSignals) & (1ULL << i)) {
        SigTrace::Log(Thread->ThreadInfo.TID, SigTrace::Reraise, i + 1, Thread->SignalInfo.CurrentSignalMask.Val,
                      Thread->SignalInfo.PendingSignals);
        FHU::Syscalls::tgkill(Thread->ThreadInfo.PID, Thread->ThreadInfo.TID, i + 1);
        // We might not even return here which is spooky
      }
    }
  }
}

void SignalDelegator::SyncHostSignalMaskDeferred(FEX::HLE::ThreadStateObject* Thread, uint64_t RequiredMask, size_t DeferredCountAtEntry,
                                                 bool UseSignalMaskFix) {
  const uint64_t HostMask = Thread->SignalInfo.CurrentSignalMask.Val & ~RequiredMask;
  // Override all deferred frames' restored masks, including frames already queued in outer defer regions.
  Thread->SignalInfo.DeferredHostMaskOverrideBase = 0;
  std::atomic_signal_fence(std::memory_order_seq_cst);
  if (!UseSignalMaskFix || !Thread->SignalInfo.CurrentHostSignalMaskValid || HostMask != Thread->SignalInfo.CurrentHostSignalMask) {
    if (Thread->SignalInfo.DeferredSignalFrames.size() == DeferredCountAtEntry) {
      ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &HostMask, nullptr, 8);
      std::atomic_signal_fence(std::memory_order_seq_cst);
      if (Thread->SignalInfo.DeferredSignalFrames.size() == DeferredCountAtEntry) {
        Thread->SignalInfo.CurrentHostSignalMask = HostMask;
        Thread->SignalInfo.CurrentHostSignalMaskValid = UseSignalMaskFix;
      } else {
        // An async signal arrived and pushed onto DeferredSignalFrames around SYS_rt_sigprocmask,
        // which may have unblocked it. Immediately re-apply its blocked mask until no new frame arrives.
        while (!Thread->SignalInfo.DeferredSignalFrames.empty()) {
          const size_t ObservedCount = Thread->SignalInfo.DeferredSignalFrames.size();
          uint64_t DeferredMask = HostMask;
          for (size_t i = 0; i < ObservedCount; ++i) {
            DeferredMask |= GetNewSigMask(Thread->SignalInfo.DeferredSignalFrames[i].Signal);
          }
          DeferredMask &= ~RequiredMask;
          ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &DeferredMask, nullptr, 8);
          std::atomic_signal_fence(std::memory_order_seq_cst);
          Thread->SignalInfo.CurrentHostSignalMask = DeferredMask;
          if (Thread->SignalInfo.DeferredSignalFrames.size() == ObservedCount) {
            break;
          }
        }
        Thread->SignalInfo.CurrentHostSignalMaskValid = false;
      }
    } else {
      Thread->SignalInfo.CurrentHostSignalMaskValid = false;
    }
  }
}

uint64_t SignalDelegator::GuestSigProcMask(FEX::HLE::ThreadStateObject* Thread, int how, const uint64_t* set, uint64_t* oldset) {
  // The order in which we handle signal mask setting is important here
  // old and new can point to the same location in memory.
  // Even if the pointers are to same memory location, we must store the original signal mask
  // coming in to the syscall.
  // 1) Store old mask
  // 2) Set mask to new mask if exists
  // 3) Give old mask back
  auto OldSet = Thread->SignalInfo.CurrentSignalMask.Val;

  if (set) {
    const uint64_t RawSet = *set;
    const uint64_t IgnoredSignalsMask = ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
    const uint64_t SetVal = RawSet & IgnoredSignalsMask;
    if (how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK) {
      return -EINVAL;
    }

    uint64_t NewMask {};
    if (how == SIG_BLOCK) {
      NewMask = OldSet | SetVal;
    } else if (how == SIG_UNBLOCK) {
      NewMask = OldSet & ~SetVal;
    } else {
      NewMask = SetVal;
    }

    const bool UseMaskFix = SignalMaskFix();
    const uint64_t RequiredMask = RequiredSignalsMask.load(std::memory_order_relaxed);
    if (NewMask == OldSet && UseMaskFix && Thread->SignalInfo.CurrentHostSignalMaskValid &&
        (NewMask & ~RequiredMask) == Thread->SignalInfo.CurrentHostSignalMask &&
        (how == SIG_BLOCK || (Thread->SignalInfo.PendingSignals & ~NewMask) == 0)) {
      std::atomic_signal_fence(std::memory_order_seq_cst);
      if (Thread->SignalInfo.CurrentSignalMask.Val == OldSet && Thread->SignalInfo.CurrentHostSignalMaskValid &&
          (OldSet & ~RequiredMask) == Thread->SignalInfo.CurrentHostSignalMask &&
          Thread->SignalInfo.DeferredSignalFrames.empty()) {
        if (Thread->Thread->CurrentFrame->SignalHandlerRefCounter != 0) {
          SigTrace::Log(Thread->ThreadInfo.TID, SigTrace::ProcMask, how, RawSet, OldSet);
        }
        if (oldset) {
          *oldset = OldSet;
        }
        return 0;
      }
    }

    // Defer async signals across the mask + SYS_rt_sigprocmask update so an arriving handler cannot
    // observe a half-updated mask or restore a stale Top.SigMask / CurrentHostSignalMask.
    {
      FEXCore::DeferredSignalRefCountGuard DeferGuard {Thread->Thread};
      std::atomic_signal_fence(std::memory_order_seq_cst);
      const size_t DeferredCountAtEntry = Thread->SignalInfo.DeferredSignalFrames.size();

      OldSet = Thread->SignalInfo.CurrentSignalMask.Val;
      if (how == SIG_BLOCK) {
        NewMask = OldSet | SetVal;
      } else if (how == SIG_UNBLOCK) {
        NewMask = OldSet & ~SetVal;
      } else {
        NewMask = SetVal;
      }

      Thread->SignalInfo.CurrentSignalMask.Val = NewMask;
      SyncHostSignalMaskDeferred(Thread, RequiredSignalsMask.load(std::memory_order_relaxed), DeferredCountAtEntry, UseMaskFix);
    }
    if (Thread->Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0 &&
        Thread->SignalInfo.DeferredSignalFrames.empty()) {
      Thread->SignalInfo.DeferredHostMaskOverrideBase = std::numeric_limits<size_t>::max();
    }

    // Wine brackets every server call with a block/restore pair (tens of thousands per second): only the ones made inside a guest
    // signal handler are interesting.
    if (Thread->Thread->CurrentFrame->SignalHandlerRefCounter != 0) {
      SigTrace::Log(Thread->ThreadInfo.TID, SigTrace::ProcMask, how, RawSet, Thread->SignalInfo.CurrentSignalMask.Val);
    }
  }

  if (oldset) {
    *oldset = OldSet;
  }

  if (set && how != SIG_BLOCK && (Thread->SignalInfo.PendingSignals & ~Thread->SignalInfo.CurrentSignalMask.Val) != 0) {
    CheckForPendingSignals(Thread);
  }

  return 0;
}

uint64_t SignalDelegator::GuestSigPending(FEX::HLE::ThreadStateObject* Thread, uint64_t* set, size_t sigsetsize) {
  if (sigsetsize > sizeof(uint64_t)) {
    return -EINVAL;
  }

  *set = Thread->SignalInfo.PendingSignals;

  sigset_t HostSet {};
  if (sigpending(&HostSet) == 0) {
    uint64_t HostSignals {};
    for (size_t i = 0; i < MAX_SIGNALS; ++i) {
      if (sigismember(&HostSet, i + 1)) {
        HostSignals |= (1ULL << i);
      }
    }

    // Merge the real pending signal mask as well
    *set |= HostSignals;
  }
  return 0;
}

uint64_t SignalDelegator::GuestSigSuspend(FEX::HLE::ThreadStateObject* Thread, uint64_t* set, size_t sigsetsize) {
  if (sigsetsize > sizeof(uint64_t)) {
    return -EINVAL;
  }

  const uint64_t IgnoredSignalsMask = ~((1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
  const uint64_t RequiredMask = RequiredSignalsMask.load(std::memory_order_relaxed);

  // Block all maskable non-required signals across the PreviousSuspendMask/PendingSigSuspendRestore update so an
  // arriving async signal cannot race before sigsuspend installs HostSet.
  const uint64_t AllBlockMask = ~(RequiredMask | (1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
  ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &AllBlockMask, nullptr, 8);
  Thread->SignalInfo.CurrentHostSignalMaskValid = false;

  // Backup the mask
  Thread->SignalInfo.PreviousSuspendMask = Thread->SignalInfo.CurrentSignalMask;
  // Set the new mask
  const uint64_t GuestSuspendMask = *set & IgnoredSignalsMask;
  Thread->SignalInfo.CurrentSignalMask.Val = GuestSuspendMask;
  Thread->SignalInfo.PendingSigSuspendRestore = true;

  uint64_t Result = static_cast<uint64_t>(-1);
  int SavedErrno = EINTR;
  const uint64_t HostSuspendMask = GuestSuspendMask & ~RequiredMask;
  if ((Thread->SignalInfo.PendingSignals & ~GuestSuspendMask) != 0) {
    // Unmask HostSuspendMask and deliver software-pending signals immediately rather than blocking in sigsuspend.
    ::syscall(SYS_rt_sigprocmask, SIG_SETMASK, &HostSuspendMask, nullptr, 8);
    CheckForPendingSignals(Thread);
  } else {
    sigset_t HostSet {};
    sigemptyset(&HostSet);
    for (int32_t i = 0; i < MAX_SIGNALS; ++i) {
      if (HostSuspendMask & (1ULL << i)) {
        sigaddset(&HostSet, i + 1);
      }
    }

    Result = sigsuspend(&HostSet);
    SavedErrno = errno;
  }

  // Restore Previous signal mask if no waking handler consumed PendingSigSuspendRestore (or without SignalMaskFix),
  // and resync the kernel mask from sigsuspend's AllBlockMask state.
  {
    FEXCore::DeferredSignalRefCountGuard DeferGuard {Thread->Thread};
    std::atomic_signal_fence(std::memory_order_seq_cst);
    const size_t DeferredCountAtEntry = Thread->SignalInfo.DeferredSignalFrames.size();
    if (Thread->SignalInfo.PendingSigSuspendRestore || !SignalMaskFix()) {
      Thread->SignalInfo.CurrentSignalMask = Thread->SignalInfo.PreviousSuspendMask;
    }
    Thread->SignalInfo.PendingSigSuspendRestore = false;
    Thread->SignalInfo.CurrentHostSignalMaskValid = false;
    SyncHostSignalMaskDeferred(Thread, RequiredSignalsMask.load(std::memory_order_relaxed), DeferredCountAtEntry, SignalMaskFix());
  }
  if (Thread->Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0 &&
      Thread->SignalInfo.DeferredSignalFrames.empty()) {
    Thread->SignalInfo.DeferredHostMaskOverrideBase = std::numeric_limits<size_t>::max();
  }

  CheckForPendingSignals(Thread);

  return Result == -1 ? -SavedErrno : Result;
}

uint64_t SignalDelegator::GuestSigTimedWait(uint64_t* set, siginfo_t* info, const struct timespec* timeout, size_t sigsetsize) {
  uint64_t Result = ::syscall(SYS_rt_sigtimedwait, set, info, timeout, sigsetsize);

  return Result == -1 ? -errno : Result;
}

uint64_t SignalDelegator::GuestSignalFD(int fd, const uint64_t* set, size_t sigsetsize, int flags) {
  if (sigsetsize > sizeof(uint64_t)) {
    return -EINVAL;
  }

  sigset_t HostSet {};
  sigemptyset(&HostSet);

  const uint64_t RequiredMask = RequiredSignalsMask.load(std::memory_order_relaxed);
  for (size_t i = 0; i < MAX_SIGNALS; ++i) {
    if (RequiredMask & (1ULL << i)) {
      // For now skip our internal signals
      continue;
    }

    if (*set & (1ULL << i)) {
      sigaddset(&HostSet, i + 1);
    }
  }

  // XXX: This is a barebones implementation just to get applications that listen for SIGCHLD to work
  // In the future we need our own listern thread that forwards the result
  // Thread is necessary to prevent deadlocks for a thread that has signaled on the same thread listening to the FD and blocking is enabled
  uint64_t Result = signalfd(fd, &HostSet, flags);

  return Result == -1 ? -errno : Result;
}

fextl::unique_ptr<FEX::HLE::SignalDelegator>
CreateSignalDelegator(FEXCore::Context::Context* CTX, const std::string_view ApplicationName, bool SupportsAVX, bool SupportsSVE256) {
  return fextl::make_unique<FEX::HLE::SignalDelegator>(CTX, ApplicationName, SupportsAVX, SupportsSVE256);
}
} // namespace FEX::HLE
