// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/fextl/memory.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <sys/mman.h>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
class TestSyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, true};
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }
};

struct SyncCodeBufferFixture {
  SyncCodeBufferFixture() {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

    FEXCore::HostFeatures Features {};
    Features.DCacheLineLog2 = 4;
    Features.ProcessFeatures.Is64BitMode = 1;

    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    CTXImpl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
    Thread1 = CTX->CreateThread(nullptr);
    Thread2 = CTX->CreateThread(nullptr);
    REQUIRE(Thread1 != nullptr);
    REQUIRE(Thread2 != nullptr);

    auto* Frame = Thread2->CurrentFrame;
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &GDT[0];
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &GDT[0];
    Frame->State.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
    auto* CS = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.cs_idx);
    FEXCore::Core::CPUState::SetGDTBase(CS, 0);
    FEXCore::Core::CPUState::SetGDTLimit(CS, 0xF'FFFFU);
    Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*CS);
    CS->L = 1;
    CS->D = 0;
  }

  ~SyncCodeBufferFixture() {
    if (Thread2) {
      CTX->DestroyThread(Thread2);
    }
    if (Thread1) {
      CTX->DestroyThread(Thread1);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  FEXCore::Core::CPUState::gdt_segment GDT[32] {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Context::ContextImpl* CTXImpl {};
  FEXCore::Core::InternalThreadState* Thread1 {};
  FEXCore::Core::InternalThreadState* Thread2 {};
};
} // namespace

TEST_CASE_METHOD(SyncCodeBufferFixture, "CPUBackend - SyncCodeBufferUpdate migrates idle thread and releases superseded CodeBuffer") {
  std::weak_ptr<FEXCore::CPU::CodeBuffer> WeakBufferA = CTXImpl->GetLatest();
  const auto* SharedA = Thread1->LookupCache->Shared;
  REQUIRE(SharedA != nullptr);
  REQUIRE(Thread2->LookupCache->Shared == SharedA);

  const std::array<uint64_t, 1> Pages {0x10000ULL};
  Thread2->LookupCache->AddBlockMapping(Thread2, 0x10000ULL, Pages, reinterpret_cast<void*>(0x12340000ULL));
  REQUIRE(Thread2->LookupCache->FindBlock(Thread2, 0x10000ULL) == 0x12340000ULL);

  // Thread1 rotates to a new shared CodeBuffer.
  Thread1->CPUBackend->ClearCache();
  REQUIRE(Thread1->LookupCache->Shared != SharedA);
  REQUIRE(Thread2->LookupCache->Shared == SharedA);
  REQUIRE_FALSE(WeakBufferA.expired());

  // Syncing Thread2 migrates its Shared pointer, drops the last ref to Buffer A, and returns false on repeat.
  CHECK(Thread2->CPUBackend->SyncCodeBufferUpdate());
  CHECK(Thread2->LookupCache->Shared == Thread1->LookupCache->Shared);
  CHECK(WeakBufferA.expired());
  CHECK(Thread2->LookupCache->FindBlock(Thread2, 0x10000ULL) == 0);
  CHECK_FALSE(Thread2->CPUBackend->SyncCodeBufferUpdate());
}

TEST_CASE_METHOD(SyncCodeBufferFixture, "CompileBlock - SyncCodeBufferUpdate prevents stale L3 hits across CodeBuffer rotation") {
  void* GuestPage = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE(GuestPage != MAP_FAILED);
  const auto GuestRIP = reinterpret_cast<uint64_t>(GuestPage);
  *static_cast<uint8_t*>(GuestPage) = 0xC3; // ret

  std::weak_ptr<FEXCore::CPU::CodeBuffer> WeakBufferA = CTXImpl->GetLatest();
  auto* SharedA = Thread2->LookupCache->Shared;
  {
    // Populate only Buffer A's L3 (not Thread2's L1/L2) with a sentinel host pointer.
    auto lk = SharedA->AcquireWriteLock();
    const std::array<uint64_t, 1> Pages {GuestRIP & ~0xFFFULL};
    SharedA->AddBlockMapping(GuestRIP, Pages, reinterpret_cast<void*>(0xCAFE0000ULL), lk);
  }

  // Rotate shared CodeBuffer on Thread1; Thread2 stays idle on Buffer A until CompileRIP.
  Thread1->CPUBackend->ClearCache();
  REQUIRE(Thread1->LookupCache->Shared != SharedA);
  REQUIRE(Thread2->LookupCache->Shared == SharedA);
  REQUIRE_FALSE(WeakBufferA.expired());

  // CompileRIP must sync Thread2 to Buffer B before L3 lookup, releasing Buffer A and compiling into Buffer B.
  CTX->CompileRIP(Thread2, GuestRIP);

  auto BufferB = CTXImpl->GetLatest();
  const uintptr_t CompiledHost = Thread2->LookupCache->FindBlock(Thread2, GuestRIP);
  const auto BufferBBase = reinterpret_cast<uintptr_t>(BufferB->GetBufferBase());

  CHECK(Thread2->LookupCache->Shared == BufferB->LookupCache.get());
  CHECK(WeakBufferA.expired());
  CHECK(CompiledHost != 0);
  CHECK(CompiledHost != 0xCAFE0000ULL);
  CHECK(CompiledHost >= BufferBBase);
  CHECK(CompiledHost < BufferBBase + BufferB->UsableSize());

  munmap(GuestPage, 4096);
}

TEST_CASE_METHOD(SyncCodeBufferFixture, "LookupExistingBlockFast - syncs rotated CodeBuffer before L3 lookup") {
  std::weak_ptr<FEXCore::CPU::CodeBuffer> WeakBufferA = CTXImpl->GetLatest();
  auto* SharedA = Thread2->LookupCache->Shared;
  constexpr uint64_t GuestRIP = 0x70000ULL;
  {
    auto lk = SharedA->AcquireWriteLock();
    const std::array<uint64_t, 1> Pages {GuestRIP};
    SharedA->AddBlockMapping(GuestRIP, Pages, reinterpret_cast<void*>(0xCAFE0000ULL), lk);
  }

  Thread2->CurrentFrame->State.InlineJITBlockHeader = 0xDEADBEEF0000ULL;
  Thread2->CurrentFrame->State.rip = GuestRIP;

  Thread1->CurrentFrame->State.InlineJITBlockHeader = 0xCAFEBABE0000ULL;
  Thread1->CPUBackend->ClearCache();
  CHECK(Thread1->CurrentFrame->State.InlineJITBlockHeader == 0);
  REQUIRE(Thread1->LookupCache->Shared != SharedA);
  REQUIRE(Thread2->LookupCache->Shared == SharedA);
  REQUIRE_FALSE(WeakBufferA.expired());

  // LookupExistingBlockFast must sync Thread2 to Buffer B before L3 lookup,
  // clear Thread2's stale InlineJITBlockHeader into Buffer A, release Buffer A, and return 0.
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread2->CurrentFrame, GuestRIP) == 0);
  CHECK(Thread2->LookupCache->Shared == Thread1->LookupCache->Shared);
  CHECK(WeakBufferA.expired());
  CHECK(Thread2->CurrentFrame->State.InlineJITBlockHeader == 0);
  CHECK(CTX->RestoreRIPFromHostPC(Thread2, 0x1234ULL) == GuestRIP);
  CHECK(Thread2->CurrentFrame->State.DeferredSignalRefCount.Load() == 0);
}

TEST_CASE("CodeBuffer - 512 MiB 4x128 MiB zoned allocation never spans zone boundaries") {
  constexpr size_t ZoneSize = FEXCore::CPU::CodeBuffer::ZONE_SIZE;
  FEXCore::CPU::CodeBuffer Buffer(ZoneSize * 4, false);

  REQUIRE(Buffer.NumZones() == 4);
  REQUIRE(Buffer.ZoneBytes() == ZoneSize);
  REQUIRE(Buffer.TotalAllocationSize() == ZoneSize * 4);
  REQUIRE(Buffer.UsableSize() == ZoneSize * 4 - FEXCore::Utils::FEX_PAGE_SIZE);

  // Fill Zone 0 almost to its boundary, then ensure an allocation that would straddle moves to Zone 1.
  auto A0 = Buffer.AtomicAllocateBuffer(ZoneSize - 64);
  REQUIRE(A0.BufferAllocationOffset == Buffer.ZoneBegin(0));

  auto A1 = Buffer.AtomicAllocateBuffer(128);
  REQUIRE(A1.BufferAllocationOffset == Buffer.ZoneBegin(1));
  CHECK(A1.BufferAllocationOffset + 128 <= Buffer.ZoneCodeEnd(1));

  // Exact fill of remaining Zone 1 places the following allocation at Zone 2.
  auto A1Rest = Buffer.AtomicAllocateBuffer(ZoneSize - 128);
  REQUIRE(A1Rest.BufferAllocationOffset == Buffer.ZoneBegin(1) + 128);

  auto A2 = Buffer.AtomicAllocateBuffer(64);
  REQUIRE(A2.BufferAllocationOffset == Buffer.ZoneBegin(2));

  // Skip Zone 2 -> Zone 3 and verify the guard page cap at the end of Zone 3.
  auto A2Rest = Buffer.AtomicAllocateBuffer(ZoneSize - 128);
  REQUIRE(A2Rest.BufferAllocationOffset == Buffer.ZoneBegin(2) + 64);

  CHECK(Buffer.AtomicAllocateBuffer(ZoneSize).BufferAllocationOffset == nullptr);
  auto A3 = Buffer.AtomicAllocateBuffer(ZoneSize - FEXCore::Utils::FEX_PAGE_SIZE);
  REQUIRE(A3.BufferAllocationOffset == Buffer.ZoneBegin(3));
  CHECK(Buffer.AtomicAllocateBuffer(16).BufferAllocationOffset == nullptr);
  CHECK(Buffer.AtomicAllocateBuffer(ZoneSize + 16).BufferAllocationOffset == nullptr);

  Buffer.Reset();
  auto AfterReset = Buffer.AtomicAllocateBuffer(32);
  CHECK(AfterReset.BufferAllocationOffset == Buffer.ZoneBegin(0));

  FEXCore::CPU::CodeBuffer SmallBuffer(1024 * 1024 * 16, false);
  CHECK(SmallBuffer.NumZones() == 1);
  CHECK(SmallBuffer.ZoneBytes() == 1024 * 1024 * 16);
  CHECK(SmallBuffer.AtomicAllocateBuffer(1024).BufferAllocationOffset == SmallBuffer.ZoneBegin(0));
}

#ifndef _WIN32
TEST_CASE_METHOD(SyncCodeBufferFixture, "ForkableCodeBufferLocks - LockBeforeFork and UnlockAfterFork do not deadlock") {
  auto Prev = CTXImpl->GetLatest();
  REQUIRE(Prev != nullptr);

  CTXImpl->LockBeforeFork(Thread1);
  pid_t Pid = fork();
  REQUIRE(Pid >= 0);
  if (Pid == 0) {
    CTXImpl->UnlockAfterFork(Thread1, /*Child=*/true);
    auto ChildBuf = CTXImpl->StartLargerCodeBuffer(Prev);
    auto Latest = CTXImpl->GetLatest();
    _exit((ChildBuf && Latest == ChildBuf && ChildBuf != Prev) ? 0 : 1);
  }

  CTXImpl->UnlockAfterFork(Thread1, /*Child=*/false);
  int Status = 0;
  REQUIRE(waitpid(Pid, &Status, 0) == Pid);
  REQUIRE(WIFEXITED(Status));
  CHECK(WEXITSTATUS(Status) == 0);

  auto ParentBuf = CTXImpl->StartLargerCodeBuffer(Prev);
  CHECK(ParentBuf != nullptr);
  CHECK(ParentBuf != Prev);
}
#endif
