// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/vector.h>

#include <array>
#include <cstdint>
#include <optional>

#if defined(ARCHITECTURE_arm64) && !defined(VIXL_SIMULATOR) && FEXCORE_HAS_PRESERVE_ALL_ATTR && !defined(ARCHITECTURE_arm64ec)
#include <sys/mman.h>

namespace {
class DispatcherTestSyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, true};
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }
};

struct MappedRegion {
  uint8_t* Ptr {static_cast<uint8_t*>(MAP_FAILED)};
  size_t Size {};

  ~MappedRegion() {
    if (Ptr != MAP_FAILED && Size) {
      munmap(Ptr, Size);
    }
  }

  MappedRegion() = default;
  MappedRegion(const MappedRegion&) = delete;
  MappedRegion& operator=(const MappedRegion&) = delete;

  bool Allocate(size_t ReqSize, bool Below4GiB) {
    Size = ReqSize;
    if (!Below4GiB) {
      Ptr = static_cast<uint8_t*>(mmap(nullptr, ReqSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
      return Ptr != MAP_FAILED;
    }

#ifdef MAP_FIXED_NOREPLACE
    for (uintptr_t Hint = 0x20000000ULL; Hint < 0x70000000ULL; Hint += 0x01000000ULL) {
      void* Res = mmap(reinterpret_cast<void*>(Hint), ReqSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (Res != MAP_FAILED) {
        Ptr = static_cast<uint8_t*>(Res);
        return true;
      }
    }
#endif
    void* Res =
      mmap(reinterpret_cast<void*>(0x20000000ULL), ReqSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (Res != MAP_FAILED && (reinterpret_cast<uintptr_t>(Res) + ReqSize) <= 0x1'0000'0000ULL) {
      Ptr = static_cast<uint8_t*>(Res);
      return true;
    }
    if (Res != MAP_FAILED) {
      munmap(Res, ReqSize);
    }
    return false;
  }
};

struct DispatcherFastLookupFixture {
  explicit DispatcherFastLookupFixture(bool Is64Bit)
    : Is64BitMode(Is64Bit) {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, Is64Bit ? "1" : "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLEL2CACHE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_MULTIBLOCK, "0");

    FEXCore::HostFeatures Features {};
    Features.DCacheLineLog2 = 4;
    Features.ProcessFeatures.Is64BitMode = Is64Bit ? 1 : 0;
    Features.SupportsPreserveAllABI = FEXCORE_HAS_PRESERVE_ALL_ATTR;
    Features.ProcessFeatures.SupportsSVE256 = 0;

    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->EnableExitOnHLT();
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
  }

  ~DispatcherFastLookupFixture() {
    for (auto* Thread : Threads) {
      if (Thread) {
        CTX->DestroyThread(Thread);
      }
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  FEXCore::Core::InternalThreadState* CreateInitializedThread(std::array<uint64_t, 64>& CallRetStack, uintptr_t StackTop) {
    auto* Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
    Threads.push_back(Thread);

    auto* Frame = Thread->CurrentFrame;
    auto& GDT = GDTs[Threads.size() - 1];
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = GDT.data();
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = GDT.data();

    Frame->State.cs_idx = Is64BitMode ? FEXCore::Core::CPUState::DEFAULT_USER_CS_SEL : FEXCore::Core::CPUState::DEFAULT_USER32_CS_SEL;
    auto* CS = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.cs_idx);
    FEXCore::Core::CPUState::SetGDTBase(CS, 0);
    FEXCore::Core::CPUState::SetGDTLimit(CS, 0xF'FFFFU);
    CS->L = Is64BitMode ? 1 : 0;
    CS->D = Is64BitMode ? 0 : 1;
    Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*CS);

    Frame->State.ss_idx = FEXCore::Core::CPUState::DEFAULT_USER_DS_SEL;
    auto* SS = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.ss_idx);
    FEXCore::Core::CPUState::SetGDTBase(SS, 0);
    FEXCore::Core::CPUState::SetGDTLimit(SS, 0xF'FFFFU);
    SS->L = 0;
    SS->D = 1;
    Frame->State.ss_cached = 0;

    Frame->State.ds_idx = FEXCore::Core::CPUState::DEFAULT_USER_DS_SEL;
    Frame->State.es_idx = FEXCore::Core::CPUState::DEFAULT_USER_DS_SEL;
    Frame->State.ds_cached = 0;
    Frame->State.es_cached = 0;
    Frame->State.gregs[FEXCore::X86State::REG_RSP] = StackTop;
    Frame->State.callret_sp = reinterpret_cast<uintptr_t>(CallRetStack.data() + CallRetStack.size() - 2);
    return Thread;
  }

  static bool HasL1Entry(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddr) {
    const auto* L1 = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(Thread->LookupCache->GetL1Pointer());
    return L1[Thread->LookupCache->L1Index(GuestAddr)].GuestCode == GuestAddr;
  }

  bool Is64BitMode;
  FEXCore::SignalDelegator SignalDelegator {};
  DispatcherTestSyscallHandler SyscallHandler {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  std::array<std::array<FEXCore::Core::CPUState::gdt_segment, 32>, 4> GDTs {};
  fextl::vector<FEXCore::Core::InternalThreadState*> Threads;
};

constexpr uint32_t EFLAGS_CHECK_MASK = (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_PF_RAW_LOC) |
                                       (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC) |
                                       (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC);
} // namespace

TEST_CASE("Dispatcher - Fast L3 exit SignalDelegatorConfig covers guard exit and miss branch") {
  DispatcherFastLookupFixture Fixture(true);
  const auto& Cfg = Fixture.SignalDelegator.GetConfig();
  CHECK(Cfg.FastLookupInterruptFaultAddress != 0);
  CHECK(Cfg.FastLookupInterruptFaultEnd > Cfg.FastLookupInterruptFaultAddress);
  CHECK(Cfg.FastLookupMissBranchAddress > Cfg.FastLookupInterruptFaultEnd);
}

TEST_CASE("Dispatcher - NoBlock x64 miss backward branch and fast L3 hit preserve all SRA state") {
  DispatcherFastLookupFixture Fixture(true);
  MappedRegion Region;
  REQUIRE(Region.Allocate(0x400000ULL, false));
  uint8_t* const Base = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(Region.Ptr) + 0x1FFFFFULL) & ~uintptr_t {0x1FFFFFULL});

  // Block 1 (offset 0x1000): jmp rax (FF E0)
  // Block 2 (offset 0x101080, aliases Block 1 under XOR L1 hash (Addr ^ (Addr >> 13))): hlt (F4)
  // Block 3 (offset 0x2000): call rax (FF D0); hlt (F4)
  // Block 4 (offset 0x102080, aliases Block 3 under XOR L1 hash): ret (C3)
  const uint64_t Block1RIP = reinterpret_cast<uint64_t>(Base + 0x1000);
  const uint64_t Block2RIP = reinterpret_cast<uint64_t>(Base + 0x101080);
  const uint64_t Block3RIP = reinterpret_cast<uint64_t>(Base + 0x2000);
  const uint64_t Block4RIP = reinterpret_cast<uint64_t>(Base + 0x102080);
  const uint64_t StackTop = reinterpret_cast<uint64_t>(Base + 0xF000);

  Base[0x1000] = 0xFF;
  Base[0x1001] = 0xE0;
  Base[0x101080] = 0xF4;

  Base[0x2000] = 0xFF;
  Base[0x2001] = 0xD0;
  Base[0x2002] = 0xF4;
  Base[0x102080] = 0xC3;

  alignas(16) std::array<uint64_t, 64> CallRet1 {};
  alignas(16) std::array<uint64_t, 64> CallRet2 {};
  auto* Thread1 = Fixture.CreateInitializedThread(CallRet1, StackTop);
  auto* Thread2 = Fixture.CreateInitializedThread(CallRet2, StackTop - 0x1000);

  auto PopulateState = [&](FEXCore::Core::InternalThreadState* Thread, uint64_t Rip, uint64_t RaxTarget, uint64_t Seed, uint32_t EFlags) {
    auto* Frame = Thread->CurrentFrame;
    Frame->State.rip = Rip;
    Frame->State.gregs[FEXCore::X86State::REG_RAX] = RaxTarget;
    for (size_t i = FEXCore::X86State::REG_RCX; i <= FEXCore::X86State::REG_R15; ++i) {
      if (i == FEXCore::X86State::REG_RSP) {
        continue;
      }
      Frame->State.gregs[i] = Seed + (i * 0x0101010101010101ULL);
    }
    for (size_t i = 0; i < 16; ++i) {
      Frame->State.xmm.sse.data[i][0] = Seed ^ (0xA5A5000000000000ULL + i * 0x1111111111111ULL);
      Frame->State.xmm.sse.data[i][1] = (~Seed) ^ (0x5A5A000000000000ULL + i * 0x2222222222222ULL);
    }
    Fixture.CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);
  };

  auto CheckState = [&](FEXCore::Core::InternalThreadState* Thread, uint64_t ExpectedRip, uint64_t ExpectedRax, uint64_t ExpectedRsp,
                        uint64_t Seed, uint32_t ExpectedEFlags) {
    const auto* Frame = Thread->CurrentFrame;
    CHECK(Frame->State.rip == ExpectedRip);
    CHECK(Frame->State.gregs[FEXCore::X86State::REG_RAX] == ExpectedRax);
    CHECK(Frame->State.gregs[FEXCore::X86State::REG_RSP] == ExpectedRsp);
    for (size_t i = FEXCore::X86State::REG_RCX; i <= FEXCore::X86State::REG_R15; ++i) {
      if (i == FEXCore::X86State::REG_RSP) {
        continue;
      }
      CHECK(Frame->State.gregs[i] == (Seed + (i * 0x0101010101010101ULL)));
    }
    for (size_t i = 0; i < 16; ++i) {
      CHECK(Frame->State.xmm.sse.data[i][0] == (Seed ^ (0xA5A5000000000000ULL + i * 0x1111111111111ULL)));
      CHECK(Frame->State.xmm.sse.data[i][1] == ((~Seed) ^ (0x5A5A000000000000ULL + i * 0x2222222222222ULL)));
    }
    const uint32_t GotFlags = Fixture.CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);
    CHECK((GotFlags & EFLAGS_CHECK_MASK) == (ExpectedEFlags & EFLAGS_CHECK_MASK));
    CHECK(Frame->State.DeferredSignalRefCount.Load() == 0);
  };

  // Thread1 misses L3, compiles Block1 & Block2, and takes backward b(&l_Done).
  constexpr uint32_t Flags1 = (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_PF_RAW_LOC) |
                              (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC) |
                              (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC);
  PopulateState(Thread1, Block1RIP, Block2RIP, 0x1122334455667788ULL, Flags1);
  Fixture.CTX->ExecuteThread(Thread1);
  CheckState(Thread1, Block2RIP, Block2RIP, StackTop, 0x1122334455667788ULL, Flags1);

  // Thread2 has an empty L1 and L2 disabled: both Block1 and Block2 enter NoBlock -> Fast L3 Hit.
  size_t CompiledCountBefore = 0;
  {
    auto lk = Thread1->LookupCache->AcquireReadLock();
    CompiledCountBefore = Thread1->LookupCache->Shared->BlockList.size();
  }
  REQUIRE_FALSE(Fixture.HasL1Entry(Thread2, Block1RIP));
  REQUIRE_FALSE(Fixture.HasL1Entry(Thread2, Block2RIP));

  constexpr uint32_t Flags2 = (1U << FEXCore::X86State::RFLAG_PF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) |
                              (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC);
  PopulateState(Thread2, Block1RIP, Block2RIP, 0xCAFEBABE12340000ULL, Flags2);
  Fixture.CTX->ExecuteThread(Thread2);
  CheckState(Thread2, Block2RIP, Block2RIP, StackTop - 0x1000, 0xCAFEBABE12340000ULL, Flags2);
  CHECK(Fixture.HasL1Entry(Thread2, Block2RIP));
  {
    auto lk = Thread1->LookupCache->AcquireReadLock();
    CHECK(Thread1->LookupCache->Shared->BlockList.size() == CompiledCountBefore);
  }

  // Exercise CALL/RET (callret_sp preservation) through NoBlock l_Miss and Fast L3 Hit.
  const uint64_t InitialCallRetSP2 = Thread2->CurrentFrame->State.callret_sp;
  PopulateState(Thread1, Block3RIP, Block4RIP, 0x0F0E0D0C0B0A0908ULL, Flags1);
  Fixture.CTX->ExecuteThread(Thread1);
  CHECK(Thread1->CurrentFrame->State.rip == Block3RIP + 2);

  PopulateState(Thread2, Block3RIP, Block4RIP, 0x123456789ABCDEF0ULL, Flags2);
  Fixture.CTX->ExecuteThread(Thread2);
  CheckState(Thread2, Block3RIP + 2, Block4RIP, StackTop - 0x1000, 0x123456789ABCDEF0ULL, Flags2);
  CHECK(Thread2->CurrentFrame->State.callret_sp == InitialCallRetSP2);
}

TEST_CASE("Dispatcher - NoBlock x32 miss backward branch and fast L3 hit preserve all SRA state") {
  DispatcherFastLookupFixture Fixture(false);
  MappedRegion Region;
  REQUIRE(Region.Allocate(0x400000ULL, true));
  uint8_t* const Base = reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(Region.Ptr) + 0x1FFFFFULL) & ~uintptr_t {0x1FFFFFULL});

  const uint64_t Block1RIP = reinterpret_cast<uint64_t>(Base + 0x1000);
  const uint64_t Block2RIP = reinterpret_cast<uint64_t>(Base + 0x101080);
  const uint64_t StackTop = reinterpret_cast<uint64_t>(Base + 0xF000);
  REQUIRE(Block2RIP < 0x1'0000'0000ULL);

  // jmp eax (FF E0) -> hlt (F4)
  Base[0x1000] = 0xFF;
  Base[0x1001] = 0xE0;
  Base[0x101080] = 0xF4;

  alignas(16) std::array<uint64_t, 64> CallRet1 {};
  alignas(16) std::array<uint64_t, 64> CallRet2 {};
  auto* Thread1 = Fixture.CreateInitializedThread(CallRet1, StackTop);
  auto* Thread2 = Fixture.CreateInitializedThread(CallRet2, StackTop - 0x1000);

  auto PopulateX32 = [&](FEXCore::Core::InternalThreadState* Thread, uint32_t Seed, uint32_t EFlags) {
    auto* Frame = Thread->CurrentFrame;
    Frame->State.rip = Block1RIP;
    Frame->State.gregs[FEXCore::X86State::REG_RAX] = Block2RIP;
    for (size_t i = FEXCore::X86State::REG_RCX; i <= FEXCore::X86State::REG_RDI; ++i) {
      if (i == FEXCore::X86State::REG_RSP) {
        continue;
      }
      Frame->State.gregs[i] = static_cast<uint32_t>(Seed + i * 0x11110001U);
    }
    for (size_t i = 0; i < 8; ++i) {
      Frame->State.xmm.sse.data[i][0] = Seed ^ (0xDEAD000000000000ULL + i * 0x10101010101ULL);
      Frame->State.xmm.sse.data[i][1] = (~static_cast<uint64_t>(Seed)) ^ (0xBEEF000000000000ULL + i * 0x20202020202ULL);
    }
    Fixture.CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);
  };

  auto CheckX32 = [&](FEXCore::Core::InternalThreadState* Thread, uint64_t ExpectedRsp, uint32_t Seed, uint32_t ExpectedEFlags) {
    const auto* Frame = Thread->CurrentFrame;
    CHECK(Frame->State.rip == Block2RIP);
    CHECK(static_cast<uint32_t>(Frame->State.gregs[FEXCore::X86State::REG_RAX]) == static_cast<uint32_t>(Block2RIP));
    CHECK(static_cast<uint32_t>(Frame->State.gregs[FEXCore::X86State::REG_RSP]) == static_cast<uint32_t>(ExpectedRsp));
    for (size_t i = FEXCore::X86State::REG_RCX; i <= FEXCore::X86State::REG_RDI; ++i) {
      if (i == FEXCore::X86State::REG_RSP) {
        continue;
      }
      CHECK(static_cast<uint32_t>(Frame->State.gregs[i]) == static_cast<uint32_t>(Seed + i * 0x11110001U));
    }
    for (size_t i = 0; i < 8; ++i) {
      CHECK(Frame->State.xmm.sse.data[i][0] == (Seed ^ (0xDEAD000000000000ULL + i * 0x10101010101ULL)));
      CHECK(Frame->State.xmm.sse.data[i][1] == ((~static_cast<uint64_t>(Seed)) ^ (0xBEEF000000000000ULL + i * 0x20202020202ULL)));
    }
    const uint32_t GotFlags = Fixture.CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);
    CHECK((GotFlags & EFLAGS_CHECK_MASK) == (ExpectedEFlags & EFLAGS_CHECK_MASK));
    CHECK(Frame->State.DeferredSignalRefCount.Load() == 0);
  };

  constexpr uint32_t Flags1 = (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_PF_RAW_LOC) |
                              (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC);
  PopulateX32(Thread1, 0x33445566U, Flags1);
  Fixture.CTX->ExecuteThread(Thread1);
  CheckX32(Thread1, StackTop, 0x33445566U, Flags1);

  size_t CompiledCountBefore = 0;
  {
    auto lk = Thread1->LookupCache->AcquireReadLock();
    CompiledCountBefore = Thread1->LookupCache->Shared->BlockList.size();
  }
  REQUIRE_FALSE(Fixture.HasL1Entry(Thread2, Block1RIP));

  constexpr uint32_t Flags2 = (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) |
                              (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC);
  PopulateX32(Thread2, 0x778899AAU, Flags2);
  Fixture.CTX->ExecuteThread(Thread2);
  CheckX32(Thread2, StackTop - 0x1000, 0x778899AAU, Flags2);
  {
    auto lk = Thread1->LookupCache->AcquireReadLock();
    CHECK(Thread1->LookupCache->Shared->BlockList.size() == CompiledCountBefore);
  }
}
#endif
