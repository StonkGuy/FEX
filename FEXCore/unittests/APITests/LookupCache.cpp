// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/vector.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <thread>
#include <unordered_map>
#include <vector>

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

struct LookupCacheTestFixture {
  LookupCacheTestFixture() {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHEINCREASECOUNTHEURISTIC, "250");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHEDECREASECOUNTHEURISTIC, "50");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLEL2CACHE, "0");

    FEXCore::HostFeatures Features {};
    Features.DCacheLineLog2 = 4;
    Features.ProcessFeatures.Is64BitMode = 1;

    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
  }

  ~LookupCacheTestFixture() {
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  FEXCore::LookupCache* Cache() const {
    return Thread->LookupCache.get();
  }

  static_assert(sizeof(FEXCore::LookupCache::LookupCacheEntry) == 16);

  bool HasL1Entry(uint64_t GuestAddress, uintptr_t ExpectedHost = 0) const {
    const auto Mask = Cache()->GetScaledL1PointerMask() >> 4;
    const auto ExpectedIndex = (GuestAddress ^ (GuestAddress >> 13)) & Mask;
    REQUIRE(Cache()->L1Index(GuestAddress) == ExpectedIndex);
    const auto* L1 = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(Cache()->GetL1Pointer());
    const auto& Entry = L1[ExpectedIndex];
    if (Entry.GuestCode != GuestAddress) {
      return false;
    }
    return ExpectedHost == 0 || Entry.HostCode == ExpectedHost;
  }

  bool HasL2Entry(uint64_t GuestAddress, uintptr_t ExpectedHost = 0) const {
    const auto MaskedAddr = GuestAddress & (Cache()->GetVirtualMemorySize() - 1);
    const auto PageIndex = MaskedAddr >> 12;
    const auto PageOffset = MaskedAddr & 0x0FFF;
    const auto* Pointers = reinterpret_cast<const uintptr_t*>(Cache()->GetPagePointer());
    const auto LocalPagePointer = Pointers[PageIndex];
    if (!LocalPagePointer) {
      return false;
    }
    const auto* BlockPointers = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(LocalPagePointer);
    if (BlockPointers[PageOffset].GuestCode != GuestAddress) {
      return false;
    }
    return ExpectedHost == 0 || BlockPointers[PageOffset].HostCode == ExpectedHost;
  }

  // Add a mapping and populate both L1 and L2 (by triggering an L1 collision then looking up through L3).
  void InsertAndCacheInL1L2(uint64_t GuestAddress, std::span<const uint64_t> CodePages, uintptr_t HostAddress) {
    {
      auto wlk = Cache()->AcquireWriteLock(Thread);
      const std::array<uint64_t, 1> EntryPoints {GuestAddress};
      for (const uint64_t Page : CodePages) {
        Cache()->AddBlockExecutableRange(EntryPoints, Page, FEXCore::Utils::FEX_PAGE_SIZE, wlk);
      }
      Cache()->AddBlockMapping(GuestAddress, CodePages, reinterpret_cast<void*>(HostAddress), wlk);
    }
    // Evict GuestAddress from L1 using an address aliasing to the same (Addr ^ (Addr >> 13)) & Mask slot across all L1 sizes.
    const uint64_t CollidingAddress = GuestAddress ^ (1ULL << 33);
    const std::array<uint64_t, 1> CollidingPages {CollidingAddress & ~0xFFFULL};
    {
      auto wlk = Cache()->AcquireWriteLock(Thread);
      const std::array<uint64_t, 1> CollidingEntries {CollidingAddress};
      Cache()->AddBlockExecutableRange(CollidingEntries, CollidingPages[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
      Cache()->AddBlockMapping(CollidingAddress, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL), wlk);
    }
    REQUIRE(Cache()->FindBlock(Thread, GuestAddress) == HostAddress);
    REQUIRE(HasL1Entry(GuestAddress, HostAddress));
    REQUIRE(HasL2Entry(GuestAddress, HostAddress));
  }

  bool InvalidateSharedAndThreadCache(uint64_t Start, uint64_t Length) {
    const auto Res = Cache()->Shared->InvalidateRange(Start, Length, /*ReclaimRetiredFastL3=*/true);
    return Cache()->InvalidateCacheRangeNoLock(Start, Length, Res);
  }

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Core::InternalThreadState* Thread {};
};
} // namespace

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - InvalidateCacheRange length zero") {
  const std::array<uint64_t, 1> PageZero {0x0000ULL};
  const std::array<uint64_t, 1> PageTen {0x10000ULL};
  InsertAndCacheInL1L2(0x0100ULL, PageZero, 0x100100ULL);
  InsertAndCacheInL1L2(0x10080ULL, PageTen, 0x110080ULL);

  // Length == 0 must be a no-op even when Start == 0 (regression guard for (0 + 0 - 1) >> 12 wrap).
  CHECK_FALSE(InvalidateSharedAndThreadCache(0, 0));
  CHECK_FALSE(InvalidateSharedAndThreadCache(0x10000ULL, 0));
  CHECK(HasL1Entry(0x0100ULL, 0x100100ULL));
  CHECK(HasL2Entry(0x0100ULL, 0x100100ULL));
  CHECK(HasL1Entry(0x10080ULL, 0x110080ULL));
  CHECK(HasL2Entry(0x10080ULL, 0x110080ULL));
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - InvalidateCacheRange small and multi-page ranges") {
  const std::array<uint64_t, 1> P1 {0x10000ULL};
  const std::array<uint64_t, 1> P2 {0x20000ULL};
  const std::array<uint64_t, 1> P3 {0x21000ULL};
  const std::array<uint64_t, 1> P4 {0x40000ULL};
  const std::array<uint64_t, 1> P5 {0x50000ULL};
  const std::array<uint64_t, 2> PMulti {0x60000ULL, 0x61000ULL};

  InsertAndCacheInL1L2(0x10010ULL, P1, 0x210000ULL);
  InsertAndCacheInL1L2(0x20020ULL, P2, 0x220000ULL);
  InsertAndCacheInL1L2(0x21030ULL, P3, 0x230000ULL);
  InsertAndCacheInL1L2(0x40040ULL, P4, 0x240000ULL);
  InsertAndCacheInL1L2(0x50050ULL, P5, 0x250000ULL);
  InsertAndCacheInL1L2(0x60060ULL, PMulti, 0x260000ULL);

  // Disjoint small range: misses without invalidating anything.
  CHECK_FALSE(InvalidateSharedAndThreadCache(0x70000ULL, 0x2000ULL));

  // Small range: point-lookup path in Shared->CodePages.
  CHECK(InvalidateSharedAndThreadCache(0x20000ULL, 0x2000ULL));
  CHECK_FALSE(HasL1Entry(0x20020ULL));
  CHECK_FALSE(HasL2Entry(0x20020ULL));
  CHECK_FALSE(HasL1Entry(0x21030ULL));
  CHECK_FALSE(HasL2Entry(0x21030ULL));
  CHECK(HasL2Entry(0x10010ULL, 0x210000ULL));
  CHECK(HasL2Entry(0x40040ULL, 0x240000ULL));
  CHECK(HasL2Entry(0x50050ULL, 0x250000ULL));
  CHECK(HasL2Entry(0x60060ULL, 0x260000ULL));

  // Re-invalidating the already-erased range must return false.
  CHECK_FALSE(InvalidateSharedAndThreadCache(0x20000ULL, 0x2000ULL));

  // Invalidating only the second page of a multi-page block invalidates the block in L1/L2.
  CHECK(InvalidateSharedAndThreadCache(0x61000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(0x60060ULL));
  CHECK_FALSE(HasL2Entry(0x60060ULL));
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - InvalidateCacheRange huge range and overflow") {
  const std::array<uint64_t, 1> P1 {0x10000ULL};
  const std::array<uint64_t, 1> P5 {0x50000ULL};
  const uint64_t TopPage = 0xFFFF'FFFF'FFFF'F000ULL;
  const uint64_t TopAddr = 0xFFFF'FFFF'FFFF'F080ULL;
  const std::array<uint64_t, 1> PTop {TopPage};

  InsertAndCacheInL1L2(0x10010ULL, P1, 0x310000ULL);
  InsertAndCacheInL1L2(0x50050ULL, P5, 0x350000ULL);
  InsertAndCacheInL1L2(TopAddr, PTop, 0x390000ULL);

  // Large range scan path.
  CHECK(InvalidateSharedAndThreadCache(0x00000ULL, 0x40000ULL));
  CHECK_FALSE(HasL1Entry(0x10010ULL));
  CHECK_FALSE(HasL2Entry(0x10010ULL));
  CHECK(HasL2Entry(0x50050ULL, 0x350000ULL));
  CHECK(HasL2Entry(TopAddr, 0x390000ULL));

  // Overflowing Start + Length at top of 64-bit space must clamp cleanly.
  CHECK(InvalidateSharedAndThreadCache(TopPage, 0x2000ULL));
  CHECK_FALSE(HasL1Entry(TopAddr));
  CHECK_FALSE(HasL2Entry(TopAddr));
  CHECK(HasL2Entry(0x50050ULL, 0x350000ULL));

  // Huge overflowing range spanning UINT64_MAX.
  CHECK(InvalidateSharedAndThreadCache(0x40000ULL, UINT64_MAX));
  CHECK_FALSE(HasL1Entry(0x50050ULL));
  CHECK_FALSE(HasL2Entry(0x50050ULL));
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - UpdateDynamicL1Stats 1/1024 steady_clock sampling") {
  constexpr size_t InitialScaledMask = (8192 - 1) << 4;
  constexpr size_t QuadrupledScaledMask = (32768 - 1) << 4;
  constexpr size_t Step2ScaledMask = (131072 - 1) << 4;
  constexpr size_t MaxScaledMask = (524288 - 1) << 4;
  REQUIRE(Cache()->GetScaledL1PointerMask() == InitialScaledMask);

  // 2047 hits within < 250ms: hit #1024 checks steady_clock, sees Period < 250ms, and keeps L2L3CacheHits == 1024 without resetting.
  for (size_t i = 0; i < 2047; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x1000ULL + i * 16, 0x400000ULL + i * 16);
  }
  CHECK(Cache()->GetScaledL1PointerMask() == InitialScaledMask);

  // Sleep past SamplePeriod (250ms); the 2048th hit scales 4x (8192 -> 32768).
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  constexpr uint64_t FinalGuest = 0x2000ULL;
  constexpr uint64_t FinalHost = 0xDEAD0000ULL;
  Cache()->UpdateDynamicL1Stats(Thread, FinalGuest, FinalHost);

  CHECK(Cache()->GetScaledL1PointerMask() == QuadrupledScaledMask);
  CHECK(Thread->CurrentFrame->State.L1Mask == QuadrupledScaledMask);
  CHECK(HasL1Entry(FinalGuest, FinalHost));

  // Subsequent 1024 hits within < 250ms after the reset do not trigger another scale step.
  for (size_t i = 0; i < 1024; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x3000ULL + i * 16, 0x500000ULL + i * 16);
  }
  CHECK(Cache()->GetScaledL1PointerMask() == QuadrupledScaledMask);

  // Next 250ms sample grows 4x (32768 -> 131072), then to the 524288 cap, and subsequent samples remain capped.
  for (size_t i = 0; i < 1023; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x4000ULL + i * 16, 0x600000ULL + i * 16);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Cache()->UpdateDynamicL1Stats(Thread, 0x5000ULL, 0xBEEF0000ULL);
  CHECK(Cache()->GetScaledL1PointerMask() == Step2ScaledMask);
  CHECK(Thread->CurrentFrame->State.L1Mask == Step2ScaledMask);

  for (size_t i = 0; i < 1023; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x5800ULL + i * 16, 0x680000ULL + i * 16);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Cache()->UpdateDynamicL1Stats(Thread, 0x5E00ULL, 0xF00D0000ULL);
  CHECK(Cache()->GetScaledL1PointerMask() == MaxScaledMask);
  CHECK(Thread->CurrentFrame->State.L1Mask == MaxScaledMask);

  for (size_t i = 0; i < 1023; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x6000ULL + i * 16, 0x700000ULL + i * 16);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Cache()->UpdateDynamicL1Stats(Thread, 0x7000ULL, 0xCAFE0000ULL);
  CHECK(Cache()->GetScaledL1PointerMask() == MaxScaledMask);
}

TEST_CASE_METHOD(LookupCacheTestFixture, "GuestToHostMap - ClearCache resets BlockLinks, BlockList, and CodePages") {
  auto* Shared = Cache()->Shared;
  REQUIRE(Shared != nullptr);

  const std::array<uint64_t, 2> Pages {0x10000ULL, 0x11000ULL};
  const std::array<uint64_t, 1> EntryPoints {0x10020ULL};
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    CHECK(Shared->AddBlockExecutableRange(EntryPoints, Pages[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk));
    CHECK(Shared->AddBlockExecutableRange(EntryPoints, Pages[1], FEXCore::Utils::FEX_PAGE_SIZE, wlk));
    Shared->AddBlockMapping(0x10020ULL, Pages, reinterpret_cast<void*>(0x12340000ULL), wlk);
    Shared->AddBlockLink(0x10020ULL, nullptr, +[](FEXCore::Context::ExitFunctionLinkData*) {}, wlk);
  }

  REQUIRE(Shared->CodePages.size() == 2);
  REQUIRE(Shared->BlockList.size() == 1);
  REQUIRE(Shared->BlockLinks->size() == 1);

  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->ClearCache(wlk);
  }

  CHECK(Shared->CodePages.empty());
  CHECK(Shared->BlockList.empty());
  CHECK(Shared->BlockLinks->empty());

  // Re-populating after ClearCache must continue to work cleanly.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    CHECK(Shared->AddBlockExecutableRange(EntryPoints, Pages[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk));
    Shared->AddBlockMapping(0x10020ULL, Pages, reinterpret_cast<void*>(0x56780000ULL), wlk);
    Shared->AddBlockLink(0x10020ULL, nullptr, +[](FEXCore::Context::ExitFunctionLinkData*) {}, wlk);
  }
  CHECK(Cache()->FindBlock(Thread, 0x10020ULL) == 0x56780000ULL);
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - L1Index hash avoids 8KiB alignment aliasing") {
  // Addresses separated by 8 KiB (MIN_L1_ENTRIES = 8192) previously all aliased to slot 0.
  // With (Addr ^ (Addr >> 13)) & Mask, all 16 map to distinct L1 slots simultaneously.
  constexpr uint64_t BaseGuest = 0x10000ULL;
  for (size_t i = 0; i < 16; ++i) {
    const uint64_t Guest = BaseGuest + i * 0x2000ULL;
    const std::array<uint64_t, 1> Pages {Guest & ~0xFFFULL};
    Cache()->AddBlockMapping(Thread, Guest, Pages, reinterpret_cast<void*>(0x600000ULL + i * 0x100));
  }

  for (size_t i = 0; i < 16; ++i) {
    const uint64_t Guest = BaseGuest + i * 0x2000ULL;
    const uintptr_t ExpectedHost = 0x600000ULL + i * 0x100;
    CHECK(HasL1Entry(Guest, ExpectedHost));
    CHECK(Cache()->FindBlock(Thread, Guest) == ExpectedHost);
  }

  // Verify hash identity and non-aliasing at 1<<13 vs aliasing at 1<<33.
  CHECK(Cache()->L1Index(BaseGuest) != Cache()->L1Index(BaseGuest ^ (1ULL << 13)));
  CHECK(Cache()->L1Index(BaseGuest) == Cache()->L1Index(BaseGuest ^ (1ULL << 33)));

  // Range invalidation clears the matching L1 entries via L1Index.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    for (size_t i = 0; i < 4; ++i) {
      const uint64_t Guest = BaseGuest + i * 0x2000ULL;
      Cache()->AddBlockExecutableRange(std::array {Guest}, Guest & ~0xFFFULL, FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    }
  }
  CHECK(InvalidateSharedAndThreadCache(BaseGuest, 0x2000ULL * 4));
  for (size_t i = 0; i < 4; ++i) {
    CHECK_FALSE(HasL1Entry(BaseGuest + i * 0x2000ULL));
  }
  for (size_t i = 4; i < 16; ++i) {
    CHECK(HasL1Entry(BaseGuest + i * 0x2000ULL, 0x600000ULL + i * 0x100));
  }
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - LookupExistingBlockFast L3 hit, conflict re-hit, and miss") {
  auto* CTXImpl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
  constexpr uint64_t GuestAddr = 0x90010ULL;
  constexpr uintptr_t HostAddr = 0xFACE0000ULL;
  const std::array<uint64_t, 1> Pages {0x90000ULL};

  // Uncached block misses cleanly and leaves DeferredSignalRefCount balanced.
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == 0);
  CHECK(Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0);

  // Populate only Shared L3 (bypassing thread-local L1/L2).
  {
    auto lk = Cache()->Shared->AcquireWriteLock();
    Cache()->Shared->AddBlockExecutableRange(std::array {GuestAddr}, 0x90000ULL, FEXCore::Utils::FEX_PAGE_SIZE, lk);
    Cache()->Shared->AddBlockMapping(GuestAddr, Pages, reinterpret_cast<void*>(HostAddr), lk);
  }
  REQUIRE_FALSE(HasL1Entry(GuestAddr));

  // First L3 lookup populates L1/L2 and TouchedCodePageBloom.
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr);
  CHECK(HasL1Entry(GuestAddr, HostAddr));
  CHECK(HasL2Entry(GuestAddr, HostAddr));
  CHECK(Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0);

  // Evict from L1 with a colliding entry, then re-hit via L3.
  const uint64_t CollidingAddr = GuestAddr ^ (1ULL << 33);
  const std::array<uint64_t, 1> CollidingPages {CollidingAddr & ~0xFFFULL};
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  REQUIRE_FALSE(HasL1Entry(GuestAddr, HostAddr));

  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr);
  CHECK(HasL1Entry(GuestAddr, HostAddr));

  // Verify LookupExistingBlockFast still serves L3 hits when ThreadStats is non-null.
  FEXCore::SHMStats::ThreadStats Stats {};
  Thread->ThreadStats = &Stats;
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr);
  CHECK(Stats.AccumulatedCacheMissCount == 1);
  Thread->ThreadStats = nullptr;

  // Invalidate Shared L3 and L1/L2; LookupExistingBlockFast must miss again.
  CHECK(InvalidateSharedAndThreadCache(0x90000ULL, 0x1000ULL));
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == 0);
}

TEST_CASE("LookupCache - UpdateDynamicL1Stats integer arithmetic avoids 64-bit threshold overflow") {
  FEXCore::Config::Initialize();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHE, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHEINCREASECOUNTHEURISTIC, "18446744073709551615");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DYNAMICL1CACHEDECREASECOUNTHEURISTIC, "0");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLEL2CACHE, "1");

  FEXCore::HostFeatures Features {};
  Features.DCacheLineLog2 = 4;
  Features.ProcessFeatures.Is64BitMode = 1;

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  auto CTX = FEXCore::Context::Context::CreateNewContext(Features);
  CTX->SetSignalDelegator(&SignalDelegator);
  CTX->SetSyscallHandler(&SyscallHandler);
  REQUIRE(CTX->InitCore());

  auto* Thread = CTX->CreateThread(nullptr);
  REQUIRE(Thread != nullptr);

  constexpr size_t InitialScaledMask = (8192 - 1) << 4;
  REQUIRE(Thread->LookupCache->GetScaledL1PointerMask() == InitialScaledMask);

  for (size_t i = 0; i < 1023; ++i) {
    Thread->LookupCache->UpdateDynamicL1Stats(Thread, 0x1000ULL + i * 16, 0x400000ULL + i * 16);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  Thread->LookupCache->UpdateDynamicL1Stats(Thread, 0x2000ULL, 0x500000ULL);

  // With __uint128_t comparison, UINT64_MAX * PeriodMs does not wrap and falsely trigger L1 growth.
  CHECK(Thread->LookupCache->GetScaledL1PointerMask() == InitialScaledMask);

  CTX->DestroyThread(Thread);
  CTX.reset();
  FEXCore::Config::Shutdown();
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - TouchedCodePageBloom invalidation, overflow, and clears") {
  constexpr uint64_t GuestAddr = 0x10020ULL;
  constexpr uintptr_t HostAddr1 = 0x11110000ULL;
  constexpr uintptr_t HostAddr2 = 0x22220000ULL;
  constexpr uint64_t CollidingAddr = GuestAddr ^ (1ULL << 33);
  const std::array<uint64_t, 1> Pages1 {0x10000ULL};
  const std::array<uint64_t, 2> Pages2 {0x10000ULL, 0x11000ULL};
  const std::array<uint64_t, 1> CollidingPages {CollidingAddr & ~0xFFFULL};

  auto* OtherThread = CTX->CreateThread(nullptr);
  REQUIRE(OtherThread != nullptr);

  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages1[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(GuestAddr, Pages1, reinterpret_cast<void*>(HostAddr1), wlk);
  }

  // (a) Untouched thread skips CallRet flush even when Shared had code; touched thread flushes L1/L2 and returns true.
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  REQUIRE_FALSE(HasL1Entry(GuestAddr, HostAddr1));
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr1);
  CHECK(HasL1Entry(GuestAddr, HostAddr1));
  const auto ResA = Cache()->Shared->InvalidateRange(0x10000ULL, 0x1000ULL);
  CHECK(ResA.FoundCode);
  CHECK_FALSE(OtherThread->LookupCache->InvalidateCacheRangeNoLock(0x10000ULL, 0x1000ULL, ResA));
  CHECK(Cache()->InvalidateCacheRangeNoLock(0x10000ULL, 0x1000ULL, ResA));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));
  CHECK_FALSE(InvalidateSharedAndThreadCache(0x10000ULL, 0x1000ULL));

  // (b1) Multi-page block spanning Pages2 is invalidated when only the second page is invalidated.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[1], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr1), wlk);
  }
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr1);
  CHECK(InvalidateSharedAndThreadCache(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));

  // (b2) Replacing HostAddr1 with HostAddr2 and re-invalidating via second page clears L1/L2.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[1], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr2), wlk);
  }
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  CHECK(InvalidateSharedAndThreadCache(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));

  // (c) ClearThreadLocalCaches resets TouchedCodePageBloom, and re-warming works cleanly.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[1], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr2), wlk);
  }
  REQUIRE(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  {
    auto lk = Cache()->AcquireWriteLock();
    Cache()->ClearThreadLocalCaches(lk);
  }
  REQUIRE_FALSE(HasL1Entry(GuestAddr));
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  CHECK(HasL1Entry(GuestAddr, HostAddr2));
  CHECK(InvalidateSharedAndThreadCache(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));

  // (d) Large invalidation (> 64 entries) spills InvalidatedEntries to heap, invalidates touched threads, and skips untouched pages/threads.
  constexpr size_t OverflowCount = FEXCore::Context::CodeRangeInvalidationResult::InlineEntryLimit + 16;
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    for (size_t i = 0; i < OverflowCount; ++i) {
      const uint64_t G = 0x200000ULL + i * 0x20ULL;
      const std::array<uint64_t, 1> P {0x200000ULL};
      Cache()->AddBlockExecutableRange(std::array {G}, P[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
      Cache()->AddBlockMapping(G, P, reinterpret_cast<void*>(0x44440000ULL + i * 0x20ULL), wlk);
    }
  }
  const auto ResOverflow = Cache()->Shared->InvalidateRange(0x200000ULL, 0x1000ULL);
  CHECK(ResOverflow.FoundCode);
  CHECK_FALSE(ResOverflow.Overflowed);
  CHECK(ResOverflow.InvalidatedEntries.size() == OverflowCount);
  CHECK_FALSE(OtherThread->LookupCache->InvalidateCacheRangeNoLock(0x200000ULL, 0x1000ULL, ResOverflow));
  {
    const std::array<uint64_t, 1> UnrelatedPage {0x900000ULL};
    OtherThread->LookupCache->AddBlockMapping(OtherThread, 0x900000ULL, UnrelatedPage, reinterpret_cast<void*>(0x99990000ULL));
    CHECK_FALSE(OtherThread->LookupCache->InvalidateCacheRangeNoLock(0x200000ULL, 0x1000ULL, ResOverflow));
    const auto* OtherL1 = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(OtherThread->LookupCache->GetL1Pointer());
    CHECK(OtherL1[OtherThread->LookupCache->L1Index(0x900000ULL)].GuestCode == 0x900000ULL);
    auto lk = OtherThread->LookupCache->AcquireWriteLock();
    OtherThread->LookupCache->ClearThreadLocalCaches(lk);
  }
  CHECK(Cache()->InvalidateCacheRangeNoLock(0x200000ULL, 0x1000ULL, ResOverflow));
  CHECK_FALSE(HasL1Entry(0x200000ULL));
  CHECK_FALSE(HasL1Entry(0x200000ULL + (OverflowCount - 1) * 0x20ULL));
  {
    const auto* L1 = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(Cache()->GetL1Pointer());
    CHECK(L1[Cache()->L1Index(0x200000ULL)].HostCode != 0);
  }

  // (d2) Explicit Overflowed=true fallback zeros GuestCode in L1/L2 while preserving L1 HostCode and skipping untouched threads.
  const std::array<uint64_t, 1> FallbackPage {0x300000ULL};
  InsertAndCacheInL1L2(0x300000ULL, FallbackPage, 0x55550000ULL);
  FEXCore::Context::CodeRangeInvalidationResult FallbackResult {};
  FallbackResult.FoundCode = true;
  FallbackResult.Overflowed = true;
  CHECK_FALSE(OtherThread->LookupCache->InvalidateCacheRangeNoLock(0x300000ULL, 0x1000ULL, FallbackResult));
  CHECK(Cache()->InvalidateCacheRangeNoLock(0x300000ULL, 0x1000ULL, FallbackResult));
  CHECK_FALSE(HasL1Entry(0x300000ULL));
  CHECK_FALSE(HasL2Entry(0x300000ULL));
  {
    const auto* L1 = reinterpret_cast<const FEXCore::LookupCache::LookupCacheEntry*>(Cache()->GetL1Pointer());
    CHECK(L1[Cache()->L1Index(0x300000ULL)].HostCode == 0x55550000ULL);
  }

  // (e) Warm FastL3Table hit after L2 eviction exercises ClearL2Cache + CacheL2MappingSlow.
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {GuestAddr}, Pages2[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr2), wlk);
  }
  REQUIRE(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  REQUIRE(HasL1Entry(GuestAddr, HostAddr2));
  REQUIRE(HasL2Entry(GuestAddr, HostAddr2));
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  REQUIRE_FALSE(HasL1Entry(GuestAddr, HostAddr2));
  {
    auto lk = Cache()->AcquireReadLock();
    Cache()->ClearL2Cache(lk);
  }
  REQUIRE_FALSE(HasL2Entry(GuestAddr));
  auto* CTXImpl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr2);
  CHECK(HasL1Entry(GuestAddr, HostAddr2));
  CHECK(HasL2Entry(GuestAddr, HostAddr2));
  CHECK(Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0);

  CTX->DestroyThread(OtherThread);
}

TEST_CASE_METHOD(LookupCacheTestFixture, "GuestToHostMap - FastL3Table rehash, replace, backshift erase, sentinels, and clear") {
  auto* Shared = Cache()->Shared;
  constexpr uint64_t SentinelZero = 0ULL;
  constexpr uint64_t SentinelMax = UINT64_MAX;
  constexpr uintptr_t ZeroHost = 0x10001000ULL;
  constexpr uintptr_t MaxHost = 0x20002000ULL;

  // Empty FastL3Table misses cleanly and Erase on nullptr table returns false.
  {
    auto lk = Shared->AcquireReadLock();
    CHECK(Shared->FindHostCodeFast(0x40000ULL, lk) == 0);
    CHECK(Shared->FindHostCodeFast(SentinelZero, lk) == 0);
  }
  {
    auto lk = Shared->AcquireWriteLock();
    CHECK_FALSE(Shared->Erase(0x40000ULL, lk));
  }

  // Deterministic Knuth Algorithm R wrap-around backward-shift test on a fresh 256-slot table,
  // plus exact 50% load-factor rehash boundary (128th vs 129th insert).
  auto FindKeyWithBucket = [](size_t Mask, size_t TargetBucket, uint64_t StartKey) -> uint64_t {
    for (uint64_t k = StartKey;; k += 0x10ULL) {
      if ((FEXCore::GuestToHostMap::FastL3Hash(k) & Mask) == TargetBucket) {
        return k;
      }
    }
  };
  constexpr size_t InitialMask = 255;
  const uint64_t K255a = FindKeyWithBucket(InitialMask, 255, 0x1000000ULL);
  const uint64_t K255b = FindKeyWithBucket(InitialMask, 255, K255a + 0x10ULL);
  const uint64_t K0 = FindKeyWithBucket(InitialMask, 0, 0x2000000ULL);
  const std::array<uint64_t, 1> WrapPagesA {K255a & ~0xFFFULL};
  const std::array<uint64_t, 1> WrapPagesB {K255b & ~0xFFFULL};
  const std::array<uint64_t, 1> WrapPages0 {K0 & ~0xFFFULL};
  constexpr uintptr_t H255a = 0x31000000ULL;
  constexpr uintptr_t H255b = 0x32000000ULL;
  constexpr uintptr_t H0 = 0x33000000ULL;

  // Case 1: slots [255]=K255a, [0]=K0, [1]=K255b. Erasing K255a at 255 must shift K255b from
  // slot 1 into slot 255 WITHOUT shifting K0 across 0 -> 255 past its home slot 0.
  {
    auto lk = Shared->AcquireWriteLock();
    Shared->AddBlockMapping(K255a, WrapPagesA, reinterpret_cast<void*>(H255a), lk);
    Shared->AddBlockMapping(K0, WrapPages0, reinterpret_cast<void*>(H0), lk);
    Shared->AddBlockMapping(K255b, WrapPagesB, reinterpret_cast<void*>(H255b), lk);
    CHECK_FALSE(Shared->Erase(K255b + 1, lk));
    CHECK(Shared->Erase(K255a, lk));
    CHECK_FALSE(Shared->Erase(K255a, lk));
  }
  {
    auto lk = Shared->AcquireReadLock();
    auto* Table = Shared->FastL3ActiveTable.load(std::memory_order_acquire);
    REQUIRE(Table != nullptr);
    CHECK(Table->Mask == InitialMask);
    CHECK(Shared->FindHostCodeFast(K255a, lk) == 0);
    CHECK(Shared->FindHostCodeFast(K0, lk) == H0);
    CHECK(Shared->FindHostCodeFast(K255b, lk) == H255b);
  }
  // Case 2: slots [255]=K255b, [0]=K255a, [1]=K0 (inserted after clearing to start at 255).
  // Erasing K255b shifts K255a (0 -> 255) and K0 (1 -> 0).
  {
    auto lk = Shared->AcquireWriteLock();
    Shared->ClearCache(lk);
    Shared->AddBlockMapping(K255b, WrapPagesB, reinterpret_cast<void*>(H255b), lk);
    Shared->AddBlockMapping(K255a, WrapPagesA, reinterpret_cast<void*>(H255a), lk);
    Shared->AddBlockMapping(K0, WrapPages0, reinterpret_cast<void*>(H0), lk);
    CHECK(Shared->Erase(K255b, lk));
  }
  {
    auto lk = Shared->AcquireReadLock();
    CHECK(Shared->FindHostCodeFast(K255b, lk) == 0);
    CHECK(Shared->FindHostCodeFast(K255a, lk) == H255a);
    CHECK(Shared->FindHostCodeFast(K0, lk) == H0);
  }
  {
    auto lk = Shared->AcquireWriteLock();
    Shared->ClearCache(lk);
  }

  // Exact 50% rehash threshold on a fresh 256-slot table: 128th stays at Mask=255, 129th doubles to Mask=511.
  {
    auto lk = Shared->AcquireWriteLock();
    for (size_t i = 0; i < 128; ++i) {
      const uint64_t G = 0x8000000ULL + i * 0x10ULL;
      const std::array<uint64_t, 1> P {G & ~0xFFFULL};
      Shared->AddBlockMapping(G, P, reinterpret_cast<void*>(0x40000000ULL + i * 0x10ULL), lk);
    }
    auto* Table256 = Shared->FastL3ActiveTable.load(std::memory_order_acquire);
    REQUIRE(Table256 != nullptr);
    CHECK(Table256->Mask == 255);
    const uint64_t G129 = 0x8000000ULL + 128 * 0x10ULL;
    const std::array<uint64_t, 1> P129 {G129 & ~0xFFFULL};
    Shared->AddBlockMapping(G129, P129, reinterpret_cast<void*>(0x40000000ULL + 128 * 0x10ULL), lk);
    auto* Table512 = Shared->FastL3ActiveTable.load(std::memory_order_acquire);
    REQUIRE(Table512 != nullptr);
    CHECK(Table512->Mask == 511);
    Shared->ClearCache(lk);
  }

  // Insert sentinels (GuestAddr == 0 and UINT64_MAX) plus 600 distinct entries to force multiple
  // FastL3Rehash doublings (256 -> 512 -> 1024 -> 2048).
  const std::array<uint64_t, 1> SentinelPages {0x0000ULL};
  const std::array<uint64_t, 1> MaxPages {0xFFFF'FFFF'FFFF'F000ULL};
  constexpr size_t Count = 600;
  auto GuestForIndex = [](size_t i) -> uint64_t {
    return 0x100000ULL + i * 0x10ULL;
  };
  auto HostForIndex = [](size_t i) -> uintptr_t {
    return 0x50000000ULL + i * 0x20ULL;
  };

  {
    auto lk = Shared->AcquireWriteLock();
    Shared->AddBlockMapping(SentinelZero, SentinelPages, reinterpret_cast<void*>(ZeroHost), lk);
    Shared->AddBlockMapping(SentinelMax, MaxPages, reinterpret_cast<void*>(MaxHost), lk);
    for (size_t i = 0; i < Count; ++i) {
      const uint64_t Guest = GuestForIndex(i);
      const std::array<uint64_t, 1> Pages {Guest & ~0xFFFULL};
      Shared->AddBlockMapping(Guest, Pages, reinterpret_cast<void*>(HostForIndex(i)), lk);
    }
  }

  {
    auto lk = Shared->AcquireReadLock();
    CHECK(Shared->FindHostCodeFast(SentinelZero, lk) == ZeroHost);
    CHECK(Shared->FindHostCodeFast(SentinelMax, lk) == MaxHost);
    for (size_t i = 0; i < Count; ++i) {
      CHECK(Shared->FindHostCodeFast(GuestForIndex(i), lk) == HostForIndex(i));
    }
  }
  CHECK(Cache()->FindBlock(Thread, SentinelZero) == ZeroHost);
  CHECK(Cache()->FindBlock(Thread, SentinelMax) == MaxHost);
  CHECK(Cache()->FindBlock(Thread, GuestForIndex(Count - 1)) == HostForIndex(Count - 1));

  // Regression guard: invalidating an entry colliding with L1[0] leaves L1[0] with GuestCode=0
  // and stale non-zero HostCode. FindBlock(Thread, 0) must still return ZeroHost, never StaleHost.
  constexpr uint64_t L1ZeroCollidingGuest = 1ULL << 33;
  const std::array<uint64_t, 1> L1ZeroCollidingPages {L1ZeroCollidingGuest};
  {
    auto wlk = Cache()->AcquireWriteLock(Thread);
    Cache()->AddBlockExecutableRange(std::array {L1ZeroCollidingGuest}, L1ZeroCollidingPages[0], FEXCore::Utils::FEX_PAGE_SIZE, wlk);
    Cache()->AddBlockMapping(L1ZeroCollidingGuest, L1ZeroCollidingPages, reinterpret_cast<void*>(0xBAD00000ULL), wlk);
  }
  REQUIRE(HasL1Entry(L1ZeroCollidingGuest, 0xBAD00000ULL));
  CHECK(InvalidateSharedAndThreadCache(L1ZeroCollidingGuest, 0x1000ULL));
  CHECK(Cache()->FindBlock(Thread, SentinelZero) == ZeroHost);

  // Replace existing mapping in-place; replacing with nullptr removes from FastL3Table.
  constexpr uintptr_t UpdatedHost = 0x60006000ULL;
  {
    auto lk = Shared->AcquireWriteLock();
    const std::array<uint64_t, 1> P0 {GuestForIndex(0) & ~0xFFFULL};
    const std::array<uint64_t, 1> P1 {GuestForIndex(1) & ~0xFFFULL};
    Shared->AddBlockMapping(GuestForIndex(0), P0, reinterpret_cast<void*>(UpdatedHost), lk);
    Shared->AddBlockMapping(GuestForIndex(1), P1, nullptr, lk);
  }
  {
    auto lk = Shared->AcquireReadLock();
    CHECK(Shared->FindHostCodeFast(GuestForIndex(0), lk) == UpdatedHost);
    CHECK(Shared->FindHostCodeFast(GuestForIndex(1), lk) == 0);
  }

  // Erase 300 interleaved entries (including sentinels) to exercise backward-shift deletion.
  {
    auto lk = Shared->AcquireWriteLock();
    CHECK(Shared->Erase(SentinelZero, lk));
    CHECK(Shared->Erase(SentinelMax, lk));
    for (size_t i = 0; i < Count; i += 2) {
      CHECK(Shared->Erase(GuestForIndex(i), lk));
    }
  }
  {
    auto lk = Shared->AcquireReadLock();
    CHECK(Shared->FindHostCodeFast(SentinelZero, lk) == 0);
    CHECK(Shared->FindHostCodeFast(SentinelMax, lk) == 0);
    for (size_t i = 0; i < Count; ++i) {
      if ((i % 2) == 0) {
        CHECK(Shared->FindHostCodeFast(GuestForIndex(i), lk) == 0);
      } else if (i == 1) {
        // Replaced with nullptr above, so removed from FastL3Table.
        CHECK(Shared->FindHostCodeFast(GuestForIndex(i), lk) == 0);
      } else {
        CHECK(Shared->FindHostCodeFast(GuestForIndex(i), lk) == HostForIndex(i));
      }
    }
  }

  // ClearCache drops FastL3Table and allows clean re-insertion afterwards.
  {
    auto lk = Shared->AcquireWriteLock();
    Shared->ClearCache(lk);
  }
  {
    auto lk = Shared->AcquireReadLock();
    for (size_t i = 3; i < Count; i += 2) {
      CHECK(Shared->FindHostCodeFast(GuestForIndex(i), lk) == 0);
    }
  }
  constexpr uint64_t PostClearGuest = 0x777000ULL;
  constexpr uintptr_t PostClearHost = 0x88800000ULL;
  const std::array<uint64_t, 1> PostClearPages {0x777000ULL};
  {
    auto lk = Shared->AcquireWriteLock();
    Shared->AddBlockMapping(PostClearGuest, PostClearPages, reinterpret_cast<void*>(PostClearHost), lk);
  }
  CHECK(Cache()->FindBlock(Thread, PostClearGuest) == PostClearHost);
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - hot fields precede DiskCacheHitScratch and InvalidatePageMapRange threshold") {
  CHECK(reinterpret_cast<uintptr_t>(&Cache()->Shared) == reinterpret_cast<uintptr_t>(Cache()));
  CHECK(reinterpret_cast<uintptr_t>(&Cache()->DiskCacheHitScratch) >= reinterpret_cast<uintptr_t>(Cache()) + 2048);

  std::unordered_map<uint64_t, std::vector<uint64_t>> PageMap;
  for (uint64_t p = 100; p < 120; ++p) {
    PageMap[p] = {p << 12};
  }
  // 20 pages in PageMap -> PageMap.size() >> 3 == 2.
  // 2-page range takes find() branch; 4-page range takes map scan branch; both remove matching pages accurately.
  size_t Evicted = 0;
  CHECK(FEXCore::detail::InvalidatePageMapRange(PageMap, 100ULL << 12, 2ULL << 12, [&](const auto& Entries) {
    Evicted += Entries.size();
  }));
  CHECK(Evicted == 2);
  CHECK(PageMap.size() == 18);

  CHECK(FEXCore::detail::InvalidatePageMapRange(PageMap, 110ULL << 12, 4ULL << 12, [&](const auto& Entries) {
    Evicted += Entries.size();
  }));
  CHECK(Evicted == 6);
  CHECK(PageMap.size() == 14);
}

TEST_CASE_METHOD(LookupCacheTestFixture, "FastL3Table - lock-free Seqlock concurrent reader/writer stress") {
  auto* Shared = Cache()->Shared;
  constexpr size_t NumKeys = 1024;
  auto GuestForIdx = [](size_t i) -> uint64_t {
    return 0x100000ULL + i * 0x40ULL;
  };
  auto HostForIdx = [](size_t i) -> uintptr_t {
    return 0x40000000ULL + i * 0x100ULL;
  };

  std::atomic<bool> Stop {false};
  std::atomic<uint64_t> TornReads {0};
  std::vector<std::thread> Readers;
  for (int r = 0; r < 4; ++r) {
    Readers.emplace_back([&]() {
      while (!Stop.load(std::memory_order_relaxed)) {
        for (size_t i = 0; i < NumKeys; ++i) {
          bool Contended = false;
          const uintptr_t Got = Shared->LookupFastL3Seqlock(GuestForIdx(i), Contended);
          if (!Contended && Got != 0 && Got != HostForIdx(i)) {
            TornReads.fetch_add(1, std::memory_order_relaxed);
          }
        }
      }
    });
  }

  for (int Round = 0; Round < 4; ++Round) {
    for (size_t i = 0; i < NumKeys; ++i) {
      auto lk = Shared->AcquireWriteLock();
      const std::array<uint64_t, 1> Pages {GuestForIdx(i) & ~0xFFFULL};
      Shared->AddBlockMapping(GuestForIdx(i), Pages, reinterpret_cast<void*>(HostForIdx(i)), lk);
    }
    for (size_t i = 0; i < NumKeys; i += 2) {
      auto lk = Shared->AcquireWriteLock();
      Shared->Erase(GuestForIdx(i), lk);
    }
  }

  Stop.store(true, std::memory_order_relaxed);
  for (auto& T : Readers) {
    T.join();
  }
  CHECK(TornReads.load() == 0);
}
