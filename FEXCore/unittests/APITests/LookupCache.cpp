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
    Cache()->AddBlockMapping(Thread, GuestAddress, CodePages, reinterpret_cast<void*>(HostAddress));
    // Evict GuestAddress from L1 using an address aliasing to the same (Addr ^ (Addr >> 13)) & Mask slot across all L1 sizes.
    const uint64_t CollidingAddress = GuestAddress ^ (1ULL << 33);
    const std::array<uint64_t, 1> CollidingPages {CollidingAddress & ~0xFFFULL};
    Cache()->AddBlockMapping(Thread, CollidingAddress, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
    REQUIRE(Cache()->FindBlock(Thread, GuestAddress) == HostAddress);
    REQUIRE(HasL1Entry(GuestAddress, HostAddress));
    REQUIRE(HasL2Entry(GuestAddress, HostAddress));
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
  CHECK_FALSE(Cache()->InvalidateCacheRange(0, 0));
  CHECK_FALSE(Cache()->InvalidateCacheRange(0x10000ULL, 0));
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
  CHECK_FALSE(Cache()->InvalidateCacheRange(0x70000ULL, 0x2000ULL));

  // Small range (PageCount = 2 <= CachedCodePages.size()): point-lookup path.
  CHECK(Cache()->InvalidateCacheRange(0x20000ULL, 0x2000ULL));
  CHECK_FALSE(HasL1Entry(0x20020ULL));
  CHECK_FALSE(HasL2Entry(0x20020ULL));
  CHECK_FALSE(HasL1Entry(0x21030ULL));
  CHECK_FALSE(HasL2Entry(0x21030ULL));
  CHECK(HasL2Entry(0x10010ULL, 0x210000ULL));
  CHECK(HasL2Entry(0x40040ULL, 0x240000ULL));
  CHECK(HasL2Entry(0x50050ULL, 0x250000ULL));
  CHECK(HasL2Entry(0x60060ULL, 0x260000ULL));

  // Re-invalidating the already-erased range must return false.
  CHECK_FALSE(Cache()->InvalidateCacheRange(0x20000ULL, 0x2000ULL));

  // Invalidating only the second page of a multi-page block invalidates the block in L1/L2.
  CHECK(Cache()->InvalidateCacheRange(0x61000ULL, 0x1000ULL));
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

  // PageCount = 64 > CachedCodePages.size(): scan path.
  CHECK(Cache()->InvalidateCacheRange(0x00000ULL, 0x40000ULL));
  CHECK_FALSE(HasL1Entry(0x10010ULL));
  CHECK_FALSE(HasL2Entry(0x10010ULL));
  CHECK(HasL2Entry(0x50050ULL, 0x350000ULL));
  CHECK(HasL2Entry(TopAddr, 0x390000ULL));

  // Overflowing Start + Length at top of 64-bit space must clamp cleanly.
  CHECK(Cache()->InvalidateCacheRange(TopPage, 0x2000ULL));
  CHECK_FALSE(HasL1Entry(TopAddr));
  CHECK_FALSE(HasL2Entry(TopAddr));
  CHECK(HasL2Entry(0x50050ULL, 0x350000ULL));

  // Huge overflowing range spanning UINT64_MAX.
  CHECK(Cache()->InvalidateCacheRange(0x40000ULL, UINT64_MAX));
  CHECK_FALSE(HasL1Entry(0x50050ULL));
  CHECK_FALSE(HasL2Entry(0x50050ULL));
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - UpdateDynamicL1Stats 1/1024 steady_clock sampling") {
  constexpr size_t InitialScaledMask = (8192 - 1) << 4;
  constexpr size_t DoubledScaledMask = (16384 - 1) << 4;
  REQUIRE(Cache()->GetScaledL1PointerMask() == InitialScaledMask);

  // 2047 hits within < 1s: hit #1024 checks steady_clock, sees Period < 1s, and keeps L2L3CacheHits == 1024 without resetting.
  for (size_t i = 0; i < 2047; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x1000ULL + i * 16, 0x400000ULL + i * 16);
  }
  CHECK(Cache()->GetScaledL1PointerMask() == InitialScaledMask);

  // Sleep past SamplePeriod (1s); the 2048th hit has (L2L3CacheHits & 0x3FF) == 0 with L2L3CacheHits == 2048 (~1860/s >= 250/s).
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  constexpr uint64_t FinalGuest = 0x2000ULL;
  constexpr uint64_t FinalHost = 0xDEAD0000ULL;
  Cache()->UpdateDynamicL1Stats(Thread, FinalGuest, FinalHost);

  CHECK(Cache()->GetScaledL1PointerMask() == DoubledScaledMask);
  CHECK(Thread->CurrentFrame->State.L1Mask == DoubledScaledMask);
  CHECK(HasL1Entry(FinalGuest, FinalHost));

  // Subsequent 1024 hits within < 1s after the reset do not trigger another scale step.
  for (size_t i = 0; i < 1024; ++i) {
    Cache()->UpdateDynamicL1Stats(Thread, 0x3000ULL + i * 16, 0x500000ULL + i * 16);
  }
  CHECK(Cache()->GetScaledL1PointerMask() == DoubledScaledMask);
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
  CHECK(Cache()->InvalidateCacheRange(BaseGuest, 0x2000ULL * 4));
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

  // First L3 lookup populates L1/L2 and CachedCodePages.
  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr);
  CHECK(HasL1Entry(GuestAddr, HostAddr));
  CHECK(HasL2Entry(GuestAddr, HostAddr));
  CHECK(Thread->CurrentFrame->State.DeferredSignalRefCount.Load() == 0);

  // Evict from L1 with a colliding entry (keeping CachedCodePages populated), then re-hit via L3.
  const uint64_t CollidingAddr = GuestAddr ^ (1ULL << 33);
  const std::array<uint64_t, 1> CollidingPages {CollidingAddr & ~0xFFFULL};
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  REQUIRE_FALSE(HasL1Entry(GuestAddr, HostAddr));

  CHECK(FEXCore::Context::ContextImpl::LookupExistingBlockFast(CTXImpl, Thread->CurrentFrame, GuestAddr) == HostAddr);
  CHECK(HasL1Entry(GuestAddr, HostAddr));

  // Invalidate L1/L2 and Shared L3; LookupExistingBlockFast must miss again.
  CHECK(Cache()->InvalidateCacheRange(0x90000ULL, 0x1000ULL));
  CHECK(Cache()->Shared->InvalidateRange(0x90000ULL, 0x1000ULL));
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
  std::this_thread::sleep_for(std::chrono::milliseconds(1050));
  Thread->LookupCache->UpdateDynamicL1Stats(Thread, 0x2000ULL, 0x500000ULL);

  // With __uint128_t comparison, UINT64_MAX * PeriodMs does not wrap and falsely trigger L1 growth.
  CHECK(Thread->LookupCache->GetScaledL1PointerMask() == InitialScaledMask);

  CTX->DestroyThread(Thread);
  CTX.reset();
  FEXCore::Config::Shutdown();
}

TEST_CASE_METHOD(LookupCacheTestFixture, "LookupCache - KnownCachedBlocks filter preserves invalidation across re-adds and clears") {
  constexpr uint64_t GuestAddr = 0x10020ULL;
  constexpr uintptr_t HostAddr1 = 0x11110000ULL;
  constexpr uintptr_t HostAddr2 = 0x22220000ULL;
  constexpr uint64_t CollidingAddr = GuestAddr ^ (1ULL << 33);
  const std::array<uint64_t, 1> Pages1 {0x10000ULL};
  const std::array<uint64_t, 2> Pages2 {0x10000ULL, 0x11000ULL};
  const std::array<uint64_t, 1> CollidingPages {CollidingAddr & ~0xFFFULL};

  Cache()->AddBlockMapping(Thread, GuestAddr, Pages1, reinterpret_cast<void*>(HostAddr1));

  // (a) Evict from L1, re-fetch from L2/L3 so KnownCachedBlocks hits, then verify InvalidateCacheRange still invalidates.
  Cache()->AddBlockMapping(Thread, CollidingAddr, CollidingPages, reinterpret_cast<void*>(0xBEEF0000ULL));
  REQUIRE_FALSE(HasL1Entry(GuestAddr, HostAddr1));
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr1);
  CHECK(HasL1Entry(GuestAddr, HostAddr1));
  CHECK(Cache()->InvalidateCacheRange(0x10000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));
  CHECK_FALSE(Cache()->InvalidateCacheRange(0x10000ULL, 0x1000ULL));

  // Re-fetch populates KnownCachedBlocks for {GuestAddr, HostAddr1} again.
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr1);
  REQUIRE(HasL1Entry(GuestAddr, HostAddr1));

  // (b1) Re-add with unchanged HostAddr1 spanning an extra page: exercises AddBlockMapping's explicit Known reset.
  Cache()->AddBlockMapping(Thread, GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr1));
  CHECK(Cache()->InvalidateCacheRange(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));

  // (b2) Populate KnownCachedBlocks for {GuestAddr, HostAddr1} then replace with new HostAddr2 spanning Pages2.
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr1);
  Cache()->AddBlockMapping(Thread, GuestAddr, Pages2, reinterpret_cast<void*>(HostAddr2));
  CHECK(Cache()->InvalidateCacheRange(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));

  // (c) Repopulate KnownCachedBlocks before ClearThreadLocalCaches so the memset clear is non-vacuously tested.
  REQUIRE(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  REQUIRE(HasL1Entry(GuestAddr, HostAddr2));
  {
    auto lk = Cache()->AcquireWriteLock();
    Cache()->ClearThreadLocalCaches(lk);
  }
  REQUIRE_FALSE(HasL1Entry(GuestAddr));
  CHECK(Cache()->FindBlock(Thread, GuestAddr) == HostAddr2);
  CHECK(HasL1Entry(GuestAddr, HostAddr2));
  CHECK(Cache()->InvalidateCacheRange(0x11000ULL, 0x1000ULL));
  CHECK_FALSE(HasL1Entry(GuestAddr));
  CHECK_FALSE(HasL2Entry(GuestAddr));
}
