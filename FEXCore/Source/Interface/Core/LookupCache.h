// SPDX-License-Identifier: MIT
#pragma once
#include "Interface/Context/Context.h"
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/SpinWaitLock.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/memory_resource.h>
#include <FEXCore/fextl/robin_map.h>
#include <FEXCore/fextl/robin_set.h>
#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <new>
#include <span>
#include <stddef.h>
#include <type_traits>
#include <utility>

namespace FEXCore {
namespace detail {
  template<typename MapType, typename CallbackType>
  inline bool InvalidatePageMapRange(MapType& PageMap, uint64_t Start, uint64_t Length, CallbackType&& OnPage) {
    if (Length == 0 || PageMap.empty()) {
      return false;
    }

    const uint64_t StartPage = Start >> 12;
    const uint64_t Last = (Length - 1) > (UINT64_MAX - Start) ? UINT64_MAX : Start + (Length - 1);
    const uint64_t EndPage = Last >> 12;
    const uint64_t PageCount = EndPage - StartPage + 1;

    bool Found = false;
    if (PageCount <= (PageMap.size() >> 3)) {
      for (uint64_t Page = StartPage; Page <= EndPage; ++Page) {
        auto it = PageMap.find(Page);
        if (it != PageMap.end()) {
          OnPage(it->second);
          PageMap.erase(it);
          Found = true;
        }
      }
    } else {
      for (auto it = PageMap.begin(); it != PageMap.end();) {
        if (it->first >= StartPage && it->first <= EndPage) {
          OnPage(it->second);
          it = PageMap.erase(it);
          Found = true;
        } else {
          ++it;
        }
      }
    }
    return Found;
  }
} // namespace detail

struct LookupCacheBaseLockToken {
protected:
  // Protected constructor - only derived classes can construct
  LookupCacheBaseLockToken() = default;
};

struct LookupCacheWriteLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheWriteLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::lock_guard<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct LookupCacheReadLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheReadLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::shared_lock<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct GuestToHostMap {
  struct FastL3Slot {
    uint64_t GuestAddr;
    uintptr_t HostCode;
  };
  static_assert(sizeof(FastL3Slot) == 16);
  static_assert(std::is_trivially_destructible_v<FastL3Slot>);

  struct alignas(16) FastL3Table {
    size_t Mask;
    FastL3Slot* SlotsPtr;

    size_t Capacity() const {
      return Mask + 1;
    }

    FastL3Slot* Slots() {
      return SlotsPtr;
    }

    const FastL3Slot* Slots() const {
      return SlotsPtr;
    }
  };
  static_assert(sizeof(FastL3Table) == 16);
  static_assert(alignof(FastL3Table) == 16);
  static_assert(alignof(FastL3Table) >= alignof(FastL3Slot));
  static_assert(std::is_trivially_destructible_v<FastL3Table>);

  FEXCore::Utils::WritePriorityMutex::Mutex Lock {};

  // Hot L3 flat open-addressed mirror of BlockList (empty sentinel: HostCode == 0).
  // Single-pointer immutable-geometry invariant: FastL3ActiveTable is either nullptr or points to a
  // heap-allocated FastL3Table whose Mask, SlotsPtr, and trailing Slots[] buffer are co-allocated and
  // immutable in geometry. Loaded with memory_order_acquire and published with memory_order_release so
  // readers always observe matching Slots and Mask from the same allocation.
  // Protected for writes by Lock (exclusive); lock-free readers validate FastL3Seq even & matching.
  alignas(64) std::atomic<uint64_t> FastL3Seq {0};
  std::atomic<FastL3Table*> FastL3ActiveTable {nullptr};

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock() {
    return LookupCacheWriteLockToken {Lock};
  }

  [[nodiscard]]
  LookupCacheReadLockToken AcquireReadLock() {
    return LookupCacheReadLockToken {Lock};
  }

  struct BlockLinkTag {
    uint64_t GuestDestination;
    FEXCore::Context::ExitFunctionLinkData* HostLink;

    bool operator<(const BlockLinkTag& other) const {
      if (GuestDestination < other.GuestDestination) {
        return true;
      } else if (GuestDestination == other.GuestDestination) {
        return HostLink < other.HostLink;
      } else {
        return false;
      }
    }
  };

  // Use a monotonic buffer resource to allocate both the std::pmr::map and its members.
  // This allows us to quickly clear the block link map by clearing the monotonic allocator.
  // If we had allocated the block link map without the MBR, then clearing the map would require slowly
  // walking each block member and destructing objects.
  //
  // This makes `BlockLinks` look like a raw pointer that could memory leak, but since it is backed by the MBR, it won't.
  fextl::pmr::named_monotonic_page_buffer_resource BlockLinks_mbr;
  using BlockLinksMapType = std::pmr::map<BlockLinkTag, FEXCore::Context::BlockDelinkerFunc>;
  fextl::unique_ptr<std::pmr::polymorphic_allocator<std::byte>> BlockLinks_pma;
  BlockLinksMapType* BlockLinks;

  struct BlockEntry {
    uint64_t HostCode;
    fextl::vector<uint64_t> CodePages;
  };

  fextl::robin_map<uint64_t, BlockEntry> BlockList;

  fextl::robin_map<uint64_t, fextl::vector<uint64_t>> CodePages;

  GuestToHostMap();

  // Adds to Guest -> Host code mapping
  const BlockEntry& AddBlockMapping(uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode, const LookupCacheWriteLockToken&) {
    // This may replace an existing mapping
    // NOTE: Generally no previous entry should exist, however there is one exception:
    //       If the backend updates the active thread's CodeBuffer, the new associated LookupCache
    //       may already contain the block address. Since is comparatively rare, we'll just leak
    //       one of the two blocks in this case.
    const auto& Entry = BlockList
                          .insert_or_assign(Address, BlockEntry {(uintptr_t)HostCode, fextl::vector<uint64_t>(CodePages.begin(), CodePages.end())})
                          .first->second;
    FastL3Insert(Address, reinterpret_cast<uintptr_t>(HostCode));
    return Entry;
  }

  static size_t FastL3Hash(uint64_t Address) {
    const uint64_t Mixed = (Address ^ (Address >> 32)) * 0x9E3779B97F4A7C15ULL;
    return static_cast<size_t>(Mixed ^ (Mixed >> 32));
  }

  [[gnu::always_inline]] inline uintptr_t FindHostCodeFast(uint64_t Address, const LookupCacheReadLockToken&) const {
    const FastL3Table* Table = FastL3ActiveTable.load(std::memory_order_acquire);
    if (!Table) [[unlikely]] {
      return 0;
    }
    const size_t Mask = Table->Mask;
    const FastL3Slot* Slots = Table->Slots();
    size_t Idx = FastL3Hash(Address) & Mask;
    while (true) {
      const FastL3Slot& Slot = Slots[Idx];
      const uintptr_t Host = Slot.HostCode;
      if (Host == 0) {
        return 0;
      }
      if (Slot.GuestAddr == Address) {
        return Host;
      }
      Idx = (Idx + 1) & Mask;
    }
  }

  // Lock-free Seqlock FastL3 probe; caller holds CodeInvalidationMutex shared (prevents FastL3 reclamation).
  // Bounded by Mask + 1 (occupancy <= 50%) for predictable register/loop bounds under preserve_all.
  [[gnu::always_inline]] inline uintptr_t LookupFastL3Seqlock(uint64_t Address, bool& OutContended) const {
    const uint64_t Seq1 = FastL3Seq.load(std::memory_order_acquire);
    if (Seq1 & 1ULL) {
      OutContended = true;
      return 0;
    }

    const FastL3Table* Table = FastL3ActiveTable.load(std::memory_order_acquire);
    uintptr_t Host = 0;
    if (Table) {
      const size_t Mask = Table->Mask;
      const FastL3Slot* Slots = Table->Slots();
      size_t Idx = FastL3Hash(Address) & Mask;
      size_t Rem = Mask + 1;
      do {
        const FastL3Slot& Slot = Slots[Idx];
        const uintptr_t SlotHost = std::atomic_ref<uintptr_t>(const_cast<uintptr_t&>(Slot.HostCode)).load(std::memory_order_relaxed);
        if (SlotHost == 0) {
          break;
        }
        const uint64_t SlotGuest = std::atomic_ref<uint64_t>(const_cast<uint64_t&>(Slot.GuestAddr)).load(std::memory_order_relaxed);
        if (SlotGuest == Address) {
          Host = SlotHost;
          break;
        }
        Idx = (Idx + 1) & Mask;
      } while (--Rem != 0);
    }

    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t Seq2 = FastL3Seq.load(std::memory_order_relaxed);
    if (Seq1 != Seq2) {
      OutContended = true;
      return 0;
    }

    OutContended = false;
    return Host;
  }

  [[gnu::always_inline]] inline const BlockEntry* FindBlock(uint64_t Address, const LookupCacheReadLockToken&) {
    auto HostCode = BlockList.find(Address);
    if (HostCode == BlockList.end()) {
      return nullptr;
    }
    return &HostCode->second;
  }

  bool Erase(uint64_t Address, const LookupCacheWriteLockToken&) {
    // Sever any links to this block
    auto lower = BlockLinks->lower_bound({Address, nullptr});
    auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
    for (auto it = lower; it != upper; it = BlockLinks->erase(it)) {
      it->second(it->first.HostLink);
    }

    // Remove from FastL3Table and BlockList
    FastL3Erase(Address);
    return BlockList.erase(Address) != 0;
  }

  /// Returns invalidated entrypoints and whether there was translated code in the range.
  FEXCore::Context::CodeRangeInvalidationResult InvalidateRange(uint64_t Start, uint64_t Length, bool ReclaimRetiredFastL3 = false) {
    FEXCore::Context::CodeRangeInvalidationResult Result {};
    if (Length == 0 && !ReclaimRetiredFastL3) {
      return Result;
    }

    auto lk = AcquireWriteLock();
    if (ReclaimRetiredFastL3) {
      RetiredFastL3Storage.clear();
    }
    if (Length == 0) {
      return Result;
    }
    Result.FoundCode = detail::InvalidatePageMapRange(CodePages, Start, Length, [&](const auto& Entrypoints) {
      ++Result.InvalidatedPageCount;
      for (const auto& Entry : Entrypoints) {
        Erase(Entry, lk);
        Result.InvalidatedEntries.push_back(Entry);
      }
    });
    if (Result.InvalidatedEntries.size() > 1) {
      auto Span = Result.InvalidatedEntries.span();
      std::sort(Span.begin(), Span.end());
      auto End = std::unique(Span.begin(), Span.end());
      Result.InvalidatedEntries.resize(static_cast<size_t>(End - Span.begin()));
    }
    return Result;
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken&) {
    BlockLinks->insert({{GuestDestination, HostLink}, delinker});
  }

  bool HasBlockExecutableRange(uint64_t Page, const LookupCacheReadLockToken&) const {
    auto it = CodePages.find(Page >> 12);
    return it != CodePages.end() && !it->second.empty();
  }

  bool AddBlockExecutableRange(const std::ranges::input_range auto& Addresses, uint64_t Start, uint64_t Length, const LookupCacheWriteLockToken&) {
    bool rv = false;

    for (auto CurrentPage = Start >> 12, EndPage = (Start + Length - 1) >> 12; CurrentPage <= EndPage; CurrentPage++) {
      auto& CodePage = CodePages[CurrentPage];
      rv |= CodePage.empty();
      CodePage.insert(CodePage.end(), Addresses.begin(), Addresses.end());
      MarkProtectedCodePage(CurrentPage << 12);
    }

    return rv;
  }

  bool HasProtectedCodePage(uint64_t PageAddr) const {
    const size_t Bit = ProtectedCodePageBit(PageAddr);
    return (ProtectedCodePageBloom[Bit >> 6].load(std::memory_order_acquire) & (1ULL << (Bit & 63))) != 0;
  }

  void ClearCache(const LookupCacheWriteLockToken&);

private:
  struct FastL3TableDeleter {
    void operator()(FastL3Table* Table) const {
      if (Table) {
        FEXCore::Allocator::aligned_free(Table);
      }
    }
  };
  using FastL3TableOwner = fextl::unique_ptr<FastL3Table, FastL3TableDeleter>;

  static FastL3TableOwner AllocateFastL3Table(size_t NumSlots) {
    const size_t TotalBytes = sizeof(FastL3Table) + NumSlots * sizeof(FastL3Slot);
    void* Raw = FEXCore::Allocator::aligned_alloc(alignof(FastL3Table), TotalBytes);
    auto* Slots = ::new (static_cast<std::byte*>(Raw) + sizeof(FastL3Table)) FastL3Slot[NumSlots] {};
    auto* Table = ::new (Raw) FastL3Table {NumSlots - 1, Slots};
    return FastL3TableOwner {Table};
  }

  FastL3TableOwner FastL3Storage {};
  // Retain superseded/cleared hash tables until InvalidateRange(..., ReclaimRetiredFastL3=true)
  // under unique CodeInvalidationMutex or ~GuestToHostMap() so lock-free Seqlock readers never hit UAF.
  fextl::vector<FastL3TableOwner> RetiredFastL3Storage;
  size_t FastL3Count {};

  uint64_t FastL3WriteBegin() {
    const uint64_t Seq = FastL3Seq.load(std::memory_order_relaxed);
    FastL3Seq.store(Seq + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    return Seq;
  }

  void FastL3WriteEnd(uint64_t Seq) {
    FastL3Seq.store(Seq + 2, std::memory_order_release);
  }

  static void FastL3WriteSlot(FastL3Slot& Slot, uint64_t Guest, uintptr_t Host) {
    std::atomic_ref<uint64_t>(Slot.GuestAddr).store(Guest, std::memory_order_relaxed);
    std::atomic_ref<uintptr_t>(Slot.HostCode).store(Host, std::memory_order_relaxed);
  }

  void FastL3Rehash(size_t NewSize) {
    auto NewTable = AllocateFastL3Table(NewSize);
    const size_t NewMask = NewTable->Mask;
    FastL3Slot* NewSlots = NewTable->Slots();
    if (FastL3Storage) {
      const FastL3Slot* OldSlots = FastL3Storage->Slots();
      const size_t OldCap = FastL3Storage->Capacity();
      for (size_t i = 0; i < OldCap; ++i) {
        const auto& Old = OldSlots[i];
        if (Old.HostCode != 0) {
          size_t Idx = FastL3Hash(Old.GuestAddr) & NewMask;
          while (NewSlots[Idx].HostCode != 0) {
            Idx = (Idx + 1) & NewMask;
          }
          NewSlots[Idx] = Old;
        }
      }
    }
    const uint64_t Seq = FastL3WriteBegin();
    if (FastL3Storage) {
      RetiredFastL3Storage.push_back(std::move(FastL3Storage));
    }
    FastL3Storage = std::move(NewTable);
    FastL3ActiveTable.store(FastL3Storage.get(), std::memory_order_release);
    FastL3WriteEnd(Seq);
  }

  void FastL3Insert(uint64_t Address, uintptr_t HostCode) {
    if (HostCode == 0) [[unlikely]] {
      FastL3Erase(Address);
      return;
    }
    if (!FastL3Storage || (FastL3Count + 1) * 2 > FastL3Storage->Capacity()) [[unlikely]] {
      FastL3Rehash(!FastL3Storage ? 256 : FastL3Storage->Capacity() * 2);
    }
    const uint64_t Seq = FastL3WriteBegin();
    const size_t Mask = FastL3Storage->Mask;
    FastL3Slot* Slots = FastL3Storage->Slots();
    size_t Idx = FastL3Hash(Address) & Mask;
    while (true) {
      auto& Slot = Slots[Idx];
      if (Slot.HostCode == 0) {
        FastL3WriteSlot(Slot, Address, HostCode);
        ++FastL3Count;
        break;
      }
      if (Slot.GuestAddr == Address) {
        std::atomic_ref<uintptr_t>(Slot.HostCode).store(HostCode, std::memory_order_relaxed);
        break;
      }
      Idx = (Idx + 1) & Mask;
    }
    FastL3WriteEnd(Seq);
  }

  void FastL3Erase(uint64_t Address) {
    if (!FastL3Storage) {
      return;
    }
    const size_t Mask = FastL3Storage->Mask;
    FastL3Slot* Slots = FastL3Storage->Slots();
    size_t Hole = FastL3Hash(Address) & Mask;
    while (true) {
      const uintptr_t Host = Slots[Hole].HostCode;
      if (Host == 0) {
        return;
      }
      if (Slots[Hole].GuestAddr == Address) {
        break;
      }
      Hole = (Hole + 1) & Mask;
    }
    const uint64_t Seq = FastL3WriteBegin();
    --FastL3Count;
    size_t Cur = (Hole + 1) & Mask;
    while (Slots[Cur].HostCode != 0) {
      const size_t Home = FastL3Hash(Slots[Cur].GuestAddr) & Mask;
      if (((Hole - Home) & Mask) < ((Cur - Home) & Mask)) {
        FastL3WriteSlot(Slots[Hole], Slots[Cur].GuestAddr, Slots[Cur].HostCode);
        Hole = Cur;
      }
      Cur = (Cur + 1) & Mask;
    }
    FastL3WriteSlot(Slots[Hole], 0, 0);
    FastL3WriteEnd(Seq);
  }

  static constexpr size_t PROTECTED_CODE_BLOOM_WORDS = 1024;
  static constexpr size_t PROTECTED_CODE_BLOOM_BITS = PROTECTED_CODE_BLOOM_WORDS * 64;
  std::array<std::atomic<uint64_t>, PROTECTED_CODE_BLOOM_WORDS> ProtectedCodePageBloom {};

  static size_t ProtectedCodePageBit(uint64_t PageAddr) {
    return static_cast<size_t>(((PageAddr >> 12) ^ (PageAddr >> 28)) & (PROTECTED_CODE_BLOOM_BITS - 1));
  }

  void MarkProtectedCodePage(uint64_t PageAddr) {
    const size_t Bit = ProtectedCodePageBit(PageAddr);
    ProtectedCodePageBloom[Bit >> 6].fetch_or(1ULL << (Bit & 63), std::memory_order_release);
  }

  void ClearProtectedCodePages() {
    for (auto& Word : ProtectedCodePageBloom) {
      Word.store(0, std::memory_order_relaxed);
    }
  }

  void FastL3Clear() {
    const uint64_t Seq = FastL3WriteBegin();
    FastL3ActiveTable.store(nullptr, std::memory_order_release);
    FastL3Count = 0;
    if (FastL3Storage) {
      RetiredFastL3Storage.push_back(std::move(FastL3Storage));
    }
    FastL3WriteEnd(Seq);
  }
};

class LookupCache {
public:
  struct LookupCacheEntry {
    uintptr_t HostCode;
    uintptr_t GuestCode;
  };

  LookupCache(FEXCore::Context::ContextImpl* CTX);
  ~LookupCache();

  // Swaps out the underlying GuestToHostMap and clears all associated caches.
  // This interface requires the previous CodeBuffer to be provided despite not using it. This ensures the shared write lock is still valid.
  void ChangeGuestToHostMapping([[maybe_unused]] CPU::CodeBuffer& Prev, GuestToHostMap& NewMap, const LookupCacheWriteLockToken& lk) {
    ClearThreadLocalCaches(lk);
    Shared = &NewMap;
  }

  size_t L1Index(uint64_t Address) const {
    return (Address ^ (Address >> 13)) & L1PointerMask;
  }

  friend class FEXCore::Context::ContextImpl;

  // Use standard AAPCS64 here; LookupExistingBlockFast provides the preserve_all boundary for JIT callers.
  __attribute__((noinline)) uintptr_t FindBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) {
    // Try L1, no lock needed (GuestCode == 0 is the empty/invalidated sentinel).
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[L1Index(Address)];
    if (Address != 0 && L1Entry.GuestCode == Address) {
      return L1Entry.HostCode;
    }

    // L2 and L3 need to be locked
    uintptr_t HostPtr {};
    {
      std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
        Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheReadLockTime : nullptr);
      auto lk = Shared->AcquireReadLock();
      LockTime.reset();

      if (Address != 0 && !DisableL2Cache()) {
        // Try L2
        const auto PageIndex = (Address & (VirtualMemSize - 1)) >> 12;
        const auto PageOffset = Address & (0x0FFF);

        const auto Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
        auto LocalPagePointer = Pointers[PageIndex];

        // Do we a page pointer for this address?
        if (LocalPagePointer) {
          // Find there pointer for the address in the blocks
          auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

          if (BlockPointers[PageOffset].GuestCode == Address) {
            L1Entry.GuestCode = Address;
            L1Entry.HostCode = BlockPointers[PageOffset].HostCode;
            MarkTouchedCodePage(Address >> 12);
            HostPtr = L1Entry.HostCode;
          }
        }
      }

      if (!HostPtr) {
        // Try L3 via flat open-addressed FastL3Table to avoid BlockList hash-node chasing on misses/populates.
        if (const uintptr_t FastHost = Shared->FindHostCodeFast(Address, lk)) {
          AddL1Entry(Address, FastHost);
          MarkTouchedCodePage(Address >> 12);
          if (!DisableL2Cache() && Address != 0) [[unlikely]] {
            CacheL2MappingSlow(Address, FastHost, lk);
          }
          HostPtr = FastHost;
        }
      }
    }

    if (HostPtr && DynamicL1Cache()) {
      UpdateDynamicL1Stats(Thread, Address, HostPtr);
    }

    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedCacheMissCount, 1);

    return HostPtr;
  }

  void UpdateDynamicL1Stats(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, uint64_t HostCode) {
    // If host pointer was found in L2 or L3, then add it to the counter.
    // Keeping track not L1 misses, but specifically L2/L3 hits.
    if ((++L2L3CacheHits & 0x3FF) != 0) [[likely]] {
      return;
    }

    UpdateDynamicL1StatsSlow(Thread, GuestAddress, HostCode);
  }



  bool HasProtectedCodePage(uint64_t Page) const {
    return Shared->HasProtectedCodePage(Page);
  }

  // Returns true if the page already holds translated code. SMC tracking write-protects a page before its first block
  // is published with AddBlockExecutableRange, so a page that holds code is protected (or verified) already.
  bool HasBlockExecutableRange(uint64_t Page, const LookupCacheReadLockToken& lk) const {
    return Shared->HasBlockExecutableRange(Page, lk);
  }

  bool HasBlockExecutableRange(uint64_t Page) {
    auto lk = AcquireReadLock();
    return HasBlockExecutableRange(Page, lk);
  }

  // Appends a list of Block {Address} to CodePages [Start, Start + Length)
  // Returns true if new pages are marked as containing code
  bool AddBlockExecutableRange(const std::ranges::input_range auto& Addresses, uint64_t Start, uint64_t Length,
                               const LookupCacheWriteLockToken& lk) {
    return Shared->AddBlockExecutableRange(Addresses, Start, Length, lk);
  }

  bool AddBlockExecutableRange(FEXCore::Core::InternalThreadState* Thread, auto& Addresses, uint64_t Start, uint64_t Length) {
    auto lk = AcquireWriteLock(Thread);
    return AddBlockExecutableRange(Addresses, Start, Length, lk);
  }

  // Adds to Guest -> Host code mapping
  void AddBlockMapping(uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode, const LookupCacheWriteLockToken& lk) {
    const auto& Entry = Shared->AddBlockMapping(Address, CodePages, HostCode, lk);

    MarkTouchedCodePage(Address >> 12);
    for (const auto CodePage : CodePages) {
      MarkTouchedCodePage(CodePage >> 12);
    }

    // There is no need to update L2, it will get updated on first lookup.
    // However, adding to L1 here increases performance.
    AddL1Entry(Address, Entry.HostCode);
  }

  void AddBlockMapping(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode) {
    auto lk = AcquireWriteLock(Thread);
    AddBlockMapping(Address, CodePages, HostCode, lk);
  }

  // Invalidates L1/L2 for a given guest block without taking Shared->Lock (caller holds CodeInvalidationMutex uniquely).
  void InvalidateCacheNoLock(uint64_t Address) {
    // Do L1
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[L1Index(Address)];
    if (L1Entry.GuestCode == Address) {
      L1Entry.GuestCode = 0;
      // Leave L1Entry.HostCode as is, so that concurrent lookups won't read a null pointer
      // This is a soft guarantee for cross thread invalidation, as atomics are not used
      // and it hasn't been thoroughly tested
    }

    if (!DisableL2Cache()) {
      // Do full map
      Address = Address & (VirtualMemSize - 1);
      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // Page for this code didn't even exist, nothing to do
        return;
      }

      // Page exists, just set the offset to zero
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
      BlockPointers[PageOffset].GuestCode = 0;
      BlockPointers[PageOffset].HostCode = 0;
    }
  }

  // Invalidates L1/L2 for a given guest block
  void InvalidateCache(uint64_t Address, const LookupCacheWriteLockToken&) {
    InvalidateCacheNoLock(Address);
  }

  // Invalidates all L1/L2 entries for guest blocks in the invalidated range without taking Shared->Lock.
  // Caller must hold unique CodeInvalidationMutex. Returns true if CallRetStack should be flushed.
  bool InvalidateCacheRangeNoLock(uint64_t Start, uint64_t Length, const FEXCore::Context::CodeRangeInvalidationResult& Result) {
    if (Length == 0 || !Result.FoundCode || !TouchedAnyCode) {
      return false;
    }

    if (Result.Overflowed) {
      // Legacy full-cache fallback: zero GuestCode only (leaving HostCode, PagePointer, and AllocateOffset
      // intact for concurrent lock-free L1/L2 readers on live threads).
      auto* L1 = reinterpret_cast<LookupCacheEntry*>(L1Pointer);
      for (size_t i = 0; i < CurrentL1Entries; ++i) {
        if (L1[i].GuestCode != 0) {
          L1[i].GuestCode = 0;
        }
      }
      if (!DisableL2Cache()) {
        auto* L2Entries = reinterpret_cast<LookupCacheEntry*>(PageMemory);
        const size_t L2Count = AllocateOffset / sizeof(LookupCacheEntry);
        for (size_t i = 0; i < L2Count; ++i) {
          if (L2Entries[i].GuestCode != 0) {
            L2Entries[i].GuestCode = 0;
          }
        }
      }
      return true;
    }

    bool NeedsCallRetFlush = false;
    for (const uint64_t Entry : Result.InvalidatedEntries.span()) {
      if (HasTouchedCodePage(Entry >> 12)) {
        InvalidateCacheNoLock(Entry);
        NeedsCallRetFlush = true;
      }
    }

    if (!NeedsCallRetFlush && Result.InvalidatedEntries.empty()) {
      NeedsCallRetFlush = MayHaveTouchedRange(Start, Length);
    }

    return NeedsCallRetFlush;
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken& lk) {
    Shared->AddBlockLink(GuestDestination, HostLink, delinker, lk);
  }

  void ClearCache(const LookupCacheWriteLockToken&);
  void ClearL2Cache(const LookupCacheBaseLockToken&);
  void ClearThreadLocalCaches(const LookupCacheWriteLockToken&);

  uintptr_t GetL1Pointer() const {
    return L1Pointer;
  }
  uintptr_t GetScaledL1PointerMask() const {
    return L1PointerMask << FEXCore::ilog2(sizeof(LookupCache::LookupCacheEntry));
  }
  uintptr_t GetPagePointer() const {
    return PagePointer;
  }
  uintptr_t GetVirtualMemorySize() const {
    return VirtualMemSize;
  }

  // This needs to be taken before reads or writes to L2, L3, CodePages,
  // and before writes to L1. Concurrent access from a thread that this LookupCache doesn't belong to
  // may only happen during cross thread invalidation (::Erase).
  // All other operations must be done from the owning thread.
  // Some care is taken so that L1 lookups can be done without locks, and even tearing is unlikely to lead to a crash.
  // This approach has not been fully vetted yet.
  // Also note that L1 lookups might be inlined in the JIT Dispatcher and/or block ends.
  [[nodiscard]]
  LookupCacheReadLockToken AcquireReadLock() {
    return Shared->AcquireReadLock();
  }

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock() {
    return Shared->AcquireWriteLock();
  }

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock(FEXCore::Core::InternalThreadState* Thread) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      (Thread && Thread->ThreadStats) ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    return Shared->AcquireWriteLock();
  }

private:
  __attribute__((noinline)) void
  UpdateDynamicL1StatsSlow(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, uint64_t HostCode) {
#ifdef ARCHITECTURE_arm64
    const uint64_t CurrentCycles = FEXCore::Utils::SpinWaitLock::GetCycleCounter();
    const uint64_t ElapsedCycles = CurrentCycles - LastPeriodCycles;
    const uint64_t Freq = FEXCore::Utils::SpinWaitLock::CycleCounterFrequency;
    if (Freq != 0 && (ElapsedCycles * 4U) >= Freq) {
      const uint64_t PeriodMs = std::max<uint64_t>(1, (ElapsedCycles * 1000ULL) / Freq);
#else
    const auto CurrentTime = std::chrono::steady_clock::now();
    const auto Period = CurrentTime - LastPeriod;
    if (Period >= SamplePeriod) {
      const uint64_t PeriodMs = std::max<uint64_t>(1, static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Period).count()));
#endif
      const __uint128_t ScaledHits = static_cast<__uint128_t>(L2L3CacheHits) * 1000U;

      if (ScaledHits >= static_cast<__uint128_t>(DynamicL1CacheIncreaseCountHeuristic()) * PeriodMs) {
        if (CurrentL1Entries < MAX_L1_ENTRIES) {
          // Entries whose address has the new mask bit set would be unreachable by InvalidateCache
          FEXCore::Allocator::VirtualDontNeed(reinterpret_cast<void*>(L1Pointer), CurrentL1Entries * sizeof(LookupCacheEntry), false);

          CurrentL1Entries = std::min(CurrentL1Entries << 2, MAX_L1_ENTRIES);
          L1PointerMask = CurrentL1Entries - 1;

          const size_t NewBytes = CurrentL1Entries * sizeof(LookupCacheEntry);
          if (NewBytes >= L1_THP_PROMOTE_BYTES) {
            FEXCore::Allocator::VirtualTHPControl(reinterpret_cast<const void*>(L1Pointer), NewBytes,
                                                  FEXCore::Allocator::THPControl::Enable);
            L1THPEnabled = true;
          }

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();

          // Re-populate our cached entry after clearing L1 for the wider mask.
          AddL1Entry(GuestAddress, HostCode);
        }
      } else if (ScaledHits < static_cast<__uint128_t>(DynamicL1CacheDecreaseCountHeuristic()) * PeriodMs) {
        if (CurrentL1Entries > MIN_L1_ENTRIES) {
          CurrentL1Entries >>= 1;
          L1PointerMask = CurrentL1Entries - 1;

          const size_t NewBytes = CurrentL1Entries * sizeof(LookupCacheEntry);
          if (L1THPEnabled && NewBytes < L1_THP_PROMOTE_BYTES) {
            FEXCore::Allocator::VirtualTHPControl(reinterpret_cast<const void*>(L1Pointer), MAX_L1_SIZE,
                                                  FEXCore::Allocator::THPControl::Disable);
            L1THPEnabled = false;
          } else if (L1THPEnabled) {
            FEXCore::Allocator::VirtualTHPControl(reinterpret_cast<const void*>(L1Pointer + NewBytes), MAX_L1_SIZE - NewBytes,
                                                  FEXCore::Allocator::THPControl::Disable);
          }

          // Madvise the entries that we are dropping. Gives the memory back to the OS.
          LookupCacheEntry* FirstZeroL1Entry = &reinterpret_cast<LookupCacheEntry*>(L1Pointer)[CurrentL1Entries];
          size_t ZeroMemorySize = (MAX_L1_ENTRIES - CurrentL1Entries) * sizeof(LookupCacheEntry);
          FEXCore::Allocator::VirtualDontNeed(FirstZeroL1Entry, ZeroMemorySize, false);

          // Update the thread's L1 pointer mask to decrease how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();
        }
      }

      // Update Last period to start again.
#ifdef ARCHITECTURE_arm64
      LastPeriodCycles = CurrentCycles;
#else
      LastPeriod = CurrentTime;
#endif
      L2L3CacheHits = 0;
    }
  }

  __attribute__((noinline)) void
  CacheL2MappingSlow(uint64_t FullAddress, uintptr_t HostCode, const LookupCacheBaseLockToken& lk) {
    // Do ful map
    uint64_t Address = FullAddress & (VirtualMemSize - 1);

    uint64_t PageOffset = Address & (0x0FFF);
    Address >>= 12;

    uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
    uint64_t LocalPagePointer = Pointers[Address];
    if (!LocalPagePointer) {
      // We don't have a page pointer for this address
      // Allocate one now if we can
      uintptr_t NewPageBacking = AllocateBackingForPage();
      if (!NewPageBacking) [[unlikely]] {
        // Couldn't allocate, clear L2 and retry
        ClearL2Cache(lk);
        NewPageBacking = AllocateBackingForPage();
        if (!NewPageBacking) [[unlikely]] {
          return;
        }
      }
      Pointers[Address] = NewPageBacking;
      LocalPagePointer = NewPageBacking;
    }

    // Add the new pointer to the page block
    auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

    // This silently replaces existing mappings
    BlockPointers[PageOffset].GuestCode = FullAddress;
    BlockPointers[PageOffset].HostCode = HostCode;
  }

  void AddL1Entry(uint64_t GuestAddress, uint64_t HostCode) {
    if (GuestAddress == 0) [[unlikely]] {
      return;
    }
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[L1Index(GuestAddress)];
    L1Entry.GuestCode = GuestAddress;
    L1Entry.HostCode = HostCode;
  }

  static size_t TouchedPageBit(uint64_t PageNum) {
    return static_cast<size_t>((PageNum ^ (PageNum >> 14)) & (TOUCHED_BLOOM_BITS - 1));
  }

  void MarkTouchedCodePage(uint64_t PageNum) {
    const size_t Bit = TouchedPageBit(PageNum);
    TouchedCodePageBloom[Bit >> 6] |= (1ULL << (Bit & 63));
    TouchedAnyCode = true;
  }

  bool HasTouchedCodePage(uint64_t PageNum) const {
    if (!TouchedAnyCode) {
      return false;
    }
    const size_t Bit = TouchedPageBit(PageNum);
    return (TouchedCodePageBloom[Bit >> 6] & (1ULL << (Bit & 63))) != 0;
  }

  bool MayHaveTouchedRange(uint64_t Start, uint64_t Length) const {
    if (!TouchedAnyCode || Length == 0) {
      return false;
    }
    const uint64_t StartPage = Start >> 12;
    const uint64_t Last = (Length - 1) > (UINT64_MAX - Start) ? UINT64_MAX : Start + (Length - 1);
    const uint64_t EndPage = Last >> 12;
    const uint64_t PageCount = EndPage - StartPage + 1;
    if (PageCount > 64) {
      return true;
    }
    for (uint64_t Page = StartPage; Page <= EndPage; ++Page) {
      if (HasTouchedCodePage(Page)) {
        return true;
      }
    }
    return false;
  }

  void ClearTouchedCodePages() {
    if (TouchedAnyCode) {
      std::memset(TouchedCodePageBloom, 0, sizeof(TouchedCodePageBloom));
      TouchedAnyCode = false;
    }
  }

  uintptr_t AllocateBackingForPage() {
    uintptr_t NewBase = AllocateOffset;
    uintptr_t NewEnd = AllocateOffset + SIZE_PER_PAGE;

    if (NewEnd >= CODE_SIZE) {
      // We ran out of block backing space. Need to clear the block cache and tell the JIT cores to clear their caches as well
      // Tell whatever is calling this that it needs to do it.
      return 0;
    }

    AllocateOffset = NewEnd;
    return PageMemory + NewBase;
  }

public:
  // Hot lookup fields packed into the first 64-byte cache line.
  GuestToHostMap* Shared = nullptr;

private:
  uintptr_t PagePointer {};
  uintptr_t L1Pointer {};
  uintptr_t L1PointerMask {};
  uint64_t VirtualMemSize {};
  uint64_t L2L3CacheHits {};
  FEX_CONFIG_OPT(DynamicL1Cache, DYNAMICL1CACHE);
  FEX_CONFIG_OPT(DisableL2Cache, DISABLEL2CACHE);

  uintptr_t PageMemory {};
  size_t TotalCacheSize {};
  size_t AllocateOffset {};

  FEXCore::Context::ContextImpl* ctx;
  size_t CurrentL1Entries = MIN_L1_ENTRIES;
  bool L1THPEnabled {false};
#ifdef ARCHITECTURE_arm64
  uint64_t LastPeriodCycles {};
#else
  std::chrono::steady_clock::time_point LastPeriod {};
  constexpr static std::chrono::milliseconds SamplePeriod {250};
#endif
  FEX_CONFIG_OPT(DynamicL1CacheIncreaseCountHeuristic, DYNAMICL1CACHEINCREASECOUNTHEURISTIC);
  FEX_CONFIG_OPT(DynamicL1CacheDecreaseCountHeuristic, DYNAMICL1CACHEDECREASECOUNTHEURISTIC);

  // Start with 8k entries in L1 (128 KiB per thread) to avoid cold/idle thread THP bloat.
  // Cap at 512k entries (8 MiB per thread) to bound multi-thread RAM and stay L2-friendly.
  constexpr static size_t MIN_L1_ENTRIES = 8 * 1024;   // Must be a power of 2
  constexpr static size_t MAX_L1_ENTRIES = 512 * 1024; // Must be a power of 2
  constexpr static size_t L1_THP_PROMOTE_BYTES = 2 * 1024 * 1024;

  constexpr static size_t CODE_SIZE = 128 * 1024 * 1024;
  constexpr static size_t SIZE_PER_PAGE = FEXCore::Utils::FEX_PAGE_SIZE * sizeof(LookupCacheEntry);
  constexpr static size_t MAX_L1_SIZE = MAX_L1_ENTRIES * sizeof(LookupCacheEntry);

  constexpr static size_t TOUCHED_BLOOM_WORDS = 256;
  constexpr static size_t TOUCHED_BLOOM_BITS = TOUCHED_BLOOM_WORDS * 64;
  bool TouchedAnyCode {false};
  uint64_t TouchedCodePageBloom[TOUCHED_BLOOM_WORDS] {};

public:
  // Cold scratch buffer placed after hot lookup members so fast lookups stay in L1 cache lines.
  DiskCache::CodeHitData DiskCacheHitScratch {};
};
} // namespace FEXCore
