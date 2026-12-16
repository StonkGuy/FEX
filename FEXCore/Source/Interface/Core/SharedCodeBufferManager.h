// SPDX-License-Identifier: MIT
/*
$info$
category: code buffer ~ Thread shared code buffer management
tags: backend|shared
$end_info$
*/
#pragma once

#include <FEXCore/fextl/memory.h>
#include <FEXCore/Utils/MathUtils.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Utils/TypeDefines.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace FEXCore {
struct GuestToHostMap;
}

namespace FEXCore::CPU {
struct CodeBuffer {
  fextl::unique_ptr<GuestToHostMap> LookupCache;

  CodeBuffer(size_t Size, bool ShouldBeNamed);
  CodeBuffer(const CodeBuffer&) = delete;
  CodeBuffer& operator=(const CodeBuffer&) = delete;
  CodeBuffer(CodeBuffer&& oth) = delete;
  CodeBuffer& operator=(CodeBuffer&&) = delete;

  ~CodeBuffer();

  // Atomically allocate a fixed size buffer out of the current allocated codebuffer.
  // Lockless because it's just a linear allocator.
  struct CodeBufferAllocation {
    const uint8_t* BufferBase;
    uint8_t* BufferAllocationOffset;
  };

  // Partition buffers larger than ZONE_SIZE into 128 MiB zones so a single block allocation
  // never spans a zone boundary, keeping intra-block branches within ARM64's +/-128 MiB range.
  // Inter-block links across zones already fall back to jump thunks in ExitFunctionLink.
  static constexpr size_t ZONE_SIZE = 1024 * 1024 * 128;

  size_t NumZones() const {
    return AllocatedSize > ZONE_SIZE ? (AllocatedSize + ZONE_SIZE - 1) / ZONE_SIZE : 1;
  }

  size_t ZoneBytes() const {
    return NumZones() == 1 ? AllocatedSize : ZONE_SIZE;
  }

  uint8_t* ZoneBegin(size_t Zone) const {
    return Ptr + Zone * ZoneBytes();
  }

  uint8_t* ZoneCodeEnd(size_t Zone) const {
    uint8_t* RawEnd = ZoneBegin(Zone) + ZoneBytes();
    return std::min(RawEnd, CodeBufferEnd);
  }

  CodeBufferAllocation AtomicAllocateBuffer(size_t Size) {
    if (Size > ZONE_SIZE) {
      return {};
    }
    Size = FEXCore::AlignUp(Size, 16);
    LOGMAN_THROW_A_FMT(reinterpret_cast<uintptr_t>(CodeBufferOffset.load(std::memory_order_relaxed)) % 16 == 0,
                       "Buffer needs to always be 16B aligned!");

    auto ExpectedOffset = CodeBufferOffset.load(std::memory_order_relaxed);
    const size_t ZBytes = ZoneBytes();
    const size_t TotalZones = NumZones();

    for (;;) {
      if (ExpectedOffset >= CodeBufferEnd) {
        return {};
      }

      const size_t Used = static_cast<size_t>(ExpectedOffset - Ptr);
      const size_t Zone = Used / ZBytes;
      if (Zone >= TotalZones) {
        return {};
      }

      uint8_t* Start = ExpectedOffset;
      uint8_t* ZEnd = ZoneCodeEnd(Zone);

      // Never allow a single block allocation to span a zone boundary.
      if (static_cast<size_t>(ZEnd - Start) < Size) {
        if (Zone + 1 >= TotalZones) {
          // Couldn't fit in the final zone.
          return {};
        }
        uint8_t* NextStart = ZoneBegin(Zone + 1);
        uint8_t* NextEnd = ZoneCodeEnd(Zone + 1);
        if (static_cast<size_t>(NextEnd - NextStart) < Size) {
          // Allocation exceeds usable size of the next zone (e.g. final zone minus guard page).
          return {};
        }
        Start = NextStart;
      }

      uint8_t* DesiredOffset = Start + Size;
      if (CodeBufferOffset.compare_exchange_strong(ExpectedOffset, DesiredOffset)) {
        // Managed to fit.
        return {
          .BufferBase = Ptr,
          .BufferAllocationOffset = Start,
        };
      }
    }
  }

  // Returns the total number of bytes available for storing code
  size_t UsableSize() const {
    return AllocatedSize - FEXCore::Utils::FEX_PAGE_SIZE;
  }

  // Returns the full size of the buffer, including the guard page.
  size_t TotalAllocationSize() const {
    return AllocatedSize;
  }

  // Returns the num of bytes currently allocated from the allocator.
  size_t AllocatedSpaceUsed() const {
    return CodeBufferOffset - Ptr;
  }

  // Trivially reset the allocator.
  void Reset() {
    CodeBufferOffset = Ptr;
  }

  // Returns the base of the buffer.
  uint8_t* GetBufferBase() const {
    return Ptr;
  }

private:
  uint8_t* Ptr;
  uint8_t* CodeBufferEnd;
  size_t AllocatedSize; // including guard page; see UsableSize()

  // Code buffer allocation information.
  std::atomic<uint8_t*> CodeBufferOffset {};
};

/**
 * A manager that coordinates access to the CodeBuffer used for compiling new code across threads.
 *
 * The CodeBuffer is managed as a partially persistent data structure:
 * - Exactly one CodeBuffer is now designated as "active", which means data can be appended to it
 * - Lossy modifications to the active CodeBuffer will not invalidate any data in use by other threads (which is what enables save CodeBuffer sharing across threads)
 * - Instead, such lossy modifications trigger a new "version" of the data in the modifying thread. Old versions of the CodeBuffer persist as read-only data for use by the other threads.
 * - The other threads can update their version of the CodeBuffer. This will decrease the reference count and eventually trigger deallocation of the old version
 */
class SharedCodeBufferManager {
public:
  SharedCodeBufferManager();
  virtual ~SharedCodeBufferManager() = default;

  // Returns the monotonic generation counter bumped whenever Latest changes.
  uint64_t GetGeneration() const {
    return Generation.load(std::memory_order_acquire);
  }

  // Get the CodeBuffer that was most recently allocated.
  // This is the only CodeBuffer that data may be written to.
  fextl::shared_ptr<CodeBuffer> GetLatest();
  fextl::shared_ptr<CodeBuffer> GetLatest(uint64_t& OutGeneration);

  // Allocate a new CodeBuffer with geometric growth up to an internal maximum.
  // If ExpectedPrev is non-null and Latest has already rotated past ExpectedPrev, returns the existing Latest.
  // Subsequent calls to GetLatest will point to the returned buffer.
  fextl::shared_ptr<CodeBuffer> StartLargerCodeBuffer(const fextl::shared_ptr<CodeBuffer>& ExpectedPrev = nullptr,
                                                      uint64_t* OutGeneration = nullptr);

  // Allocate a new CodeBuffer with maximum internal size.
  // Subsequent calls to GetLatest will point to the returned buffer.
  fextl::shared_ptr<CodeBuffer> StartMaximalCodeBuffer();

  virtual void OnCodeBufferAllocated(const std::shared_ptr<CodeBuffer>&) {};

#ifndef _WIN32
  void LockBeforeFork() {
    Lock.lock();
  }

  void UnlockAfterFork(bool Child) {
    if (Child) {
      Lock.StealAndDropActiveLocks();
    } else {
      Lock.unlock();
    }
  }
#endif

private:
  FEXCore::ForkableUniqueMutex Lock;
  fextl::shared_ptr<CodeBuffer> Latest;
  std::atomic<uint64_t> Generation {0};

  fextl::shared_ptr<CodeBuffer> AllocateNewLocked(size_t Size);

  bool NameJITBuffers {true};
};
} // namespace FEXCore::CPU
