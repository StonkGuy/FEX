// SPDX-License-Identifier: MIT
#pragma once
#include "Interface/Core/JIT/Relocations.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/CPUBackend.h"

#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/File.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Utils/WorkQueueThread.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/unordered_set.h>
#include <FEXCore/fextl/robin_map.h>
#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/vector.h>
#include <array>
#include <cstring>
#include <stdint.h>
#include <mutex>
#include <shared_mutex>
#include <optional>
#include <span>
#include <xxhash.h>

namespace FEXCore {

namespace Context {
  class ContextImpl;
}

namespace DiskCache {

  namespace MesaFOZ {

#define FOSSILIZE_BLOB_HASH_LENGTH 40 /* SHA1 hexadecimal string length */

    struct __attribute__((packed)) foz_payload_key {
      uint8_t bytes[FOSSILIZE_BLOB_HASH_LENGTH];
    };

    struct __attribute__((packed)) foz_payload_header {
      uint32_t payload_size;
      uint32_t format;
      uint32_t crc;
      uint32_t uncompressed_size;
    };

    struct mesa_index_db_file_entry;

  } // namespace MesaFOZ

  class IndexedDB;

  struct MemoryLRUKey {
    uint64_t LookupKey;
    XXH128_hash_t GuestHash;
    uint64_t GuestFootprint;
    uint32_t Size;
  };

  struct IndexEntry {
    IndexedDB* DB {};
    uint64_t Offset {};
    uint32_t Size {};
    uint32_t GuestSize {};
    XXH128_hash_t GuestHash {};
    fextl::shared_ptr<fextl::vector<uint8_t>> MemoryBlob;
    std::array<uint32_t, 2> InlineExtents {};
    fextl::vector<uint32_t> OverflowExtents;
    uint32_t ExtentsCount {};
    std::optional<fextl::list<MemoryLRUKey>::iterator> LRUEntry;

    std::span<const uint32_t> GetGuestExtents() const {
      if (ExtentsCount <= InlineExtents.size()) {
        return {InlineExtents.data(), ExtentsCount};
      }
      return OverflowExtents;
    }

    void SetGuestExtents(std::span<const uint32_t> Extents) {
      ExtentsCount = static_cast<uint32_t>(Extents.size());
      if (ExtentsCount <= InlineExtents.size()) {
        if (ExtentsCount) {
          memcpy(InlineExtents.data(), Extents.data(), ExtentsCount * sizeof(uint32_t));
        }
        OverflowExtents.clear();
      } else {
        OverflowExtents.assign(Extents.begin(), Extents.end());
      }
    }
  };

  struct IndexCacheHead {
    struct IndexEntry MainEntry;
    uint64_t MainEntryFootprint;
    fextl::unique_ptr<fextl::multimap<uint64_t, IndexEntry>> MoreEntries; // sorted by guest footprint
  };

  struct __attribute__((packed)) BlobFixedHeader {
    uint32_t GuestSize;
    uint32_t HostSize;
    uint32_t EntryPointCount;
    uint32_t SmallRelocCount;
    uint32_t ThunkRelocCount;
    XXH128_hash_t GuestHash;
  };

  // packed struct for types 0, 2 and 3. type 1 is bigger and separate below
  struct __attribute__((packed)) BlobSmallRelocation {
    uint32_t Offset;
    uint8_t Type;
    union {
      struct __attribute__((packed)) {
        uint32_t Symbol;
      } Named;
      struct __attribute__((packed)) {
        uint64_t GuestRIP;
      } RIPLiteral;
      struct __attribute__((packed)) {
        uint8_t RegisterIndex;
        uint64_t GuestRIP;
      } RIPMove;
      struct __attribute__((packed)) {
        uint8_t RegisterIndex;
        uint8_t ValueSize;
        uint32_t SiteOffset;
      } PatchableData;
    };
  };

  // type 1, implicit
  struct __attribute__((packed)) BlobThunkRelocation {
    uint32_t Offset;
    uint8_t RegisterIndex;
    uint8_t SymbolHash[32]; // sha256sum in the real RelocNamedThunkMove
  };

  struct CodeHitData {
    fextl::vector<uint8_t> Blob;
    fextl::vector<uint64_t> GuestPagesStorage;
    std::span<uint8_t> HostCode;
    std::span<const uint64_t> GuestPages;
    std::span<uint64_t> EntryPointRIPs;
    std::span<const uint32_t> EntryPointHostOffsets;

    // the spans above point to memory owned by the Blob/GuestPagesStorage vecs, so it's important this can't be copied
    CodeHitData() = default;
    CodeHitData(CodeHitData&&) = default;
    CodeHitData& operator=(CodeHitData&&) = default;
    CodeHitData(const CodeHitData&) = delete;
    CodeHitData& operator=(const CodeHitData&) = delete;

    void Reset() {
      Blob.clear();
      GuestPagesStorage.clear();
      HostCode = {};
      GuestPages = {};
      EntryPointRIPs = {};
      EntryPointHostOffsets = {};
    }
  };

  using Index = fextl::robin_map<uint64_t, IndexCacheHead>;

  class FOZFile {
  public:
    bool Open(const fextl::string& CacheFileName, bool ReadOnly);
    bool Lock(uint32_t TimeoutMS) {
      if (!FD) {
        return false;
      }
      return FD->Lock(TimeoutMS);
    }
    bool Unlock() {
      if (!FD) {
        return false;
      }
      return FD->Unlock();
    }
    File::File::FileHandleType GetHandle() {
      return FD ? FD->GetHandle() : (File::File::FileHandleType)-1;
    }
    ssize_t Size();
    bool ReadAll(fextl::vector<uint8_t>& Out); // from first blob
    bool ReadBlob(uint64_t Offset, std::span<uint8_t> OutBlob);
    bool WriteRaw(std::span<const uint8_t> Data, uint64_t Offset);
    bool WriteBlob(const MesaFOZ::foz_payload_key& Key, std::span<const std::span<const uint8_t>> BlobChunks, uint64_t& OutBlobOffset);
#ifndef _WIN32
    void CloseAfterFork() {
      FD.reset();
    }
#endif

  private:
    static constexpr uint32_t OPEN_LOCK_TIMEOUT_MS = 100;

    fextl::string FileName;
    fextl::unique_ptr<File::File> FD;
    bool ReadOnly = false;
  };

  class IndexedDB {
  public:
    struct BatchStoreEntry {
      const MesaFOZ::foz_payload_key* UniqueKey {};
      uint64_t LookupKey {};
      std::span<const uint8_t> Blob;
      std::span<const uint8_t> IndexBlob;
      uint64_t OutBlobOffset {};
      bool Success {false};
    };

    ~IndexedDB();
    bool Open(const fextl::string& CacheDBName, bool ReadOnly);
    void PopulateIndex(Index& CacheIndex, bool& FoundMetadata);
    bool ReadCacheBlob(uint64_t Offset, std::span<uint8_t> OutBlob);
    bool StoreCacheBlob(const MesaFOZ::foz_payload_key& UniqueKey, uint64_t LookupKey, std::span<const uint8_t> Blob,
                        MesaFOZ::mesa_index_db_file_entry& IndexEntry, std::span<const uint8_t> IndexBlob);
    void StoreCacheBlobBatch(std::span<BatchStoreEntry> Entries);
    bool Full() const {
      return MaxSizeReached;
    }
    bool HasFileMapping() const {
      return CacheFileMapping != nullptr;
    }
#ifndef _WIN32
    void CloseFDsAfterFork(bool CloseCacheFD) {
      IndexFOZ.CloseAfterFork();
      if (CloseCacheFD) {
        CacheFOZ.CloseAfterFork();
      }
      if (CloseCacheFD && !ReadOnly) {
        ReadOnly = true;
      }
    }
#endif

  private:
    // stores run on the Writer, so returning quick isn't as important
    static constexpr uint32_t STORE_LOCK_TIMEOUT_MS = 1000;
    static constexpr uint64_t BIG_MAPPING_SIZE = 1ULL << 33;

    FOZFile CacheFOZ;
    uint8_t* CacheFileMapping = nullptr;
    uint64_t CacheFileMappingSize = 0;
    std::atomic<uint64_t> CacheFileSize {};
    FOZFile IndexFOZ;
    fextl::vector<uint8_t> CacheStageBuffer;
    fextl::vector<uint8_t> IndexStageBuffer;
    bool ReadOnly = false;
    bool MaxSizeReached = false;

    FEX_CONFIG_OPT(MaxFileSize, DISKCACHEMAXFILESIZE);
  };

  class DiskCache {
  public:
    void Init(FEXCore::Context::ContextImpl* CTX);

    bool Lookup(Core::InternalThreadState* Thread, const HLE::ExecutableRangeInfo& RangeInfo,
                const std::optional<ExecutableFileSectionInfo>& Region, uint64_t GuestRIP, uint64_t MaxInst,
                std::optional<uint64_t>& GuestCodeKey, CodeHitData& HitData, bool& DecoderSetup);
    void Validate(uint64_t GuestCodeKey, const CodeHitData& Hit, const CPU::CPUBackend::CompiledCode& CompiledCode,
                  const std::optional<ExecutableFileSectionInfo>& Region);
    bool Store(Core::InternalThreadState* Thread, const HLE::ExecutableRangeInfo& RangeInfo,
               const std::optional<ExecutableFileSectionInfo>& Region, uint64_t GuestRIP, uint64_t GuestCodeKey, uint64_t GuestCodeStart,
               uint64_t GuestCodeLength, const CPU::CPUBackend::CompiledCode& CompiledCode,
               std::span<const FEXCore::CPU::Relocation> Relocations, const Frontend::Decoder::DecodedBlockInformation* DecodedBlockInfo);

    bool IsWritingDiskCache() const {
      return WritingDiskCache;
    }
    bool IsReadingDiskCache() const {
      return ReadingDiskCache;
    }
    bool IsValidating() const {
      return Validation;
    }

#ifndef _WIN32
    void LockBeforeFork(FEXCore::Core::InternalThreadState* Thread);
    void UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child);
#endif

  private:
    bool OpenCacheDB(const fextl::string& CacheDBName, bool ReadOnly);
    uint64_t MakeLookupKey(Core::InternalThreadState* Thread, const uint64_t ModuleOffset, bool Writable, bool MonoBackpatcher);
    IndexEntry* LookupLocked(const uint64_t LookupKey, const XXH128_hash_t& GuestHash, const uint64_t GuestFootprint);

    bool ReadingDiskCache {};
    bool WritingDiskCache {};
    FEXCore::Context::ContextImpl* CTX;
    XXH128_hash_t BucketHash;
    fextl::vector<fextl::unique_ptr<IndexedDB>> ROCacheDBs;
    fextl::unique_ptr<IndexedDB> RWCacheDB;
    Index Index;
    FEXCore::ForkableSharedMutex IndexLock;
    bool FoundMetadata = false;
    struct CacheStoreWorkItem;

    struct PruneMemoryLRUWorkItem;
    std::atomic<uint64_t> MemoryLRUCurrentSize {};
    FEXCore::ForkableUniqueMutex MemoryLRULock;
    fextl::list<MemoryLRUKey> MemoryLRU;

    // the Writer holds references to all this stuff above and needs to be last
    fextl::unique_ptr<WorkQueueThread> Writer;

    FEX_CONFIG_OPT(EnableDiskCache, DISKCACHE);
    FEX_CONFIG_OPT(Validation, DISKCACHEVALIDATION);
    FEX_CONFIG_OPT(MapDiskCacheFiles, DISKCACHEFILEMAPPING);
    FEX_CONFIG_OPT(RelocationFilter, DISKCACHERELOCATIONFILTER);
    FEX_CONFIG_OPT(AnonCaching, DISKCACHEANONCACHING);
    FEX_CONFIG_OPT(BasePathOverride, DISKCACHEPATH);
    FEX_CONFIG_OPT(RODBNames, DISKCACHERODBNAMES);
    FEX_CONFIG_OPT(MemoryLRUMaxSize, DISKCACHEMEMORYSIZE);

    uint64_t MemoryLRUEvictThreshold = MemoryLRUMaxSize / 25;
  };

  static constexpr uint16_t AnonPrefixGuestBytes = 64;
  // The current version of the diskcache.
  // This must be changed any time codegen changes occur!
  // Be aware of the impact of changing this frequently!
  // StonkGuy/FEX eac-<release>: bit 15 set, the fork's codegen revision in bits 8-14, the upstream version the
  // fork is based on in bits 0-7. Upstream never sets bit 15, so a cache written by the fork is never taken for
  // one written by an upstream FEX with the same number, or the reverse. Increment the revision with every fork
  // change that alters codegen; reset it to 1 on a rebase onto a new upstream version.
  // Revision 1 (eac-2611, on upstream 43): the eac-2610 series rebased onto FEX-2611.1 (POPF flags, IRET NT #GP,
  // MOV to and from FS/GS in 64-bit mode, instructions longer than 15 bytes raise #GP(0), ...).
  // Revision 2: stop coalescing OP_PUSH/OP_POP across OP_GUESTOPCODE boundaries.
  // Revision 3: expand DeadFlagCalculationElimination::FoldBranch and fix SVE256 VExtractToGPR upper-lane extraction.
  // Revision 4: classify OP_TESTZ, expand FoldBranch (UGT/ULE, cfinv peel, zero-extended <32b), L1 hash, and RSB pairing.
  // Revision 5: emit inner-shareable dmb ish* barriers for x86 fences.
  // Revision 6: optimize SHUFOpImpl same-source shuffles + SVE256 128-bit identity truncation and expand 32-bit KillMove ops.
  // Revision 7: fast-path syscall trampoline, PTEST/VTESTP self-test, DPPS 2D/3D zero-mask, 4-byte shuffles, and SyscallOp flags.
  // Revision 8: load CPUID's inputs behind the CPUID faulting branch (EnableCPUIDFaulting only).
  // Revision 9: segment and address size prefixes of more instructions, 32-bit IRET in 64-bit mode, JLE after UCOMISS, MMX PMADDWD.
  static constexpr uint16_t FormatVersion = 0x8000 | (9 << 8) | 43;

  static constexpr uint32_t LOOKUP_KEY_MAX_BUCKET_DEPTH = 500;

} // namespace DiskCache

} // namespace FEXCore
