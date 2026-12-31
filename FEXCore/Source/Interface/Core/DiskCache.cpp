// SPDX-License-Identifier: MIT

#define XXH_STATIC_LINKING_ONLY

#include "Interface/Core/Frontend.h"
#include "Interface/Context/Context.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/DiskCache.h>
#include <FEXCore/Core/DiskCacheFileMapper.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/FaultSafeRead.h>
#include <FEXCore/Utils/File.h>
#include <FEXCore/Utils/FileUtils.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SmallInlineVector.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXHeaderUtils/Filesystem.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>

namespace {
// Hashes guest memory that another guest thread can revoke meanwhile (see FaultSafeRead): false if it faulted.
template<typename UpdateFn>
bool HashGuestMemory(UpdateFn&& Update, uint64_t Address, uint64_t Size) {
  uint8_t Buffer[256];
  while (Size) {
    const uint64_t Chunk = std::min<uint64_t>(Size, sizeof(Buffer));
    if (!FEXCore::Utils::FaultSafeRead::Copy(Buffer, reinterpret_cast<const void*>(Address), Chunk)) {
      return false;
    }
    Update(Buffer, Chunk);
    Address += Chunk;
    Size -= Chunk;
  }
  return true;
}
} // namespace

namespace FEXCore {

namespace DiskCache {

  namespace MesaFOZ {

    enum { FOSSILIZE_COMPRESSION_NONE = 1, FOSSILIZE_COMPRESSION_DEFLATE = 2 };

    enum { FOSSILIZE_FORMAT_VERSION = 6, FOSSILIZE_FORMAT_MIN_COMPAT_VERSION = 5 };

#define FOZ_REF_MAGIC_SIZE 16

    static const uint8_t stream_reference_magic_and_version[FOZ_REF_MAGIC_SIZE] = {
      0x81, 'F', 'O', 'S', 'S', 'I', 'L', 'I', 'Z', 'E', 'D', 'B', 0, 0, 0, FOSSILIZE_FORMAT_VERSION, /* 4 bytes to use for versioning. */
    };

    struct __attribute__((packed)) mesa_index_db_file_entry {
      uint64_t hash;
      uint32_t size;
      uint64_t last_access_time;
      uint64_t cache_db_file_offset;
    };

  } // namespace MesaFOZ

  struct __attribute__((packed)) IndexExtraBlobHeader {
    XXH128_hash_t GuestHash; // StoreCacheBlob will assume it's here, care if moving
    uint64_t GuestFootprint;
    uint32_t GuestSize;
    uint32_t GuestExtentsCount;
  };

  static FileMapperFunc FileMapper = nullptr;
  static FileUnmapperFunc FileUnmapper = nullptr;

  bool FOZFile::Open(const fextl::string& FOZFileName, bool ReadOnly) {
    FileName = FOZFileName;
    this->ReadOnly = ReadOnly;

    File::FileModes Modes = File::FileModes::READ;
    if (!ReadOnly) {
      Modes = Modes | File::FileModes::WRITE | File::FileModes::CREATE;
    }
    FD = fextl::make_unique<File::File>(FileName.c_str(), Modes, false);
    if (!FD->IsValid()) {
      FD.reset();
      return false;
    }

    bool Valid = false;
    bool TookLock = false;
    ssize_t Size = FD->Size();

    if (Size < FOZ_REF_MAGIC_SIZE && !ReadOnly) {
      if (!FD->Lock(OPEN_LOCK_TIMEOUT_MS)) {
        FD.reset();
        return false;
      }
      TookLock = true;
      // check size again in case someone else made it while we waited
      Size = FD->Size();
    }

    if (Size == 0 && !ReadOnly) {
      Valid = FD->PWrite(MesaFOZ::stream_reference_magic_and_version, FOZ_REF_MAGIC_SIZE, 0) == FOZ_REF_MAGIC_SIZE;
    } else {
      uint8_t magic[FOZ_REF_MAGIC_SIZE];
      if (FD->PRead(magic, FOZ_REF_MAGIC_SIZE, 0) == FOZ_REF_MAGIC_SIZE &&
          memcmp(magic, MesaFOZ::stream_reference_magic_and_version, FOZ_REF_MAGIC_SIZE - 1) == 0) {
        int version = magic[FOZ_REF_MAGIC_SIZE - 1];
        Valid = version <= MesaFOZ::FOSSILIZE_FORMAT_VERSION && version >= MesaFOZ::FOSSILIZE_FORMAT_MIN_COMPAT_VERSION;
      }
    }

    if (TookLock) {
      FD->Unlock();
    }

    if (!Valid) {
      FD.reset();
    }
    return Valid;
  }

  ssize_t FOZFile::Size() {
    return FD ? FD->Size() : -1;
  }

  bool FOZFile::ReadAll(fextl::vector<uint8_t>& Out) {
    ssize_t FileSize = Size();
    if (FileSize < FOZ_REF_MAGIC_SIZE) {
      return false;
    }
    Out.resize((size_t)FileSize - FOZ_REF_MAGIC_SIZE);
    return FD->PRead(Out.data(), Out.size(), FOZ_REF_MAGIC_SIZE) == (ssize_t)Out.size();
  }

  bool FOZFile::ReadBlob(uint64_t Offset, std::span<uint8_t> OutBlob) {
    if (!FD || FD->PRead(OutBlob.data(), OutBlob.size(), Offset) != (ssize_t)OutBlob.size()) {
      return false;
    }
    return true;
  }

  bool FOZFile::WriteRaw(std::span<const uint8_t> Data, uint64_t Offset) {
    if (!FD) {
      return false;
    }
    size_t Written = 0;
    while (Written < Data.size()) {
      const ssize_t Res = FD->PWrite(Data.data() + Written, Data.size() - Written, Offset + Written);
      if (Res <= 0) {
        return false;
      }
      Written += static_cast<size_t>(Res);
    }
    return true;
  }

  bool FOZFile::WriteBlob(const MesaFOZ::foz_payload_key& Key, std::span<const std::span<const uint8_t>> BlobChunks, uint64_t& OutBlobOffset) {
    const ssize_t FileSize = FD ? FD->Size() : -1;
    if (FileSize < 0) {
      return false;
    }
    const uint64_t WriteOffset = static_cast<uint64_t>(FileSize);

    uint64_t TotalBlobSize = 0;
    for (const std::span<const uint8_t>& Chunk : BlobChunks) {
      TotalBlobSize += Chunk.size();
    }

    const MesaFOZ::foz_payload_header ScratchHeader {.payload_size = (uint32_t)TotalBlobSize,
                                                     .format = MesaFOZ::FOSSILIZE_COMPRESSION_NONE,
                                                     .crc = 0, // todo? maybe
                                                     .uncompressed_size = (uint32_t)TotalBlobSize};

    constexpr size_t RecordHeaderSize = sizeof(Key.bytes) + sizeof(ScratchHeader);
    OutBlobOffset = WriteOffset + RecordHeaderSize;

    const size_t TotalRecordSize = RecordHeaderSize + TotalBlobSize;
    uint8_t StackBuf[512];
    fextl::vector<uint8_t> HeapBuf;
    uint8_t* Buf = StackBuf;
    if (TotalRecordSize > sizeof(StackBuf)) {
      HeapBuf.resize(TotalRecordSize);
      Buf = HeapBuf.data();
    }

    memcpy(Buf, Key.bytes, sizeof(Key.bytes));
    memcpy(Buf + sizeof(Key.bytes), &ScratchHeader, sizeof(ScratchHeader));
    size_t Pos = RecordHeaderSize;
    for (const std::span<const uint8_t>& Chunk : BlobChunks) {
      if (!Chunk.empty()) {
        memcpy(Buf + Pos, Chunk.data(), Chunk.size());
        Pos += Chunk.size();
      }
    }

    return WriteRaw({Buf, TotalRecordSize}, WriteOffset);
  }

  bool IndexedDB::Open(const fextl::string& CacheDBName, bool ReadOnly) {
    if (!CacheFOZ.Open(CacheDBName + ".foz", ReadOnly)) {
      return false;
    }
    if (!IndexFOZ.Open(CacheDBName + "_idx.foz", ReadOnly)) {
      return false;
    }

    const ssize_t InitialCacheSize = CacheFOZ.Size();
    File::File::FileHandleType CacheFileHandle = CacheFOZ.GetHandle();
    if (FileMapper && CacheFileHandle != (File::File::FileHandleType)-1 && InitialCacheSize >= 0) {
      const uint64_t MapSize = ReadOnly ? static_cast<uint64_t>(InitialCacheSize) : BIG_MAPPING_SIZE;
      if (MapSize > 0) {
        CacheFileMapping = reinterpret_cast<uint8_t*>(FileMapper(CacheFileHandle, MapSize));
        if (CacheFileMapping) {
          CacheFileMappingSize = MapSize;
        }
      }
      CacheFileSize.store(static_cast<uint64_t>(InitialCacheSize), std::memory_order_release);
    }

    this->ReadOnly = ReadOnly;
    return true;
  }

  IndexedDB::~IndexedDB() {
    if (CacheFileMapping && FileUnmapper) {
      FileUnmapper(CacheFileMapping, CacheFileMappingSize);
      CacheFileMapping = nullptr;
      CacheFileMappingSize = 0;
    }
  }

  void IndexedDB::PopulateIndex(Index& CacheIndex, bool& FoundMetadata) {
    const uint8_t* IndexDataStart = nullptr;
    size_t IndexDataSize = 0;
    fextl::vector<uint8_t> Data;
    struct ScopedIndexUnmap {
      const uint8_t* Ptr = nullptr;
      uint64_t Size = 0;
      ~ScopedIndexUnmap() {
        if (Ptr && FileUnmapper) {
          FileUnmapper(const_cast<uint8_t*>(Ptr), Size);
        }
      }
    } IndexUnmapGuard;

    if (ReadOnly && FileMapper) {
      const ssize_t IndexFileSize = IndexFOZ.Size();
      if (IndexFileSize <= FOZ_REF_MAGIC_SIZE) {
        return;
      }
      File::File::FileHandleType IndexFileHandle = IndexFOZ.GetHandle();
      if (IndexFileHandle != (File::File::FileHandleType)-1) {
        if (const uint8_t* IndexMapping = reinterpret_cast<const uint8_t*>(FileMapper(IndexFileHandle, IndexFileSize))) {
          IndexUnmapGuard.Ptr = IndexMapping;
          IndexUnmapGuard.Size = static_cast<uint64_t>(IndexFileSize);
          IndexDataStart = IndexMapping + FOZ_REF_MAGIC_SIZE;
          IndexDataSize = static_cast<size_t>(IndexFileSize) - FOZ_REF_MAGIC_SIZE;
        }
      }
    }

    if (!IndexDataStart) {
      if (!IndexFOZ.ReadAll(Data)) {
        return;
      }
      IndexDataStart = Data.data();
      IndexDataSize = Data.size();
    }

    ssize_t CacheFOZSize = CacheFOZ.Size();
    if (CacheFOZSize < 0) {
      return;
    }

    constexpr size_t MinIndexRecordSize = sizeof(MesaFOZ::foz_payload_key) + sizeof(MesaFOZ::foz_payload_header) +
                                          sizeof(MesaFOZ::mesa_index_db_file_entry) + sizeof(IndexExtraBlobHeader);
    if (const size_t EstimatedEntries = IndexDataSize / MinIndexRecordSize; EstimatedEntries > 0) {
      CacheIndex.reserve(CacheIndex.size() + EstimatedEntries);
    }

    size_t ReadOffset = 0;
    while (ReadOffset + sizeof(MesaFOZ::foz_payload_key) + sizeof(MesaFOZ::foz_payload_header) <= IndexDataSize) {
      const auto* FOZKey = reinterpret_cast<const MesaFOZ::foz_payload_key*>(IndexDataStart + ReadOffset);
      ReadOffset += sizeof(MesaFOZ::foz_payload_key);
      const auto* FOZHeader = reinterpret_cast<const MesaFOZ::foz_payload_header*>(IndexDataStart + ReadOffset);
      ReadOffset += sizeof(MesaFOZ::foz_payload_header);

      uint64_t IndexBlobSize = sizeof(MesaFOZ::mesa_index_db_file_entry) + sizeof(IndexExtraBlobHeader);

      if (FOZHeader->payload_size < IndexBlobSize || FOZHeader->payload_size > IndexDataSize - ReadOffset) {
        break;
      }
      const size_t NextRecordOffset = ReadOffset + FOZHeader->payload_size;
      const auto* IndexBlobCommon = reinterpret_cast<const MesaFOZ::mesa_index_db_file_entry*>(IndexDataStart + ReadOffset);
      ReadOffset += sizeof(MesaFOZ::mesa_index_db_file_entry);
      const auto* IndexBlobExtra = reinterpret_cast<const IndexExtraBlobHeader*>(IndexDataStart + ReadOffset);
      ReadOffset += sizeof(IndexExtraBlobHeader);

      // skip corrupt (carefully) so we don't have to figure that out in the hot path later
      if (IndexBlobCommon->cache_db_file_offset > (uint64_t)CacheFOZSize ||
          IndexBlobCommon->size > (uint64_t)CacheFOZSize - IndexBlobCommon->cache_db_file_offset) {
        ReadOffset = NextRecordOffset;
        continue;
      }
      if (static_cast<uint64_t>(IndexBlobExtra->GuestSize) + sizeof(BlobFixedHeader) > IndexBlobCommon->size) {
        ReadOffset = NextRecordOffset;
        continue;
      }
      IndexBlobSize += static_cast<uint64_t>(IndexBlobExtra->GuestExtentsCount) * sizeof(uint32_t);
      if (FOZHeader->payload_size != IndexBlobSize) {
        break;
      }
      const auto* GuestExtents = reinterpret_cast<const uint32_t*>(IndexDataStart + ReadOffset);
      ReadOffset += static_cast<size_t>(IndexBlobExtra->GuestExtentsCount) * sizeof(uint32_t);
      if (FOZKey->bytes[39] != 0xFF) {
        if ((IndexBlobExtra->GuestExtentsCount & 1) != 0) {
          continue;
        }
        bool ExtentsValid = true;
        for (uint32_t i = 0; i < IndexBlobExtra->GuestExtentsCount; i += 2) {
          if ((uint64_t)GuestExtents[i] + GuestExtents[i + 1] > IndexBlobExtra->GuestSize) {
            ExtentsValid = false;
            break;
          }
        }
        if (!ExtentsValid) {
          continue;
        }
        IndexEntry NewEntry {this, IndexBlobCommon->cache_db_file_offset, IndexBlobCommon->size, IndexBlobExtra->GuestSize,
                             IndexBlobExtra->GuestHash};
        NewEntry.SetGuestExtents({GuestExtents, IndexBlobExtra->GuestExtentsCount});
        auto It = CacheIndex.find(IndexBlobCommon->hash);
        if (It == CacheIndex.end()) {
          CacheIndex.emplace(IndexBlobCommon->hash, IndexCacheHead {std::move(NewEntry), IndexBlobExtra->GuestFootprint, nullptr});
        } else {
          if (!It->second.MoreEntries.get()) {
            It->second.MoreEntries = fextl::make_unique<fextl::multimap<uint64_t, IndexEntry>>();
          }
          It->second.MoreEntries->insert({IndexBlobExtra->GuestFootprint, std::move(NewEntry)});
        }
      } else {
        FoundMetadata = true;
      }
    }
    // could truncate/delete index if we don't end up perfectly at end here
  }

  bool IndexedDB::ReadCacheBlob(uint64_t Offset, std::span<uint8_t> OutBlob) {
    if (CacheFileMapping && Offset <= CacheFileMappingSize && OutBlob.size() <= CacheFileMappingSize - Offset) {
      const uint64_t FileSize = CacheFileSize.load(std::memory_order_acquire);
      if (Offset > FileSize || OutBlob.size() > FileSize - Offset) {
        return false;
      }
      // todo could reduce copies by having a private mapping for relocs, etc
      memcpy(OutBlob.data(), CacheFileMapping + Offset, OutBlob.size());
      return true;
    } else {
      return CacheFOZ.ReadBlob(Offset, OutBlob);
    }
  }

  bool IndexedDB::StoreCacheBlob(const MesaFOZ::foz_payload_key& UniqueKey, uint64_t LookupKey, std::span<const uint8_t> Blob,
                                 MesaFOZ::mesa_index_db_file_entry& IndexEntry, std::span<const uint8_t> IndexBlob) {
    if (ReadOnly) {
      // shouldn't happen
      return false;
    }

    if (MaxSizeReached || CacheFileSize + Blob.size() >= MaxFileSize) {
      MaxSizeReached = true;
      return false;
    }

    if (!CacheFOZ.Lock(STORE_LOCK_TIMEOUT_MS) || !IndexFOZ.Lock(STORE_LOCK_TIMEOUT_MS)) {
      CacheFOZ.Unlock();
      IndexFOZ.Unlock();
      return false;
    }

    // write cache side first so we get offset for index
    std::span<const uint8_t> BlobChunks[] = {Blob};
    uint64_t BlobOffset = 0;
    if (!CacheFOZ.WriteBlob(UniqueKey, BlobChunks, BlobOffset)) {
      CacheFOZ.Unlock();
      IndexFOZ.Unlock();
      return false;
    }

    IndexEntry = {.hash = LookupKey,
                  .size = (uint32_t)Blob.size(),
                  .last_access_time = 0, // todo..
                  .cache_db_file_offset = BlobOffset};

    std::span<const uint8_t> IndexBlobChunks[] = {
      {(const uint8_t*)&IndexEntry, sizeof(IndexEntry)},
      IndexBlob,
    };
    uint64_t UnusedIndexBlobOffset = 0;
    if (!IndexFOZ.WriteBlob(UniqueKey, IndexBlobChunks, UnusedIndexBlobOffset)) {
      CacheFOZ.Unlock();
      IndexFOZ.Unlock();
      return false;
    }

    CacheFOZ.Unlock();
    IndexFOZ.Unlock();

    // publish new file size for memory-mapped reads
    if (CacheFileMapping) {
      CacheFileSize.store(BlobOffset + Blob.size(), std::memory_order_release);
    }

    return true;
  }

  void IndexedDB::StoreCacheBlobBatch(std::span<BatchStoreEntry> Entries) {
    if (ReadOnly || Entries.empty() || MaxSizeReached) {
      return;
    }

    if (!CacheFOZ.Lock(STORE_LOCK_TIMEOUT_MS) || !IndexFOZ.Lock(STORE_LOCK_TIMEOUT_MS)) {
      CacheFOZ.Unlock();
      IndexFOZ.Unlock();
      return;
    }

    const ssize_t CacheSizeRaw = CacheFOZ.Size();
    const ssize_t IndexSizeRaw = IndexFOZ.Size();
    if (CacheSizeRaw < 0 || IndexSizeRaw < 0) {
      CacheFOZ.Unlock();
      IndexFOZ.Unlock();
      return;
    }

    uint64_t CurrentCacheEOF = static_cast<uint64_t>(CacheSizeRaw);
    constexpr size_t RecordHeaderSize = sizeof(MesaFOZ::foz_payload_key) + sizeof(MesaFOZ::foz_payload_header);

    size_t TotalCacheBytes = 0;
    size_t TotalIndexBytes = 0;
    size_t StagedCount = 0;
    for (auto& Entry : Entries) {
      if (CurrentCacheEOF + RecordHeaderSize + Entry.Blob.size() >= MaxFileSize) {
        MaxSizeReached = true;
        break;
      }
      const size_t CacheRecSize = RecordHeaderSize + Entry.Blob.size();
      const size_t IndexRecSize = RecordHeaderSize + sizeof(MesaFOZ::mesa_index_db_file_entry) + Entry.IndexBlob.size();
      Entry.OutBlobOffset = CurrentCacheEOF + RecordHeaderSize;
      CurrentCacheEOF += CacheRecSize;
      TotalCacheBytes += CacheRecSize;
      TotalIndexBytes += IndexRecSize;
      ++StagedCount;
    }

    bool WriteSuccess = false;
    if (StagedCount > 0) {
      CacheStageBuffer.resize(TotalCacheBytes);
      IndexStageBuffer.resize(TotalIndexBytes);

      size_t CachePos = 0;
      size_t IndexPos = 0;
      uint8_t* CacheBuf = CacheStageBuffer.data();
      uint8_t* IndexBuf = IndexStageBuffer.data();

      for (size_t i = 0; i < StagedCount; ++i) {
        const auto& Entry = Entries[i];
        const uint32_t BlobSize = static_cast<uint32_t>(Entry.Blob.size());
        const MesaFOZ::foz_payload_header CacheHdr {
          .payload_size = BlobSize,
          .format = MesaFOZ::FOSSILIZE_COMPRESSION_NONE,
          .crc = 0,
          .uncompressed_size = BlobSize,
        };
        memcpy(CacheBuf + CachePos, Entry.UniqueKey->bytes, sizeof(Entry.UniqueKey->bytes));
        CachePos += sizeof(Entry.UniqueKey->bytes);
        memcpy(CacheBuf + CachePos, &CacheHdr, sizeof(CacheHdr));
        CachePos += sizeof(CacheHdr);
        if (!Entry.Blob.empty()) {
          memcpy(CacheBuf + CachePos, Entry.Blob.data(), Entry.Blob.size());
          CachePos += Entry.Blob.size();
        }

        const MesaFOZ::mesa_index_db_file_entry IdxEntry {
          .hash = Entry.LookupKey,
          .size = BlobSize,
          .last_access_time = 0,
          .cache_db_file_offset = Entry.OutBlobOffset,
        };
        const uint32_t IndexPayloadSize = static_cast<uint32_t>(sizeof(IdxEntry) + Entry.IndexBlob.size());
        const MesaFOZ::foz_payload_header IndexHdr {
          .payload_size = IndexPayloadSize,
          .format = MesaFOZ::FOSSILIZE_COMPRESSION_NONE,
          .crc = 0,
          .uncompressed_size = IndexPayloadSize,
        };
        memcpy(IndexBuf + IndexPos, Entry.UniqueKey->bytes, sizeof(Entry.UniqueKey->bytes));
        IndexPos += sizeof(Entry.UniqueKey->bytes);
        memcpy(IndexBuf + IndexPos, &IndexHdr, sizeof(IndexHdr));
        IndexPos += sizeof(IndexHdr);
        memcpy(IndexBuf + IndexPos, &IdxEntry, sizeof(IdxEntry));
        IndexPos += sizeof(IdxEntry);
        if (!Entry.IndexBlob.empty()) {
          memcpy(IndexBuf + IndexPos, Entry.IndexBlob.data(), Entry.IndexBlob.size());
          IndexPos += Entry.IndexBlob.size();
        }
      }

      if (CacheFOZ.WriteRaw(CacheStageBuffer, static_cast<uint64_t>(CacheSizeRaw)) &&
          IndexFOZ.WriteRaw(IndexStageBuffer, static_cast<uint64_t>(IndexSizeRaw))) {
        WriteSuccess = true;
        for (size_t i = 0; i < StagedCount; ++i) {
          Entries[i].Success = true;
        }
      }
    }

    CacheFOZ.Unlock();
    IndexFOZ.Unlock();

    if (WriteSuccess && CacheFileMapping) {
      CacheFileSize.store(CurrentCacheEOF, std::memory_order_release);
    }
  }

  bool DiskCache::OpenCacheDB(const fextl::string& CacheDBName, bool ReadOnly) {
    fextl::unique_ptr<IndexedDB> CurDB;

    if (!ReadOnly && RWCacheDB) {
      // rw already opened, just support one
      return false;
    }

    CurDB = fextl::make_unique<IndexedDB>();
    if (!CurDB) {
      return false;
    }

    if (!CurDB->Open(CacheDBName, ReadOnly)) {
      CurDB.reset();
      return false;
    }

    CurDB->PopulateIndex(Index, FoundMetadata);

    if (ReadOnly) {
      ROCacheDBs.push_back(std::move(CurDB));
    } else {
      RWCacheDB = std::move(CurDB);
    }

    return true;
  }

  FEX_DEFAULT_VISIBILITY void SetFileMapper(FileMapperFunc Func, FileUnmapperFunc UnmapFunc) {
    FileMapper = Func;
    FileUnmapper = UnmapFunc;
  }

  static inline void PruneStaleEntries(std::string_view CacheBase, std::string_view MachineBucketHash) {
    FEXCORE_PROFILE_SCOPED("DiskCache::PruneStaleEntries");
    FEX_CONFIG_OPT(DiskCachePruneStaleEntries, DISKCACHEPRUNESTALEENTRIES);

    if (!DiskCachePruneStaleEntries) {
      return;
    }

    struct SimpleCapture {
      std::string_view CacheBase, MachineBucketHash;
    } const SimpleCapture {
      .CacheBase = CacheBase,
      .MachineBucketHash = MachineBucketHash,
    };

    FEXCore::FileUtils::WalkDirectory(
      CacheBase,
      [](std::string_view name, bool is_dir, const void* user_data) {
        if (!is_dir) {
          return;
        }

        auto capture = reinterpret_cast<const struct SimpleCapture*>(user_data);

        // Current behaviour is to remove entries that no longer match the MachineBucketHash.
        // This means that if the Disk Cache version no longer matches, or the FEXCore::HostFeatures differ, then they get removed.
        if (name != capture->MachineBucketHash) {
          FEXCore::FileUtils::RecursiveRemoveDirectory(fextl::fmt::format("{}/{}", capture->CacheBase, name));
        }
      },
      &SimpleCapture);
  }

  void DiskCache::Init(FEXCore::Context::ContextImpl* CTX) {
    this->CTX = CTX;

    if (!EnableDiskCache) {
      return;
    }

    fextl::string SerializedConfig = FEXCore::Config::SerializeForCache();

    const auto HostFeatureHash = CTX->HostFeatures.HashForCaching();

    struct __attribute__((packed)) {
      uint16_t FormatVersion;
      uint64_t HostFeaturesHash;
    } MachineBucketData = {FormatVersion, HostFeatureHash.HostFeaturesHash};

    uint8_t ProcessFeaturesHash {};
    memcpy(&ProcessFeaturesHash, &HostFeatureHash.ProcessFeaturesHash, sizeof(ProcessFeaturesHash));
    LogMan::Msg::IFmt("Disk Cache features:");
    LogMan::Msg::IFmt("HostFeatures Hash: 0x{:016x}", HostFeatureHash.HostFeaturesHash);
    LogMan::Msg::IFmt("ProcessFeaturesHash: 0x{:02x}", ProcessFeaturesHash);

    fextl::vector<uint8_t> BucketBytes(sizeof(MachineBucketData) + sizeof(HostFeatureHash.ProcessFeaturesHash) + SerializedConfig.size());
    memcpy(BucketBytes.data(), &MachineBucketData, sizeof(MachineBucketData));

    // 64-bit mode and HostType is in the ProcessBucket hash only instead of the MachineBucketHash
    // These effect code-gen, but they aren't part of the MachineBucketHash, as it comes from Process state.
    memcpy(&BucketBytes[sizeof(MachineBucketData)], &HostFeatureHash.ProcessFeaturesHash, sizeof(HostFeatureHash.ProcessFeaturesHash));
    memcpy(BucketBytes.data() + sizeof(MachineBucketData) + sizeof(HostFeatureHash.ProcessFeaturesHash), SerializedConfig.data(),
           SerializedConfig.size());

    uint64_t MachineBucketHash = XXH3_64bits(BucketBytes.data(), sizeof(MachineBucketData));
    uint64_t ProcessBucketHash =
      XXH3_64bits(BucketBytes.data() + sizeof(MachineBucketData), sizeof(HostFeatureHash.ProcessFeaturesHash) + SerializedConfig.size());
    BucketHash.high64 = MachineBucketHash;
    BucketHash.low64 = ProcessBucketHash;

    fextl::string BasePath = BasePathOverride();
    if (BasePath.empty()) {
      BasePath = FEXCore::Config::GetCacheDirectory() + "DiskCache/";
    }

    const auto MachineBucketHashAsString = fextl::fmt::format("{:016x}", MachineBucketHash);
    PruneStaleEntries(BasePath, MachineBucketHashAsString);

    BasePath += MachineBucketHashAsString + "/";
    FHU::Filesystem::CreateDirectories(BasePath);

    if (!MapDiskCacheFiles) {
      FileMapper = nullptr;
    }

    const auto RWDBBasePath = fextl::fmt::format("{}RWCacheDB_{:016x}", BasePath, ProcessBucketHash);
    OpenCacheDB(RWDBBasePath, false);

    if (RWCacheDB && !FoundMetadata) {
      // we just opened a fresh cache, add a metadata blob
      MesaFOZ::foz_payload_key MetadataKey;
      memset(MetadataKey.bytes, 0xFF, sizeof(MetadataKey));
      IndexExtraBlobHeader MetaDataHeader = {};
      MesaFOZ::mesa_index_db_file_entry IndexEntry = {};
      RWCacheDB->StoreCacheBlob(MetadataKey, ~0, {BucketBytes.data(), BucketBytes.size()}, IndexEntry,
                                {reinterpret_cast<uint8_t*>(&MetaDataHeader), sizeof(MetaDataHeader)});
      Index.erase(~0);
    }

    std::string_view RONames = RODBNames();
    while (!RONames.empty()) {
      const auto Delim = RONames.find(',');
      const std::string_view ROName = RONames.substr(0, Delim);
      if (!ROName.empty()) {
        fextl::string RODBBasePath = BasePath;
        RODBBasePath += ROName;
        OpenCacheDB(RODBBasePath, true);
      }
      if (Delim == std::string_view::npos) {
        break;
      }
      // advance to next
      RONames.remove_prefix(Delim + 1);
    }

    WritingDiskCache = (bool)RWCacheDB;
    ReadingDiskCache = !ROCacheDBs.empty() || RWCacheDB != nullptr;

    if (IsWritingDiskCache()) {
      FEXCore::Threads::Flags WriterThreadFlags = {.LowPriority = true, .Internal = true};
      Writer = fextl::make_unique<WorkQueueThread>(WriterThreadFlags, "FEX:DiskCache");
    }
  }

  uint64_t DiskCache::MakeLookupKey(Core::InternalThreadState* Thread, const uint64_t CodeKey, bool Writable, bool MonoBackpatcher) {
    struct __attribute__((packed)) {
      uint64_t CodeKey;
      XXH128_hash_t BucketHash;
      uint8_t Flags;
    } BlobKeyBytes = {CodeKey, BucketHash, 0};

    if (Writable) {
      BlobKeyBytes.Flags |= 1 << 0;
    }
    if (CTX->AreMonoHacksActive()) {
      BlobKeyBytes.Flags |= 1 << 1;
    }
    if (Thread->CurrentFrame->State.flags[X86State::RFLAG_TF_RAW_LOC]) {
      BlobKeyBytes.Flags |= 1 << 2;
    }
    if (MonoBackpatcher) {
      BlobKeyBytes.Flags |= 1 << 3;
    }

    return XXH3_64bits(&BlobKeyBytes, sizeof(BlobKeyBytes));
  }

  struct DiskCache::PruneMemoryLRUWorkItem final : WorkQueueThread::WorkItem {
    DiskCache* Self;
    PruneMemoryLRUWorkItem(DiskCache* Self)
      : Self(Self) {}
    void Run() override {
      if (Self->MemoryLRUCurrentSize <= Self->MemoryLRUMaxSize + Self->MemoryLRUEvictThreshold) {
        return;
      }
      std::lock_guard IndexGuard(Self->IndexLock);
      std::lock_guard LRUGuard(Self->MemoryLRULock);
      if (Self->MemoryLRU.empty()) {
        return;
      }
      auto Last = std::prev(Self->MemoryLRU.end());

      while (Self->MemoryLRUCurrentSize > Self->MemoryLRUMaxSize && !Self->MemoryLRU.empty()) {
        auto LastKey = *Last;
        auto IndexEntry = Self->LookupLocked(LastKey.LookupKey, LastKey.GuestHash, LastKey.GuestFootprint);
        bool AtFront = (Last == Self->MemoryLRU.begin());
        if (IndexEntry && IndexEntry->MemoryBlob.use_count() > 1) {
          // being read rn, keep moving
          if (AtFront) {
            break;
          }
          Last--;
          continue;
        }
        if (IndexEntry) {
          IndexEntry->MemoryBlob.reset();
          IndexEntry->LRUEntry.reset();
        }
        Self->MemoryLRUCurrentSize -= LastKey.Size;
        auto Deleted = Last;
        if (AtFront) {
          Self->MemoryLRU.erase(Deleted);
          break;
        }
        Last--;
        Self->MemoryLRU.erase(Deleted);
      }
    }
  };

  bool DiskCache::Lookup(Core::InternalThreadState* Thread, const HLE::ExecutableRangeInfo& RangeInfo,
                         const std::optional<ExecutableFileSectionInfo>& Region, uint64_t GuestRIP, uint64_t MaxInst,
                         std::optional<uint64_t>& GuestCodeKey, CodeHitData& HitData, bool& DecoderSetup) {
    HitData.Reset();
    if (!IsReadingDiskCache()) {
      return false;
    }
    if (RangeInfo.Size == 0 || RangeInfo.Base > GuestRIP) {
      return false;
    }
    if (Region && Region->FileStartVA) {
      struct __attribute__((packed)) {
        uint64_t GuestOffset;
        uint64_t FileId;
      } FileBackedKey = {GuestRIP - Region->FileStartVA, Region->FileInfo.FileId};
      GuestCodeKey = XXH3_64bits(&FileBackedKey, sizeof(FileBackedKey));
    } else {
      if (!AnonCaching) {
        return false;
      }
      Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, MaxInst);
      DecoderSetup = true;
      Thread->FrontendDecoder->DecodeLoop(reinterpret_cast<const uint8_t*>(GuestRIP), AnonPrefixGuestBytes);
      const auto* BlockInfo = Thread->FrontendDecoder->GetDecodedBlockInfo();

      XXH3_state_t HashState;
      XXH3_64bits_reset(&HashState);
      for (auto& SubBlock : BlockInfo->Blocks) {
        if (SubBlock.BlockStatus != Frontend::Decoder::DecodedBlockStatus::SUCCESS) {
          return false;
        }
        uint64_t HashStart = SubBlock.Entry;
        // skip over masked in-block data and data/etc gaps between blocks
        auto Update = [&](const uint8_t* Bytes, uint64_t Size) {
          XXH3_64bits_update(&HashState, Bytes, Size);
        };
        for (auto& DataMask : SubBlock.DataMasks) {
          if (!HashGuestMemory(Update, HashStart, DataMask.FieldAddress - HashStart)) {
            return false;
          }
          HashStart = DataMask.FieldAddress + DataMask.ValueSize;
        }
        if (HashStart != SubBlock.Entry + SubBlock.Size &&
            !HashGuestMemory(Update, HashStart, SubBlock.Size - (HashStart - SubBlock.Entry))) {
          return false;
        }
      }
      GuestCodeKey = XXH3_64bits_digest(&HashState);
      // if (TotalSize < AnonPrefixGuestBytes) {
      //   GuestCodeKey = 0;
      //   return false;
      // }
      // LogMan::Msg::IFmt("anon lookup! length {:d} {}", GuestCodeKey, TotalSize);
    }

    uint64_t Available = RangeInfo.Base + RangeInfo.Size - GuestRIP;

    uint64_t LookupKey =
      MakeLookupKey(Thread, *GuestCodeKey, RangeInfo.Writable, GuestRIP == CTX->GetMonoBackPatcherBlock().load(std::memory_order_relaxed));

    XXH128_hash_t LiveGuestHash;
    uint64_t LastFootprintHashed = 0;
    bool FirstHash = true; // 0 is probably a valid footprint hash so we need an extra bit there
    bool TriedMainEntry = false;
    IndexEntry MainEntry;
    uint64_t MainEntryFootprint;
    fextl::multimap<uint64_t, IndexEntry>::iterator MoreEntriesIt;
    fextl::multimap<uint64_t, IndexEntry>* MapPointer = nullptr;
    const IndexEntry* EntryUnderReview = nullptr;
    IndexedDB* SnapDB = nullptr;
    uint64_t SnapOffset = 0;
    uint32_t SnapSize = 0;
    uint32_t SnapGuestSize = 0;
    XXH128_hash_t SnapGuestHash {};
    std::span<const uint32_t> SnapGuestExtents {};
    fextl::shared_ptr<fextl::vector<uint8_t>> BlobRef;
    std::optional<fextl::list<MemoryLRUKey>::iterator> LRUIter;
    uint64_t CurrentFootprint = 0;
    auto SnapshotCandidate = [&](const IndexEntry* Entry, uint64_t Footprint) {
      EntryUnderReview = Entry;
      SnapDB = Entry->DB;
      SnapOffset = Entry->Offset;
      SnapSize = Entry->Size;
      SnapGuestSize = Entry->GuestSize;
      SnapGuestHash = Entry->GuestHash;
      SnapGuestExtents = Entry->GetGuestExtents();
      BlobRef = Entry->MemoryBlob;
      LRUIter = Entry->LRUEntry;
      CurrentFootprint = Footprint;
    };
    {
      std::shared_lock Guard(IndexLock);
      auto It = Index.find(LookupKey);
      if (It == Index.end()) {
        // definite miss
        return false;
      }

      MainEntry = It->second.MainEntry;
      MainEntryFootprint = It->second.MainEntryFootprint;
      MapPointer = It->second.MoreEntries.get();
      if (MapPointer) {
        MoreEntriesIt = It->second.MoreEntries->begin();
      }
      if (MapPointer && MoreEntriesIt != It->second.MoreEntries->end()) {
        SnapshotCandidate(&MoreEntriesIt->second, MoreEntriesIt->first);
      } else {
        SnapshotCandidate(&MainEntry, MainEntryFootprint);
        TriedMainEntry = true;
      }
    }
    // found a lookup key match, check for guest hash match now
    bool FoundMatchingHash = false;
    bool Advance = false;
    while (!FoundMatchingHash) {
      if (Advance) {
        std::shared_lock Guard(IndexLock);

        EntryUnderReview = nullptr;
        if (MapPointer && MoreEntriesIt != MapPointer->end()) {
          // if the current footprint is also the main entry's footprint, give main entry a shot next
          if (!TriedMainEntry && MoreEntriesIt->first == MainEntryFootprint) {
            SnapshotCandidate(&MainEntry, MainEntryFootprint);
            TriedMainEntry = true;
          } else {
            MoreEntriesIt++;
          }
        }
        if (!MapPointer || MoreEntriesIt == MapPointer->end()) {
          if (TriedMainEntry) {
            // ran out
            break;
          } else {
            SnapshotCandidate(&MainEntry, MainEntryFootprint);
            TriedMainEntry = true;
          }
        }
        if (!EntryUnderReview && MapPointer && MoreEntriesIt != MapPointer->end()) {
          SnapshotCandidate(&MoreEntriesIt->second, MoreEntriesIt->first);
        }
      }

      Advance = true;

      // entry not backed by anything right now - todo prune..
      if (!SnapDB && !BlobRef) {
        continue;
      }

      // do we have enough room in our live code to even hash GuestSize worth?
      if (Available < SnapGuestSize) {
        continue;
      }

      // if (Entry.GetGuestExtents().size()) {
      //   LogMan::Msg::IFmt("lookup! length {:d}", Entry.GuestSize);
      //   for(uint32_t i = 0; i < Entry.GetGuestExtents().size(); i+=2 ) {
      //     LogMan::Msg::IFmt("extent {} {}", Entry.GetGuestExtents()[i], Entry.GetGuestExtents()[i]+Entry.GetGuestExtents()[i+1]);
      //   }
      // }
      {
        const auto GuestExtents = SnapGuestExtents;
        // only renew the hash if the candidate footprint is different than previous
        if (FirstHash || LastFootprintHashed != CurrentFootprint) {
          XXH3_state_t HashState;
          XXH3_128bits_reset(&HashState);
          auto Update = [&](const uint8_t* Bytes, uint64_t Size) {
            XXH3_128bits_update(&HashState, Bytes, Size);
          };
          for (size_t i = 0; i + 1 < GuestExtents.size(); i += 2) {
            if (!HashGuestMemory(Update, GuestRIP + GuestExtents[i], GuestExtents[i + 1])) {
              return false;
            }
          }
          LiveGuestHash = XXH3_128bits_digest(&HashState);
          LastFootprintHashed = CurrentFootprint;
          FirstHash = false;
        }

        if (XXH128_isEqual(LiveGuestHash, SnapGuestHash)) {
          FoundMatchingHash = true;
          break;
        } else if (Validation) {
          fextl::vector<uint8_t> GuestCode(SnapGuestSize);
          if (SnapSize >= SnapGuestSize && SnapDB && SnapDB->ReadCacheBlob(SnapOffset + SnapSize - SnapGuestSize, GuestCode)) {
            const uint8_t* CachedGuest = GuestCode.data();
            const uint8_t* LiveGuest = reinterpret_cast<const uint8_t*>(GuestRIP);
            uint64_t DiffCount = 0;
            uint64_t DiffOffset = 0;
            for (size_t i = 0; i + 1 < GuestExtents.size(); i += 2) {
              uint32_t Begin = GuestExtents[i];
              uint32_t End = Begin + GuestExtents[i + 1];
              bool PreviousByteDiff = false;
              for (uint32_t Offset = Begin; Offset < End; Offset++) {
                if (LiveGuest[Offset] != CachedGuest[Offset]) {
                  if (DiffCount == 0) {
                    DiffOffset = Offset;
                  }
                  if (!PreviousByteDiff) {
                    DiffCount++;
                  }
                  PreviousByteDiff = true;
                } else {
                  PreviousByteDiff = false;
                }
              }
            }
            if (DiffCount) {
              uint64_t DiffStart = DiffOffset >= 8 ? DiffOffset - 8 : 0;
              uint64_t DiffContextBytes = std::min<uint64_t>(16, SnapGuestSize - DiffStart);
              auto LiveDump = fmt::join(std::span<const uint8_t> {LiveGuest + DiffStart, DiffContextBytes}, " ");
              auto CacheDump = fmt::join(std::span<const uint8_t> {CachedGuest + DiffStart, DiffContextBytes}, " ");
              auto KeyPrefix = (Region && Region->FileStartVA) ? "file" : "anon";
              LogMan::Msg::IFmt("DiskCache: lookup guest hash mismatch key={}-{:x} gsize={}, ndiff={}, first diff: offset={} "
                                "live=[{:02x}] "
                                "cached=[{:02x}]",
                                KeyPrefix, *GuestCodeKey, SnapGuestSize, DiffCount, DiffOffset, LiveDump, CacheDump);
            } else {
              LogMan::Msg::IFmt("DiskCache: guest hash mismatch but no diff?");
            }
          }
        }
      }
    }

    if (!FoundMatchingHash || !EntryUnderReview) {
      return false;
    }

    const auto GuestExtents = SnapGuestExtents;
    for (size_t i = 0; i + 1 < GuestExtents.size(); i += 2) {
      if (GuestExtents[i + 1] == 0) {
        continue;
      }
      uint64_t FirstPage = (GuestExtents[i] + GuestRIP) & Utils::FEX_PAGE_MASK;
      uint64_t LastPage = (GuestExtents[i] + GuestRIP + GuestExtents[i + 1] - 1) & Utils::FEX_PAGE_MASK;
      for (uint64_t Page = FirstPage; Page <= LastPage; Page += Utils::FEX_PAGE_SIZE) {
        if (HitData.GuestPagesStorage.empty() || Page != HitData.GuestPagesStorage.back()) {
          HitData.GuestPagesStorage.push_back(Page);
        }
      }
    }

    if (RangeInfo.Writable) {
      // A guest write since the hash was taken took no fault, so nothing would invalidate the block. Trap the pages, then make sure
      // that the code is still what was looked up. The relocations below read their fields from it too.
      CTX->TrapCodePages(Thread, HitData.GuestPagesStorage);
      XXH3_state_t HashState;
      XXH3_128bits_reset(&HashState);
      auto Update = [&](const uint8_t* Bytes, uint64_t Size) {
        XXH3_128bits_update(&HashState, Bytes, Size);
      };
      for (size_t i = 0; i + 1 < GuestExtents.size(); i += 2) {
        if (!HashGuestMemory(Update, GuestRIP + GuestExtents[i], GuestExtents[i + 1])) {
          return false;
        }
      }
      if (!XXH128_isEqual(XXH3_128bits_digest(&HashState), SnapGuestHash)) {
        return false;
      }
    }

    // this seems to be a full hit, pull from disk and check the entry is big enough to have everything (except GuestCode)
    uint32_t EntrySizeWithoutGuestCode = SnapSize - SnapGuestSize;
    HitData.Blob.resize(EntrySizeWithoutGuestCode);
    uint32_t BlobOffset = 0;
    bool FoundInLRU = false;
    if (BlobRef && BlobRef->size() >= EntrySizeWithoutGuestCode) {
      FoundInLRU = true;
      memcpy(HitData.Blob.data(), BlobRef->data(), EntrySizeWithoutGuestCode);
      if (LRUIter) {
        std::lock_guard Guard(MemoryLRULock);
        // avoided disk by nabbing from lru, bump to front
        // LogMan::Msg::IFmt("lru hit! {}", MemoryLRUCurrentSize);
        MemoryLRU.splice(MemoryLRU.begin(), MemoryLRU, *LRUIter);
      }
    } else if (!SnapDB || !SnapDB->ReadCacheBlob(SnapOffset, {HitData.Blob.data(), EntrySizeWithoutGuestCode})) {
      return false;
    }

    if (EntrySizeWithoutGuestCode < sizeof(BlobFixedHeader)) {
      return false;
    }
    BlobFixedHeader Header;
    memcpy(&Header, HitData.Blob.data() + BlobOffset, sizeof(Header));
    BlobOffset += sizeof(Header);

    uint32_t SizeNeeded = sizeof(Header) + Header.HostSize + Header.EntryPointCount * (sizeof(uint64_t) + sizeof(uint32_t));
    SizeNeeded += Header.SmallRelocCount * sizeof(BlobSmallRelocation) + Header.ThunkRelocCount * sizeof(BlobThunkRelocation);
    if (EntrySizeWithoutGuestCode != SizeNeeded) {
      return false;
    }

    if (SnapGuestSize != Header.GuestSize || !XXH128_isEqual(Header.GuestHash, SnapGuestHash)) {
      return false;
    }

    bool StoreInMemory = !FoundInLRU;
    if (EntrySizeWithoutGuestCode > MemoryLRUMaxSize) {
      StoreInMemory = false;
    } else if (!Writer) {
      const uint64_t CurSize = MemoryLRUCurrentSize.load(std::memory_order_relaxed);
      if (CurSize > MemoryLRUMaxSize || EntrySizeWithoutGuestCode > MemoryLRUMaxSize - CurSize) {
        StoreInMemory = false;
      }
    }

    if (StoreInMemory) {
      auto NewBlobRef = fextl::make_shared<fextl::vector<uint8_t>>(EntrySizeWithoutGuestCode);
      memcpy(NewBlobRef->data(), HitData.Blob.data(), EntrySizeWithoutGuestCode);
      std::lock_guard Guard(IndexLock);
      auto CurrentIndexEntry = LookupLocked(LookupKey, Header.GuestHash, LastFootprintHashed);
      if (CurrentIndexEntry && !CurrentIndexEntry->MemoryBlob) {
        std::lock_guard LRUGuard(MemoryLRULock);
        const uint64_t CurSize = MemoryLRUCurrentSize.load(std::memory_order_relaxed);
        if (Writer || (CurSize <= MemoryLRUMaxSize && EntrySizeWithoutGuestCode <= MemoryLRUMaxSize - CurSize)) {
          MemoryLRU.push_front({LookupKey, Header.GuestHash, LastFootprintHashed, EntrySizeWithoutGuestCode});
          CurrentIndexEntry->LRUEntry = MemoryLRU.begin();
          CurrentIndexEntry->MemoryBlob = NewBlobRef;
          MemoryLRUCurrentSize += EntrySizeWithoutGuestCode;
        }
      }
    }

    if (StoreInMemory && Writer && MemoryLRUCurrentSize > MemoryLRUMaxSize + MemoryLRUEvictThreshold) {
      Writer->QueueWork(fextl::make_unique<PruneMemoryLRUWorkItem>(this));
    }

    HitData.HostCode = {HitData.Blob.data() + BlobOffset, Header.HostSize};
    BlobOffset += Header.HostSize;
    HitData.EntryPointRIPs = {reinterpret_cast<uint64_t*>(HitData.Blob.data() + BlobOffset), Header.EntryPointCount};
    BlobOffset += Header.EntryPointCount * sizeof(uint64_t);
    HitData.EntryPointHostOffsets = {reinterpret_cast<const uint32_t*>(HitData.Blob.data() + BlobOffset), Header.EntryPointCount};
    BlobOffset += Header.EntryPointCount * sizeof(uint32_t);
    std::span<const BlobSmallRelocation> SmallRelocs = {reinterpret_cast<const BlobSmallRelocation*>(HitData.Blob.data() + BlobOffset),
                                                        Header.SmallRelocCount};
    BlobOffset += Header.SmallRelocCount * sizeof(BlobSmallRelocation);
    std::span<const BlobThunkRelocation> ThunkRelocs = {reinterpret_cast<const BlobThunkRelocation*>(HitData.Blob.data() + BlobOffset),
                                                        Header.ThunkRelocCount};
    BlobOffset += Header.ThunkRelocCount * sizeof(BlobThunkRelocation);

    HitData.GuestPages = HitData.GuestPagesStorage;

    for (auto& EntryPointRip : HitData.EntryPointRIPs) {
      EntryPointRip += GuestRIP;
    }

    if (!CTX->CodeCache.ApplyPackedCodeRelocations(GuestRIP, std::as_writable_bytes(HitData.HostCode), SmallRelocs, ThunkRelocs)) {
      return false;
    }

    return true;
  }

  void DiskCache::Validate(uint64_t GuestCodeKey, const CodeHitData& Hit, const CPU::CPUBackend::CompiledCode& CompiledCode,
                           const std::optional<ExecutableFileSectionInfo>& Region) {
    if (!Validation) {
      return;
    }

    auto KeyPrefix = (Region && Region->FileStartVA) ? "file" : "anon";

    if (Hit.HostCode.size() != CompiledCode.Size) {
      LogMan::Msg::EFmt("DiskCache: validate host size mismatch key={}-{:x} cached={} live={}", KeyPrefix, GuestCodeKey,
                        Hit.HostCode.size(), CompiledCode.Size);
    } else if (memcmp(Hit.HostCode.data(), CompiledCode.BlockBegin, CompiledCode.Size) != 0) {
      bool PreviousByteDiff = false;
      size_t FirstDiff = 0;
      size_t DiffCount = 0;
      for (size_t i = 0; i < CompiledCode.Size; i++) {
        if (Hit.HostCode[i] != CompiledCode.BlockBegin[i]) {
          if (DiffCount == 0) {
            FirstDiff = i;
          }
          if (!PreviousByteDiff) {
            DiffCount++;
          }
          PreviousByteDiff = true;
        } else {
          PreviousByteDiff = false;
        }
      }

      // align to 4 bytes to read host arm easier
      const size_t DiffStart = (FirstDiff & ~3ULL) >= 8 ? (FirstDiff & ~3ULL) - 8 : 0;
      const size_t ContextBytes = std::min<size_t>(16, CompiledCode.Size - DiffStart);
      LogMan::Msg::EFmt("DiskCache: validate host code mismatch key={}-{:x} size={} firstoffset={} ndiff={} cached=[{:02x}] live=[{:02x}]",
                        KeyPrefix, GuestCodeKey, CompiledCode.Size, FirstDiff, DiffCount,
                        fmt::join(std::span<const uint8_t> {Hit.HostCode.data() + DiffStart, ContextBytes}, " "),
                        fmt::join(std::span<const uint8_t> {CompiledCode.BlockBegin + DiffStart, ContextBytes}, " "));
    }
  }

  IndexEntry* DiskCache::LookupLocked(const uint64_t LookupKey, const XXH128_hash_t& GuestHash, const uint64_t GuestFootprint) {
    auto It = Index.find(LookupKey);
    if (It != Index.end()) {
      if (XXH128_isEqual(It->second.MainEntry.GuestHash, GuestHash)) {
        return &It->second.MainEntry;
      }
      if (It->second.MoreEntries.get()) {
        auto Range = It->second.MoreEntries->equal_range(GuestFootprint);
        for (auto MoreEntriesIt = Range.first; MoreEntriesIt != Range.second; MoreEntriesIt++) {
          if (XXH128_isEqual(MoreEntriesIt->second.GuestHash, GuestHash)) {
            return &MoreEntriesIt->second;
          }
        }
      }
    }
    return nullptr;
  }

  struct DiskCache::CacheStoreWorkItem final : WorkQueueThread::WorkItem {
    DiskCache* Self;
    IndexedDB* DB;
    MesaFOZ::foz_payload_key UniqueKey;
    uint64_t LookupKey;
    std::span<uint8_t> Blob;
    fextl::vector<uint8_t> IndexBlob;
    bool StoreDisk;
    bool DiskSuccess {false};
    uint64_t BlobOffset {0};
    bool KeepEntryInMemory {false};
    fextl::list<MemoryLRUKey>::iterator NewLRUEntry {};

    CacheStoreWorkItem(DiskCache* Self, IndexedDB* DB, const MesaFOZ::foz_payload_key& UniqueKey, uint64_t LookupKey,
                       std::span<uint8_t> Blob, fextl::vector<uint8_t>&& IndexBlob, bool StoreDisk)
      : Self(Self)
      , DB(DB)
      , UniqueKey(UniqueKey)
      , LookupKey(LookupKey)
      , Blob(Blob)
      , IndexBlob(std::move(IndexBlob))
      , StoreDisk(StoreDisk) {}

    bool IsBatchable() const override {
      return true;
    }

    void Run() override {
      WorkItem* Single = this;
      RunBatch({&Single, 1});
    }

    void RunBatch(std::span<WorkItem*> Items) override {
      SmallInlineVector<IndexedDB::BatchStoreEntry, 64> DiskEntries;
      SmallInlineVector<CacheStoreWorkItem*, 64> DiskItems;
      IndexedDB* BatchDB = nullptr;

      for (auto* RawItem : Items) {
        auto* Item = static_cast<CacheStoreWorkItem*>(RawItem);
        if (!Item->StoreDisk || !Item->DB || Item->DB->Full()) {
          continue;
        }
        if (BatchDB && BatchDB != Item->DB) {
          BatchDB->StoreCacheBlobBatch(DiskEntries.span());
          for (size_t i = 0; i < DiskItems.size(); ++i) {
            DiskItems[i]->DiskSuccess = DiskEntries[i].Success;
            DiskItems[i]->BlobOffset = DiskEntries[i].OutBlobOffset;
          }
          DiskEntries.clear();
          DiskItems.clear();
        }
        BatchDB = Item->DB;
        DiskEntries.push_back(IndexedDB::BatchStoreEntry {
          .UniqueKey = &Item->UniqueKey,
          .LookupKey = Item->LookupKey,
          .Blob = Item->Blob,
          .IndexBlob = Item->IndexBlob,
        });
        DiskItems.push_back(Item);
      }

      if (BatchDB && !DiskEntries.empty()) {
        BatchDB->StoreCacheBlobBatch(DiskEntries.span());
        for (size_t i = 0; i < DiskItems.size(); ++i) {
          DiskItems[i]->DiskSuccess = DiskEntries[i].Success;
          DiskItems[i]->BlobOffset = DiskEntries[i].OutBlobOffset;
        }
      }

      uint64_t AddedMemoryBytes = 0;
      for (auto* RawItem : Items) {
        auto* Item = static_cast<CacheStoreWorkItem*>(RawItem);
        if (Item->Blob.size() <= Self->MemoryLRUMaxSize) {
          Item->KeepEntryInMemory = true;
          AddedMemoryBytes += Item->Blob.size();
        }
      }

      if (AddedMemoryBytes > 0) {
        std::lock_guard Guard(Self->MemoryLRULock);
        for (auto* RawItem : Items) {
          auto* Item = static_cast<CacheStoreWorkItem*>(RawItem);
          if (Item->KeepEntryInMemory) {
            const auto* IndexAfterHeader = reinterpret_cast<const IndexExtraBlobHeader*>(Item->IndexBlob.data());
            Self->MemoryLRU.push_front(
              {Item->LookupKey, IndexAfterHeader->GuestHash, IndexAfterHeader->GuestFootprint, static_cast<uint32_t>(Item->Blob.size())});
            Item->NewLRUEntry = Self->MemoryLRU.begin();
          }
        }
        Self->MemoryLRUCurrentSize += AddedMemoryBytes;
      }

      {
        std::lock_guard Guard(Self->IndexLock);
        for (auto* RawItem : Items) {
          auto* Item = static_cast<CacheStoreWorkItem*>(RawItem);
          const auto* IndexAfterHeader = reinterpret_cast<const IndexExtraBlobHeader*>(Item->IndexBlob.data());
          auto IndexEntry = Self->LookupLocked(Item->LookupKey, IndexAfterHeader->GuestHash, IndexAfterHeader->GuestFootprint);
          LOGMAN_THROW_A_FMT(IndexEntry != nullptr, "Stored Index entry not found?");
          if (IndexEntry) {
            if (Item->StoreDisk && Item->DiskSuccess) {
              IndexEntry->DB = Item->DB;
              IndexEntry->Offset = Item->BlobOffset;
            }
            if (!Item->KeepEntryInMemory) {
              IndexEntry->MemoryBlob.reset();
            } else {
              IndexEntry->LRUEntry = Item->NewLRUEntry;
            }
          }
        }
      }

      if (AddedMemoryBytes > 0 && Self->MemoryLRUCurrentSize > Self->MemoryLRUMaxSize + Self->MemoryLRUEvictThreshold) {
        Self->Writer->QueueWork(fextl::make_unique<PruneMemoryLRUWorkItem>(Self));
      }
    }
  };

  bool DiskCache::Store(Core::InternalThreadState* Thread, const HLE::ExecutableRangeInfo& RangeInfo,
                        const std::optional<ExecutableFileSectionInfo>& Region, uint64_t GuestRIP, uint64_t GuestCodeKey,
                        uint64_t GuestCodeStart, uint64_t GuestCodeLength, const CPU::CPUBackend::CompiledCode& CompiledCode,
                        std::span<const FEXCore::CPU::Relocation> Relocations,
                        const Frontend::Decoder::DecodedBlockInformation* DecodedBlockInfo) {
    if (!IsWritingDiskCache()) {
      return false;
    }
    if (!DecodedBlockInfo) {
      return false;
    }
    // check for any reloc targets outside of our jurisdiction
    // todo what are they exactly? caching those blocks is great when it works, so need to figure this out and make finer-grained if we can
    if (RelocationFilter && Region) {
      for (const auto& Reloc : Relocations) {
        if (Reloc.Header.Type != CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL && Reloc.Header.Type != CPU::RelocationTypes::RELOC_GUEST_RIP_MOVE) {
          continue;
        }
        uint64_t Target = Reloc.GuestRIP.GuestRIP;
        if (Target >= Region->BeginVA && Target < Region->EndVA) {
          continue;
        }
        // let it through if it's inside the same ELF image? (like bss)
        if (Region->FileInfo.MappedSize && Target >= Region->FileStartVA && Target < Region->FileStartVA + Region->FileInfo.MappedSize) {
          continue;
        }

        auto TargetSection = CTX->SyscallHandler->LookupExecutableFileSection(Thread, Target);
        if (!TargetSection || TargetSection->FileInfo.FileId != Region->FileInfo.FileId) {
          // we don't know where it's pointing, so we don't know how to encode the offset, so we can't cache atm
          return false;
        }
      }
    }

    uint32_t SmallRelocCount = 0;
    uint32_t ThunkRelocCount = 0;
    for (const auto& Reloc : Relocations) {
      if (Reloc.Header.Type == CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE) {
        ThunkRelocCount++;
      } else {
        SmallRelocCount++;
      }
    }

    const uint32_t EntryPointCount = (uint32_t)CompiledCode.EntryPoints.size();

    const size_t HeaderOffset = 0;
    const size_t HostCodeOffset = HeaderOffset + sizeof(BlobFixedHeader);
    const size_t EntryPointRIPsOffset = HostCodeOffset + CompiledCode.Size;
    const size_t EntryPointHostOffsetsOffset = EntryPointRIPsOffset + EntryPointCount * sizeof(uint64_t);
    const size_t SmallRelocsOffset = EntryPointHostOffsetsOffset + EntryPointCount * sizeof(uint32_t);
    const size_t ThunkRelocsOffset = SmallRelocsOffset + SmallRelocCount * sizeof(BlobSmallRelocation);
    const size_t GuestCodeOffset = ThunkRelocsOffset + ThunkRelocCount * sizeof(BlobThunkRelocation);
    const size_t TotalSize = GuestCodeOffset + GuestCodeLength;

    // we'll copy everything into here and pass it to the Writer, then return to caller quickly
    auto BlobRef = fextl::make_shared<fextl::vector<uint8_t>>(TotalSize);
    uint8_t* BlobData = BlobRef->data();
    uint8_t* GuestCodePtr = BlobData + GuestCodeOffset;

    // Copy guest code once directly into BlobRef: another guest thread can revoke its pages meanwhile (see FaultSafeRead).
    if (!FEXCore::Utils::FaultSafeRead::Copy(GuestCodePtr, reinterpret_cast<const void*>(GuestCodeStart), GuestCodeLength)) {
      return false;
    }

    BlobFixedHeader Header {
      .GuestSize = static_cast<uint32_t>(GuestCodeLength),
      .HostSize = static_cast<uint32_t>(CompiledCode.Size),
      .EntryPointCount = EntryPointCount,
      .SmallRelocCount = SmallRelocCount,
      .ThunkRelocCount = ThunkRelocCount,
    };

    memcpy(BlobData + HostCodeOffset, CompiledCode.BlockBegin, CompiledCode.Size);

    // pack and relocate entrypoints
    auto* EntryRIPs = reinterpret_cast<uint64_t*>(BlobData + EntryPointRIPsOffset);
    auto* EntryHostOffsets = reinterpret_cast<uint32_t*>(BlobData + EntryPointHostOffsetsOffset);
    uint32_t EntryIdx = 0;
    for (auto [GuestAddr, HostAddr] : CompiledCode.EntryPoints) {
      EntryRIPs[EntryIdx] = GuestAddr - GuestRIP;
      EntryHostOffsets[EntryIdx] = uint32_t(HostAddr - CompiledCode.BlockBegin);
      EntryIdx++;
    }

    SmallInlineVector<uint64_t, 8> DataMasksConsumed;

    // pack relocations
    auto* SmallRelocs = reinterpret_cast<BlobSmallRelocation*>(BlobData + SmallRelocsOffset);
    auto* ThunkRelocs = reinterpret_cast<BlobThunkRelocation*>(BlobData + ThunkRelocsOffset);
    uint32_t SmallIdx = 0;
    uint32_t ThunkIdx = 0;
    for (const auto& Reloc : Relocations) {
      switch (Reloc.Header.Type) {
      // it's important to zero-init the element completely so we don't have garbage in unused fields
      // this way, the caches stay deterministic across machines
      case CPU::RelocationTypes::RELOC_NAMED_SYMBOL_LITERAL: {
        BlobSmallRelocation SmallReloc = {};
        SmallReloc.Offset = Reloc.Header.Offset;
        SmallReloc.Type = uint8_t(Reloc.Header.Type);
        SmallReloc.Named.Symbol = uint32_t(Reloc.NamedSymbolLiteral.Symbol);
        SmallRelocs[SmallIdx++] = SmallReloc;
        break;
      }
      case CPU::RelocationTypes::RELOC_GUEST_RIP_LITERAL: {
        BlobSmallRelocation SmallReloc = {};
        SmallReloc.Offset = Reloc.Header.Offset;
        SmallReloc.Type = uint8_t(Reloc.Header.Type);
        SmallReloc.RIPLiteral.GuestRIP = Reloc.GuestRIP.GuestRIP - GuestRIP;
        SmallRelocs[SmallIdx++] = SmallReloc;
        break;
      }
      case CPU::RelocationTypes::RELOC_GUEST_RIP_MOVE: {
        BlobSmallRelocation SmallReloc = {};
        SmallReloc.Offset = Reloc.Header.Offset;
        SmallReloc.Type = uint8_t(Reloc.Header.Type);
        SmallReloc.RIPMove.RegisterIndex = Reloc.GuestRIP.RegisterIndex;
        SmallReloc.RIPMove.GuestRIP = Reloc.GuestRIP.GuestRIP - GuestRIP;
        SmallRelocs[SmallIdx++] = SmallReloc;
        break;
      }
      case CPU::RelocationTypes::RELOC_GUEST_PATCHABLE_DATA_MOVE:
      case CPU::RelocationTypes::RELOC_GUEST_PATCHABLE_RIP_MOVE:
      case CPU::RelocationTypes::RELOC_GUEST_PATCHABLE_RIP_LITERAL:
      case CPU::RelocationTypes::RELOC_GUEST_PATCHABLE_CRC_MOVE: {
        // same data for all, relative vs. not and register vs. literal will depend on type on apply
        BlobSmallRelocation SmallReloc = {};
        SmallReloc.Offset = Reloc.Header.Offset;
        SmallReloc.Type = uint8_t(Reloc.Header.Type);
        SmallReloc.PatchableData.RegisterIndex = Reloc.GuestPatchableData.RegisterIndex;
        SmallReloc.PatchableData.ValueSize = Reloc.GuestPatchableData.ValueSize;
        SmallReloc.PatchableData.SiteOffset = uint32_t(Reloc.GuestPatchableData.SiteAddress - GuestRIP);
        SmallRelocs[SmallIdx++] = SmallReloc;

        // mark the corresponding data mask consumed
        DataMasksConsumed.push_back(Reloc.GuestPatchableData.SiteAddress);

        break;
      }
      case CPU::RelocationTypes::RELOC_NAMED_THUNK_MOVE: {
        BlobThunkRelocation BigReloc = {};
        BigReloc.Offset = Reloc.Header.Offset;
        BigReloc.RegisterIndex = Reloc.NamedThunkMove.RegisterIndex;
        memcpy(BigReloc.SymbolHash, &Reloc.NamedThunkMove.Symbol, sizeof(BigReloc.SymbolHash));
        ThunkRelocs[ThunkIdx++] = BigReloc;
        break;
      }
      }
    }

    SmallInlineVector<uint32_t, 16> ExactGuestCodeExtents;
    uint64_t CurStartExtent = 0, CurEndExtent = 0;
    const Frontend::Decoder::DecodedBlocks* LastBlock = nullptr;
    for (auto& SubBlock : DecodedBlockInfo->Blocks) {
      if (SubBlock.BlockStatus != Frontend::Decoder::DecodedBlockStatus::SUCCESS) {
        return false;
      }
      if (!CurStartExtent) {
        CurStartExtent = SubBlock.Entry;
        CurEndExtent = SubBlock.Entry + SubBlock.Size;
      } else {
        LOGMAN_THROW_A_FMT(SubBlock.Entry >= CurEndExtent, "DecodedBlocks not sorted or overlapping?");
        if (SubBlock.Entry == CurEndExtent) {
          CurEndExtent = SubBlock.Entry + SubBlock.Size;
        } else {
          ExactGuestCodeExtents.push_back(CurStartExtent - GuestRIP);
          ExactGuestCodeExtents.push_back(CurEndExtent - CurStartExtent);
          CurStartExtent = SubBlock.Entry;
          CurEndExtent = SubBlock.Entry + SubBlock.Size;
        }
      }
      // split extents according to data masks as well
      for (auto& Mask : SubBlock.DataMasks) {
        if (Mask.Type == Frontend::Decoder::DataMaskType::NOP ||
            std::find(DataMasksConsumed.begin(), DataMasksConsumed.end(), Mask.FieldAddress) != DataMasksConsumed.end()) {
          if (Mask.FieldAddress > CurStartExtent) {
            ExactGuestCodeExtents.push_back(CurStartExtent - GuestRIP);
            ExactGuestCodeExtents.push_back(Mask.FieldAddress - CurStartExtent);
          }
          CurStartExtent = Mask.FieldAddress + Mask.ValueSize;
        }
      }
      LastBlock = &SubBlock;
    }
    if (LastBlock && (CurStartExtent != GuestRIP || CurEndExtent != GuestRIP + GuestCodeLength)) {
      ExactGuestCodeExtents.push_back(CurStartExtent - GuestRIP);
      ExactGuestCodeExtents.push_back(CurEndExtent - CurStartExtent);
    }

    if (ExactGuestCodeExtents.size() == 0) {
      ExactGuestCodeExtents.reserve(2);
      ExactGuestCodeExtents.push_back(0);
      ExactGuestCodeExtents.push_back(GuestCodeLength);
    }

    uint64_t GuestFootprint = XXH3_64bits(ExactGuestCodeExtents.data(), ExactGuestCodeExtents.size() * sizeof(uint32_t));

    {
      XXH3_state_t HashState;
      XXH3_128bits_reset(&HashState);
      for (uint32_t i = 0; i < ExactGuestCodeExtents.size(); i += 2) {
        XXH3_128bits_update(&HashState, GuestCodePtr + ExactGuestCodeExtents[i], ExactGuestCodeExtents[i + 1]);
      }
      Header.GuestHash = XXH3_128bits_digest(&HashState);
    }
    memcpy(BlobData + HeaderOffset, &Header, sizeof(Header));

    uint64_t LookupKey =
      MakeLookupKey(Thread, GuestCodeKey, RangeInfo.Writable, GuestRIP == CTX->GetMonoBackPatcherBlock().load(std::memory_order_relaxed));

    // blob done, publish to index as in-memory for now, flush to disk below
    struct IndexEntry NewEntry {nullptr, 0, (uint32_t)TotalSize, Header.GuestSize, Header.GuestHash, BlobRef};
    NewEntry.SetGuestExtents(ExactGuestCodeExtents.span());
    {
      std::lock_guard Guard(IndexLock);
      auto It = Index.find(LookupKey);
      if (It == Index.end()) {
        Index.emplace(LookupKey, IndexCacheHead {std::move(NewEntry), GuestFootprint, nullptr});
      } else {
        bool Dupe = false;
        if (It->second.MoreEntries.get()) {
          for (auto& [Key, Elem] : *It->second.MoreEntries) {
            if (XXH128_isEqual(Elem.GuestHash, Header.GuestHash)) {
              Dupe = true;
              break;
            }
          }
        }
        if (!Dupe && XXH128_isEqual(It->second.MainEntry.GuestHash, Header.GuestHash)) {
          Dupe = true;
        }
        // could happen if it's seen again while in flight in the store queue
        if (Dupe) {
          return true;
        }
        if (!It->second.MoreEntries.get()) {
          It->second.MoreEntries = fextl::make_unique<fextl::multimap<uint64_t, struct IndexEntry>>();
        } else if (It->second.MoreEntries->size() >= LOOKUP_KEY_MAX_BUCKET_DEPTH) {
          return false;
        }
        It->second.MoreEntries->insert({GuestFootprint, std::move(NewEntry)});
      }
    }

    MesaFOZ::foz_payload_key Key = {};
    {
      XXH3_state_t HashState;
      XXH3_128bits_reset(&HashState);
      XXH3_128bits_update(&HashState, &Header.GuestHash, sizeof(Header.GuestHash));
      XXH3_128bits_update(&HashState, &LookupKey, sizeof(LookupKey));
      XXH128_hash_t UniqueKey = XXH3_128bits_digest(&HashState);

      static constexpr char HexDigits[16] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
      auto WriteHex64 = [](uint8_t* Out, uint64_t Val) {
        for (size_t i = 0; i < 16; ++i) {
          Out[15 - i] = static_cast<uint8_t>(HexDigits[Val & 0xFU]);
          Val >>= 4;
        }
      };
      WriteHex64(Key.bytes, UniqueKey.high64);
      WriteHex64(Key.bytes + 16, UniqueKey.low64);
    }

    fextl::vector<uint8_t> IndexBlob;
    IndexBlob.resize(sizeof(IndexExtraBlobHeader) + ExactGuestCodeExtents.size() * sizeof(uint32_t));

    IndexExtraBlobHeader IndexBlobHeader {Header.GuestHash, GuestFootprint, Header.GuestSize, (uint32_t)ExactGuestCodeExtents.size()};
    memcpy(IndexBlob.data(), &IndexBlobHeader, sizeof(IndexExtraBlobHeader));
    memcpy(IndexBlob.data() + sizeof(IndexExtraBlobHeader), ExactGuestCodeExtents.data(), ExactGuestCodeExtents.size() * sizeof(uint32_t));

    bool StoreDisk = true;

    if (RWCacheDB->Full()) {
      StoreDisk = false;
    }

    // hand the rest off to the writer thread
    Writer->QueueWork(fextl::make_unique<CacheStoreWorkItem>(this, RWCacheDB.get(), Key, LookupKey, std::span(BlobData, TotalSize),
                                                             std::move(IndexBlob), StoreDisk));
    return true;
  }

#ifndef _WIN32
  void DiskCache::LockBeforeFork(FEXCore::Core::InternalThreadState* Thread) {
    IndexLock.lock();
    MemoryLRULock.lock();
  }

  void DiskCache::UnlockAfterFork(FEXCore::Core::InternalThreadState* Thread, bool Child) {
    if (Child) {
      MemoryLRULock.StealAndDropActiveLocks();
      IndexLock.StealAndDropActiveLocks();
      WritingDiskCache = false;
      if (Writer) {
        // Intentionally leak the dead parent writer thread object in the forked child:
        // ~WorkQueueThread() destroys std::condition_variable (glibc pthread_cond_destroy hangs
        // forever when parent worker was parked in CV.wait()) and Queue (potentially torn across fork).
        (void)Writer.release();
      }
      if (RWCacheDB) {
        // Never retain writable cache/index FDs in child; mapped RW regions/memory LRU remain readable.
        RWCacheDB->CloseFDsAfterFork(true);
      }
      for (auto& RODB : ROCacheDBs) {
        if (RODB) {
          RODB->CloseFDsAfterFork(RODB->HasFileMapping());
        }
      }
      const bool HasReadableRW = RWCacheDB && (RWCacheDB->HasFileMapping() || MemoryLRUCurrentSize.load(std::memory_order_relaxed) > 0);
      ReadingDiskCache = !ROCacheDBs.empty() || HasReadableRW;
    } else {
      MemoryLRULock.unlock();
      IndexLock.unlock();
    }
  }
#endif

  uint16_t GetFormatVersion() {
    return FormatVersion;
  }
} // namespace DiskCache

} // namespace FEXCore
