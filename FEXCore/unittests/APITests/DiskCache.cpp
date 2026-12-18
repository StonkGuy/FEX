// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/DiskCache.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/LookupCache.h"
#include "Interface/Core/OpcodeDispatcher.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/DiskCache.h>
#include <FEXCore/Core/DiskCacheFileMapper.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SourcecodeResolver.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <mutex>
#include <optional>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
class TestThread final : public FEXCore::Threads::Thread {
public:
  TestThread(FEXCore::Threads::ThreadFunc Func, void* Arg)
    : Worker([this, Func, Arg]() { Ret = Func(Arg); }) {}

  bool joinable() override {
    return Worker.joinable();
  }

  bool join(void** ret) override {
    Worker.join();
    if (ret) {
      *ret = Ret;
    }
    return true;
  }

  bool detach() override {
    Worker.detach();
    return true;
  }

  bool IsSelf() override {
    return std::this_thread::get_id() == Worker.get_id();
  }

private:
  std::thread Worker;
  void* Ret {};
};

fextl::unique_ptr<FEXCore::Threads::Thread> CreateTestThread(FEXCore::Threads::ThreadFunc Func, void* Arg, FEXCore::Threads::Flags, const char*) {
  return fextl::make_unique<TestThread>(Func, Arg);
}

void CleanupAfterForkTest() {}

struct MappedRegion {
  void* Addr;
  uint64_t Size;
};

std::mutex g_MapperMutex;
std::vector<MappedRegion> g_MappedRegions;
size_t g_FileMapperCalls = 0;

void* TestFileMapper(FEXCore::File::File::FileHandleType Handle, uint64_t MapSize) {
  int DupFD = dup(Handle);
  if (DupFD == -1) {
    return nullptr;
  }
  void* Result = ::mmap(nullptr, MapSize, PROT_READ, MAP_SHARED | MAP_NORESERVE, DupFD, 0);
  close(DupFD);
  if (Result == MAP_FAILED) {
    return nullptr;
  }
  std::lock_guard Lock(g_MapperMutex);
  ++g_FileMapperCalls;
  g_MappedRegions.push_back({Result, MapSize});
  return Result;
}

void TestFileUnmapper(void* Addr, uint64_t MapSize) {
  if (!Addr || MapSize == 0) {
    return;
  }
  std::lock_guard Lock(g_MapperMutex);
  for (auto It = g_MappedRegions.begin(); It != g_MappedRegions.end(); ++It) {
    if (It->Addr == Addr) {
      ::munmap(It->Addr, It->Size);
      g_MappedRegions.erase(It);
      return;
    }
  }
}

void UnmapTrackedFileRegions() {
  std::lock_guard Lock(g_MapperMutex);
  for (const auto& Region : g_MappedRegions) {
    ::munmap(Region.Addr, Region.Size);
  }
  g_MappedRegions.clear();
  g_FileMapperCalls = 0;
}

class TrackingSyscallHandler : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}

  void SetFileSection(uint64_t Base, uint64_t Size, const FEXCore::ExecutableFileInfo& Info) {
    FileSectionBase = Base;
    FileSectionEnd = Base + Size;
    FileInfo = &Info;
  }

  void ResetCounters() {
    QueryRangeCalls = 0;
    LookupSectionCalls = 0;
    FusedQueryCalls = 0;
    MarkedRanges.clear();
  }

  void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t Start, uint64_t Length) override {
    MarkedRanges.emplace_back(Start, Length);
  }

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    ++QueryRangeCalls;
    return QueryRangeImpl(Address);
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    ++LookupSectionCalls;
    return LookupSectionImpl(Address);
  }

  size_t QueryRangeCalls = 0;
  size_t LookupSectionCalls = 0;
  size_t FusedQueryCalls = 0;
  std::vector<std::pair<uint64_t, uint64_t>> MarkedRanges;

protected:
  FEXCore::HLE::ExecutableRangeInfo QueryRangeImpl(uint64_t Address) const {
    if (FileInfo && Address >= FileSectionBase && Address < FileSectionEnd) {
      return {FileSectionBase, FileSectionEnd - FileSectionBase, false};
    }
    return {Address & FEXCore::Utils::FEX_PAGE_MASK, FEXCore::Utils::FEX_PAGE_SIZE, true};
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupSectionImpl(uint64_t Address) const {
    if (FileInfo && Address >= FileSectionBase && Address < FileSectionEnd) {
      return FEXCore::ExecutableFileSectionInfo {*FileInfo, FileSectionBase, FileSectionBase, FileSectionEnd};
    }
    return std::nullopt;
  }

private:
  uint64_t FileSectionBase = 0;
  uint64_t FileSectionEnd = 0;
  const FEXCore::ExecutableFileInfo* FileInfo = nullptr;
};

class FusedTrackingSyscallHandler final : public TrackingSyscallHandler {
public:
  FEXCore::HLE::ExecutableRangeAndSection
  QueryExecutableRangeAndFileSection(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    ++FusedQueryCalls;
    return {QueryRangeImpl(Address), LookupSectionImpl(Address)};
  }
};

void SetupThreadCS(FEXCore::Core::InternalThreadState* Thread, FEXCore::Core::CPUState::gdt_segment* GDT) {
  auto* Frame = Thread->CurrentFrame;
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

void WriteRel32Jump(uint8_t* Src, uint64_t SrcAddr, uint64_t TargetAddr) {
  const int32_t Rel = static_cast<int32_t>(TargetAddr - (SrcAddr + 5));
  Src[0] = 0xE9;
  memcpy(Src + 1, &Rel, sizeof(Rel));
}

void ConfigureCommonDiskCacheOptions(const std::string& BaseDir, const std::string& RODBName, uint32_t MemoryLRUSize) {
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_MULTIBLOCK, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_SMCCHECKS, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHE, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHEANONCACHING, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHEFILEMAPPING, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHEPRUNESTALEENTRIES, "0");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHEPATH, BaseDir);
  if (!RODBName.empty()) {
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHERODBNAMES, RODBName);
  }
  if (MemoryLRUSize != 0) {
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHEMEMORYSIZE, std::to_string(MemoryLRUSize));
  }
}

void ConfigureThreadHandlers() {
  FEXCore::Threads::Pointers Ptrs {
    .CreateThread = CreateTestThread,
    .CleanupAfterFork = CleanupAfterForkTest,
  };
  FEXCore::Threads::Thread::SetInternalPointers(Ptrs);
}
} // namespace

TEST_CASE("DiskCache - FormatVersion unchanged") {
  CHECK(FEXCore::DiskCache::GetFormatVersion() == (0x8000U | (7U << 8) | 43U));
}

TEST_CASE("SyscallHandler - Default QueryExecutableRangeAndFileSection delegates cleanly") {
  TrackingSyscallHandler Handler;
  FEXCore::ExecutableFileInfo Info;
  Info.FileId = 0x11223344ULL;
  Info.Filename = "/tmp/fake_exec";
  Info.MappedSize = 0x2000;
  Handler.SetFileSection(0x400000ULL, 0x2000ULL, Info);

  const auto FileRes = Handler.QueryExecutableRangeAndFileSection(nullptr, 0x400100ULL);
  CHECK(FileRes.Range.Base == 0x400000ULL);
  CHECK(FileRes.Range.Size == 0x2000ULL);
  CHECK_FALSE(FileRes.Range.Writable);
  REQUIRE(FileRes.FileSection.has_value());
  CHECK(FileRes.FileSection->FileStartVA == 0x400000ULL);
  CHECK(FileRes.FileSection->FileInfo.FileId == 0x11223344ULL);

  const auto AnonRes = Handler.QueryExecutableRangeAndFileSection(nullptr, 0x800123ULL);
  CHECK(AnonRes.Range.Base == 0x800000ULL);
  CHECK(AnonRes.Range.Size == FEXCore::Utils::FEX_PAGE_SIZE);
  CHECK(AnonRes.Range.Writable);
  CHECK_FALSE(AnonRes.FileSection.has_value());

  CHECK(Handler.QueryRangeCalls == 2);
  CHECK(Handler.LookupSectionCalls == 2);
}

TEST_CASE("DiskCache - Cold load, hit-path elimination, coalesced page protection, and extents") {
  ConfigureThreadHandlers();

  const std::filesystem::path TempRoot =
    std::filesystem::temp_directory_path() / fextl::fmt::format("fex_diskcache_apitest_{}", static_cast<uint64_t>(::getpid())).c_str();
  std::error_code EC;
  std::filesystem::remove_all(TempRoot, EC);
  std::filesystem::create_directories(TempRoot);
  const std::string BaseDir = TempRoot.string() + "/";

  constexpr size_t FilePagesCount = 4;
  uint8_t* FileGuestMem = static_cast<uint8_t*>(
    ::mmap(nullptr, FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  REQUIRE(FileGuestMem != MAP_FAILED);
  std::memset(FileGuestMem, 0xCC, FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE);

  uint8_t* AnonGuestMem = static_cast<uint8_t*>(
    ::mmap(nullptr, 2 * FEXCore::Utils::FEX_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  REQUIRE(AnonGuestMem != MAP_FAILED);
  std::memset(AnonGuestMem, 0xCC, 2 * FEXCore::Utils::FEX_PAGE_SIZE);

  const uint64_t FileBase = reinterpret_cast<uint64_t>(FileGuestMem);
  // Multi-page, multi-extent file-backed block across pages 0, 1, 2 (OverflowExtents: 6 uint32_ts).
  const uint64_t MultiPageRIP = FileBase;
  WriteRel32Jump(FileGuestMem + 0x0000, FileBase + 0x0000, FileBase + 0x1000);
  WriteRel32Jump(FileGuestMem + 0x1000, FileBase + 0x1000, FileBase + 0x2000);
  FileGuestMem[0x2000] = 0xC3; // ret

  // Single-extent file-backed block on page 3 (InlineExtents: 2 uint32_ts).
  const uint64_t InlineExtentRIP = FileBase + 0x3000;
  FileGuestMem[0x3000] = 0x90; // nop
  FileGuestMem[0x3001] = 0x90; // nop
  FileGuestMem[0x3002] = 0xC3; // ret

  // Anonymous blocks (hit in phase 2 and miss in phase 2).
  const uint64_t AnonHitRIP = reinterpret_cast<uint64_t>(AnonGuestMem);
  constexpr std::array<uint8_t, 7> AnonHitCode {0x90, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}; // nop; mov eax, 42; ret
  std::memcpy(AnonGuestMem, AnonHitCode.data(), AnonHitCode.size());

  const uint64_t AnonMissRIP = reinterpret_cast<uint64_t>(AnonGuestMem + FEXCore::Utils::FEX_PAGE_SIZE);
  constexpr std::array<uint8_t, 6> AnonMissCode {0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3}; // mov eax, 7; ret
  std::memcpy(AnonGuestMem + FEXCore::Utils::FEX_PAGE_SIZE, AnonMissCode.data(), AnonMissCode.size());

  FEXCore::ExecutableFileInfo FileInfo;
  FileInfo.FileId = 0xCAFEBABE12345678ULL;
  FileInfo.Filename = "/tmp/diskcache_apitest_mod";
  FileInfo.MappedSize = FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE;

  FEXCore::HostFeatures Features {};
  Features.DCacheLineLog2 = 4;
  Features.ProcessFeatures.Is64BitMode = 1;

  // Phase 1: Cold compile + store into RWCacheDB.
  {
    FEXCore::Config::Initialize();
    ConfigureCommonDiskCacheOptions(BaseDir, "", 0);
    FEXCore::DiskCache::SetFileMapper(TestFileMapper, TestFileUnmapper);

    FEXCore::SignalDelegator SignalDelegator {};
    FusedTrackingSyscallHandler SyscallHandler;
    SyscallHandler.SetFileSection(FileBase, FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE, FileInfo);

    auto CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    auto* Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
    FEXCore::Core::CPUState::gdt_segment GDT[32] {};
    SetupThreadCS(Thread, GDT);

    // Miss + store on 3-page file-backed block: 1 fused VMA query, 0 extra SyscallHandler section lookups, 1 coalesced 3-page mark.
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, MultiPageRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    // CheckRangeExecutable queries once for the whole VMA; DiskCache::Lookup/Store issue 0 extra queries.
    CHECK(SyscallHandler.QueryRangeCalls == 1);
    REQUIRE(SyscallHandler.MarkedRanges.size() == 1);
    CHECK(SyscallHandler.MarkedRanges[0] == std::pair<uint64_t, uint64_t> {FileBase, 3 * FEXCore::Utils::FEX_PAGE_SIZE});
    CHECK(Thread->LookupCache->FindBlock(Thread, MultiPageRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    // Miss + store on single-extent file-backed block.
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, InlineExtentRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    CHECK(SyscallHandler.QueryRangeCalls == 0); // Decoder already cached the VMA range!
    REQUIRE(SyscallHandler.MarkedRanges.size() == 1);
    CHECK(SyscallHandler.MarkedRanges[0] == std::pair<uint64_t, uint64_t> {InlineExtentRIP, FEXCore::Utils::FEX_PAGE_SIZE});
    CHECK(Thread->LookupCache->FindBlock(Thread, InlineExtentRIP) != 0);

    // Miss + store on anonymous block.
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, AnonHitRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    CHECK(SyscallHandler.QueryRangeCalls == 1);
    CHECK(Thread->LookupCache->FindBlock(Thread, AnonHitRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    CTX->DestroyThread(Thread);
    CTX.reset(); // Flushes and joins DiskCache writer thread.
    FEXCore::DiskCache::SetFileMapper(nullptr);
    FEXCore::Config::Shutdown();
    UnmapTrackedFileRegions();
  }

  // Convert the generated RWCacheDB into a read-only DB ("TestRODB") and remove RWCacheDB so all hits come from TestRODB.
  std::filesystem::path BucketDir;
  for (const auto& Entry : std::filesystem::directory_iterator(TempRoot)) {
    if (Entry.is_directory()) {
      BucketDir = Entry.path();
      break;
    }
  }
  REQUIRE_FALSE(BucketDir.empty());

  std::filesystem::path RWDataFile;
  std::filesystem::path RWIdxFile;
  for (const auto& Entry : std::filesystem::directory_iterator(BucketDir)) {
    const auto Name = Entry.path().filename().string();
    if (Name.starts_with("RWCacheDB_") && Name.ends_with("_idx.foz")) {
      RWIdxFile = Entry.path();
    } else if (Name.starts_with("RWCacheDB_") && Name.ends_with(".foz")) {
      RWDataFile = Entry.path();
    }
  }
  REQUIRE_FALSE(RWDataFile.empty());
  REQUIRE_FALSE(RWIdxFile.empty());

  std::filesystem::rename(RWDataFile, BucketDir / "TestRODB.foz");
  std::filesystem::rename(RWIdxFile, BucketDir / "TestRODB_idx.foz");

  // Phase 2: Cold load from read-only DB (mmap _idx.foz + InlineExtents/OverflowExtents) and verify hit-path elimination.
  {
    FEXCore::Config::Initialize();
    ConfigureCommonDiskCacheOptions(BaseDir, "TestRODB", 1024 * 1024);
    FEXCore::DiskCache::SetFileMapper(TestFileMapper, TestFileUnmapper);

    FEXCore::SignalDelegator SignalDelegator {};
    FusedTrackingSyscallHandler SyscallHandler;
    SyscallHandler.SetFileSection(FileBase, FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE, FileInfo);

    auto CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    // RWCacheDB (.foz) + TestRODB (.foz + _idx.foz) => at least 3 FileMapper calls,
    // and _idx.foz must be unmapped immediately after PopulateIndex finishes.
    {
      std::lock_guard Lock(g_MapperMutex);
      CHECK(g_FileMapperCalls >= 3);
      CHECK(g_MappedRegions.size() < g_FileMapperCalls);
    }

    auto* Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
    FEXCore::Core::CPUState::gdt_segment GDT[32] {};
    SetupThreadCS(Thread, GDT);

    // Cold file-backed DiskCache hit across 3 contiguous pages (OverflowExtents):
    // 1 fused VMA query, 0 QueryGuestExecutableRange, 0 LookupExecutableFileSection, 1 coalesced 3-page mark.
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, MultiPageRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.QueryRangeCalls == 0);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    REQUIRE(SyscallHandler.MarkedRanges.size() == 1);
    CHECK(SyscallHandler.MarkedRanges[0] == std::pair<uint64_t, uint64_t> {FileBase, 3 * FEXCore::Utils::FEX_PAGE_SIZE});
    const uintptr_t HitHostMulti = Thread->LookupCache->FindBlock(Thread, MultiPageRIP);
    CHECK(HitHostMulti != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    // Cold file-backed DiskCache hit on single-extent block (InlineExtents).
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, InlineExtentRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.QueryRangeCalls == 0);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    REQUIRE(SyscallHandler.MarkedRanges.size() == 1);
    CHECK(SyscallHandler.MarkedRanges[0] == std::pair<uint64_t, uint64_t> {InlineExtentRIP, FEXCore::Utils::FEX_PAGE_SIZE});
    CHECK(Thread->LookupCache->FindBlock(Thread, InlineExtentRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    // Clear LookupCache and hit again from MemoryBlob LRU (verifying StoreInMemory offset fix and ClearCache CodePages reset).
    {
      auto wlk = Thread->LookupCache->AcquireWriteLock(Thread);
      Thread->LookupCache->ClearCache(wlk);
    }
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, MultiPageRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.QueryRangeCalls == 0);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    REQUIRE(SyscallHandler.MarkedRanges.size() == 1);
    CHECK(SyscallHandler.MarkedRanges[0] == std::pair<uint64_t, uint64_t> {FileBase, 3 * FEXCore::Utils::FEX_PAGE_SIZE});
    CHECK(Thread->LookupCache->FindBlock(Thread, MultiPageRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    // Anonymous DiskCache hit (exercises SetupDecodeInstructionsAtEntry + DelayedDisownBuffer in anon branch).
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, AnonHitRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    CHECK(Thread->LookupCache->FindBlock(Thread, AnonHitRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

    // Anonymous DiskCache miss (DecoderSetup=true in Lookup, resumed in CompileCode without re-setup).
    SyscallHandler.ResetCounters();
    CTX->CompileRIP(Thread, AnonMissRIP);
    CHECK(SyscallHandler.FusedQueryCalls == 1);
    CHECK(SyscallHandler.LookupSectionCalls == 0);
    CHECK(Thread->LookupCache->FindBlock(Thread, AnonMissRIP) != 0);
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();

#ifndef _WIN32
    // Verify DiskCache remains readable in forked child without deadlocking on locks or WorkQueueThread.
    {
      CTX->LockBeforeFork(Thread);
      pid_t Pid = fork();
      REQUIRE(Pid >= 0);
      if (Pid == 0) {
        CTX->UnlockAfterFork(Thread, /*Child=*/true);
        {
          auto wlk = Thread->LookupCache->AcquireWriteLock(Thread);
          Thread->LookupCache->ClearCache(wlk);
        }
        CTX->CompileRIP(Thread, InlineExtentRIP);
        const bool Ok = Thread->LookupCache->FindBlock(Thread, InlineExtentRIP) != 0;
        CTX->DestroyThread(Thread);
        CTX.reset();
        _exit(Ok ? 0 : 1);
      }
      CTX->UnlockAfterFork(Thread, /*Child=*/false);
      int Status = 0;
      REQUIRE(waitpid(Pid, &Status, 0) == Pid);
      REQUIRE(WIFEXITED(Status));
      CHECK(WEXITSTATUS(Status) == 0);
    }
#endif

    CTX->DestroyThread(Thread);
    CTX.reset();
    {
      // All _db.foz and _idx.foz mappings must be cleanly unmapped on teardown.
      std::lock_guard Lock(g_MapperMutex);
      CHECK(g_MappedRegions.empty());
    }
    FEXCore::DiskCache::SetFileMapper(nullptr, nullptr);
    FEXCore::Config::Shutdown();
    UnmapTrackedFileRegions();
  }

  ::munmap(FileGuestMem, FilePagesCount * FEXCore::Utils::FEX_PAGE_SIZE);
  ::munmap(AnonGuestMem, 2 * FEXCore::Utils::FEX_PAGE_SIZE);
  std::filesystem::remove_all(TempRoot, EC);
}
