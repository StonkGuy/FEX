// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/ArchHelpers/Arm64Emitter.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/JIT/DebugData.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include <aarch64/cpu-aarch64.h>
#include <aarch64/disasm-aarch64.h>
#include <aarch64/instructions-aarch64.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string_view>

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

struct IRBufferGuard {
  explicit IRBufferGuard(FEXCore::IR::IREmitter* Emit_)
    : Emit(Emit_) {
    Emit->ReownOrClaimBuffer();
  }
  ~IRBufferGuard() {
    Emit->DelayedDisownBuffer();
  }
  FEXCore::IR::IREmitter* Emit;
};

struct IndirectBranchTestFixture {
  IndirectBranchTestFixture() {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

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

  ~IndirectBranchTestFixture() {
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  fextl::vector<fextl::string> CompileExitFunction(bool Direct, FEXCore::IR::BranchHint Hint, bool WithCallReturnBlock) {
    FEXCore::IR::IREmitter* Emit = Thread->OpDispatcher.get();
    IRBufferGuard Guard(Emit);

    constexpr uint64_t kEntryRIP = 0x10000ULL;
    auto IRHeader = Emit->_IRHeader(Emit->Invalid(), kEntryRIP, 0, 1, 0, 0);
    auto EntryBlock = Emit->CreateCodeNode(true, 0);
    IRHeader.first->Blocks = Emit->WrapNode(EntryBlock);
    Emit->SetCurrentCodeBlock(EntryBlock);

    FEXCore::IR::Ref ReturnBlock {};
    if (WithCallReturnBlock) {
      auto ReturnPair = Emit->CreateNewCodeBlockAtEnd();
      ReturnPair.first->EntryPoint = true;
      ReturnPair.first->GuestEntryOffset = 4;
      ReturnBlock = ReturnPair;
      Emit->SetCurrentCodeBlock(ReturnBlock);
      Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, Emit->_InlineConstant(kEntryRIP + 8), FEXCore::IR::BranchHint::None,
                          Emit->Invalid(), Emit->Invalid());
      Emit->SetCurrentCodeBlock(EntryBlock);
    }
    FEXCore::IR::Ref NewRIP = Direct ? Emit->_InlineConstant(kEntryRIP + 0x100)
                                     : Emit->_LoadRegister(0, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
    FEXCore::IR::Ref CallReturnAddr = WithCallReturnBlock ? Emit->Constant(kEntryRIP + 4) : Emit->Invalid();
    FEXCore::IR::Ref CallReturnBlk = WithCallReturnBlock ? ReturnBlock : Emit->Invalid();
    Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, NewRIP, Hint, CallReturnAddr, CallReturnBlk);

    Thread->PassManager->Run(Emit);
    auto View = Emit->ViewIR();
    FEXCore::Core::DebugData DebugData {};
    auto Compiled = Thread->CPUBackend->EmitJITCode(kEntryRIP, 1, true, &View, &DebugData, false);
    REQUIRE(!DebugData.Subblocks.empty());

    const auto& Sub = DebugData.Subblocks[0];
    REQUIRE(Sub.HostCodeSize % 4 == 0);

    char Buf[512];
    vixl::aarch64::Disassembler Disasm(Buf, sizeof(Buf));
    vixl::aarch64::Decoder Decoder;
    Decoder.AppendVisitor(&Disasm);

    fextl::vector<fextl::string> Lines;
    const auto* Begin = reinterpret_cast<const vixl::aarch64::Instruction*>(Compiled.BlockBegin + Sub.HostCodeOffset);
    const auto* End = reinterpret_cast<const vixl::aarch64::Instruction*>(Compiled.BlockBegin + Sub.HostCodeOffset + Sub.HostCodeSize);
    for (const auto* Inst = Begin; Inst < End; Inst += 4) {
      Decoder.Decode(Inst);
      Lines.emplace_back(Disasm.GetOutput());
    }
    return Lines;
  }

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Core::InternalThreadState* Thread {};
};

size_t CountLinesStartingWith(const fextl::vector<fextl::string>& Lines, std::string_view Prefix) {
  return static_cast<size_t>(std::count_if(Lines.begin(), Lines.end(), [&](const fextl::string& Line) {
    return std::string_view(Line).starts_with(Prefix);
  }));
}

bool ContainsLineWithAll(const fextl::vector<fextl::string>& Lines, std::string_view Sub1, std::string_view Sub2) {
  return std::any_of(Lines.begin(), Lines.end(), [&](const fextl::string& Line) {
    const std::string_view View(Line);
    return View.find(Sub1) != std::string_view::npos && View.find(Sub2) != std::string_view::npos;
  });
}
} // namespace

TEST_CASE_METHOD(IndirectBranchTestFixture, "ExitFunction - L1 hash and hardware RSB pairing") {
  const auto Tmp2Reg = fextl::fmt::format("x{}", FEXCore::CPU::TMP2.Idx());
  const auto Tmp4Prefix = fextl::fmt::format("eor x{}, ", FEXCore::CPU::TMP4.Idx());
  const auto CallRetSp = fextl::fmt::format("[x{}, ", FEXCore::CPU::REG_CALLRET_SP.Idx());
  const auto RetTmp2 = fextl::fmt::format("ret {}", Tmp2Reg);
  const auto BrTmp2 = fextl::fmt::format("br {}", Tmp2Reg);
  const auto BlrTmp2 = fextl::fmt::format("blr {}", Tmp2Reg);

  SECTION("Direct Call pairs bl with CallReturnBlock and uses b when CallReturnBlock is invalid") {
    {
      const auto Lines = CompileExitFunction(/*Direct=*/true, FEXCore::IR::BranchHint::Call, /*WithCallReturnBlock=*/false);
      CHECK(CountLinesStartingWith(Lines, "adr ") == 1);
      CHECK(ContainsLineWithAll(Lines, "stp xzr, xzr, ", CallRetSp));
      CHECK(CountLinesStartingWith(Lines, "b ") == 1);
      CHECK(CountLinesStartingWith(Lines, "bl ") == 0);
    }

    {
      const auto Lines = CompileExitFunction(/*Direct=*/true, FEXCore::IR::BranchHint::Call, /*WithCallReturnBlock=*/true);
      CHECK(CountLinesStartingWith(Lines, "adr ") == 2);
      CHECK(CountLinesStartingWith(Lines, "bl ") == 1);
      CHECK(CountLinesStartingWith(Lines, "b ") == 0);
    }
  }

  SECTION("Indirect Call hashes L1 and uses br when CallReturnBlock is invalid") {
    {
      const auto Lines = CompileExitFunction(/*Direct=*/false, FEXCore::IR::BranchHint::Call, /*WithCallReturnBlock=*/false);
      CHECK(ContainsLineWithAll(Lines, Tmp4Prefix, "lsr #13"));
      CHECK(CountLinesStartingWith(Lines, "adr ") == 1);
      CHECK(ContainsLineWithAll(Lines, "stp xzr, xzr, ", CallRetSp));
      CHECK(CountLinesStartingWith(Lines, BrTmp2) == 1);
      CHECK(CountLinesStartingWith(Lines, BlrTmp2) == 0);
    }

    {
      const auto Lines = CompileExitFunction(/*Direct=*/false, FEXCore::IR::BranchHint::Call, /*WithCallReturnBlock=*/true);
      CHECK(ContainsLineWithAll(Lines, Tmp4Prefix, "lsr #13"));
      CHECK(CountLinesStartingWith(Lines, "adr ") == 2);
      CHECK(CountLinesStartingWith(Lines, BlrTmp2) == 1);
      CHECK(CountLinesStartingWith(Lines, BrTmp2) == 0);
    }
  }

  SECTION("Indirect Return uses ret only on CallRetSP match and br on L1/dispatcher fallback") {
    const auto Lines = CompileExitFunction(/*Direct=*/false, FEXCore::IR::BranchHint::Return, /*WithCallReturnBlock=*/false);
    REQUIRE(!Lines.empty());
    CHECK(ContainsLineWithAll(Lines, Tmp4Prefix, "lsr #13"));
    CHECK(CountLinesStartingWith(Lines, "cbnz ") == 1);
    CHECK(CountLinesStartingWith(Lines, RetTmp2) == 1);
    CHECK(CountLinesStartingWith(Lines, BrTmp2) == 1);
    CHECK(std::string_view(Lines.back()).starts_with(BrTmp2));
  }

  SECTION("Indirect Jump hashes L1 and ends with br") {
    const auto Lines = CompileExitFunction(/*Direct=*/false, FEXCore::IR::BranchHint::None, /*WithCallReturnBlock=*/false);
    REQUIRE(!Lines.empty());
    CHECK(ContainsLineWithAll(Lines, Tmp4Prefix, "lsr #13"));
    CHECK(CountLinesStartingWith(Lines, RetTmp2) == 0);
    CHECK(CountLinesStartingWith(Lines, BlrTmp2) == 0);
    CHECK(std::string_view(Lines.back()).starts_with(BrTmp2));
  }
}
