// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Core/ArchHelpers/Arm64Emitter.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/JIT/DebugData.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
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
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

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

struct FoldBranchTestFixture {
  FoldBranchTestFixture() {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

    FEXCore::HostFeatures Features {};
    Features.DCacheLineLog2 = 4;
    Features.ProcessFeatures.Is64BitMode = 1;
    Features.ProcessFeatures.SupportsAVX = 1;
    Features.ProcessFeatures.SupportsSVE256 = 1;
    Features.SupportsFlagM = 1;
    Features.SupportsFlagM2 = 1;

    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
  }

  ~FoldBranchTestFixture() {
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Core::InternalThreadState* Thread {};
};

constexpr uint64_t kTestEntryRIP = 0x10000ULL;

void VerifyUseCounts(FEXCore::IR::IRListView View) {
  const auto Count = View.GetSSACount();
  fextl::vector<uint32_t> Uses(Count, 0);

  for (auto [BlockNode, _] : View.GetBlocks()) {
    for (auto [CodeNode, IROp] : View.GetCode(BlockNode)) {
      const uint8_t NumArgs = FEXCore::IR::GetRAArgs(IROp->Op);
      for (uint32_t i = 0; i < NumArgs; ++i) {
        const auto Arg = IROp->Args[i];
        if (Arg.IsImmediate()) {
          continue;
        }
        const auto ArgID = Arg.ID();
        if (ArgID.IsValid()) {
          Uses[ArgID.Value]++;
        }
      }
    }
  }

  for (uint32_t i = 1; i < Count; ++i) {
    auto [Node, IROp] = View.at(FEXCore::IR::NodeID {i})();
    if (IROp->Op != FEXCore::IR::OP_CODEBLOCK && IROp->Op != FEXCore::IR::OP_IRHEADER) {
      INFO("Node %" << i << " (" << FEXCore::IR::GetName(IROp->Op) << ")");
      CHECK(Node->NumUses == Uses[i]);
    }
  }
}

bool BlockContainsOp(FEXCore::IR::IRListView View, FEXCore::IR::Ref Block, FEXCore::IR::IROps Op) {
  for (auto [_, Header] : View.GetCode(Block)) {
    if (Header->Op == Op) {
      return true;
    }
  }
  return false;
}

fextl::vector<fextl::string> DisassembleSubblock(const FEXCore::CPU::CPUBackend::CompiledCode& Code,
                                                 const FEXCore::Core::DebugData& Debug, size_t BlockIdx = 0) {
  REQUIRE(BlockIdx < Debug.Subblocks.size());
  const auto& Sub = Debug.Subblocks[BlockIdx];
  REQUIRE(Sub.HostCodeSize % 4 == 0);

  char Buf[512];
  vixl::aarch64::Disassembler Disasm(Buf, sizeof(Buf));
  vixl::aarch64::Decoder Decoder;
  Decoder.AppendVisitor(&Disasm);

  fextl::vector<fextl::string> Lines;
  const auto* Begin = reinterpret_cast<const vixl::aarch64::Instruction*>(Code.BlockBegin + Sub.HostCodeOffset);
  const auto* End = reinterpret_cast<const vixl::aarch64::Instruction*>(Code.BlockBegin + Sub.HostCodeOffset + Sub.HostCodeSize);
  for (const auto* Inst = Begin; Inst < End; Inst += 4) {
    Decoder.Decode(Inst);
    Lines.emplace_back(Disasm.GetOutput());
  }
  return Lines;
}

bool ContainsDisasmLine(const fextl::vector<fextl::string>& Lines, std::string_view Substr) {
  return std::any_of(Lines.begin(), Lines.end(), [&](const fextl::string& Line) {
    return std::string_view(Line).find(Substr) != std::string_view::npos;
  });
}

struct BuiltBranchIR {
  FEXCore::IR::Ref EntryBlock {};
  FEXCore::IR::Ref Src {};
  FEXCore::IR::Ref CondJumpNode {};
};

template<typename BuilderFn>
BuiltBranchIR BuildBranchIR(FEXCore::IR::IREmitter* Emit, FEXCore::IR::CondClass Cond, BuilderFn&& Builder,
                            bool SuccessorClobbersNZCV = true,
                            std::optional<FEXCore::IR::CondClass> SuccessorReadCond = std::nullopt) {
  auto IRHeader = Emit->_IRHeader(Emit->Invalid(), kTestEntryRIP, 0, 1, 0, 0);
  auto EntryBlock = Emit->CreateCodeNode(true, 0);
  IRHeader.first->Blocks = Emit->WrapNode(EntryBlock);
  Emit->SetCurrentCodeBlock(EntryBlock);

  auto Src = Emit->_LoadRegister(0, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
  Builder(EntryBlock, Src);

  auto CondJump =
    Emit->_CondJump(Emit->Invalid(), Emit->Invalid(), Emit->Invalid(), Emit->Invalid(), Cond, FEXCore::IR::OpSize::iInvalid, true);

  auto EmitBranchTail = [&](FEXCore::IR::Ref TargetBlock, uint64_t OffsetVal) {
    Emit->SetCurrentCodeBlock(TargetBlock);
    if (SuccessorReadCond) {
      auto Sel = Emit->_NZCVSelect01(*SuccessorReadCond);
      auto Store = Emit->_StoreRegister(Sel, FEXCore::IR::OpSize::i64Bit);
      Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 2).Raw;
    }
    if (SuccessorClobbersNZCV) {
      auto Val = Emit->_LoadRegister(2, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
      auto Sum = Emit->_AddWithFlags(FEXCore::IR::OpSize::i64Bit, Val, Emit->_InlineConstant(OffsetVal));
      auto Store = Emit->_StoreRegister(Sum, FEXCore::IR::OpSize::i64Bit);
      Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 2).Raw;
    }
    Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, Emit->_InlineConstant(kTestEntryRIP + OffsetVal), FEXCore::IR::BranchHint::None,
                        Emit->Invalid(), Emit->Invalid());
  };

  auto TrueBlock = Emit->CreateNewCodeBlockAtEnd();
  auto FalseBlock = Emit->CreateNewCodeBlockAtEnd();
  Emit->SetTrueJumpTarget(CondJump, TrueBlock);
  Emit->SetFalseJumpTarget(CondJump, FalseBlock);
  EmitBranchTail(TrueBlock, 4);
  EmitBranchTail(FalseBlock, 8);

  return {EntryBlock, Src, CondJump.Node};
}

template<typename BuilderFn>
auto RunDFEAndValidate(FEXCore::IR::IREmitter* Emit, FEXCore::IR::CondClass Cond, BuilderFn&& Builder,
                       bool SuccessorClobbersNZCV = true,
                       std::optional<FEXCore::IR::CondClass> SuccessorReadCond = std::nullopt) {
  auto Built = BuildBranchIR(Emit, Cond, std::forward<BuilderFn>(Builder), SuccessorClobbersNZCV, SuccessorReadCond);
  FEXCore::IR::CreateDeadFlagCalculationEliminination()->Run(Emit);
  FEXCore::IR::Validation::CreateIRValidation()->Run(Emit);
  VerifyUseCounts(Emit->ViewIR());
  return Built;
}
} // namespace

TEST_CASE_METHOD(FoldBranchTestFixture, "FoldBranch - SubNZCV zero and And peeling") {
  FEXCore::IR::IREmitter* Emit = Thread->OpDispatcher.get();

  SECTION("SubNZCV 32-bit and 64-bit EQ/NEQ folds to cbz/cbnz") {
    for (auto Size : {FEXCore::IR::OpSize::i32Bit, FEXCore::IR::OpSize::i64Bit}) {
      for (auto Cond : {FEXCore::IR::CondClass::EQ, FEXCore::IR::CondClass::NEQ}) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_SubNZCV(Size, Src, Emit->_InlineConstant(0));
        });

        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == Cond);
        CHECK(Jump->CompareSize == Size);
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 0);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      }
    }
  }

  SECTION("SubNZCV peels single-use single-bit And into tbz/tbnz") {
    for (auto Cond : {FEXCore::IR::CondClass::EQ, FEXCore::IR::CondClass::NEQ}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1ULL << 6));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Masked, Emit->_InlineConstant(0));
      });

      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == (Cond == FEXCore::IR::CondClass::EQ ? FEXCore::IR::CondClass::TSTZ : FEXCore::IR::CondClass::TSTNZ));
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 6);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }
  }

  SECTION("SubNZCV does not peel multi-use And or out-of-width 64-bit mask") {
    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref AndNode {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::NEQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        AndNode = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1ULL << 6));
        auto Store = Emit->_StoreRegister(AndNode, FEXCore::IR::OpSize::i64Bit);
        Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 1).Raw;
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, AndNode, Emit->_InlineConstant(0));
      });

      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::NEQ);
      CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
      CHECK(View.GetNode(Jump->Cmp1) == AndNode);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }

    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref AndNode {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        AndNode = Emit->_And(FEXCore::IR::OpSize::i64Bit, Src, Emit->_InlineConstant(1ULL << 32));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, AndNode, Emit->_InlineConstant(0));
      });

      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::EQ);
      CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
      CHECK(View.GetNode(Jump->Cmp1) == AndNode);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }
  }

  SECTION("SubNZCV 8/16/32/64-bit MI/PL/SLT/SGE folds to sign-bit tbz/tbnz and cleans dead Constant(0)") {
    const std::array<std::pair<FEXCore::IR::OpSize, uint32_t>, 4> Sizes {{
      {FEXCore::IR::OpSize::i8Bit, 7},
      {FEXCore::IR::OpSize::i16Bit, 15},
      {FEXCore::IR::OpSize::i32Bit, 31},
      {FEXCore::IR::OpSize::i64Bit, 63},
    }};
    for (auto [Size, SignBit] : Sizes) {
      for (auto Cond : {FEXCore::IR::CondClass::MI, FEXCore::IR::CondClass::PL, FEXCore::IR::CondClass::SLT, FEXCore::IR::CondClass::SGE}) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_SubNZCV(Size, Src, Emit->Constant(0));
        });

        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        const bool IsNeg = (Cond == FEXCore::IR::CondClass::MI || Cond == FEXCore::IR::CondClass::SLT);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == (IsNeg ? FEXCore::IR::CondClass::TSTNZ : FEXCore::IR::CondClass::TSTZ));
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == SignBit);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CONSTANT));
      }
    }
  }

  SECTION("SubNZCV guards against InlineConstant Src0, 0 - x, and SGT/SLE") {
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref) {
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Emit->_InlineConstant(0), Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }

    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::SLT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Emit->_InlineConstant(0), Src);
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }

    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::SGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }
}

TEST_CASE_METHOD(FoldBranchTestFixture, "FoldBranch - TestNZ/TestZ and RmifNZCV") {
  FEXCore::IR::IREmitter* Emit = Thread->OpDispatcher.get();

  SECTION("TestNZ/TestZ EQ/NEQ self-test and single-bit masks across 8..64 bits") {
    for (auto Size : {FEXCore::IR::OpSize::i32Bit, FEXCore::IR::OpSize::i64Bit}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(Size, Src, Src);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::EQ);
      CHECK(Jump->CompareSize == Size);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
    }

    // 8-bit TestNZ EQ becomes TestZ in ProcessBlock, then folds to tbz bit 7.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x80));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 7);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTZ));
    }

    // 16-bit TestZ NEQ with bit 15.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::NEQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestZ(FEXCore::IR::OpSize::i16Bit, Src, Emit->_InlineConstant(0x8000));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 15);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTZ));
    }

    // 8-bit self-test EQ must NOT fold to cbz.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Src);
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }

  SECTION("TestNZ MI/PL self-test and sign-bit masks, while TestZ MI does not fold") {
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::MI, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Src);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 7);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
    }

    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::PL, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i64Bit, Src, Emit->Constant(1ULL << 63));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 63);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CONSTANT));
    }

    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::MI, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestZ(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x80));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }

  SECTION("RmifNZCV UGE/ULT folds to tbz/tbnz and peels single-use Xor within XorSize") {
    // Bit 0: Rotate = (64 + 0 - 1) % 64 = 63, UGE -> TSTNZ.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGE, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_RmifNZCV(Src, 63, 1U << 1);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 0);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_RMIFNZCV));
    }

    // Bit 62: Rotate = (64 + 62 - 1) % 64 = 61, single-use Xor(64, Src, 1<<62) + ULT -> TSTNZ (inverted).
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::ULT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Inv = Emit->_Xor(FEXCore::IR::OpSize::i64Bit, Src, Emit->_InlineConstant(1ULL << 62));
        Emit->_RmifNZCV(Inv, 61, 1U << 1);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 62);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_RMIFNZCV));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_XOR));
    }

    // Bit 40 >= OpSizeAsBits(i32Bit): must NOT peel 32-bit Xor.
    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref XorNode {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::ULT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        XorNode = Emit->_Xor(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1ULL << 5));
        Emit->_RmifNZCV(XorNode, (64 + 40 - 1) % 64, 1U << 1);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetNode(Jump->Cmp1) == XorNode);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 40);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_XOR));
    }

    // InlineConstant(0) as RmifNZCV Src must NOT fold.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGE, [&](FEXCore::IR::Ref, FEXCore::IR::Ref) {
        Emit->_RmifNZCV(Emit->_InlineConstant(0), 63, 1U << 1);
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }

  SECTION("RmifNZCV N/Z/V single-flag folds, multi-flag mask, and non-clobbered live-out flags") {
    struct Case {
      FEXCore::IR::CondClass Cond;
      uint8_t FlagBit;
      uint8_t Mask;
      uint8_t Bit;
      FEXCore::IR::CondClass ExpectedBitCond;
    };
    const std::array<Case, 7> Cases {{
      {FEXCore::IR::CondClass::MI, 3, 1U << 3, 12, FEXCore::IR::CondClass::TSTNZ},
      {FEXCore::IR::CondClass::PL, 3, 1U << 3, 12, FEXCore::IR::CondClass::TSTZ},
      {FEXCore::IR::CondClass::EQ, 2, 1U << 2, 0, FEXCore::IR::CondClass::TSTNZ},
      {FEXCore::IR::CondClass::NEQ, 2, 0xFU, 7, FEXCore::IR::CondClass::TSTZ},
      {FEXCore::IR::CondClass::VS, 0, 1U << 0, 31, FEXCore::IR::CondClass::TSTNZ},
      {FEXCore::IR::CondClass::VC, 0, 0xFU, 0, FEXCore::IR::CondClass::TSTZ},
      {FEXCore::IR::CondClass::UGE, 1, 0xFU, 63, FEXCore::IR::CondClass::TSTNZ},
    }};
    for (const auto& C : Cases) {
      IRBufferGuard Guard(Emit);
      const uint8_t Rotate = static_cast<uint8_t>((64U + C.Bit - C.FlagBit) & 63U);
      auto Built = RunDFEAndValidate(Emit, C.Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_RmifNZCV(Src, Rotate, C.Mask);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == C.ExpectedBitCond);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == C.Bit);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_RMIFNZCV));
    }

    // RmifNZCV writing only C still folds when only Z is live-out across CondJump,
    // and must NOT fold when C itself is live-out.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(
        Emit, FEXCore::IR::CondClass::UGE,
        [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_RmifNZCV(Src, 63, 1U << 1);
        },
        /*SuccessorClobbersNZCV=*/true, FEXCore::IR::CondClass::EQ);
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
    }
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(
        Emit, FEXCore::IR::CondClass::UGE,
        [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_RmifNZCV(Src, 63, 1U << 1);
        },
        /*SuccessorClobbersNZCV=*/true, FEXCore::IR::CondClass::ULT);
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_RMIFNZCV));
    }

    // Missing required flag in Rmif->Mask or multi-flag condition (UGT) must NOT fold.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_RmifNZCV(Src, 62, 1U << 1);
      });
      CHECK(Emit->ViewIR().GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_RmifNZCV(Src, 0, 0xFU);
      });
      CHECK(Emit->ViewIR().GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }

  SECTION("FoldBranch skips StoreRegister and emits folded ARM64 branch in JIT") {
    IRBufferGuard Guard(Emit);
    auto Built = BuildBranchIR(Emit, FEXCore::IR::CondClass::NEQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
      auto Masked = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1ULL << 6));
      Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Masked, Emit->_InlineConstant(0));
      auto Store = Emit->_StoreRegister(Src, FEXCore::IR::OpSize::i64Bit);
      Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 1).Raw;
    });
    (void)Built;

    Thread->PassManager->Run(Emit);
    auto View = Emit->ViewIR();
    FEXCore::Core::DebugData DebugData {};
    auto Compiled = Thread->CPUBackend->EmitJITCode(kTestEntryRIP, 1, true, &View, &DebugData, false);
    const auto Lines = DisassembleSubblock(Compiled, DebugData, 0);

    CHECK(std::any_of(Lines.begin(), Lines.end(), [](const fextl::string& Line) {
      const std::string_view View(Line);
      return View.starts_with("tbnz ") && View.find("#6,") != std::string_view::npos;
    }));
    CHECK_FALSE(ContainsDisasmLine(Lines, "b.ne "));
    CHECK_FALSE(ContainsDisasmLine(Lines, "cmp "));
  }

  SECTION("SubNZCV zero UGT/ULE folds to cbz/cbnz and peels And (Pattern A)") {
    for (auto Size : {FEXCore::IR::OpSize::i32Bit, FEXCore::IR::OpSize::i64Bit}) {
      for (auto [Cond, ExpectedCond] : {
             std::pair {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::NEQ},
             std::pair {FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::EQ},
           }) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_SubNZCV(Size, Src, Emit->_InlineConstant(0));
        });

        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == ExpectedCond);
        CHECK(Jump->CompareSize == Size);
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      }
    }

    for (auto [Cond, ExpectedBitCond] : {
           std::pair {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::TSTNZ},
           std::pair {FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::TSTZ},
         }) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i64Bit, Src, Emit->_InlineConstant(1ULL << 42));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i64Bit, Masked, Emit->_InlineConstant(0));
      });

      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == ExpectedBitCond);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 42);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }

    // Negative guard: SubNZCV(..., 1) with UGT must not fold.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
    }
  }

  SECTION("CarryInvert peel before TestNZ/TestZ for UGT/ULE (Pattern B)") {
    // Self-test >=32b + CarryInvert + UGT/ULE folds to cbz/cbnz.
    for (auto Size : {FEXCore::IR::OpSize::i32Bit, FEXCore::IR::OpSize::i64Bit}) {
      for (auto [Cond, ExpectedCond] : {
             std::pair {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::NEQ},
             std::pair {FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::EQ},
           }) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_TestNZ(Size, Src, Src);
          Emit->_CarryInvert();
        });

        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == ExpectedCond);
        CHECK(Jump->CompareSize == Size);
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
      }
    }

    // Single-bit mask (8-bit TestZ/TestNZ + CarryInvert) folds to tbz/tbnz.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x80));
        Emit->_InvalidateFlags(1U << FEXCore::X86State::RFLAG_AF_RAW_LOC);
        Emit->_CarryInvert();
        auto Store = Emit->_StoreRegister(Src, FEXCore::IR::OpSize::i64Bit);
        Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 1).Raw;
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 7);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
    }

    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::ULE, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestZ(FEXCore::IR::OpSize::i16Bit, Src, Emit->_InlineConstant(0x4000));
        Emit->_CarryInvert();
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 14);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTZ));
    }

    // Multi-bit mask: drops cfinv and rewrites UGT/ULE -> NEQ/EQ (tst + b.ne/b.eq without cfinv).
    for (auto [Cond, ExpectedCond, ExpectedAsm] : {
           std::tuple {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::NEQ, "b.ne "},
           std::tuple {FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::EQ, "b.eq "},
         }) {
      IRBufferGuard Guard(Emit);
      auto Built = BuildBranchIR(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0xC0));
        Emit->_CarryInvert();
      });

      FEXCore::IR::CreateDeadFlagCalculationEliminination()->Run(Emit);
      FEXCore::IR::Validation::CreateIRValidation()->Run(Emit);
      VerifyUseCounts(Emit->ViewIR());

      Thread->PassManager->Run(Emit);
      auto View = Emit->ViewIR();

      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == ExpectedCond);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTZ));

      FEXCore::Core::DebugData DebugData {};
      auto Compiled = Thread->CPUBackend->EmitJITCode(kTestEntryRIP, 1, true, &View, &DebugData, false);
      const auto Lines = DisassembleSubblock(Compiled, DebugData, 0);
      CHECK(ContainsDisasmLine(Lines, "tst "));
      CHECK(ContainsDisasmLine(Lines, ExpectedAsm));
      CHECK_FALSE(ContainsDisasmLine(Lines, "cfinv"));
      CHECK_FALSE(ContainsDisasmLine(Lines, "b.hi "));
      CHECK_FALSE(ContainsDisasmLine(Lines, "b.ls "));
    }

    // Negative guards for CarryInvert peeling:
    // 1) Live flag reader (NZCVSelect reading C) between CarryInvert and CondJump.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i32Bit, Src, Src);
        Emit->_CarryInvert();
        auto Sel = Emit->_NZCVSelect(FEXCore::IR::OpSize::i64Bit, FEXCore::IR::CondClass::UGE, Src, Emit->_InlineConstant(0));
        auto Store = Emit->_StoreRegister(Sel, FEXCore::IR::OpSize::i64Bit);
        Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 1).Raw;
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::UGT);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
    }

    // 2) Flag modifier between TestNZ and CarryInvert (SetSmallNZV).
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i32Bit, Src, Src);
        Emit->_SetSmallNZV(FEXCore::IR::OpSize::i8Bit, Src);
        Emit->_CarryInvert();
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::UGT);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
    }

    // 3) SubNZCV(..., 1) before CarryInvert must not peel.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1));
        Emit->_CarryInvert();
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::UGT);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
    }

    // 4) TestNZ without CarryInvert must not rewrite UGT -> NEQ.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0x3));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::UGT);
    }

    // 5) CarryInvert followed by UGE must not peel.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGE, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_TestNZ(FEXCore::IR::OpSize::i32Bit, Src, Src);
        Emit->_CarryInvert();
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::UGE);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
    }
  }

  SECTION("Zero-extended <32-bit SubNZCV and TestNZ/TestZ fold to 32-bit cbz/cbnz (Pattern C)") {
    auto MakeZExtProducer = [&](FEXCore::IR::Ref Src, int Kind) -> FEXCore::IR::Ref {
      switch (Kind) {
      case 0:
        return Emit->_LoadMem(FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i8Bit, Src, Emit->Invalid(), FEXCore::IR::OpSize::i8Bit,
                              FEXCore::IR::MemOffsetType::SXTX, 1);
      case 1:
        return Emit->_LoadMemTSO(FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i16Bit, Src, Emit->Invalid(), FEXCore::IR::OpSize::i8Bit,
                                 FEXCore::IR::MemOffsetType::SXTX, 1);
      case 2: return Emit->_Bfe(FEXCore::IR::OpSize::i32Bit, 8, 0, Src);
      case 3: return Emit->_Bfe(FEXCore::IR::OpSize::i64Bit, 12, 0, Src);
      case 4: return Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0xFF));
      default: return Emit->_And(FEXCore::IR::OpSize::i64Bit, Src, Emit->_InlineConstant(0x7FFF));
      }
    };

    const std::array<std::pair<int, FEXCore::IR::OpSize>, 6> Cases {{
      {0, FEXCore::IR::OpSize::i8Bit},
      {0, FEXCore::IR::OpSize::i16Bit},
      {1, FEXCore::IR::OpSize::i16Bit},
      {2, FEXCore::IR::OpSize::i8Bit},
      {3, FEXCore::IR::OpSize::i16Bit},
      {4, FEXCore::IR::OpSize::i8Bit},
    }};

    for (auto [Kind, CmpSize] : Cases) {
      for (auto [Cond, ExpectedCond] : {
             std::pair {FEXCore::IR::CondClass::EQ, FEXCore::IR::CondClass::EQ},
             std::pair {FEXCore::IR::CondClass::NEQ, FEXCore::IR::CondClass::NEQ},
             std::pair {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::NEQ},
             std::pair {FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::EQ},
           }) {
        IRBufferGuard Guard(Emit);
        FEXCore::IR::Ref ZExtVal {};
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          ZExtVal = MakeZExtProducer(Src, Kind);
          Emit->_SubNZCV(CmpSize, ZExtVal, Emit->Constant(0));
        });
        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == ExpectedCond);
        CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
        CHECK(View.GetNode(Jump->Cmp1) == ZExtVal);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      }

      // TestNZ(x, x) -> TestZ(x, x) for EQ/NEQ, or + CarryInvert for UGT/ULE.
      for (auto Cond : {FEXCore::IR::CondClass::EQ, FEXCore::IR::CondClass::NEQ}) {
        IRBufferGuard Guard(Emit);
        FEXCore::IR::Ref ZExtVal {};
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          ZExtVal = MakeZExtProducer(Src, Kind);
          Emit->_TestNZ(CmpSize, ZExtVal, ZExtVal);
        });
        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == Cond);
        CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
        CHECK(View.GetNode(Jump->Cmp1) == ZExtVal);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTZ));
      }

      {
        IRBufferGuard Guard(Emit);
        FEXCore::IR::Ref ZExtVal {};
        auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          ZExtVal = MakeZExtProducer(Src, Kind);
          Emit->_TestNZ(CmpSize, ZExtVal, ZExtVal);
          Emit->_CarryInvert();
        });
        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == FEXCore::IR::CondClass::NEQ);
        CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
        CHECK(View.GetNode(Jump->Cmp1) == ZExtVal);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_CARRYINVERT));
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_TESTNZ));
      }
    }

    // 64-bit And with 0x7FFF feeds 16-bit SubNZCV ULE -> 32-bit cbz.
    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref ZExtVal {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::ULE, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        ZExtVal = MakeZExtProducer(Src, 5);
        Emit->_SubNZCV(FEXCore::IR::OpSize::i16Bit, ZExtVal, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::EQ);
      CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
      CHECK(View.GetNode(Jump->Cmp1) == ZExtVal);
    }

    // <32-bit single-use single-bit And peel into tbz/tbnz.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::UGT, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0x40));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i8Bit, Masked, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 6);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }

    // Regression guard: sub-32-bit OP_AND executes as 32-bit on AArch64;
    // And(i8, Src, 0x101) + SubNZCV(i32, And, 0) tests bits {0, 8} and must NOT fold to tbz bit 0
    // (instead FoldBranch folds the i32Bit SubNZCV(Masked, 0) to cbnz wMasked while retaining OP_AND).
    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref Masked {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::NEQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Masked = Emit->_And(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x101));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i32Bit, Masked, Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::NEQ);
      CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
      CHECK(View.GetNode(Jump->Cmp1) == Masked);
      CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SUBNZCV));
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_AND));
    }

    // Whereas i8Bit SubNZCV(And(i8, Src, 0x101), 0) only observes bits [7:0] -> bit 0 is valid.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x101));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i8Bit, Masked, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 0);
    }

    // And(i32, Src, 0x100000001) zero-extends bit[63:32], so SubNZCV(i64, And, 0) tests only bit 0.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::NEQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0x100000001ULL));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i64Bit, Masked, Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 0);
    }

    // Negative guards for HasZeroUpperBits:
    // 1) LoadMem i16Bit cannot prove 8-bit zero upper bits.
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Val = Emit->_LoadMem(FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i16Bit, Src, Emit->Invalid(), FEXCore::IR::OpSize::i8Bit,
                                  FEXCore::IR::MemOffsetType::SXTX, 1);
        Emit->_SubNZCV(FEXCore::IR::OpSize::i8Bit, Val, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }

    // 2) Bfe with lsb != 0 or Width > SizeBits must not fold.
    for (auto [Width, Lsb] : {std::pair<uint8_t, uint8_t> {8, 8}, std::pair<uint8_t, uint8_t> {16, 0}}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Val = Emit->_Bfe(FEXCore::IR::OpSize::i32Bit, Width, Lsb, Src);
        Emit->_SubNZCV(FEXCore::IR::OpSize::i8Bit, Val, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }

    // 3) And mask with bits outside Size must not fold.
    for (uint64_t Mask : {0x1FFULL, 0x1000000FFULL}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Val = Emit->_And(FEXCore::IR::OpSize::i64Bit, Src, Emit->Constant(Mask));
        Emit->_SubNZCV(FEXCore::IR::OpSize::i8Bit, Val, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
  }

  SECTION("ClassifyConst OP_TESTZ allows loop backedge dead-flag elimination") {
    IRBufferGuard Guard(Emit);
    auto IRHeader = Emit->_IRHeader(Emit->Invalid(), kTestEntryRIP, 0, 1, 0, 0);
    auto EntryBlock = Emit->CreateCodeNode(true, 0);
    IRHeader.first->Blocks = Emit->WrapNode(EntryBlock);
    Emit->SetCurrentCodeBlock(EntryBlock);

    auto LoopBody = Emit->CreateNewCodeBlockAtEnd();
    auto LoopLatch = Emit->CreateNewCodeBlockAtEnd();
    auto ExitBlock = Emit->CreateNewCodeBlockAtEnd();

    auto Src = Emit->_LoadRegister(0, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
    Emit->_Jump(LoopBody);

    Emit->SetCurrentCodeBlock(LoopBody);
    Emit->_AddNZCV(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1));
    Emit->_TestNZ(FEXCore::IR::OpSize::i8Bit, Src, Emit->_InlineConstant(0x3));
    Emit->_Jump(LoopLatch);

    Emit->SetCurrentCodeBlock(LoopLatch);
    Emit->_InvalidateFlags((1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC));
    auto LoopJump = Emit->_CondJump(Src, Emit->_InlineConstant(0), Emit->Invalid(), Emit->Invalid(), FEXCore::IR::CondClass::EQ,
                                    FEXCore::IR::OpSize::i32Bit, false);
    Emit->SetTrueJumpTarget(LoopJump, ExitBlock);
    Emit->SetFalseJumpTarget(LoopJump, LoopBody);

    Emit->SetCurrentCodeBlock(ExitBlock);
    Emit->_InvalidateFlags((1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC) |
                           (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC));
    Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, Emit->_InlineConstant(kTestEntryRIP + 4), FEXCore::IR::BranchHint::None,
                        Emit->Invalid(), Emit->Invalid());

    FEXCore::IR::CreateDeadFlagCalculationEliminination()->Run(Emit);
    FEXCore::IR::Validation::CreateIRValidation()->Run(Emit);
    auto View = Emit->ViewIR();
    VerifyUseCounts(View);

    CHECK_FALSE(BlockContainsOp(View, LoopBody, FEXCore::IR::OP_ADDNZCV));
    CHECK_FALSE(BlockContainsOp(View, LoopBody, FEXCore::IR::OP_TESTNZ));
    CHECK_FALSE(BlockContainsOp(View, LoopBody, FEXCore::IR::OP_TESTZ));
  }

  SECTION("AddNZCV zero folds (EQ/NEQ/MI/PL/SLT/SGE, commutative, single-bit And) and rejects UGT/ULE") {
    for (auto Size : {FEXCore::IR::OpSize::i32Bit, FEXCore::IR::OpSize::i64Bit}) {
      for (auto Cond : {FEXCore::IR::CondClass::EQ, FEXCore::IR::CondClass::NEQ}) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_AddNZCV(Size, Emit->_InlineConstant(0), Src);
        });
        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == Cond);
        CHECK(Jump->CompareSize == Size);
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_ADDNZCV));
      }
    }

    // Single-bit And peel under AddNZCV(x, 0).
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        auto Masked = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(1ULL << 5));
        Emit->_AddNZCV(FEXCore::IR::OpSize::i32Bit, Masked, Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTZ);
      CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 5);
    }

    // Sign-bit folds valid (V == 0 for x + 0).
    for (auto Cond : {FEXCore::IR::CondClass::MI, FEXCore::IR::CondClass::SLT}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_AddNZCV(FEXCore::IR::OpSize::i16Bit, Src, Emit->Constant(0));
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::TSTNZ);
      CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == 15);
    }

    // AddNZCV(x, 0) sets C = 0 (cmn x, #0), so UGT/ULE are NOT Z == 0/1 and MUST NOT fold.
    for (auto Cond : {FEXCore::IR::CondClass::UGT, FEXCore::IR::CondClass::ULE}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_AddNZCV(FEXCore::IR::OpSize::i64Bit, Src, Emit->_InlineConstant(0));
      });
      auto View = Emit->ViewIR();
      CHECK(View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
      CHECK(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_ADDNZCV));
    }
  }

  SECTION("SetSmallNZV folds MI/PL and EQ/NEQ with HasZeroUpperBits, and rejects SLT/SGE/ULE/UGT") {
    for (auto [Size, SignBit] : {std::pair {FEXCore::IR::OpSize::i8Bit, 7U}, std::pair {FEXCore::IR::OpSize::i16Bit, 15U}}) {
      for (auto [Cond, Expected] : {
             std::pair {FEXCore::IR::CondClass::MI, FEXCore::IR::CondClass::TSTNZ},
             std::pair {FEXCore::IR::CondClass::PL, FEXCore::IR::CondClass::TSTZ},
           }) {
        IRBufferGuard Guard(Emit);
        auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
          Emit->_SetSmallNZV(Size, Src);
        });
        auto View = Emit->ViewIR();
        auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
        CHECK_FALSE(Jump->FromNZCV);
        CHECK(Jump->Cond == Expected);
        CHECK(View.GetNode(Jump->Cmp1) == Built.Src);
        CHECK(View.GetOp<FEXCore::IR::IROp_InlineConstant>(Jump->Cmp2)->Constant == SignBit);
        CHECK_FALSE(BlockContainsOp(View, Built.EntryBlock, FEXCore::IR::OP_SETSMALLNZV));
      }
    }

    // EQ/NEQ with HasZeroUpperBits folds to 32-bit cbz/cbnz.
    {
      IRBufferGuard Guard(Emit);
      FEXCore::IR::Ref ZExtVal {};
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        ZExtVal = Emit->_And(FEXCore::IR::OpSize::i32Bit, Src, Emit->_InlineConstant(0xFF));
        Emit->_SetSmallNZV(FEXCore::IR::OpSize::i8Bit, ZExtVal);
      });
      auto View = Emit->ViewIR();
      auto* Jump = View.GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode);
      CHECK_FALSE(Jump->FromNZCV);
      CHECK(Jump->Cond == FEXCore::IR::CondClass::EQ);
      CHECK(Jump->CompareSize == FEXCore::IR::OpSize::i32Bit);
      CHECK(View.GetNode(Jump->Cmp1) == ZExtVal);
    }

    // Negative guards: EQ without HasZeroUpperBits, and SLT/SGE/ULE/UGT (V may be non-zero, C untouched).
    {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, FEXCore::IR::CondClass::EQ, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SetSmallNZV(FEXCore::IR::OpSize::i8Bit, Src);
      });
      CHECK(Emit->ViewIR().GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
    }
    for (auto Cond : {FEXCore::IR::CondClass::SLT, FEXCore::IR::CondClass::SGE, FEXCore::IR::CondClass::ULE, FEXCore::IR::CondClass::UGT}) {
      IRBufferGuard Guard(Emit);
      auto Built = RunDFEAndValidate(Emit, Cond, [&](FEXCore::IR::Ref, FEXCore::IR::Ref Src) {
        Emit->_SetSmallNZV(FEXCore::IR::OpSize::i8Bit, Src);
      });
      CHECK(Emit->ViewIR().GetOp<FEXCore::IR::IROp_CondJump>(Built.CondJumpNode)->FromNZCV);
      CHECK(BlockContainsOp(Emit->ViewIR(), Built.EntryBlock, FEXCore::IR::OP_SETSMALLNZV));
    }
  }
}

TEST_CASE_METHOD(FoldBranchTestFixture, "VExtractToGPR - SVE256 upper lanes extract from VTMP1") {
  FEXCore::IR::IREmitter* Emit = Thread->OpDispatcher.get();

  auto CompileExtract = [&](FEXCore::IR::OpSize ElementSize, uint8_t Index) {
    IRBufferGuard Guard(Emit);
    auto IRHeader = Emit->_IRHeader(Emit->Invalid(), kTestEntryRIP, 0, 1, 0, 0);
    auto EntryBlock = Emit->CreateCodeNode(true, 0);
    IRHeader.first->Blocks = Emit->WrapNode(EntryBlock);
    Emit->SetCurrentCodeBlock(EntryBlock);

    auto Vec = Emit->_LoadRegister(0, FEXCore::IR::RegClass::FPR, FEXCore::IR::OpSize::i256Bit);
    auto Extracted = Emit->_VExtractToGPR(FEXCore::IR::OpSize::i256Bit, ElementSize, Vec, Index);
    auto Store = Emit->_StoreRegister(Extracted, FEXCore::IR::OpSize::i64Bit);
    Store.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 0).Raw;
    Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, Emit->_InlineConstant(kTestEntryRIP + 1), FEXCore::IR::BranchHint::None,
                        Emit->Invalid(), Emit->Invalid());

    Thread->PassManager->Run(Emit);
    auto View = Emit->ViewIR();
    FEXCore::Core::DebugData DebugData {};
    auto Compiled = Thread->CPUBackend->EmitJITCode(kTestEntryRIP, 1, true, &View, &DebugData, false);
    return DisassembleSubblock(Compiled, DebugData, 0);
  };

  struct Case {
    FEXCore::IR::OpSize ElementSize;
    uint8_t Index;
    std::string_view ExpectedOp;
    std::string_view ExpectedSuffix;
  };

  const std::array<Case, 6> UpperCases {{
    {FEXCore::IR::OpSize::i8Bit, 19, "umov ", "b[3]"},
    {FEXCore::IR::OpSize::i8Bit, 31, "umov ", "b[15]"},
    {FEXCore::IR::OpSize::i16Bit, 13, "umov ", "h[5]"},
    {FEXCore::IR::OpSize::i32Bit, 6, "mov ", "s[2]"},
    {FEXCore::IR::OpSize::i64Bit, 2, "mov ", "d[0]"},
    {FEXCore::IR::OpSize::i64Bit, 3, "mov ", "d[1]"},
  }};

  const auto CompactDst = fextl::fmt::format("compact z{}.d, p0,", FEXCore::CPU::VTMP1.Idx());

  for (const auto& C : UpperCases) {
    const auto Lines = CompileExtract(C.ElementSize, C.Index);
    const auto ExpectedMove = fextl::fmt::format("v{}.{}", FEXCore::CPU::VTMP1.Idx(), C.ExpectedSuffix);
    CHECK(ContainsDisasmLine(Lines, CompactDst));
    CHECK(std::any_of(Lines.begin(), Lines.end(), [&](const fextl::string& Line) {
      const std::string_view View(Line);
      return View.starts_with(C.ExpectedOp) && View.find(ExpectedMove) != std::string_view::npos;
    }));
  }

  // Control: lower 128-bit lane must extract directly without compact.
  {
    const auto Lines = CompileExtract(FEXCore::IR::OpSize::i64Bit, 1);
    CHECK_FALSE(ContainsDisasmLine(Lines, "compact "));
    CHECK(ContainsDisasmLine(Lines, ".d[1]"));
  }
}
