// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/JIT/DebugData.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include <aarch64/disasm-aarch64.h>
#include <aarch64/instructions-aarch64.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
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

fextl::vector<fextl::string> DisassembleBody(const FEXCore::CPU::CPUBackend::CompiledCode& Code,
                                             const FEXCore::Core::DebugData& Debug) {
  REQUIRE(Code.BlockBegin != nullptr);
  REQUIRE(!Debug.Subblocks.empty());
  const auto& Sub = Debug.Subblocks[0];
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
    std::string_view Line(Disasm.GetOutput());
    if (Line.starts_with("udf #0x420f")) {
      break;
    }
    Lines.emplace_back(Line);
  }
  return Lines;
}

bool ContainsDisasmLine(const fextl::vector<fextl::string>& Lines, std::string_view Substr) {
  return std::any_of(Lines.begin(), Lines.end(), [&](const fextl::string& Line) {
    return std::string_view(Line).find(Substr) != std::string_view::npos;
  });
}

bool BlockContainsOp(FEXCore::IR::IRListView View, FEXCore::IR::Ref Block, FEXCore::IR::IROps Op) {
  for (auto [_, Header] : View.GetCode(Block)) {
    if (Header->Op == Op) {
      return true;
    }
  }
  return false;
}

struct CodegenTestFixture {
  explicit CodegenTestFixture(bool EnableSVE256) {
    FEXCore::Config::Initialize();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_MAXINST, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_SMCCHECKS, "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_TSOENABLED, "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_VECTORTSOENABLED, "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_MEMCPYSETTSOENABLED, "0");

    FEXCore::HostFeatures Features {};
    Features.DCacheLineLog2 = 4;
    Features.IsInstCountCI = 1;
    Features.ProcessFeatures.Is64BitMode = 1;
    Features.ProcessFeatures.SupportsAVX = EnableSVE256 ? 1 : 0;
    Features.ProcessFeatures.SupportsSVE128 = EnableSVE256 ? 1 : 0;
    Features.ProcessFeatures.SupportsSVE256 = EnableSVE256 ? 1 : 0;
    Features.SupportsFlagM = 1;
    Features.SupportsFlagM2 = 1;

    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegator);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());

    Thread = CTX->CreateThread(nullptr);
    REQUIRE(Thread != nullptr);
    SetupThreadCS(Thread, GDT);

    constexpr std::array<uint8_t, 1> Nop {0x90};
    HeaderSize = CompileX86SingleInstRaw(Nop).size();
  }

  ~CodegenTestFixture() {
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  fextl::vector<fextl::string> CompileX86SingleInstRaw(std::span<const uint8_t> InstBytes) {
    std::array<uint8_t, 32> CodeBuf {};
    CodeBuf.fill(0x90);
    REQUIRE(InstBytes.size() <= CodeBuf.size());
    std::memcpy(CodeBuf.data(), InstBytes.data(), InstBytes.size());

    const uint64_t GuestRIP = reinterpret_cast<uint64_t>(CodeBuf.data());
    auto* CTXImpl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
    Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, 1);
    auto Compiled = CTXImpl->CompileCode(Thread, GuestRIP, 1);
    REQUIRE(Compiled.DebugData != nullptr);
    return DisassembleBody(Compiled.CompiledCode, *Compiled.DebugData);
  }

  fextl::vector<fextl::string> CompileX86SingleInst(std::span<const uint8_t> InstBytes) {
    auto Lines = CompileX86SingleInstRaw(InstBytes);
    REQUIRE(Lines.size() >= HeaderSize);
    Lines.erase(Lines.begin(), Lines.begin() + HeaderSize);
    return Lines;
  }

  FEXCore::SignalDelegator SignalDelegator {};
  TestSyscallHandler SyscallHandler {};
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Core::InternalThreadState* Thread {};
  FEXCore::Core::CPUState::gdt_segment GDT[32] {};
  size_t HeaderSize {};
};

constexpr uint64_t kTestEntryRIP = 0x10000ULL;
} // namespace

TEST_CASE("KillMove - Safe 32-bit GPR ops eliminate Bfe moves") {
  CodegenTestFixture Fixture(false);
  FEXCore::IR::IREmitter* Emit = Fixture.Thread->OpDispatcher.get();

  auto RunKillMoveCase = [&](auto&& BuildOp, bool IsBinary, bool ConsumesFlags) {
    IRBufferGuard Guard(Emit);
    auto IRHeader = Emit->_IRHeader(Emit->Invalid(), kTestEntryRIP, 0, 1, 0, 0);
    auto EntryBlock = Emit->CreateCodeNode(true, 0);
    IRHeader.first->Blocks = Emit->WrapNode(EntryBlock);
    Emit->SetCurrentCodeBlock(EntryBlock);

    auto Src1 = Emit->_LoadRegister(1, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
    auto Src2 = IsBinary ? Emit->_LoadRegister(2, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit) : Emit->Invalid();
    auto Mov = Emit->_Bfe(FEXCore::IR::OpSize::i64Bit, 32, 0, Src1);
    auto StoreMov = Emit->_StoreRegister(Mov, FEXCore::IR::OpSize::i64Bit);
    StoreMov.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 0).Raw;

    auto Val1 = Emit->_LoadRegister(0, FEXCore::IR::RegClass::GPR, FEXCore::IR::OpSize::i64Bit);
    auto Res = BuildOp(Val1, Src2);
    auto StoreRes = Emit->_StoreRegister(Res, FEXCore::IR::OpSize::i64Bit);
    StoreRes.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 0).Raw;

    if (ConsumesFlags) {
      auto FlagSel = Emit->_NZCVSelect01(FEXCore::IR::CondClass::EQ);
      auto StoreFlags = Emit->_StoreRegister(FlagSel, FEXCore::IR::OpSize::i64Bit);
      StoreFlags.Node->Reg = FEXCore::IR::PhysicalRegister(FEXCore::IR::RegClass::GPRFixed, 3).Raw;
    }

    Emit->_ExitFunction(FEXCore::IR::OpSize::i64Bit, Emit->_InlineConstant(kTestEntryRIP + 1), FEXCore::IR::BranchHint::None,
                        Emit->Invalid(), Emit->Invalid());

    Fixture.Thread->PassManager->Run(Emit);
    auto View = Emit->ViewIR();
    const bool HasBfe = BlockContainsOp(View, EntryBlock, FEXCore::IR::OP_BFE);

    FEXCore::Core::DebugData DebugData {};
    auto Compiled = Fixture.Thread->CPUBackend->EmitJITCode(kTestEntryRIP, 1, true, &View, &DebugData, false);
    return std::pair {HasBfe, DisassembleBody(Compiled, DebugData)};
  };

  struct Case {
    std::string_view Name;
    std::string_view ExpectedAsm;
    bool IsBinary;
    bool ConsumesFlags;
    FEXCore::IR::Ref (*Build)(FEXCore::IR::IREmitter*, FEXCore::IR::Ref, FEXCore::IR::Ref);
  };

  const std::array<Case, 23> SafeCases {{
    {"OP_ADD", "add w", true, false, [](auto* E, auto A, auto B) { return E->_Add(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_ADDWITHFLAGS", "adds w", true, true, [](auto* E, auto A, auto B) { return E->_AddWithFlags(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_SUB", "sub w", true, false, [](auto* E, auto A, auto B) { return E->_Sub(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_SUBWITHFLAGS", "subs w", true, true, [](auto* E, auto A, auto B) { return E->_SubWithFlags(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_AND (i64 -> i32)", "and w", true, false, [](auto* E, auto A, auto B) { return E->_And(FEXCore::IR::OpSize::i64Bit, A, B).Node; }},
    {"OP_ANDWITHFLAGS", "ands w", true, true, [](auto* E, auto A, auto B) { return E->_AndWithFlags(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_ANDN", "bic w", true, false, [](auto* E, auto A, auto B) { return E->_Andn(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_OR", "orr w", true, false, [](auto* E, auto A, auto B) { return E->_Or(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_XOR", "eor w", true, false, [](auto* E, auto A, auto B) { return E->_Xor(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_LSHL", "lsl w", true, false, [](auto* E, auto A, auto B) { return E->_Lshl(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_LSHR", "lsr w", true, false, [](auto* E, auto A, auto B) { return E->_Lshr(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_ASHR", "asr w", true, false, [](auto* E, auto A, auto B) { return E->_Ashr(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_ROR", "ror w", true, false, [](auto* E, auto A, auto B) { return E->_Ror(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_MUL", "mul w", true, false, [](auto* E, auto A, auto B) { return E->_Mul(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_UMUL", "mul w", true, false, [](auto* E, auto A, auto B) { return E->_UMul(FEXCore::IR::OpSize::i32Bit, A, B).Node; }},
    {"OP_NEG", "neg w", false, false, [](auto* E, auto A, auto) { return E->_Neg(FEXCore::IR::OpSize::i32Bit, A).Node; }},
    {"OP_NOT", "mvn w", false, false, [](auto* E, auto A, auto) { return E->_Not(FEXCore::IR::OpSize::i32Bit, A).Node; }},
    {"OP_ADDSHIFT", "add w", true, false,
     [](auto* E, auto A, auto B) { return E->_AddShift(FEXCore::IR::OpSize::i32Bit, A, B, FEXCore::IR::ShiftType::LSL, 2).Node; }},
    {"OP_SUBSHIFT", "sub w", true, false,
     [](auto* E, auto A, auto B) { return E->_SubShift(FEXCore::IR::OpSize::i32Bit, A, B, FEXCore::IR::ShiftType::LSL, 2).Node; }},
    {"OP_ANDSHIFT", "and w", true, false,
     [](auto* E, auto A, auto B) { return E->_AndShift(FEXCore::IR::OpSize::i32Bit, A, B, FEXCore::IR::ShiftType::LSL, 2).Node; }},
    {"OP_XORSHIFT", "eor w", true, false,
     [](auto* E, auto A, auto B) { return E->_XorShift(FEXCore::IR::OpSize::i32Bit, A, B, FEXCore::IR::ShiftType::LSL, 2).Node; }},
    {"OP_ORLSHL", "orr w", true, false, [](auto* E, auto A, auto B) { return E->_Orlshl(FEXCore::IR::OpSize::i32Bit, A, B, 2).Node; }},
    {"OP_ORLSHR", "orr w", true, false, [](auto* E, auto A, auto B) { return E->_Orlshr(FEXCore::IR::OpSize::i32Bit, A, B, 2).Node; }},
  }};

  for (const auto& C : SafeCases) {
    INFO("Case: " << C.Name);
    auto [HasBfe, Lines] = RunKillMoveCase([&](auto A, auto B) { return C.Build(Emit, A, B); }, C.IsBinary, C.ConsumesFlags);
    CHECK_FALSE(HasBfe);
    CHECK_FALSE(ContainsDisasmLine(Lines, "mov w"));
    CHECK(ContainsDisasmLine(Lines, C.ExpectedAsm));
  }

  // Negative guard: 64-bit OP_ADD depends on upper 32 bits being zeroed and must keep OP_BFE.
  {
    auto [HasBfe, Lines] = RunKillMoveCase(
      [&](auto A, auto B) { return Emit->_Add(FEXCore::IR::OpSize::i64Bit, A, B).Node; }, true, false);
    CHECK(HasBfe);
    CHECK(ContainsDisasmLine(Lines, "mov w"));
    CHECK(ContainsDisasmLine(Lines, "add x"));
  }
}

TEST_CASE("SHUFOpImpl - Same-source shuffles and SVE256 128-bit identity truncation") {
  // shufps xmm0, xmm0, 0x1b (reverse 4x32)
  constexpr std::array<uint8_t, 4> ShufpsRev {0x0F, 0xC6, 0xC0, 0x1B};
  // shufps xmm0, xmm0, 0xe4 (identity)
  constexpr std::array<uint8_t, 4> ShufpsId {0x0F, 0xC6, 0xC0, 0xE4};
  // vshufps xmm0, xmm1, xmm1, 0xe4
  constexpr std::array<uint8_t, 5> VShufpsDiffId {0xC5, 0xF0, 0xC6, 0xC1, 0xE4};
  // vshufps xmm0, xmm0, xmm0, 0xe4
  constexpr std::array<uint8_t, 5> VShufpsSameId {0xC5, 0xF8, 0xC6, 0xC0, 0xE4};
  // vshufpd xmm0, xmm1, xmm1, 0b10
  constexpr std::array<uint8_t, 5> VShufpdDiffId {0xC5, 0xF1, 0xC6, 0xC1, 0x02};
  // vpermilps xmm0, xmm1, 0xe4
  constexpr std::array<uint8_t, 6> VPermilpsId {0xC4, 0xE3, 0x79, 0x04, 0xC1, 0xE4};
  // vpermilpd xmm0, xmm1, 0b10
  constexpr std::array<uint8_t, 6> VPermilpdId {0xC4, 0xE3, 0x79, 0x05, 0xC1, 0x02};
  // vpermilpd ymm0, ymm1, 0b1010
  constexpr std::array<uint8_t, 6> VPermilpd256Id {0xC4, 0xE3, 0x7D, 0x05, 0xC1, 0x0A};

  SECTION("AdvSIMD (no SVE256)") {
    CodegenTestFixture Fixture(false);
    {
      const auto Lines = Fixture.CompileX86SingleInst(ShufpsRev);
      CHECK(Lines.size() == 2);
      CHECK(ContainsDisasmLine(Lines, "rev64 v"));
      CHECK(ContainsDisasmLine(Lines, "ext v"));
      CHECK_FALSE(ContainsDisasmLine(Lines, "tbl "));
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(ShufpsId);
      CHECK(Lines.empty());
    }
  }

  SECTION("SVE256") {
    CodegenTestFixture Fixture(true);
    {
      const auto Lines = Fixture.CompileX86SingleInst(ShufpsRev);
      CHECK(ContainsDisasmLine(Lines, "rev64 "));
      CHECK(ContainsDisasmLine(Lines, "ext "));
      CHECK_FALSE(ContainsDisasmLine(Lines, "tbl "));
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VShufpsDiffId);
      REQUIRE(Lines.size() == 1);
      CHECK(Lines[0] == "mov v16.16b, v17.16b");
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VShufpsSameId);
      REQUIRE(Lines.size() == 1);
      CHECK(Lines[0] == "mov v16.16b, v16.16b");
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VShufpdDiffId);
      REQUIRE(Lines.size() == 1);
      CHECK(Lines[0] == "mov v16.16b, v17.16b");
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VPermilpsId);
      REQUIRE(Lines.size() == 1);
      CHECK(Lines[0] == "mov v16.16b, v17.16b");
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VPermilpdId);
      REQUIRE(Lines.size() == 1);
      CHECK(Lines[0] == "mov v16.16b, v17.16b");
    }
    {
      const auto Lines = Fixture.CompileX86SingleInst(VPermilpd256Id);
      CHECK_FALSE(ContainsDisasmLine(Lines, "mov v"));
      CHECK(ContainsDisasmLine(Lines, "mov z16.b, p0/m, z"));
    }
  }
}
