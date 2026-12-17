// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <iterator>
#include <span>
#include <type_traits>
#include <utility>

namespace FEXCore {
template<typename T, size_t InlineCap>
class SmallInlineVector {
public:
  SmallInlineVector() = default;
  SmallInlineVector(const SmallInlineVector&) = delete;
  SmallInlineVector& operator=(const SmallInlineVector&) = delete;

  SmallInlineVector(SmallInlineVector&& Other) noexcept {
    if (Other.Spilled) {
      Heap = std::move(Other.Heap);
      Spilled = true;
      Count = 0;
      Other.Spilled = false;
      Other.Count = 0;
    } else {
      std::move(Other.Inline.data(), Other.Inline.data() + Other.Count, Inline.data());
      Count = Other.Count;
      Spilled = false;
      Other.Count = 0;
    }
  }

  SmallInlineVector& operator=(SmallInlineVector&& Other) noexcept {
    if (this == &Other) {
      return *this;
    }
    if (Other.Spilled) {
      Heap = std::move(Other.Heap);
      Spilled = true;
      Count = 0;
      Other.Spilled = false;
      Other.Count = 0;
    } else {
      Heap.clear();
      std::move(Other.Inline.data(), Other.Inline.data() + Other.Count, Inline.data());
      Count = Other.Count;
      Spilled = false;
      Other.Count = 0;
    }
    return *this;
  }

  void clear() {
    if (Spilled) {
      Heap.clear();
    } else {
      Count = 0;
    }
  }

  void resize(size_t NewSize) {
    if (Spilled) {
      Heap.resize(NewSize);
      return;
    }
    if (NewSize <= InlineCap) {
      if (NewSize > Count) {
        std::fill(Inline.data() + Count, Inline.data() + NewSize, T {});
      } else if constexpr (!std::is_trivially_destructible_v<T>) {
        std::fill(Inline.data() + NewSize, Inline.data() + Count, T {});
      }
      Count = NewSize;
      return;
    }
    SpillToHeap(NewSize);
    Heap.resize(NewSize);
  }

  void reserve(size_t NewCap) {
    if (NewCap > InlineCap) {
      if (!Spilled) {
        SpillToHeap(NewCap);
      } else {
        Heap.reserve(NewCap);
      }
    }
  }

  void push_back(const T& Val) {
    if (Spilled) {
      Heap.push_back(Val);
      return;
    }
    if (Count < InlineCap) {
      Inline[Count++] = Val;
      return;
    }
    SpillToHeap(InlineCap * 2);
    Heap.push_back(Val);
  }

  template<typename It>
  void assign_range(It Begin, It End) {
    const size_t N = static_cast<size_t>(std::distance(Begin, End));
    if (N <= InlineCap && !Spilled) {
      std::copy(Begin, End, Inline.data());
      Count = N;
      return;
    }
    if (!Spilled) {
      Spilled = true;
      Count = 0;
    }
    Heap.assign(Begin, End);
  }

  bool empty() const {
    return Spilled ? Heap.empty() : Count == 0;
  }

  size_t size() const {
    return Spilled ? Heap.size() : Count;
  }

  T& operator[](size_t Index) {
    return data()[Index];
  }

  const T& operator[](size_t Index) const {
    return data()[Index];
  }

  T* data() {
    return Spilled ? Heap.data() : Inline.data();
  }

  const T* data() const {
    return Spilled ? Heap.data() : Inline.data();
  }

  T* begin() {
    return data();
  }

  const T* begin() const {
    return data();
  }

  T* end() {
    return data() + size();
  }

  const T* end() const {
    return data() + size();
  }

  operator std::span<const T>() const {
    return {data(), size()};
  }

  operator std::span<T>() {
    return {data(), size()};
  }

  std::span<const T> span() const {
    return {data(), size()};
  }

  std::span<T> span() {
    return {data(), size()};
  }

private:
  void SpillToHeap(size_t ReserveCap) {
    Heap.reserve(ReserveCap);
    Heap.insert(Heap.end(), Inline.data(), Inline.data() + Count);
    Spilled = true;
    Count = 0;
  }

  std::array<T, InlineCap> Inline {};
  fextl::vector<T> Heap {};
  size_t Count {0};
  bool Spilled {false};
};
} // namespace FEXCore
