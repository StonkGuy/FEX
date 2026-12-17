// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/fextl/fmt.h>

#include <fcntl.h>
#include <linux/limits.h>
#include <unistd.h>

namespace FEX {

[[nodiscard]]
inline int get_fdpath(int fd, char* SymlinkPath) {
  char Path[32];
  auto Res = ::fmt::format_to_n(Path, sizeof(Path) - 1, "/proc/self/fd/{}", fd);
  *Res.out = '\0';
  return readlinkat(AT_FDCWD, Path, SymlinkPath, PATH_MAX);
}

} // namespace FEX
