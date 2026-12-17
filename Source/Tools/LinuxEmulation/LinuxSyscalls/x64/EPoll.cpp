// SPDX-License-Identifier: MIT
/*
$info$
meta: LinuxSyscalls|syscalls-x86-64 ~ x86-64 specific syscall implementations
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/SignalTrace.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/Types.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x64/Types.h"

#include <FEXCore/fextl/vector.h>

#include <errno.h>
#include <cstdint>
#include <stddef.h>
#include <sys/epoll.h>
#include <syscall.h>
#include <unistd.h>

struct timespec;
namespace FEXCore::Core {
struct CpuStateFrame;
}

namespace FEX::HLE::x64 {
namespace {
template<typename Fn>
uint64_t EpollWaitImpl(FEX::HLE::epoll_event_x86* events, int maxevents, Fn&& SyscallFn) {
  constexpr int StackCount = 128;
  struct epoll_event StackEvents[StackCount];
  fextl::vector<struct epoll_event> HeapEvents;
  struct epoll_event* Events = StackEvents;
  if (maxevents > StackCount) {
    HeapEvents.resize(maxevents);
    Events = HeapEvents.data();
  }

  uint64_t Result = SyscallFn(Events);

  if (Result != -1 && Result != 0) {
    FaultSafeUserMemAccess::VerifyIsWritable(events, sizeof(FEX::HLE::epoll_event_x86) * Result);
    for (size_t i = 0; i < Result; ++i) {
      events[i] = Events[i];
    }
  }
  SYSCALL_ERRNO();
}
} // namespace

void RegisterEpoll(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL_X64(
    epoll_wait, [](FEXCore::Core::CpuStateFrame* Frame, int epfd, FEX::HLE::epoll_event_x86* events, int maxevents, int timeout) -> uint64_t {
      return EpollWaitImpl(events, maxevents, [&](struct epoll_event* Events) -> uint64_t {
        return ::syscall(SYSCALL_DEF(epoll_pwait), epfd, Events, maxevents, timeout, nullptr, 8);
      });
    });

  REGISTER_SYSCALL_IMPL_X64(epoll_ctl, [](FEXCore::Core::CpuStateFrame* Frame, int epfd, int op, int fd, FEX::HLE::epoll_event_x86* event) -> uint64_t {
    struct epoll_event Event;
    struct epoll_event* EventPtr {};
    if (event) {
      FaultSafeUserMemAccess::VerifyIsReadable(event, sizeof(FEX::HLE::epoll_event_x86));
      Event = *event;
      EventPtr = &Event;
    }
    uint64_t Result = ::syscall(SYSCALL_DEF(epoll_ctl), epfd, op, fd, EventPtr);
    if (SigTrace::Enabled()) {
      SigTrace::Log(::syscall(SYS_gettid), SigTrace::EpollCtl, op, fd, (EventPtr ? EventPtr->events : 0) | (Result << 32));
    }
    if (Result != -1 && event) {
      FaultSafeUserMemAccess::VerifyIsWritable(event, sizeof(FEX::HLE::epoll_event_x86));
      *event = Event;
    }
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL_X64(epoll_pwait,
                            [](FEXCore::Core::CpuStateFrame* Frame, int epfd, FEX::HLE::epoll_event_x86* events, int maxevent, int timeout,
                               const uint64_t* sigmask, size_t sigsetsize) -> uint64_t {
                              return EpollWaitImpl(events, maxevent, [&](struct epoll_event* Events) -> uint64_t {
                                return ::syscall(SYSCALL_DEF(epoll_pwait), epfd, Events, maxevent, timeout, sigmask, sigsetsize);
                              });
                            });

  REGISTER_SYSCALL_IMPL_X64(epoll_pwait2,
                            [](FEXCore::Core::CpuStateFrame* Frame, int epfd, FEX::HLE::epoll_event_x86* events, int maxevent,
                               timespec* timeout, const uint64_t* sigmask, size_t sigsetsize) -> uint64_t {
                              return EpollWaitImpl(events, maxevent, [&](struct epoll_event* Events) -> uint64_t {
                                return ::syscall(SYSCALL_DEF(epoll_pwait2), epfd, Events, maxevent, timeout, sigmask, sigsetsize);
                              });
                            });
}
} // namespace FEX::HLE::x64
