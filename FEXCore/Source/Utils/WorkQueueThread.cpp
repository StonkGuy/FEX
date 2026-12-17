// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/WorkQueueThread.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/fextl/vector.h>

namespace FEXCore {

WorkQueueThread::WorkQueueThread(FEXCore::Threads::Flags ThreadFlags, const char* ThreadName) {
  Thread = FEXCore::Threads::Thread::Create(ThreadEntry, this, ThreadFlags, ThreadName);
}

WorkQueueThread::~WorkQueueThread() {
  {
    std::unique_lock lk {Mutex};
    Stop = true;
  }
  CV.notify_one();

  if (Thread && Thread->joinable()) {
    Thread->join(nullptr);
  }
}


void WorkQueueThread::QueueWork(fextl::unique_ptr<WorkItem> Work) {
  {
    std::unique_lock lk {Mutex};
    Queue.push_back(std::move(Work));
  }
  CV.notify_one();
}

void WorkQueueThread::ThreadProc() {
  constexpr size_t MAX_BATCH_SIZE = 64;
  fextl::vector<fextl::unique_ptr<WorkItem>> OwnedBatch;
  fextl::vector<WorkItem*> BatchPtrs;
  OwnedBatch.reserve(MAX_BATCH_SIZE);
  BatchPtrs.reserve(MAX_BATCH_SIZE);

  while (true) {
    {
      std::unique_lock lk {Mutex};
      while (!(Stop || !Queue.empty())) {
        CV.wait(lk);
      }
      if (Queue.empty()) {
        // nothing to do? must be stopping
        LOGMAN_THROW_A_FMT(Stop, "WorkQueueThread wakes up empty but no Stop?");
        return;
      }

      auto First = std::move(Queue.front());
      Queue.pop_front();
      if (First->IsBatchable()) {
        OwnedBatch.push_back(std::move(First));
        while (OwnedBatch.size() < MAX_BATCH_SIZE && !Queue.empty() && Queue.front()->IsBatchable()) {
          OwnedBatch.push_back(std::move(Queue.front()));
          Queue.pop_front();
        }
      } else {
        OwnedBatch.push_back(std::move(First));
      }
    }

    if (OwnedBatch.size() == 1) {
      OwnedBatch[0]->Run();
    } else {
      BatchPtrs.clear();
      for (const auto& Item : OwnedBatch) {
        BatchPtrs.push_back(Item.get());
      }
      OwnedBatch[0]->RunBatch(BatchPtrs);
      BatchPtrs.clear();
    }
    OwnedBatch.clear();
  }
}

} // namespace FEXCore
