#pragma once
#include "events/event_recorder.h"
#include <string>
namespace rateguard::runtime {
  void ExportHistory(const events::EventRecorder&,const std::string& absolute_path,std::uint64_t max_bytes);
}
