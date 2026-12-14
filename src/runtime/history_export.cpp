#include "runtime/history_export.h"
#include "runtime/runtime_config.h"
#include <fcntl.h>
#include <unistd.h>
#include <stdexcept>
namespace rateguard::runtime {
  void ExportHistory(const events::EventRecorder& recorder,const std::string& path,std::uint64_t max_bytes){
    auto result=recorder.ExportSnapshotV1();
    auto* s=std::get_if<events::EventSnapshotV1>(&result);
    if(!s)throw std::runtime_error("history_snapshot");
    if(path.empty()||path[0]!='/')throw std::runtime_error("history_path");
    int fd=::open(path.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)throw std::runtime_error("history_create");
    std::uint64_t written=0;
    auto emit=[&](const nlohmann::json& j){
      auto line=j.dump()+"\n";
      if(line.size()>max_bytes-written){
        ::close(fd);
        throw std::runtime_error("history_byte_cap");
      }
      written+=line.size();
      std::size_t off=0;
      while(off<line.size()){
        auto n=::write(fd,line.data()+off,line.size()-off);
        if(n<=0){
          ::close(fd);
          throw std::runtime_error("history_write");
        }
        off+=static_cast<std::size_t>(n);
      }
    }
    ;
    emit({
      {
        "type","header"
      }
      ,{
        "schema_version",1
      }
      ,{
        "epoch_id",Hex(s->epoch_id)
      }
      ,{
        "policy_digest",Hex(s->policy_digest)
      }
      ,{
        "complete",s->complete
      }
      ,{
        "planned_bytes",s->planned_bytes
      }
      ,{
        "budget_bytes",s->budget_bytes
      }
      ,{
        "checksum64",s->checksum64
      }
    }
    );
    for(const auto& p:s->producers){
      emit({
        {
          "type","producer"
        }
        ,{
          "owner",static_cast<unsigned>(p.owner)
        }
        ,{
          "index",p.producer_index
        }
        ,{
          "capacity",p.capacity
        }
        ,{
          "reserved_count",p.reserved_count
        }
        ,{
          "published_count",p.published_count
        }
        ,{
          "sealed",p.sealed
        }
        ,{
          "incomplete",p.incomplete
        }
        ,{
          "seal_checksum64",p.seal_checksum64
        }
      }
      );
      for(std::size_t i=0;
      i<p.reserved_count;
      ++i){
        const auto& v=p.slots[i];
        emit({
          {
            "type","event"
          }
          ,{
            "owner",static_cast<unsigned>(p.owner)
          }
          ,{
            "index",p.producer_index
          }
          ,{
            "sequence",v.producer_sequence
          }
          ,{
            "status",static_cast<unsigned>(v.status)
          }
          ,{
            "stage",static_cast<unsigned>(v.event.stage)
          }
          ,{
            "outcome",static_cast<unsigned>(v.event.outcome)
          }
          ,{
            "attempt_id",Hex(v.event.attempt_id)
          }
          ,{
            "timestamp_ns",v.event.timestamp_ns
          }
          ,{
            "cost_units",v.event.cost_units
          }
          ,{
            "checksum64",v.checksum64
          }
        }
        );
      }
    }
    if(::fsync(fd)!=0){
      ::close(fd);
      throw std::runtime_error("history_sync");
    }
    if(::close(fd)!=0)throw std::runtime_error("history_close");
  }
}
