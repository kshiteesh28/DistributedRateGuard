#include "runtime/runtime_config.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <set>
#include <stdexcept>
namespace rateguard::runtime {
  std::string ReadBoundedFile(const std::string& path,std::size_t limit,bool secret) {
    if(path.empty()||path[0]!='/'||path.size()>4096||path.find('\0')!=std::string::npos)throw std::runtime_error("invalid_file_path");
    int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)throw std::runtime_error("file_open_failed");
    struct stat st{
    }
    ;
    if(::fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_size<0||static_cast<std::uint64_t>(st.st_size)>limit||(secret&&((st.st_mode&0077)!=0||st.st_uid!=::geteuid()))){
      ::close(fd);
      throw std::runtime_error("invalid_file_metadata");
    }
    std::string out(static_cast<std::size_t>(st.st_size),'\0');
    std::size_t pos=0;
    while(pos<out.size()){
      auto n=::read(fd,out.data()+pos,out.size()-pos);
      if(n<=0){
        ::close(fd);
        throw std::runtime_error("file_read_failed");
      }
      pos+=static_cast<std::size_t>(n);
    }
    char extra;
    auto n=::read(fd,&extra,1);
    ::close(fd);
    if(n!=0)throw std::runtime_error("file_changed");
    return out;
  }
  std::string Hex(std::span<const std::uint8_t> bytes){
    constexpr char d[]="0123456789abcdef";
    std::string s;
    s.reserve(bytes.size()*2);
    for(auto b:bytes){
      s+=d[b>>4];
      s+=d[b&15];
    }
    return s;
  }
  RuntimeConfig ParseRuntimeConfig(std::string_view input){
    if(input.empty()||input.size()>1024*1024)throw std::runtime_error("config_size");
    std::vector<std::set<std::string>> keys;
    bool bad=false;
    auto callback=[&](int depth,nlohmann::json::parse_event_t event,nlohmann::json& value){
      if(depth>16){
        bad=true;
        return false;
      }
      if(event==nlohmann::json::parse_event_t::object_start)keys.emplace_back();
      if(event==nlohmann::json::parse_event_t::key&&!keys.back().insert(value.get<std::string>()).second)bad=true;
      if(event==nlohmann::json::parse_event_t::object_end)keys.pop_back();
      return true;
    }
    ;
    auto j=nlohmann::json::parse(input,callback,false);
    if(bad||j.is_discarded()||!j.is_object())throw std::runtime_error("config_json");
    const std::set<std::string> expected={
      "schema_version","role","participant_id","policy_file","root_certificate_file","leaf_certificate_files","local_certificate_file","private_key_file","local_uri","listen_address","upstream_address","upstream_uri","replica_slot","replica_incarnation","manifest_file","journal_file","control_socket","history_file","supervisor_uid","supervisor_pid","supervisor_start_ticks","observer_pidns_device","observer_pidns_inode","routes","event_capacity","artifact_byte_limit","max_journal_bytes","workload_trace_file","observation_file"
    }
    ;
    if(j.size()!=expected.size())throw std::runtime_error("config_keys");
    for(auto it=j.begin();
    it!=j.end();
    ++it)if(!expected.contains(it.key()))throw std::runtime_error("config_keys");
    auto str=[&](const char* key,std::size_t max=4096){
      if(!j.at(key).is_string())throw std::runtime_error("config_type");
      auto s=j.at(key).get<std::string>();
      if(s.size()>max||s.find('\0')!=std::string::npos)throw std::runtime_error("config_string");
      return s;
    }
    ;
    auto num=[&](const char* key,std::uint64_t max=UINT64_MAX){
      if(!j.at(key).is_number_unsigned())throw std::runtime_error("config_number");
      auto n=j.at(key).get<std::uint64_t>();
      if(n>max)throw std::runtime_error("config_number");
      return n;
    }
    ;
    if(num("schema_version")!=1)throw std::runtime_error("config_version");
    RuntimeConfig c;
    c.role=str("role",16);
    if(c.role!="authority"&&c.role!="replica"&&c.role!="adapter"&&c.role!="witness")throw std::runtime_error("config_role");
    c.participant_id=str("participant_id",64);
    if(c.participant_id.empty())throw std::runtime_error("config_participant");
    c.policy_file=str("policy_file");
    c.root_certificate_file=str("root_certificate_file");
    c.local_certificate_file=str("local_certificate_file");
    c.private_key_file=str("private_key_file");
    c.local_uri=str("local_uri",256);
    c.listen_address=str("listen_address",256);
    c.upstream_address=str("upstream_address",256);
    c.upstream_uri=str("upstream_uri",256);
    c.replica_slot=static_cast<std::uint32_t>(num("replica_slot",UINT32_MAX));
    c.replica_incarnation=Unhex<16>(str("replica_incarnation",32));
    c.manifest_file=str("manifest_file");
    c.journal_file=str("journal_file");
    c.control_socket=str("control_socket",100);
    c.history_file=str("history_file");
    c.supervisor_uid=static_cast<std::uint32_t>(num("supervisor_uid",UINT32_MAX));
    c.supervisor_pid=num("supervisor_pid");
    c.supervisor_start_ticks=num("supervisor_start_ticks");
    c.observer_pidns={
      num("observer_pidns_device"),num("observer_pidns_inode")
    }
    ;
    c.event_capacity=num("event_capacity",4000000);
    c.artifact_byte_limit=num("artifact_byte_limit",(1ULL<<30)-1);
    c.max_journal_bytes=num("max_journal_bytes",(1ULL<<30)-1);
    c.workload_trace_file=str("workload_trace_file");
    c.observation_file=str("observation_file");
    if(c.artifact_byte_limit<1024||c.max_journal_bytes<178||c.max_journal_bytes>c.artifact_byte_limit)throw std::runtime_error("config_artifact_budget");
    if(!c.supervisor_pid||!c.supervisor_start_ticks||!c.observer_pidns.inode||!c.event_capacity||c.control_socket.empty()||c.control_socket[0]!='/')throw std::runtime_error("config_binding");
    if(!j.at("leaf_certificate_files").is_array()||j.at("leaf_certificate_files").empty()||j.at("leaf_certificate_files").size()>10000)throw std::runtime_error("config_leaves");
    for(auto& v:j.at("leaf_certificate_files")){
      if(!v.is_string()||v.get_ref<const std::string&>().size()>4096)throw std::runtime_error("config_leaf");
      c.leaf_certificate_files.push_back(v.get<std::string>());
    }
    if(!j.at("routes").is_array()||j.at("routes").size()>100000)throw std::runtime_error("config_routes");
    for(auto& r:j.at("routes")){
      if(!r.is_object()||r.size()!=3||!r.contains("opaque_context")||!r.contains("tenant_id")||!r.contains("operation_id"))throw std::runtime_error("config_route");
      adapter::SyntheticRoute route{
        r.at("opaque_context").get<std::string>(),r.at("tenant_id").get<std::string>(),r.at("operation_id").get<std::string>()
      }
      ;
      if(route.opaque_context.size()>128||route.tenant_id.size()>128||route.operation_id.size()>128)throw std::runtime_error("config_route");
      c.routes.push_back(std::move(route));
    }
    return c;
  }
  RuntimeConfig LoadRuntimeConfig(const std::string& path){
    return ParseRuntimeConfig(ReadBoundedFile(path,1024*1024,true));
  }
  supervisor::ManifestV1 ReadManifest(const std::string& path){
    auto result=supervisor::DecodeManifestV1(ReadBoundedFile(path,supervisor::kMaxManifestBytes));
    auto* p=std::get_if<supervisor::ManifestV1>(&result);
    if(!p)throw std::runtime_error("manifest_invalid");
    return *p;
  }
}
