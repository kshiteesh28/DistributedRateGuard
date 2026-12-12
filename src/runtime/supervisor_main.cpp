#include "runtime/participant_readiness.h"
#include "runtime/runtime_config.h"
#include "platform/clock_linux.h"
#include "platform/file_io.h"
#include "platform/linux_proc_stat_parser.h"
#include "supervisor/epoch_supervisor.h"
#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/host_boot_anchor.h"
#include <nlohmann/json.hpp>
#include <charconv>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace rateguard;
using namespace rateguard::supervisor;
using Json=nlohmann::json;
volatile std::sig_atomic_t stopped=0;
void Signal(int){stopped=1;}
void Need(bool ok,const char* label){if(!ok)throw std::runtime_error(label);}
std::uint64_t U64(const std::string&s){std::uint64_t n{};const auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),n);Need(e==std::errc{}&&p==s.data()+s.size()&&!s.empty()&&(s.size()==1||s[0]!='0'),"invalid_decimal");return n;}
std::int64_t I64(const std::string&s){std::int64_t n{};const auto[p,e]=std::from_chars(s.data(),s.data()+s.size(),n);Need(e==std::errc{}&&p==s.data()+s.size()&&std::to_string(n)==s,"invalid_signed_decimal");return n;}
void Keys(const Json&j,std::initializer_list<const char*> keys){Need(j.is_object()&&j.size()==keys.size(),"plan_keys");for(const auto*k:keys)Need(j.contains(k),"plan_key_missing");}
std::string Text(const Json&j,const char*k){Need(j.at(k).is_string(),"plan_string");return j.at(k).get<std::string>();}
Json ReadJson(const std::string&path){const auto text=runtime::ReadBoundedFile(path,kMaxLaunchJournalBytes,true);bool bad=false;std::vector<std::set<std::string>> keys;
 auto cb=[&](int d,Json::parse_event_t e,Json&v){if(d>16)bad=true;if(e==Json::parse_event_t::object_start)keys.emplace_back();if(e==Json::parse_event_t::key&&!keys.back().insert(v.get<std::string>()).second)bad=true;if(e==Json::parse_event_t::object_end&&!keys.empty())keys.pop_back();return !bad;};
 auto j=Json::parse(text,cb,false);Need(!bad&&!j.is_discarded(),"invalid_plan_json");return j;}
ParticipantRole Role(const std::string&s){if(s=="authority")return ParticipantRole::Authority;if(s=="replica")return ParticipantRole::Replica;if(s=="adapter")return ParticipantRole::Adapter;if(s=="witness")return ParticipantRole::Witness;throw std::runtime_error("invalid_role");}
platform::ClockIdentity ParseClock(const Json&j){Keys(j,{"boot_uuid","namespace_device","namespace_inode","monotonic_offset_seconds","monotonic_offset_nanoseconds","boottime_offset_seconds","boottime_offset_nanoseconds","clock_id"});
 platform::ClockIdentity c{};c.boot_uuid=runtime::Unhex<16>(Text(j,"boot_uuid"));c.namespace_device=U64(Text(j,"namespace_device"));c.namespace_inode=U64(Text(j,"namespace_inode"));
 c.monotonic_offset_seconds=I64(Text(j,"monotonic_offset_seconds"));const auto mn=U64(Text(j,"monotonic_offset_nanoseconds"));const auto bn=U64(Text(j,"boottime_offset_nanoseconds"));Need(mn<1000000000&&bn<1000000000,"invalid_clock_offsets");
 c.monotonic_offset_nanoseconds=static_cast<std::uint32_t>(mn);c.boottime_offset_seconds=I64(Text(j,"boottime_offset_seconds"));c.boottime_offset_nanoseconds=static_cast<std::uint32_t>(bn);Need(Text(j,"clock_id")=="1","invalid_clock_id");c.clock_id=1;return c;}
struct ParsedPlan{LaunchPlan plan;OperationId operation;};
ParsedPlan ParsePlan(const std::string&path){const auto j=ReadJson(path);Keys(j,{"schema_version","domain_id","epoch_id","authority_incarnation","policy_digest","clock_identity","operation_id","containers"});Need(j["schema_version"]==1,"plan_schema");ParsedPlan out;auto&p=out.plan;
 p.epoch.domain_id=runtime::Unhex<16>(Text(j,"domain_id"));p.epoch.epoch_id=runtime::Unhex<16>(Text(j,"epoch_id"));p.epoch.authority_incarnation=runtime::Unhex<16>(Text(j,"authority_incarnation"));p.epoch.policy_digest=runtime::Unhex<32>(Text(j,"policy_digest"));p.epoch.expected_clock_identity=ParseClock(j.at("clock_identity"));out.operation=runtime::Unhex<16>(Text(j,"operation_id"));
 Need(j["containers"].is_array()&&j["containers"].size()<=kMaxParticipants,"plan_roster_bound");
 for(const auto&s:j["containers"]){Keys(s,{"role","slot_id","participant_id","incarnation","create_operation_id","image","read_only_mounts","control_directory","history_directory"});ContainerLaunchSpec q;q.participant.role=Role(Text(s,"role"));const auto slot=U64(Text(s,"slot_id"));Need(slot<=UINT32_MAX,"slot_bound");q.participant.slot_id=static_cast<std::uint32_t>(slot);q.participant.participant_id=Text(s,"participant_id");q.participant.incarnation=runtime::Unhex<16>(Text(s,"incarnation"));q.create_operation_id=runtime::Unhex<16>(Text(s,"create_operation_id"));q.image=Text(s,"image");q.control_directory=Text(s,"control_directory");q.history_directory=Text(s,"history_directory");
  Need(s["read_only_mounts"].is_array()&&s["read_only_mounts"].size()<=14,"mount_bound");for(const auto&m:s["read_only_mounts"]){Keys(m,{"source","destination"});q.read_only_mounts.push_back({Text(m,"source"),Text(m,"destination")});}p.containers.push_back(std::move(q));}
 return out;}
void PrivateDirectory(const std::string&path){if(mkdir(path.c_str(),0700)!=0)Need(errno==EEXIST,"create_private_directory");struct stat s{};Need(lstat(path.c_str(),&s)==0&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&(s.st_mode&07777)==0700,"unsafe_private_directory");}
void ReplaceConfig(const std::string&path,const Json&j){const auto bytes=j.dump();Need(bytes.size()<=1024*1024,"runtime_config_bound");const auto temp=path+".supervisor-tmp";platform::file::UniqueFd fd(open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));Need(fd.get()>=0,"runtime_config_temp");Need(platform::file::WriteAll(fd.get(),bytes.data(),bytes.size())&&platform::file::Sync(fd.get()),"runtime_config_sync");Need(rename(temp.c_str(),path.c_str())==0,"runtime_config_replace");auto parent=std::filesystem::path(path).parent_path();platform::file::UniqueFd dir(open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));Need(dir.get()>=0&&platform::file::Sync(dir.get()),"runtime_config_directory_sync");}
std::uint64_t SelfStart(){std::ifstream f("/proc/self/stat");const std::string s((std::istreambuf_iterator<char>(f)),{});Need(s.size()<=platform::detail::kLinuxProcStatMaxBytes,"self_stat_bound");auto p=platform::detail::ParseLinuxProcStat(s);Need(std::holds_alternative<platform::detail::ParsedProcStat>(p),"self_stat_invalid");return std::get<platform::detail::ParsedProcStat>(p).start_ticks;}
void Configure(LaunchPlan&plan,const std::string&root,const std::string&trace,std::uint64_t start,const platform::LinuxPidNamespaceIdentity& ns){
 const auto epoch=std::get<std::string>(epoch_layout_v1::FormatEpochDirectoryName(plan.epoch.epoch_id));
 for(auto&s:plan.containers){PrivateDirectory(s.control_directory);PrivateDirectory(s.history_directory);
  auto config=std::find_if(s.read_only_mounts.begin(),s.read_only_mounts.end(),[](const auto&m){return m.destination=="/run/rateguard/runtime.json";});Need(config!=s.read_only_mounts.end(),"runtime_config_mount_missing");
  const auto config_path=config->source;
  auto j=ReadJson(config_path);j["supervisor_uid"]=static_cast<std::uint32_t>(geteuid());j["supervisor_pid"]=static_cast<std::uint64_t>(getpid());j["supervisor_start_ticks"]=start;
  j["observer_pidns_device"]=ns.device;j["observer_pidns_inode"]=ns.inode;j["manifest_file"]=root+"/"+epoch+"/manifest-store/manifest.json";
  j["journal_file"]=root+"/"+epoch+"/witness-journal.v1";j["control_socket"]="/run/rateguard/control/"+s.participant.participant_id+".sock";
  if(!trace.empty()&&s.participant.role==ParticipantRole::Adapter){j["workload_trace_file"]="/run/rateguard/workload.jsonl";s.read_only_mounts.push_back({trace,"/run/rateguard/workload.jsonl"});}
  ReplaceConfig(config_path,j);
  if(std::none_of(s.read_only_mounts.begin(),s.read_only_mounts.end(),[&](const auto&m){return m.destination==root;}))s.read_only_mounts.push_back({root,root});
 }
}
}
int main(int argc,char**argv){
 using namespace rateguard;using namespace rateguard::supervisor;
 try{
  std::map<std::string,std::string> options;bool recover=false,run=false;
  for(int i=1;i<argc;++i){const std::string key=argv[i];if(key=="--recover"){Need(!recover,"duplicate_option");recover=true;}else if(key=="--run-adapters"){Need(!run,"duplicate_option");run=true;}else{Need(i+1<argc,"option_value");Need(options.emplace(key,argv[++i]).second,"duplicate_option");}}
  const std::set<std::string> allowed{"--launch-plan","--successor","--runtime-root","--domain","--engine-api","--docker-socket","--observer-pidns-device","--observer-pidns-inode","--trace","--timeout-seconds"};
  for(const auto&[k,v]:options){(void)v;Need(allowed.contains(k),"unknown_option");}
  Need(geteuid()!=0,"nonroot_supervisor_required");const auto root=options.at("--runtime-root");Need(!root.empty()&&root.front()=='/',"absolute_runtime_root");
  const auto planpath=options.contains("--successor")?options.at("--successor"):options.contains("--launch-plan")?options.at("--launch-plan"):"";
  Need(recover||!planpath.empty(),"launch_plan_required");Need(!options.contains("--successor")||recover,"successor_requires_recovery");
  std::optional<ParsedPlan> parsed;if(!planpath.empty())parsed=ParsePlan(planpath);
  const auto domain=options.contains("--domain")?runtime::Unhex<16>(options.at("--domain")):parsed->plan.epoch.domain_id;
  Need(!parsed||parsed->plan.epoch.domain_id==domain,"domain_mismatch");
  // Recovery requires a trusted plan with the current clock identity. Historical
  // epoch identities come from retained durable inventory, never from this plan.
  Need(parsed.has_value(),"trusted_current_clock_plan_required");
  auto clock_result=platform::CreateLinuxClock(parsed->plan.epoch.expected_clock_identity);Need(std::holds_alternative<std::unique_ptr<platform::LinuxMonotonicClock>>(clock_result),"clock_qualification_failed");auto clock=std::move(std::get<std::unique_ptr<platform::LinuxMonotonicClock>>(clock_result));
  platform::LinuxProcessProbeConfig pc;pc.expected_observer_pid_namespace={U64(options.at("--observer-pidns-device")),U64(options.at("--observer-pidns-inode"))};
  auto probe_result=platform::CreateLinuxRecordedProcessProbe(pc,*clock);Need(std::holds_alternative<std::unique_ptr<platform::IRecordedProcessProbe>>(probe_result),"process_probe_failed");auto probe=std::move(std::get<std::unique_ptr<platform::IRecordedProcessProbe>>(probe_result));
  auto owned=recover?RuntimeOwner::OpenExisting(root,domain):RuntimeOwner::CreateNew(root,domain);Need(std::holds_alternative<std::unique_ptr<RuntimeOwner>>(owned),"runtime_owner_failed");auto owner=std::move(std::get<std::unique_ptr<RuntimeOwner>>(owned));
  std::optional<InitialEpochClaim> claim;if(!recover){auto c=owner->ClaimInitialEpoch(parsed->plan.epoch.epoch_id);Need(std::holds_alternative<InitialEpochClaim>(c),"initial_claim_failed");claim.emplace(std::move(std::get<InitialEpochClaim>(c)));}
  auto opened=recover?LaunchJournal::OpenExisting(*owner):LaunchJournal::CreateNew(*owner);Need(std::holds_alternative<std::unique_ptr<LaunchJournal>>(opened),"launch_journal_failed");auto journal=std::move(std::get<std::unique_ptr<LaunchJournal>>(opened));
  DockerProcessControllerConfig dc{options.at("--docker-socket"),options.at("--engine-api"),pc};auto controller_result=CreateLinuxDockerProcessController(dc,*clock);Need(std::holds_alternative<std::unique_ptr<IRecoveryProcessController>>(controller_result),"docker_qualification_failed");auto controller=std::move(std::get<std::unique_ptr<IRecoveryProcessController>>(controller_result));
  auto transport_result=CreateUnixHttpTransport({dc.unix_socket_path,0,0},*clock);Need(std::holds_alternative<std::unique_ptr<IUnixHttpTransport>>(transport_result),"docker_transport_failed");auto identity_result=CreateLinuxLaunchIdentityReader(pc,*clock);Need(std::holds_alternative<std::unique_ptr<ILaunchIdentityReader>>(identity_result),"launch_identity_failed");
  std::atomic_bool cancel{false};
  auto& pinned_transport=*std::get<std::unique_ptr<IUnixHttpTransport>>(transport_result);
  ContainerLauncher launcher(*journal,dc.engine_api_version,*clock,std::move(std::get<std::unique_ptr<IUnixHttpTransport>>(transport_result)),std::move(std::get<std::unique_ptr<ILaunchIdentityReader>>(identity_result)),*controller,cancel);
  auto anchor_deadline=clock->Now();Need(std::holds_alternative<platform::MonoNanos>(anchor_deadline),"host_anchor_clock");
  const auto deadline_value=std::get<platform::MonoNanos>(anchor_deadline).value;
  Need(deadline_value<=UINT64_MAX-5000000000ULL,"host_anchor_deadline_overflow");
  const platform::MonoNanos host_deadline{deadline_value+5000000000ULL};
  std::unique_ptr<HostBootAnchor> host_anchor;
  if(!recover){
   auto anchored=HostBootAnchor::CreateNew(*owner,*clock,pinned_transport,host_deadline,cancel);
   Need(std::holds_alternative<std::unique_ptr<HostBootAnchor>>(anchored),"host_anchor_create_failed");
   host_anchor=std::move(std::get<std::unique_ptr<HostBootAnchor>>(anchored));
  }else{
   struct stat anchor_stat{};
   if(lstat((root+"/"+kHostBootAnchorFile).c_str(),&anchor_stat)==0){
    auto anchored=HostBootAnchor::OpenExisting(*owner,*clock,pinned_transport,host_deadline,cancel);
    Need(std::holds_alternative<std::unique_ptr<HostBootAnchor>>(anchored),"host_anchor_open_failed");
    host_anchor=std::move(std::get<std::unique_ptr<HostBootAnchor>>(anchored));
   }else Need(errno==ENOENT,"host_anchor_stat_failed");
  }
  std::vector<runtime::ControlEndpoint> endpoints;for(const auto&s:parsed->plan.containers){
   const auto cfg=std::find_if(s.read_only_mounts.begin(),s.read_only_mounts.end(),[](const auto&m){return m.destination=="/run/rateguard/runtime.json";});Need(cfg!=s.read_only_mounts.end(),"runtime_config_mount_missing");
   endpoints.push_back({s.participant.role,s.participant.participant_id,s.control_directory+"/"+s.participant.participant_id+".sock",cfg->source});
  }
  runtime::RuntimeParticipantReadiness readiness(*owner,*clock,*probe,std::move(endpoints));EpochSupervisor supervisor(*owner,*journal,launcher,*clock,readiness,cancel,host_anchor.get());
  if(recover){auto r=supervisor.Recover(parsed->operation);Need(std::holds_alternative<std::monostate>(r),"recovery_blocked_unknown_or_unfenced");if(!options.contains("--successor")){std::cout<<"{\"status\":\"closed\"}\n";return 0;}}
  Configure(parsed->plan,root,options.contains("--trace")?options.at("--trace"):"",SelfStart(),pc.expected_observer_pid_namespace);
  auto launched=recover?supervisor.StartSuccessor(parsed->plan,parsed->operation):supervisor.StartInitial(std::move(*claim),parsed->plan,parsed->operation);
  if(const auto* error=std::get_if<LaunchError>(&launched))std::cerr<<Json{{"launch_error",static_cast<unsigned>(*error)}}.dump()<<'\n';
  Need(std::holds_alternative<std::monostate>(launched),"launch_unavailable");std::cout<<"{\"status\":\"active\",\"epoch\":\""<<runtime::Hex(parsed->plan.epoch.epoch_id)<<"\"}\n"<<std::flush;
  std::signal(SIGINT,Signal);std::signal(SIGTERM,Signal);
  const auto timeout=options.contains("--timeout-seconds")?U64(options.at("--timeout-seconds")):100;Need(timeout>0&&timeout<=100,"run_timeout_bound");
  bool success=true;
  const auto active_gate=supervisor.gate();
  if(!active_gate)success=false;
  if(run&&success)success=readiness.RunAdapters();
  const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(timeout);
  while(success&&!stopped){
   // Any missing/uncertain participant or integrity failure ends this epoch.
   // A control timeout is not exit evidence; Drain still performs exact fencing.
   if(!readiness.Ready(active_gate->candidate())){success=false;break;}
   if(run&&readiness.WorkloadFinished())break;
   if(run&&std::chrono::steady_clock::now()>=end){success=false;break;}
   std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  auto closed=supervisor.Drain(parsed->operation);Need(std::holds_alternative<std::monostate>(closed),"drain_blocked_unknown_or_unfenced");Need(success,"workload_failed");std::cout<<"{\"status\":\"closed\"}\n";return 0;
 }catch(const std::exception&e){std::cerr<<"supervisor: "<<e.what()<<'\n';return 1;}
}
