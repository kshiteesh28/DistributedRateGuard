#include "supervisor/container_launcher.h"
#include "platform/file_io.h"
#include "platform/linux_proc_stat_parser.h"
#include <nlohmann/json.hpp>
#include <iostream>
#include <algorithm>
#include <set>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rateguard::supervisor {
namespace {
using Json=nlohmann::json;
using platform::file::UniqueFd;
bool Ok(const LaunchStatus&s){return std::holds_alternative<std::monostate>(s);}
std::string Hex(const auto&a){constexpr char h[]="0123456789abcdef";std::string s;for(auto b:a){s+=h[b>>4];s+=h[b&15];}return s;}
const char* Role(ParticipantRole r){switch(r){case ParticipantRole::Authority:return "authority";case ParticipantRole::Replica:return "replica";case ParticipantRole::Adapter:return "adapter";case ParticipantRole::Witness:return "witness";}return "invalid";}
void StartDiagnostic(const char* stage,const char* role,unsigned code,bool sent) noexcept {
 try { std::cerr<<Json{{"launch_start_stage",stage},{"participant_role",role},{"code",code},{"request_possibly_sent",sent}}.dump()<<"\n"; } catch(...) {}
}
DockerCreateIntentIdentity Intent(const LaunchEpoch&e,const LaunchRecord&r){
 return {e.metadata.domain_id,e.metadata.epoch_id,e.metadata.authority_incarnation,e.metadata.policy_digest,
  r.spec.participant.role,r.spec.participant.slot_id,r.spec.participant.participant_id,r.spec.participant.incarnation,
  r.spec.create_operation_id,r.create_name};
}
bool ExitEvidence(const DockerContainerObservation& o,const LaunchRecord& r,
 const VerifiedHostBootTransition* reboot) {
 if(o.disposition!=DockerObservationDisposition::MatchedExited||o.reason!=DockerObservationReason::None||o.exact_container_id!=r.container_id||!o.labels_match||
    !o.restart_policy_disabled||o.state!=DockerContainerState::Exited||o.running||o.restarting||o.engine_pid!=0)return false;
 if(reboot||!r.observed)return o.exit_evidence_scope==DockerExitEvidenceScope::RuntimeOnlyPendingTarget;
 if(o.exit_evidence_scope!=DockerExitEvidenceScope::RuntimeAndRecordedProcessAbsent||!o.process_evidence)return false;
 const auto& p=*o.process_evidence;
 return p.disposition==platform::LinuxProcessDisposition::RecordedProcessAbsent&&p.reason==platform::LinuxProcessReason::None&&
   p.observer_pid_namespace&&p.observer_pid_namespace->device&&p.observer_pid_namespace->inode&&
   p.observed_pid_start_ticks==0&&p.observed_state==0&&!p.observed_clock_identity;
}
bool Matches(const DockerTargetBinding&a,const DockerTargetBinding&b){return a.domain_id==b.domain_id&&a.epoch_id==b.epoch_id&&
 a.authority_incarnation==b.authority_incarnation&&a.policy_digest==b.policy_digest&&a.role==b.role&&a.slot_id==b.slot_id&&
 a.participant_id==b.participant_id&&a.incarnation==b.incarnation&&a.container_id==b.container_id;}
Json Labels(const LaunchEpoch&e,const LaunchRecord&r){return Json{
 {"io.rateguard.domain",Hex(e.metadata.domain_id)},{"io.rateguard.epoch",Hex(e.metadata.epoch_id)},
 {"io.rateguard.authority",Hex(e.metadata.authority_incarnation)},{"io.rateguard.policy",Hex(e.metadata.policy_digest)},
 {"io.rateguard.role",Role(r.spec.participant.role)},{"io.rateguard.slot",std::to_string(r.spec.participant.slot_id)},
 {"io.rateguard.participant",r.spec.participant.participant_id},{"io.rateguard.incarnation",Hex(r.spec.participant.incarnation)}};}
Json CreateBody(const LaunchEpoch&e,const LaunchRecord&r){
 Json mounts=Json::array();for(const auto&m:r.spec.read_only_mounts)mounts.push_back({{"Type","bind"},{"Source",m.source},{"Target",m.destination},{"ReadOnly",true}});
 mounts.push_back({{"Type","bind"},{"Source",r.spec.control_directory},{"Target","/run/rateguard/control"},{"ReadOnly",false}});
 mounts.push_back({{"Type","bind"},{"Source",r.spec.history_directory},{"Target","/run/rateguard/history"},{"ReadOnly",false}});
 const auto command="/usr/local/bin/rateguard-"+std::string(Role(r.spec.participant.role));
 return Json{{"Image",r.spec.image},{"User",std::to_string(geteuid())+":"+std::to_string(getegid())},
  {"Entrypoint",Json::array({command})},{"Cmd",Json::array({"--runtime-config","/run/rateguard/runtime.json","--non-serving"})},
  {"Labels",Labels(e,r)},{"WorkingDir","/"},{"OpenStdin",false},{"Tty",false},
  {"HostConfig",{{"ReadonlyRootfs",true},{"CapDrop",Json::array({"ALL"})},{"Privileged",false},
    {"PidMode","host"},{"NetworkMode","host"},{"RestartPolicy",{{"Name","no"},{"MaximumRetryCount",0}}},
    {"SecurityOpt",Json::array({"no-new-privileges:true"})},{"Mounts",mounts}}}};
}
std::optional<Json> Parse(const UnixHttpResponse&r){
 if(r.body.size()>kDockerMaxInspectBodyBytes)return std::nullopt;
 bool bad=false;std::vector<std::set<std::string>> keys;
 auto cb=[&](int depth,Json::parse_event_t ev,Json& v){
  if(depth>static_cast<int>(kDockerMaxJsonDepth))bad=true;
  if(ev==Json::parse_event_t::object_start)keys.emplace_back();
  if(ev==Json::parse_event_t::key&&(!keys.back().insert(v.get<std::string>()).second))bad=true;
  if(ev==Json::parse_event_t::object_end&&!keys.empty()) {
   keys.pop_back();
  }
  return !bad;
 };
 try{auto j=Json::parse(r.body.begin(),r.body.end(),cb,false);if(bad||j.is_discarded()||!j.is_object())return std::nullopt;return j;}catch(...){return std::nullopt;}
}
class NativeIdentityReader final:public ILaunchIdentityReader{
 std::unique_ptr<platform::IRecordedProcessProbe> probe_;
 public:explicit NativeIdentityReader(std::unique_ptr<platform::IRecordedProcessProbe>p):probe_(std::move(p)){}
 std::variant<ObservedBootstrapIdentity,LaunchError> Read(const PlannedParticipant&p,std::uint64_t pid,
 const platform::ClockIdentity& c,ControllerDeadline d,const std::atomic_bool& cancel) noexcept override {
#if defined(__linux__)
  try{
   if(pid==0)return LaunchError::IdentityUnavailable;
   const auto path="/proc/"+std::to_string(pid)+"/stat";
   UniqueFd fd(open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));if(fd.get()<0)return LaunchError::IdentityUnavailable;
   std::string bytes;bytes.reserve(4096);char buf[4096];
   for(;;){const auto n=read(fd.get(),buf,sizeof(buf));if(n<0){if(errno==EINTR)continue;return LaunchError::IdentityUnavailable;}if(n==0)break;
    if(bytes.size()+static_cast<std::size_t>(n)>platform::detail::kLinuxProcStatMaxBytes) {
     return LaunchError::IdentityUnavailable;
    }
    bytes.append(buf,static_cast<std::size_t>(n));}
   auto parsed=platform::detail::ParseLinuxProcStat(bytes);if(!std::holds_alternative<platform::detail::ParsedProcStat>(parsed))return LaunchError::IdentityUnavailable;
   const auto& stat=std::get<platform::detail::ParsedProcStat>(parsed);if(stat.pid!=pid)return LaunchError::IdentityUnavailable;
   auto check=probe_->Check({pid,stat.start_ticks,c},d.at,cancel);const auto* obs=std::get_if<platform::LinuxProcessObservation>(&check);
   if(!obs||obs->disposition!=platform::LinuxProcessDisposition::LiveIdentityMatched||obs->observed_pid_start_ticks!=stat.start_ticks||
      !obs->observed_clock_identity||*obs->observed_clock_identity!=c)return LaunchError::IdentityUnavailable;
   return ObservedBootstrapIdentity{p,pid,stat.start_ticks,c};
  }catch(...){return LaunchError::IdentityUnavailable;}
#else
  (void)p;(void)pid;(void)c;(void)d;(void)cancel;return LaunchError::IdentityUnavailable;
#endif
 }
};
}
std::variant<std::unique_ptr<ILaunchIdentityReader>,LaunchError> CreateLinuxLaunchIdentityReader(
 const platform::LinuxProcessProbeConfig& config,platform::IClock& clock) noexcept {
 try{auto probe=platform::CreateLinuxRecordedProcessProbe(config,clock);if(!std::holds_alternative<std::unique_ptr<platform::IRecordedProcessProbe>>(probe))return LaunchError::IdentityUnavailable;
 return std::unique_ptr<ILaunchIdentityReader>(new NativeIdentityReader(std::move(std::get<std::unique_ptr<platform::IRecordedProcessProbe>>(probe))));}catch(...){return LaunchError::AllocationFailure;}
}
ContainerLauncher::ContainerLauncher(LaunchJournal&j,std::string api,platform::IClock&c,std::unique_ptr<IUnixHttpTransport>t,
 std::unique_ptr<ILaunchIdentityReader>i,IRecoveryProcessController&r,const std::atomic_bool&x)
 :journal_(j),api_(std::move(api)),clock_(c),transport_(std::move(t)),identity_reader_(std::move(i)),controller_(r),cancel_(x){}
DockerTargetBinding ContainerLauncher::Binding(const LaunchEpoch&e,const LaunchRecord&r) const {
 return {e.metadata.domain_id,e.metadata.epoch_id,e.metadata.authority_incarnation,e.metadata.policy_digest,
 r.spec.participant.role,r.spec.participant.slot_id,r.spec.participant.participant_id,r.spec.participant.incarnation,r.container_id};
}
LaunchStatus ContainerLauncher::CreateAll(std::size_t index) noexcept {
 try{
  std::lock_guard lock(starts_);
  if(!transport_||!identity_reader_||api_.empty())return LaunchError::InvalidState;
  auto snapshot=journal_.Snapshot();if(index>=snapshot.epochs.size())return LaunchError::InvalidState;
  auto epoch=snapshot.epochs[index];
  for(std::size_t i=0;i<epoch.records.size();++i){
   auto record=epoch.records[i];if(record.phase!=LaunchRecordPhase::Registered)return LaunchError::RecoveryRequired;
   if(!ValidateDockerCreateIntentIdentity(Intent(epoch,record)))return LaunchError::InvalidPlan;
   auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline))return LaunchError::CreateFailed;
   const auto body=CreateBody(epoch,record).dump();if(body.size()>kUnixHttpMaxJsonRequestBodyBytes)return LaunchError::CapacityExceeded;
   record.phase=LaunchRecordPhase::CreateDispatched;auto saved=journal_.UpdateRecord(index,i,record);if(!Ok(saved))return saved;
   if(!Ok(journal_.Validate()))return LaunchError::OwnerLost;
   auto reply=transport_->RoundTripJson(UnixHttpMethod::Post,"/v"+api_+"/containers/create?name="+record.create_name,body,std::get<ControllerDeadline>(deadline).at,cancel_);
   if(const auto*f=std::get_if<UnixHttpFailure>(&reply)){
    std::cerr<<Json{{"launch_stage","create_transport"},{"reason",static_cast<unsigned>(f->reason)},{"possibly_sent",f->request_possibly_sent}}.dump()<<'\n';
    if(!f->request_possibly_sent){record.phase=LaunchRecordPhase::CreateKnownUnsent;saved=journal_.UpdateRecord(index,i,record);if(!Ok(saved))return saved;return LaunchError::CreateFailed;}
    return LaunchError::CreateUncertain;
   }
   const auto& response=std::get<UnixHttpResponse>(reply);
   // Every non201 after dispatch is reconciled, including a409 name conflict;
   // a server error cannot prove that no resource was created.
   if(response.status!=201){std::cerr<<Json{{"launch_stage","create_response"},{"status",response.status}}.dump()<<'\n';return LaunchError::CreateUncertain;}
   const auto j=Parse(response);if(!j||!j->contains("Id")||!(*j)["Id"].is_string())return LaunchError::CreateUncertain;
   record.container_id=(*j)["Id"].get<std::string>();if(!detail::CanonicalContainerId(record.container_id))return LaunchError::CreateUncertain;
   // Resolve the exact name and all labels before accepting a returned ID.
   auto resolution=controller_.ResolveCreateName(Intent(epoch,record),std::get<ControllerDeadline>(deadline),cancel_);
   auto* found=std::get_if<DockerCreateNameResolution>(&resolution);
   if(!found||found->observation!=CreateNameObservation::IdentityMatched||!found->observed_binding||!Matches(*found->observed_binding,Binding(epoch,record))){
    Json diagnostic{{"launch_stage","create_resolve"}};
    if(const auto* failure=std::get_if<DockerControllerFailure>(&resolution))diagnostic["controller_error"]=static_cast<unsigned>(failure->code);
    if(found){diagnostic["observation"]=static_cast<unsigned>(found->observation);if(found->issue)diagnostic["issue"]=static_cast<unsigned>(found->issue->code);}
    std::cerr<<diagnostic.dump()<<'\n';return LaunchError::CreateUncertain;
   }
   record.phase=LaunchRecordPhase::Created;saved=journal_.UpdateRecord(index,i,record);if(!Ok(saved))return saved;
   epoch.records[i]=record;
  }
  return std::monostate{};
 }catch(...){return LaunchError::CreateUncertain;}
}
LaunchStatus ContainerLauncher::Observe(std::size_t index,std::size_t ri,BootstrapStore* store) noexcept {
 try{
  auto snapshot=journal_.Snapshot();auto epoch=snapshot.epochs.at(index);auto r=epoch.records.at(ri);
  auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline))return LaunchError::IdentityUnavailable;
  auto reply=transport_->RoundTrip(UnixHttpMethod::Get,"/v"+api_+"/containers/"+r.container_id+"/json",std::get<ControllerDeadline>(deadline).at,cancel_);
  auto* response=std::get_if<UnixHttpResponse>(&reply);if(!response||response->status!=200)return LaunchError::IdentityUnavailable;
  auto j=Parse(*response);if(!j||!j->contains("State")||!(*j)["State"].is_object())return LaunchError::IdentityUnavailable;
  const auto& state=(*j)["State"];if(!state.contains("Pid")||!state["Pid"].is_number_unsigned())return LaunchError::IdentityUnavailable;
  const auto pid=state["Pid"].get<std::uint64_t>();auto planned=r.spec.participant;planned.container_id=r.container_id;
  auto result=identity_reader_->Read(planned,pid,epoch.metadata.expected_clock_identity,std::get<ControllerDeadline>(deadline),cancel_);
  if(!std::holds_alternative<ObservedBootstrapIdentity>(result))return LaunchError::IdentityUnavailable;
  auto identity=std::get<ObservedBootstrapIdentity>(result);
  ObservedContainerTarget target{Binding(epoch,r),identity.pid,identity.pid_start_ticks,identity.clock_identity};
  auto exact=controller_.Inspect(target,std::get<ControllerDeadline>(deadline),cancel_);auto* observed=std::get_if<DockerContainerObservation>(&exact);
  if(!observed||observed->disposition!=DockerObservationDisposition::MatchedRunning||observed->exact_container_id!=r.container_id||
     !observed->labels_match||!observed->restart_policy_disabled||observed->engine_pid!=identity.pid)return LaunchError::IdentityUnavailable;
  r.observed=identity;r.phase=LaunchRecordPhase::IdentityRecorded;auto saved=journal_.UpdateRecord(index,ri,r);if(!Ok(saved))return saved;
  if(store){auto current=store->Snapshot();if(!current)return LaunchError::StorageFailure;auto digest=BootstrapDigestV1(*current);
   if(!std::holds_alternative<std::array<std::uint8_t,32>>(digest))return LaunchError::StorageFailure;
   auto update=store->RecordIdentity(current->revision(),std::get<std::array<std::uint8_t,32>>(digest),identity);
   if(update.visibility!=BootstrapVisibility::Durable||update.store_error!=BootstrapStoreError::None||update.transition_status!=BootstrapError::None)return LaunchError::StorageUncertain;}
  return std::monostate{};
 }catch(...){return LaunchError::IdentityUnavailable;}
}
LaunchStatus ContainerLauncher::StartAll(std::size_t index,BootstrapStore& store) noexcept {
 try{
  std::lock_guard lock(starts_);auto snapshot=journal_.Snapshot();if(index>=snapshot.epochs.size())return LaunchError::InvalidState;
  const auto& epoch=snapshot.epochs[index];const auto boot=store.Snapshot();if(!boot||boot->domain_id()!=epoch.metadata.domain_id||boot->epoch_id()!=epoch.metadata.epoch_id||boot->authority_incarnation()!=epoch.metadata.authority_incarnation||boot->policy_digest()!=epoch.metadata.policy_digest||boot->expected_clock_identity()!=epoch.metadata.expected_clock_identity||boot->records().size()!=epoch.records.size())return LaunchError::InvalidState;
  // This independent durable-store check completes for the whole roster
  // before any Start dispatch, including the first participant.
  for(const auto&r:epoch.records){if(r.phase!=LaunchRecordPhase::Created)return LaunchError::RecoveryRequired;
   bool found=false;for(const auto&b:boot->records())if(b.planned.container_id==r.container_id&&b.planned.participant_id==r.spec.participant.participant_id&&b.planned.role==r.spec.participant.role&&b.planned.slot_id==r.spec.participant.slot_id&&b.planned.incarnation==r.spec.participant.incarnation)found=true;
   if(!found)return LaunchError::InvalidState;
   auto d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::IdentityUnavailable;
   auto inspected=controller_.Inspect(PendingContainerTarget{Binding(epoch,r)},std::get<ControllerDeadline>(d),cancel_);
   auto* stopped=std::get_if<DockerContainerObservation>(&inspected);
   if(!stopped||stopped->exact_container_id!=r.container_id||!stopped->labels_match||!stopped->restart_policy_disabled||
     stopped->state!=DockerContainerState::Created||stopped->running||stopped->restarting||stopped->engine_pid)return LaunchError::IdentityUnavailable;
  }
  for(std::size_t i=0;i<epoch.records.size();++i){auto r=epoch.records[i];r.phase=LaunchRecordPhase::StartDispatched;r.start_uncertain=true;
   auto saved=journal_.UpdateRecord(index,i,r);if(!Ok(saved))return saved;
   auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline)){StartDiagnostic("deadline",Role(r.spec.participant.role),0,false);return LaunchError::StartUncertain;}
   if(!Ok(journal_.Validate()))return LaunchError::OwnerLost;
   auto reply=transport_->RoundTrip(UnixHttpMethod::Post,"/v"+api_+"/containers/"+r.container_id+"/start",std::get<ControllerDeadline>(deadline).at,cancel_);
   if(auto* failure=std::get_if<UnixHttpFailure>(&reply)){StartDiagnostic("transport",Role(r.spec.participant.role),static_cast<unsigned>(failure->reason),failure->request_possibly_sent);return LaunchError::StartUncertain;}
   auto* response=std::get_if<UnixHttpResponse>(&reply);if(!response||response->status!=204){StartDiagnostic("http",Role(r.spec.participant.role),response?response->status:0,true);return LaunchError::StartUncertain;}
   r.phase=LaunchRecordPhase::StartReturned;r.start_uncertain=false;saved=journal_.UpdateRecord(index,i,r);if(!Ok(saved))return saved;
   auto observed=Observe(index,i,&store);if(!Ok(observed))return observed;
  }
  return std::monostate{};
 }catch(...){StartDiagnostic("exception","unknown",0,true);return LaunchError::StartUncertain;}
}
void ContainerLauncher::JoinStarts() noexcept {std::lock_guard lock(starts_);}
LaunchStatus ContainerLauncher::Reconcile(std::size_t index) noexcept {
 try{
  std::lock_guard lock(starts_);auto snapshot=journal_.Snapshot();if(index>=snapshot.epochs.size())return LaunchError::InvalidState;
  auto e=snapshot.epochs[index];
  for(std::size_t i=0;i<e.records.size();++i){auto r=e.records[i];if(r.phase!=LaunchRecordPhase::CreateDispatched)continue;
   auto d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::FenceUnknown;
   auto found=controller_.ResolveCreateName(Intent(e,r),std::get<ControllerDeadline>(d),cancel_);auto*f=std::get_if<DockerCreateNameResolution>(&found);
   if(!f||f->observation!=CreateNameObservation::IdentityMatched||!f->observed_binding)return LaunchError::FenceUnknown;
   r.container_id=f->observed_binding->container_id;if(!Matches(*f->observed_binding,Binding(e,r)))return LaunchError::FenceUnknown;
   r.phase=LaunchRecordPhase::Created;auto save=journal_.UpdateRecord(index,i,r);if(!Ok(save))return save;e.records[i]=r;
  }
  // Complete domain inventory must agree with every retained resource in all
  // epochs. Unregistered orphans and incomplete rows block closure/reset.
  auto d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::FenceUnknown;
  auto listed=controller_.ListDomainInventory({snapshot.domain},std::get<ControllerDeadline>(d),cancel_);
  auto* inv=std::get_if<DockerDomainInventory>(&listed);if(!inv||inv->queried_domain!=snapshot.domain||inv->completeness!=DockerInventoryCompleteness::Complete||
   !inv->issues.empty()||inv->issues_truncated||inv->records_omitted_count)return LaunchError::FenceUnknown;
  snapshot=journal_.Snapshot();
  for(const auto& actual:inv->records){bool found=false;
   for(const auto& old:snapshot.epochs) {
    for(const auto&r:old.records) {
     if(r.phase!=LaunchRecordPhase::Removed&&!r.container_id.empty()&&
      actual.create_name==r.create_name&&Matches(actual.binding,Binding(old,r))) {
      found=true;
     }
    }
   }
   if(!found)return LaunchError::FenceUnknown;}
  return std::monostate{};
 }catch(...){return LaunchError::FenceUnknown;}
}
LaunchStatus ContainerLauncher::Remove(std::size_t index,std::size_t ri) noexcept {
 try{
  auto s=journal_.Snapshot();auto r=s.epochs.at(index).records.at(ri);
  auto d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::FenceUnknown;
  // No automatic retry. Only this acknowledged operation can establish the
  // precondition that makes the following404 a monotonic resource fence.
  auto removed=transport_->RoundTrip(UnixHttpMethod::Delete,"/v"+api_+"/containers/"+r.container_id+"?force=0&v=0",std::get<ControllerDeadline>(d).at,cancel_);
  auto* ack=std::get_if<UnixHttpResponse>(&removed);if(!ack||ack->status!=204)return LaunchError::FenceUnknown;
  auto check=transport_->RoundTrip(UnixHttpMethod::Get,"/v"+api_+"/containers/"+r.container_id+"/json",std::get<ControllerDeadline>(d).at,cancel_);
  auto* absent=std::get_if<UnixHttpResponse>(&check);if(!absent||absent->status!=404)return LaunchError::FenceUnknown;
  r.phase=LaunchRecordPhase::Removed;return journal_.UpdateRecord(index,ri,r);
 }catch(...){return LaunchError::FenceUnknown;}
}
LaunchStatus ContainerLauncher::Fence(std::size_t index,const OperationId& op) noexcept {
 return FenceImpl(index,op,nullptr);
}
LaunchStatus ContainerLauncher::FenceAfterVerifiedBootTransition(std::size_t index,
 const OperationId& op,const VerifiedHostBootTransition& reboot) noexcept {
 return FenceImpl(index,op,&reboot);
}
LaunchStatus ContainerLauncher::FenceImpl(std::size_t index,const OperationId& op,
 const VerifiedHostBootTransition* reboot) noexcept {
 JoinStarts();
 try{
  const auto snapshot=journal_.Snapshot();const auto& epoch=snapshot.epochs.at(index);
  const auto current=clock_.Provenance();
  if(cancel_.load()||detail::AllZero(op)||!clock_.Healthy()||!std::holds_alternative<platform::ClockIdentity>(current))return LaunchError::FenceUnknown;
  const auto& identity=std::get<platform::ClockIdentity>(current);
  if(reboot){
   if(!journal_.recovery_only())return LaunchError::RecoveryRequired;
   if(reboot->domain_id()!=snapshot.domain||reboot->domain_id()!=epoch.metadata.domain_id||reboot->old_epoch_id()!=epoch.metadata.epoch_id||
      reboot->old_clock()!=epoch.metadata.expected_clock_identity||reboot->new_clock()!=identity||
      reboot->old_clock().boot_uuid==reboot->new_clock().boot_uuid||detail::AllZero(reboot->anchor_hash()))return LaunchError::FenceUnknown;
   for(const auto& r:epoch.records)if(r.observed&&r.observed->clock_identity!=reboot->old_clock())return LaunchError::FenceUnknown;
  }else if(identity!=epoch.metadata.expected_clock_identity)return LaunchError::FenceUnknown;
 }catch(...){return LaunchError::FenceUnknown;}
 auto reconciled=Reconcile(index);if(!Ok(reconciled))return reconciled;
 try{
  std::lock_guard lock(starts_);auto s=journal_.Snapshot();auto e=s.epochs.at(index);
  for(unsigned group=0;group<2;++group){
   std::vector<std::size_t> fenced;
   for(std::size_t i=0;i<e.records.size();++i){auto r=e.records[i];
    const bool ingress=r.spec.participant.role==ParticipantRole::Adapter||r.spec.participant.role==ParticipantRole::Replica;
    if(ingress!=(group==0)||r.phase==LaunchRecordPhase::Removed||r.phase==LaunchRecordPhase::Registered||r.phase==LaunchRecordPhase::CreateKnownUnsent)continue;
    auto d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::FenceUnknown;
    RecoveryContainerTarget target=PendingContainerTarget{Binding(e,r)};
    if(!reboot&&!r.observed&&(r.phase==LaunchRecordPhase::StartDispatched||r.phase==LaunchRecordPhase::StartReturned)){
     // Discover a live pending identity for stronger native exit evidence. A
     // terminal pending container remains nonserving and can only provide the
     // controller's explicit runtime-only exit scope.
     auto discovered=Observe(index,i,nullptr);
     if(!Ok(discovered))return LaunchError::FenceUnknown;
     r=journal_.Snapshot().epochs.at(index).records.at(i);
    }
    // A boot token ends the exact historical processes but does not remove a
    // container's Start capability. Keep its old recorded identity immutable;
    // the pending target obtains only exact terminal runtime evidence here.
    if(r.observed&&!reboot)target=ObservedContainerTarget{Binding(e,r),r.observed->pid,r.observed->pid_start_ticks,r.observed->clock_identity};
    auto before=controller_.Inspect(target,std::get<ControllerDeadline>(d),cancel_);auto* pre=std::get_if<DockerContainerObservation>(&before);
    const bool never_started=r.phase==LaunchRecordPhase::Created;
    bool exited=pre&&ExitEvidence(*pre,r,reboot);
    const bool stopped_created=never_started&&pre&&pre->exact_container_id==r.container_id&&pre->labels_match&&pre->restart_policy_disabled&&
      pre->state==DockerContainerState::Created&&!pre->running&&!pre->restarting&&pre->engine_pid==0;
    if(!exited&&!stopped_created){auto stop_d=MakeDefaultStopDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(stop_d))return LaunchError::FenceUnknown;
     (void)controller_.RequestStop(target,op,std::get<ControllerDeadline>(stop_d),cancel_);
     d=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(d))return LaunchError::FenceUnknown;
     auto after=controller_.Inspect(target,std::get<ControllerDeadline>(d),cancel_);pre=std::get_if<DockerContainerObservation>(&after);
     exited=pre&&ExitEvidence(*pre,r,reboot);
    }
    if(!exited&&!stopped_created)return LaunchError::FenceUnknown;
    fenced.push_back(i);
   }
   // Every ingress/replica has exited before authority/witness stopping.
   for(auto i:fenced){auto removed=Remove(index,i);if(!Ok(removed))return removed;}
  }
  return std::monostate{};
 }catch(...){return LaunchError::FenceUnknown;}
}
}  // namespace rateguard::supervisor
