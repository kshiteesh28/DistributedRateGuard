#include "supervisor/epoch_supervisor.h"
#include "supervisor/epoch_artifact_layout.h"
#include <nlohmann/json.hpp>
#include <atomic>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <type_traits>
#include <unistd.h>

namespace rateguard::supervisor::detail {
// Internal friend seam supplies native observations, never a constructible
// proof or a runtime switch that treats a boot mismatch as verified.
struct HostBootAnchorTestAccess {
 static HostBootAnchor::OpenResult Open(RuntimeOwner& owner,platform::IClock& clock,
  IUnixHttpTransport& transport,platform::MonoNanos deadline,const std::atomic_bool& cancel,
  bool create,IHostBootObservation& observation) noexcept {
  return HostBootAnchor::Open(owner,clock,transport,deadline,cancel,create,observation);
 }
};
}

using namespace rateguard;
using namespace rateguard::supervisor;
namespace {
using Json=nlohmann::json;
void Check(bool condition,const char* what){if(!condition)throw std::runtime_error(what);}
bool Ok(const LaunchStatus& s){return std::holds_alternative<std::monostate>(s);}
template<std::size_t N>std::array<std::uint8_t,N> Bytes(unsigned n){std::array<std::uint8_t,N> a{};a[0]=static_cast<std::uint8_t>(n);return a;}
struct Clock final:platform::IClock {
 platform::ClockIdentity id{Bytes<16>(7),1,2,0,0,0,0,1};
 platform::ClockResult<platform::MonoNanos> Now()override{return platform::MonoNanos{100};}
 platform::ClockResult<platform::ClockIdentity> Provenance()override{return id;}
 bool Healthy()const override{return true;}
};
static_assert(!std::is_default_constructible_v<VerifiedHostBootTransition>);
static_assert(!std::is_constructible_v<VerifiedHostBootTransition,platform::ClockIdentity,
 platform::ClockIdentity,RuntimeDomainId,EpochId,std::array<std::uint8_t,32>>);
struct HostObservation final:detail::IHostBootObservation {
 std::string machine=std::string(32,'1'),daemon=std::string(64,'2');
 std::variant<detail::HostBootObservation,HostBootAnchorError> Observe(platform::IClock& clock,
  IUnixHttpTransport&,platform::MonoNanos,const std::atomic_bool&) noexcept override {
  auto id=clock.Provenance();
  if(!std::holds_alternative<platform::ClockIdentity>(id))return HostBootAnchorError::ObservationUnavailable;
  return detail::HostBootObservation{machine,daemon,std::get<platform::ClockIdentity>(id)};
 }
};
struct Item {DockerTargetBinding binding;std::string name;bool running{},exited{},removed{};std::uint64_t pid{};};
struct World {
 std::map<std::string,Item> items;
 LaunchJournal* journal{};std::string root;
 unsigned creates{},starts{},deletes{};
 bool unknown_create{},unknown_start{},unknown_stop{},unknown_delete{},bad_identity{};
 bool bad_terminal{},bad_delete_confirmation{};unsigned identity_reads{};Clock* clock{};
 std::vector<ParticipantRole> removals;
 std::function<void()> after_delete;
 bool gate_start{},start_entered{},release_start{};std::mutex mutex;std::condition_variable cv;
};
DockerTargetBinding Target(const RecoveryContainerTarget&t){return std::visit([](const auto&v){return v.binding;},t);}
struct Recovery final:IRecoveryProcessController {
 World&w;explicit Recovery(World& v):w(v){}
 DockerInspectResult Inspect(const RecoveryContainerTarget&t,ControllerDeadline,const std::atomic_bool&)noexcept override {
  const auto b=Target(t);const auto it=w.items.find(b.container_id);if(it==w.items.end()||it->second.removed)return DockerControllerFailure{};
  const auto& i=it->second;DockerContainerObservation o;o.exact_container_id=b.container_id;o.labels_match=true;o.restart_policy_disabled=true;
  o.state=i.running?DockerContainerState::Running:i.exited?DockerContainerState::Exited:DockerContainerState::Created;
  o.running=i.running;o.engine_pid=i.running?i.pid:0;o.reason=DockerObservationReason::None;
  if(w.unknown_stop&&i.running){o.disposition=DockerObservationDisposition::Unknown;return o;}
  o.disposition=i.running?DockerObservationDisposition::MatchedRunning:i.exited?DockerObservationDisposition::MatchedExited:DockerObservationDisposition::Unknown;
  if(const auto* observed=std::get_if<ObservedContainerTarget>(&t)){
   if(w.clock&&observed->clock_identity!=w.clock->id){o.disposition=DockerObservationDisposition::Unknown;o.reason=DockerObservationReason::HostBootMismatch;return o;}
   platform::LinuxProcessObservation p;p.reason=platform::LinuxProcessReason::None;p.observer_pid_namespace=platform::LinuxPidNamespaceIdentity{1,2};
   if(i.running){p.disposition=platform::LinuxProcessDisposition::LiveIdentityMatched;p.observed_pid_start_ticks=observed->pid_start_ticks;p.observed_state='S';p.observed_clock_identity=observed->clock_identity;}
   else {p.disposition=platform::LinuxProcessDisposition::RecordedProcessAbsent;o.exit_evidence_scope=DockerExitEvidenceScope::RuntimeAndRecordedProcessAbsent;}
   o.process_evidence=p;
  }else if(i.exited)o.exit_evidence_scope=DockerExitEvidenceScope::RuntimeOnlyPendingTarget;
  if(w.bad_terminal&&!i.running)o.restart_policy_disabled=false;
  return o;
 }
 DockerStopResult RequestStop(const RecoveryContainerTarget&t,const OperationId&op,ControllerDeadline,const std::atomic_bool&)noexcept override {
  if(w.unknown_stop)return DockerControllerFailure{};
  auto& item=w.items.at(Target(t).container_id);item.running=false;item.exited=true;return DockerStopAcknowledgement{op};
 }
 DockerDomainInventoryResult ListDomainInventory(const DockerDomainInventoryScope&s,ControllerDeadline,const std::atomic_bool&)noexcept override {
  DockerDomainInventory i;i.queried_domain=s.domain_id;i.completeness=DockerInventoryCompleteness::Complete;
  for(const auto&[key,item]:w.items){(void)key;if(!item.removed)i.records.push_back({item.binding,item.name});}
  i.response_row_count=static_cast<std::uint32_t>(i.records.size());return i;
 }
 DockerCreateNameResolutionResult ResolveCreateName(const DockerCreateIntentIdentity&i,ControllerDeadline,const std::atomic_bool&)noexcept override {
  DockerCreateNameResolution r;r.observation=CreateNameObservation::NotFoundDiagnostic;
  for(const auto&[key,item]:w.items){(void)key;if(item.name==i.create_name&&!item.removed){r.observation=CreateNameObservation::IdentityMatched;r.observed_binding=item.binding;}}
  return r;
 }
};
struct Identity final:ILaunchIdentityReader {
 World&w;explicit Identity(World&v):w(v){}
 std::variant<ObservedBootstrapIdentity,LaunchError> Read(const PlannedParticipant&p,std::uint64_t pid,const platform::ClockIdentity&c,ControllerDeadline,const std::atomic_bool&)noexcept override {
  ++w.identity_reads;
  if(w.bad_identity)return LaunchError::IdentityUnavailable;
  return ObservedBootstrapIdentity{p,pid,pid+1000,c};
 }
};
UnixHttpResponse Response(unsigned code,const Json&j=Json::object()){const auto s=j.dump();return {static_cast<std::uint16_t>(code),std::vector<std::uint8_t>(s.begin(),s.end())};}
struct Transport final:IUnixHttpTransport {
 World&w;explicit Transport(World&v):w(v){}
 UnixHttpResult RoundTripJson(UnixHttpMethod method,std::string_view target,std::string_view body,platform::MonoNanos,const std::atomic_bool&)noexcept override {
  try{
   Check(method==UnixHttpMethod::Post,"create method");const auto j=Json::parse(body);
   Check(j["HostConfig"]["ReadonlyRootfs"]==true&&j["HostConfig"]["CapDrop"][0]=="ALL"&&j["HostConfig"]["RestartPolicy"]["Name"]=="no","launch security profile");
   Check(j["Cmd"][2]=="--non-serving","nonserving launch");
   const auto snap=w.journal->Snapshot();const auto& e=snap.epochs.back();const auto it=std::find_if(e.records.begin(),e.records.end(),[](const auto&r){return r.phase==LaunchRecordPhase::CreateDispatched&&r.container_id.empty();});Check(it!=e.records.end(),"one dispatched Create");const auto& r=*it;
   Check(r.phase==LaunchRecordPhase::CreateDispatched,"durable Create dispatch");
   const auto id=std::string(63,'0')+"0123456789abcdef"[(++w.creates)%16];
   DockerTargetBinding b{e.metadata.domain_id,e.metadata.epoch_id,e.metadata.authority_incarnation,e.metadata.policy_digest,r.spec.participant.role,r.spec.participant.slot_id,r.spec.participant.participant_id,r.spec.participant.incarnation,id};
   w.items[id]={b,r.create_name,false,false,false,100+w.creates};
   Check(target.ends_with(r.create_name),"exact deterministic create name");
   if(w.unknown_create){w.unknown_create=false;return UnixHttpFailure{UnixHttpFailureReason::SocketFailure,true};}
   return Response(201,{{"Id",id}});
  }catch(...){return UnixHttpFailure{UnixHttpFailureReason::ProtocolError,true};}
 }
 UnixHttpResult RoundTrip(UnixHttpMethod method,std::string_view target,platform::MonoNanos,const std::atomic_bool&)noexcept override {
  try{
   for(auto&[id,item]:w.items){if(target.find(id)==std::string_view::npos)continue;
    if(method==UnixHttpMethod::Post){
     const auto snap=w.journal->Snapshot();const auto& e=snap.epochs.back();
     auto dirname=std::get<std::string>(epoch_layout_v1::FormatEpochDirectoryName(e.metadata.epoch_id));
     std::ifstream file(w.root+"/"+dirname+"/intent.json");std::string text((std::istreambuf_iterator<char>(file)),{});
     auto decoded=DecodeBootstrapInventoryV1(text);Check(std::holds_alternative<BootstrapInventory>(decoded),"durable bootstrap before any Start");
     Check(std::get<BootstrapInventory>(decoded).records().size()==e.records.size(),"complete durable CID roster before any Start");
     Check(std::all_of(e.records.begin(),e.records.end(),[](const auto&r){return !r.container_id.empty();}),"every Create before first Start");
     if(w.gate_start){std::unique_lock lock(w.mutex);w.start_entered=true;w.cv.notify_all();w.cv.wait(lock,[&]{return w.release_start;});}
     ++w.starts;item.running=true;
     if(w.unknown_start){w.unknown_start=false;return UnixHttpFailure{UnixHttpFailureReason::SocketFailure,true};}
     return Response(204);
    }
    if(method==UnixHttpMethod::Delete){++w.deletes;if(w.unknown_delete)return UnixHttpFailure{UnixHttpFailureReason::SocketFailure,true};Check(!item.running,"never remove running process");item.removed=true;w.removals.push_back(item.binding.role);if(w.after_delete)w.after_delete();return Response(204);}
    if(item.removed)return Response(w.bad_delete_confirmation?200:404);
    return Response(200,{{"State",{{"Pid",item.running?item.pid:0}}}});
   }
   return Response(404);
  }catch(...){return UnixHttpFailure{UnixHttpFailureReason::ProtocolError,true};}
 }
};
struct Readiness final:IParticipantReadiness {
 bool enabled{},fail_ready{};std::string path;
 bool Prepare(const EpochCandidate&,const std::string&p)noexcept override{path=p;return true;}
 bool Ready(const EpochCandidate&)noexcept override{return !fail_ready;}
 bool EnableAdapters(const EpochCandidate&c,const std::array<std::uint8_t,32>& digest)noexcept override{
  try{std::ifstream f(path+"/manifest.json");const std::string s((std::istreambuf_iterator<char>(f)),{});auto d=DecodeManifestV1(s);
   Check(std::holds_alternative<ManifestV1>(d),"manifest readable before adapters");const auto m=std::get<ManifestV1>(d);
   Check(m.phase==ManifestPhase::Active&&m.candidate==c,"durable ACTIVE before adapters");Check(std::get<std::array<std::uint8_t,32>>(ManifestDigestV1(m))==digest,"exact ACTIVE digest");enabled=true;return true;
  }catch(...){return false;}
 }
 void DisableAdapters()noexcept override{enabled=false;}
};
struct Fixture {
 std::string parent,root;Clock clock;World world;Recovery recovery{world};Readiness readiness;std::atomic_bool cancel{};
 std::unique_ptr<RuntimeOwner> owner;std::optional<InitialEpochClaim> claim;std::unique_ptr<LaunchJournal> journal;
 HostObservation host_observation;std::unique_ptr<IUnixHttpTransport> anchor_transport;
 std::unique_ptr<HostBootAnchor> anchor;
 std::unique_ptr<ContainerLauncher> launcher;std::unique_ptr<EpochSupervisor> supervisor;LaunchPlan plan;
 Fixture(){char p[]="/tmp/rg-lifecycle-test-XXXXXX";auto* name=mkdtemp(p);Check(name,"mkdtemp");parent=name;root=parent+"/runtime";
  owner=std::move(std::get<std::unique_ptr<RuntimeOwner>>(RuntimeOwner::CreateNew(root,Bytes<16>(1))));
  claim.emplace(std::move(std::get<InitialEpochClaim>(owner->ClaimInitialEpoch(Bytes<16>(2)))));
  journal=std::move(std::get<std::unique_ptr<LaunchJournal>>(LaunchJournal::CreateNew(*owner)));world.journal=journal.get();world.root=root;world.clock=&clock;
  plan.epoch.domain_id=Bytes<16>(1);plan.epoch.epoch_id=Bytes<16>(2);plan.epoch.authority_incarnation=Bytes<16>(3);plan.epoch.policy_digest=Bytes<32>(4);plan.epoch.expected_clock_identity=clock.id;
  const ParticipantRole roles[]={ParticipantRole::Authority,ParticipantRole::Replica,ParticipantRole::Adapter,ParticipantRole::Witness};
  const char* names[]={"authority","replica","adapter","witness"};
  for(unsigned i=0;i<4;++i){ContainerLaunchSpec s;s.participant={roles[i],0,names[i],Bytes<16>(i==0?3:i+10),{}};s.create_operation_id=Bytes<16>(i+30);s.image="rateguard/test@sha256:"+std::string(64,'a');s.control_directory=parent+"/control";s.history_directory=parent+"/history";plan.containers.push_back(s);}
  Assemble();
 }
 void Assemble(){launcher=std::make_unique<ContainerLauncher>(*journal,"1.57",clock,std::make_unique<Transport>(world),std::make_unique<Identity>(world),recovery,cancel);supervisor=std::make_unique<EpochSupervisor>(*owner,*journal,*launcher,clock,readiness,cancel,anchor.get());}
 void OpenAnchor(bool create){anchor_transport=std::make_unique<Transport>(world);
  auto opened=detail::HostBootAnchorTestAccess::Open(*owner,clock,*anchor_transport,{1'000'000},cancel,create,host_observation);
  Check(std::holds_alternative<std::unique_ptr<HostBootAnchor>>(opened),"qualified fixture anchor");anchor=std::move(std::get<std::unique_ptr<HostBootAnchor>>(opened));}
 void CreateAnchor(){OpenAnchor(true);supervisor.reset();launcher.reset();Assemble();}
 void Reopen(){const bool anchored=static_cast<bool>(anchor);supervisor.reset();launcher.reset();anchor.reset();anchor_transport.reset();journal.reset();claim.reset();owner.reset();owner=std::move(std::get<std::unique_ptr<RuntimeOwner>>(RuntimeOwner::OpenExisting(root,Bytes<16>(1))));journal=std::move(std::get<std::unique_ptr<LaunchJournal>>(LaunchJournal::OpenExisting(*owner)));world.journal=journal.get();if(anchored)OpenAnchor(false);Assemble();}
 void Reboot(){clock.id.boot_uuid=Bytes<16>(8);for(auto&[id,item]:world.items){(void)id;item.running=false;item.exited=true;}}
 BootstrapInventory Historical(){auto dirname=std::get<std::string>(epoch_layout_v1::FormatEpochDirectoryName(plan.epoch.epoch_id));std::ifstream file(root+"/"+dirname+"/intent.json");const std::string bytes((std::istreambuf_iterator<char>(file)),{});return std::get<BootstrapInventory>(DecodeBootstrapInventoryV1(bytes));}
 LaunchStatus Start(){return supervisor->StartInitial(std::move(*claim),plan,Bytes<16>(60));}
 ~Fixture(){supervisor.reset();launcher.reset();anchor.reset();anchor_transport.reset();journal.reset();claim.reset();owner.reset();std::filesystem::remove_all(parent);}
};
void ActivationAndSuccessor(){Fixture f;Check(Ok(f.Start()),"production coordinator starts");Check(f.readiness.enabled&&f.supervisor->active(),"adapter enabled");
 Check(Ok(f.supervisor->Drain(Bytes<16>(61))),"complete positive fence");Check(f.world.deletes==4,"every CID removed after exact exits");
 Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Closed,"durable closure");f.Reopen();Check(Ok(f.supervisor->Recover(Bytes<16>(62))),"recover closed inventory");
 f.plan.epoch.epoch_id=Bytes<16>(70);f.plan.epoch.authority_incarnation=Bytes<16>(71);f.plan.containers[0].participant.incarnation=Bytes<16>(71);
 Check(Ok(f.supervisor->StartSuccessor(f.plan,Bytes<16>(72))),"fenced successor new budget authorized");Check(f.journal->Snapshot().epochs.size()==2,"old history retained");}
void UnknownCreate(){Fixture f;f.world.unknown_create=true;Check(!Ok(f.Start()),"lost Create response unavailable");Check(!f.readiness.enabled&&f.world.starts==0,"unknown Create never autostarts");
 Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Closed,"exact-name orphan reconciled and fenced");Check(f.world.deletes==1,"only exact owned orphan removed");}
void UnknownStartWithoutPid(){Fixture f;f.world.unknown_start=true;f.world.bad_identity=true;Check(!Ok(f.Start()),"lost Start unavailable");
 Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Draining,"unknown Start without recorded PID blocks closure");
 const auto pending=std::find_if(f.world.items.begin(),f.world.items.end(),[](const auto& item){return item.second.running;});
 Check(pending!=f.world.items.end()&&!pending->second.removed,"unknown running Start is not removed without identity evidence");
 Check(f.world.deletes==2,"known never-started ingress containers may be safely removed during partial fencing");
 Check(!Ok(f.supervisor->StartSuccessor(f.plan,Bytes<16>(80))),"unfenced budget cannot reset");f.Reopen();Check(!Ok(f.supervisor->Recover(Bytes<16>(81))),"crash cannot erase unknown Start");}
void UnknownDelete(){Fixture f;Check(Ok(f.Start()),"start for delete uncertainty");f.world.unknown_delete=true;Check(!Ok(f.supervisor->Drain(Bytes<16>(82))),"unknown removal blocks");
 Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Draining,"no false durable close");}
void JoinStart(){Fixture f;f.world.gate_start=true;auto start=std::async(std::launch::async,[&]{return f.Start();});
 {std::unique_lock lock(f.world.mutex);Check(f.world.cv.wait_for(lock,std::chrono::seconds(5),[&]{return f.world.start_entered;}),"Start entered");}
 auto drain=std::async(std::launch::async,[&]{return f.supervisor->Drain(Bytes<16>(83));});
 Check(drain.wait_for(std::chrono::milliseconds(30))==std::future_status::timeout,"fence waits for outstanding Start");
 {std::lock_guard lock(f.world.mutex);f.world.release_start=true;}f.world.cv.notify_all();Check(Ok(start.get()),"joined Start completes");Check(Ok(drain.get()),"fence after join");}
void ReadinessFailure(){Fixture f;f.readiness.fail_ready=true;Check(!Ok(f.Start()),"failed security readiness unavailable");Check(!f.readiness.enabled,"no adapter activation before readiness");Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Closed,"failed activation positively drains");}
void QualifiedCreateIdentity(){Fixture f;const auto& e=f.plan.epoch;const auto& s=f.plan.containers.front();
 DockerCreateIntentIdentity identity{e.domain_id,e.epoch_id,e.authority_incarnation,e.policy_digest,s.participant.role,s.participant.slot_id,s.participant.participant_id,s.participant.incarnation,s.create_operation_id,DockerCreateName(e.domain_id,e.epoch_id,s.create_operation_id)};
 Check(ValidateDockerCreateIntentIdentity(identity),"generated launch intent accepted by qualified controller");
 identity.create_name[0]='d';Check(!ValidateDockerCreateIntentIdentity(identity),"foreign create-name namespace rejected before dispatch");}
void CodecStrictness(){Fixture f;const auto bytes=std::get<std::string>(EncodeLaunchJournalV1(f.journal->Snapshot()));auto corrupt=bytes;corrupt.back()^=1;Check(std::holds_alternative<LaunchError>(DecodeLaunchJournalV1(corrupt)),"checksum corruption rejected");corrupt=bytes+"x";Check(std::holds_alternative<LaunchError>(DecodeLaunchJournalV1(corrupt)),"trailing encoding rejected");}
void RebootWithoutAnchor(){Fixture f;Check(Ok(f.Start()),"start before unanchored reboot");f.Reboot();f.Reopen();
 Check(!Ok(f.launcher->Fence(0,Bytes<16>(90))),"ordinary fencing cannot use another boot");
 Check(!Ok(f.supervisor->Recover(Bytes<16>(91))),"new boot without preexisting host anchor remains unknown");
 Check(f.world.deletes==0,"unverified boot mismatch cannot remove resources");
 Check(!Ok(f.supervisor->StartSuccessor(f.plan,Bytes<16>(92))),"unverified reboot cannot reset allowance");}
void SameBootClockMismatch(){Fixture f;Check(Ok(f.Start()),"start before namespace mismatch");f.clock.id.namespace_inode+=1;f.Reopen();
 Check(!Ok(f.supervisor->Recover(Bytes<16>(92))),"same boot with another clock namespace is not reboot evidence");
 Check(!Ok(f.launcher->Fence(0,Bytes<16>(92)))&&f.world.deletes==0,"mismatched old clock never bypasses ordinary process proof");}
void VerifiedReboot(){Fixture f;f.CreateAnchor();Check(Ok(f.Start()),"start with preexisting anchor");const auto old=f.Historical();f.Reboot();f.Reopen();
 Check(Ok(f.supervisor->Recover(Bytes<16>(93))),"verified same-host reboot fences exact old CIDs");
 Check(f.journal->Snapshot().epochs.back().phase==LaunchEpochPhase::Closed&&f.world.deletes==4,"reboot requires durable removal of all CIDs");
 Check(EncodeBootstrapInventoryV1(f.Historical())==EncodeBootstrapInventoryV1(old),"reboot never fabricates new old-epoch process identities");
 Check(f.world.removals.size()==4&&(f.world.removals[0]==ParticipantRole::Replica||f.world.removals[0]==ParticipantRole::Adapter)&&
  (f.world.removals[1]==ParticipantRole::Replica||f.world.removals[1]==ParticipantRole::Adapter),"ingress and replicas removed before authority or witness");
 f.plan.epoch.epoch_id=Bytes<16>(94);f.plan.epoch.authority_incarnation=Bytes<16>(95);f.plan.containers[0].participant.incarnation=Bytes<16>(95);f.plan.epoch.expected_clock_identity=f.clock.id;
 Check(Ok(f.supervisor->StartSuccessor(f.plan,Bytes<16>(96))),"only distinct qualified new epoch starts after reboot fence");}
void VerifiedRebootPendingStart(){Fixture f;f.CreateAnchor();f.world.unknown_start=true;f.world.bad_identity=true;Check(!Ok(f.Start()),"pending old Start retained");
 const auto reads=f.world.identity_reads;const auto starts=f.world.starts;f.Reboot();f.Reopen();
 Check(Ok(f.supervisor->Recover(Bytes<16>(97))),"verified old boot fences pending Start without invented PID");
 Check(f.world.identity_reads==reads&&f.world.starts==starts,"reboot recovery neither discovers old identity nor restarts participants");
 Check(f.world.deletes==4,"pending-start resources all positively removed");}
void RebootUnknownEvidence(){for(unsigned failure=0;failure<6;++failure){Fixture f;f.CreateAnchor();Check(Ok(f.Start()),"start for failed reboot fencing");f.Reboot();f.Reopen();
 if(failure==0)f.world.unknown_delete=true;
 if(failure==1)f.world.bad_terminal=true;
 if(failure==2)f.world.items.begin()->second.removed=true;
 if(failure==3)f.host_observation.machine=std::string(32,'3');
 if(failure==4)f.world.bad_delete_confirmation=true;
 if(failure==5)f.world.after_delete=[&]{f.host_observation.machine=std::string(32,'3');};
 Check(!Ok(f.supervisor->Recover(Bytes<16>(98))),"uncertain deletion, runtime state, initial404, host identity or absent404 blocks reboot closure");
 Check(f.journal->Snapshot().epochs.back().phase!=LaunchEpochPhase::Closed,"unknown reboot evidence is never CLOSED");}}
void RebootProofBinding(){Fixture f;f.CreateAnchor();Check(Ok(f.Start()),"start for proof binding");const auto old=f.Historical();f.Reboot();f.Reopen();
 auto verified=f.anchor->VerifyTransition(old,{1'000'000},f.cancel);Check(std::holds_alternative<VerifiedHostBootTransition>(verified),"private verifier provides boot fact");const auto proof=std::get<VerifiedHostBootTransition>(verified);
 const auto current=f.clock.id;f.clock.id.namespace_inode+=1;
 Check(!Ok(f.launcher->FenceAfterVerifiedBootTransition(0,Bytes<16>(99),proof)),"boot proof cannot authorize another current clock");f.clock.id=current;
 auto other=f.plan.epoch;other.epoch_id=Bytes<16>(100);for(const auto& record:old.records())other.participants.push_back(record.planned);
 const auto inventory=std::get<BootstrapInventory>(BootstrapInventory::Create(other));auto other_verified=f.anchor->VerifyTransition(inventory,{1'000'000},f.cancel);
 Check(std::holds_alternative<VerifiedHostBootTransition>(other_verified),"host fact can be bound to another historical inventory");
 Check(!Ok(f.launcher->FenceAfterVerifiedBootTransition(0,Bytes<16>(101),std::get<VerifiedHostBootTransition>(other_verified))),"proof for another old epoch cannot fence this journal epoch");
 Check(f.world.deletes==0,"bad proof binding has no removal effects");}
void AnchorPreflight(){
 {Fixture f;f.CreateAnchor();f.host_observation.machine=std::string(32,'3');Check(!Ok(f.Start()),"changed host anchor blocks initial launch");Check(f.world.creates==0,"anchor checked before first Create");}
 {Fixture f;f.CreateAnchor();Check(Ok(f.Start()),"start for successor anchor validation");Check(Ok(f.supervisor->Drain(Bytes<16>(102))),"drain before successor anchor change");f.plan.epoch.epoch_id=Bytes<16>(103);f.host_observation.machine=std::string(32,'3');
  Check(!Ok(f.supervisor->StartSuccessor(f.plan,Bytes<16>(104))),"changed host anchor blocks successor claim");Check(f.journal->Snapshot().epochs.size()==1,"no new epoch appended after anchor loss");}}
}
int main(){try{ActivationAndSuccessor();UnknownCreate();UnknownStartWithoutPid();UnknownDelete();JoinStart();ReadinessFailure();CodecStrictness();QualifiedCreateIdentity();RebootWithoutAnchor();SameBootClockMismatch();VerifiedReboot();VerifiedRebootPendingStart();RebootUnknownEvidence();RebootProofBinding();AnchorPreflight();std::cout<<"lifecycle coordinator tests passed\n";return 0;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
