#include "supervisor/host_boot_anchor.h"
#include "platform/file_io.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

using namespace rateguard::supervisor;
using namespace rateguard::platform;
namespace anchor_detail=rateguard::supervisor::detail;
namespace rateguard::supervisor::detail {
struct HostBootAnchorTestAccess {
  static HostBootAnchor::OpenResult Open(RuntimeOwner& o,IClock& c,IUnixHttpTransport& t,
      MonoNanos d,const std::atomic_bool& cancel,bool create,IHostBootObservation& observation) {
    return HostBootAnchor::Open(o,c,t,d,cancel,create,observation);
  }
};
}
namespace {
void Check(bool condition,const char* message) {
  if(!condition) { throw std::runtime_error(message); }
}
template<class T> bool Failed(const T& result) { return std::holds_alternative<HostBootAnchorError>(result); }
class Clock final:public IClock {
 public:
  ClockIdentity identity{};bool healthy=true;
  Clock() { identity.boot_uuid.fill(1);identity.namespace_device=1;identity.namespace_inode=2;identity.clock_id=1; }
  ClockResult<MonoNanos> Now() override { return MonoNanos{1}; }
  ClockResult<ClockIdentity> Provenance() override { return identity; }
  bool Healthy() const override { return healthy; }
};
class Transport final:public IUnixHttpTransport {
 public:
  UnixHttpResult RoundTrip(UnixHttpMethod,std::string_view,MonoNanos,const std::atomic_bool&) noexcept override {
    return UnixHttpFailure{UnixHttpFailureReason::NotConfigured,false};
  }
};
class Observation final:public anchor_detail::IHostBootObservation {
 public:
  anchor_detail::HostBootObservation value;bool unavailable=false,unstable=false;unsigned calls=0;
  std::variant<anchor_detail::HostBootObservation,HostBootAnchorError> Observe(
      IClock&,IUnixHttpTransport&,MonoNanos,const std::atomic_bool&) noexcept override {
    ++calls;
    if(unavailable) { return HostBootAnchorError::ObservationUnavailable; }
    auto out=value;
    if(unstable&&calls%2==0) { out.machine_id[0]=out.machine_id[0]=='1'?'2':'1'; }
    return out;
  }
};
RuntimeDomainId Domain() { RuntimeDomainId out{};out.fill(7);return out; }
struct Fixture {
  std::string path;
  Clock clock;Transport transport;Observation observation;std::atomic_bool cancel{false};
  std::unique_ptr<RuntimeOwner> owner;
  std::unique_ptr<HostBootAnchor> anchor;
  explicit Fixture(const char* label) {
    path="/tmp/rateguard-host-anchor-"+std::to_string(getpid())+"-"+label;
    std::filesystem::remove_all(path);
    auto result=RuntimeOwner::CreateNew(path,Domain());
    Check(std::holds_alternative<std::unique_ptr<RuntimeOwner>>(result),"owner create");
    owner=std::get<std::unique_ptr<RuntimeOwner>>(std::move(result));
    observation.value={std::string(32,'1'),std::string(64,'a'),clock.identity};
  }
  ~Fixture() { anchor.reset();owner.reset();std::filesystem::remove_all(path); }
  HostBootAnchor::OpenResult Open(bool create) {
    return anchor_detail::HostBootAnchorTestAccess::Open(*owner,clock,transport,{100},cancel,create,observation);
  }
  void Create() {
    auto result=Open(true);
    Check(!Failed(result),"anchor create");
    anchor=std::get<std::unique_ptr<HostBootAnchor>>(std::move(result));
  }
  void ReopenOwner() {
    anchor.reset();owner.reset();
    auto result=RuntimeOwner::OpenExisting(path,Domain());
    Check(std::holds_alternative<std::unique_ptr<RuntimeOwner>>(result),"owner reopen");
    owner=std::get<std::unique_ptr<RuntimeOwner>>(std::move(result));
  }
  void Write(const char* name,const std::string& bytes) {
    file::UniqueFd fd(open((path+"/"+name).c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600));
    Check(fd.get()>=0&&file::WriteAll(fd.get(),bytes.data(),bytes.size())&&file::Sync(fd.get()),"fixture write");
  }
  std::string Bytes() {
    std::ifstream input(path+"/"+kHostBootAnchorFile,std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),{});
  }
};
BootstrapInventory Historical(ClockIdentity identity,std::uint8_t epoch=9,RuntimeDomainId domain=Domain()) {
  BootstrapPlan plan;plan.domain_id=domain;plan.epoch_id.fill(epoch);
  plan.authority_incarnation.fill(2);plan.policy_digest.fill(3);plan.expected_clock_identity=identity;
  unsigned i=0;
  for(auto role:{ParticipantRole::Authority,ParticipantRole::Replica,ParticipantRole::Adapter,ParticipantRole::Witness}) {
    PlannedParticipant p;p.role=role;p.slot_id=0;p.participant_id="p"+std::to_string(++i);
    p.incarnation.fill(role==ParticipantRole::Authority?2:static_cast<std::uint8_t>(i+3));
    p.container_id=std::string(63,'a')+static_cast<char>('0'+i);plan.participants.push_back(p);
  }
  auto result=BootstrapInventory::Create(plan);
  Check(std::holds_alternative<BootstrapInventory>(result),"historical fixture");
  return std::get<BootstrapInventory>(std::move(result));
}
void FreshAndReopen() {
  Fixture f("fresh");
  // Match production ordering: claim first, durably enroll before launch use.
  EpochId epoch{};epoch.fill(9);
  { auto claim=f.owner->ClaimInitialEpoch(epoch);Check(std::holds_alternative<InitialEpochClaim>(claim),"initial claim"); }
  Check(Failed(HostBootAnchor::ValidateStored(*f.owner)),"missing stored anchor accepted");
  f.Create();
  Check(!Failed(f.anchor->Validate({100},f.cancel)),"created validation");
  Check(!Failed(HostBootAnchor::ValidateStored(*f.owner)),"stored validation");
  struct stat st{};
  Check(stat((f.path+"/"+kHostBootAnchorFile).c_str(),&st)==0&&(st.st_mode&07777)==0600&&st.st_nlink==1,"private durable file");
  f.ReopenOwner();
  Check(!Failed(f.Open(false)),"recovery reopen");
  Check(Failed(f.Open(true)),"recovery backfill allowed");
  // Native public factory must reject a generic/forged clock, even if fixtures
  // report an otherwise plausible boot UUID.
  Check(Failed(HostBootAnchor::OpenExisting(*f.owner,f.clock,f.transport,{100},f.cancel)),"generic clock authorized native proof");
}
void MissingAndIdentity() {
  Fixture missing("missing");missing.ReopenOwner();
  Check(Failed(missing.Open(false))&&Failed(missing.Open(true)),"missing recovery anchor accepted");
  Fixture f("identity");f.Create();
  auto original=f.observation.value;
  f.observation.value.machine_id=std::string(32,'2');
  Check(Failed(f.Open(false))&&Failed(f.anchor->Validate({100},f.cancel)),"machine mismatch accepted");
  f.observation.value=original;f.observation.value.daemon_id=std::string(64,'b');
  Check(Failed(f.Open(false)),"daemon mismatch accepted");
  f.observation.value=original;f.observation.value.native_clock.boot_uuid.fill(8);
  Check(Failed(f.Open(false)),"native/shared boot mismatch accepted");
  f.observation.value=original;f.observation.unavailable=true;
  Check(Failed(f.anchor->Validate({100},f.cancel)),"unknown observation accepted");
  Fixture copied("copied");copied.Write(kHostBootAnchorFile,f.Bytes());
  Check(Failed(copied.Open(false))&&Failed(HostBootAnchor::ValidateStored(*copied.owner)),"copied root accepted");
}
void CorruptionAndChanges() {
  Fixture f("corrupt");f.Create();const auto bytes=f.Bytes();
  f.Write(kHostBootAnchorTemp,"pending");
  Check(Failed(f.Open(false))&&Failed(HostBootAnchor::ValidateStored(*f.owner)),"temporary companion accepted");
  std::filesystem::remove(f.path+"/"+kHostBootAnchorTemp);
  f.Write(kHostBootAnchorFile,bytes+" ");
  Check(Failed(f.Open(false))&&Failed(f.anchor->Validate({100},f.cancel)),"changed/noncanonical bytes accepted");
  f.Write(kHostBootAnchorFile,bytes);
  Check(Failed(f.anchor->Validate({100},f.cancel)),"original identity change accepted");
  Check(!Failed(f.Open(false)),"valid restored bytes did not reopen");
  chmod((f.path+"/"+kHostBootAnchorFile).c_str(),0644);
  Check(Failed(f.Open(false)),"nonprivate anchor accepted");
  chmod((f.path+"/"+kHostBootAnchorFile).c_str(),0600);
  std::filesystem::remove(f.path+"/"+kHostBootAnchorFile);
  std::filesystem::create_symlink("runtime-anchor.json",f.path+"/"+kHostBootAnchorFile);
  Check(Failed(f.Open(false)),"symlink anchor accepted");
}
void Transitions() {
  Fixture f("transition");f.Create();const auto old_clock=f.clock.identity;
  const auto historical=Historical(old_clock);
  auto same=f.anchor->VerifyTransition(historical,{100},f.cancel);
  Check(Failed(same)&&std::get<HostBootAnchorError>(same)==HostBootAnchorError::SameBoot,"same boot accepted");
  f.clock.identity.monotonic_offset_seconds=42;f.observation.value.native_clock=f.clock.identity;
  Check(Failed(f.anchor->VerifyTransition(historical,{100},f.cancel)),"offset-only change authorized");
  f.clock.identity.boot_uuid.fill(5);f.observation.value.native_clock=f.clock.identity;
  auto verified=f.anchor->VerifyTransition(historical,{100},f.cancel);
  Check(!Failed(verified),"distinct qualified boot rejected");
  const auto& proof=std::get<VerifiedHostBootTransition>(verified);
  Check(proof.old_clock()==old_clock&&proof.new_clock()==f.clock.identity&&
      proof.domain_id()==Domain()&&proof.old_epoch_id()==historical.epoch_id(),"proof binding");
  Check(std::any_of(proof.anchor_hash().begin(),proof.anchor_hash().end(),[](auto b){return b!=0;}),"missing anchor hash");
  auto other=Domain();other[0]=99;
  Check(Failed(f.anchor->VerifyTransition(Historical(old_clock,8,other),{100},f.cancel)),"wrong domain accepted");
  auto second=f.anchor->VerifyTransition(Historical(old_clock,8),{100},f.cancel);
  Check(!Failed(second)&&std::get<VerifiedHostBootTransition>(second).old_epoch_id()!=proof.old_epoch_id(),"old epoch not bound");
  f.observation.unstable=true;
  Check(Failed(f.anchor->VerifyTransition(historical,{100},f.cancel)),"unstable observation accepted");
}
}
int main() {
  try { FreshAndReopen();MissingAndIdentity();CorruptionAndChanges();Transitions(); }
  catch(const std::exception& e) { std::cerr<<e.what()<<'\n';return 1; }
  std::cout<<"host boot anchor fixture tests passed\n";
  return 0;
}
