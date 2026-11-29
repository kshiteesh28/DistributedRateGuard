#include "supervisor/docker_process_controller.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::supervisor;
using namespace rateguard::platform;
#define CHECK(x) do { if (!(x)) { std::cerr << "FAIL " << __FILE__ << ':' << __LINE__ << ": " #x "\n"; return false; } } while (false)

struct Clock final : IClock {
  std::uint64_t now{1000};
  bool healthy{true};
  int calls{};
  ClockResult<MonoNanos> Now() override { ++calls; return healthy ? ClockResult<MonoNanos>{MonoNanos{now}} : ClockResult<MonoNanos>{ClockFailure{}}; }
  ClockResult<ClockIdentity> Provenance() override { return ClockFailure{}; }
  bool Healthy() const override { return healthy; }
};
struct ProbeStub final : rateguard::platform::IRecordedProcessProbe {
  rateguard::platform::LinuxProcessProbeResult Check(const rateguard::platform::RecordedLinuxProcess&,
      rateguard::platform::MonoNanos,const std::atomic_bool&) noexcept override {
    return rateguard::platform::LinuxProcessProbeFailure{rateguard::platform::LinuxProcessReason::UnsupportedPlatform};
  }
};

struct Transport final : IUnixHttpTransport {
  struct Call { UnixHttpMethod method; std::string path; };
  std::vector<Call> calls;
  std::vector<UnixHttpResult> replies;
  Clock* clock{};
  std::uint64_t set_time_after_call{};
  std::atomic_bool* cancel_after_call{};
  UnixHttpResult RoundTrip(UnixHttpMethod method, std::string_view path, MonoNanos,
                           const std::atomic_bool&) noexcept override {
    try {
      calls.push_back({method, std::string(path)});
      if (clock && set_time_after_call) clock->now = set_time_after_call;
      if (cancel_after_call) cancel_after_call->store(true, std::memory_order_relaxed);
      if (replies.empty()) return UnixHttpFailure{UnixHttpFailureReason::SocketFailure, false};
      auto result = std::move(replies.front()); replies.erase(replies.begin()); return result;
    } catch (...) { return UnixHttpFailure{UnixHttpFailureReason::AllocationFailure, false}; }
  }
};
std::string Hex(const auto& bytes) {
  constexpr char h[]="0123456789abcdef"; std::string s;
  for (auto b:bytes) { s.push_back(h[b>>4]); s.push_back(h[b&15]); } return s;
}
template<std::size_t N> std::array<std::uint8_t,N> Fill(std::uint8_t n) { std::array<std::uint8_t,N> a{}; a[0]=n; return a; }
struct Fixture { DockerTargetBinding binding; OperationId op{}; std::string name; };
Fixture MakeFixture(std::uint8_t id, ParticipantRole role=ParticipantRole::Adapter) {
  Fixture f;
  f.binding.domain_id=Fill<16>(0x11); f.binding.epoch_id=Fill<16>(0x22);
  f.binding.authority_incarnation=Fill<16>(0x33); f.binding.policy_digest=Fill<32>(0x44);
  f.binding.role=role; f.binding.slot_id=(role==ParticipantRole::Replica ? 17U : 0U);
  f.binding.participant_id=(role==ParticipantRole::Replica ? "replica-17" : "adapter-1");
  f.binding.incarnation=Fill<16>(id); f.binding.container_id=std::string(64, static_cast<char>('a'+(id%6)));
  f.op=Fill<16>(static_cast<std::uint8_t>(id+1));
  f.name="rg1-"+Hex(f.binding.domain_id)+"-"+Hex(f.binding.epoch_id)+"-"+Hex(f.op);
  return f;
}
std::string Row(const Fixture& f, bool inspect=false, bool wrong_domain=false, bool malformed_labels=false) {
  auto domain=Hex(f.binding.domain_id); if (wrong_domain) domain=std::string(32,'b');
  std::string labels="\"io.rateguard.domain\":\""+domain+"\",\"io.rateguard.epoch\":\""+Hex(f.binding.epoch_id)+
    "\",\"io.rateguard.authority\":\""+Hex(f.binding.authority_incarnation)+"\",\"io.rateguard.policy\":\""+
    Hex(f.binding.policy_digest)+"\",\"io.rateguard.role\":\""+(f.binding.role==ParticipantRole::Replica?"replica":"adapter")+
    "\",\"io.rateguard.slot\":\""+std::to_string(f.binding.slot_id)+"\",\"io.rateguard.participant\":\""+
    f.binding.participant_id+"\",\"io.rateguard.incarnation\":\""+Hex(f.binding.incarnation)+"\"";
  if (malformed_labels) labels="\"io.rateguard.domain\":\""+domain+"\"";
  return inspect ? "{\"Id\":\""+f.binding.container_id+"\",\"Config\":{\"Labels\":{"+labels+"}},\"Name\":\"/"+f.name+"\"}" :
    "{\"Id\":\""+f.binding.container_id+"\",\"Labels\":{"+labels+"},\"Names\":[\"/"+f.name+"\"]}";
}
UnixHttpResponse Reply(std::uint16_t status, std::string body) {
  return UnixHttpResponse{status,{body.begin(),body.end()}};
}
DockerCreateIntentIdentity Intent(const Fixture& f) {
  return DockerCreateIntentIdentity{f.binding.domain_id,f.binding.epoch_id,
    f.binding.authority_incarnation,f.binding.policy_digest,f.binding.role,f.binding.slot_id,
    f.binding.participant_id,f.binding.incarnation,f.op,f.name};
}
struct Built { std::unique_ptr<IRecoveryProcessController> controller; Transport* transport; };
Built Build(Clock& clock, std::vector<UnixHttpResult> replies) {
  auto tr=std::make_unique<Transport>(); auto* raw=tr.get(); raw->replies=std::move(replies);
  auto probe=std::make_unique<struct ProbeStub>();
  DockerProcessControllerConfig cfg; cfg.unix_socket_path="/fake/docker.sock"; cfg.engine_api_version="1.48";
  cfg.process_probe.expected_observer_pid_namespace={1,2};
  raw->replies.insert(raw->replies.begin(), Reply(200,"{\"ApiVersion\":\"1.48\",\"MinAPIVersion\":\"1.24\"}"));
  auto r=CreateDockerProcessController(cfg,clock,std::unique_ptr<IUnixHttpTransport>(tr.release()),std::unique_ptr<IRecordedProcessProbe>(probe.release()));
  if (auto* p=std::get_if<std::unique_ptr<IRecoveryProcessController>>(&r)) return {std::move(*p),raw};
  return {nullptr,raw};
}

bool TestListPathAndCompleteEmpty() {
  Clock clock; auto built=Build(clock,{Reply(200,"[]")}); CHECK(built.controller);
  const std::atomic_bool cancel{false};
  auto result=built.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerDomainInventory>(result));
  const auto& inventory=std::get<DockerDomainInventory>(result);
  CHECK(inventory.completeness==DockerInventoryCompleteness::Complete);
  CHECK(inventory.records.empty() && inventory.issues.empty());
  CHECK(inventory.response_row_count==0 && inventory.records_omitted_count==0);
  CHECK(inventory.completed_at.value==1000);
  CHECK(built.transport->calls.size()==2);
  CHECK(built.transport->calls[1].method==UnixHttpMethod::Get);
  CHECK(built.transport->calls[1].path=="/v1.48/containers/json?all=true&filters=%7B%22label%22%3A%5B%22io.rateguard.domain%3D"+Hex(Fill<16>(0x11))+"%22%5D%7D");
  CHECK(built.transport->calls[1].path.find("limit=")==std::string::npos);
  return true;
}
bool TestRowsIssuesAndDuplicates() {
  Clock clock; auto a=MakeFixture(1), b=MakeFixture(2), c=MakeFixture(3);
  std::string body="["+Row(a)+","+Row(a)+","+Row(b,false,true)+","+Row(c,false,false,true)+"]";
  auto built=Build(clock,{Reply(200,body)}); CHECK(built.controller);
  const std::atomic_bool cancel{false};
  auto result=built.controller->ListDomainInventory({a.binding.domain_id},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerDomainInventory>(result));
  const auto& i=std::get<DockerDomainInventory>(result);
  CHECK(i.completeness==DockerInventoryCompleteness::Incomplete && i.response_row_count==4);
  CHECK(i.records.size()==1 && i.records[0].binding.container_id==a.binding.container_id);
  CHECK(i.issues.size()==3);
  CHECK(i.issues[0].code==DockerInventoryIssueCode::DuplicateContainerId && i.issues[0].response_index==1);
  CHECK(i.issues[1].code==DockerInventoryIssueCode::LabelMismatch && i.issues[1].response_index==2);
  CHECK(i.issues[2].code==DockerInventoryIssueCode::MissingLabel && i.issues[2].response_index==3);
  Clock duplicate_clock; auto d=MakeFixture(7), e=MakeFixture(8); e.op=d.op; e.name=d.name;
  auto duplicate=Build(duplicate_clock,{Reply(200,"["+Row(d)+","+Row(e)+"]")}); CHECK(duplicate.controller);
  auto duplicate_result=duplicate.controller->ListDomainInventory({d.binding.domain_id},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerDomainInventory>(duplicate_result));
  const auto& di=std::get<DockerDomainInventory>(duplicate_result);
  CHECK(di.records.size()==1 && di.issues.size()==1);
  CHECK(di.issues[0].code==DockerInventoryIssueCode::DuplicateCreateName && di.issues[0].response_index==1);
  return true;
}
bool TestStructuralFailureHasNoPartialRows() {
  Clock clock; auto a=MakeFixture(1);
  auto built=Build(clock,{Reply(200,"["+Row(a)+",{\"Id\":\""+a.binding.container_id+"\",\"Id\":\""+a.binding.container_id+"\"}]")});
  CHECK(built.controller); const std::atomic_bool cancel{false};
  auto result=built.controller->ListDomainInventory({a.binding.domain_id},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(result));
  CHECK(std::get<DockerControllerFailure>(result).code==DockerControllerErrorCode::InvalidJson);
  CHECK(built.transport->calls.size()==2);
  return true;
}
bool TestNameResolutionAndNotFound() {
  Clock clock; auto f=MakeFixture(1);
  auto built=Build(clock,{Reply(200,Row(f,true))}); CHECK(built.controller);
  const std::atomic_bool cancel{false};
  auto result=built.controller->ResolveCreateName(Intent(f),ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerCreateNameResolution>(result));
  const auto& matched=std::get<DockerCreateNameResolution>(result);
  if(matched.observation!=CreateNameObservation::IdentityMatched) { std::cerr << "resolver obs=" << static_cast<int>(matched.observation) << " issue=" << (matched.issue?static_cast<int>(matched.issue->code):-1) << "\n"; }
  CHECK(matched.observation==CreateNameObservation::IdentityMatched);
  CHECK(matched.observed_binding && matched.observed_binding->container_id==f.binding.container_id);
  CHECK(built.transport->calls.size()==2);
  CHECK(built.transport->calls[1].path=="/v1.48/containers/"+f.name+"/json");
  CHECK(built.transport->calls[1].method==UnixHttpMethod::Get);
  Clock clock404; auto missing=Build(clock404,{Reply(404,"daemon diagnostic is ignored")}); CHECK(missing.controller);
  auto notfound=missing.controller->ResolveCreateName(Intent(f),ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerCreateNameResolution>(notfound));
  CHECK(std::get<DockerCreateNameResolution>(notfound).observation==CreateNameObservation::NotFoundDiagnostic);
  CHECK(!std::get<DockerCreateNameResolution>(notfound).observed_binding);
  Clock malformed_clock; auto malformed=Build(malformed_clock,{Reply(200,"[]")}); CHECK(malformed.controller);
  auto invalid_json=malformed.controller->ResolveCreateName(Intent(f),ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(invalid_json));
  CHECK(std::get<DockerControllerFailure>(invalid_json).code==DockerControllerErrorCode::InvalidJson);
  Clock status_clock; auto bad_status=Build(status_clock,{Reply(500,"ignored")}); CHECK(bad_status.controller);
  auto unavailable=bad_status.controller->ResolveCreateName(Intent(f),ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(unavailable));
  CHECK(std::get<DockerControllerFailure>(unavailable).code==DockerControllerErrorCode::TransportUnavailable);
  return true;
}
bool TestConflictAndInvalidBeforeIo() {
  Clock clock; auto f=MakeFixture(1);
  auto built=Build(clock,{Reply(200,Row(f,true,true))}); CHECK(built.controller);
  const std::atomic_bool cancel{false};
  auto conflict=built.controller->ResolveCreateName(Intent(f),ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerCreateNameResolution>(conflict));
  const auto& r=std::get<DockerCreateNameResolution>(conflict);
  CHECK(r.observation==CreateNameObservation::Conflict && !r.observed_binding && r.issue);
  CHECK(r.issue->canonical_container_id==f.binding.container_id);
  auto invalid=Intent(f); invalid.create_name[0]='R';
  auto bad=built.controller->ResolveCreateName(invalid,ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(bad));
  CHECK(std::get<DockerControllerFailure>(bad).code==DockerControllerErrorCode::InvalidTarget);
  CHECK(built.transport->calls.size()==2); // invalid selector did not dispatch
  return true;
}
bool TestNoRetryAndFinalGate() {
  Clock clock; auto built=Build(clock,{UnixHttpFailure{UnixHttpFailureReason::SocketFailure,false}}); CHECK(built.controller);
  const std::atomic_bool cancel{false};
  auto failed=built.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(failed)); CHECK(built.transport->calls.size()==2);
  Clock late_clock; auto late=Build(late_clock,{Reply(200,"[]")}); CHECK(late.controller);
  late.transport->clock=&late_clock; late.transport->set_time_after_call=5000;
  auto expired=late.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(expired));
  CHECK(std::get<DockerControllerFailure>(expired).code==DockerControllerErrorCode::TimedOut);
  CHECK(late.transport->calls.size()==2);
  return true;
}
bool TestRetentionAndIssueCaps() {
  Clock clock;
  std::string body="[";
  std::string last_valid_row;
  for (std::uint32_t i=0;i<257;++i) {
    auto f=MakeFixture(1);
    f.binding.container_id=std::string(64,'a');
    constexpr char h[]="0123456789abcdef";
    f.binding.container_id[60]=h[(i>>12)&15]; f.binding.container_id[61]=h[(i>>8)&15];
    f.binding.container_id[62]=h[(i>>4)&15]; f.binding.container_id[63]=h[i&15];
    f.op={}; f.op[12]=static_cast<std::uint8_t>((i>>24)&255); f.op[13]=static_cast<std::uint8_t>((i>>16)&255);
    f.op[14]=static_cast<std::uint8_t>((i>>8)&255); f.op[15]=static_cast<std::uint8_t>(i&255);
    f.op[0]=1;
    f.name="rg1-"+Hex(f.binding.domain_id)+"-"+Hex(f.binding.epoch_id)+"-"+Hex(f.op);
    if (i) body+=",";
    last_valid_row=Row(f);
    body+=last_valid_row;
  }
  body+=","+last_valid_row+"]";
  Clock late; auto built=Build(late,{Reply(200,body)}); CHECK(built.controller);
  const std::atomic_bool no_cancel{false};
  auto got=built.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},no_cancel);
  CHECK(std::holds_alternative<DockerDomainInventory>(got));
  const auto& inventory=std::get<DockerDomainInventory>(got);
  CHECK(inventory.completeness==DockerInventoryCompleteness::Incomplete);
  CHECK(inventory.response_row_count==258 && inventory.records.size()==256 && inventory.records_omitted_count==1);
  CHECK(inventory.issues.size()==1 && inventory.issues[0].code==DockerInventoryIssueCode::DuplicateContainerId &&
        inventory.issues[0].response_index==257);
  CHECK(std::is_sorted(inventory.records.begin(),inventory.records.end(),[](const auto& a,const auto& b){return a.binding.container_id<b.binding.container_id;}));

  std::string bad="[";
  for (std::size_t i=0;i<257;++i) { if(i) bad+=","; bad+="null"; }
  bad+="]";
  Clock issue_clock; auto issues=Build(issue_clock,{Reply(200,bad)}); CHECK(issues.controller);
  auto many=issues.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},no_cancel);
  CHECK(std::holds_alternative<DockerDomainInventory>(many));
  const auto& issue_inventory=std::get<DockerDomainInventory>(many);
  CHECK(issue_inventory.issues.size()==256 && issue_inventory.issues_truncated);
  CHECK(issue_inventory.response_row_count==257 && issue_inventory.completeness==DockerInventoryCompleteness::Incomplete);
  return true;
}
bool TestCancelAfterResponseAndBad404Cap() {
  Clock clock; auto built=Build(clock,{Reply(200,"[]")}); CHECK(built.controller);
  std::atomic_bool cancel{false}; built.transport->cancel_after_call=&cancel;
  auto result=built.controller->ListDomainInventory({Fill<16>(0x11)},ControllerDeadline{MonoNanos{5000}},cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(result));
  CHECK(std::get<DockerControllerFailure>(result).code==DockerControllerErrorCode::Cancelled);

  Clock c404; auto oversized=Build(c404,{Reply(404,std::string(kDockerMaxInspectBodyBytes+1,'x'))}); CHECK(oversized.controller);
  const std::atomic_bool no_cancel{false};
  auto too_large=oversized.controller->ResolveCreateName(Intent(MakeFixture(1)),ControllerDeadline{MonoNanos{5000}},no_cancel);
  CHECK(std::holds_alternative<DockerControllerFailure>(too_large));
  CHECK(std::get<DockerControllerFailure>(too_large).code==DockerControllerErrorCode::ResponseTooLarge);
  return true;
}

}

namespace rateguard::platform {
// These link-only stubs keep this portable component test independent of the
// native Linux process-probe implementation; inventory paths never call it.
LinuxProcessProbeCreateResult CreateLinuxRecordedProcessProbe(
    const LinuxProcessProbeConfig&, IClock&) noexcept {
  return LinuxProcessProbeFailure{LinuxProcessReason::UnsupportedPlatform};
}
}
namespace rateguard::supervisor {
UnixHttpTransportCreateResult CreateUnixHttpTransport(const UnixHttpTransportConfig&, platform::IClock&) noexcept {
  return UnixHttpFailure{UnixHttpFailureReason::UnsupportedPlatform,false};
}
}

// Minimal unused interface stub, needed because the existing factory type owns a probe.

int main() {
  const std::array<std::pair<const char*, bool(*)()>,8> tests{{
    {"list_path_empty",TestListPathAndCompleteEmpty},
    {"row_issues_duplicates",TestRowsIssuesAndDuplicates},
    {"structural_failure_atomic",TestStructuralFailureHasNoPartialRows},
    {"name_resolution_404",TestNameResolutionAndNotFound},
    {"name_conflict_prevalidation",TestConflictAndInvalidBeforeIo},
    {"no_retry_final_gate",TestNoRetryAndFinalGate},
    {"retention_issue_caps",TestRetentionAndIssueCaps},
    {"cancel_and_404_cap",TestCancelAfterResponseAndBad404Cap},
  }};
  for (const auto& [name, test] : tests) { if (!test()) return 1; std::cout << "PASS " << name << '\n'; }
  return 0;
}
