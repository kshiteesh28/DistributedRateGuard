#include "runtime/forwarded_barrier.h"
#include <stdexcept>
#include <thread>
#include <vector>

namespace rt=rateguard::runtime;
namespace ad=rateguard::adapter;
namespace sup=rateguard::supervisor;
namespace pf=rateguard::platform;
void Check(bool value){if(!value)throw std::runtime_error("forwarded barrier check failed");}

class Clock final:public pf::IClock {
 public:
  pf::ClockResult<pf::MonoNanos> Now() override {
    ++samples;
    if(fail_sample)return pf::ClockFailure{};
    if(fail_after_sample)healthy=false;
    return pf::MonoNanos{now};
  }
  pf::ClockResult<pf::ClockIdentity> Provenance() override {
    if(fail_provenance)return pf::ClockFailure{};
    return identity;
  }
  bool Healthy() const override{return healthy;}
  pf::ClockIdentity identity{{},1,2,0,0,0,0,1};
  bool healthy=true,fail_sample=false,fail_provenance=false,fail_after_sample=false;
  std::uint64_t now=42,samples=0;
};

sup::EpochCandidate Candidate(Clock& clock){
  sup::EpochCandidate result{};
  result.epoch_id.fill(1);
  result.policy_digest.fill(2);
  result.authority_incarnation.fill(3);
  clock.identity.boot_uuid.fill(4);
  result.clock_identity=clock.identity;
  sup::Participant adapter{};
  adapter.role=sup::ParticipantRole::Adapter;
  adapter.participant_id="adapter00";
  result.participants.push_back(adapter);
  return result;
}
nlohmann::json Status(const sup::EpochCandidate& candidate,std::uint64_t count=1){
  return {{"healthy",true},{"state","ACTIVE"},{"role","adapter"},
      {"participant_id","adapter00"},{"epoch_id",rt::ForwardedEpochHex(candidate.epoch_id)},
      {"policy_digest",rt::ForwardedEpochHex(candidate.policy_digest)},
      {"generated",std::uint64_t{100}},
      {"trace_progress",{{"confirmed_forwarded",count}}}};
}

int main(){
  // Production counter accepts only real successful final results, never an
  // ALLOW-sized request count, LIMITED, transport error or backend failure.
  rt::ConfirmedForwardedCounter counter;
  for(const auto outcome:{ad::AdapterOutcome::Limited,ad::AdapterOutcome::Unavailable,
      ad::AdapterOutcome::BackendFailure,ad::AdapterOutcome::IncompleteHistory,
      ad::AdapterOutcome::DeadlineExceeded,ad::AdapterOutcome::Cancelled}){
    Check(counter.Record(outcome));Check(counter.value()==0);
  }
  std::vector<std::thread> workers;
  for(unsigned thread=0;thread<4;++thread)workers.emplace_back([&]{
    for(unsigned i=0;i<1000;++i)Check(counter.Record(ad::AdapterOutcome::Forwarded));
  });
  for(auto& worker:workers)worker.join();
  Check(counter.value()==4000);
  for(std::uint64_t i=4000;i<rt::kMaxConfirmedForwarded;++i)
    Check(counter.Record(ad::AdapterOutcome::Forwarded));
  Check(!counter.Record(ad::AdapterOutcome::Forwarded));
  Check(counter.value()==rt::kMaxConfirmedForwarded);

  Clock clock;
  auto candidate=Candidate(clock);
  const auto participant=candidate.participants.front();
  std::optional<std::array<std::uint8_t,16>> emitted;
  auto generated_only=Status(candidate);
  generated_only["trace_progress"].erase("confirmed_forwarded");
  Check(std::holds_alternative<std::monostate>(rt::ObserveConfirmedForwarded(
      candidate,participant,generated_only,clock,emitted)));
  Check(std::holds_alternative<std::monostate>(rt::ObserveConfirmedForwarded(
      candidate,participant,Status(candidate,0),clock,emitted)));
  Check(!emitted && clock.samples==0);

  const auto first=rt::ObserveConfirmedForwarded(candidate,participant,Status(candidate),clock,emitted);
  Check(std::holds_alternative<rt::ConfirmedForwardedObservation>(first));
  const auto& observed=std::get<rt::ConfirmedForwardedObservation>(first);
  Check(observed.count==1 && observed.observed_ns==42 && observed.epoch_id==candidate.epoch_id);
  Check(rt::ForwardedObservationJson(observed).at("status")=="forwarded_observed");
  Check(rt::ForwardedObservationJson(observed).at("clock_identity").at("clock_id")==1);
  Check(std::holds_alternative<std::monostate>(rt::ObserveConfirmedForwarded(
      candidate,participant,Status(candidate,2),clock,emitted)));
  Check(clock.samples==1);
  auto next=candidate;
  next.epoch_id.fill(5);
  Check(std::holds_alternative<rt::ForwardedBarrierFailure>(rt::ObserveConfirmedForwarded(
      next,participant,Status(candidate),clock,emitted)));
  Check(emitted && *emitted==candidate.epoch_id);
  Check(std::holds_alternative<rt::ConfirmedForwardedObservation>(rt::ObserveConfirmedForwarded(
      next,participant,Status(next),clock,emitted)));
  Check(emitted && *emitted==next.epoch_id);

  for(unsigned change=0;change<7;++change){
    auto invalid=Status(candidate);
    if(change==0)invalid["trace_progress"]["confirmed_forwarded"]=true;
    if(change==1)invalid["trace_progress"]["confirmed_forwarded"]=rt::kMaxConfirmedForwarded+1;
    if(change==2)invalid["participant_id"]="unregistered";
    if(change==3)invalid["healthy"]=false;
    if(change==4)invalid["state"]="DRAINED";
    if(change==5)invalid["policy_digest"]=std::string(64,'0');
    if(change==6)invalid["trace_progress"]["confirmed_forwarded"]=-1;
    emitted.reset();
    Check(std::holds_alternative<rt::ForwardedBarrierFailure>(rt::ObserveConfirmedForwarded(
        candidate,participant,invalid,clock,emitted)));
    Check(!emitted);
  }
  for(unsigned change=0;change<7;++change){
    Clock bad;
    auto c=Candidate(bad);
    if(change==0)bad.healthy=false;
    if(change==1)bad.identity.namespace_inode=3;
    if(change==2)bad.fail_provenance=true;
    if(change==3)bad.fail_sample=true;
    if(change==4)bad.now=0;
    if(change==5)bad.fail_after_sample=true;
    if(change==6)c.clock_identity.clock_id=0;
    emitted.reset();
    Check(std::holds_alternative<rt::ForwardedBarrierFailure>(rt::ObserveConfirmedForwarded(
        c,c.participants.front(),Status(c),bad,emitted)));
    Check(!emitted);
  }
}
