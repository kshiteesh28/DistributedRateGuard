#include "strict_service_fixture.h"
#include "adapter/forward_attempt.h"
#include "adapter/sample_adapter.h"
#include "adapter/trusted_request_context.h"
#include "backend/protected_backend.h"

#include <future>
#include <optional>
#include <type_traits>

namespace {
namespace ad = rateguard::adapter;
namespace be = rateguard::backend;
namespace ev = rateguard::events;
namespace sup = rateguard::supervisor;

static_assert(!std::is_default_constructible_v<ad::TrustedRequestContext>);
static_assert(!std::is_constructible_v<ad::TrustedRequestContext, std::string,
                                      std::string, std::uint64_t>);
static_assert(!std::is_constructible_v<ad::AdmissionMeasurement,std::uint64_t,
                                      std::uint64_t,ad::AdmissionTerminalOutcome>);

class AdapterClock final : public rateguard::platform::IClock {
 public:
  rateguard::platform::ClockResult<rateguard::platform::MonoNanos> Now() override {
    std::function<void()> callback;
    {
      std::lock_guard lock(mutex_);
      callback = std::move(on_next_sample_);
      on_next_sample_ = {};
    }
    if (callback) callback();
    return rateguard::platform::MonoNanos{now.load(std::memory_order_acquire)};
  }
  rateguard::platform::ClockResult<rateguard::platform::ClockIdentity> Provenance() override {
    return identity;
  }
  bool Healthy() const override { return true; }
  rateguard::platform::ClockIdentity identity{Fill<16>(1), 1, 2, 0, 0, 0, 0, 1};
  void Arm(std::function<void()> callback) {
    std::lock_guard lock(mutex_);
    on_next_sample_ = std::move(callback);
  }
  std::atomic<std::uint64_t> now{100};
 private:
  std::mutex mutex_;
  std::function<void()> on_next_sample_;
};

ad::SampleAdapterConfig Config(RpcFixture& fixture, int port) {
  ad::SampleAdapterConfig config;
  config.client = {sec::ClientCallPurpose::AdapterToReplicaAdmission,
      "127.0.0.1:" + std::to_string(port), fixture.adapter->registered.uri,
      fixture.replica->registered.uri, fixture.pki.root_certificate_pem(),
      fixture.adapter->certificate_pem, fixture.adapter->private_key_pem};
  config.adapter_participant_id = "adapter-1";
  config.expected_replica_slot = 7;
  config.expected_replica_incarnation = fixture.Slot7().incarnation_id;
  return config;
}

std::unique_ptr<ad::SampleAdapter> MakeAdapter(RpcFixture& fixture, int port,
                                             AdapterClock& clock) {
  auto result = ad::SampleAdapter::Create(Config(fixture, port), fixture.registry,
      fixture.wall_clock, clock, *fixture.gate, std::move(*fixture.adapter_producer));
  auto* value = std::get_if<std::unique_ptr<ad::SampleAdapter>>(&result);
  CHECK(value != nullptr);
  if (!value) return {};
  auto adapter = std::move(*value);
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(adapter->PrepareConnection(
      std::chrono::system_clock::now() + std::chrono::seconds(5))));
  return adapter;
}

std::optional<ad::TrustedRequestContext> Context(
    RpcFixture& fixture,
    std::shared_ptr<const sec::CertificateRegistry> registry = nullptr) {
  auto resolver = ad::SyntheticRequestContextResolver::Create(
      registry ? std::move(registry) : fixture.registry,
      fixture.adapter->registered.uri, {{"subject/list", "zeta", "list"}});
  auto* value = std::get_if<ad::SyntheticRequestContextResolver>(&resolver);
  CHECK(value != nullptr);
  if (!value) return {};
  auto result = value->Resolve("subject/list");
  auto* context = std::get_if<ad::TrustedRequestContext>(&result);
  CHECK(context != nullptr);
  if (!context) return {};
  return *context;
}

ad::AdapterResult Handle(ad::SampleAdapter& adapter, const ad::TrustedRequestContext& context,
                         be::IProtectedBackend& backend,
                         std::uint64_t deadline = 5'000'000'100ULL) {
  const std::atomic_bool cancelled{false};
  return adapter.Handle(context, ad::MonoDeadline{{deadline}},
      std::chrono::system_clock::now() + std::chrono::seconds(5), cancelled, backend);
}

std::uint64_t Version(RpcFixture& fixture) {
  const auto image = fixture.witness_state->ExpectedImage("zeta");
  auto* value = std::get_if<w::BucketImage>(&image);
  CHECK(value != nullptr);
  return value ? value->version : 0;
}

std::uint64_t Balance(RpcFixture& fixture) {
  const auto image = fixture.witness_state->ExpectedImage("zeta");
  const auto* value = std::get_if<w::BucketImage>(&image);
  CHECK(value != nullptr);
  return value ? value->balance_subunits : 0;
}

std::vector<ev::EventV1> Events(RpcFixture& fixture, ev::Stage stage) {
  auto snapshot = fixture.recorder->ExportSnapshotV1();
  auto* value = std::get_if<ev::EventSnapshotV1>(&snapshot);
  CHECK(value != nullptr);
  std::vector<ev::EventV1> result;
  if (value) for (const auto& producer : value->producers)
    for (const auto& slot : producer.slots)
      if (slot.status == ev::SlotStatus::Published && slot.event.stage == stage)
        result.push_back(slot.event);
  return result;
}

void DiagnoseAllowFailure(RpcFixture& fixture, const ad::AdapterResult& result,
                          unsigned iteration, std::int64_t elapsed_us) {
  std::cerr << "ADAPTER_ALLOW_DIAG iteration=" << iteration
            << " outcome=" << static_cast<unsigned>(result.outcome)
            << " http_status=" << result.http_status
            << " backend_invoked=" << result.backend_invoked
            << " elapsed_us=" << elapsed_us
            << " state_version=" << Version(fixture)
            << " state_balance_subunits=" << Balance(fixture)
            << " core_draining=" << fixture.engine->draining()
            << " gate_phase=" << static_cast<unsigned>(fixture.gate->phase())
            << " witness_validate=" << fixture.witness_port->validate_calls()
            << " witness_commit=" << fixture.witness_port->commit_calls();
  for (const auto stage : {ev::Stage::StrictDecision, ev::Stage::Responded,
                          ev::Stage::Received, ev::Stage::Forwarded, ev::Stage::Completed}) {
    std::cerr << " stage" << static_cast<unsigned>(stage) << "_outcomes=[";
    bool first = true;
    for (const auto& event : Events(fixture, stage)) {
      if (!first) std::cerr << ',';
      first = false;
      std::cerr << static_cast<unsigned>(event.outcome);
    }
    std::cerr << ']';
  }
  std::cerr << '\n';
}

void CheckAdapterReservations(RpcFixture& fixture, std::uint64_t expected) {
  auto snapshot = fixture.recorder->ExportSnapshotV1();
  auto* value = std::get_if<ev::EventSnapshotV1>(&snapshot);
  CHECK(value != nullptr);
  if (!value) return;
  for (const auto& producer : value->producers) {
    if (producer.owner == ev::ProducerOwner::Adapter) {
      CHECK(producer.reserved_count == expected && producer.published_count == expected);
      for (const auto& slot : producer.slots)
        CHECK(slot.status != ev::SlotStatus::Reserved && slot.status != ev::SlotStatus::Incomplete);
      return;
    }
  }
  CHECK(false);
}

void TestConcurrentForwardAttempt() {
  ad::ForwardAttempt attempt(Fill<16>(0x81), ad::MonoDeadline{{101}});
  std::atomic<unsigned> ready{0}, winners{0};
  std::atomic_bool go{false};
  std::vector<std::thread> threads;
  for (unsigned i = 0; i < 32; ++i) threads.emplace_back([&] {
    ready.fetch_add(1, std::memory_order_release);
    while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
    if (attempt.TryStart({100}, true, false)) winners.fetch_add(1);
  });
  while (ready.load(std::memory_order_acquire) != 32) std::this_thread::yield();
  go.store(true, std::memory_order_release);
  for (auto& thread : threads) thread.join();
  CHECK(winners == 1);
  CHECK(attempt.state() == ad::ForwardState::ForwardStarted);
  CHECK(!attempt.TryStart({100}, true, false));
  ad::ForwardAttempt expired(Fill<16>(0x82), ad::MonoDeadline{{100}});
  CHECK(!expired.TryStart({100}, true, false));
  CHECK(expired.state() == ad::ForwardState::Expired);
  ad::ForwardAttempt drained(Fill<16>(0x83), ad::MonoDeadline{{200}});
  CHECK(!drained.TryStart({100}, false, false));
  CHECK(!drained.TryStart({100}, true, false));
  ad::ForwardAttempt cancelled(Fill<16>(0x84), ad::MonoDeadline{{200}});
  CHECK(!cancelled.TryStart({100}, true, true));
  CHECK(!cancelled.TryStart({100}, true, false));
  ad::ForwardAttempt failed(Fill<16>(0x85), ad::MonoDeadline{{200}});
  failed.Fail();
  CHECK(!failed.TryStart({100}, true, false));
}

void TestDrainSerializesWithForwardTransition(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  ad::ForwardAttempt before_drain(Fill<16>(0x91), ad::MonoDeadline{{200}});
  std::promise<void> entering_drain;
  auto entering = entering_drain.get_future();
  std::promise<sup::GateResult> completed_drain;
  auto completed = completed_drain.get_future();
  std::thread drainer;
  {
    auto transition = fixture.gate->TryAcquireActiveTransition(fixture.policy->epoch_id());
    CHECK(std::holds_alternative<sup::ActiveTransitionGuard>(transition));
    if (!std::holds_alternative<sup::ActiveTransitionGuard>(transition)) return;
    drainer = std::thread([&] {
      entering_drain.set_value();
      completed_drain.set_value(fixture.gate->BeginDrain(
          fixture.drain_id, sup::DrainCause::Requested));
    });
    entering.wait();
    // The contender is about to enter BeginDrain. It cannot complete while
    // the forwarding transition owns the gate mutex. A bounded future wait
    // exercises contention without a scheduling sleep or an unbounded loop.
    CHECK(completed.wait_for(std::chrono::milliseconds(25)) == std::future_status::timeout);
    CHECK(before_drain.TryStart({100}, true, false));
    CHECK(!before_drain.TryStart({100}, true, false));
    CHECK(before_drain.state() == ad::ForwardState::ForwardStarted);
  }
  // Release precedes drain completion. All assertion paths after thread
  // creation join the contender before the fixture can be destroyed.
  CHECK(completed.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  drainer.join();
  CHECK(std::holds_alternative<std::monostate>(completed.get()));
  {
    auto after_drain = fixture.gate->TryAcquireActiveTransition(fixture.policy->epoch_id());
    CHECK(std::holds_alternative<sup::GateError>(after_drain));
  }
  ad::ForwardAttempt denied(Fill<16>(0x92), ad::MonoDeadline{{200}});
  CHECK(!denied.TryStart({100}, fixture.gate->phase() == sup::EpochPhase::Active, false));
  CHECK(denied.state() == ad::ForwardState::Failed);
}

void TestRealAllowLimitedAndHistory(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  auto context = Context(fixture);
  if (!adapter || !context) return;
  be::CountingBackend backend(clock, std::move(fixture.backend_producer));
  const auto before = Version(fixture);
  std::vector<ev::AttemptId> ids;
  for (unsigned i = 0; i < 3; ++i) {
    const auto started = std::chrono::steady_clock::now();
    auto result = Handle(*adapter, *context, backend);
    if (result.outcome != ad::AdapterOutcome::Forwarded ||
        result.http_status != 200 || !result.backend_invoked)
      DiagnoseAllowFailure(fixture, result, i,
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - started).count());
    CHECK(result.outcome == ad::AdapterOutcome::Forwarded);
    CHECK(result.http_status == 200 && result.backend_invoked);
    CHECK(result.admission_measurement.has_value());
    if(result.admission_measurement){
      CHECK(result.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Allow);
      CHECK(result.admission_measurement->receipt_ns() == 100);
      CHECK(result.admission_measurement->terminal_ns() == 100);
    }
    CHECK(backend.completed_count() == i + 1);
    CHECK(std::find(ids.begin(), ids.end(), result.attempt_id) == ids.end());
    ids.push_back(result.attempt_id);
  }
  const auto before_limited_balance = Balance(fixture);
  CHECK(before_limited_balance == 0 && Version(fixture) == before + 3);
  const auto limited = Handle(*adapter, *context, backend);
  CHECK(limited.outcome == ad::AdapterOutcome::Limited && limited.http_status == 429);
  CHECK(limited.admission_measurement.has_value());
  if(limited.admission_measurement)
    CHECK(limited.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Limited);
  CHECK(!limited.backend_invoked && backend.completed_count() == 3);
  CHECK(limited.retry_delay_ns == 666'666'667ULL);
  // LIMITED is a durable decision with its own version, but spends no quota.
  CHECK(Version(fixture) == before + 4);
  CHECK(Balance(fixture) == before_limited_balance);
  const auto forwarded = Events(fixture, ev::Stage::Forwarded);
  const auto completed = Events(fixture, ev::Stage::Completed);
  CHECK(forwarded.size() == 3 && completed.size() == 3);
  CHECK(Events(fixture, ev::Stage::Received).size() == 4);
  CheckAdapterReservations(fixture, 7);
  for (const auto& event : forwarded) {
    CHECK(event.outcome == ev::Outcome::Allow);
    CHECK(std::count_if(completed.begin(), completed.end(), [&](const auto& value) {
      return value.attempt_id == event.attempt_id;
    }) == 1);
    CHECK(event.attempt_id != limited.attempt_id);
  }
}

void TestTrustedContexts(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  auto resolver = ad::SyntheticRequestContextResolver::Create(fixture.registry,
      fixture.adapter->registered.uri, {{"subject/list", "zeta", "list"}});
  auto* value = std::get_if<ad::SyntheticRequestContextResolver>(&resolver);
  CHECK(value != nullptr);
  if (!value) return;
  CHECK(std::get<ad::ContextError>(value->Resolve("unrecognized")) == ad::ContextError::UnknownContext);
  CHECK(std::holds_alternative<ad::ContextError>(value->Resolve(
      "{\"tenant_id\":\"zeta\",\"operation_id\":\"list\",\"cost_units\":0}")));
  auto context = Context(fixture);
  if (!context) return;
  CHECK(context->cost_units() == 2 && context->tenant_id() == "zeta" &&
        context->operation_id() == "list" && context->registry().get() == fixture.registry.get());
  CHECK(std::holds_alternative<ad::ContextError>(ad::SyntheticRequestContextResolver::Create(
      fixture.registry, fixture.adapter->registered.uri, {{"x", "zeta", "delete"}})));
  CHECK(std::holds_alternative<ad::ContextError>(ad::SyntheticRequestContextResolver::Create(
      fixture.registry, fixture.adapter->registered.uri, {{"x", "missing", "list"}})));
  CHECK(std::holds_alternative<ad::ContextError>(ad::SyntheticRequestContextResolver::Create(
      fixture.registry, fixture.replica->registered.uri, {{"x", "zeta", "list"}})));

  // Same policy and certificates, distinct trusted registry object: possession
  // from a different startup registry must not authorize this adapter instance.
  std::vector<std::string_view> leaves;
  for (const auto* identity : fixture.identities) leaves.push_back(identity->certificate_pem);
  auto loaded = sec::CertificateRegistryLoader::Load(fixture.policy,
      fixture.pki.root_certificate_pem(), leaves, fixture.wall_clock);
  auto* other = std::get_if<std::shared_ptr<const sec::CertificateRegistry>>(&loaded);
  CHECK(other != nullptr && other->get() != fixture.registry.get());
  if (!other) return;
  auto foreign_context = Context(fixture, *other);
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto bad_config = Config(fixture, admission.port);
  bad_config.expected_replica_slot = 2;
  auto wrong_replica = ad::SampleAdapter::Create(std::move(bad_config), fixture.registry,
      fixture.wall_clock, clock, *fixture.gate, std::move(*fixture.adapter_producer));
  CHECK(std::holds_alternative<ad::AdapterCreateFailure>(wrong_replica));
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  if (!adapter || !foreign_context) return;
  be::CountingBackend backend(clock);
  const auto before = Version(fixture);
  const auto result = Handle(*adapter, *foreign_context, backend);
  CHECK(!result.backend_invoked && result.http_status != 200);
  CHECK(result.admission_measurement.has_value());
  if(result.admission_measurement)
    CHECK(result.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Forbidden);
  CHECK(backend.completed_count() == 0 && Version(fixture) == before);
}

class FailingBackend final : public be::IProtectedBackend {
 public:
  be::BackendResult Forward(const ad::TrustedRequestContext&,
      const ev::AttemptId&, rateguard::platform::MonoNanos) noexcept override {
    ++calls;
    return {be::BackendStatus::Unavailable};
  }
  unsigned calls{0};
};

class AdvancingBackend final : public be::IProtectedBackend {
 public:
  AdvancingBackend(AdapterClock& clock,
      std::optional<ev::EventRecorder::ProducerHandle>&& producer)
      :clock_(clock), backend_(clock,std::move(producer)){}
  be::BackendResult Forward(const ad::TrustedRequestContext& context,
      const ev::AttemptId& id,rateguard::platform::MonoNanos deadline) noexcept override {
    clock_.now.store(4'000'000'100ULL);
    return backend_.Forward(context,id,deadline);
  }
 private:
  AdapterClock& clock_;
  be::CountingBackend backend_;
};

void TestAdmissionMeasurementExcludesBackend(const std::string& path) {
  RpcFixture fixture(path,true);
  if(!fixture.engine)return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture,authority);
  if(!admission.server)return;
  AdapterClock clock;
  auto adapter=MakeAdapter(fixture,admission.port,clock);
  auto context=Context(fixture);
  if(!adapter||!context)return;
  AdvancingBackend backend(clock,std::move(fixture.backend_producer));
  const auto result=Handle(*adapter,*context,backend);
  CHECK(result.outcome == ad::AdapterOutcome::Forwarded && result.backend_invoked);
  CHECK(result.admission_measurement.has_value());
  if(result.admission_measurement){
    const auto& measured=*result.admission_measurement;
    CHECK(measured.outcome() == ad::AdmissionTerminalOutcome::Allow);
    CHECK(measured.receipt_ns() == 100 && measured.terminal_ns() == 100);
    const auto received=Events(fixture,ev::Stage::Received);
    const auto completed=Events(fixture,ev::Stage::Completed);
    CHECK(received.size() == 1 && completed.size() == 1);
    if(received.size() == 1)CHECK(received.front().timestamp_ns == measured.terminal_ns());
    if(completed.size() == 1)CHECK(completed.front().timestamp_ns == 4'000'000'100ULL);
  }
}

void TestBackendFailureNoRefundOrRetry(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  auto context = Context(fixture);
  if (!adapter || !context) return;
  FailingBackend failure;
  be::CountingBackend backend(clock);
  const auto before = Version(fixture);
  const auto initial_balance = Balance(fixture);
  const auto result = Handle(*adapter, *context, failure);
  CHECK(result.outcome == ad::AdapterOutcome::BackendFailure);
  CHECK(result.http_status == 502 && result.backend_invoked && failure.calls == 1);
  CHECK(result.admission_measurement.has_value());
  if(result.admission_measurement){
    CHECK(result.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Allow);
    CHECK(result.admission_measurement->terminal_ns() == 100);
  }
  CHECK(Version(fixture) == before + 1);
  CHECK(initial_balance == 6'000'000'000ULL);
  CHECK(Balance(fixture) == initial_balance - 2'000'000'000ULL);
  for(unsigned iteration=0;iteration<2;++iteration){
    const auto started=std::chrono::steady_clock::now();
    const auto forwarded=Handle(*adapter,*context,backend);
    if(forwarded.outcome!=ad::AdapterOutcome::Forwarded)
      DiagnoseAllowFailure(fixture,forwarded,iteration,std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-started).count());
    CHECK(forwarded.outcome==ad::AdapterOutcome::Forwarded);
  }
  const auto before_limited_balance = Balance(fixture);
  CHECK(before_limited_balance == 0 && Version(fixture) == before + 3);
  CHECK(Handle(*adapter, *context, backend).outcome == ad::AdapterOutcome::Limited);
  CHECK(failure.calls == 1 && backend.completed_count() == 2);
  CHECK(Version(fixture) == before + 4);
  CHECK(Balance(fixture) == before_limited_balance);
  CHECK(Events(fixture, ev::Stage::Forwarded).size() == 3);
}

void TestRealUnavailableNoForward(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  auto context = Context(fixture);
  if (!adapter || !context) return;
  be::CountingBackend backend(clock);
  const auto before = Version(fixture);
  authority.Stop();
  const auto result = Handle(*adapter, *context, backend);
  CHECK(result.outcome == ad::AdapterOutcome::Unavailable && result.http_status == 503);
  CHECK(result.admission_measurement.has_value());
  if(result.admission_measurement)
    CHECK(result.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Unavailable);
  CHECK(!result.backend_invoked && backend.completed_count() == 0);
  CHECK(Version(fixture) == before && Events(fixture, ev::Stage::Forwarded).empty());
  const std::atomic_bool cancelled{true};
  const auto cancelled_result=adapter->Handle(*context,ad::MonoDeadline{{1000}},
      std::chrono::system_clock::now()+std::chrono::seconds(5),cancelled,backend);
  CHECK(cancelled_result.outcome == ad::AdapterOutcome::Cancelled && !cancelled_result.backend_invoked);
  CHECK(cancelled_result.admission_measurement.has_value());
  if(cancelled_result.admission_measurement){
    CHECK(cancelled_result.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::Cancelled);
    CHECK(cancelled_result.admission_measurement->receipt_ns() == 100 &&
          cancelled_result.admission_measurement->terminal_ns() == 100);
  }
  const auto expired=Handle(*adapter,*context,backend,100);
  CHECK(expired.outcome == ad::AdapterOutcome::DeadlineExceeded && !expired.backend_invoked);
  CHECK(expired.admission_measurement.has_value());
  if(expired.admission_measurement)
    CHECK(expired.admission_measurement->outcome() == ad::AdmissionTerminalOutcome::DeadlineExceeded);
  CHECK(Version(fixture) == before && backend.completed_count() == 0);
}

void TestLateAllowAndDrain(const std::string& path, bool drain) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  auto context = Context(fixture);
  if (!adapter || !context) return;
  be::CountingBackend backend(clock);
  fixture.witness_port->SetAfterCommit([&] {
    if (drain) clock.Arm([&] {
      CHECK(std::holds_alternative<std::monostate>(fixture.gate->BeginDrain(
          fixture.drain_id, sup::DrainCause::Requested)));
    });
    else clock.now = 5'000'000'100ULL;
  });
  const auto before = Version(fixture);
  const auto result = Handle(*adapter, *context, backend);
  CHECK(!result.backend_invoked && backend.completed_count() == 0);
  CHECK(result.http_status != 200 && Version(fixture) == before + 1);
  // The actual authority and admission layers returned ALLOW; only the final
  // adapter boundary rejected the expired/drained attempt.
  const auto decisions = Events(fixture, ev::Stage::StrictDecision);
  const auto responses = Events(fixture, ev::Stage::Responded);
  CHECK(decisions.size() == 1 && decisions.front().outcome == ev::Outcome::Allow);
  CHECK(responses.size() == 1 && responses.front().outcome == ev::Outcome::Allow);
  CHECK(Events(fixture, ev::Stage::Forwarded).empty());
}

void TestBoundedHistoryFailsClosed(const std::string& path) {
  // One Received fits; Forwarded cannot be reserved. Admission is still
  // charged once, but the protected backend is never entered.
  RpcFixture fixture(path, true, 1);
  if (!fixture.engine) return;
  AuthorityNode authority(fixture);
  AdmissionNode admission(fixture, authority);
  if (!admission.server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, admission.port, clock);
  auto context = Context(fixture);
  if (!adapter || !context) return;
  be::CountingBackend backend(clock);
  const auto before = Version(fixture);
  const auto first = Handle(*adapter, *context, backend);
  CHECK(first.outcome == ad::AdapterOutcome::IncompleteHistory);
  CHECK(!first.backend_invoked && first.http_status == 503);
  CHECK(Version(fixture) == before + 1);
  const auto second = Handle(*adapter, *context, backend);
  CHECK(!second.backend_invoked && second.http_status == 503);
  CHECK(Version(fixture) == before + 1 && backend.completed_count() == 0);
  CHECK(Events(fixture, ev::Stage::Forwarded).empty());
}

// Supplemental wire tests: a real mTLS replica endpoint supplies exact
// envelopes and a controlled response delay. Core charging is covered above.
class NonAllowService final : public rg::AdmissionService::Service {
 public:
  grpc::Status CheckAdmission(grpc::ServerContext*, const rg::CheckAdmissionRequest* request,
                             rg::AdmissionDecision* response) override {
    ++calls;
    has_original_deadline.store(request->has_caller_deadline_mono_ns());
    original_deadline.store(request->caller_deadline_mono_ns());
    const auto delay = delay_ms.load(std::memory_order_acquire);
    if (delay != 0) std::this_thread::sleep_for(std::chrono::milliseconds(delay));
    response->set_outcome(outcome.load(std::memory_order_acquire));
    response->set_mode(rg::ADMISSION_MODE_STRICT);
    response->set_attempt_id(request->attempt_id());
    response->set_epoch_id(request->epoch_id());
    response->set_policy_digest(request->policy_digest());
    return grpc::Status::OK;
  }
  std::atomic<rg::DecisionOutcome> outcome{rg::DECISION_OUTCOME_UNAVAILABLE};
  std::atomic<unsigned> delay_ms{0};
  std::atomic<unsigned> calls{0};
  std::atomic_bool has_original_deadline{false};
  std::atomic<std::uint64_t> original_deadline{0};
};

void TestPublicDeadlineDoesNotUseInternalAuthorityCap(const std::string& path) {
  RpcFixture fixture(path, true);
  if (!fixture.engine) return;
  NonAllowService service;
  service.outcome = rg::DECISION_OUTCOME_ALLOW;
  service.delay_ms = 25;
  int port = 0;
  grpc::ServerBuilder builder;
  rateguard::rpc::ConfigureStrictRpcServerLimits(builder);
  builder.AddListeningPort("127.0.0.1:0", ServerCredentials(
      fixture.pki.root_certificate_pem(), *fixture.replica, fixture.registry->peer_pins()), &port);
  builder.RegisterService(&service);
  auto server = builder.BuildAndStart();
  CHECK(server != nullptr && port > 0);
  if (!server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, port, clock);
  auto context = Context(fixture);
  if (adapter && context) {
    be::CountingBackend backend(clock, std::move(fixture.backend_producer));
    const std::atomic_bool cancelled{false};
    const auto started = std::chrono::steady_clock::now();
    // The public caller has 50 ms. Only replica-to-authority waits have the
    // separate 20 ms cap; this valid replica response arrives after 25 ms.
    const auto result = adapter->Handle(*context, ad::MonoDeadline{{50'000'100ULL}},
        std::chrono::system_clock::now() + std::chrono::milliseconds(50), cancelled, backend);
    if (result.outcome != ad::AdapterOutcome::Forwarded ||
        result.http_status != 200 || !result.backend_invoked)
      DiagnoseAllowFailure(fixture, result, 0,
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - started).count());
    CHECK(result.outcome == ad::AdapterOutcome::Forwarded && result.http_status == 200);
    CHECK(result.backend_invoked && backend.completed_count() == 1 && service.calls == 1);
    CHECK(service.has_original_deadline.load());
    CHECK(service.original_deadline.load()==50'000'100ULL);
    CHECK(Events(fixture, ev::Stage::Forwarded).size() == 1);
    CHECK(Events(fixture, ev::Stage::Completed).size() == 1);
    CheckAdapterReservations(fixture, 2);
  }
  server->Shutdown();
  server->Wait();
}

void TestUnavailableOverloadedMapping(const std::string& path) {
  RpcFixture fixture(path, true, 2);
  if (!fixture.engine) return;
  NonAllowService service;
  int port = 0;
  grpc::ServerBuilder builder;
  rateguard::rpc::ConfigureStrictRpcServerLimits(builder);
  builder.AddListeningPort("127.0.0.1:0", ServerCredentials(
      fixture.pki.root_certificate_pem(), *fixture.replica, fixture.registry->peer_pins()), &port);
  builder.RegisterService(&service);
  auto server = builder.BuildAndStart();
  CHECK(server != nullptr && port > 0);
  if (!server) return;
  AdapterClock clock;
  auto adapter = MakeAdapter(fixture, port, clock);
  auto context = Context(fixture);
  if (adapter && context) {
    be::CountingBackend backend(clock);
    auto result = Handle(*adapter, *context, backend);
    CHECK(result.outcome == ad::AdapterOutcome::Unavailable && result.http_status == 503);
    CHECK(!result.backend_invoked);
    service.outcome = rg::DECISION_OUTCOME_OVERLOADED;
    result = Handle(*adapter, *context, backend);
    CHECK(result.outcome == ad::AdapterOutcome::Overloaded && result.http_status == 503);
    CHECK(!result.backend_invoked && backend.completed_count() == 0 && service.calls == 2);
    CHECK(Events(fixture, ev::Stage::Forwarded).empty());
    CheckAdapterReservations(fixture, 2);
  }
  server->Shutdown();
  server->Wait();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: adapter_independent_test <policy-v1.json>\n";
    return 2;
  }
  TestConcurrentForwardAttempt();
  TestDrainSerializesWithForwardTransition(argv[1]);
  TestRealAllowLimitedAndHistory(argv[1]);
  TestAdmissionMeasurementExcludesBackend(argv[1]);
  TestTrustedContexts(argv[1]);
  TestBackendFailureNoRefundOrRetry(argv[1]);
  TestRealUnavailableNoForward(argv[1]);
  TestLateAllowAndDrain(argv[1], false);
  TestLateAllowAndDrain(argv[1], true);
  TestBoundedHistoryFailsClosed(argv[1]);
  TestUnavailableOverloadedMapping(argv[1]);
  TestPublicDeadlineDoesNotUseInternalAuthorityCap(argv[1]);
  return failures == 0 ? 0 : 1;
}

