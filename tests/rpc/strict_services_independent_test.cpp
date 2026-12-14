#include "strict_service_fixture.h"

namespace {

rg::CheckAdmissionRequest StrictRequest(const RpcFixture& fixture,
                                         std::string tenant = "zeta",
                                         std::string operation = "list",
                                         unsigned char attempt_byte = 0xA5);

grpc::Status RawAuthorityCallAs(RpcFixture& fixture, int port,
                                const sec::test::EphemeralIdentity& client_identity,
                                const rg::CheckAdmissionRequest& request) {
  grpc::experimental::TlsChannelCredentialsOptions options;
  options.set_certificate_provider(
      Provider(fixture.pki.root_certificate_pem(), client_identity));
  options.watch_root_certs();
  options.watch_identity_key_cert_pairs();
  options.set_verify_server_certs(true);
  options.set_check_call_host(false);
  options.set_certificate_verifier(
      grpc::experimental::ExternalCertificateVerifier::Create<sec::PinnedPeerVerifier>(
          fixture.registry->peer_pins(), sec::ExpectedPeer{
              fixture.authority->registered.uri,
              fixture.authority->registered.leaf_der_sha256,
              fixture.authority->registered.role}));
  auto credentials = grpc::experimental::TlsCredentials(options);
  CHECK(credentials != nullptr);
  if (!credentials) return {grpc::StatusCode::INTERNAL, "TLS credentials unavailable"};
  grpc::ChannelArguments args;
  args.SetInt("grpc.enable_retries", 0);
  args.SetInt("grpc.experimental.enable_hedging", 0);
  auto channel = grpc::CreateCustomChannel(
      "127.0.0.1:" + std::to_string(port), credentials, args);
  if (!channel) return {grpc::StatusCode::INTERNAL, "channel unavailable"};
  auto stub = rg::AuthorityService::NewStub(channel);
  grpc::ClientContext context;
  context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
  rg::AdmissionDecision response;
  return stub->StrictCheck(&context, request, &response);
}

// Failure-only, bounded observations. Keep transport/application results and
// durable test state distinct; never print credentials, IDs or status messages.
void ReportTwoHopFailure(
    const char* phase, unsigned iteration, const RpcFixture& fixture,
    const rg::CheckAdmissionRequest& request,
    const sec::PinnedClientCallResult<rg::AdmissionDecision>& result,
    std::chrono::steady_clock::duration elapsed) {
  const auto* invoked = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&result);
  const auto* not_sent = std::get_if<sec::NotSent>(&result);
  int transport_code = -1;
  int outcome_code = -1;
  int mode_code = -1;
  int not_sent_reason = -1;
  bool attempt_matches = false;
  bool epoch_matches = false;
  bool policy_matches = false;
  std::uint64_t retry_ns = std::numeric_limits<std::uint64_t>::max();
  if (not_sent != nullptr)
    not_sent_reason = static_cast<int>(not_sent->failure.reason);
  if (invoked != nullptr) {
    if (invoked->has_transport_status())
      transport_code = static_cast<int>(invoked->transport_status()->error_code());
    const auto& response = invoked->raw_response();
    outcome_code = static_cast<int>(response.outcome());
    mode_code = static_cast<int>(response.mode());
    attempt_matches = response.attempt_id() == request.attempt_id();
    epoch_matches = response.epoch_id() == request.epoch_id();
    policy_matches = response.policy_digest() == request.policy_digest();
    if (response.has_retry_delay_ns()) retry_ns = response.retry_delay_ns();
  }
  const auto image_result = fixture.witness_state->ExpectedImage("zeta");
  std::uint64_t state_version = std::numeric_limits<std::uint64_t>::max();
  std::uint64_t state_balance = std::numeric_limits<std::uint64_t>::max();
  int state_error = -1;
  if (const auto* image = std::get_if<w::BucketImage>(&image_result)) {
    state_version = image->version;
    state_balance = image->balance_subunits;
  } else if (const auto* error = std::get_if<w::Error>(&image_result)) {
    state_error = static_cast<int>(*error);
  }
  std::cerr << "TWO_HOP_CALL_DIAG phase=" << phase << " iteration=" << iteration
            << " elapsed_us=" << std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count()
            << " invoked=" << (invoked != nullptr)
            << " not_sent_reason=" << not_sent_reason
            << " transport_code=" << transport_code
            << " outcome=" << outcome_code << " mode=" << mode_code
            << " attempt_matches=" << attempt_matches << " epoch_matches=" << epoch_matches
            << " policy_matches=" << policy_matches << " retry_ns=" << retry_ns
            << " draining=" << fixture.engine->draining()
            << " witness_validate_calls=" << fixture.witness_port->validate_calls()
            << " witness_commit_calls=" << fixture.witness_port->commit_calls()
            << " witness_abort_calls=" << fixture.witness_port->abort_calls()
            << " state_version=" << state_version
            << " state_balance_subunits=" << state_balance
            << " state_error=" << state_error << '\n';
}

void TestAdapterAdmissionEndToEnd(const std::string& policy_path) {
  RpcFixture fixture(policy_path);
  CHECK(fixture.engine != nullptr && fixture.witness_state != nullptr);
  if (!fixture.engine || !fixture.witness_state) return;
  AuthorityNode authority_server(fixture);
  if (!authority_server.server) return;
  AdmissionNode admission_server(fixture, authority_server);
  if (!admission_server.server) return;
  WallClock adapter_clock(fixture.wall_now);
  sec::PinnedPeerClientConfig adapter_config{
      sec::ClientCallPurpose::AdapterToReplicaAdmission,
      "127.0.0.1:" + std::to_string(admission_server.port),
      fixture.adapter->registered.uri, fixture.replica->registered.uri,
      fixture.pki.root_certificate_pem(), fixture.adapter->certificate_pem,
      fixture.adapter->private_key_pem};
  auto adapter_result = sec::PinnedPeerRpcClient::Create(
      std::move(adapter_config), fixture.registry, adapter_clock);
  auto* adapter = std::get_if<sec::PinnedPeerRpcClient>(&adapter_result);
  CHECK(adapter != nullptr);
  if (adapter == nullptr) return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(adapter->PrepareConnection(
      std::chrono::system_clock::now() + std::chrono::seconds(5))));

  auto request = StrictRequest(fixture);
  for (unsigned i = 0; i < 3; ++i) {
    const auto started = std::chrono::steady_clock::now();
    auto call = adapter->CheckAdmission(
        request, std::chrono::system_clock::now() + std::chrono::seconds(5));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    const auto* invoked = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
    const bool allow_ok = invoked != nullptr && invoked->has_transport_status() &&
          invoked->transport_status()->ok() &&
          invoked->raw_response().outcome() == rg::DECISION_OUTCOME_ALLOW &&
          invoked->raw_response().mode() == rg::ADMISSION_MODE_STRICT &&
          invoked->raw_response().attempt_id() == request.attempt_id() &&
          invoked->raw_response().epoch_id() == request.epoch_id() &&
          invoked->raw_response().policy_digest() == request.policy_digest();
    if (!allow_ok) ReportTwoHopFailure("allow", i, fixture, request, call, elapsed);
    CHECK(allow_ok);
    if (invoked != nullptr && invoked->has_transport_status() &&
        invoked->transport_status()->ok() &&
        invoked->raw_response().outcome() == rg::DECISION_OUTCOME_ALLOW) {
      const auto guarded = adapter->ValidateBeforeForward(*invoked);
      CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(guarded));
    }
    request.set_attempt_id(std::string(16, static_cast<char>(0xD0U + i)));
  }
  request.set_attempt_id(std::string(16, static_cast<char>(0xE1)));
  const auto limited_started = std::chrono::steady_clock::now();
  auto limited = adapter->CheckAdmission(
      request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto limited_elapsed = std::chrono::steady_clock::now() - limited_started;
  const auto* limited_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&limited);
  const bool limited_ok = limited_call != nullptr && limited_call->has_transport_status() &&
        limited_call->transport_status()->ok() &&
        limited_call->raw_response().outcome() == rg::DECISION_OUTCOME_LIMITED &&
        limited_call->raw_response().has_retry_delay_ns() &&
        limited_call->raw_response().retry_delay_ns() == 666'666'667ULL;
  if (!limited_ok) ReportTwoHopFailure("limited", 0, fixture, request, limited, limited_elapsed);
  CHECK(limited_ok);
  // LIMITED does not enter the adapter's pre-forward path.

  const auto before = fixture.witness_state->ExpectedImage("zeta");
  auto unauthorized = StrictRequest(fixture, "zeta", "delete", 0xE2);
  auto denied = adapter->CheckAdmission(
      unauthorized, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* denied_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&denied);
  CHECK(denied_call != nullptr && denied_call->has_transport_status() &&
        denied_call->transport_status()->error_code() == grpc::StatusCode::PERMISSION_DENIED);
  const auto after = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before) &&
        std::holds_alternative<w::BucketImage>(after));
  if (const auto* old_image = std::get_if<w::BucketImage>(&before)) {
    const auto& new_image = std::get<w::BucketImage>(after);
    CHECK(old_image->version == new_image.version &&
          old_image->balance_subunits == new_image.balance_subunits);
  }

  const auto before_unknown = fixture.witness_state->ExpectedImage("zeta");
  auto unknown = StrictRequest(fixture, "tenant-not-configured", "list", 0xE3);
  auto unknown_result = adapter->CheckAdmission(
      unknown, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* unknown_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&unknown_result);
  CHECK(unknown_call != nullptr && unknown_call->has_transport_status() &&
        unknown_call->transport_status()->error_code() == grpc::StatusCode::INVALID_ARGUMENT);

  auto stale = StrictRequest(fixture, "zeta", "list", 0xE4);
  stale.set_epoch_id(std::string(16, static_cast<char>(0xEE)));
  auto stale_result = adapter->CheckAdmission(
      stale, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* stale_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&stale_result);
  CHECK(stale_call != nullptr && stale_call->has_transport_status() &&
        stale_call->transport_status()->error_code() == grpc::StatusCode::INVALID_ARGUMENT);
  const auto after_invalid = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before_unknown) &&
        std::holds_alternative<w::BucketImage>(after_invalid));
  if (const auto* old_image = std::get_if<w::BucketImage>(&before_unknown)) {
    const auto& new_image = std::get<w::BucketImage>(after_invalid);
    CHECK(old_image->version == new_image.version &&
          old_image->balance_subunits == new_image.balance_subunits);
  }

  // The upstream witness commits, then the deliberately delayed response
  // misses the internal RPC deadline. The adapter receives no ALLOW although
  // the durable state advances exactly once; this is an uncertain response.
  fixture.witness_port->SetAfterCommit([] {
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
  });
  const auto before_lost_response = fixture.witness_state->ExpectedImage("zeta");
  auto uncertain_request = StrictRequest(fixture, "zeta", "list", 0xE5);
  const auto uncertain_started = std::chrono::steady_clock::now();
  auto uncertain = adapter->CheckAdmission(
      uncertain_request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto uncertain_elapsed = std::chrono::steady_clock::now() - uncertain_started;
  const auto* uncertain_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&uncertain);
  const bool uncertain_ok = uncertain_call != nullptr && uncertain_call->has_transport_status() &&
        uncertain_call->transport_status()->ok() &&
        uncertain_call->raw_response().outcome() == rg::DECISION_OUTCOME_UNAVAILABLE;
  if (!uncertain_ok)
    ReportTwoHopFailure("lost_response", 0, fixture, uncertain_request, uncertain, uncertain_elapsed);
  CHECK(uncertain_ok);
  if (uncertain_call != nullptr && uncertain_call->has_transport_status() &&
      uncertain_call->transport_status()->ok()) {
    CHECK(uncertain_call->raw_response().outcome() != rg::DECISION_OUTCOME_ALLOW);
    CHECK(uncertain_call->raw_response().attempt_id() == uncertain_request.attempt_id());
  }
  const auto after_lost_response = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before_lost_response) &&
        std::holds_alternative<w::BucketImage>(after_lost_response));
  if (const auto* old_image = std::get_if<w::BucketImage>(&before_lost_response)) {
    const auto& new_image = std::get<w::BucketImage>(after_lost_response);
    if (new_image.version != old_image->version + 1)
      ReportTwoHopFailure("lost_response_state", 0, fixture, uncertain_request, uncertain, uncertain_elapsed);
    CHECK(new_image.version == old_image->version + 1);
  }

  // A lost caller response is fully observable even though its commitment is
  // unknown to the replica. Quiesce the actual RPC handlers before sealing;
  // complete authority state and the published error remain available for
  // independent reconciliation. This is not a full-system safety verdict.
  admission_server.Stop();
  authority_server.Stop();
  CHECK(std::holds_alternative<std::monostate>(fixture.gate->BeginDrain(
      fixture.drain_id,rateguard::supervisor::DrainCause::Requested)));
  CHECK(fixture.engine->SealEvents()==rateguard::authority::EventSealResult::Complete);
  CHECK(admission_server.service->SealEvents()==
      rateguard::admission::AdmissionFinalizeResult::SealedComplete);
  const auto snapshot=fixture.recorder->ExportSnapshotV1();
  CHECK(std::holds_alternative<rateguard::events::EventSnapshotV1>(snapshot));
  if(const auto* history=std::get_if<rateguard::events::EventSnapshotV1>(&snapshot)){
    CHECK(history->complete);
    bool authority_event=false,replica_error=false;
    for(const auto& producer:history->producers){
      CHECK(producer.sealed&&!producer.incomplete);
      CHECK(producer.reserved_count==producer.published_count);
      for(const auto& slot:producer.slots){
        if(slot.status!=rateguard::events::SlotStatus::Published||
           slot.event.attempt_id!=Fill<16>(0xE5))continue;
        if(producer.owner==rateguard::events::ProducerOwner::Authority)
          authority_event=slot.event.stage==rateguard::events::Stage::StrictDecision;
        if(producer.owner==rateguard::events::ProducerOwner::Replica)
          replica_error=slot.event.stage==rateguard::events::Stage::Responded&&
              slot.event.outcome!=rateguard::events::Outcome::Allow;
      }
    }
    CHECK(authority_event&&replica_error);
  }
}

void TestMissingReplicaResponseEventStillSealsIncomplete(const std::string& policy_path){
  RpcFixture fixture(policy_path);
  if(!fixture.engine||!fixture.witness_state)return;
  AuthorityNode authority_server(fixture);
  if(!authority_server.server)return;
  AdmissionNode admission_server(fixture,authority_server);
  if(!admission_server.server)return;
  WallClock adapter_clock(fixture.wall_now);
  sec::PinnedPeerClientConfig config{
      sec::ClientCallPurpose::AdapterToReplicaAdmission,
      "127.0.0.1:"+std::to_string(admission_server.port),
      fixture.adapter->registered.uri,fixture.replica->registered.uri,
      fixture.pki.root_certificate_pem(),fixture.adapter->certificate_pem,
      fixture.adapter->private_key_pem};
  auto created=sec::PinnedPeerRpcClient::Create(std::move(config),fixture.registry,adapter_clock);
  auto* adapter=std::get_if<sec::PinnedPeerRpcClient>(&created);
  CHECK(adapter!=nullptr);
  if(!adapter)return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(adapter->PrepareConnection(
      std::chrono::system_clock::now()+std::chrono::seconds(5))));
  // The durable transition exists, but the replica cannot acquire a valid
  // event timestamp. Unlike caller uncertainty, this is an actual evidence gap.
  fixture.witness_port->SetAfterCommit([&]{fixture.mono_clock.healthy.store(false);});
  const auto call=adapter->CheckAdmission(StrictRequest(fixture,"zeta","list",0xE6),
      std::chrono::system_clock::now()+std::chrono::seconds(5));
  const auto* invoked=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
  CHECK(invoked!=nullptr);
  if(invoked&&invoked->has_transport_status()&&invoked->transport_status()->ok())
    CHECK(invoked->raw_response().outcome()!=rg::DECISION_OUTCOME_ALLOW);
  admission_server.Stop();
  authority_server.Stop();
  CHECK(fixture.gate->phase()!=rateguard::supervisor::EpochPhase::Active);
  CHECK(admission_server.service->SealEvents()==
      rateguard::admission::AdmissionFinalizeResult::SealedIncomplete);
  const auto snapshot=fixture.recorder->ExportSnapshotV1();
  CHECK(std::holds_alternative<rateguard::events::EventSnapshotV1>(snapshot));
  if(const auto* history=std::get_if<rateguard::events::EventSnapshotV1>(&snapshot)){
    CHECK(!history->complete);
    bool incomplete_replica=false;
    for(const auto& producer:history->producers){
      if(producer.owner!=rateguard::events::ProducerOwner::Replica)continue;
      incomplete_replica=producer.sealed&&producer.incomplete&&
          producer.reserved_count>producer.published_count;
    }
    CHECK(incomplete_replica);
  }
}

rg::CheckAdmissionRequest StrictRequest(const RpcFixture& fixture,
                                         std::string tenant,
                                         std::string operation,
                                         unsigned char attempt_byte) {
  rg::CheckAdmissionRequest request;
  request.set_tenant_id(std::move(tenant));
  request.set_operation_id(std::move(operation));
  const std::string attempt(16, static_cast<char>(attempt_byte));
  request.set_attempt_id(attempt);
  request.set_epoch_id(reinterpret_cast<const char*>(fixture.policy->epoch_id().data()), 16);
  request.set_policy_digest(reinterpret_cast<const char*>(fixture.digest.data()), 32);
  // Test-owned original common-clock bound, not a quota-accounting timestamp.
  request.set_caller_deadline_mono_ns(fixture.mono_clock.now.load()+50'000'000ULL);
  return request;
}

std::variant<sec::PinnedPeerRpcClient, sec::PinnedClientFactoryFailure>
CreateReplicaClient(RpcFixture& fixture, int port, sec::ITrustedWallClock& client_clock) {
  sec::PinnedPeerClientConfig config{
      sec::ClientCallPurpose::ReplicaToAuthority,
      "127.0.0.1:" + std::to_string(port),
      fixture.replica->registered.uri, fixture.authority->registered.uri,
      fixture.pki.root_certificate_pem(), fixture.replica->certificate_pem,
      fixture.replica->private_key_pem};
  return sec::PinnedPeerRpcClient::Create(
      std::move(config), fixture.registry, client_clock);
}

void TestActualReplicaMtlSCallsAuthorityEngine(const std::string& policy_path) {
  RpcFixture fixture(policy_path);
  CHECK(fixture.engine != nullptr && fixture.witness_state != nullptr);
  if (!fixture.engine || !fixture.witness_state) return;
  AuthorityNode server(fixture);
  if (!server.server) return;
  WallClock client_clock(fixture.wall_now);
  auto client_storage = CreateReplicaClient(fixture, server.port, client_clock);
  auto* client = std::get_if<sec::PinnedPeerRpcClient>(&client_storage);
  CHECK(client != nullptr);
  if (client == nullptr) return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
      std::chrono::system_clock::now() + std::chrono::seconds(5))));
  CHECK(fixture.witness_port->validate_calls() == 0 &&
        fixture.witness_port->commit_calls() == 0);

  auto request = StrictRequest(fixture);
  for (unsigned i = 0; i < 3; ++i) {
    const auto result = client->StrictCheck(
        request, std::chrono::system_clock::now() + std::chrono::seconds(5));
    const auto* invoked = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&result);
    CHECK(invoked != nullptr);
    const bool allow_ok = invoked != nullptr && invoked->has_transport_status() &&
        invoked->transport_status()->ok() &&
        invoked->raw_response().outcome() == rg::DECISION_OUTCOME_ALLOW;
    if (!allow_ok) {
      int transport_code = -1;
      int outcome_code = -1;
      std::uint64_t retry_ns = std::numeric_limits<std::uint64_t>::max();
      if (invoked != nullptr) {
        if (invoked->has_transport_status())
          transport_code = static_cast<int>(invoked->transport_status()->error_code());
        outcome_code = static_cast<int>(invoked->raw_response().outcome());
        if (invoked->raw_response().has_retry_delay_ns())
          retry_ns = invoked->raw_response().retry_delay_ns();
      }
      const auto image_result = fixture.witness_state->ExpectedImage("zeta");
      std::uint64_t state_version = std::numeric_limits<std::uint64_t>::max();
      std::uint64_t state_balance = std::numeric_limits<std::uint64_t>::max();
      if (const auto* image = std::get_if<w::BucketImage>(&image_result)) {
        state_version = image->version;
        state_balance = image->balance_subunits;
      }
      std::cerr << "STRICT_ALLOW_DIAG iteration=" << i
                << " transport_code=" << transport_code
                << " outcome=" << outcome_code
                << " retry_ns=" << retry_ns
                << " draining=" << fixture.engine->draining()
                << " state_version=" << state_version
                << " state_balance_subunits=" << state_balance << '\n';
    }
    CHECK(allow_ok);
    request.set_attempt_id(std::string(16, static_cast<char>(0xA6U + i)));
  }
  request.set_attempt_id(std::string(16, static_cast<char>(0xB1)));
  const auto limited = client->StrictCheck(
      request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* limited_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&limited);
  CHECK(limited_call != nullptr && limited_call->has_transport_status() &&
        limited_call->transport_status()->ok() &&
        limited_call->raw_response().outcome() == rg::DECISION_OUTCOME_LIMITED &&
        limited_call->raw_response().has_retry_delay_ns() &&
        limited_call->raw_response().retry_delay_ns() == 666'666'667ULL);
  const auto state_after_limited = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(state_after_limited));
  if (const auto* image = std::get_if<w::BucketImage>(&state_after_limited))
    CHECK(image->version == 4 && image->balance_subunits == 0);

  fixture.mono_clock.now.store(1'000'000'100ULL, std::memory_order_release);
  request.set_caller_deadline_mono_ns(1'050'000'100ULL); // Fresh caller attempt after refill.
  request.set_attempt_id(std::string(16, static_cast<char>(0xB4)));
  const auto refilled = client->StrictCheck(
      request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* refilled_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&refilled);
  CHECK(refilled_call != nullptr && refilled_call->has_transport_status() &&
        refilled_call->transport_status()->ok() &&
        refilled_call->raw_response().outcome() == rg::DECISION_OUTCOME_ALLOW);
  const auto after_refill = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(after_refill));
  if (const auto* image = std::get_if<w::BucketImage>(&after_refill))
    CHECK(image->version == 5 && image->balance_subunits == 1'000'000'000ULL);

  // An authenticated replica with no configured permission for this known
  // operation is denied before the witness/state machine is touched.
  const auto before_denied = fixture.witness_state->ExpectedImage("zeta");
  auto denied_request = StrictRequest(fixture, "zeta", "delete", 0xB2);
  const auto denied = client->StrictCheck(
      denied_request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* denied_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&denied);
  CHECK(denied_call != nullptr && denied_call->has_transport_status() &&
        denied_call->transport_status()->error_code() == grpc::StatusCode::PERMISSION_DENIED);
  const auto after_denied = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before_denied) &&
        std::holds_alternative<w::BucketImage>(after_denied));
  if (const auto* before = std::get_if<w::BucketImage>(&before_denied)) {
    const auto& after = std::get<w::BucketImage>(after_denied);
    CHECK(before->version == after.version && before->balance_subunits == after.balance_subunits);
  }

  const auto wrong_role_before = fixture.witness_state->ExpectedImage("zeta");
  const auto wrong_role_status = RawAuthorityCallAs(
      fixture, server.port, *fixture.adapter,
      StrictRequest(fixture, "zeta", "list", 0xB5));
  CHECK(wrong_role_status.error_code() == grpc::StatusCode::PERMISSION_DENIED);
  const auto& unregistered = fixture.pki.IssueWithValidity(
      sec::PeerRole::kAdapter, "spiffe://rateguard.local/adapter/unregistered",
      -60, 48 * 60 * 60);
  const auto unregistered_status = RawAuthorityCallAs(
      fixture, server.port, unregistered, StrictRequest(fixture, "zeta", "list", 0xB6));
  CHECK(!unregistered_status.ok());
  const auto after_identity_failures = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(wrong_role_before) &&
        std::holds_alternative<w::BucketImage>(after_identity_failures));
  if (const auto* before = std::get_if<w::BucketImage>(&wrong_role_before)) {
    const auto& after = std::get<w::BucketImage>(after_identity_failures);
    CHECK(before->version == after.version && before->balance_subunits == after.balance_subunits);
  }

  const auto before_invalid = fixture.witness_state->ExpectedImage("zeta");
  auto malformed = StrictRequest(fixture, "zeta", "list", 0xB3);
  malformed.set_attempt_id("short");
  const auto invalid = client->StrictCheck(
      malformed, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* invalid_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&invalid);
  CHECK(invalid_call != nullptr && invalid_call->has_transport_status() &&
        invalid_call->transport_status()->error_code() == grpc::StatusCode::INVALID_ARGUMENT);

  // An exact-sized but all-zero attempt ID reaches the RPC façade and must be
  // rejected before state commit as well.
  auto zero_attempt = StrictRequest(fixture, "zeta", "list", 0x00);
  const auto zero_result = client->StrictCheck(
      zero_attempt, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* zero_call = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&zero_result);
  CHECK(zero_call != nullptr && zero_call->has_transport_status() &&
        zero_call->transport_status()->error_code() == grpc::StatusCode::INVALID_ARGUMENT);
  const auto after_invalid = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before_invalid) &&
        std::holds_alternative<w::BucketImage>(after_invalid));
  if (const auto* before = std::get_if<w::BucketImage>(&before_invalid)) {
    const auto& after = std::get<w::BucketImage>(after_invalid);
    CHECK(before->version == after.version &&
          before->balance_subunits == after.balance_subunits);
  }
}

void TestPeerExpiryAfterWitnessValidateAbortsBeforeDebit(const std::string& policy_path) {
  RpcFixture fixture(policy_path);
  CHECK(fixture.engine != nullptr && fixture.witness_state != nullptr);
  if (!fixture.engine || !fixture.witness_state) return;
  AuthorityNode server(fixture);
  if (!server.server) return;
  WallClock client_clock(fixture.wall_now);
  auto client_storage = CreateReplicaClient(fixture, server.port, client_clock);
  auto* client = std::get_if<sec::PinnedPeerRpcClient>(&client_storage);
  CHECK(client != nullptr);
  if (client == nullptr) return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
      std::chrono::system_clock::now() + std::chrono::seconds(5))));
  CHECK(fixture.witness_port->validate_calls() == 0 &&
        fixture.witness_port->commit_calls() == 0);

  const auto* replica_record = fixture.registry->Find(fixture.replica->registered.uri);
  CHECK(replica_record != nullptr);
  if (replica_record == nullptr) return;
  fixture.witness_port->SetAfterValidate([&fixture, replica_record] {
    fixture.wall_clock.Set(replica_record->validity.not_after);
  });
  auto request = StrictRequest(fixture, "zeta", "list", 0xC1);
  const auto response = client->StrictCheck(
      request, std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* invoked = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&response);
  CHECK(invoked != nullptr && invoked->has_transport_status() &&
        invoked->transport_status()->error_code() == grpc::StatusCode::UNAUTHENTICATED);
  CHECK(fixture.witness_port->validate_calls() == 1 &&
        fixture.witness_port->abort_calls() == 1 &&
        fixture.witness_port->commit_calls() == 0);
  const auto image = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(image));
  if (const auto* value = std::get_if<w::BucketImage>(&image))
    CHECK(value->version == 0 && value->balance_subunits == 6'000'000'000ULL);
}

void TestCommitDeadlineAfterWitnessValidateAborts(const std::string& policy_path) {
  RpcFixture fixture(policy_path);
  CHECK(fixture.engine != nullptr && fixture.witness_state != nullptr);
  if (!fixture.engine || !fixture.witness_state) return;
  AuthorityNode server(fixture);
  if (!server.server) return;
  WallClock client_clock(fixture.wall_now);
  auto client_storage = CreateReplicaClient(fixture, server.port, client_clock);
  auto* client = std::get_if<sec::PinnedPeerRpcClient>(&client_storage);
  CHECK(client != nullptr);
  if (client == nullptr) return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
      std::chrono::system_clock::now() + std::chrono::seconds(5))));
  CHECK(fixture.witness_port->validate_calls() == 0 &&
        fixture.witness_port->commit_calls() == 0);
  fixture.witness_port->SetAfterValidate([&fixture] {
    // Expire the caller while leaving room for the checked cleanup budget.
    // uint64 exhaustion is a separate overflow/fail-closed engine test.
    fixture.mono_clock.now.fetch_add(10'000'000'000ULL,std::memory_order_acq_rel);
  });
  const auto result = client->StrictCheck(
      StrictRequest(fixture, "zeta", "list", 0xC2),
      std::chrono::system_clock::now() + std::chrono::seconds(5));
  const auto* invoked = std::get_if<sec::Invoked<rg::AdmissionDecision>>(&result);
  CHECK(invoked != nullptr && invoked->has_transport_status() &&
        invoked->transport_status()->error_code() == grpc::StatusCode::DEADLINE_EXCEEDED);
  CHECK(fixture.witness_port->validate_calls() == 1 &&
        fixture.witness_port->abort_calls() == 1 &&
        fixture.witness_port->commit_calls() == 0);
  const auto image = fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(image));
  if (const auto* value = std::get_if<w::BucketImage>(&image))
    CHECK(value->version == 0 && value->balance_subunits == 6'000'000'000ULL);
}

std::variant<sec::PinnedPeerRpcClient,sec::PinnedClientFactoryFailure>
CreateTypedDeadlineCaller(RpcFixture& fixture,int port,WallClock& clock,bool through_replica) {
  const auto& local=through_replica?*fixture.adapter:*fixture.replica;
  const auto& remote=through_replica?*fixture.replica:*fixture.authority;
  sec::PinnedPeerClientConfig config{
      through_replica?sec::ClientCallPurpose::AdapterToReplicaAdmission:sec::ClientCallPurpose::ReplicaToAuthority,
      "127.0.0.1:"+std::to_string(port),local.registered.uri,remote.registered.uri,
      fixture.pki.root_certificate_pem(),local.certificate_pem,local.private_key_pem};
  return sec::PinnedPeerRpcClient::Create(std::move(config),fixture.registry,clock);
}

void TestTypedOriginalDeadlineIsRequiredAndNeverMintsTime(const std::string& path) {
  for(const bool through_replica:{false,true}) {
    RpcFixture fixture(path);
    if(!fixture.engine||!fixture.witness_state)return;
    AuthorityNode authority(fixture);
    if(!authority.server)return;
    std::unique_ptr<AdmissionNode> admission;
    if(through_replica)admission=std::make_unique<AdmissionNode>(fixture,authority);
    if(through_replica&&!admission->server)return;
    WallClock wall(fixture.wall_now);
    auto storage=CreateTypedDeadlineCaller(fixture,through_replica?admission->port:authority.port,wall,through_replica);
    auto* client=std::get_if<sec::PinnedPeerRpcClient>(&storage);
    CHECK(client!=nullptr);
    if(!client)continue;
    CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
        std::chrono::system_clock::now()+std::chrono::seconds(5))));
    for(unsigned variant=0;variant<3;++variant) {
      auto request=StrictRequest(fixture,"zeta","list",static_cast<unsigned char>(0x81+variant));
      if(variant==0)request.clear_caller_deadline_mono_ns(); // Explicit legacy negative.
      else request.set_caller_deadline_mono_ns(variant==1?0:100); // Equality is expired.
      const auto transport_deadline=std::chrono::system_clock::now()+std::chrono::seconds(5);
      const auto call=through_replica?client->CheckAdmission(request,transport_deadline):client->StrictCheck(request,transport_deadline);
      const auto* invoked=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
      CHECK(invoked&&invoked->has_transport_status());
      if(invoked&&invoked->has_transport_status()) {
        const auto code=invoked->transport_status()->error_code();
        CHECK(code==(variant==2?grpc::StatusCode::DEADLINE_EXCEEDED:grpc::StatusCode::INVALID_ARGUMENT));
      }
      CHECK(fixture.witness_port->validate_calls()==0&&fixture.witness_port->commit_calls()==0);
      const auto state=fixture.witness_state->ExpectedImage("zeta");
      CHECK(std::holds_alternative<w::BucketImage>(state));
      if(const auto* image=std::get_if<w::BucketImage>(&state))
        CHECK(image->version==0&&image->balance_subunits==6'000'000'000ULL);
    }
    // MAX is a legal restrictive metadata value, not a refill timestamp or
    // permission to evade transport or the unchanged20ms authority wait cap.
    auto request=StrictRequest(fixture,"zeta","list",0x84);
    request.set_caller_deadline_mono_ns(std::numeric_limits<std::uint64_t>::max());
    const auto transport_deadline=std::chrono::system_clock::now()+std::chrono::seconds(5);
    const auto call=through_replica?client->CheckAdmission(request,transport_deadline):client->StrictCheck(request,transport_deadline);
    const auto* invoked=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
    CHECK(invoked&&invoked->has_transport_status()&&invoked->transport_status()->ok());
    if(invoked&&invoked->has_transport_status()&&invoked->transport_status()->ok())
      CHECK(invoked->raw_response().outcome()==rg::DECISION_OUTCOME_ALLOW);
    CHECK(fixture.witness_port->validate_calls()==1&&fixture.witness_port->commit_calls()==1);
    CHECK(fixture.witness_port->last_validate_deadline()>100&&
          fixture.witness_port->last_validate_deadline()<=20'000'100ULL);
    const auto state=fixture.witness_state->ExpectedImage("zeta");
    CHECK(std::holds_alternative<w::BucketImage>(state));
    if(const auto* image=std::get_if<w::BucketImage>(&state))
      CHECK(image->version==1&&image->balance_subunits==4'000'000'000ULL&&image->last_refill_ns==100);
  }
}

void TestOriginalMonotonicBoundWinsOverDeliberatelyLongTransport(const std::string& path) {
  RpcFixture fixture(path);
  if(!fixture.engine||!fixture.witness_state)return;
  AuthorityNode server(fixture);
  if(!server.server)return;
  WallClock wall(fixture.wall_now);
  auto storage=CreateReplicaClient(fixture,server.port,wall);
  auto* client=std::get_if<sec::PinnedPeerRpcClient>(&storage);
  CHECK(client!=nullptr);
  if(!client)return;
  CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
      std::chrono::system_clock::now()+std::chrono::seconds(5))));
  constexpr std::uint64_t original=10'000'100;
  auto request=StrictRequest(fixture,"zeta","list",0x85);
  request.set_caller_deadline_mono_ns(original);
  fixture.witness_port->SetAfterValidate([&]{fixture.mono_clock.now.store(original);});
  // The5s transport context stays live. Only the immutable original bound can
  // reject this exact-equality transition; no timing epsilon or posthoc repair.
  const auto call=client->StrictCheck(request,std::chrono::system_clock::now()+std::chrono::seconds(5));
  const auto* invoked=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
  CHECK(invoked&&invoked->has_transport_status()&&
        invoked->transport_status()->error_code()==grpc::StatusCode::DEADLINE_EXCEEDED);
  CHECK(fixture.witness_port->last_validate_deadline()==original);
  CHECK(fixture.witness_port->validate_calls()==1&&fixture.witness_port->abort_calls()==1&&
        fixture.witness_port->commit_calls()==0);
  CHECK(!fixture.engine->draining());
  const auto before=fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(before));
  if(const auto* image=std::get_if<w::BucketImage>(&before))
    CHECK(image->version==0&&image->balance_subunits==6'000'000'000ULL);
  fixture.witness_port->SetAfterValidate({});
  const auto next=client->StrictCheck(StrictRequest(fixture,"zeta","list",0x86),
      std::chrono::system_clock::now()+std::chrono::seconds(5));
  const auto* next_call=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&next);
  CHECK(next_call&&next_call->has_transport_status()&&next_call->transport_status()->ok()&&
        next_call->raw_response().outcome()==rg::DECISION_OUTCOME_ALLOW);
  const auto after=fixture.witness_state->ExpectedImage("zeta");
  CHECK(std::holds_alternative<w::BucketImage>(after));
  if(const auto* image=std::get_if<w::BucketImage>(&after))CHECK(image->version==1);
}

class OriginalBoundRecordingAuthority final : public rg::AuthorityService::Service {
 public:
  grpc::Status StrictCheck(grpc::ServerContext*,const rg::CheckAdmissionRequest* request,
      rg::AdmissionDecision* response) override {
    ++calls;
    present.store(request->has_caller_deadline_mono_ns());
    original.store(request->caller_deadline_mono_ns());
    response->set_outcome(rg::DECISION_OUTCOME_UNAVAILABLE);
    response->set_mode(rg::ADMISSION_MODE_STRICT);
    response->set_attempt_id(request->attempt_id());
    response->set_epoch_id(request->epoch_id());
    response->set_policy_digest(request->policy_digest());
    return grpc::Status::OK;
  }
  std::atomic<unsigned> calls{0};
  std::atomic_bool present{false};
  std::atomic<std::uint64_t> original{0};
};

void TestReplicaForwardsOriginalBoundUnchanged(const std::string& path) {
  RpcFixture fixture(path);
  if(!fixture.engine)return;
  OriginalBoundRecordingAuthority authority;
  int port=0;
  grpc::ServerBuilder builder;
  rateguard::rpc::ConfigureStrictRpcServerLimits(builder);
  builder.AddListeningPort("127.0.0.1:0",ServerCredentials(fixture.pki.root_certificate_pem(),
      *fixture.authority,fixture.registry->peer_pins()),&port);
  builder.RegisterService(&authority);
  auto server=builder.BuildAndStart();
  CHECK(server&&port>0);
  if(!server)return;
  AdmissionNode admission(fixture,port);
  if(!admission.server)return;
  WallClock wall(fixture.wall_now);
  auto storage=CreateTypedDeadlineCaller(fixture,admission.port,wall,true);
  auto* client=std::get_if<sec::PinnedPeerRpcClient>(&storage);
  CHECK(client!=nullptr);
  if(client) {
    CHECK(std::holds_alternative<sec::ClientCallGuardPassed>(client->PrepareConnection(
        std::chrono::system_clock::now()+std::chrono::seconds(5))));
    constexpr std::uint64_t original=1'234'567'890;
    auto request=StrictRequest(fixture,"zeta","list",0x87);
    request.set_caller_deadline_mono_ns(original);
    const auto call=client->CheckAdmission(request,std::chrono::system_clock::now()+std::chrono::seconds(5));
    const auto* invoked=std::get_if<sec::Invoked<rg::AdmissionDecision>>(&call);
    CHECK(invoked&&invoked->has_transport_status()&&invoked->transport_status()->ok()&&
          invoked->raw_response().outcome()==rg::DECISION_OUTCOME_UNAVAILABLE);
    CHECK(authority.calls==1&&authority.present.load()&&authority.original.load()==original);
    CHECK(fixture.witness_port->validate_calls()==0&&fixture.witness_port->commit_calls()==0);
  }
  admission.Stop();server->Shutdown();server->Wait();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: strict_services_independent_test <policy-v1.json>\n";
    return 2;
  }
  TestActualReplicaMtlSCallsAuthorityEngine(argv[1]);
  TestAdapterAdmissionEndToEnd(argv[1]);
  TestMissingReplicaResponseEventStillSealsIncomplete(argv[1]);
  TestPeerExpiryAfterWitnessValidateAbortsBeforeDebit(argv[1]);
  TestCommitDeadlineAfterWitnessValidateAborts(argv[1]);
  TestTypedOriginalDeadlineIsRequiredAndNeverMintsTime(argv[1]);
  TestOriginalMonotonicBoundWinsOverDeliberatelyLongTransport(argv[1]);
  TestReplicaForwardsOriginalBoundUnchanged(argv[1]);
  if (failures != 0) return 1;
  return 0;
}
