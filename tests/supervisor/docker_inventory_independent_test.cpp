#include "supervisor/docker_process_controller.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::supervisor;
using namespace rateguard::platform;

int failures = 0;
#define CHECK(expr) do { if (!(expr)) { \
  std::cerr << __FILE__ << ':' << __LINE__ << ": CHECK failed: " #expr "\n"; \
  ++failures; } } while (false)

struct FakeClock final : IClock {
  std::uint64_t now{1'000};
  std::uint64_t last_sample{};
  std::size_t samples{};
  bool healthy{true};
  bool fail_now{};
  bool throw_now{};

  ClockResult<MonoNanos> Now() override {
    ++samples;
    if (throw_now) throw std::runtime_error("injected clock exception");
    if (fail_now || !healthy) return ClockFailure{
        rateguard::v1::contract::ServiceError{
            rateguard::v1::contract::ErrorCategory::Dependency,
            rateguard::v1::contract::ErrorCode::Unavailable,
            rateguard::v1::contract::RetryDisposition::Never,
            rateguard::v1::contract::Commitment::NotCommitted},
        ClockFailureReason::LatchedFailure};
    last_sample = ++now;
    return MonoNanos{last_sample};
  }
  ClockResult<ClockIdentity> Provenance() override {
    return ClockFailure{
        rateguard::v1::contract::ServiceError{
            rateguard::v1::contract::ErrorCategory::Dependency,
            rateguard::v1::contract::ErrorCode::Unavailable,
            rateguard::v1::contract::RetryDisposition::Never,
            rateguard::v1::contract::Commitment::NotCommitted},
        ClockFailureReason::LatchedFailure};
  }
  bool Healthy() const override { return healthy && !fail_now; }
};

struct ScriptedTransport final : IUnixHttpTransport {
  struct Call final {
    UnixHttpMethod method{};
    std::string target;
    MonoNanos deadline{};
  };
  std::vector<Call> calls;
  std::vector<UnixHttpResult> responses;
  std::function<void(std::size_t)> after_call;

  UnixHttpResult RoundTrip(UnixHttpMethod method, std::string_view target,
                           MonoNanos deadline,
                           const std::atomic_bool&) noexcept override {
    try {
      calls.push_back(Call{method, std::string(target), deadline});
      if (after_call) after_call(calls.size());
      if (responses.empty()) return UnixHttpFailure{UnixHttpFailureReason::SocketFailure, false};
      auto response = std::move(responses.front());
      responses.erase(responses.begin());
      return response;
    } catch (...) {
      return UnixHttpFailure{UnixHttpFailureReason::AllocationFailure, false};
    }
  }
};

struct ScriptedProbe final : IRecordedProcessProbe {
  LinuxProcessProbeResult Check(const RecordedLinuxProcess&, MonoNanos,
                                const std::atomic_bool&) noexcept override {
    return LinuxProcessProbeFailure{LinuxProcessReason::ProcUnavailable};
  }
};

std::array<std::uint8_t, 16> Bytes16(std::uint8_t first) {
  std::array<std::uint8_t, 16> result{};
  result.fill(first);
  return result;
}
std::array<std::uint8_t, 32> Bytes32(std::uint8_t first) {
  std::array<std::uint8_t, 32> result{};
  result.fill(first);
  return result;
}

template <std::size_t N>
void PutCounter(std::array<std::uint8_t, N>& bytes, std::uint64_t value) {
  for (std::size_t i = 0; i < 8; ++i) {
    bytes[N - 1 - i] = static_cast<std::uint8_t>(value & 0xffU);
    value >>= 8U;
  }
}

template <std::size_t N>
std::string HexBytes(const std::array<std::uint8_t, N>& bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(N * 2);
  for (const std::uint8_t byte : bytes) {
    result.push_back(digits[byte >> 4U]);
    result.push_back(digits[byte & 0x0fU]);
  }
  return result;
}

std::string FullId(std::uint64_t value) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result(64, '0');
  for (std::size_t i = 0; i < 16; ++i) {
    result[63 - i] = digits[value & 0x0fU];
    value >>= 4U;
  }
  return result;
}

std::string CanonicalName(const RuntimeDomainId& domain, const EpochId& epoch,
                          const OperationId& operation) {
  return "rg1-" + HexBytes(domain) + "-" + HexBytes(epoch) + "-" + HexBytes(operation);
}

DockerTargetBinding Binding(std::uint64_t n = 1) {
  DockerTargetBinding binding;
  binding.domain_id = Bytes16(0x11);
  binding.epoch_id = Bytes16(0x22);
  binding.authority_incarnation = Bytes16(0x33);
  binding.policy_digest = Bytes32(0x44);
  binding.role = ParticipantRole::Replica;
  binding.slot_id = static_cast<std::uint32_t>(n);
  binding.participant_id = "replica-" + std::to_string(n);
  binding.incarnation = Bytes16(0x55);
  PutCounter(binding.incarnation, n);
  binding.container_id = FullId(n);
  return binding;
}

DockerTargetBinding BindingForIndex(std::uint64_t n) {
  auto binding = Binding(n);
  PutCounter(binding.epoch_id, n + 1);
  PutCounter(binding.incarnation, n + 1);
  binding.container_id = FullId(n + 1);
  return binding;
}

OperationId Operation(std::uint64_t n = 7) {
  auto operation = Bytes16(0x66);
  PutCounter(operation, n);
  return operation;
}

DockerCreateIntentIdentity Intent() {
  const auto binding = Binding();
  const auto operation = Operation();
  return DockerCreateIntentIdentity{binding.domain_id, binding.epoch_id,
      binding.authority_incarnation, binding.policy_digest, binding.role,
      binding.slot_id, binding.participant_id, binding.incarnation, operation,
      CanonicalName(binding.domain_id, binding.epoch_id, operation)};
}

std::string RoleText(ParticipantRole role) {
  switch (role) {
    case ParticipantRole::Authority: return "authority";
    case ParticipantRole::Replica: return "replica";
    case ParticipantRole::Adapter: return "adapter";
    case ParticipantRole::Witness: return "witness";
  }
  return "invalid";
}

std::string LabelsJson(const DockerTargetBinding& b) {
  return "\"io.rateguard.domain\":\"" + HexBytes(b.domain_id) + "\"," +
      "\"io.rateguard.epoch\":\"" + HexBytes(b.epoch_id) + "\"," +
      "\"io.rateguard.authority\":\"" + HexBytes(b.authority_incarnation) + "\"," +
      "\"io.rateguard.policy\":\"" + HexBytes(b.policy_digest) + "\"," +
      "\"io.rateguard.role\":\"" + RoleText(b.role) + "\"," +
      "\"io.rateguard.slot\":\"" + std::to_string(b.slot_id) + "\"," +
      "\"io.rateguard.participant\":\"" + b.participant_id + "\"," +
      "\"io.rateguard.incarnation\":\"" + HexBytes(b.incarnation) + "\"";
}

std::string ListRow(const DockerTargetBinding& binding, std::string name = {}) {
  if (name.empty()) {
    const auto op = Operation(binding.slot_id + 100);
    name = CanonicalName(binding.domain_id, binding.epoch_id, op);
  }
  return "{\"Id\":\"" + binding.container_id + "\",\"Names\":[\"/" + name +
      "\"],\"Labels\":{" + LabelsJson(binding) + "}}";
}

std::string InspectRow(const DockerTargetBinding& binding, std::string name = {}) {
  if (name.empty()) {
    const auto op = Operation();
    name = CanonicalName(binding.domain_id, binding.epoch_id, op);
  }
  // Docker inspect nests labels under Config.Labels. Keep a decoy top-level
  // Labels object in selected tests to ensure the implementation reads the
  // documented inspect shape rather than accidentally reusing list parsing.
  return "{\"Id\":\"" + binding.container_id + "\",\"Name\":\"/" + name +
      "\",\"Config\":{\"Labels\":{" + LabelsJson(binding) + "}}}";
}

UnixHttpResponse Http(std::uint16_t status, std::string body = {}) {
  return UnixHttpResponse{status, std::vector<std::uint8_t>(body.begin(), body.end())};
}

struct Harness final {
  FakeClock clock;
  ScriptedTransport* transport{};
  std::unique_ptr<IRecoveryProcessController> controller;

  bool Init() {
    auto scripted = std::make_unique<ScriptedTransport>();
    transport = scripted.get();
    transport->responses.emplace_back(Http(200,
        R"({"ApiVersion":"1.48","MinAPIVersion":"1.42"})"));
    DockerProcessControllerConfig config;
    config.unix_socket_path = "/fake/docker.sock";
    config.engine_api_version = "1.48";
    config.process_probe.expected_observer_pid_namespace = {1, 2};
    auto created = CreateDockerProcessController(config, clock,
        std::unique_ptr<IUnixHttpTransport>(scripted.release()),
        std::make_unique<ScriptedProbe>());
    auto* controller_result = std::get_if<std::unique_ptr<IRecoveryProcessController>>(&created);
    if (controller_result == nullptr) {
      std::cerr << "controller factory failed\n";
      ++failures;
      return false;
    }
    controller = std::move(*controller_result);
    CHECK(transport->calls.size() == 1);
    CHECK(transport->calls[0].method == UnixHttpMethod::Get);
    CHECK(transport->calls[0].target == "/version");
    return true;
  }

  ControllerDeadline Deadline() const { return ControllerDeadline{MonoNanos{clock.now + 10'000'000'000ULL}}; }
};

bool IsControllerFailure(const DockerDomainInventoryResult& result,
                         DockerControllerErrorCode code) {
  const auto* failure = std::get_if<DockerControllerFailure>(&result);
  return failure != nullptr && failure->code == code;
}
bool IsResolveFailure(const DockerCreateNameResolutionResult& result,
                      DockerControllerErrorCode code) {
  const auto* failure = std::get_if<DockerControllerFailure>(&result);
  return failure != nullptr && failure->code == code;
}

std::string Rows(std::vector<std::string> rows) {
  std::string result = "[";
  for (std::size_t i = 0; i < rows.size(); ++i) {
    if (i != 0) result.push_back(',');
    result += rows[i];
  }
  result.push_back(']');
  return result;
}

void AddListResponse(Harness& h, std::string body, std::uint16_t status = 200) {
  h.transport->responses.emplace_back(Http(status, std::move(body)));
}

void TestListPathAndCanonicalRecords() {
  Harness h;
  if (!h.Init()) return;
  auto a = BindingForIndex(8);
  auto b = BindingForIndex(2);
  auto op_a = Operation(108);
  auto op_b = Operation(102);
  const std::string name_a = CanonicalName(a.domain_id, a.epoch_id, op_a);
  const std::string name_b = CanonicalName(b.domain_id, b.epoch_id, op_b);
  CHECK(name_a.size() == 102);
  AddListResponse(h, Rows({ListRow(a, name_a), ListRow(b, name_b)}));
  std::atomic_bool cancel{false};
  const auto expected_deadline = h.Deadline();
  const auto samples_before = h.clock.samples;
  const auto result = h.controller->ListDomainInventory(
      DockerDomainInventoryScope{a.domain_id}, expected_deadline, cancel);
  const auto* inventory = std::get_if<DockerDomainInventory>(&result);
  CHECK(inventory != nullptr);
  if (!inventory) return;
  CHECK(inventory->queried_domain == a.domain_id);
  CHECK(inventory->completeness == DockerInventoryCompleteness::Complete);
  CHECK(inventory->response_row_count == 2);
  CHECK(inventory->records_omitted_count == 0);
  CHECK(inventory->issues.empty());
  CHECK(!inventory->issues_truncated);
  CHECK(inventory->records.size() == 2);
  if (inventory->records.size() == 2) {
    CHECK(inventory->records[0].binding.container_id < inventory->records[1].binding.container_id);
    CHECK(inventory->records[0].create_name.size() == 102);
    CHECK(inventory->records[1].create_name.size() == 102);
  }
  CHECK(h.transport->calls.size() == 2);
  if (h.transport->calls.size() == 2) {
    CHECK(h.transport->calls[1].method == UnixHttpMethod::Get);
    const std::string expected = "/v1.48/containers/json?all=true&filters=%7B%22label%22%3A%5B%22io.rateguard.domain%3D" +
        HexBytes(a.domain_id) + "%22%5D%7D";
    CHECK(h.transport->calls[1].target == expected);
    CHECK(h.transport->calls[1].target.find("limit=") == std::string::npos);
    CHECK(h.transport->calls[1].deadline == expected_deadline.at);
    for (const auto& call : h.transport->calls) CHECK(call.method == UnixHttpMethod::Get);
  }
  CHECK(inventory->completed_at.value == h.clock.last_sample);
  // One admission/deadline sample and exactly one final-gate sample. No
  // additional clock read is permitted after the result timestamp is chosen.
  CHECK(h.clock.samples == samples_before + 2);
  // The observation result contains no lifecycle authorization; an empty/valid
  // inventory is still only a point observation, not a fence or reset token.
}

void TestRecordCapInclusiveAndOmissionAccounting() {
  Harness h256;
  if (!h256.Init()) return;
  std::vector<std::string> rows256;
  rows256.reserve(256);
  for (std::uint64_t i = 1; i <= 256; ++i) {
    auto b = BindingForIndex(i);
    const auto op = Operation(10'000 + i);
    rows256.push_back(ListRow(b, CanonicalName(b.domain_id, b.epoch_id, op)));
  }
  AddListResponse(h256, Rows(std::move(rows256)));
  std::atomic_bool cancel{false};
  const auto exact = h256.controller->ListDomainInventory(
      DockerDomainInventoryScope{Binding().domain_id}, h256.Deadline(), cancel);
  const auto* exact_inventory = std::get_if<DockerDomainInventory>(&exact);
  CHECK(exact_inventory != nullptr);
  if (exact_inventory) {
    CHECK(exact_inventory->response_row_count == 256);
    CHECK(exact_inventory->records.size() == 256);
    CHECK(exact_inventory->records_omitted_count == 0);
    CHECK(exact_inventory->completeness == DockerInventoryCompleteness::Complete);
    CHECK(exact_inventory->issues.empty());
  }

  Harness h257;
  if (!h257.Init()) return;
  std::vector<std::string> rows257;
  rows257.reserve(257);
  for (std::uint64_t i = 1; i <= 257; ++i) {
    auto b = BindingForIndex(i);
    const auto op = Operation(10'000 + i);
    rows257.push_back(ListRow(b, CanonicalName(b.domain_id, b.epoch_id, op)));
  }
  AddListResponse(h257, Rows(std::move(rows257)));
  const auto overflow = h257.controller->ListDomainInventory(
      DockerDomainInventoryScope{Binding().domain_id}, h257.Deadline(), cancel);
  const auto* overflow_inventory = std::get_if<DockerDomainInventory>(&overflow);
  CHECK(overflow_inventory != nullptr);
  if (overflow_inventory) {
    CHECK(overflow_inventory->response_row_count == 257);
    CHECK(overflow_inventory->records.size() == 256);
    CHECK(overflow_inventory->records_omitted_count == 1);
    CHECK(overflow_inventory->completeness == DockerInventoryCompleteness::Incomplete);
    CHECK(overflow_inventory->issues.empty());
    CHECK(!overflow_inventory->issues_truncated);
  }
  CHECK(h257.transport->calls.size() == 2);
}

void TestIssueCapAndStableIndices() {
  std::atomic_bool cancel{false};
  for (const std::size_t count : {std::size_t{256}, std::size_t{257}}) {
    Harness h;
    if (!h.Init()) return;
    std::vector<std::string> rows(count, "null");
    AddListResponse(h, Rows(std::move(rows)));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (!inventory) continue;
    CHECK(inventory->response_row_count == count);
    CHECK(inventory->records.empty());
    CHECK(inventory->completeness == DockerInventoryCompleteness::Incomplete);
    CHECK(inventory->issues.size() == 256);
    CHECK(inventory->issues_truncated == (count == 257));
    for (std::size_t i = 0; i < inventory->issues.size(); ++i) {
      CHECK(inventory->issues[i].code == DockerInventoryIssueCode::MalformedRow);
      CHECK(inventory->issues[i].response_index.has_value());
      if (inventory->issues[i].response_index)
        CHECK(*inventory->issues[i].response_index == i);
      CHECK(!inventory->issues[i].canonical_container_id.has_value());
    }
  }
}

void TestMalformedWholeResponseHasNoPartialRows() {
  Harness h;
  if (!h.Init()) return;
  const auto b = BindingForIndex(4);
  const auto valid = ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(104)));
  const std::string duplicate = "{\"Id\":\"" + FullId(999) + "\",\"\\u0049d\":\"" + FullId(999) +
      "\",\"Names\":[\"/" + CanonicalName(b.domain_id, b.epoch_id, Operation(999)) +
      "\"],\"Labels\":{" + LabelsJson(b) + "}}";
  AddListResponse(h, Rows({valid, duplicate}));
  std::atomic_bool cancel{false};
  const auto result = h.controller->ListDomainInventory(
      DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
  CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  CHECK(h.transport->calls.size() == 2);
}

void TestTopLevelShapeAndInspectLabelNesting() {
  std::atomic_bool cancel{false};
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "{\"not\":\"an array\"}");
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  }
  {
    Harness h;
    if (!h.Init()) return;
    const auto identity = Intent();
    auto observed = Binding();
    observed.container_id = FullId(606);
    // A misleading root Labels object must not substitute for Config.Labels.
    std::string body = InspectRow(observed, identity.create_name);
    const auto close = body.rfind('}');
    body.insert(close, ",\"Labels\":{}");
    AddListResponse(h, std::move(body));
    const auto result = h.controller->ResolveCreateName(identity, h.Deadline(), cancel);
    const auto* resolved = std::get_if<DockerCreateNameResolution>(&result);
    CHECK(resolved != nullptr);
    if (resolved) {
      CHECK(resolved->observation == CreateNameObservation::IdentityMatched);
      CHECK(resolved->observed_binding.has_value());
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, std::string(kDockerMaxInspectBodyBytes + 1, 'x'), 404);
    const auto result = h.controller->ResolveCreateName(Intent(), h.Deadline(), cancel);
    CHECK(IsResolveFailure(result, DockerControllerErrorCode::ResponseTooLarge));
    CHECK(h.transport->calls.size() == 2);
  }
}

void TestValidPrefixIsRetainedWithRowIssues() {
  Harness h;
  if (!h.Init()) return;
  auto first = BindingForIndex(1);
  auto wrong_domain = BindingForIndex(2);
  wrong_domain.domain_id = Bytes16(0x77);
  const auto valid = ListRow(first, CanonicalName(first.domain_id, first.epoch_id, Operation(101)));
  const auto wrong = ListRow(wrong_domain, CanonicalName(wrong_domain.domain_id,
                                                         wrong_domain.epoch_id, Operation(102)));
  auto missing_label = ListRow(BindingForIndex(3),
      CanonicalName(BindingForIndex(3).domain_id, BindingForIndex(3).epoch_id, Operation(103)));
  const std::string remove = "\"io.rateguard.incarnation\":\"" + HexBytes(BindingForIndex(3).incarnation) + "\"";
  const auto position = missing_label.find(remove);
  CHECK(position != std::string::npos);
  if (position != std::string::npos) missing_label.erase(position - 1, remove.size() + 1);
  AddListResponse(h, Rows({valid, wrong, missing_label}));
  std::atomic_bool cancel{false};
  const auto result = h.controller->ListDomainInventory(
      DockerDomainInventoryScope{first.domain_id}, h.Deadline(), cancel);
  const auto* inventory = std::get_if<DockerDomainInventory>(&result);
  CHECK(inventory != nullptr);
  if (!inventory) return;
  CHECK(inventory->response_row_count == 3);
  CHECK(inventory->records.size() == 1);
  CHECK(inventory->records[0].binding.container_id == first.container_id);
  CHECK(inventory->issues.size() == 2);
  CHECK(inventory->issues[0].code == DockerInventoryIssueCode::LabelMismatch);
  CHECK(inventory->issues[0].response_index == 1);
  CHECK(inventory->issues[1].code == DockerInventoryIssueCode::MissingLabel);
  CHECK(inventory->issues[1].response_index == 2);
  CHECK(inventory->completeness == DockerInventoryCompleteness::Incomplete);
}

void TestDuplicateIdsAndNamesAreNotSilentlyCollapsed() {
  std::atomic_bool cancel{false};
  {
    Harness h;
    if (!h.Init()) return;
    auto b1 = BindingForIndex(1);
    auto b2 = b1;
    b2.participant_id = "replica-other";
    b2.slot_id = 99;
    const auto name1 = CanonicalName(b1.domain_id, b1.epoch_id, Operation(301));
    const auto name2 = CanonicalName(b2.domain_id, b2.epoch_id, Operation(302));
    AddListResponse(h, Rows({ListRow(b1, name1), ListRow(b2, name2)}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b1.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->records.size() == 1);
      CHECK(inventory->issues.size() == 1);
      CHECK(inventory->issues[0].code == DockerInventoryIssueCode::DuplicateContainerId);
      CHECK(inventory->issues[0].response_index == 1);
      CHECK(inventory->completeness == DockerInventoryCompleteness::Incomplete);
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    auto b1 = BindingForIndex(1);
    auto b2 = BindingForIndex(2);
    const auto shared_name = CanonicalName(b1.domain_id, b1.epoch_id, Operation(401));
    // For the second row's own epoch, use a name with matching domain/epoch is
    // required by row parsing, so the duplicate is generated with same epoch.
    b2.epoch_id = b1.epoch_id;
    const auto same_name = CanonicalName(b2.domain_id, b2.epoch_id, Operation(401));
    CHECK(shared_name == same_name);
    AddListResponse(h, Rows({ListRow(b1, shared_name), ListRow(b2, same_name)}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b1.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->records.size() == 1);
      CHECK(inventory->issues.size() == 1);
      CHECK(inventory->issues[0].code == DockerInventoryIssueCode::DuplicateCreateName);
      CHECK(inventory->issues[0].response_index == 1);
      CHECK(inventory->completeness == DockerInventoryCompleteness::Incomplete);
    }
  }
}

void TestEmptyListIsOnlyCompleteObservation() {
  Harness h;
  if (!h.Init()) return;
  AddListResponse(h, "[]");
  std::atomic_bool cancel{false};
  const auto result = h.controller->ListDomainInventory(
      DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
  const auto* inventory = std::get_if<DockerDomainInventory>(&result);
  CHECK(inventory != nullptr);
  if (inventory) {
    CHECK(inventory->completeness == DockerInventoryCompleteness::Complete);
    CHECK(inventory->response_row_count == 0);
    CHECK(inventory->records.empty());
    CHECK(inventory->issues.empty());
    CHECK(inventory->records_omitted_count == 0);
  }
}

void TestResponseParserBoundaryCases() {
  std::atomic_bool cancel{false};
  {
    Harness h;
    if (!h.Init()) return;
    std::string exact_body = "[]";
    exact_body.append(kDockerMaxInspectBodyBytes - exact_body.size(), ' ');
    AddListResponse(h, std::move(exact_body));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) CHECK(inventory->completeness == DockerInventoryCompleteness::Complete);
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string oversized(kDockerMaxInspectBodyBytes + 1, ' ');
    oversized[0] = '[';
    oversized[1] = ']';
    AddListResponse(h, std::move(oversized));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::ResponseTooLarge));
  }
  {
    Harness h;
    if (!h.Init()) return;
    const auto b = BindingForIndex(12);
    auto row = ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(512)));
    // The root array + 4095 null values is exactly 4096 JSON nodes.
    std::string nodes = "[";
    for (std::size_t i = 0; i < 4095; ++i) {
      if (i != 0) nodes.push_back(',');
      nodes += "null";
    }
    nodes.push_back(']');
    AddListResponse(h, std::move(nodes));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->response_row_count == 4095);
      CHECK(inventory->issues.size() == 256);
      CHECK(inventory->issues_truncated);
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string nodes = "[";
    for (std::size_t i = 0; i < 4096; ++i) {
      if (i != 0) nodes.push_back(',');
      nodes += "null";
    }
    nodes.push_back(']');
    AddListResponse(h, std::move(nodes));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  }
}

void TestFieldStringAndDepthCaps() {
  std::atomic_bool cancel{false};
  const auto b = BindingForIndex(17);
  const std::string valid = ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(517)));
  {
    Harness h;
    if (!h.Init()) return;
    const auto close = valid.rfind('}');
    std::string exact = valid.substr(0, close);
    for (std::size_t i = 0; i < 253; ++i)
      exact += ",\"extra" + std::to_string(i) + "\":0";
    exact += "}"; // 256 fields total in the row object.
    AddListResponse(h, Rows({exact}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) CHECK(inventory->records.size() == 1);
  }
  {
    Harness h;
    if (!h.Init()) return;
    const auto close = valid.rfind('}');
    std::string over = valid.substr(0, close);
    for (std::size_t i = 0; i < 254; ++i)
      over += ",\"extra" + std::to_string(i) + "\":0";
    over += "}"; // 257 fields: structural failure, no partial rows.
    AddListResponse(h, Rows({over}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string with_max_string = valid;
    const auto close = with_max_string.rfind('}');
    with_max_string.insert(close, ",\"ignored\":\"" + std::string(kDockerMaxJsonStringBytes, 'x') + "\"");
    AddListResponse(h, Rows({with_max_string}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) CHECK(inventory->records.size() == 1);
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string over_string = valid;
    const auto close = over_string.rfind('}');
    over_string.insert(close, ",\"ignored\":\"" + std::string(kDockerMaxJsonStringBytes + 1, 'x') + "\"");
    AddListResponse(h, Rows({over_string}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string exact_depth = valid;
    const auto close = exact_depth.rfind('}');
    std::string nested(14, '[');
    nested += '0';
    nested.append(14, ']');
    exact_depth.insert(close, ",\"ignored\":" + nested);
    AddListResponse(h, Rows({exact_depth}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) CHECK(inventory->records.size() == 1);
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::string over_depth = valid;
    const auto close = over_depth.rfind('}');
    std::string nested(15, '[');
    nested += '0';
    nested.append(15, ']');
    over_depth.insert(close, ",\"ignored\":" + nested);
    AddListResponse(h, Rows({over_depth}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidJson));
  }
}

void TestResolveExactCreateNameAndAllLabels() {
  Harness h;
  if (!h.Init()) return;
  const auto identity = Intent();
  CHECK(identity.create_name.size() == 102);
  auto observed = Binding();
  observed.container_id = FullId(678);
  AddListResponse(h, InspectRow(observed, identity.create_name), 200);
  std::atomic_bool cancel{false};
  const auto result = h.controller->ResolveCreateName(identity, h.Deadline(), cancel);
  const auto* resolved = std::get_if<DockerCreateNameResolution>(&result);
  CHECK(resolved != nullptr);
  if (resolved) {
    CHECK(resolved->observation == CreateNameObservation::IdentityMatched);
    CHECK(resolved->observed_binding.has_value());
    CHECK(resolved->issue == std::nullopt);
    if (resolved->observed_binding) {
      CHECK(resolved->observed_binding->container_id == FullId(678));
      CHECK(resolved->observed_binding->domain_id == identity.domain_id);
      CHECK(resolved->observed_binding->epoch_id == identity.epoch_id);
      CHECK(resolved->observed_binding->authority_incarnation == identity.authority_incarnation);
      CHECK(resolved->observed_binding->policy_digest == identity.policy_digest);
      CHECK(resolved->observed_binding->role == identity.role);
      CHECK(resolved->observed_binding->slot_id == identity.slot_id);
      CHECK(resolved->observed_binding->participant_id == identity.participant_id);
      CHECK(resolved->observed_binding->incarnation == identity.incarnation);
    }
    CHECK(resolved->completed_at.value == h.clock.last_sample);
  }
  CHECK(h.transport->calls.size() == 2);
  if (h.transport->calls.size() == 2) {
    CHECK(h.transport->calls[1].method == UnixHttpMethod::Get);
    CHECK(h.transport->calls[1].target == "/v1.48/containers/" + identity.create_name + "/json");
    CHECK(h.transport->calls[1].target.find("prefix") == std::string::npos);
  }
}

void TestResolveLabelMismatchesNeverExposeBinding() {
  const std::atomic_bool cancel{false};
  for (int which = 0; which < 8; ++which) {
    Harness h;
    if (!h.Init()) return;
    const auto identity = Intent();
    auto observed = Binding();
    observed.container_id = FullId(700 + static_cast<std::uint64_t>(which));
    switch (which) {
      case 0: observed.domain_id = Bytes16(0x71); break;
      case 1: observed.epoch_id = Bytes16(0x72); break;
      case 2: observed.authority_incarnation = Bytes16(0x73); break;
      case 3: observed.policy_digest = Bytes32(0x74); break;
      case 4: observed.role = ParticipantRole::Adapter; observed.slot_id = 0;
              observed.participant_id = "adapter-x"; break;
      case 5: observed.slot_id = 77; break;
      case 6: observed.participant_id = "replica-x"; break;
      case 7: observed.incarnation = Bytes16(0x78); break;
    }
    std::string returned_name = identity.create_name;
    if (which == 0 || which == 1) {
      returned_name = CanonicalName(observed.domain_id, observed.epoch_id, Operation());
    }
    AddListResponse(h, InspectRow(observed, returned_name), 200);
    const auto result = h.controller->ResolveCreateName(identity, h.Deadline(), cancel);
    const auto* resolved = std::get_if<DockerCreateNameResolution>(&result);
    CHECK(resolved != nullptr);
    if (resolved) {
      CHECK(resolved->observation == CreateNameObservation::Conflict);
      CHECK(!resolved->observed_binding.has_value());
      CHECK(resolved->issue.has_value());
      if (resolved->issue) CHECK(resolved->issue->code == DockerInventoryIssueCode::LabelMismatch);
    }
    CHECK(h.transport->calls.size() == 2);
  }
}

void TestNameNotFoundIsDiagnosticAndBodyIgnored() {
  Harness h;
  if (!h.Init()) return;
  const auto identity = Intent();
  AddListResponse(h, "not-json-and-must-not-be-exported", 404);
  std::atomic_bool cancel{false};
  const auto result = h.controller->ResolveCreateName(identity, h.Deadline(), cancel);
  const auto* resolved = std::get_if<DockerCreateNameResolution>(&result);
  CHECK(resolved != nullptr);
  if (resolved) {
    CHECK(resolved->observation == CreateNameObservation::NotFoundDiagnostic);
    CHECK(!resolved->observed_binding.has_value());
    CHECK(!resolved->issue.has_value());
    CHECK(resolved->completed_at.value == h.clock.last_sample);
  }
  CHECK(h.transport->calls.size() == 2);
  if (h.transport->calls.size() == 2) CHECK(h.transport->calls[1].method == UnixHttpMethod::Get);
}

void TestCreateNameConflictAndInvalidIntentBeforeIo() {
  {
    Harness h;
    if (!h.Init()) return;
    const auto identity = Intent();
    auto observed = Binding();
    observed.container_id = FullId(810);
    const auto different_operation = Operation(818);
    const auto different_name = CanonicalName(identity.domain_id, identity.epoch_id, different_operation);
    AddListResponse(h, InspectRow(observed, different_name), 200);
    std::atomic_bool cancel{false};
    const auto result = h.controller->ResolveCreateName(identity, h.Deadline(), cancel);
    const auto* resolved = std::get_if<DockerCreateNameResolution>(&result);
    CHECK(resolved != nullptr);
    if (resolved) {
      CHECK(resolved->observation == CreateNameObservation::Conflict);
      CHECK(!resolved->observed_binding);
      CHECK(resolved->issue && resolved->issue->code == DockerInventoryIssueCode::CreateNameConflict);
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    auto invalid = Intent();
    invalid.create_name.push_back('/');
    std::atomic_bool cancel{false};
    const auto result = h.controller->ResolveCreateName(invalid, h.Deadline(), cancel);
    CHECK(IsResolveFailure(result, DockerControllerErrorCode::InvalidTarget));
    CHECK(h.transport->calls.size() == 1); // factory /version only
  }
  {
    Harness h;
    if (!h.Init()) return;
    std::atomic_bool cancel{false};
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::InvalidTarget));
    CHECK(h.transport->calls.size() == 1);
  }
}

void TestWrongDomainAndCanonicalLabelFailures() {
  std::atomic_bool cancel{false};
  {
    Harness h;
    if (!h.Init()) return;
    auto b = BindingForIndex(2);
    b.domain_id = Bytes16(0x77);
    AddListResponse(h, Rows({ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(902)))}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->records.empty());
      CHECK(inventory->issues.size() == 1);
      CHECK(inventory->issues[0].code == DockerInventoryIssueCode::LabelMismatch);
      CHECK(inventory->issues[0].response_index == 0);
      CHECK(inventory->completeness == DockerInventoryCompleteness::Incomplete);
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    auto b = BindingForIndex(2);
    std::string row = ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(902)));
    const std::string slot = "\"io.rateguard.slot\":\"" + std::to_string(b.slot_id) + "\"";
    const auto where = row.find(slot);
    CHECK(where != std::string::npos);
    if (where != std::string::npos) row.replace(where, slot.size(), "\"io.rateguard.slot\":\"09\"");
    AddListResponse(h, Rows({row}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->records.empty());
      CHECK(inventory->issues.size() == 1);
      CHECK(inventory->issues[0].code == DockerInventoryIssueCode::InvalidLabelValue);
    }
  }
  {
    Harness h;
    if (!h.Init()) return;
    auto b = BindingForIndex(2);
    std::string row = ListRow(b, CanonicalName(b.domain_id, b.epoch_id, Operation(902)));
    row.replace(row.find(b.container_id), 64, b.container_id.substr(0, 12));
    AddListResponse(h, Rows({row}));
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{b.domain_id}, h.Deadline(), cancel);
    const auto* inventory = std::get_if<DockerDomainInventory>(&result);
    CHECK(inventory != nullptr);
    if (inventory) {
      CHECK(inventory->records.empty());
      CHECK(inventory->issues.size() == 1);
      CHECK(inventory->issues[0].code == DockerInventoryIssueCode::InvalidContainerId);
    }
  }
}

void TestListHttpFailureNoRetryAndNoMutation() {
  for (const std::uint16_t status : {std::uint16_t{404}, std::uint16_t{500}, std::uint16_t{302}}) {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "daemon-error-body", status);
    std::atomic_bool cancel{false};
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::TransportUnavailable));
    CHECK(h.transport->calls.size() == 2);
    if (h.transport->calls.size() == 2) CHECK(h.transport->calls[1].method == UnixHttpMethod::Get);
  }
}

void TestFinalGateCancellationDeadlineAndClockFailure() {
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "[]");
    std::atomic_bool cancel{false};
    const auto original_deadline = h.Deadline();
    h.transport->after_call = [&](std::size_t call_index) {
      if (call_index == 2) cancel.store(true, std::memory_order_relaxed);
    };
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, original_deadline, cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::Cancelled));
    CHECK(h.transport->calls.size() == 2);
  }
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "[]");
    std::atomic_bool cancel{false};
    const ControllerDeadline deadline{MonoNanos{h.clock.now + 1'000'000}};
    h.transport->after_call = [&](std::size_t call_index) {
      if (call_index == 2) h.clock.now = deadline.at.value;
    };
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, deadline, cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::TimedOut));
    CHECK(h.transport->calls.size() == 2);
  }
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "[]");
    std::atomic_bool cancel{false};
    h.transport->after_call = [&](std::size_t call_index) {
      if (call_index == 2) h.clock.healthy = false;
    };
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::ClockUnavailable));
  }
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "[]");
    std::atomic_bool cancel{false};
    h.transport->after_call = [&](std::size_t call_index) {
      if (call_index == 2) h.clock.throw_now = true;
    };
    const auto result = h.controller->ListDomainInventory(
        DockerDomainInventoryScope{Binding().domain_id}, h.Deadline(), cancel);
    CHECK(IsControllerFailure(result, DockerControllerErrorCode::ClockUnavailable));
  }
}

void TestResolvedNameStatusAndNoRetries() {
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "error", 500);
    std::atomic_bool cancel{false};
    const auto result = h.controller->ResolveCreateName(Intent(), h.Deadline(), cancel);
    CHECK(IsResolveFailure(result, DockerControllerErrorCode::TransportUnavailable));
    CHECK(h.transport->calls.size() == 2);
    if (h.transport->calls.size() == 2) CHECK(h.transport->calls[1].method == UnixHttpMethod::Get);
  }
  {
    Harness h;
    if (!h.Init()) return;
    AddListResponse(h, "[]", 200);
    std::atomic_bool cancel{false};
    const auto result = h.controller->ResolveCreateName(Intent(), h.Deadline(), cancel);
    CHECK(IsResolveFailure(result, DockerControllerErrorCode::InvalidJson));
    CHECK(h.transport->calls.size() == 2);
  }
}

void RunAll() {
  TestListPathAndCanonicalRecords();
  TestRecordCapInclusiveAndOmissionAccounting();
  TestIssueCapAndStableIndices();
  TestMalformedWholeResponseHasNoPartialRows();
  TestTopLevelShapeAndInspectLabelNesting();
  TestValidPrefixIsRetainedWithRowIssues();
  TestDuplicateIdsAndNamesAreNotSilentlyCollapsed();
  TestEmptyListIsOnlyCompleteObservation();
  TestResponseParserBoundaryCases();
  TestFieldStringAndDepthCaps();
  TestResolveExactCreateNameAndAllLabels();
  TestResolveLabelMismatchesNeverExposeBinding();
  TestNameNotFoundIsDiagnosticAndBodyIgnored();
  TestCreateNameConflictAndInvalidIntentBeforeIo();
  TestWrongDomainAndCanonicalLabelFailures();
  TestListHttpFailureNoRetryAndNoMutation();
  TestFinalGateCancellationDeadlineAndClockFailure();
  TestResolvedNameStatusAndNoRetries();
}
}  // namespace

int main() {
  RunAll();
  if (failures != 0) {
    std::cerr << failures << " independent Docker inventory checks failed\n";
    return 1;
  }
  std::cout << "independent Docker inventory fixtures passed\n";
  return 0;
}
