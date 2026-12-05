// Qualification driver for one frozen four-container synthetic epoch. It never
// creates or starts a container, and never authorizes another epoch.
#include "platform/clock_linux.h"
#include "supervisor/bootstrap_store.h"
#include "supervisor/docker_epoch_process_controller.h"

#include <nlohmann/json.hpp>
#include <array>
#include <atomic>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {
using Json = nlohmann::json;
using namespace rateguard::platform;
using namespace rateguard::supervisor;

void Require(bool ok) { if (!ok) throw std::runtime_error("qualification_check_failed"); }
bool Keys(const Json& j, std::initializer_list<const char*> keys) {
  if (!j.is_object() || j.size() != keys.size()) return false;
  for (auto key : keys) if (!j.contains(key)) return false;
  return true;
}
std::string Text(const Json& j, const char* key, std::size_t max = 128) {
  Require(j.at(key).is_string());
  auto s = j.at(key).get<std::string>();
  Require(!s.empty() && s.size() <= max);
  return s;
}
std::uint64_t UInt(const Json& j, const char* key) {
  const auto& v = j.at(key);
  Require(v.is_number_unsigned() || (v.is_number_integer() && v.get<std::int64_t>() >= 0));
  return v.get<std::uint64_t>();
}
std::int64_t Int(const Json& j, const char* key) {
  const auto& v = j.at(key);
  Require(v.is_number_integer());
  if (v.is_number_unsigned()) Require(v.get<std::uint64_t>() <= std::uint64_t(INT64_MAX));
  return v.get<std::int64_t>();
}
template<std::size_t N> std::array<std::uint8_t, N> Hex(const Json& j, const char* key) {
  const auto s = Text(j, key, N * 2);
  Require(s.size() == N * 2);
  std::array<std::uint8_t, N> bytes{};
  auto digit = [](char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < N; ++i) {
    const auto a = digit(s[i*2]), b = digit(s[i*2+1]);
    Require(a >= 0 && b >= 0); bytes[i] = static_cast<std::uint8_t>(a*16+b);
  }
  return bytes;
}
Json ReadFixture(const char* path) {
  Require(path && path[0] == '/');
  const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  Require(fd >= 0);
  struct Guard { int fd; ~Guard() { ::close(fd); } } guard{fd};
  struct stat st{};
  Require(::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 16384);
  std::string bytes;
  std::array<char, 2048> buffer{};
  for (;;) {
    const auto n = ::read(fd, buffer.data(), buffer.size());
    if (n < 0 && errno == EINTR) continue;
    Require(n >= 0); if (n == 0) break;
    Require(bytes.size() + static_cast<std::size_t>(n) <= 16384);
    bytes.append(buffer.data(), static_cast<std::size_t>(n));
  }
  std::vector<std::set<std::string>> objects;
  std::size_t nodes = 0;
  auto callback = [&](int depth, Json::parse_event_t event, Json& parsed) {
    Require(depth <= 8 && ++nodes <= 1024);
    if (event == Json::parse_event_t::object_start) objects.emplace_back();
    if (event == Json::parse_event_t::key) {
      Require(!objects.empty());
      const auto key = parsed.get<std::string>();
      Require(key.size() <= 128 && objects.back().insert(key).second);
    }
    if (event == Json::parse_event_t::object_end) { Require(!objects.empty()); objects.pop_back(); }
    if (event == Json::parse_event_t::value && parsed.is_string())
      Require(parsed.get_ref<const std::string&>().size() <= 4096);
    return true;
  };
  return Json::parse(bytes, callback);
}
struct Fixture {
  DockerProcessControllerConfig config;
  ClockIdentity clock{};
  BootstrapPlan plan;
  OperationId operation{};
  std::vector<ObservedContainerTarget> observed;
};
Fixture Parse(const Json& j) {
  Require(Keys(j, {"schema_version", "socket_path", "api_version", "expected_clock_identity",
    "expected_observer_pid_namespace", "stop_operation_id", "participants"}));
  Require(UInt(j, "schema_version") == 1);
  Fixture f;
  f.config.unix_socket_path = Text(j, "socket_path", 107);
  Require(f.config.unix_socket_path.front() == '/');
  f.config.engine_api_version = Text(j, "api_version", 16);
  const auto& c = j.at("expected_clock_identity");
  Require(Keys(c, {"boot_uuid", "namespace_device", "namespace_inode", "monotonic_offset_seconds",
    "monotonic_offset_nanoseconds", "boottime_offset_seconds", "boottime_offset_nanoseconds", "clock_id"}));
  f.clock.boot_uuid = Hex<16>(c, "boot_uuid");
  f.clock.namespace_device = UInt(c, "namespace_device"); f.clock.namespace_inode = UInt(c, "namespace_inode");
  f.clock.monotonic_offset_seconds = Int(c, "monotonic_offset_seconds");
  f.clock.boottime_offset_seconds = Int(c, "boottime_offset_seconds");
  const auto mono_ns = UInt(c, "monotonic_offset_nanoseconds"), boot_ns = UInt(c, "boottime_offset_nanoseconds");
  Require(mono_ns < 1000000000 && boot_ns < 1000000000 && UInt(c, "clock_id") <= INT32_MAX);
  f.clock.monotonic_offset_nanoseconds = static_cast<std::uint32_t>(mono_ns);
  f.clock.boottime_offset_nanoseconds = static_cast<std::uint32_t>(boot_ns);
  f.clock.clock_id = static_cast<std::int32_t>(UInt(c, "clock_id"));
  const auto& ns = j.at("expected_observer_pid_namespace");
  Require(Keys(ns, {"device", "inode"}));
  f.config.process_probe.expected_observer_pid_namespace = {UInt(ns, "device"), UInt(ns, "inode")};
  f.operation = Hex<16>(j, "stop_operation_id");
  Require(!rateguard::supervisor::detail::AllZero(f.operation));
  const auto& participants = j.at("participants");
  Require(participants.is_array() && participants.size() == 4);
  std::set<ParticipantRole> roles;
  for (const auto& row : participants) {
    Require(Keys(row, {"binding", "recorded_process"}));
    const auto& b = row.at("binding");
    Require(Keys(b, {"domain_id", "epoch_id", "authority_incarnation", "policy_digest", "role",
      "slot_id", "participant_id", "incarnation", "container_id"}));
    DockerTargetBinding binding;
    binding.domain_id = Hex<16>(b, "domain_id"); binding.epoch_id = Hex<16>(b, "epoch_id");
    binding.authority_incarnation = Hex<16>(b, "authority_incarnation");
    binding.policy_digest = Hex<32>(b, "policy_digest"); binding.incarnation = Hex<16>(b, "incarnation");
    const auto role = Text(b, "role", 16);
    if (role == "authority") binding.role = ParticipantRole::Authority;
    else if (role == "replica") binding.role = ParticipantRole::Replica;
    else if (role == "adapter") binding.role = ParticipantRole::Adapter;
    else { Require(role == "witness"); binding.role = ParticipantRole::Witness; }
    Require(roles.insert(binding.role).second && UInt(b, "slot_id") <= UINT32_MAX);
    binding.slot_id = static_cast<std::uint32_t>(UInt(b, "slot_id"));
    binding.participant_id = Text(b, "participant_id", 64); binding.container_id = Text(b, "container_id", 64);
    const auto& p = row.at("recorded_process"); Require(Keys(p, {"host_pid", "pid_start_ticks"}));
    ObservedContainerTarget observed{binding, UInt(p, "host_pid"), UInt(p, "pid_start_ticks"), f.clock};
    Require(ValidateRecoveryContainerTarget(RecoveryContainerTarget{observed}));
    if (f.observed.empty()) {
      f.plan.domain_id = binding.domain_id; f.plan.epoch_id = binding.epoch_id;
      f.plan.authority_incarnation = binding.authority_incarnation; f.plan.policy_digest = binding.policy_digest;
      f.plan.expected_clock_identity = f.clock;
    }
    Require(binding.domain_id == f.plan.domain_id && binding.epoch_id == f.plan.epoch_id &&
      binding.authority_incarnation == f.plan.authority_incarnation && binding.policy_digest == f.plan.policy_digest);
    f.plan.participants.push_back({binding.role, binding.slot_id, binding.participant_id, binding.incarnation, binding.container_id});
    f.observed.push_back(std::move(observed));
  }
  return f;
}
struct TemporaryRoot {
  std::string parent;
  TemporaryRoot() { char path[] = "/tmp/rg-gate-probe-XXXXXX"; auto* p = ::mkdtemp(path); Require(p); parent = p; }
  ~TemporaryRoot() { std::error_code ignored; std::filesystem::remove_all(parent, ignored); }
};
void Run(const Fixture& f, Json& output, std::string& stage) {
  stage = "qualified_native_controller";
  auto clock_result = CreateLinuxClock(f.clock);
  auto& clock = *std::get<std::unique_ptr<LinuxMonotonicClock>>(clock_result);
  auto recovery_result = CreateLinuxDockerProcessController(f.config, clock);
  auto& recovery = *std::get<std::unique_ptr<IRecoveryProcessController>>(recovery_result);
  std::atomic_bool cancel{false};
  auto inspect = [&](const ObservedContainerTarget& target, bool exited) {
    const auto d = std::get<ControllerDeadline>(MakeDefaultInspectDeadline(clock));
    const auto result = recovery.Inspect(RecoveryContainerTarget{target}, d, cancel);
    const auto* obs = std::get_if<DockerContainerObservation>(&result);
    return obs && obs->disposition == (exited ? DockerObservationDisposition::MatchedExited : DockerObservationDisposition::MatchedRunning)
      && (!exited || obs->exit_evidence_scope == DockerExitEvidenceScope::RuntimeAndRecordedProcessAbsent);
  };
  stage = "observed_running_all";
  for (const auto& observed : f.observed) Require(inspect(observed, false));
  output["checks"]["observed_running_all"] = true;
  stage = "durable_bootstrap";
  TemporaryRoot temp;
  auto owner_result = RuntimeOwner::CreateNew(temp.parent + "/runtime", f.plan.domain_id);
  auto owner = std::move(std::get<std::unique_ptr<RuntimeOwner>>(owner_result));
  auto claim = owner->ClaimInitialEpoch(f.plan.epoch_id);
  auto store = BootstrapStore::CreateNew(std::move(std::get<InitialEpochClaim>(claim)), f.plan);
  Require(store.ok() && store.visibility == BootstrapVisibility::Durable);
  for (std::size_t i = 0; i < f.observed.size(); ++i) {
    const auto before = store.store->Snapshot(); Require(bool(before));
    const auto digest = BootstrapDigestV1(*before);
    const auto& o = f.observed[i];
    const auto update = store.store->RecordIdentity(before->revision(), std::get<std::array<std::uint8_t, 32>>(digest),
      {f.plan.participants[i], o.host_pid, o.pid_start_ticks, o.clock_identity});
    Require(update.store_error == BootstrapStoreError::None && update.transition_status == BootstrapError::None &&
      update.visibility == BootstrapVisibility::Durable);
  }
  stage = "immutable_gate_binding";
  auto result = CreateDockerEpochBinding(*store.store, clock, recovery, cancel);
  auto binding = std::move(std::get<std::unique_ptr<DockerEpochBinding>>(result));
  Require(bool(binding)); output["checks"]["durable_ready"] = true;
  auto gate = std::get<std::shared_ptr<EpochGate>>(EpochGate::Create(binding->candidate(), binding->controller()));
  stage = "activate"; Require(std::holds_alternative<std::monostate>(gate->Activate()) && gate->phase() == EpochPhase::Active);
  output["checks"]["activated"] = true;
  stage = "begin_drain"; Require(std::holds_alternative<std::monostate>(gate->BeginDrain(f.operation, DrainCause::Requested)) && gate->phase() == EpochPhase::Draining);
  output["checks"]["draining"] = true;
  stage = "fence_and_close";
  Require(std::holds_alternative<std::monostate>(gate->FenceAndClose(f.operation)) && gate->phase() == EpochPhase::Closed);
  output["checks"]["closed"] = true;
  stage = "independent_observed_exit_all";
  for (const auto& observed : f.observed) Require(inspect(observed, true));
  output["checks"]["observed_exit_all"] = true;
  stage = "complete";
}
}  // namespace
int main(int argc, char** argv) {
  if (argc != 3 || std::string(argv[1]) != "--fixture") {
    std::cerr << "usage: docker_epoch_gate_linux_probe --fixture /absolute/path\n"; return 2;
  }
  Json output = {{"schema_version", 1}, {"passed", false}, {"participant_count", 4}, {"selected_api_version", ""},
    {"checks", {{"durable_ready", false}, {"observed_running_all", false}, {"activated", false},
      {"draining", false}, {"closed", false}, {"observed_exit_all", false}}},
    {"scope", "one frozen owned synthetic fixture; no successor authorization or global host proof"}};
  std::string stage = "fixture_validation";
  try { const auto f = Parse(ReadFixture(argv[2])); output["selected_api_version"] = f.config.engine_api_version;
    Run(f, output, stage); output["passed"] = true;
  } catch (...) {}
  output["setup_stage"] = stage; std::cout << output.dump() << '\n';
  return output["passed"] == true ? 0 : 1;
}
