#if !defined(__linux__)
#include <iostream>
int main() {
  std::cout << "UNSUPPORTED: Linux AF_UNIX credentials fixture requires Linux\n";
  return 77;
}
#else
#include "authority/local_witness_client.h"
#include "policy/policy_loader.h"
#include "platform/clock_linux.h"
#include "platform/linux_proc_stat_parser.h"
#include "platform/linux_process_probe.h"
#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/witness_server.h"
#include "supervisor/witness_wire.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <poll.h>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/un.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <variant>
#include <vector>
#include <thread>

namespace {
namespace auth = rateguard::authority;
namespace pol = rateguard::policy;
namespace plat = rateguard::platform;
namespace sup = rateguard::supervisor;
namespace w = rateguard::supervisor::witness_v1;
namespace ipc = rateguard::supervisor::witness_ipc_v1;

int failures = 0;
#define CHECK(x) do { if (!(x)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #x "\n"; ++failures; } } while (false)

template <std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t v) {
  std::array<std::uint8_t, N> out{};
  out.fill(v);
  return out;
}

std::string PolicyJson() {
  const std::string epoch(32, '2'), authority_id(32, '3'), trust(64, '4'), replica(32, '5');
  return "{\"schema_version\":1,\"mode\":\"strict\",\"epoch_id\":\"" + epoch +
      "\",\"authority_incarnation\":\"" + authority_id + "\",\"trust_root_sha256\":\"" + trust +
      "\",\"replica_slots\":[{\"slot_id\":7,\"incarnation_id\":\"" + replica +
      "\"}],\"tenants\":[{\"tenant_id\":\"tenant-a\",\"capacity_units\":\"2\","
      "\"rate_units_per_second\":\"2\",\"operations\":[{\"operation_id\":\"read\","
      "\"cost_units\":\"1\"},{\"operation_id\":\"write\",\"cost_units\":\"2\"}]}],"
      "\"principals\":[{\"uri\":\"spiffe://rateguard.local/authority/" + authority_id +
      "\",\"role\":\"authority\",\"permissions\":[]},{\"uri\":\"spiffe://rateguard.local/replica/7/" +
      replica + "\",\"role\":\"replica\",\"slot_id\":7,\"permissions\":[]},{"
      "\"uri\":\"spiffe://rateguard.local/adapter/test\",\"role\":\"adapter\","
      "\"permissions\":[{\"tenant_id\":\"tenant-a\",\"operation_id\":\"read\"}]}]}";
}

class TempDir final {
 public:
  TempDir() {
    std::array<char, 64> path{};
    constexpr std::string_view pattern = "/tmp/rg008-native-ipc-XXXXXX";
    std::copy(pattern.begin(), pattern.end(), path.begin());
    if (char* made = ::mkdtemp(path.data())) path_ = made;
  }
  ~TempDir() { if (!path_.empty()) std::filesystem::remove_all(path_); }
  const std::string& path() const { return path_; }
 private:
  std::string path_;
};

bool ReadExactWithTimeout(int fd, void* data, std::size_t size, int timeout_ms) {
  auto* out = static_cast<unsigned char*>(data);
  std::size_t used = 0;
  const auto start = std::chrono::steady_clock::now();
  while (used < size) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    const int left = timeout_ms - static_cast<int>(elapsed);
    if (left <= 0) return false;
    pollfd p{fd, POLLIN, 0};
    const int ready = ::poll(&p, 1, left);
    if (ready <= 0) return false;
    const auto n = ::read(fd, out + used, size - used);
    if (n <= 0) return false;
    used += static_cast<std::size_t>(n);
  }
  return true;
}

bool WriteExact(int fd, const void* data, std::size_t size) {
  const auto* in = static_cast<const unsigned char*>(data);
  std::size_t used = 0;
  while (used < size) {
    const auto n = ::write(fd, in + used, size - used);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    used += static_cast<std::size_t>(n);
  }
  return true;
}

class ChildReaper final {
 public:
  ChildReaper(pid_t first, pid_t second, int first_go, int first_client_go,
              int second_go) noexcept
      : first_(first), second_(second), first_go_(first_go),
        first_client_go_(first_client_go), second_go_(second_go) {}
  ChildReaper(const ChildReaper&) = delete;
  ChildReaper& operator=(const ChildReaper&) = delete;
  ~ChildReaper() {
    const char stop = '0';
    if (first_ > 0 && first_go_ >= 0) (void)WriteExact(first_go_, &stop, 1);
    if (first_ > 0 && first_client_go_ >= 0) (void)WriteExact(first_client_go_, &stop, 1);
    if (second_ > 0 && second_go_ >= 0) (void)WriteExact(second_go_, &stop, 1);
    Reap(first_);
    Reap(second_);
    for (int fd : {first_go_, first_client_go_, second_go_})
      if (fd >= 0) (void)::close(fd);
  }
  void MarkReaped(pid_t pid) noexcept {
    if (pid == first_) first_ = -1;
    if (pid == second_) second_ = -1;
  }
 private:
  static void Reap(pid_t& pid) noexcept {
    if (pid <= 0) return;
    int status = 0;
    for (int i = 0; i < 100; ++i) {
      const auto result = ::waitpid(pid, &status, WNOHANG);
      if (result == pid || (result < 0 && errno == ECHILD)) { pid = -1; return; }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    (void)::kill(pid, SIGKILL);
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    pid = -1;
  }
  pid_t first_;
  pid_t second_;
  int first_go_;
  int first_client_go_;
  int second_go_;
};

std::optional<std::uint64_t> ReadStartTicks(pid_t pid) {
  std::ifstream input("/proc/" + std::to_string(pid) + "/stat", std::ios::binary);
  std::string line;
  if (!input || !std::getline(input, line)) return std::nullopt;
  const auto parsed = plat::detail::ParseLinuxProcStat(line);
  const auto* value = std::get_if<plat::detail::ParsedProcStat>(&parsed);
  if (!value || value->pid != static_cast<std::uint64_t>(pid)) return std::nullopt;
  return value->start_ticks;
}

std::optional<plat::LinuxPidNamespaceIdentity> CurrentPidNamespace() {
  struct stat st{};
  if (::stat("/proc/self/ns/pid", &st) != 0) return std::nullopt;
  return plat::LinuxPidNamespaceIdentity{static_cast<std::uint64_t>(st.st_dev),
                                         static_cast<std::uint64_t>(st.st_ino)};
}

bool SendFd(int socket, int fd) {
  char byte = 'F';
  iovec io{&byte, 1};
  alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
  msghdr msg{}; msg.msg_iov = &io; msg.msg_iovlen = 1;
  msg.msg_control = control.data(); msg.msg_controllen = control.size();
  cmsghdr* c = CMSG_FIRSTHDR(&msg);
  if (!c) return false;
  c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
  std::memcpy(CMSG_DATA(c), &fd, sizeof(fd));
  return ::sendmsg(socket, &msg, MSG_NOSIGNAL) == 1;
}

int ReceiveFd(int socket) {
  char byte{};
  iovec io{&byte, 1};
  alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
  msghdr msg{}; msg.msg_iov = &io; msg.msg_iovlen = 1;
  msg.msg_control = control.data(); msg.msg_controllen = control.size();
  if (::recvmsg(socket, &msg, 0) != 1 || byte != 'F' || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
    return -1;
  cmsghdr* c = CMSG_FIRSTHDR(&msg);
  if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
      c->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
  int fd = -1; std::memcpy(&fd, CMSG_DATA(c), sizeof(fd)); return fd;
}

int ConnectSeqpacket(const std::string& path) {
  const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  sockaddr_un addr{}; addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path)) { ::close(fd); return -1; }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return -1; }
  return fd;
}

// Simulate local post-response work consuming the remaining fixed IPC budget.
// Delegate both security observations to the real recorded-process probe.
class DelaySecondProbe final : public plat::IRecordedProcessProbe {
 public:
  explicit DelaySecondProbe(plat::IRecordedProcessProbe& delegate):delegate_(delegate){}
  plat::LinuxProcessProbeResult Check(const plat::RecordedLinuxProcess& recorded,
      plat::MonoNanos deadline,const std::atomic_bool& cancel) noexcept override {
    auto result=delegate_.Check(recorded,deadline,cancel);
    if(++checks_==2)std::this_thread::sleep_for(std::chrono::milliseconds(30));
    return result;
  }
 private:
  plat::IRecordedProcessProbe& delegate_;
  unsigned checks_{};
};

// Inject a typed post-response observation failure without changing socket
// identity or sleeping. Classification must preserve its actual finite reason.
class FailSecondProbe final : public plat::IRecordedProcessProbe {
 public:
  FailSecondProbe(plat::IRecordedProcessProbe& delegate,plat::LinuxProcessReason reason)
      :delegate_(delegate),reason_(reason){}
  plat::LinuxProcessProbeResult Check(const plat::RecordedLinuxProcess& recorded,
      plat::MonoNanos deadline,const std::atomic_bool& cancel) noexcept override{
    if(++calls_==2)return plat::LinuxProcessProbeFailure{reason_};
    return delegate_.Check(recorded,deadline,cancel);
  }
 private:
  plat::IRecordedProcessProbe& delegate_;
  plat::LinuxProcessReason reason_;
  unsigned calls_{};
};

void ChildAuthority(int go_fd, int ready_fd, int client_go_fd, int result_fd,
                    int handoff_fd, const std::string& socket_path,
                    const plat::ClockIdentity& identity, const sup::RegisteredWitnessPeer& server_peer,
                    const w::EpochBinding& binding, const w::StrictRequest& legitimate,
                    const w::BucketImage& before, int other_handoff_fd) {
  ::close(other_handoff_fd);
  char go{};
  if (!ReadExactWithTimeout(go_fd, &go, 1, 15000) || go != '1') _exit(31);
  const int raw = ConnectSeqpacket(socket_path);
  if (raw < 0 || !SendFd(handoff_fd, raw)) {
    const char status = 'E'; (void)WriteExact(ready_fd, &status, 1); _exit(32);
  }
  ::close(raw); ::close(handoff_fd);
  const char connected = 'C'; if (!WriteExact(ready_fd, &connected, 1)) _exit(33);
  if (!ReadExactWithTimeout(client_go_fd, &go, 1, 15000) || go != '1') _exit(34);

  auto clock_result = plat::CreateLinuxClock(identity);
  auto* clock_ptr = std::get_if<std::unique_ptr<plat::LinuxMonotonicClock>>(&clock_result);
  auto ns = CurrentPidNamespace();
  if (!clock_ptr || !*clock_ptr || !ns) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(35); }
  plat::LinuxProcessProbeConfig probe_config{*ns, "/proc"};
  auto probe_result = plat::CreateLinuxRecordedProcessProbe(probe_config, **clock_ptr);
  auto* probe_ptr = std::get_if<std::unique_ptr<plat::IRecordedProcessProbe>>(&probe_result);
  if (!probe_ptr || !*probe_ptr) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(36); }

  const std::atomic_bool cancel{false};
  auto deadline = [&]() -> std::optional<plat::MonoNanos> {
    auto now = (*clock_ptr)->Now();
    auto* value = std::get_if<plat::MonoNanos>(&now);
    if (!value || value->value > UINT64_MAX - 20'000'000ULL) return std::nullopt;
    return plat::MonoNanos{value->value + 20'000'000ULL};
  };
  // A wrong expected server start-time and a wrong observer PID namespace
  // must fail before a request is sent. The legitimate request below uses the
  // same process but correct recorded identities.
  auto wrong_start_peer = server_peer;
  ++wrong_start_peer.process.pid_start_ticks;
  auth::LocalWitnessClientConfig wrong_start_config{socket_path, wrong_start_peer, binding};
  auto wrong_start_client_result = auth::LocalWitnessClient::Create(
      std::move(wrong_start_config), **clock_ptr, **probe_ptr);
  auto* wrong_start_client = std::get_if<std::unique_ptr<auth::LocalWitnessClient>>(
      &wrong_start_client_result);
  if (!wrong_start_client || !*wrong_start_client) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(37);
  }
  auto wrong_start_deadline = deadline();
  if (!wrong_start_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(38); }
  auto wrong_start_result = (*wrong_start_client)->Validate(legitimate, before,
      *wrong_start_deadline, cancel);
  const auto* wrong_start_failure = std::get_if<auth::WitnessFailure>(&wrong_start_result);
  if (!wrong_start_failure || wrong_start_failure->code != w::Error::OwnershipFailure ||
      wrong_start_failure->commitment != rateguard::v1::contract::Commitment::NotCommitted ||
      wrong_start_failure->stage != auth::WitnessFailureStage::BeforeSendIdentity ||
      wrong_start_failure->response_250us != 0 || wrong_start_failure->after_response_250us != 0) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(39);
  }

  auto wrong_ns = *ns;
  ++wrong_ns.inode;
  plat::LinuxProcessProbeConfig bad_ns_config{wrong_ns, "/proc"};
  auto bad_probe_result = plat::CreateLinuxRecordedProcessProbe(bad_ns_config, **clock_ptr);
  auto* bad_probe = std::get_if<std::unique_ptr<plat::IRecordedProcessProbe>>(&bad_probe_result);
  if (bad_probe && *bad_probe) {
    auth::LocalWitnessClientConfig bad_ns_client_config{socket_path, server_peer, binding};
    auto bad_ns_client_result = auth::LocalWitnessClient::Create(
        std::move(bad_ns_client_config), **clock_ptr, **bad_probe);
    auto* bad_ns_client = std::get_if<std::unique_ptr<auth::LocalWitnessClient>>(&bad_ns_client_result);
    if (!bad_ns_client || !*bad_ns_client) {
      const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(40);
    }
    auto bad_ns_deadline = deadline();
    if (!bad_ns_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(41); }
    auto bad_ns_result = (*bad_ns_client)->Validate(legitimate, before, *bad_ns_deadline, cancel);
    const auto* bad_ns_failure = std::get_if<auth::WitnessFailure>(&bad_ns_result);
    if (!bad_ns_failure || bad_ns_failure->code != w::Error::OwnershipFailure ||
        bad_ns_failure->commitment != rateguard::v1::contract::Commitment::NotCommitted) {
      const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(42);
    }
  }
  DelaySecondProbe slow_probe(**probe_ptr);
  auth::LocalWitnessClientConfig slow_config{socket_path,server_peer,binding};
  auto slow_client_result=auth::LocalWitnessClient::Create(
      std::move(slow_config),**clock_ptr,slow_probe);
  auto* slow_client=std::get_if<std::unique_ptr<auth::LocalWitnessClient>>(&slow_client_result);
  auto slow_deadline=deadline();
  if(!slow_client||!*slow_client||!slow_deadline){
    const char e='E';(void)WriteExact(result_fd,&e,1);_exit(70);
  }
  auto late=(*slow_client)->Validate(legitimate,before,*slow_deadline,cancel);
  const auto* late_failure=std::get_if<auth::WitnessFailure>(&late);
  if(!late_failure||late_failure->code!=w::Error::OwnershipFailure||
      late_failure->commitment!=rateguard::v1::contract::Commitment::NotCommitted||
      late_failure->stage!=auth::WitnessFailureStage::AfterResponseDeadline||
      late_failure->after_response_250us<120){
    const char e='E';(void)WriteExact(result_fd,&e,1);_exit(71);
  }
  // The ordinary client below recovers the exact retained Validate permit and
  // aborts it; no late response grants admission or releases a reservation.
  for(const auto reason:{plat::LinuxProcessReason::DeadlineExpired,plat::LinuxProcessReason::PidReused}){
    FailSecondProbe injected(**probe_ptr,reason);
    auto typed_result=auth::LocalWitnessClient::Create(
        auth::LocalWitnessClientConfig{socket_path,server_peer,binding},**clock_ptr,injected);
    auto* typed=std::get_if<std::unique_ptr<auth::LocalWitnessClient>>(&typed_result);
    const auto typed_deadline=deadline();
    if(!typed||!*typed||!typed_deadline){const char e='E';(void)WriteExact(result_fd,&e,1);_exit(72);}
    const auto result=(*typed)->Validate(legitimate,before,*typed_deadline,cancel);
    const auto* failure=std::get_if<auth::WitnessFailure>(&result);
    if(!failure||failure->process_failure_reason!=reason||
       failure->stage!=auth::WitnessFailureStage::AfterResponseIdentity||
       failure->code!=(reason==plat::LinuxProcessReason::DeadlineExpired?w::Error::TimedOut:w::Error::OwnershipFailure)||
       failure->commitment!=rateguard::v1::contract::Commitment::NotCommitted){
      const char e='E';(void)WriteExact(result_fd,&e,1);_exit(73);
    }
  }
  auth::LocalWitnessClientConfig config{socket_path, server_peer, binding};
  auto client_result = auth::LocalWitnessClient::Create(std::move(config), **clock_ptr, **probe_ptr);
  auto* client = std::get_if<std::unique_ptr<auth::LocalWitnessClient>>(&client_result);
  if (!client || !*client) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(43); }
  auto d1 = deadline();
  if (!d1) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(44); }
  auto first = (*client)->Validate(legitimate, before, *d1, cancel);
  auto* permit1 = std::get_if<auth::WitnessPermit>(&first);
  if (!permit1) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(45); }
  auto d2 = deadline();
  if (!d2) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(46); }
  auto duplicate = (*client)->Validate(legitimate, before, *d2, cancel);
  auto* permit2 = std::get_if<auth::WitnessPermit>(&duplicate);
  if (!permit2 || permit1->token != permit2->token || permit1->fingerprint != permit2->fingerprint) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(47);
  }
  auto abort_deadline = deadline();
  if (!abort_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(48); }
  auto aborted = (*client)->Abort(*permit1, *abort_deadline, cancel);
  if (!std::holds_alternative<std::monostate>(aborted)) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(49);
  }
  // A successful Abort response must release the reservation so a different
  // attempt at the same uncommitted tenant version can acquire a fresh token.
  w::StrictRequest committed_request = legitimate;
  committed_request.attempt_id = Fill<16>(0xc3);
  auto replacement_deadline = deadline();
  if (!replacement_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(50); }
  auto replacement = (*client)->Validate(committed_request, before,
                                         *replacement_deadline, cancel);
  auto* replacement_permit = std::get_if<auth::WitnessPermit>(&replacement);
  if (!replacement_permit || replacement_permit->token == permit1->token) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(51);
  }
  auto commit_now = (*clock_ptr)->Now();
  auto* commit_time = std::get_if<plat::MonoNanos>(&commit_now);
  if (!commit_time || commit_time->value < before.last_refill_ns) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(52);
  }
  w::StrictCommit commit;
  commit.request = committed_request;
  commit.commit_ns = commit_time->value;
  commit.before = before;
  commit.after = w::BucketImage{"tenant-a", 1, 0, commit.commit_ns};
  commit.outcome = w::Outcome::Allow;
  const auto next_hash = w::StateHash(binding, commit.after);
  const auto* next_hash_value = std::get_if<w::Digest>(&next_hash);
  if (!next_hash_value) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(53); }
  commit.new_state_hash = *next_hash_value;
  auto commit_deadline = deadline();
  if (!commit_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(54); }
  auto committed = (*client)->Commit(*replacement_permit, commit, *commit_deadline, cancel);
  auto* receipt1 = std::get_if<auth::WitnessReceipt>(&committed);
  if (!receipt1 || receipt1->journal_index != 1) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(55);
  }
  auto duplicate_deadline = deadline();
  if (!duplicate_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(56); }
  auto duplicate_commit = (*client)->Commit(*replacement_permit, commit, *duplicate_deadline, cancel);
  auto* receipt2 = std::get_if<auth::WitnessReceipt>(&duplicate_commit);
  if (!receipt2 || receipt2->journal_index != receipt1->journal_index ||
      receipt2->record_hash != receipt1->record_hash ||
      receipt2->payload_hash != receipt1->payload_hash) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(57);
  }
  auto query_deadline = deadline();
  if (!query_deadline) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(58); }
  auto query = (*client)->QueryAck(commit, *query_deadline, cancel);
  auto* query_value = std::get_if<auth::WitnessQuery>(&query);
  if (!query_value || query_value->state != auth::WitnessQueryState::Durable ||
      !query_value->receipt || query_value->receipt->record_hash != receipt1->record_hash ||
      query_value->receipt->journal_index != receipt1->journal_index) {
    const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(59);
  }
  auto invalid_permit=*replacement_permit;
  invalid_permit.token^=0x80U;
  const auto invalid_deadline=deadline();
  if(!invalid_deadline){const char e='E';(void)WriteExact(result_fd,&e,1);_exit(74);}
  const auto invalid_proof=(*client)->ResolveTimedOutCommit(invalid_permit,commit,*invalid_deadline,cancel);
  if(!std::holds_alternative<auth::WitnessFailure>(invalid_proof)){
    const char e='E';(void)WriteExact(result_fd,&e,1);_exit(75);
  }
  const auto resolve_deadline=deadline();
  if(!resolve_deadline){const char e='E';(void)WriteExact(result_fd,&e,1);_exit(76);}
  const auto resolved=(*client)->ResolveTimedOutCommit(*replacement_permit,commit,*resolve_deadline,cancel);
  const auto* continuity=std::get_if<auth::WitnessReceipt>(&resolved);
  if(!continuity||continuity->journal_index!=receipt1->journal_index||
     continuity->record_hash!=receipt1->record_hash||continuity->payload_hash!=receipt1->payload_hash){
    const char e='E';(void)WriteExact(result_fd,&e,1);_exit(77);
  }
  const char success='S'; (void)WriteExact(result_fd,&success,1);
  _exit(0);
}

void ChildFdHolder(int go_fd, int result_fd, int handoff_fd, int other_handoff_fd,
                   const std::vector<std::uint8_t>& attack_packet) {
  ::close(other_handoff_fd);
  char go{};
  if (!ReadExactWithTimeout(go_fd, &go, 1, 15000) || go != '1') _exit(51);
  const int fd = ReceiveFd(handoff_fd);
  ::close(handoff_fd);
  if (fd < 0) { const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(52); }
  auto live_packet = attack_packet;
  timespec now{};
  if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0) {
    ::close(fd); const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(53);
  }
  const auto ns = static_cast<std::uint64_t>(now.tv_sec) * 1'000'000'000ULL +
                  static_cast<std::uint64_t>(now.tv_nsec);
  if (ns > UINT64_MAX - 19'000'000ULL || live_packet.size() < 32) {
    ::close(fd); const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(53);
  }
  const auto deadline = ns + 19'000'000ULL;
  for (int i = 0; i < 8; ++i)
    live_packet[24 + static_cast<std::size_t>(i)] =
        static_cast<std::uint8_t>(deadline >> (56 - 8 * i));
  const auto sent = ::send(fd, live_packet.data(), live_packet.size(), MSG_NOSIGNAL);
  if (sent != static_cast<ssize_t>(attack_packet.size())) {
    ::close(fd); const char e='E'; (void)WriteExact(result_fd,&e,1); _exit(53);
  }
  pollfd p{fd, static_cast<short>(POLLIN | POLLHUP), 0};
  const int ready = ::poll(&p, 1, 1000);
  bool no_reply_and_closed = false;
  if (ready > 0 && (p.revents & POLLIN)) {
    std::array<std::uint8_t, ipc::kMaxPacketBytes> buf{};
    const auto received = ::recv(fd, buf.data(), buf.size(), 0);
    no_reply_and_closed = received == 0 && (p.revents & POLLHUP) != 0;
  } else if (ready > 0 && (p.revents & POLLHUP) != 0) {
    no_reply_and_closed = true;
  }
  ::close(fd);
  const char status = no_reply_and_closed ? 'S' : 'E';
  (void)WriteExact(result_fd, &status, 1);
  _exit(no_reply_and_closed ? 0 : 54);
}

}  // namespace

int main() {
  using namespace std::chrono_literals;
  (void)::signal(SIGPIPE, SIG_IGN);
  TempDir temp;
  CHECK(!temp.path().empty());
  if (temp.path().empty()) return 1;

  auto identity_result = plat::detail::ProbeCurrentLinuxClockIdentity();
  auto* identity = std::get_if<plat::ClockIdentity>(&identity_result);
  CHECK(identity != nullptr);
  if (!identity) return 1;
  auto clock_result = plat::CreateLinuxClock(*identity);
  auto* clock_ptr = std::get_if<std::unique_ptr<plat::LinuxMonotonicClock>>(&clock_result);
  CHECK(clock_ptr && *clock_ptr);
  if (!clock_ptr || !*clock_ptr) return 1;

  auto loaded = pol::PolicyLoader::Load(PolicyJson());
  auto* policy = std::get_if<std::shared_ptr<const pol::PolicySnapshot>>(&loaded);
  CHECK(policy != nullptr);
  if (!policy) return 1;
  auto seed_result = w::GenesisSeed::Create(*policy, Fill<16>(0x11), **clock_ptr);
  auto* seed = std::get_if<w::GenesisSeed>(&seed_result);
  CHECK(seed != nullptr);
  if (!seed) return 1;
  const w::BucketImage before{"tenant-a", 0, 2'000'000'000ULL, seed->header().genesis_ns};
  const auto state_hash = w::StateHash(seed->binding(), before);
  auto* before_hash = std::get_if<w::Digest>(&state_hash);
  CHECK(before_hash != nullptr);
  if (!before_hash) return 1;
  w::StrictRequest attacker{seed->binding(), pol::Mode::Strict, "tenant-a", 1,
      Fill<16>(0xa1), "write", 2, *before_hash};
  w::StrictRequest legitimate{seed->binding(), pol::Mode::Strict, "tenant-a", 1,
      Fill<16>(0xb2), "write", 2, *before_hash};
  auto attack_payload_result = ipc::EncodeStrictRequest(attacker, before);
  auto* attack_payload = std::get_if<std::vector<std::uint8_t>>(&attack_payload_result);
  CHECK(attack_payload != nullptr);
  if (!attack_payload) return 1;
  auto attack_frame_result = ipc::EncodePacket(ipc::Packet{ipc::Opcode::Validate, false, 9,
      plat::MonoNanos{1}, *attack_payload});
  auto* attack_frame = std::get_if<std::vector<std::uint8_t>>(&attack_frame_result);
  CHECK(attack_frame != nullptr);
  if (!attack_frame) return 1;

  auto parent_start = ReadStartTicks(::getpid());
  CHECK(parent_start.has_value());
  if (!parent_start) return 1;
  const auto namespace_id = CurrentPidNamespace();
  CHECK(namespace_id.has_value());
  if (!namespace_id) return 1;
  plat::LinuxProcessProbeConfig probe_config{*namespace_id, "/proc"};
  auto parent_probe_result = plat::CreateLinuxRecordedProcessProbe(probe_config, **clock_ptr);
  auto* parent_probe = std::get_if<std::unique_ptr<plat::IRecordedProcessProbe>>(&parent_probe_result);
  CHECK(parent_probe && *parent_probe);
  if (!parent_probe || !*parent_probe) return 1;

  // Fork both fixture processes before creating the JournalWriter or server
  // worker threads. Child code after this point uses separate process memory.
  int c1_go[2]{}, c1_ready[2]{}, c1_client_go[2]{}, c1_result[2]{};
  int c2_go[2]{}, c2_result[2]{}, handoff[2]{};
  if (::pipe(c1_go) || ::pipe(c1_ready) || ::pipe(c1_client_go) || ::pipe(c1_result) ||
      ::pipe(c2_go) || ::pipe(c2_result) ||
      ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, handoff) != 0) {
    std::cerr << "fixture pipe/socketpair setup failed\n"; return 1;
  }
  const auto epoch_dir = sup::epoch_layout_v1::FormatEpochDirectoryName(seed->binding().epoch_id);
  const auto* epoch_name = std::get_if<std::string>(&epoch_dir);
  if (!epoch_name) return 1;
  const std::string root_path = temp.path() + "/runtime";
  const std::string socket_path = root_path + "/" + *epoch_name + "/witness.sock";
  const sup::RegisteredWitnessPeer server_peer{static_cast<std::uint32_t>(::getuid()),
      {static_cast<std::uint64_t>(::getpid()), *parent_start, *identity}};

  pid_t child1 = ::fork();
  if (child1 == 0) {
    ::close(c1_go[1]); ::close(c1_ready[0]); ::close(c1_client_go[1]); ::close(c1_result[0]);
    ::close(c2_go[0]); ::close(c2_go[1]); ::close(c2_result[0]); ::close(c2_result[1]);
    ChildAuthority(c1_go[0], c1_ready[1], c1_client_go[0], c1_result[1], handoff[0], socket_path,
                   *identity, server_peer, seed->binding(), legitimate, before, handoff[1]);
  }
  CHECK(child1 > 0);
  if (child1 <= 0) return 1;
  pid_t child2 = ::fork();
  if (child2 == 0) {
    ::close(c1_go[0]); ::close(c1_go[1]); ::close(c1_ready[0]); ::close(c1_ready[1]);
    ::close(c1_client_go[0]); ::close(c1_client_go[1]); ::close(c1_result[0]); ::close(c1_result[1]);
    ::close(c2_go[1]); ::close(c2_result[0]);
    ChildFdHolder(c2_go[0], c2_result[1], handoff[1], handoff[0], *attack_frame);
  }
  CHECK(child2 > 0);
  if (child2 <= 0) {
    const char stop='0'; (void)WriteExact(c1_go[1],&stop,1); (void)::waitpid(child1,nullptr,0); return 1;
  }
  ::close(c1_go[0]); ::close(c1_ready[1]); ::close(c1_client_go[0]); ::close(c1_result[1]);
  ::close(c2_go[0]); ::close(c2_result[1]); ::close(handoff[0]); ::close(handoff[1]);
  ChildReaper child_reaper(child1, child2, c1_go[1], c1_client_go[1], c2_go[1]);

  auto owner_result = sup::RuntimeOwner::CreateNew(root_path, Fill<16>(0x11));
  auto* owner = std::get_if<std::unique_ptr<sup::RuntimeOwner>>(&owner_result);
  if (!owner || !*owner) {
    CHECK(false); return 1;
  }
  auto claim_result = (*owner)->ClaimInitialEpoch(seed->binding().epoch_id);
  auto* claim = std::get_if<sup::InitialEpochClaim>(&claim_result);
  if (!claim) { CHECK(false); return 1; }
  auto root_fd_result = claim->DuplicateRootFd();
  auto* root_fd = std::get_if<int>(&root_fd_result);
  if (!root_fd || *root_fd < 0 || ::mkdirat(*root_fd, epoch_name->c_str(), 0700) != 0) {
    if (root_fd && *root_fd >= 0) (void)::close(*root_fd);
    CHECK(false); return 1;
  }
  (void)::close(*root_fd);
  auto writer_result = w::JournalWriter::CreateNew(**owner, *seed, **clock_ptr);
  auto* writer = std::get_if<std::unique_ptr<w::JournalWriter>>(&writer_result);
  CHECK(writer != nullptr);
  if (!writer) return 1;
  auto machine_result = w::WitnessStateMachine::Create(*seed, std::move(*writer));
  auto* machine_unique = std::get_if<std::unique_ptr<w::WitnessStateMachine>>(&machine_result);
  CHECK(machine_unique != nullptr);
  if (!machine_unique) return 1;
  std::shared_ptr<w::WitnessStateMachine> machine(std::move(*machine_unique));

  auto child_start = ReadStartTicks(child1);
  CHECK(child_start.has_value());
  if (!child_start) return 1;
  const sup::RegisteredWitnessPeer authority_peer{static_cast<std::uint32_t>(::getuid()),
      {static_cast<std::uint64_t>(child1), *child_start, *identity}};
  auto server_result = sup::WitnessServer::Create(**owner, machine, authority_peer,
                                                  **clock_ptr, **parent_probe);
  auto* server_ptr = std::get_if<std::unique_ptr<sup::WitnessServer>>(&server_result);
  CHECK(server_ptr != nullptr);
  if (!server_ptr) return 1;
  auto server = std::move(*server_ptr);
  CHECK(server->Start() == sup::WitnessServerError::None);
  if (!server->running()) return 1;

  const char go='1';
  CHECK(WriteExact(c1_go[1], &go, 1));
  char connected{};
  CHECK(ReadExactWithTimeout(c1_ready[0], &connected, 1, 5000));
  CHECK(connected == 'C');
  if (connected != 'C') {
    const char stop='0'; (void)WriteExact(c1_client_go[1],&stop,1); (void)WriteExact(c2_go[1],&stop,1);
    (void)::waitpid(child1,nullptr,0); (void)::waitpid(child2,nullptr,0); return 1;
  }
  CHECK(WriteExact(c2_go[1], &go, 1));
  char attack_status{};
  CHECK(ReadExactWithTimeout(c2_result[0], &attack_status, 1, 3000));
  CHECK(attack_status == 'S');
  CHECK(WriteExact(c1_client_go[1], &go, 1));
  char client_status{};
  CHECK(ReadExactWithTimeout(c1_result[0], &client_status, 1, 5000));
  CHECK(client_status == 'S');
  int child1_status=0, child2_status=0;
  CHECK(::waitpid(child1, &child1_status, 0) == child1);
  child_reaper.MarkReaped(child1);
  CHECK(::waitpid(child2, &child2_status, 0) == child2);
  child_reaper.MarkReaped(child2);
  CHECK(WIFEXITED(child1_status) && WEXITSTATUS(child1_status) == 0);
  CHECK(WIFEXITED(child2_status) && WEXITSTATUS(child2_status) == 0);

  auto image_result = machine->ExpectedImage("tenant-a");
  auto* image = std::get_if<w::BucketImage>(&image_result);
  CHECK(image != nullptr);
  if (image) CHECK(image->version == 1 && image->balance_subunits == 0 &&
                   image->last_refill_ns >= seed->header().genesis_ns);
  CHECK(!machine->draining());
  auto stop_now = (*clock_ptr)->Now();
  const auto* stop_sample = std::get_if<plat::MonoNanos>(&stop_now);
  CHECK(stop_sample != nullptr);
  std::atomic_bool stop_cancel{false};
  if (stop_sample && stop_sample->value <= UINT64_MAX - 20'000'000ULL)
    CHECK(server->Stop(plat::MonoNanos{stop_sample->value + 20'000'000ULL},
                       stop_cancel) == sup::WitnessServerError::None);
  else CHECK(false);
  for (int fd : {c1_ready[0], c1_result[0], c2_result[0]})
    (void)::close(fd);
  if (failures) std::cerr << failures << " Linux forked witness IPC checks failed\n";
  return failures ? 1 : 0;
}
#endif

