#include "supervisor/host_boot_anchor.h"
#include "platform/clock_linux.h"
#include "platform/file_io.h"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace rateguard::supervisor {
namespace {
using Json=nlohmann::json;
using platform::file::UniqueFd;
using Observation=detail::HostBootObservation;
using Error=HostBootAnchorError;
struct Failure { Error error; };
[[noreturn]] void Fail(Error e) { throw Failure{e}; }
bool Zero(const auto& a) { return std::all_of(a.begin(),a.end(),[](auto b){return b==0;}); }
bool ClockValid(const platform::ClockIdentity& c) {
  return !Zero(c.boot_uuid)&&c.namespace_device&&c.namespace_inode&&c.clock_id==1&&
      c.monotonic_offset_nanoseconds<1000000000&&c.boottime_offset_nanoseconds<1000000000;
}
std::string Hex(const auto& a) {
  constexpr char digits[]="0123456789abcdef";
  std::string out;
  for(auto b:a) { out+=digits[b>>4];out+=digits[b&15]; }
  return out;
}
std::array<std::uint8_t,32> Hash(std::string_view bytes) {
  std::array<std::uint8_t,32> out{};unsigned count=0;
  if(EVP_Digest(bytes.data(),bytes.size(),out.data(),&count,EVP_sha256(),nullptr)!=1||count!=out.size()) {
    Fail(Error::InvalidAnchor);
  }
  return out;
}
bool MachineId(std::string_view s) {
  return s.size()==32&&std::all_of(s.begin(),s.end(),[](char c){
    return (c>='0'&&c<='9')||(c>='a'&&c<='f');
  })&&s!=std::string(32,'0');
}
bool DaemonId(std::string_view s) {
  return !s.empty()&&s.size()<=128&&std::all_of(s.begin(),s.end(),[](unsigned char c){
    return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c==':'||c=='-'||c=='_'||c=='.';
  });
}
bool Same(const struct stat& a,const struct stat& b) {
  if(a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_uid!=b.st_uid||a.st_mode!=b.st_mode||
      a.st_nlink!=b.st_nlink||a.st_size!=b.st_size) { return false; }
#if defined(__APPLE__)
  return a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec&&
      a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec;
#else
  return a.st_ctim.tv_sec==b.st_ctim.tv_sec&&a.st_ctim.tv_nsec==b.st_ctim.tv_nsec&&
      a.st_mtim.tv_sec==b.st_mtim.tv_sec&&a.st_mtim.tv_nsec==b.st_mtim.tv_nsec;
#endif
}
bool AnchorFile(const struct stat& s) {
  return S_ISREG(s.st_mode)&&s.st_uid==geteuid()&&(s.st_mode&07777)==0600&&
      s.st_nlink==1&&s.st_size>0&&s.st_size<=4096;
}
void NoTemp(int root) {
  struct stat s{};
  if(fstatat(root,kHostBootAnchorTemp,&s,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT) {
    Fail(Error::InvalidAnchor);
  }
}
Json ClockJson(const platform::ClockIdentity& c) {
  return Json::array({Hex(c.boot_uuid),c.namespace_device,c.namespace_inode,
      c.monotonic_offset_seconds,c.monotonic_offset_nanoseconds,
      c.boottime_offset_seconds,c.boottime_offset_nanoseconds,c.clock_id});
}
platform::ClockIdentity DecodeClock(const Json& value) {
  if(!value.is_array()||value.size()!=8||!value[0].is_string()) { Fail(Error::InvalidAnchor); }
  const auto boot=value[0].get<std::string>();
  if(!MachineId(boot)) { Fail(Error::InvalidAnchor); }
  platform::ClockIdentity c{};
  auto digit=[](char ch) { return ch<='9'?ch-'0':ch-'a'+10; };
  for(std::size_t i=0;i<c.boot_uuid.size();++i) {
    c.boot_uuid[i]=static_cast<std::uint8_t>(digit(boot[2*i])*16+digit(boot[2*i+1]));
  }
  for(std::size_t i=1;i<value.size();++i) {
    if(!value[i].is_number_integer()) { Fail(Error::InvalidAnchor); }
  }
  c.namespace_device=value[1].get<std::uint64_t>();c.namespace_inode=value[2].get<std::uint64_t>();
  c.monotonic_offset_seconds=value[3].get<std::int64_t>();
  c.monotonic_offset_nanoseconds=value[4].get<std::uint32_t>();
  c.boottime_offset_seconds=value[5].get<std::int64_t>();
  c.boottime_offset_nanoseconds=value[6].get<std::uint32_t>();c.clock_id=value[7].get<std::int32_t>();
  if(!ClockValid(c)||ClockJson(c)!=value) { Fail(Error::InvalidAnchor); }
  return c;
}
// Canonical comparison rejects alternate encodings, unknown fields and duplicate
// keys. A small depth limit bounds parsing of untrusted local artifacts and /info.
Json Parse(std::string_view bytes,std::size_t cap) {
  if(bytes.size()>cap) { Fail(Error::InvalidAnchor); }
  bool bad=false;
  std::vector<std::set<std::string>> keys;
  auto cb=[&](int depth,Json::parse_event_t event,Json& value) {
    if(depth>16) { bad=true; }
    if(event==Json::parse_event_t::object_start) { keys.emplace_back(); }
    if(event==Json::parse_event_t::key&&
        (keys.empty()||!keys.back().insert(value.get<std::string>()).second)) { bad=true; }
    if(event==Json::parse_event_t::object_end&&!keys.empty()) { keys.pop_back(); }
    return !bad;
  };
  auto parsed=Json::parse(bytes.begin(),bytes.end(),cb,false);
  if(bad||parsed.is_discarded()||!parsed.is_object()) { Fail(Error::InvalidAnchor); }
  return parsed;
}
std::string ReadMachine() {
  UniqueFd fd(open("/etc/machine-id",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
  struct stat before{},after{},path{};
  if(fd.get()<0||fstat(fd.get(),&before)!=0||!S_ISREG(before.st_mode)||before.st_uid!=0||
      (before.st_mode&0022)||before.st_nlink!=1||(before.st_size!=32&&before.st_size!=33)) {
    Fail(Error::ObservationUnavailable);
  }
  std::string text;
  if(!platform::file::ReadAll(fd.get(),text,static_cast<std::size_t>(before.st_size))||
      fstat(fd.get(),&after)!=0||lstat("/etc/machine-id",&path)!=0||
      !Same(before,after)||!Same(before,path)) { Fail(Error::ObservationUnavailable); }
  if(text.size()==33&&text.back()=='\n') { text.pop_back(); }
  if(!MachineId(text)) { Fail(Error::ObservationUnavailable); }
  return text;
}
platform::ClockIdentity NativeClock(platform::IClock& shared) {
  // A generic IClock cannot supply native authorization. The factory independently
  // validates fixed procfs/syscall evidence against this shared native clock.
  if(dynamic_cast<platform::LinuxMonotonicClock*>(&shared)==nullptr||!shared.Healthy()) {
    Fail(Error::ClockMismatch);
  }
  auto provenance=shared.Provenance();
  auto* expected=std::get_if<platform::ClockIdentity>(&provenance);
  if(!expected||!ClockValid(*expected)) { Fail(Error::ClockMismatch); }
  auto verified=platform::CreateLinuxClock(*expected);
  auto* native=std::get_if<std::unique_ptr<platform::LinuxMonotonicClock>>(&verified);
  if(!native||!(*native)->Healthy()||
      !std::holds_alternative<platform::MonoNanos>((*native)->Now())) { Fail(Error::ClockMismatch); }
  auto after=(*native)->Provenance();
  auto shared_after=shared.Provenance();
  if(!std::holds_alternative<platform::ClockIdentity>(after)||
      !std::holds_alternative<platform::ClockIdentity>(shared_after)||
      std::get<platform::ClockIdentity>(after)!=*expected||
      std::get<platform::ClockIdentity>(shared_after)!=*expected||!shared.Healthy()) { Fail(Error::ClockMismatch); }
  return *expected;
}
class NativeObservation final:public detail::IHostBootObservation {
 public:
  std::variant<Observation,Error> Observe(platform::IClock& clock,IUnixHttpTransport& transport,
      platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept override {
    try {
      if(cancel.load()) { return Error::ObservationUnavailable; }
      const auto before=NativeClock(clock);
      const auto machine=ReadMachine();
      auto reply=transport.RoundTrip(UnixHttpMethod::Get,"/info",deadline,cancel);
      auto* response=std::get_if<UnixHttpResponse>(&reply);
      if(!response||response->status!=200||response->body.size()>65536) { return Error::ObservationUnavailable; }
      const std::string bytes(response->body.begin(),response->body.end());
      const auto info=Parse(bytes,65536);
      if(!info.contains("ID")||!info["ID"].is_string()) { return Error::ObservationUnavailable; }
      auto daemon=info["ID"].get<std::string>();
      if(!DaemonId(daemon)||ReadMachine()!=machine||NativeClock(clock)!=before||cancel.load()) {
        return Error::ObservationUnavailable;
      }
      return Observation{machine,std::move(daemon),before};
    } catch(const Failure& f) { return f.error; }
    catch(...) { return Error::ObservationUnavailable; }
  }
};
NativeObservation native_observation;
Observation Observe(detail::IHostBootObservation& source,platform::IClock& clock,
    IUnixHttpTransport& transport,platform::MonoNanos deadline,const std::atomic_bool& cancel) {
  auto result=source.Observe(clock,transport,deadline,cancel);
  auto* observed=std::get_if<Observation>(&result);
  if(!observed) { Fail(std::get<Error>(result)); }
  auto provenance=clock.Provenance();
  if(!clock.Healthy()||!MachineId(observed->machine_id)||!DaemonId(observed->daemon_id)||
      !ClockValid(observed->native_clock)||!std::holds_alternative<platform::ClockIdentity>(provenance)||
      std::get<platform::ClockIdentity>(provenance)!=observed->native_clock) { Fail(Error::ClockMismatch); }
  return *observed;
}
Json Payload(const RuntimeDomainId& domain,const struct stat& root,const Observation& o) {
  return Json{{"schema",1},{"domain",Hex(domain)},
      {"root_device",static_cast<std::uint64_t>(root.st_dev)},
      {"root_inode",static_cast<std::uint64_t>(root.st_ino)},
      {"machine_id",o.machine_id},{"daemon_id",o.daemon_id},{"enrolled_clock",ClockJson(o.native_clock)}};
}
void OwnerCheck(const RuntimeOwner& owner) {
  if(!std::holds_alternative<std::monostate>(owner.ValidateOwnership())) { Fail(Error::OwnerLost); }
}
Json StoredPayload(std::string_view bytes,const RuntimeOwner& owner,const struct stat& root) {
  const auto envelope=Parse(bytes,4096);
  const auto& payload=envelope.at("anchor");
  if(envelope!=Json{{"anchor",payload},{"sha256",Hex(Hash(payload.dump()))}}||bytes!=envelope.dump()) {
    Fail(Error::InvalidAnchor);
  }
  Observation enrolled{payload.at("machine_id").get<std::string>(),
      payload.at("daemon_id").get<std::string>(),DecodeClock(payload.at("enrolled_clock"))};
  if(!MachineId(enrolled.machine_id)||!DaemonId(enrolled.daemon_id)) { Fail(Error::InvalidAnchor); }
  if(payload!=Payload(owner.domain_id(),root,enrolled)) { Fail(Error::IdentityMismatch); }
  return payload;
}
}

struct HostBootAnchor::State {
  RuntimeOwner& owner; platform::IClock& clock; IUnixHttpTransport& transport;
  detail::IHostBootObservation& observation;
  UniqueFd root,file;
  struct stat identity{};
  std::string bytes,machine,daemon;
  std::array<std::uint8_t,32> hash{};
  State(RuntimeOwner& o,platform::IClock& c,IUnixHttpTransport& t,detail::IHostBootObservation& s)
      :owner(o),clock(c),transport(t),observation(s) {}
  Observation Check(platform::MonoNanos deadline,const std::atomic_bool& cancel) {
    OwnerCheck(owner);NoTemp(root.get());
    struct stat fd{},path{};
    if(fstat(file.get(),&fd)!=0||!AnchorFile(fd)||!Same(identity,fd)||
        fstatat(root.get(),kHostBootAnchorFile,&path,AT_SYMLINK_NOFOLLOW)!=0||!Same(identity,path)) {
      Fail(Error::InvalidAnchor);
    }
    UniqueFd reader(openat(root.get(),kHostBootAnchorFile,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
    std::string current;
    if(reader.get()<0||!platform::file::ReadAll(reader.get(),current,bytes.size())||current!=bytes||
        fstat(reader.get(),&fd)!=0||!Same(identity,fd)) { Fail(Error::InvalidAnchor); }
    const auto first=Observe(observation,clock,transport,deadline,cancel);
    if(first.machine_id!=machine||first.daemon_id!=daemon) { Fail(Error::IdentityMismatch); }
    const auto second=Observe(observation,clock,transport,deadline,cancel);
    if(first!=second) { Fail(Error::ClockMismatch); }
    OwnerCheck(owner);NoTemp(root.get());
    if(fstat(file.get(),&fd)!=0||!Same(identity,fd)||
        fstatat(root.get(),kHostBootAnchorFile,&path,AT_SYMLINK_NOFOLLOW)!=0||!Same(identity,path)) {
      Fail(Error::InvalidAnchor);
    }
    return first;
  }
};
HostBootAnchor::HostBootAnchor(std::unique_ptr<State> state):state_(std::move(state)) {}
HostBootAnchor::~HostBootAnchor()=default;
HostBootAnchor::OpenResult HostBootAnchor::CreateNew(RuntimeOwner& owner,platform::IClock& clock,
    IUnixHttpTransport& transport,platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept {
  return Open(owner,clock,transport,deadline,cancel,true,native_observation);
}
HostBootAnchor::OpenResult HostBootAnchor::OpenExisting(RuntimeOwner& owner,platform::IClock& clock,
    IUnixHttpTransport& transport,platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept {
  return Open(owner,clock,transport,deadline,cancel,false,native_observation);
}
HostBootAnchor::OpenResult HostBootAnchor::Open(RuntimeOwner& owner,platform::IClock& clock,
    IUnixHttpTransport& transport,platform::MonoNanos deadline,const std::atomic_bool& cancel,
    bool create,detail::IHostBootObservation& source) noexcept {
  try {
    OwnerCheck(owner);
    if(create&&owner.mode()!=RuntimeOwnerMode::Fresh) { return Error::InvalidMode; }
    auto state=std::make_unique<State>(owner,clock,transport,source);
    auto root=owner.DuplicateRootFd();
    if(!std::holds_alternative<int>(root)) { return Error::OwnerLost; }
    state->root=UniqueFd(std::get<int>(root));
    struct stat root_stat{};
    if(fstat(state->root.get(),&root_stat)!=0) { return Error::IoFailure; }
    NoTemp(state->root.get());
    const auto observed=Observe(source,clock,transport,deadline,cancel);
    if(create) {
      auto payload=Payload(owner.domain_id(),root_stat,observed);
      state->bytes=Json{{"anchor",payload},{"sha256",Hex(Hash(payload.dump()))}}.dump();
      UniqueFd temp(openat(state->root.get(),kHostBootAnchorTemp,
          O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
      if(temp.get()<0) { return Error::IoFailure; }
      if(!platform::file::WriteAll(temp.get(),state->bytes.data(),state->bytes.size())||
          !platform::file::Sync(temp.get())) { return Error::DurabilityUncertain; }
      // Atomic no-replace publication. A crash leaving either name's temporary
      // companion is deliberately recovery-blocking.
      if(linkat(state->root.get(),kHostBootAnchorTemp,state->root.get(),kHostBootAnchorFile,0)!=0||
          unlinkat(state->root.get(),kHostBootAnchorTemp,0)!=0||
          !platform::file::Sync(state->root.get())) { return Error::DurabilityUncertain; }
    }
    state->file=UniqueFd(openat(state->root.get(),kHostBootAnchorFile,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
    if(state->file.get()<0) { return errno==ENOENT?Error::Missing:Error::InvalidAnchor; }
    if(fstat(state->file.get(),&state->identity)!=0||!AnchorFile(state->identity)) { return Error::InvalidAnchor; }
    std::string bytes;
    if(!platform::file::ReadAll(state->file.get(),bytes,static_cast<std::size_t>(state->identity.st_size))) {
      return Error::InvalidAnchor;
    }
    if(create&&bytes!=state->bytes) { return Error::InvalidAnchor; }
    const auto payload=StoredPayload(bytes,owner,root_stat);
    // Compare every stable field; enrollment boot is historical and may differ.
    auto expected=Payload(owner.domain_id(),root_stat,observed);
    const auto& enrolled=payload.at("enrolled_clock");
    expected["enrolled_clock"]=enrolled;
    if(payload!=expected) { return Error::IdentityMismatch; }
    state->bytes=std::move(bytes);state->machine=observed.machine_id;state->daemon=observed.daemon_id;
    state->hash=Hash(state->bytes);
    (void)state->Check(deadline,cancel);
    return std::unique_ptr<HostBootAnchor>(new HostBootAnchor(std::move(state)));
  } catch(const Failure& failure) { return failure.error; }
  catch(const std::bad_alloc&) { return Error::AllocationFailure; }
  catch(...) { return Error::InvalidAnchor; }
}
HostBootAnchorStatus HostBootAnchor::ValidateStored(const RuntimeOwner& owner) noexcept {
  try {
    OwnerCheck(owner);
    auto duplicate=owner.DuplicateRootFd();
    if(!std::holds_alternative<int>(duplicate)) { return Error::OwnerLost; }
    UniqueFd root(std::get<int>(duplicate));NoTemp(root.get());
    struct stat root_stat{},before{},after{},path{};
    if(fstat(root.get(),&root_stat)!=0) { return Error::IoFailure; }
    UniqueFd file(openat(root.get(),kHostBootAnchorFile,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
    if(file.get()<0) { return errno==ENOENT?Error::Missing:Error::InvalidAnchor; }
    if(fstat(file.get(),&before)!=0||!AnchorFile(before)) { return Error::InvalidAnchor; }
    std::string bytes;
    if(!platform::file::ReadAll(file.get(),bytes,static_cast<std::size_t>(before.st_size))) { return Error::InvalidAnchor; }
    (void)StoredPayload(bytes,owner,root_stat);
    OwnerCheck(owner);NoTemp(root.get());
    if(fstat(file.get(),&after)!=0||fstatat(root.get(),kHostBootAnchorFile,&path,AT_SYMLINK_NOFOLLOW)!=0||
        !Same(before,after)||!Same(before,path)) { return Error::InvalidAnchor; }
    return std::monostate{};
  } catch(const Failure& failure) { return failure.error; }
  catch(...) { return Error::InvalidAnchor; }
}
HostBootAnchorStatus HostBootAnchor::Validate(platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept {
  try { (void)state_->Check(deadline,cancel);return std::monostate{}; }
  catch(const Failure& failure) { return failure.error; }
  catch(...) { return Error::ObservationUnavailable; }
}
std::variant<VerifiedHostBootTransition,HostBootAnchorError> HostBootAnchor::VerifyTransition(
    const BootstrapInventory& old,platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept {
  try {
    if(old.domain_id()!=state_->owner.domain_id()||Zero(old.epoch_id())||
        !ClockValid(old.expected_clock_identity())) { return Error::HistoricalMismatch; }
    const auto current=state_->Check(deadline,cancel);
    if(old.expected_clock_identity().boot_uuid==current.native_clock.boot_uuid) { return Error::SameBoot; }
    return VerifiedHostBootTransition(old.expected_clock_identity(),current.native_clock,
        old.domain_id(),old.epoch_id(),state_->hash);
  } catch(const Failure& failure) { return failure.error; }
  catch(...) { return Error::ObservationUnavailable; }
}
}  // namespace rateguard::supervisor
