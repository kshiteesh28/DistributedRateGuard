#include "supervisor/launch_journal.h"
#include "platform/file_io.h"
#include <openssl/evp.h>
#include <algorithm>
#include <bit>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace rateguard::supervisor {
namespace {
using platform::file::UniqueFd;
struct Bad {};
constexpr std::string_view kMagic = "RGLAUNCH1";
std::string Hex(const auto& a) {
  constexpr char h[] = "0123456789abcdef";
  std::string s; s.reserve(a.size()*2);
  for (auto b:a) { s.push_back(h[b>>4]); s.push_back(h[b&15]); }
  return s;
}
bool Path(const std::string& p) {
  return !p.empty() && p.size()<=1024 && p.front()=='/' &&
      p.find('\0')==std::string::npos && p.find("/../")==std::string::npos &&
      !p.ends_with("/..") && p.find("//")==std::string::npos;
}
bool Image(const std::string& s) {
  if (s.starts_with("sha256:") && s.size()==71) return detail::CanonicalContainerId(s.substr(7));
  const auto at=s.rfind("@sha256:");
  if (at==std::string::npos || at==0 || at>190 || s.size()!=at+8+64) return false;
  if (!detail::CanonicalContainerId(s.substr(at+8))) return false;
  return std::all_of(s.begin(),s.begin()+static_cast<std::ptrdiff_t>(at),[](unsigned char c){
    return (c>='a'&&c<='z') || (c>='0'&&c<='9') || c=='.'||c=='/'||c==':'||c=='_'||c=='-';
  });
}
bool GoodPlan(const LaunchPlan& p) {
  if (!p.epoch.participants.empty() || p.containers.empty() || p.containers.size()>kMaxParticipants) return false;
  BootstrapPlan copy=p.epoch;
  std::set<OperationId> operations;
  for (std::size_t i=0;i<p.containers.size();++i) {
    const auto& s=p.containers[i];
    if (!s.participant.container_id.empty() || detail::AllZero(s.create_operation_id) ||
        !operations.insert(s.create_operation_id).second || !Path(s.control_directory) || !Path(s.history_directory) || !Image(s.image) || s.read_only_mounts.size()>16) return false;
    std::set<std::string> destinations;
    for (const auto& m:s.read_only_mounts) {
      if (!Path(m.source)||!Path(m.destination)||!destinations.insert(m.destination).second) return false;
    }
    auto q=s.participant;
    q.container_id=std::string(64,'0');
    auto n=i+1;
    constexpr char h[]="0123456789abcdef";
    for (std::size_t j=0;n;++j,n>>=4) q.container_id[63-j]=h[n&15];
    copy.participants.push_back(std::move(q));
  }
  return std::holds_alternative<BootstrapInventory>(BootstrapInventory::Create(copy));
}
struct Writer {
  std::string s;
  void U(std::uint64_t n,unsigned width=8) { for(unsigned i=width;i>0;--i)s.push_back(static_cast<char>(n>>((i-1)*8))); }
  void A(const auto& a) { for(auto b:a)s.push_back(static_cast<char>(b)); }
  void S(std::string_view t) { U(t.size(),4); s.append(t); }
  void Clock(const platform::ClockIdentity& c) { A(c.boot_uuid); U(c.namespace_device); U(c.namespace_inode);
    U(std::bit_cast<std::uint64_t>(c.monotonic_offset_seconds)); U(c.monotonic_offset_nanoseconds,4);
    U(std::bit_cast<std::uint64_t>(c.boottime_offset_seconds)); U(c.boottime_offset_nanoseconds,4);
    U(std::bit_cast<std::uint32_t>(c.clock_id),4); }
};
struct Reader {
  std::string_view s; std::size_t pos{};
  std::uint64_t U(unsigned width=8) {
    if(width>s.size()-pos) { throw Bad{}; }
    std::uint64_t n=0;
    for(unsigned i=0;i<width;++i) {
      n=(n<<8)|static_cast<unsigned char>(s[pos++]);
    }
    return n;
  }
  void A(auto& a) { for(auto& b:a)b=static_cast<std::uint8_t>(U(1)); }
  std::string S(std::size_t max) { const auto n=U(4); if(n>max||n>s.size()-pos)throw Bad{};
    std::string out(s.substr(pos,n));pos+=n; return out; }
  platform::ClockIdentity Clock() { platform::ClockIdentity c{}; A(c.boot_uuid);c.namespace_device=U();c.namespace_inode=U();
    c.monotonic_offset_seconds=std::bit_cast<std::int64_t>(U());c.monotonic_offset_nanoseconds=static_cast<std::uint32_t>(U(4));
    c.boottime_offset_seconds=std::bit_cast<std::int64_t>(U());c.boottime_offset_nanoseconds=static_cast<std::uint32_t>(U(4));
    c.clock_id=std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(U(4)));return c; }
};
std::array<unsigned char,32> Hash(std::string_view bytes) {
  std::array<unsigned char,32> h{}; unsigned n=0;
  if(EVP_Digest(bytes.data(),bytes.size(),h.data(),&n,EVP_sha256(),nullptr)!=1||n!=32)throw Bad{};
  return h;
}
bool ValidSnapshot(const LaunchJournalSnapshot& s) {
  if(detail::AllZero(s.domain)||s.revision==0||s.epochs.size()>kMaxLaunchHistoryEpochs) return false;
  std::size_t count=0; std::set<EpochId> epochs; std::set<std::string> ids;
  for(std::size_t i=0;i<s.epochs.size();++i) {
    const auto& e=s.epochs[i]; count+=e.records.size();
    if(count>kMaxLaunchHistoryParticipants || e.metadata.domain_id!=s.domain ||
       !epochs.insert(e.metadata.epoch_id).second || !e.metadata.participants.empty() ||
       (i+1<s.epochs.size()&&e.phase!=LaunchEpochPhase::Closed))return false;
    LaunchPlan p{e.metadata,{}};
    for(const auto& r:e.records) {
      p.containers.push_back(r.spec);
      if(r.create_name!=DockerCreateName(s.domain,e.metadata.epoch_id,r.spec.create_operation_id))return false;
      const auto phase=static_cast<unsigned>(r.phase);
      if(phase<1||phase>static_cast<unsigned>(LaunchRecordPhase::Removed))return false;
      if(!r.container_id.empty() && (!detail::CanonicalContainerId(r.container_id)||!ids.insert(r.container_id).second))return false;
      if(phase>=static_cast<unsigned>(LaunchRecordPhase::Created)&&r.container_id.empty())return false;
      if(r.observed) {
        auto q=r.spec.participant;q.container_id=r.container_id;
        if(r.observed->participant!=q||r.observed->pid==0||r.observed->pid_start_ticks==0||
           r.observed->clock_identity!=e.metadata.expected_clock_identity)return false;
      }
      if(r.phase==LaunchRecordPhase::IdentityRecorded&&!r.observed)return false;
      if(e.phase==LaunchEpochPhase::Closed&&r.phase!=LaunchRecordPhase::Removed&&
         r.phase!=LaunchRecordPhase::Registered&&r.phase!=LaunchRecordPhase::CreateKnownUnsent)return false;
    }
    const auto phase=static_cast<unsigned>(e.phase);
    if(phase<1||phase>4 || (e.phase==LaunchEpochPhase::Closed&&detail::AllZero(e.close_operation)) || !GoodPlan(p))return false;
  }
  return true;
}
bool File(const struct stat& st) {
 return S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&07777)==0600&&st.st_nlink==1&&
  st.st_size>=0&&static_cast<std::uint64_t>(st.st_size)<=kMaxLaunchJournalBytes;
}
bool Same(const struct stat&a,const struct stat&b) {return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_size==b.st_size;}
}
std::string DockerCreateName(const RuntimeDomainId& d,const EpochId&e,const OperationId&o) {
 return "drg-"+Hex(d)+"-"+Hex(e)+"-"+Hex(o);
}
std::variant<std::string,LaunchError> EncodeLaunchJournalV1(const LaunchJournalSnapshot& s) noexcept {
 try {
  if(!ValidSnapshot(s))return LaunchError::InvalidPlan;
  Writer w;w.s=std::string(kMagic);w.U(1,4);w.A(s.domain);w.U(s.revision);w.U(s.epochs.size(),4);
  for(const auto&e:s.epochs) {
   w.A(e.metadata.epoch_id);w.A(e.metadata.authority_incarnation);w.A(e.metadata.policy_digest);
   w.Clock(e.metadata.expected_clock_identity);w.U(static_cast<unsigned>(e.phase),1);w.A(e.close_operation);w.U(e.records.size(),4);
   for(const auto&r:e.records) {
    const auto&p=r.spec.participant;w.U(static_cast<unsigned>(p.role),1);w.U(p.slot_id,4);w.S(p.participant_id);w.A(p.incarnation);
    w.A(r.spec.create_operation_id);w.S(r.spec.image);w.U(r.spec.read_only_mounts.size(),4);
    for(const auto&m:r.spec.read_only_mounts){w.S(m.source);w.S(m.destination);}
    w.S(r.spec.control_directory);w.S(r.spec.history_directory);
    w.S(r.create_name);w.S(r.container_id);w.U(static_cast<unsigned>(r.phase),1);w.U(r.start_uncertain?1:0,1);
    w.U(r.observed?1:0,1);
    if(r.observed){w.U(r.observed->pid);w.U(r.observed->pid_start_ticks);w.Clock(r.observed->clock_identity);}
   }
   if(w.s.size()>kMaxLaunchJournalBytes-32)return LaunchError::CapacityExceeded;
  }
  w.A(Hash(w.s));return std::move(w.s);
 }catch(const std::bad_alloc&){return LaunchError::AllocationFailure;}catch(...){return LaunchError::CorruptJournal;}
}
LaunchJournalDecode DecodeLaunchJournalV1(std::string_view bytes) noexcept {
 try {
  if(bytes.size()<68||bytes.size()>kMaxLaunchJournalBytes||bytes.substr(0,kMagic.size())!=kMagic)return LaunchError::CorruptJournal;
  const auto data=bytes.substr(0,bytes.size()-32);const auto hash=Hash(data);
  if(!std::equal(hash.begin(),hash.end(),reinterpret_cast<const unsigned char*>(bytes.data()+data.size())))return LaunchError::CorruptJournal;
  Reader r{data,kMagic.size()};if(r.U(4)!=1)return LaunchError::CorruptJournal;
  LaunchJournalSnapshot s;r.A(s.domain);s.revision=r.U();const auto n=r.U(4);if(n>kMaxLaunchHistoryEpochs)throw Bad{};
  std::size_t total=0;
  for(std::size_t i=0;i<n;++i) {
   LaunchEpoch e;e.metadata.domain_id=s.domain;r.A(e.metadata.epoch_id);r.A(e.metadata.authority_incarnation);r.A(e.metadata.policy_digest);
   e.metadata.expected_clock_identity=r.Clock();e.phase=static_cast<LaunchEpochPhase>(r.U(1));r.A(e.close_operation);
   const auto nr=r.U(4);if(nr>kMaxLaunchHistoryParticipants-total)throw Bad{};total+=nr;
   for(std::size_t j=0;j<nr;++j) {
    LaunchRecord q;auto&p=q.spec.participant;p.role=static_cast<ParticipantRole>(r.U(1));p.slot_id=static_cast<std::uint32_t>(r.U(4));
    p.participant_id=r.S(64);r.A(p.incarnation);r.A(q.spec.create_operation_id);q.spec.image=r.S(300);
    const auto nm=r.U(4);if(nm>16)throw Bad{};
    for(std::size_t k=0;k<nm;++k)q.spec.read_only_mounts.push_back({r.S(1024),r.S(1024)});
    q.spec.control_directory=r.S(1024);q.spec.history_directory=r.S(1024);
    q.create_name=r.S(102);q.container_id=r.S(64);q.phase=static_cast<LaunchRecordPhase>(r.U(1));const auto u=r.U(1),o=r.U(1);if(u>1||o>1)throw Bad{};
    q.start_uncertain=u==1;
    if(o){ObservedBootstrapIdentity x;x.participant=p;x.participant.container_id=q.container_id;x.pid=r.U();x.pid_start_ticks=r.U();x.clock_identity=r.Clock();q.observed=x;}
    e.records.push_back(std::move(q));
   }
   s.epochs.push_back(std::move(e));
  }
  if(r.pos!=data.size()||!ValidSnapshot(s))throw Bad{};
  return s;
 }catch(const std::bad_alloc&){return LaunchError::AllocationFailure;}catch(...){return LaunchError::CorruptJournal;}
}
struct LaunchJournal::State {
 RuntimeOwner& owner;UniqueFd root;LaunchJournalSnapshot snapshot;std::string bytes;struct stat identity{};
 bool recovery{},latched{};mutable std::mutex mutex;
 State(RuntimeOwner&o,int fd):owner(o),root(fd){}
};
LaunchJournal::LaunchJournal(std::unique_ptr<State>s):state_(std::move(s)){}
LaunchJournal::~LaunchJournal()=default;
namespace {
LaunchStatus Check(LaunchJournal::State& s) noexcept;
}
namespace {
LaunchStatus Check(LaunchJournal::State& s) noexcept {
 if(s.latched)return LaunchError::StorageUncertain;
 if(std::holds_alternative<RuntimeOwnerError>(s.owner.ValidateOwnership()))return LaunchError::OwnerLost;
 struct stat path{},fd{};
 UniqueFd f(openat(s.root.get(),kLaunchJournalFile,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
 if(f.get()<0||fstat(f.get(),&fd)!=0||fstatat(s.root.get(),kLaunchJournalFile,&path,AT_SYMLINK_NOFOLLOW)!=0||
   !File(fd)||!Same(fd,path)||!Same(fd,s.identity))return LaunchError::CorruptJournal;
 try {std::string bytes;if(!platform::file::ReadAll(f.get(),bytes,static_cast<std::size_t>(fd.st_size))||bytes!=s.bytes)return LaunchError::CorruptJournal;}
 catch(...){return LaunchError::AllocationFailure;}
 return std::monostate{};
}
}
LaunchJournalOpen LaunchJournal::CreateNew(RuntimeOwner& owner) noexcept {
 try {
  if(owner.mode()!=RuntimeOwnerMode::Fresh)return LaunchError::RecoveryRequired;
  auto fd=owner.DuplicateRootFd();if(!std::holds_alternative<int>(fd))return LaunchError::OwnerLost;
  auto state=std::make_unique<State>(owner,std::get<int>(fd));state->snapshot.domain=owner.domain_id();state->snapshot.revision=1;
  auto bytes=EncodeLaunchJournalV1(state->snapshot);if(!std::holds_alternative<std::string>(bytes))return std::get<LaunchError>(bytes);
  state->bytes=std::get<std::string>(std::move(bytes));
  UniqueFd file(openat(state->root.get(),kLaunchJournalFile,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
  if(file.get()<0)return LaunchError::StorageFailure;
  if(!platform::file::WriteAll(file.get(),state->bytes.data(),state->bytes.size())||!platform::file::Sync(file.get())||
    !platform::file::Sync(state->root.get())||fstat(file.get(),&state->identity)!=0)return LaunchError::StorageUncertain;
  if(std::holds_alternative<RuntimeOwnerError>(owner.ValidateOwnership()))return LaunchError::OwnerLost;
  return std::unique_ptr<LaunchJournal>(new LaunchJournal(std::move(state)));
 }catch(...){return LaunchError::AllocationFailure;}
}
LaunchJournalOpen LaunchJournal::OpenExisting(RuntimeOwner& owner) noexcept {
 try {
  if(owner.mode()!=RuntimeOwnerMode::RecoveryRequired)return LaunchError::InvalidState;
  auto fd=owner.DuplicateRootFd();if(!std::holds_alternative<int>(fd))return LaunchError::OwnerLost;
  auto s=std::make_unique<State>(owner,std::get<int>(fd));s->recovery=true;
  struct stat temp{};if(fstatat(s->root.get(),kLaunchJournalTemp,&temp,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)return LaunchError::StorageUncertain;
  UniqueFd file(openat(s->root.get(),kLaunchJournalFile,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
  if(file.get()<0||fstat(file.get(),&s->identity)!=0||!File(s->identity))return LaunchError::CorruptJournal;
  if(!platform::file::ReadAll(file.get(),s->bytes,static_cast<std::size_t>(s->identity.st_size)))return LaunchError::CorruptJournal;
  auto decoded=DecodeLaunchJournalV1(s->bytes);if(!std::holds_alternative<LaunchJournalSnapshot>(decoded))return std::get<LaunchError>(decoded);
  s->snapshot=std::get<LaunchJournalSnapshot>(std::move(decoded));if(s->snapshot.domain!=owner.domain_id())return LaunchError::CorruptJournal;
  if(auto check=Check(*s);!std::holds_alternative<std::monostate>(check))return std::get<LaunchError>(check);
  return std::unique_ptr<LaunchJournal>(new LaunchJournal(std::move(s)));
 }catch(...){return LaunchError::AllocationFailure;}
}
LaunchJournalSnapshot LaunchJournal::Snapshot() const {std::lock_guard lock(state_->mutex);return state_->snapshot;}
bool LaunchJournal::recovery_only() const noexcept {return state_->recovery;}
LaunchStatus LaunchJournal::Validate() noexcept {std::lock_guard lock(state_->mutex);return Check(*state_);}
LaunchStatus LaunchJournal::Persist(LaunchJournalSnapshot next) noexcept {
 // Caller holds mutex. File contents are compared before every replacement;
 // the owner path/anchor/lock are independently validated around durability.
 auto check=Check(*state_);if(!std::holds_alternative<std::monostate>(check)){state_->latched=true;return check;}
 if(state_->snapshot.revision==UINT64_MAX)return LaunchError::CapacityExceeded;
 next.revision=state_->snapshot.revision+1;
 auto encoded=EncodeLaunchJournalV1(next);if(!std::holds_alternative<std::string>(encoded))return std::get<LaunchError>(encoded);
 auto bytes=std::get<std::string>(std::move(encoded));
 UniqueFd file(openat(state_->root.get(),kLaunchJournalTemp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
 if(file.get()<0){state_->latched=true;return LaunchError::StorageFailure;}
 state_->latched=true;
 if(!platform::file::WriteAll(file.get(),bytes.data(),bytes.size())||!platform::file::Sync(file.get()))return LaunchError::StorageUncertain;
 struct stat identity{};if(fstat(file.get(),&identity)!=0)return LaunchError::StorageUncertain;
 const int raw=file.release();if(close(raw)!=0)return LaunchError::StorageUncertain;
 if(renameat(state_->root.get(),kLaunchJournalTemp,state_->root.get(),kLaunchJournalFile)!=0||
    !platform::file::Sync(state_->root.get())||std::holds_alternative<RuntimeOwnerError>(state_->owner.ValidateOwnership()))return LaunchError::StorageUncertain;
 state_->snapshot=std::move(next);state_->bytes=std::move(bytes);state_->identity=identity;state_->latched=false;return std::monostate{};
}
LaunchStatus LaunchJournal::Append(const LaunchPlan& plan) noexcept {
 try {std::lock_guard lock(state_->mutex);if(!GoodPlan(plan)||plan.epoch.domain_id!=state_->snapshot.domain)return LaunchError::InvalidPlan;
  auto next=state_->snapshot;
  if(!next.epochs.empty()&&next.epochs.back().phase!=LaunchEpochPhase::Closed)return LaunchError::RecoveryRequired;
  LaunchEpoch e;e.metadata=plan.epoch;
  for(const auto&s:plan.containers){LaunchRecord r;r.spec=s;r.create_name=DockerCreateName(plan.epoch.domain_id,plan.epoch.epoch_id,s.create_operation_id);e.records.push_back(std::move(r));}
  next.epochs.push_back(std::move(e));return Persist(std::move(next));
 }catch(...){return LaunchError::AllocationFailure;}
}
LaunchStatus LaunchJournal::UpdateRecord(std::size_t epoch,std::size_t record,const LaunchRecord& value) noexcept {
 try {std::lock_guard lock(state_->mutex);auto next=state_->snapshot;
  if(epoch>=next.epochs.size()||record>=next.epochs[epoch].records.size())return LaunchError::InvalidState;
  const auto& previous=next.epochs[epoch].records[record];
  if(previous.spec!=value.spec||previous.create_name!=value.create_name||
     (!previous.container_id.empty()&&previous.container_id!=value.container_id)||
     (previous.observed&&previous.observed!=value.observed))return LaunchError::InvalidState;
  next.epochs[epoch].records[record]=value;return Persist(std::move(next));
 }catch(...){return LaunchError::AllocationFailure;}
}
LaunchStatus LaunchJournal::SetPhase(std::size_t epoch,LaunchEpochPhase phase,const OperationId& op) noexcept {
 try {std::lock_guard lock(state_->mutex);auto next=state_->snapshot;if(epoch>=next.epochs.size())return LaunchError::InvalidState;
  auto&e=next.epochs[epoch];
  if((phase==LaunchEpochPhase::Active&&e.phase!=LaunchEpochPhase::Launching)||
     (phase==LaunchEpochPhase::Draining&&e.phase==LaunchEpochPhase::Closed)||
     (phase==LaunchEpochPhase::Closed&&(e.phase!=LaunchEpochPhase::Draining||detail::AllZero(op))))return LaunchError::InvalidState;
  e.phase=phase;e.close_operation=op;return Persist(std::move(next));
 }catch(...){return LaunchError::AllocationFailure;}
}
}  // namespace rateguard::supervisor
