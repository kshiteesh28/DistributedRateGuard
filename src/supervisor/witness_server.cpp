#include "supervisor/witness_server.h"

#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/witness_wire.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <new>
#include <limits>
#include <poll.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace rateguard::supervisor {
namespace {
using namespace witness_ipc_v1;
using namespace witness_v1;
[[maybe_unused]] constexpr std::size_t kWorkerCount=4, kQueueCapacity=64, kMaxPendingPermits=1024, kMaxTenantCache=10'000;
[[maybe_unused]] constexpr std::size_t kMaxControlBytes=256;
[[maybe_unused]] constexpr std::size_t kBindingWireBytes=80;

class Fd final {
 public:
  explicit Fd(int fd=-1) noexcept:fd_(fd){}
  Fd(const Fd&)=delete; Fd& operator=(const Fd&)=delete;
  Fd(Fd&& x) noexcept:fd_(std::exchange(x.fd_,-1)){}
  Fd& operator=(Fd&& x) noexcept { if(this!=&x){reset();fd_=std::exchange(x.fd_,-1);}return *this; }
  ~Fd(){reset();} int get()const noexcept{return fd_;} int release()noexcept{return std::exchange(fd_,-1);}
  void reset(int f=-1)noexcept{if(fd_>=0)(void)::close(fd_);
  fd_=f;}
 private:int fd_;
};

[[maybe_unused]] bool ClockSample(platform::IClock& c, platform::MonoNanos& out) noexcept {
  try { if(!c.Healthy())return false;
  auto r=c.Now();auto*p=std::get_if<platform::MonoNanos>(&r);if(!p||!c.Healthy())return false;out=*p;return true; }
  catch(...){return false;}
}
[[maybe_unused]] bool ClockIdentityMatches(platform::IClock& c,const platform::ClockIdentity& expected) noexcept {
  try {if(!c.Healthy())return false;
  auto r=c.Provenance();auto*p=std::get_if<platform::ClockIdentity>(&r);return p&&*p==expected&&c.Healthy();}
  catch(...){return false;}
}
[[maybe_unused]] bool DeadlineValid(platform::IClock& clock,platform::MonoNanos deadline) noexcept {
  platform::MonoNanos now{};return ClockSample(clock,now)&&deadline.value>now.value&&deadline.value-now.value<=kMaxCallNanos;
}
[[maybe_unused]] bool PollUntil(int fd,short events,platform::IClock& clock,platform::MonoNanos deadline,
               const std::atomic_bool& cancelled) noexcept {
  for(;;){
    if(cancelled.load(std::memory_order_acquire))return false;
    platform::MonoNanos now{};if(!ClockSample(clock,now)||now.value>=deadline.value)return false;
    const auto left=deadline.value-now.value;
    int ms=static_cast<int>(std::min<std::uint64_t>((left+999'999)/1'000'000,10));
    pollfd p{fd,events,0};const int r=::poll(&p,1,ms);
    if(r>0)return (p.revents&(events|POLLHUP|POLLERR))!=0;
    if(r<0&&errno!=EINTR)return false;
  }
}
[[maybe_unused]] std::uint64_t MonotonicNow(platform::IClock& c) noexcept {platform::MonoNanos n{};return ClockSample(c,n)?n.value:0;}

struct Creds { pid_t pid{-1};uid_t uid{};gid_t gid{}; };

[[maybe_unused]] bool ReceivePacket(int fd,std::array<std::uint8_t,kMaxPacketBytes>& bytes,std::size_t& length,
                                    Creds& creds,platform::IClock& clock,
                                    const std::atomic_bool& cancelled) noexcept {
#if !defined(__linux__)
  (void)fd;(void)bytes;(void)length;(void)creds;(void)clock;(void)cancelled;return false;
#else
  platform::MonoNanos start{};
  if(cancelled.load(std::memory_order_acquire)||!ClockSample(clock,start)||
     start.value>std::numeric_limits<std::uint64_t>::max()-kMaxCallNanos)return false;
  const platform::MonoNanos receive_deadline{start.value+kMaxCallNanos};
  if(!PollUntil(fd,POLLIN,clock,receive_deadline,cancelled))return false;
  alignas(cmsghdr) std::array<std::uint8_t,kMaxControlBytes> control{};
  iovec iov{bytes.data(),bytes.size()};msghdr msg{};msg.msg_iov=&iov;msg.msg_iovlen=1;msg.msg_control=control.data();msg.msg_controllen=control.size();
  const auto got=::recvmsg(fd,&msg,MSG_CMSG_CLOEXEC);
  if(got<=0)return false;
  const bool truncated=(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))!=0;
  bool have=false;bool invalid=false;
  for(cmsghdr* c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){
#if defined(__linux__)
    if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))&&!have){
      struct ucred u{};std::memcpy(&u,CMSG_DATA(c),sizeof(u));creds={u.pid,u.uid,u.gid};have=true;
    }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(sizeof(int))){
      const auto bytes=c->cmsg_len-CMSG_LEN(0);const auto count=bytes/sizeof(int);
      const auto* descriptors=reinterpret_cast<const int*>(CMSG_DATA(c));
      for(std::size_t i=0;i<count;++i)(void)::close(descriptors[i]);
      invalid=true;
    }else invalid=true;
#else
    invalid=true;
#endif
  }
  if(truncated||!have||invalid)return false;
  length=static_cast<std::size_t>(got);return true;
#endif
}

[[maybe_unused]] bool PeerCred(int fd,Creds& out) noexcept {
#if defined(__linux__)
  struct ucred u{};socklen_t n=sizeof(u);
  if(::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&u,&n)!=0||n!=sizeof(u))return false;
  out={u.pid,u.uid,u.gid};return true;
#else
  (void)fd;(void)out;return false;
#endif
}

[[maybe_unused]] bool SendPacket(int fd,std::span<const std::uint8_t> packet,platform::IClock& clock,
                platform::MonoNanos deadline,const std::atomic_bool& cancelled) noexcept {
  for(;;){
    const auto r=::send(fd,packet.data(),packet.size(),MSG_NOSIGNAL|MSG_DONTWAIT);
    if(r==static_cast<ssize_t>(packet.size()))return true;
    if(r>=0)return false;
    if(errno==EINTR)continue;
    if(errno!=EAGAIN&&errno!=EWOULDBLOCK)return false;
    if(!PollUntil(fd,POLLOUT,clock,deadline,cancelled))return false;
  }
}

[[maybe_unused]] bool SameRequest(const StrictRequest& a,const StrictRequest& b) noexcept {
  return a.binding==b.binding&&a.mode==b.mode&&a.tenant_id==b.tenant_id&&a.version==b.version&&
      a.attempt_id==b.attempt_id&&a.operation_id==b.operation_id&&a.cost_units==b.cost_units&&
      a.previous_state_hash==b.previous_state_hash;
}
[[maybe_unused]] bool SameCommit(const StrictCommit& a,const StrictCommit& b) noexcept {
  const auto& x=a.request;const auto& y=b.request;
  return SameRequest(x,y)&&a.commit_ns==b.commit_ns&&a.before==b.before&&a.after==b.after&&
      a.outcome==b.outcome&&a.retry_ns==b.retry_ns&&a.new_state_hash==b.new_state_hash;
}
[[maybe_unused]] authority::WitnessReceipt ReceiptFromAck(const DurableAck& ack) {
  return {ack.identity().binding,ack.identity().tenant_id,ack.identity().version,
          ack.identity().request_fingerprint,ack.identity().payload_hash,ack.journal_index(),ack.record_hash()};
}

}  // namespace

struct WitnessServer::State {
  struct PermitSlot {
    std::uint64_t token{};authority::WitnessPermit permit;std::optional<Reservation> reservation;BucketImage before;
    bool committed{};bool committing{};std::optional<StrictCommit> commit;std::optional<authority::WitnessReceipt> receipt;
  };
  const IWitnessArtifactOwner* owner{};std::shared_ptr<witness_v1::WitnessStateMachine> machine;
  RegisteredWitnessPeer authority{};platform::IClock* clock{};platform::IRecordedProcessProbe* probe{};
  platform::ClockIdentity server_clock_identity{};std::string socket_path;std::string epoch_name;Fd epoch_fd;Fd listen_fd;
  struct stat epoch_stat{};struct stat socket_stat{};
  bool socket_bound{};
  std::atomic_bool start_attempted{false};
  std::atomic_bool stopping{false};std::atomic_bool cancel{false};std::atomic_bool is_running{false};
  mutable std::mutex mutex;std::condition_variable cv;std::deque<int> queue;
  std::map<std::uint64_t,PermitSlot> permits;std::map<std::string,std::uint64_t,std::less<>> tenant_tokens;
  std::size_t pending_count{};std::uint64_t next_token{1};std::thread accept_thread;std::vector<std::thread> workers;
};

WitnessServer::WitnessServer(std::unique_ptr<State> state) noexcept:state_(std::move(state)){}
WitnessServer::~WitnessServer(){if(!state_)return;
state_->cancel.store(true);state_->stopping.store(true);state_->cv.notify_all();
  if(state_->listen_fd.get()>=0)(void)::shutdown(state_->listen_fd.get(),SHUT_RDWR);
  if(state_->accept_thread.joinable())state_->accept_thread.join();
  for(auto& t:state_->workers)if(t.joinable())t.join();
#if defined(__linux__)
  struct stat current{};
  if(state_->socket_bound&&state_->epoch_fd.get()>=0&&
      ::fstatat(state_->epoch_fd.get(),"witness.sock",&current,AT_SYMLINK_NOFOLLOW)==0&&
      current.st_dev==state_->socket_stat.st_dev&&current.st_ino==state_->socket_stat.st_ino&&S_ISSOCK(current.st_mode))
    (void)::unlinkat(state_->epoch_fd.get(),"witness.sock",0);
#endif
}

std::variant<std::unique_ptr<WitnessServer>,WitnessServerError> WitnessServer::Create(
    const IWitnessArtifactOwner& owner,std::shared_ptr<witness_v1::WitnessStateMachine> machine,
    RegisteredWitnessPeer authority,platform::IClock& clock,platform::IRecordedProcessProbe& probe) noexcept {
#if !defined(__linux__)
  (void)owner;(void)machine;(void)authority;(void)clock;(void)probe;return WitnessServerError::UnsupportedPlatform;
#else
  try{
    // The authority domain is checked against the state-machine binding below;
    // boot identity is intentionally not conflated with domain identity.
    if(!machine||!owner.AllowsEpoch(machine->header().binding.epoch_id,machine->header().binding.policy_digest)||owner.mode()!=RuntimeOwnerMode::Fresh||
       !std::holds_alternative<std::monostate>(owner.ValidateOwnership())||
       machine->header().binding.domain_id!=owner.domain_id()||
       authority.process.host_pid==0||authority.process.host_pid>static_cast<std::uint64_t>(std::numeric_limits<pid_t>::max())||authority.process.pid_start_ticks==0||
       authority.process.clock_identity.clock_id!=1||!ClockIdentityMatches(clock,authority.process.clock_identity))
      return WitnessServerError::InvalidConfiguration;
    auto state=std::make_unique<State>();state->owner=&owner;state->machine=std::move(machine);state->authority=authority;
    state->clock=&clock;state->probe=&probe;state->server_clock_identity=authority.process.clock_identity;
    auto root=owner.DuplicateEpochFd(state->machine->header().binding.epoch_id,state->machine->header().binding.policy_digest);auto* rootfd=std::get_if<int>(&root);if(!rootfd)return WitnessServerError::OwnershipFailure;
    Fd root_guard(*rootfd);const auto name=epoch_layout_v1::FormatEpochDirectoryName(state->machine->header().binding.epoch_id);
    auto* ename=std::get_if<std::string>(&name);if(!ename)return WitnessServerError::InvalidConfiguration;
    state->epoch_name=*ename;
    const int epoch=::fcntl(root_guard.get(),F_DUPFD_CLOEXEC,3);
    if(epoch<0)return WitnessServerError::OwnershipFailure;
    state->epoch_fd.reset(epoch);
    if(::fstat(epoch,&state->epoch_stat)!=0||!S_ISDIR(state->epoch_stat.st_mode)||state->epoch_stat.st_uid!=::geteuid()||
       (state->epoch_stat.st_mode&07777)!=0700)return WitnessServerError::OwnershipFailure;
    state->socket_path=owner.EpochPath(state->machine->header().binding.epoch_id)+"/witness.sock";
    sockaddr_un address{};if(state->socket_path.size()>=sizeof(address.sun_path))return WitnessServerError::InvalidConfiguration;
    return std::unique_ptr<WitnessServer>(new WitnessServer(std::move(state)));
  }catch(const std::bad_alloc&){return WitnessServerError::AllocationFailure;}
  catch(...){return WitnessServerError::InvalidConfiguration;}
#endif
}

WitnessServerError WitnessServer::Start() noexcept {
#if !defined(__linux__)
  return WitnessServerError::UnsupportedPlatform;
#else
  if(!state_)return WitnessServerError::InvalidConfiguration;
  bool expected=false;
  if(!state_->start_attempted.compare_exchange_strong(expected,true,std::memory_order_acq_rel))
    return WitnessServerError::AlreadyStarted;
  try{
    if(state_->owner->mode()!=RuntimeOwnerMode::Fresh||
       !std::holds_alternative<std::monostate>(state_->owner->ValidateOwnership()))return WitnessServerError::OwnershipFailure;
    Fd sock(::socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0));if(sock.get()<0)return WitnessServerError::SocketFailure;
    int passcred=1;if(::setsockopt(sock.get(),SOL_SOCKET,SO_PASSCRED,&passcred,sizeof(passcred))!=0)return WitnessServerError::SocketFailure;
    // The delegated epoch descriptor is the sole writable artifact capability.
    // The canonical runtime-root mount is intentionally read-only in workers.
    // Bind through that descriptor; clients still resolve the same socket inode
    // through the canonical, read-only pathname.
    const auto bind_path="/proc/self/fd/"+std::to_string(state_->epoch_fd.get())+"/witness.sock";
    sockaddr_un address{};
    if(bind_path.size()>=sizeof(address.sun_path))return WitnessServerError::InvalidConfiguration;
    address.sun_family=AF_UNIX;
    std::memcpy(address.sun_path,bind_path.c_str(),bind_path.size()+1);
    if(::bind(sock.get(),reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0)return WitnessServerError::SocketFailure;
    state_->socket_bound=true;
    struct stat path{};if(::fstatat(state_->epoch_fd.get(),"witness.sock",&path,AT_SYMLINK_NOFOLLOW)!=0||!S_ISSOCK(path.st_mode))
      return WitnessServerError::SocketFailure;
    state_->socket_stat=path;
    if(::fchmodat(state_->epoch_fd.get(),"witness.sock",0600,AT_SYMLINK_NOFOLLOW)!=0)return WitnessServerError::SocketFailure;
    if(::fstatat(state_->epoch_fd.get(),"witness.sock",&path,AT_SYMLINK_NOFOLLOW)!=0||
       !S_ISSOCK(path.st_mode)||path.st_uid!=::geteuid()||(path.st_mode&07777)!=0600)return WitnessServerError::SocketFailure;
    state_->socket_stat=path;
    auto root_result=state_->owner->DuplicateEpochFd(state_->machine->header().binding.epoch_id,state_->machine->header().binding.policy_digest);auto* rootfd=std::get_if<int>(&root_result);if(!rootfd)return WitnessServerError::OwnershipFailure;
    Fd root_guard(*rootfd);struct stat epoch{},epoch_path{},socket_path{};
    if(!std::holds_alternative<std::monostate>(state_->owner->ValidateOwnership())||
       ::fstat(state_->epoch_fd.get(),&epoch)!=0||::fstat(root_guard.get(),&epoch_path)!=0||
       ::fstatat(state_->epoch_fd.get(),"witness.sock",&socket_path,AT_SYMLINK_NOFOLLOW)!=0||
       epoch.st_dev!=state_->epoch_stat.st_dev||epoch.st_ino!=state_->epoch_stat.st_ino||
       epoch_path.st_dev!=state_->epoch_stat.st_dev||epoch_path.st_ino!=state_->epoch_stat.st_ino||
       socket_path.st_dev!=state_->socket_stat.st_dev||socket_path.st_ino!=state_->socket_stat.st_ino)
      return WitnessServerError::OwnershipFailure;
    if(::listen(sock.get(),static_cast<int>(kQueueCapacity))!=0)return WitnessServerError::SocketFailure;
    state_->listen_fd=std::move(sock);
    state_->workers.reserve(kWorkerCount);
    for(std::size_t i=0;i<kWorkerCount;++i)state_->workers.emplace_back([s=state_.get()] {
      for(;;){int fd=-1;{std::unique_lock lock(s->mutex);s->cv.wait(lock,[&]{return s->stopping.load()||!s->queue.empty();});
        if(s->stopping.load()&&s->queue.empty())return;
        fd=s->queue.front();s->queue.pop_front();}
        Fd connection(fd);try{std::array<std::uint8_t,kMaxPacketBytes> buffer{};std::size_t length=0;Creds scm{};
        if(!ReceivePacket(fd,buffer,length,scm,*s->clock,s->cancel))continue;
        auto decoded=DecodePacket(std::span<const std::uint8_t>(buffer.data(),length));
        const auto* packet=std::get_if<Packet>(&decoded);if(!packet||packet->response)continue;
        Creds peer{};if(!PeerCred(fd,peer)||peer.uid!=s->authority.expected_uid||peer.pid!=static_cast<pid_t>(s->authority.process.host_pid)||
          scm.uid!=peer.uid||scm.pid!=peer.pid)continue;
        auto root_result=s->owner->DuplicateEpochFd(s->machine->header().binding.epoch_id,s->machine->header().binding.policy_digest);auto* rootfd=std::get_if<int>(&root_result);if(!rootfd)continue;
        Fd root_guard(*rootfd);
        struct stat epoch{},epoch_path{},socket_path{};
        if(!std::holds_alternative<std::monostate>(s->owner->ValidateOwnership())||
           ::fstat(s->epoch_fd.get(),&epoch)!=0||::fstat(root_guard.get(),&epoch_path)!=0||
           ::fstatat(s->epoch_fd.get(),"witness.sock",&socket_path,AT_SYMLINK_NOFOLLOW)!=0||
           epoch.st_dev!=s->epoch_stat.st_dev||epoch.st_ino!=s->epoch_stat.st_ino||
           epoch_path.st_dev!=s->epoch_stat.st_dev||epoch_path.st_ino!=s->epoch_stat.st_ino||
           socket_path.st_dev!=s->socket_stat.st_dev||socket_path.st_ino!=s->socket_stat.st_ino)continue;
        if(!DeadlineValid(*s->clock,packet->deadline))continue;
        const auto probe=s->probe->Check(s->authority.process,packet->deadline,s->cancel);
        const auto* observed=std::get_if<platform::LinuxProcessObservation>(&probe);
        if(!observed||observed->disposition!=platform::LinuxProcessDisposition::LiveIdentityMatched)continue;
        if(!ClockIdentityMatches(*s->clock,s->server_clock_identity)||s->stopping.load())continue;
        std::vector<std::uint8_t> response_payload;std::uint8_t status=0;
        const auto add_failure=[&](witness_v1::Error error,v1::contract::Commitment commitment){
          authority::WitnessFailure failure{error,commitment};auto enc=EncodeFailure(failure);
          if(auto* b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.clear();response_payload.push_back(1);response_payload.insert(response_payload.end(),b->begin(),b->end());status=1;}
        };
        const auto check_stop=[&](){return s->stopping.load()||s->cancel.load()||!DeadlineValid(*s->clock,packet->deadline);};
        if(check_stop())continue;
        switch(packet->opcode){
          case Opcode::Validate:{
            auto request=DecodeStrictRequest(packet->payload,s->machine->header().binding);
            const auto* pair=std::get_if<std::pair<witness_v1::StrictRequest,witness_v1::BucketImage>>(&request);
            if(!pair){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
            std::optional<Reservation> rollback_reservation;
            try{
              std::lock_guard lock(s->mutex);const auto& q=pair->first;const auto& image=pair->second;
              std::optional<std::uint64_t> superseded_completed;
              if(const auto ti=s->tenant_tokens.find(q.tenant_id);ti!=s->tenant_tokens.end()){
                auto it=s->permits.find(ti->second);
                if(it!=s->permits.end()){
                  auto& slot=it->second;
                  if(slot.committed&&slot.receipt&&SameRequest(slot.permit.request,q)&&slot.before==image){
                    auto enc=EncodePermit(slot.permit);if(auto* b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted);
                    break;
                  }
                  if(slot.committed)superseded_completed=slot.token;
                  if(!slot.committed){
                    if(SameRequest(slot.permit.request,q)&&slot.before==image){auto enc=EncodePermit(slot.permit);if(auto* b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted);}
                    else add_failure(witness_v1::Error::Busy,v1::contract::Commitment::NotCommitted);
                    break;
                  }
                }
              }
              if(s->pending_count>=kMaxPendingPermits||s->next_token==0||
                 (!s->tenant_tokens.contains(q.tenant_id)&&s->tenant_tokens.size()>=kMaxTenantCache)){
                add_failure(witness_v1::Error::ResourceLimit,v1::contract::Commitment::NotCommitted);break;
              }
              auto reservation=s->machine->Validate(q,image);
              const auto* proof=std::get_if<Reservation>(&reservation);
              if(!proof){
                const auto error=s->machine->draining()?witness_v1::Error::Draining:
                    std::get<witness_v1::Error>(reservation);
                add_failure(error,v1::contract::Commitment::NotCommitted);break;
              }
              rollback_reservation=*proof;
              auto fp=witness_v1::RequestFingerprint(q);const auto* fingerprint=std::get_if<witness_v1::Digest>(&fp);
              if(!fingerprint){(void)s->machine->AbortBeforeCommit(*proof);add_failure(witness_v1::Error::CryptoFailure,v1::contract::Commitment::NotCommitted);break;}
              if(check_stop()){(void)s->machine->AbortBeforeCommit(*proof);add_failure(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);break;}
              const auto token=s->next_token;if(token==UINT64_MAX)s->next_token=0;else ++s->next_token;
              authority::WitnessPermit public_permit{token,q,*fingerprint};
              State::PermitSlot slot;slot.token=token;slot.permit=public_permit;slot.reservation.emplace(*proof);slot.before=image;
              auto [inserted_at,inserted]=s->permits.emplace(token,std::move(slot));
              if(!inserted){(void)s->machine->AbortBeforeCommit(*proof);add_failure(witness_v1::Error::StateMismatch,v1::contract::Commitment::NotCommitted);break;}
              try{s->tenant_tokens.insert_or_assign(q.tenant_id,token);}catch(...){s->permits.erase(inserted_at);throw;}
              if(superseded_completed&&*superseded_completed!=token)s->permits.erase(*superseded_completed);
              ++s->pending_count;
              rollback_reservation.reset();
              auto enc=EncodePermit(public_permit);if(auto* b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::Possible);
            }catch(const std::bad_alloc&){if(rollback_reservation)(void)s->machine->AbortBeforeCommit(*rollback_reservation);
            add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted);}catch(...){if(rollback_reservation)(void)s->machine->AbortBeforeCommit(*rollback_reservation);add_failure(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);}
            break;
          }
          case Opcode::Commit:{
            if(packet->payload.size()<8+kBindingWireBytes){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
            std::uint64_t token=0;for(std::size_t i=0;i<8;++i)token=(token<<8)|packet->payload[i];
            const auto commit_result=DecodeStrictCommit(std::span<const std::uint8_t>(packet->payload).subspan(8),s->machine->header().binding);
            const auto* commit=std::get_if<witness_v1::StrictCommit>(&commit_result);
            if(!commit){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
            std::optional<Reservation> reservation;bool cached=false;std::optional<authority::WitnessReceipt> cached_receipt;
            try{
              std::lock_guard lock(s->mutex);auto it=s->permits.find(token);
              if(it==s->permits.end()||!SameRequest(it->second.permit.request,commit->request)||it->second.before!=commit->before){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
              auto& slot=it->second;
              if(slot.committed&&slot.receipt){if(slot.commit&&SameCommit(*slot.commit,*commit)){cached=true;cached_receipt=slot.receipt;}else add_failure(witness_v1::Error::FingerprintConflict,v1::contract::Commitment::NotCommitted);}
              else if(slot.committing){add_failure(witness_v1::Error::Busy,v1::contract::Commitment::Possible);}
              else if(slot.commit&&!SameCommit(*slot.commit,*commit)){add_failure(witness_v1::Error::FingerprintConflict,v1::contract::Commitment::Possible);}
              else{if(!slot.commit)slot.commit=*commit;
              slot.committing=true;if(slot.reservation)reservation=*slot.reservation;else{slot.committing=false;add_failure(witness_v1::Error::StateMismatch,v1::contract::Commitment::NotCommitted);}}
            }catch(...){add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted);break;}
            if(cached){auto enc=EncodeReceipt(*cached_receipt);if(auto*b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::Committed);break;}
            if(status)break;
            if(!reservation)break;
            if(check_stop()){std::lock_guard lock(s->mutex);auto it=s->permits.find(token);if(it!=s->permits.end())it->second.committing=false;
add_failure(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);break;}
            auto ack_result=s->machine->Commit(*reservation,*commit,packet->deadline);
            if(const auto* ack=std::get_if<DurableAck>(&ack_result)){
              auto receipt=ReceiptFromAck(*ack);std::lock_guard lock(s->mutex);auto it=s->permits.find(token);
              if(it==s->permits.end()){add_failure(witness_v1::Error::StateMismatch,v1::contract::Commitment::Possible);break;}
              auto&slot=it->second;slot.receipt=receipt;slot.committed=true;slot.committing=false;if(s->pending_count>0)--s->pending_count;
              auto enc=EncodeReceipt(receipt);if(auto*b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::Committed);
            }else{
              const auto error=std::get<witness_v1::Error>(ack_result);std::lock_guard lock(s->mutex);auto it=s->permits.find(token);if(it!=s->permits.end())it->second.committing=false;
              const auto query=s->machine->QueryAck(*commit);
              if(query.state==AckQueryState::Durable&&query.ack){
                auto receipt=ReceiptFromAck(*query.ack);
                if(it!=s->permits.end()){it->second.receipt=receipt;it->second.committed=true;if(s->pending_count>0)--s->pending_count;
}
                auto enc=EncodeReceipt(receipt);if(auto*b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::Possible);
              }else add_failure(error,v1::contract::Commitment::Possible);
            }
            break;
          }
          case Opcode::QueryAck:{
            const auto commit_result=DecodeStrictCommit(packet->payload,s->machine->header().binding);const auto* commit=std::get_if<witness_v1::StrictCommit>(&commit_result);
            if(!commit){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
            const auto query=s->machine->QueryAck(*commit);authority::WitnessQuery result;
            if(query.state==AckQueryState::Durable&&query.ack){result.state=authority::WitnessQueryState::Durable;result.receipt=ReceiptFromAck(*query.ack);}
            else result.state=query.state==AckQueryState::NotFound?authority::WitnessQueryState::NotFound:authority::WitnessQueryState::Unknown;
            auto enc=EncodeQuery(result);if(auto*b=std::get_if<std::vector<std::uint8_t>>(&enc)){response_payload.push_back(0);response_payload.insert(response_payload.end(),b->begin(),b->end());}else add_failure(witness_v1::Error::EncodingFailure,v1::contract::Commitment::Possible);break;
          }
          case Opcode::ResolveTimedOutCommit:{
            if(packet->payload.size()<8+kBindingWireBytes){
              add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::Possible);break;
            }
            std::uint64_t token=0;
            for(std::size_t i=0;i<8;++i)token=(token<<8)|packet->payload[i];
            const auto decoded_commit=DecodeStrictCommit(
                std::span<const std::uint8_t>(packet->payload).subspan(8),s->machine->header().binding);
            const auto* commit=std::get_if<witness_v1::StrictCommit>(&decoded_commit);
            if(!commit||token==0){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::Possible);break;}
            // Preserve the existing permit->state lock order. No I/O or RPC is
            // performed under this lock; the state proof only reads live data.
            std::lock_guard lock(s->mutex);
            const auto it=s->permits.find(token);
            if(it==s->permits.end()||!it->second.committed||it->second.committing||
               !it->second.commit||!it->second.receipt||
               !SameRequest(it->second.permit.request,commit->request)||
               !SameCommit(*it->second.commit,*commit)||it->second.before!=commit->before){
              add_failure(witness_v1::Error::StateMismatch,v1::contract::Commitment::Possible);break;
            }
            const auto proof=s->machine->ResolveTimedOutCommit(*commit);
            const auto* ack=std::get_if<DurableAck>(&proof);
            if(!ack){add_failure(std::get<witness_v1::Error>(proof),v1::contract::Commitment::Possible);break;}
            const auto receipt=ReceiptFromAck(*ack);
            const auto& retained=*it->second.receipt;
            if(receipt.binding!=retained.binding||receipt.tenant_id!=retained.tenant_id||
               receipt.version!=retained.version||receipt.fingerprint!=retained.fingerprint||
               receipt.payload_hash!=retained.payload_hash||receipt.journal_index!=retained.journal_index||
               receipt.record_hash!=retained.record_hash){
              add_failure(witness_v1::Error::StateMismatch,v1::contract::Commitment::Possible);break;
            }
            auto encoded_receipt=EncodeReceipt(receipt);
            if(s->machine->draining()||check_stop()){
              add_failure(witness_v1::Error::Draining,v1::contract::Commitment::Possible);break;
            }
            if(const auto* bytes=std::get_if<std::vector<std::uint8_t>>(&encoded_receipt)){
              response_payload.push_back(0);response_payload.insert(response_payload.end(),bytes->begin(),bytes->end());
            }else add_failure(witness_v1::Error::AllocationFailure,v1::contract::Commitment::Possible);
            break;
          }
          case Opcode::Abort:{
            if(packet->payload.size()!=40){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}
            std::uint64_t token=0;for(std::size_t i=0;i<8;++i)token=(token<<8)|packet->payload[i];witness_v1::Digest fp{};std::copy_n(packet->payload.begin()+8,32,fp.begin());std::optional<Reservation> reservation;
            {std::lock_guard lock(s->mutex);auto it=s->permits.find(token);if(it==s->permits.end()||it->second.permit.fingerprint!=fp||it->second.committing||it->second.committed||!it->second.reservation){add_failure(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);break;}reservation=*it->second.reservation;}
            if(!reservation)break;
            auto aborted=s->machine->AbortBeforeCommit(*reservation);if(std::holds_alternative<std::monostate>(aborted)){
              std::lock_guard lock(s->mutex);auto it=s->permits.find(token);if(it!=s->permits.end()){s->tenant_tokens.erase(it->second.permit.request.tenant_id);s->permits.erase(it);if(s->pending_count>0)--s->pending_count;
}
              response_payload.clear();
              response_payload.push_back(0);
            }else add_failure(std::get<witness_v1::Error>(aborted),v1::contract::Commitment::NotCommitted);break;
          }
        }
        if(response_payload.empty())continue;
        Packet response{packet->opcode,true,packet->correlation_id,packet->deadline,std::move(response_payload)};
        auto encoded=EncodePacket(response);const auto* out=std::get_if<std::vector<std::uint8_t>>(&encoded);if(!out)continue;
        if(!DeadlineValid(*s->clock,packet->deadline)||!ClockIdentityMatches(*s->clock,s->server_clock_identity))continue;
        (void)SendPacket(fd,*out,*s->clock,packet->deadline,s->cancel);
        }catch(...){continue;}
      }
    });
    state_->accept_thread=std::thread([s=state_.get()] {
      while(!s->stopping.load()){
        pollfd p{s->listen_fd.get(),POLLIN,0};const int pr=::poll(&p,1,10);if(pr<0){if(errno==EINTR)continue;
break;}if(pr==0)continue;
        int fd=::accept4(s->listen_fd.get(),nullptr,nullptr,SOCK_CLOEXEC|SOCK_NONBLOCK);if(fd<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;
break;}
        int pass=1;if(::setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&pass,sizeof(pass))!=0){(void)::close(fd);continue;}
        try{std::lock_guard lock(s->mutex);if(s->queue.size()>=kQueueCapacity||s->stopping.load()){(void)::close(fd);continue;}s->queue.push_back(fd);s->cv.notify_one();}
        catch(...){(void)::close(fd);s->stopping.store(true);s->cv.notify_all();break;}
      }
      s->stopping.store(true);s->cv.notify_all();
    });
    state_->is_running.store(true);
    return WitnessServerError::None;
  }catch(const std::bad_alloc&){
    state_->stopping.store(true);state_->cancel.store(true);state_->cv.notify_all();
    if(state_->listen_fd.get()>=0)(void)::shutdown(state_->listen_fd.get(),SHUT_RDWR);
    if(state_->accept_thread.joinable())state_->accept_thread.join();
    for(auto& worker:state_->workers)if(worker.joinable())worker.join();
    state_->is_running.store(false);return WitnessServerError::AllocationFailure;
  }
  catch(...){
    state_->stopping.store(true);state_->cancel.store(true);state_->cv.notify_all();
    if(state_->listen_fd.get()>=0)(void)::shutdown(state_->listen_fd.get(),SHUT_RDWR);
    if(state_->accept_thread.joinable())state_->accept_thread.join();
    for(auto& worker:state_->workers)if(worker.joinable())worker.join();
    state_->is_running.store(false);return WitnessServerError::SocketFailure;
  }
#endif
}

WitnessServerError WitnessServer::Stop(platform::MonoNanos deadline,const std::atomic_bool& cancel) noexcept {
#if !defined(__linux__)
  (void)deadline;(void)cancel;return WitnessServerError::UnsupportedPlatform;
#else
  if(!state_||!state_->start_attempted.load()||!state_->is_running.load())return WitnessServerError::NotStarted;
  state_->stopping.store(true);state_->cancel.store(true);state_->cv.notify_all();
  if(state_->listen_fd.get()>=0)(void)::shutdown(state_->listen_fd.get(),SHUT_RDWR);
  if(state_->accept_thread.joinable())state_->accept_thread.join();
  for(auto& worker:state_->workers)if(worker.joinable())worker.join();
  state_->is_running.store(false);
  platform::MonoNanos now{};
  if(cancel.load()||!ClockIdentityMatches(*state_->clock,state_->server_clock_identity)||
     !ClockSample(*state_->clock,now)||now.value>=deadline.value)
    return WitnessServerError::ShutdownUncertain;
  return WitnessServerError::None;
#endif
}
bool WitnessServer::running()const noexcept{return state_&&state_->is_running.load();}

}  // namespace rateguard::supervisor

