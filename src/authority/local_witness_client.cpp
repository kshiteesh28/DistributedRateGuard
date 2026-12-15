#include "authority/local_witness_client.h"

#include "supervisor/witness_wire.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <new>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace rateguard::authority {
namespace {
using namespace supervisor::witness_ipc_v1;
namespace witness_v1 = supervisor::witness_v1;
[[maybe_unused]] constexpr std::size_t kMaxControlBytes=256;

class Fd final {
 public:
  explicit Fd(int fd=-1)noexcept:fd_(fd){} Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;
  ~Fd(){if(fd_>=0)(void)::close(fd_);
  } int get()const noexcept{return fd_;}
 private:int fd_;
};
struct Creds {pid_t pid{-1};uid_t uid{};gid_t gid{};};

bool ClockSample(platform::IClock& c,platform::MonoNanos& out)noexcept{
  try{if(!c.Healthy())return false;
  auto r=c.Now();auto*p=std::get_if<platform::MonoNanos>(&r);if(!p||!c.Healthy())return false;out=*p;return true;}catch(...){return false;}
}
[[maybe_unused]] bool ClockMatches(platform::IClock& c,const platform::ClockIdentity& expected)noexcept{
  try{if(!c.Healthy())return false;
  auto r=c.Provenance();auto*p=std::get_if<platform::ClockIdentity>(&r);return p&&*p==expected&&c.Healthy();}catch(...){return false;}
}
[[maybe_unused]] bool DeadlineValid(platform::IClock& c,platform::MonoNanos d)noexcept{
  platform::MonoNanos now{};return ClockSample(c,now)&&d.value>now.value&&d.value-now.value<=kMaxCallNanos;
}
[[maybe_unused]] bool WaitFd(int fd,short events,platform::IClock& c,platform::MonoNanos d,const std::atomic_bool& cancel)noexcept{
  for(;;){if(cancel.load(std::memory_order_acquire))return false;
  platform::MonoNanos now{};if(!ClockSample(c,now)||now.value>=d.value)return false;
    const auto left=d.value-now.value;const int ms=static_cast<int>(std::min<std::uint64_t>((left+999'999)/1'000'000,10));pollfd p{fd,events,0};const int r=::poll(&p,1,ms);
    if(r>0)return(p.revents&(events|POLLHUP|POLLERR))!=0;
    if(r<0&&errno!=EINTR)return false;}
}
[[maybe_unused]] bool GetPeerCred(int fd,Creds& out)noexcept{
#if defined(__linux__)
  struct ucred u{};socklen_t n=sizeof(u);if(::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&u,&n)!=0||n!=sizeof(u))return false;
  out={u.pid,u.uid,u.gid};return true;
#else
  (void)fd;(void)out;return false;
#endif
}
[[maybe_unused]] bool Receive(int fd,std::array<std::uint8_t,kMaxPacketBytes>& data,std::size_t& size,Creds& cred)noexcept{
#if defined(__linux__)
  alignas(cmsghdr) std::array<std::uint8_t,kMaxControlBytes> control{};iovec io{data.data(),data.size()};msghdr msg{};msg.msg_iov=&io;msg.msg_iovlen=1;msg.msg_control=control.data();msg.msg_controllen=control.size();
  const auto n=::recvmsg(fd,&msg,MSG_CMSG_CLOEXEC);if(n<=0)return false;
  const bool truncated=(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))!=0;bool found=false,bad=false;
  for(cmsghdr*c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){
    if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))&&!found){struct ucred u{};std::memcpy(&u,CMSG_DATA(c),sizeof(u));cred={u.pid,u.uid,u.gid};found=true;}
    else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(sizeof(int))){const auto count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);const auto*fds=reinterpret_cast<const int*>(CMSG_DATA(c));for(std::size_t i=0;i<count;++i)(void)::close(fds[i]);bad=true;}
    else bad=true;
  }
  if(truncated||bad||!found)return false;
  size=static_cast<std::size_t>(n);return true;
#else
  (void)fd;(void)data;(void)size;(void)cred;return false;
#endif
}

struct RpcResult final {std::optional<Packet> response;WitnessFailure failure{};bool sent{};};

[[maybe_unused]] std::optional<std::uint64_t> AllocateCorrelation(
    std::atomic<std::uint64_t>& next) noexcept {
  auto value=next.load(std::memory_order_relaxed);
  while(value!=0){
    const auto successor=value==std::numeric_limits<std::uint64_t>::max()?0:value+1;
    if(next.compare_exchange_weak(value,successor,std::memory_order_relaxed,
                                  std::memory_order_relaxed))return value;
  }
  return std::nullopt;
}

bool SameRequest(const witness_v1::StrictRequest& a,
                 const witness_v1::StrictRequest& b) noexcept {
  return a.binding==b.binding&&a.mode==b.mode&&a.tenant_id==b.tenant_id&&
      a.version==b.version&&a.attempt_id==b.attempt_id&&
      a.operation_id==b.operation_id&&a.cost_units==b.cost_units&&
      a.previous_state_hash==b.previous_state_hash;
}

}  // namespace

struct LocalWitnessClient::State {
  LocalWitnessClientConfig config;platform::IClock* clock{};platform::IRecordedProcessProbe* probe{};
  std::atomic<std::uint64_t> next_correlation{1};

  RpcResult Call(Opcode opcode,std::vector<std::uint8_t> payload,platform::MonoNanos deadline,
                 const std::atomic_bool& cancel)noexcept{
    RpcResult out;auto stage=WitnessFailureStage::Preflight;
    using DiagnosticClock=std::chrono::steady_clock;
    const auto started=DiagnosticClock::now();
    auto sent_at=started,response_at=started;
    bool response_observed=false;
    const auto record_timing=[&](){
      const auto ended=DiagnosticClock::now();
      const auto bucket=[](auto from,auto to) noexcept {
        const auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(to-from).count();
        if(ns<=0)return std::uint8_t{0};
        return static_cast<std::uint8_t>(std::min<std::uint64_t>(
            (static_cast<std::uint64_t>(ns)+249'999)/250'000,127));
      };
      out.failure.before_send_250us=bucket(started,out.sent?sent_at:ended);
      out.failure.response_250us=out.sent?bucket(sent_at,response_observed?response_at:ended):0;
      out.failure.after_response_250us=response_observed?bucket(response_at,ended):0;
    };
    const auto fail=[&](witness_v1::Error e,v1::contract::Commitment c,
                        std::optional<platform::LinuxProcessReason> reason=std::nullopt){
      out.failure={e,c,stage};record_timing();
      out.failure.process_failure_reason=reason;
    };
#if !defined(__linux__)
    (void)opcode;(void)payload;(void)deadline;(void)cancel;fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;
#else
    if(cancel.load(std::memory_order_acquire)){fail(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);return out;}
    if(!ClockMatches(*clock,config.expected_server.process.clock_identity)){
      fail(witness_v1::Error::ClockUnavailable,v1::contract::Commitment::NotCommitted);return out;}
    platform::MonoNanos now{};
    if(!ClockSample(*clock,now)){
      fail(witness_v1::Error::ClockUnavailable,v1::contract::Commitment::NotCommitted);return out;
    }
    if(deadline.value<=now.value){
      fail(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);return out;}
    const auto cap=now.value>std::numeric_limits<std::uint64_t>::max()-kMaxCallNanos
        ?std::numeric_limits<std::uint64_t>::max():now.value+kMaxCallNanos;
    deadline.value=std::min(deadline.value,cap);
    const auto allocated_correlation=AllocateCorrelation(next_correlation);
    if(!allocated_correlation){fail(witness_v1::Error::ResourceLimit,v1::contract::Commitment::NotCommitted);return out;}
    const auto corr=*allocated_correlation;
    Packet request{opcode,false,corr,deadline,std::move(payload)};auto encoded=EncodePacket(request);const auto* bytes=std::get_if<std::vector<std::uint8_t>>(&encoded);
    if(!bytes){fail(witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::Connect;
    Fd fd(::socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0));if(fd.get()<0){fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;}
    int pass=1;if(::setsockopt(fd.get(),SOL_SOCKET,SO_PASSCRED,&pass,sizeof(pass))!=0){fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;}
    sockaddr_un addr{};addr.sun_family=AF_UNIX;std::memcpy(addr.sun_path,config.socket_path.c_str(),config.socket_path.size()+1);
    const int cr=::connect(fd.get(),reinterpret_cast<sockaddr*>(&addr),sizeof(addr));
    if(cr!=0&&errno!=EINPROGRESS&&errno!=EAGAIN){fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;}
    if(cr!=0){if(!WaitFd(fd.get(),POLLOUT,*clock,deadline,cancel)){fail(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);return out;}int error=0;socklen_t n=sizeof(error);if(::getsockopt(fd.get(),SOL_SOCKET,SO_ERROR,&error,&n)!=0||error!=0){fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;}}
    stage=WitnessFailureStage::PeerCredentials;
    Creds peer{};if(!GetPeerCred(fd.get(),peer)||peer.uid!=config.expected_server.expected_uid||peer.pid!=static_cast<pid_t>(config.expected_server.process.host_pid)){
      fail(witness_v1::Error::OwnershipFailure,v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::BeforeSendIdentity;
    const auto process=probe->Check(config.expected_server.process,deadline,cancel);const auto* observed=std::get_if<platform::LinuxProcessObservation>(&process);
    if(!observed||observed->disposition!=platform::LinuxProcessDisposition::LiveIdentityMatched){fail(witness_v1::Error::OwnershipFailure,v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::BeforeSendDeadline;
    if(cancel.load(std::memory_order_acquire)||!DeadlineValid(*clock,deadline)){fail(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::Send;
    for(;;){const auto n=::send(fd.get(),bytes->data(),bytes->size(),MSG_DONTWAIT|MSG_NOSIGNAL);if(n==static_cast<ssize_t>(bytes->size())){out.sent=true;sent_at=DiagnosticClock::now();break;}
      if(n>=0){out.sent=n>0;if(out.sent)sent_at=DiagnosticClock::now();fail(witness_v1::Error::IoFailure,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
      if(errno==EINTR)continue;
      if(errno!=EAGAIN&&errno!=EWOULDBLOCK){fail(witness_v1::Error::IoFailure,v1::contract::Commitment::NotCommitted);return out;}
      if(!WaitFd(fd.get(),POLLOUT,*clock,deadline,cancel)){fail(witness_v1::Error::TimedOut,v1::contract::Commitment::NotCommitted);return out;}}
    stage=WitnessFailureStage::WaitResponse;
    if(!WaitFd(fd.get(),POLLIN,*clock,deadline,cancel)){fail(witness_v1::Error::TimedOut,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::Receive;
    std::array<std::uint8_t,kMaxPacketBytes> reply_bytes{};std::size_t reply_size=0;Creds scm{};
    if(!Receive(fd.get(),reply_bytes,reply_size,scm)||scm.uid!=peer.uid||scm.pid!=peer.pid){fail(witness_v1::Error::OwnershipFailure,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::DecodeResponse;
    auto response=DecodePacket(std::span<const std::uint8_t>(reply_bytes.data(),reply_size));auto* packet=std::get_if<Packet>(&response);
    if(!packet||!packet->response||packet->opcode!=opcode||packet->correlation_id!=corr||packet->deadline.value!=deadline.value){fail(witness_v1::Error::InvalidRecord,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    response_at=DiagnosticClock::now();response_observed=true;
    stage=WitnessFailureStage::AfterResponseIdentity;
    const auto server_check=probe->Check(config.expected_server.process,deadline,cancel);const auto* checked=std::get_if<platform::LinuxProcessObservation>(&server_check);
    if(!cancel.load(std::memory_order_acquire)){
      if(const auto* failure=std::get_if<platform::LinuxProcessProbeFailure>(&server_check)){
        fail(failure->reason==platform::LinuxProcessReason::DeadlineExpired?
                 witness_v1::Error::TimedOut:witness_v1::Error::OwnershipFailure,
             out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:
                 v1::contract::Commitment::NotCommitted,failure->reason);
        return out;
      }
    }
    if(cancel.load(std::memory_order_acquire)||!checked||checked->disposition!=platform::LinuxProcessDisposition::LiveIdentityMatched||
       !ClockMatches(*clock,config.expected_server.process.clock_identity)||
       (stage=WitnessFailureStage::AfterResponseDeadline,!DeadlineValid(*clock,deadline))){
      fail(witness_v1::Error::OwnershipFailure,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    stage=WitnessFailureStage::DecodeResponse;
    if(packet->payload.empty()){fail(witness_v1::Error::InvalidRecord,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    if(packet->payload[0]==1){const auto failure=DecodeFailure(std::span<const std::uint8_t>(packet->payload).subspan(1));const auto* value=std::get_if<WitnessFailure>(&failure);
      if(value){out.failure=*value;out.failure.stage=WitnessFailureStage::RemoteRejected;record_timing();}
      else fail(witness_v1::Error::InvalidRecord,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);
      return out;
    }
    if(packet->payload[0]!=0){fail(witness_v1::Error::InvalidRecord,out.sent&&opcode==Opcode::Commit?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted);return out;}
    Packet clean=std::move(*packet);clean.payload.erase(clean.payload.begin());out.response=std::move(clean);return out;
#endif
  }
};

LocalWitnessClient::LocalWitnessClient(std::unique_ptr<State> state)noexcept:state_(std::move(state)){}
LocalWitnessClient::~LocalWitnessClient()=default;

std::variant<std::unique_ptr<LocalWitnessClient>,LocalWitnessClientError> LocalWitnessClient::Create(
    LocalWitnessClientConfig config,platform::IClock& clock,platform::IRecordedProcessProbe& probe)noexcept{
#if !defined(__linux__)
  (void)config;(void)clock;(void)probe;return LocalWitnessClientError::UnsupportedPlatform;
#else
  try{
    sockaddr_un addr{};
    if(config.socket_path.empty()||config.socket_path.front()!='/'||config.socket_path.size()>=sizeof(addr.sun_path)||
       !witness_v1::ValidBinding(config.binding)||config.expected_server.process.host_pid==0||
       config.expected_server.process.host_pid>static_cast<std::uint64_t>(std::numeric_limits<pid_t>::max())||
       config.expected_server.process.pid_start_ticks==0||config.expected_server.process.clock_identity.clock_id!=1||
       !ClockMatches(clock,config.expected_server.process.clock_identity))return LocalWitnessClientError::InvalidConfiguration;
    auto state=std::make_unique<State>();state->config=std::move(config);state->clock=&clock;state->probe=&probe;
    return std::unique_ptr<LocalWitnessClient>(new LocalWitnessClient(std::move(state)));
  }catch(const std::bad_alloc&){return LocalWitnessClientError::AllocationFailure;}catch(...){return LocalWitnessClientError::InvalidConfiguration;}
#endif
}

WitnessResult<WitnessPermit> LocalWitnessClient::Validate(const witness_v1::StrictRequest& request,
    const witness_v1::BucketImage& before,platform::MonoNanos deadline,const std::atomic_bool& cancel)noexcept{
  if(!state_||request.binding!=state_->config.binding)return WitnessFailure{witness_v1::Error::WrongEpochOrPolicy,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto payload=supervisor::witness_ipc_v1::EncodeStrictRequest(request,before);auto* bytes=std::get_if<std::vector<std::uint8_t>>(&payload);
  if(!bytes)return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto rpc=state_->Call(supervisor::witness_ipc_v1::Opcode::Validate,std::move(*bytes),deadline,cancel);if(!rpc.response)return rpc.failure;
  auto decoded=supervisor::witness_ipc_v1::DecodePermit(rpc.response->payload,request);if(auto* permit=std::get_if<WitnessPermit>(&decoded))return std::move(*permit);
  return WitnessFailure{witness_v1::Error::InvalidRecord,v1::contract::Commitment::NotCommitted,WitnessFailureStage::DecodeResponse};
}

WitnessResult<WitnessReceipt> LocalWitnessClient::Commit(const WitnessPermit& permit,const witness_v1::StrictCommit& commit,
    platform::MonoNanos deadline,const std::atomic_bool& cancel)noexcept{
  if(!state_||permit.token==0||permit.request.binding!=state_->config.binding||!SameRequest(permit.request,commit.request))
    return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto fp=witness_v1::RequestFingerprint(commit.request);const auto* fingerprint=std::get_if<witness_v1::Digest>(&fp);
  if(!fingerprint||*fingerprint!=permit.fingerprint)return WitnessFailure{witness_v1::Error::FingerprintConflict,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto encoded=supervisor::witness_ipc_v1::EncodeStrictCommit(commit);auto* body=std::get_if<std::vector<std::uint8_t>>(&encoded);
  if(!body)return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  std::vector<std::uint8_t> payload;try{payload.reserve(8+body->size());for(int shift=56;shift>=0;shift-=8)payload.push_back(static_cast<std::uint8_t>(permit.token>>shift));payload.insert(payload.end(),body->begin(),body->end());}
  catch(...){return WitnessFailure{witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};}
  auto rpc=state_->Call(supervisor::witness_ipc_v1::Opcode::Commit,std::move(payload),deadline,cancel);if(!rpc.response)return rpc.failure;
  auto decoded=supervisor::witness_ipc_v1::DecodeReceipt(rpc.response->payload);auto* receipt=std::get_if<WitnessReceipt>(&decoded);
  const auto ph=witness_v1::PayloadHash(commit);const auto* payload_hash=std::get_if<witness_v1::Digest>(&ph);
  if(!receipt||!payload_hash||receipt->binding!=commit.request.binding||receipt->tenant_id!=commit.request.tenant_id||
     receipt->version!=commit.request.version||receipt->fingerprint!=*fingerprint||receipt->payload_hash!=*payload_hash||receipt->journal_index==0)
    return WitnessFailure{witness_v1::Error::InvalidRecord,rpc.sent?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted,WitnessFailureStage::DecodeResponse};
  return std::move(*receipt);
}

// Opcode5 success is a live continuity proof, distinct from QueryAck accounting.
WitnessResult<WitnessReceipt> LocalWitnessClient::ResolveTimedOutCommit(const WitnessPermit& permit,const witness_v1::StrictCommit& commit,
    platform::MonoNanos deadline,const std::atomic_bool& cancel)noexcept{
  if(!state_||permit.token==0||permit.request.binding!=state_->config.binding||!SameRequest(permit.request,commit.request))
    return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto fp=witness_v1::RequestFingerprint(commit.request);const auto* fingerprint=std::get_if<witness_v1::Digest>(&fp);
  if(!fingerprint||*fingerprint!=permit.fingerprint)return WitnessFailure{witness_v1::Error::FingerprintConflict,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto encoded=supervisor::witness_ipc_v1::EncodeStrictCommit(commit);auto* body=std::get_if<std::vector<std::uint8_t>>(&encoded);
  if(!body)return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  std::vector<std::uint8_t> payload;try{payload.reserve(8+body->size());for(int shift=56;shift>=0;shift-=8)payload.push_back(static_cast<std::uint8_t>(permit.token>>shift));payload.insert(payload.end(),body->begin(),body->end());}
  catch(...){return WitnessFailure{witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};}
  auto rpc=state_->Call(supervisor::witness_ipc_v1::Opcode::ResolveTimedOutCommit,std::move(payload),deadline,cancel);if(!rpc.response)return rpc.failure;
  auto decoded=supervisor::witness_ipc_v1::DecodeReceipt(rpc.response->payload);auto* receipt=std::get_if<WitnessReceipt>(&decoded);
  const auto ph=witness_v1::PayloadHash(commit);const auto* payload_hash=std::get_if<witness_v1::Digest>(&ph);
  if(!receipt||!payload_hash||receipt->binding!=commit.request.binding||receipt->tenant_id!=commit.request.tenant_id||
     receipt->version!=commit.request.version||receipt->fingerprint!=*fingerprint||receipt->payload_hash!=*payload_hash||receipt->journal_index==0)
    return WitnessFailure{witness_v1::Error::InvalidRecord,rpc.sent?v1::contract::Commitment::Possible:v1::contract::Commitment::NotCommitted,WitnessFailureStage::DecodeResponse};
  return std::move(*receipt);
}

WitnessResult<WitnessQuery> LocalWitnessClient::QueryAck(const witness_v1::StrictCommit& commit,
    platform::MonoNanos deadline,const std::atomic_bool& cancel)noexcept{
  if(!state_||commit.request.binding!=state_->config.binding)return WitnessFailure{witness_v1::Error::WrongEpochOrPolicy,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto payload=supervisor::witness_ipc_v1::EncodeStrictCommit(commit);auto* bytes=std::get_if<std::vector<std::uint8_t>>(&payload);
  if(!bytes)return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  auto rpc=state_->Call(supervisor::witness_ipc_v1::Opcode::QueryAck,std::move(*bytes),deadline,cancel);if(!rpc.response)return rpc.failure;
  auto decoded=supervisor::witness_ipc_v1::DecodeQuery(rpc.response->payload);auto* query=std::get_if<WitnessQuery>(&decoded);
  if(!query)return WitnessFailure{witness_v1::Error::InvalidRecord,v1::contract::Commitment::NotCommitted,WitnessFailureStage::DecodeResponse};
  if(query->state==WitnessQueryState::Durable){const auto fp=witness_v1::RequestFingerprint(commit.request);const auto* f=std::get_if<witness_v1::Digest>(&fp);const auto ph=witness_v1::PayloadHash(commit);const auto*p=std::get_if<witness_v1::Digest>(&ph);
    if(!query->receipt||!f||!p||query->receipt->binding!=commit.request.binding||query->receipt->tenant_id!=commit.request.tenant_id||
       query->receipt->version!=commit.request.version||query->receipt->fingerprint!=*f||query->receipt->payload_hash!=*p)
      return WitnessFailure{witness_v1::Error::InvalidRecord,v1::contract::Commitment::Possible,WitnessFailureStage::DecodeResponse};}
  return std::move(*query);
}

WitnessResult<std::monostate> LocalWitnessClient::Abort(const WitnessPermit& permit,platform::MonoNanos deadline,
    const std::atomic_bool& cancel)noexcept{
  if(!state_||permit.token==0||permit.request.binding!=state_->config.binding)
    return WitnessFailure{witness_v1::Error::InvalidRequest,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  const auto fp=witness_v1::RequestFingerprint(permit.request);const auto* fingerprint=std::get_if<witness_v1::Digest>(&fp);
  if(!fingerprint||*fingerprint!=permit.fingerprint)return WitnessFailure{witness_v1::Error::FingerprintConflict,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};
  std::vector<std::uint8_t> payload;try{payload.reserve(40);for(int shift=56;shift>=0;shift-=8)payload.push_back(static_cast<std::uint8_t>(permit.token>>shift));payload.insert(payload.end(),permit.fingerprint.begin(),permit.fingerprint.end());}
  catch(...){return WitnessFailure{witness_v1::Error::AllocationFailure,v1::contract::Commitment::NotCommitted,WitnessFailureStage::Preflight};}
  auto rpc=state_->Call(supervisor::witness_ipc_v1::Opcode::Abort,std::move(payload),deadline,cancel);if(!rpc.response)return rpc.failure;
  if(!rpc.response->payload.empty())return WitnessFailure{witness_v1::Error::InvalidRecord,v1::contract::Commitment::NotCommitted,WitnessFailureStage::DecodeResponse};
  return std::monostate{};
}

}  // namespace rateguard::authority

