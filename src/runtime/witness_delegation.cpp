#include "runtime/witness_delegation.h"
#include "supervisor/epoch_artifact_layout.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <stdexcept>
namespace rateguard::runtime {
  namespace {
    bool Live(platform::IClock& clock,platform::IRecordedProcessProbe& probe,const platform::RecordedLinuxProcess& p) noexcept{
      try{
        auto n=clock.Now();
        auto* now=std::get_if<platform::MonoNanos>(&n);
        if(!now)return false;
        std::atomic_bool cancel{
          false
        }
        ;
        auto result=probe.Check(p,{
          now->value+20000000ULL
        }
        ,cancel);
        auto* o=std::get_if<platform::LinuxProcessObservation>(&result);
        return o&&o->disposition==platform::LinuxProcessDisposition::LiveIdentityMatched;
      }
      catch(...){
        return false;
      }
    }
  }
  std::unique_ptr<DelegatedWitnessOwner> DelegatedWitnessOwner::Receive(int socket,const RuntimeConfig& config,const supervisor::ManifestV1& manifest,platform::IClock& clock,platform::IRecordedProcessProbe& probe){
#if !defined(__linux__)
    (void)socket;
    (void)config;
    (void)manifest;
    (void)clock;
    (void)probe;
    throw std::runtime_error("delegation_linux");
#else
    struct ucred peer{
    }
    ;
    socklen_t peer_size=sizeof(peer);
    if(::getsockopt(socket,SOL_SOCKET,SO_PEERCRED,&peer,&peer_size)!=0||peer.uid!=config.supervisor_uid||static_cast<std::uint64_t>(peer.pid)!=config.supervisor_pid)throw std::runtime_error("delegation_peer");
    auto out=std::unique_ptr<DelegatedWitnessOwner>(new DelegatedWitnessOwner);
    out->clock_=&clock;
    out->probe_=&probe;
    out->owner_={
      config.supervisor_pid,config.supervisor_start_ticks,manifest.candidate.clock_identity
    }
    ;
    bool self=false;
    for(const auto& p:manifest.candidate.participants)if(p.role==supervisor::ParticipantRole::Witness&&p.participant_id==config.participant_id&&p.process.pid==static_cast<std::uint64_t>(::getpid())){
      out->self_={
        p.process.pid,p.process.pid_start_ticks,p.clock_identity
      }
      ;
      self=true;
    }
    if(!self||!Live(clock,probe,out->owner_)||!Live(clock,probe,out->self_))throw std::runtime_error("delegation_identity");
    std::array<char,256> body{
    }
    ;
    std::array<char,CMSG_SPACE(sizeof(int))> ancillary{
    }
    ;
    iovec io{
      body.data(),body.size()
    }
    ;
    msghdr msg{
    }
    ;
    msg.msg_iov=&io;
    msg.msg_iovlen=1;
    msg.msg_control=ancillary.data();
    msg.msg_controllen=ancillary.size();
    auto received=::recvmsg(socket,&msg,MSG_CMSG_CLOEXEC);
    bool invalid=received<=0||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC));
    int fd=-1;
    for(auto* c=CMSG_FIRSTHDR(&msg);
    c;
    c=CMSG_NXTHDR(&msg,c)){
      if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||c->cmsg_len!=CMSG_LEN(sizeof(int))||fd>=0){
        invalid=true;
        if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){
          auto count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);
          auto* f=reinterpret_cast<int*>(CMSG_DATA(c));
          for(std::size_t i=0;
          i<count;
          ++i)::close(f[i]);
        }
      }
      else std::memcpy(&fd,CMSG_DATA(c),sizeof(fd));
    }
    if(invalid||fd<0){
      if(fd>=0)::close(fd);
      throw std::runtime_error("delegation_fd");
    }
    out->fd_=fd;
    auto j=nlohmann::json::parse(std::string_view(body.data(),static_cast<std::size_t>(received)),nullptr,false);
    if(j.is_discarded()||!j.is_object()||j.size()!=3||j.value("schema_version",0)!=1||!j.contains("domain_id")||!j.contains("epoch_path"))throw std::runtime_error("delegation_binding");
    out->domain_=Unhex<16>(j.at("domain_id").get<std::string>());
    out->path_=j.at("epoch_path").get<std::string>();
    out->epoch_=manifest.candidate.epoch_id;
    out->digest_=manifest.candidate.policy_digest;
    struct stat st{
    }
    ;
    if(::fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)||(st.st_mode&0077)||st.st_uid!=::geteuid())throw std::runtime_error("delegation_directory");
    out->device_=st.st_dev;
    out->inode_=st.st_ino;
    if(!std::holds_alternative<std::monostate>(out->ValidateOwnership()))throw std::runtime_error("delegation_owner");
    return out;
#endif
  }
  DelegatedWitnessOwner::~DelegatedWitnessOwner(){
    if(fd_>=0)::close(fd_);
  }
  supervisor::RuntimeOwnerCheck DelegatedWitnessOwner::ValidateOwnership() const noexcept{
    struct stat fd{
    }
    ,path{
    }
    ;
    if(fd_<0||!clock_||!probe_||!Live(*clock_,*probe_,owner_)||!Live(*clock_,*probe_,self_)||::fstat(fd_,&fd)!=0||::lstat(path_.c_str(),&path)!=0||!S_ISDIR(path.st_mode)||static_cast<std::uint64_t>(fd.st_dev)!=device_||static_cast<std::uint64_t>(fd.st_ino)!=inode_||fd.st_dev!=path.st_dev||fd.st_ino!=path.st_ino)return supervisor::RuntimeOwnerError::OwnerProcessChanged;
    return std::monostate{
    }
    ;
  }
  supervisor::DuplicateFdResult DelegatedWitnessOwner::DuplicateEpochFd(const supervisor::EpochId& epoch,const supervisor::PolicyDigest& digest) const noexcept{
    if(!AllowsEpoch(epoch,digest))return supervisor::RuntimeOwnerError::InvalidEpochId;
    auto check=ValidateOwnership();
    if(auto* error=std::get_if<supervisor::RuntimeOwnerError>(&check))return *error;
    int fd=::fcntl(fd_,F_DUPFD_CLOEXEC,3);
    if(fd<0)return supervisor::RuntimeOwnerError::IoFailure;
    return fd;
  }
  std::string DelegatedWitnessOwner::EpochPath(const supervisor::EpochId& epoch) const{
    if(epoch!=epoch_)throw std::runtime_error("delegation_epoch");
    return path_;
  }
  bool DelegatedWitnessOwner::AllowsEpoch(const supervisor::EpochId& epoch,const supervisor::PolicyDigest& digest)const noexcept{
    return epoch==epoch_&&digest==digest_;
  }
  bool SendWitnessDelegation(int socket,const supervisor::RuntimeOwner& owner,const supervisor::EpochCandidate& candidate,const supervisor::Participant& witness,platform::IClock& clock,platform::IRecordedProcessProbe& probe) noexcept{
    try{
#if defined(__linux__)
      struct ucred peer{
      }
      ;
      socklen_t size=sizeof(peer);
      if(witness.role!=supervisor::ParticipantRole::Witness||::getsockopt(socket,SOL_SOCKET,SO_PEERCRED,&peer,&size)!=0||peer.uid!=::geteuid()||static_cast<std::uint64_t>(peer.pid)!=witness.process.pid||!Live(clock,probe,{
        witness.process.pid,witness.process.pid_start_ticks,witness.clock_identity
      }
      ))return false;
      auto duplicate=owner.DuplicateEpochFd(candidate.epoch_id,candidate.policy_digest);
      auto* fd=std::get_if<int>(&duplicate);
      if(!fd)return false;
      auto body=nlohmann::json{
        {
          "schema_version",1
        }
        ,{
          "domain_id",Hex(owner.domain_id())
        }
        ,{
          "epoch_path",owner.EpochPath(candidate.epoch_id)
        }
      }
      .dump();
      if(body.size()>256){
        ::close(*fd);
        return false;
      }
      std::array<char,CMSG_SPACE(sizeof(int))> ancillary{
      }
      ;
      iovec io{
        body.data(),body.size()
      }
      ;
      msghdr msg{
      }
      ;
      msg.msg_iov=&io;
      msg.msg_iovlen=1;
      msg.msg_control=ancillary.data();
      msg.msg_controllen=ancillary.size();
      auto* c=CMSG_FIRSTHDR(&msg);
      c->cmsg_level=SOL_SOCKET;
      c->cmsg_type=SCM_RIGHTS;
      c->cmsg_len=CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(c),fd,sizeof(int));
      auto sent=::sendmsg(socket,&msg,MSG_NOSIGNAL);
      ::close(*fd);
      return sent==static_cast<ssize_t>(body.size());
#else
      (void)socket;
      (void)owner;
      (void)candidate;
      (void)witness;
      (void)clock;
      (void)probe;
      return false;
#endif
    }
    catch(...){
      return false;
    }
  }
}
