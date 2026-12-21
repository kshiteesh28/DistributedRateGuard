#include "runtime/participant_readiness.h"
#include "authority/authority_engine.h"
#include "runtime/control_connect.h"
#include "runtime/diagnostic_code.h"
#include "runtime/forwarded_barrier.h"
#include "runtime/runtime_config.h"
#include "runtime/witness_delegation.h"
#include "runtime/service_runtime.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <stdexcept>
#include <iostream>
namespace rateguard::runtime {
  RuntimeParticipantReadiness::RuntimeParticipantReadiness(supervisor::RuntimeOwner& owner,platform::IClock& clock,platform::IRecordedProcessProbe& probe,std::vector<ControlEndpoint> endpoints):owner_(owner),clock_(clock),probe_(probe),endpoints_(std::move(endpoints)){
  }
  bool RuntimeParticipantReadiness::ObserveForwarded(const supervisor::EpochCandidate& candidate,
      const supervisor::Participant& participant,const nlohmann::json& status) noexcept{
    try{
      auto result=ObserveConfirmedForwarded(candidate,participant,status,clock_,forwarded_marker_epoch_);
      if(const auto* failure=std::get_if<ForwardedBarrierFailure>(&result)){
        std::cerr<<nlohmann::json{{"readiness_stage","ForwardedBarrier"},
            {"error_code",*failure==ForwardedBarrierFailure::ClockUnavailable?"clock_binding":"control_response"}}.dump()<<'\n';
        return false;
      }
      if(const auto* observed=std::get_if<ConfirmedForwardedObservation>(&result)){
        std::cout<<ForwardedObservationJson(*observed).dump()<<'\n'<<std::flush;
        return static_cast<bool>(std::cout);
      }
      return true;
    }catch(...){return false;}
  }
  nlohmann::json RuntimeParticipantReadiness::Call(const supervisor::Participant& p,const nlohmann::json& request,bool delegation){
#if !defined(__linux__)
    (void)p;
    (void)request;
    (void)delegation;
    throw std::runtime_error("linux_required");
#else
    const ControlEndpoint* endpoint=nullptr;
    for(const auto& e:endpoints_)if(e.role==p.role&&e.participant_id==p.participant_id){
      if(endpoint)throw std::runtime_error("duplicate_endpoint");
      endpoint=&e;
    }
    if(!endpoint||endpoint->socket_path.size()>=sizeof(sockaddr_un::sun_path))throw std::runtime_error("control_endpoint");
    int fd=ConnectControlSocket(endpoint->socket_path);
    if(fd<0)throw std::runtime_error("control_connect");
    struct Close{
      int fd;
      ~Close(){
        ::close(fd);
      }
    }
    close{
      fd
    }
    ;
    timeval timeout{
      3,0
    }
    ;
    ::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    ::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    struct ucred peer{
    }
    ;
    socklen_t size=sizeof(peer);
    if(::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size)!=0||peer.uid!=::geteuid()||static_cast<std::uint64_t>(peer.pid)!=p.process.pid)throw std::runtime_error("control_peer");
    NativeProcessController controller(probe_,clock_);
    if(!std::holds_alternative<supervisor::ProcessObservation>(controller.Inspect(p)))throw std::runtime_error("control_process");
    auto line=request.dump()+"\n";
    std::size_t off=0;
    while(off<line.size()){
      auto n=::send(fd,line.data()+off,line.size()-off,MSG_NOSIGNAL);
      if(n<=0)throw std::runtime_error("control_send");
      off+=static_cast<std::size_t>(n);
    }
    if(delegation&&(!candidate_||!SendWitnessDelegation(fd,owner_,*candidate_,p,clock_,probe_)))throw std::runtime_error("control_delegation");
    std::string reply;
    char ch{
    }
    ;
    while(reply.size()<4096){
      if(::recv(fd,&ch,1,0)!=1)throw std::runtime_error("control_receive");
      if(ch=='\n')break;
      reply+=ch;
    }
    if(ch!='\n')throw std::runtime_error("control_size");
    auto value=nlohmann::json::parse(reply,nullptr,false);
    if(value.is_object() && value.value("state",std::string{})=="REJECTED") {
      const auto code=value.contains("error_code")&&value["error_code"].is_string()
          ?DiagnosticCode(value["error_code"].get_ref<const std::string&>()):std::string_view("runtime_exception");
      nlohmann::json diagnostic{{"control_error",code},{"participant",p.participant_id}};
      for(const auto* key:{"native_reason","native_disposition"})
        if(value.contains(key)&&value[key].is_number_unsigned()&&value[key].get<std::uint64_t>()<=255)diagnostic[key]=value[key];
      std::cerr<<diagnostic.dump()<<'\n';
    }
    if(value.is_discarded()||!value.is_object()||value.value("state",std::string{
    }
    )=="REJECTED"||!std::holds_alternative<supervisor::ProcessObservation>(controller.Inspect(p)))throw std::runtime_error("control_response");
    return value;
#endif
  }
  bool RuntimeParticipantReadiness::Prepare(const supervisor::EpochCandidate& c,const std::string& directory) noexcept{
    try{
      if(supervisor::ValidateEpochCandidate(c)||directory.empty())return false;
      std::uint64_t budget=0;
      for(const auto& endpoint:endpoints_){
        auto config=LoadRuntimeConfig(endpoint.config_path);
        if(config.artifact_byte_limit>=(1ULL<<30)-budget)return false;
        budget+=config.artifact_byte_limit;
      }
      candidate_=c;
      for(auto role:{
        supervisor::ParticipantRole::Witness,supervisor::ParticipantRole::Authority,supervisor::ParticipantRole::Replica,supervisor::ParticipantRole::Adapter
      }
      )for(const auto& p:c.participants)if(p.role==role){
        if(role==supervisor::ParticipantRole::Witness)Call(p,{
          {
            "command","DELEGATE"
          }
        }
        ,true);
        auto result=Call(p,{
          {
            "command","PREPARE"
          }
        }
        );
        if(!result.value("healthy",false)){
          nlohmann::json failure{{"readiness_stage","Prepare"},{"role",static_cast<unsigned>(p.role)},{"healthy",false}};
          const auto flags=result.find("health_flags");
          if(flags!=result.end()&&flags->is_object())for(const auto* key:{"clock_healthy","wall_healthy","recorder_stopped","witness_healthy","engine_draining","workload_failed"}){
            const auto value=flags->find(key);
            if(value!=flags->end()&&value->is_boolean())failure["health_flags"][key]=*value;
          }
          std::cerr<<failure.dump()<<'\n';
          return false;
        }
      }
      return true;
    }
    catch(const std::exception& e){
      std::cerr<<nlohmann::json{{"readiness_stage","Prepare"},{"error_code",DiagnosticCode(e.what())}}.dump()<<'\n';
      return false;
    }
    catch(...){
      return false;
    }
  }
  bool RuntimeParticipantReadiness::Ready(const supervisor::EpochCandidate& c) noexcept{
    try{
      if(!candidate_||*candidate_!=c)return false;
      for(const auto& p:c.participants){
        auto result=Call(p,{
          {
            "command","READY"
          }
        }
        );
        if(!result.value("healthy",false)||result.value("epoch_id",std::string{
        }
        )!=Hex(c.epoch_id)||result.value("policy_digest",std::string{
        }
        )!=Hex(c.policy_digest)){
          nlohmann::json diagnostic{{"readiness_stage","Ready"},{"role",static_cast<unsigned>(p.role)},
                                    {"healthy",result.value("healthy",false)},
                                    {"finished",result.value("finished",false)}};
          for(const auto* key:{"generated","scheduled","delivered","missed"}){
            const auto found=result.find(key);
            if(found!=result.end()&&found->is_number_unsigned())diagnostic[key]=*found;
          }
          for(const auto* key:{"failure_code","failure_detail"}){
            const auto found=result.find(key);
            if(found!=result.end()&&found->is_string())
              diagnostic[key]=DiagnosticCode(found->get<std::string>()).data();
          }
          const auto progress=result.find("trace_progress");
          if(progress!=result.end()&&progress->is_object()){
            for(const auto* key:{"offered","invoked","completed_invocations","confirmed_forwarded","scheduled","delivered","missed","output_bytes"}){
              const auto found=progress->find(key);
              if(found!=progress->end()&&found->is_number_unsigned())diagnostic["trace_progress"][key]=*found;
            }
            for(const auto* key:{"summary_observed","summary_complete","output_failed","recorder_stopped"}){
              const auto found=progress->find(key);
              if(found!=progress->end()&&found->is_boolean())diagnostic["trace_progress"][key]=*found;
            }
          }
          const auto health=result.find("health_flags");
          if(health!=result.end()&&health->is_object()){
            for(const auto* key:{"clock_healthy","wall_healthy","recorder_stopped","witness_healthy","engine_draining","workload_failed","connection_attempted","connection_prepared"}){
              const auto found=health->find(key);
              if(found!=health->end()&&found->is_boolean())diagnostic["health_flags"][key]=*found;
            }
          }
          const auto witness_drain=result.find("witness_drain");
          if(witness_drain!=result.end()&&witness_drain->is_object()){
            for(const auto* key:{"stage","error"}){
              const auto found=witness_drain->find(key);
              if(found!=witness_drain->end()&&found->is_number_unsigned()&&found->get<std::uint64_t>()<=255)
                diagnostic["witness_drain"][key]=*found;
            }
          }
          const auto drain=result.find("authority_drain");
          if(drain!=result.end()&&drain->is_object()){
            const auto reason=drain->find("reason_code");
            if(reason!=drain->end()&&reason->is_number_unsigned()&&
                reason->get<std::uint64_t>()<=static_cast<unsigned>(authority::AuthorityDrainReason::TimeoutResolutionFailure)){
              const auto code=reason->get<unsigned>();
              diagnostic["authority_drain"]["reason_code"]=code;
              diagnostic["authority_drain"]["reason"]=authority::AuthorityDrainReasonName(
                  static_cast<authority::AuthorityDrainReason>(code));
            }
            const auto present=drain->find("witness_failure_present");
            if(present!=drain->end()&&present->is_boolean())
              diagnostic["authority_drain"]["witness_failure_present"]=*present;
            for(const auto* key:{"witness_error","witness_commitment","witness_stage","before_send_250us","response_250us","after_response_250us"}){
              const auto found=drain->find(key);
              if(found!=drain->end()&&found->is_number_unsigned()&&found->get<std::uint64_t>()<=255)
                diagnostic["authority_drain"][key]=*found;
            }
            const auto process_reason=drain->find("witness_process_failure_reason");
            if(process_reason!=drain->end()&&process_reason->is_number_unsigned()&&
               process_reason->get<std::uint64_t>()<=static_cast<unsigned>(platform::LinuxProcessReason::AllocationFailure))
              diagnostic["authority_drain"]["witness_process_failure_reason"]=*process_reason;
          }
          std::cerr<<diagnostic.dump()<<'\n';
          return false;
        }
        if(!ObserveForwarded(c,p,result))return false;
      }
      return true;
    }
    catch(const std::exception& e){
      std::cerr<<nlohmann::json{{"readiness_stage","Ready"},{"error_code",DiagnosticCode(e.what())}}.dump()<<'\n';
      return false;
    }
    catch(...){
      return false;
    }
  }
  bool RuntimeParticipantReadiness::EnableAdapters(const supervisor::EpochCandidate& c,const std::array<std::uint8_t,32>& digest) noexcept{
    try{
      if(!candidate_||*candidate_!=c)return false;
      for(auto role:{
        supervisor::ParticipantRole::Witness,supervisor::ParticipantRole::Authority,supervisor::ParticipantRole::Replica,supervisor::ParticipantRole::Adapter
      }
      )for(const auto& p:c.participants)if(p.role==role){
        auto result=Call(p,{
          {
            "command","ACTIVATE"
          }
          ,{
            "digest",Hex(digest)
          }
        }
        );
        if(result.value("state",std::string{
        }
        )!="ACTIVE"||!result.value("healthy",false)){
          std::cerr<<nlohmann::json{{"readiness_stage","EnableAdapters"},{"role",static_cast<unsigned>(p.role)},{"healthy",result.value("healthy",false)}}.dump()<<'\n';
          return false;
        }
      }
      return true;
    }
    catch(const std::exception& e){
      std::cerr<<nlohmann::json{{"readiness_stage","EnableAdapters"},{"error_code",DiagnosticCode(e.what())}}.dump()<<'\n';
      DisableAdapters();
      return false;
    }
    catch(...){
      DisableAdapters();
      return false;
    }
  }
  void RuntimeParticipantReadiness::DisableAdapters() noexcept{
    if(!candidate_)return;
    for(auto role:{
      supervisor::ParticipantRole::Adapter,supervisor::ParticipantRole::Replica,supervisor::ParticipantRole::Authority,supervisor::ParticipantRole::Witness
    }
    )for(const auto& p:candidate_->participants)if(p.role==role){
      try{
        Call(p,{
          {
            "command","DRAIN"
          }
        }
        );
      }
      catch(...){
      }
    }
  }
  bool RuntimeParticipantReadiness::RunAdapters() noexcept{
    try{
      if(!candidate_)return false;
      auto result=clock_.Now();
      auto* now=std::get_if<platform::MonoNanos>(&result);
      if(!now)return false;
      auto start=now->value+2000000000ULL;
      std::cout << nlohmann::json{{"status","workload_start"},{"epoch",Hex(candidate_->epoch_id)},{"start_ns",start}}.dump() << '\n' << std::flush;
      for(const auto& p:candidate_->participants)if(p.role==supervisor::ParticipantRole::Adapter)Call(p,{
        {
          "command","RUN"
        }
        ,{
          "start_ns",start
        }
      }
      );
      return true;
    }
    catch(...){
      return false;
    }
  }
  bool RuntimeParticipantReadiness::WorkloadFinished() noexcept{
    try{
      if(!candidate_)return false;
      for(const auto& p:candidate_->participants)if(p.role==supervisor::ParticipantRole::Adapter){
        auto result=Call(p,{
          {
            "command","READY"
          }
        }
        );
        if(!result.value("healthy",false))return false;
        if(!ObserveForwarded(*candidate_,p,result))return false;
        if(!result.value("finished",false))return false;
      }
      return true;
    }
    catch(...){
      return false;
    }
  }
}
