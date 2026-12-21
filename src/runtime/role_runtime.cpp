#include "runtime/service_runtime.h"
#include "runtime/diagnostic_code.h"
#include "runtime/forwarded_barrier.h"
#include "runtime/history_export.h"
#include "runtime/witness_delegation.h"
#include "runtime/bounded_output.h"
#include "tools/runtime_trace_runner.h"
#include <fstream>
#include <iostream>
#include <mutex>
#include "authority/authority_service.h"
#include "authority/local_witness_client.h"
#include "admission/admission_service.h"
#include "admission/grpc_authority_client.h"
#include "adapter/sample_adapter.h"
#include "backend/protected_backend.h"
#include "platform/clock_linux.h"
#include "platform/deadline_bridge.h"
#include "policy/policy_loader.h"
#include "rpc/strict_rpc_common.h"
#include "rateguard/security/tls_certificate_verifier.h"
#include <grpcpp/server_builder.h>
#include <grpcpp/security/tls_certificate_provider.h>
#include <grpcpp/security/tls_credentials_options.h>
#include <grpcpp/security/server_credentials.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>
#include <array>
#include <atomic>
#include <thread>
#include <stdexcept>
namespace rateguard::runtime {
  namespace {
    template<class T,class V> T Take(V&& v,const char* label){
      auto* p=std::get_if<T>(&v);
      if(!p){
        // Call sites provide fixed diagnostic labels, never parser/key text.
        std::cerr << nlohmann::json{{"runtime_error",label}}.dump() << '\n';
        throw std::runtime_error(label);
      }
      return std::move(*p);
    }
    platform::MonoNanos Now(platform::IClock& clock){
      return Take<platform::MonoNanos>(clock.Now(),"clock_failed");
    }
    enum class TraceFailure : std::uint8_t {
      None, OutputSetup, RecorderStopped, MissingMeasurement, Cancelled,
      OutputFailed, OfferCapacity, OfferPublish, TraceIncomplete, OutputFinish, ConfirmedForwardedCapacity,
      Unexpected,
    };
    const char* TraceFailureName(TraceFailure code) noexcept {
      switch(code){
        case TraceFailure::None:return "none";
        case TraceFailure::OutputSetup:return "output_setup";
        case TraceFailure::RecorderStopped:return "recorder_stopped";
        case TraceFailure::MissingMeasurement:return "admission_measurement_missing";
        case TraceFailure::Cancelled:return "offer_cancelled";
        case TraceFailure::OutputFailed:return "observation_output_failed";
        case TraceFailure::OfferCapacity:return "offered_capacity";
        case TraceFailure::OfferPublish:return "offered_publish";
        case TraceFailure::TraceIncomplete:return "trace_incomplete";
        case TraceFailure::OutputFinish:return "output_finish";
        case TraceFailure::ConfirmedForwardedCapacity:return "confirmed_forwarded_capacity";
        default:return "unexpected_workload_failure";
      }
    }
    const char* FinalOutcomeName(adapter::AdapterOutcome outcome) noexcept {
      switch(outcome){
        case adapter::AdapterOutcome::Forwarded:return "FORWARDED";
        case adapter::AdapterOutcome::Limited:return "LIMITED";
        case adapter::AdapterOutcome::Overloaded:return "OVERLOADED";
        case adapter::AdapterOutcome::Invalid:return "INVALID";
        case adapter::AdapterOutcome::Unauthenticated:return "UNAUTHENTICATED";
        case adapter::AdapterOutcome::Forbidden:return "FORBIDDEN";
        case adapter::AdapterOutcome::DeadlineExceeded:return "DEADLINE_EXCEEDED";
        case adapter::AdapterOutcome::Cancelled:return "CANCELLED";
        case adapter::AdapterOutcome::BackendFailure:return "BACKEND_FAILURE";
        case adapter::AdapterOutcome::IncompleteHistory:return "INCOMPLETE_HISTORY";
        default:return "UNAVAILABLE";
      }
    }
    supervisor::ParticipantRole Role(const std::string& role){
      if(role=="authority")return supervisor::ParticipantRole::Authority;
      if(role=="replica")return supervisor::ParticipantRole::Replica;
      if(role=="witness")return supervisor::ParticipantRole::Witness;
      return supervisor::ParticipantRole::Adapter;
    }
    supervisor::witness_v1::JournalHeader JournalHeader(const std::string& path){
      int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
      if(fd<0)throw std::runtime_error("journal_open");
      struct stat st{
      }
      ;
      std::array<std::uint8_t,supervisor::witness_v1::kFileHeaderBytes> bytes{
      }
      ;
      bool ok=::fstat(fd,&st)==0&&S_ISREG(st.st_mode);
      std::size_t pos=0;
      while(ok&&pos<bytes.size()){
        auto n=::read(fd,bytes.data()+pos,bytes.size()-pos);
        if(n<=0)ok=false;
        else pos+=static_cast<std::size_t>(n);
      }
      ::close(fd);
      if(!ok)throw std::runtime_error("journal_header_read");
      return Take<supervisor::witness_v1::JournalHeader>(supervisor::witness_v1::DecodeHeader(bytes),"journal_header_invalid");
    }
    void VerifyServerKey(const std::string& certificate,const std::string& key,const security::RegisteredCertificate& local){
      BIO* cb=BIO_new_mem_buf(certificate.data(),static_cast<int>(certificate.size()));
      BIO* kb=BIO_new_mem_buf(key.data(),static_cast<int>(key.size()));
      if(!cb||!kb){
        BIO_free(cb);
        BIO_free(kb);
        throw std::runtime_error("server_credentials");
      }
      X509* c=PEM_read_bio_X509(cb,nullptr,nullptr,nullptr);
      EVP_PKEY* k=PEM_read_bio_PrivateKey(kb,nullptr,[](char*,int,int,void*){
        return 0;
      }
      ,nullptr);
      std::array<unsigned char,32> digest{
      }
      ;
      unsigned size=0;
      bool valid=c&&k&&X509_check_private_key(c,k)==1&&X509_digest(c,EVP_sha256(),digest.data(),&size)==1&&size==digest.size()&&digest==local.peer.leaf_der_sha256;
      X509_free(c);
      EVP_PKEY_free(k);
      BIO_free(cb);
      BIO_free(kb);
      if(!valid)throw std::runtime_error("server_credentials_binding");
    }
    class ControlProcessError final : public std::runtime_error {
      public:
      ControlProcessError(unsigned reason,unsigned disposition)
          :std::runtime_error("control_process_not_live"),reason(reason),disposition(disposition){}
      unsigned reason,disposition;
    };
    class RoleRuntime {
      public:
      explicit RoleRuntime(const RuntimeConfig& config):c(config){
      }
      ~RoleRuntime(){
        cancel.store(true);
        if(work.joinable())work.join();
        if(server)server->Shutdown();
      }
      bool Authenticate(int fd){
#if defined(__linux__)
        struct ucred credentials{
        }
        ;
        socklen_t size=sizeof(credentials);
        if(::getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credentials,&size)!=0||size!=sizeof(credentials))throw std::runtime_error("control_peer_credentials");
        if(credentials.uid!=c.supervisor_uid)throw std::runtime_error("control_peer_uid");
        if(static_cast<std::uint64_t>(credentials.pid)!=c.supervisor_pid)throw std::runtime_error("control_peer_pid");
        if(!clock){
          auto m=ReadManifest(c.manifest_file);
          clock=Take<std::unique_ptr<platform::LinuxMonotonicClock>>(platform::CreateLinuxClock(m.candidate.clock_identity),"clock_binding");
          probe=Take<std::unique_ptr<platform::IRecordedProcessProbe>>(platform::CreateLinuxRecordedProcessProbe({
            c.observer_pidns,"/proc"
          }
          ,*clock),"probe_binding");
        }
        auto now=Now(*clock);
        std::atomic_bool no{
          false
        }
        ;
        auto proof=probe->Check({
          c.supervisor_pid,c.supervisor_start_ticks,Take<platform::ClockIdentity>(clock->Provenance(),"clock_identity")
        }
        ,{
          now.value+20000000ULL
        }
        ,no);
        auto* p=std::get_if<platform::LinuxProcessObservation>(&proof);
        if(p&&p->disposition==platform::LinuxProcessDisposition::LiveIdentityMatched)return true;
        const auto* failure=std::get_if<platform::LinuxProcessProbeFailure>(&proof);
        throw ControlProcessError(static_cast<unsigned>(p?p->reason:failure?failure->reason:platform::LinuxProcessReason::ProcUnavailable),
            static_cast<unsigned>(p?p->disposition:platform::LinuxProcessDisposition::Unknown));
#else
        (void)fd;
        return false;
#endif
      }
      nlohmann::json Command(const nlohmann::json& command){
        if(!command.is_object()||!command.contains("command")||!command["command"].is_string())throw std::runtime_error("control_request");
        auto name=command.at("command").get<std::string>();
        if(name=="PREPARE"){
          if(command.size()!=1||prepared)throw std::runtime_error("prepare_phase");
          Prepare();
          return Status();
        }
        if(name=="READY"){
          if(command.size()!=1||!prepared)throw std::runtime_error("ready_phase");
          return Status();
        }
        if(name=="ACTIVATE"){
          if(command.size()!=2||!command.contains("digest")||!prepared||activated)throw std::runtime_error("activate_phase");
          auto manifest=ReadManifest(c.manifest_file);
          auto digest=Take<std::array<std::uint8_t,32>>(supervisor::ManifestDigestV1(manifest),"manifest_digest");
          if(manifest.phase!=supervisor::ManifestPhase::Active||manifest.candidate!=gate->candidate()||Hex(digest)!=command.at("digest").get<std::string>())throw std::runtime_error("activation_binding");
          if(!std::holds_alternative<std::monostate>(gate->Activate()))throw std::runtime_error("activation_process_proof");
          activated=true;
          return Status();
        }
        if(name=="RUN"){
          if(command.size()!=2||!command.contains("start_ns")||!command.at("start_ns").is_number_unsigned()||!sample||!activated||work.joinable()||trace.empty())throw std::runtime_error("run_phase");
          trace_start=command.at("start_ns").get<std::uint64_t>();
          auto now=Now(*clock);
          if(trace_start<=now.value||trace_start-now.value>10000000000ULL)throw std::runtime_error("run_start");
          work=std::thread([this]{
            WorkTrace();
          }
          );
          return {
            {
              "state","RUNNING"
            }
          }
          ;
        }
        if(name=="DRAIN"){
          if(command.size()!=1||!prepared)throw std::runtime_error("drain_phase");
          Drain();
          return Status();
        }
        if(name=="STOP"){
          if(command.size()!=1||!sealed)throw std::runtime_error("stop_phase");
          stopped=true;
          return {
            {
              "state","STOPPED"
            }
          }
          ;
        }
        throw std::runtime_error("control_command");
      }
      void Delegate(int fd){
        if(c.role!="witness"||delegated||prepared)throw std::runtime_error("delegation_phase");
        delegated=DelegatedWitnessOwner::Receive(fd,c,ReadManifest(c.manifest_file),*clock,*probe);
      }
      bool stop() const noexcept{
        return stopped;
      }
      private:
      std::unique_ptr<DelegatedWitnessOwner> delegated;
      std::unique_ptr<SupervisorWitness> witness_runtime;
      RuntimeConfig c;
      bool prepared=false,activated=false,sealed=false,stopped=false;
      std::unique_ptr<platform::LinuxMonotonicClock> clock;
      std::unique_ptr<platform::IRecordedProcessProbe> probe;
      std::unique_ptr<NativeProcessController> controller;
      std::shared_ptr<supervisor::EpochGate> gate;
      std::unique_ptr<security::TrustedWallClock> wall;
      std::shared_ptr<const policy::PolicySnapshot> policy;
      std::shared_ptr<const security::CertificateRegistry> registry;
      std::optional<events::EventRecorder> recorder;
      std::optional<events::EventRecorder::ProducerHandle> offered;
      std::unique_ptr<authority::LocalWitnessClient> witness;
      std::unique_ptr<authority::AuthorityEngine> engine;
      std::unique_ptr<authority::AuthorityService> authority_service;
      std::optional<admission::GrpcAuthorityClient> authority_client;
      std::unique_ptr<admission::AdmissionService> admission_service;
      std::unique_ptr<adapter::SampleAdapter> sample;
      std::optional<adapter::SyntheticRequestContextResolver> resolver;
      std::unique_ptr<backend::CountingBackend> backend;
      std::unique_ptr<grpc::Server> server;
      std::atomic_bool cancel{
        false
      }
      ,failed{
        false
      }
      ,finished{
        false
      }
      ;
      std::atomic<std::uint64_t> generated{
        0
      }
      ;
      ConfirmedForwardedCounter confirmed_forwarded;
      std::atomic<TraceFailure> trace_failure{TraceFailure::None};
      std::atomic<const char*> trace_exception{"none"};
      std::atomic<std::uint64_t> trace_offered{0},trace_invoked{0},trace_scheduled{0},
          trace_delivered{0},trace_missed{0},trace_output_bytes{0};
      std::atomic_bool trace_summary_complete{false},trace_summary_observed{false},trace_output_failed{false};
      void TraceFailed(TraceFailure code) noexcept {
        auto expected=TraceFailure::None;
        (void)trace_failure.compare_exchange_strong(expected,code);
      }
      std::thread work;
      std::vector<evaluation::TraceRow> trace;
      std::vector<adapter::PreparedAdapterAttempt> attempts;
      std::map<std::uint64_t,std::size_t> trace_index;
      std::uint64_t trace_start{
      }
      ,observation_bytes{
      }
      ;
      supervisor::OperationId drain_operation{
      }
      ;
      events::EventRecorder::ProducerHandle Producer(events::ProducerOwner owner,std::uint32_t index){
        return Take<events::EventRecorder::ProducerHandle>(recorder->AttachProducer(owner,index),"producer_attach");
      }
      void Prepare(){
        auto manifest=ReadManifest(c.manifest_file);
        if(manifest.phase!=supervisor::ManifestPhase::Prepared)throw std::runtime_error("prepare_manifest_phase");
        const supervisor::Participant* self=nullptr;
        const supervisor::Participant* witness_peer=nullptr;
        for(const auto& p:manifest.candidate.participants){
          if(p.role==Role(c.role)&&p.participant_id==c.participant_id)self=&p;
          if(p.role==supervisor::ParticipantRole::Witness)witness_peer=&p;
        }
        if(!self||!witness_peer||self->process.pid!=static_cast<std::uint64_t>(::getpid()))throw std::runtime_error("self_manifest_binding");
        controller=std::make_unique<NativeProcessController>(*probe,*clock);
        if(!std::holds_alternative<supervisor::ProcessObservation>(controller->Inspect(*self)))throw std::runtime_error("self_process_binding");
        policy=Take<std::shared_ptr<const policy::PolicySnapshot>>(policy::PolicyLoader::Load(ReadBoundedFile(c.policy_file,policy::PolicyLoader::kMaxJsonBytes)),"policy_load");
        if(policy->mode()!=policy::Mode::Strict||policy->epoch_id()!=manifest.candidate.epoch_id||policy->authority_incarnation()!=manifest.candidate.authority_incarnation)throw std::runtime_error("policy_binding");
        if(c.role=="witness"){
          if(!delegated)throw std::runtime_error("witness_delegation_required");
          const supervisor::Participant* authority_peer=nullptr;
          for(const auto& p:manifest.candidate.participants)if(p.role==supervisor::ParticipantRole::Authority)authority_peer=&p;
          if(!authority_peer)throw std::runtime_error("authority_identity");
          witness_runtime=SupervisorWitness::Create(*delegated,policy,*clock,*probe,{
            c.supervisor_uid,{
              authority_peer->process.pid,authority_peer->process.pid_start_ticks,authority_peer->clock_identity
            }
          }
          ,c.max_journal_bytes);
          gate=Take<std::shared_ptr<supervisor::EpochGate>>(supervisor::EpochGate::Create(manifest.candidate,*controller),"gate_create");
          drain_operation=manifest.transition_operation_id;
          prepared=true;
          return;
        }
        wall=Take<std::unique_ptr<security::TrustedWallClock>>(security::TrustedWallClock::Create(std::make_unique<security::NativeTrustedWallClockPlatform>()),"wall_clock_untrusted");
        auto root=ReadBoundedFile(c.root_certificate_file,65536);
        auto cert=ReadBoundedFile(c.local_certificate_file,65536);
        auto key=ReadBoundedFile(c.private_key_file,65536,true);
        std::vector<std::string> leaves;
        std::vector<std::string_view> views;
        std::size_t total=0;
        for(const auto& path:c.leaf_certificate_files){
          leaves.push_back(ReadBoundedFile(path,65536));
          total+=leaves.back().size();
          if(total>64*1024*1024)throw std::runtime_error("certificate_aggregate");
        }
        for(const auto& leaf:leaves)views.push_back(leaf);
        registry=Take<std::shared_ptr<const security::CertificateRegistry>>(security::CertificateRegistryLoader::Load(policy,root,views,*wall),"certificate_registry");
        if(registry->policy_digest()!=manifest.candidate.policy_digest)throw std::runtime_error("policy_digest_binding");
        auto* local=registry->Find(c.local_uri);
        auto* principal=policy->FindPrincipal(c.local_uri);
        if(!local||!principal||static_cast<unsigned>(principal->role)!=(c.role=="authority"?3U:c.role=="replica"?2U:1U))throw std::runtime_error("local_principal_binding");
        VerifyServerKey(cert,key,*local);
        if(c.role=="replica"&&(self->slot_id!=c.replica_slot||self->incarnation!=c.replica_incarnation||!principal->slot_id||*principal->slot_id!=c.replica_slot))throw std::runtime_error("replica_binding");
        if(c.role=="adapter"){
          const supervisor::Participant* expected=nullptr;
          for(const auto& p:manifest.candidate.participants)if(p.role==supervisor::ParticipantRole::Replica&&p.slot_id==c.replica_slot)expected=&p;
          if(!expected||expected->incarnation!=c.replica_incarnation)throw std::runtime_error("adapter_replica_binding");
        }
        gate=Take<std::shared_ptr<supervisor::EpochGate>>(supervisor::EpochGate::Create(manifest.candidate,*controller),"gate_create");
        drain_operation=manifest.transition_operation_id;
        std::uint32_t index=c.role=="replica"?c.replica_slot:0;
        if(c.role=="adapter"){
          index=0;
          for(const auto& p:manifest.candidate.participants)if(p.role==supervisor::ParticipantRole::Adapter&&p.participant_id<c.participant_id)++index;
        }
        events::RunPlan plan;
        plan.budget_bytes=c.artifact_byte_limit;
        plan.epoch_id=manifest.candidate.epoch_id;
        plan.policy_digest=manifest.candidate.policy_digest;
        auto owner=c.role=="authority"?events::ProducerOwner::Authority:c.role=="replica"?events::ProducerOwner::Replica:events::ProducerOwner::Adapter;
        plan.producers.push_back({
          owner,index,c.event_capacity*(c.role=="adapter"?2:1)
        }
        );
        if(c.role=="adapter"){
          plan.producers.push_back({
            events::ProducerOwner::WorkloadGenerator,index,c.event_capacity
          }
          );
          plan.producers.push_back({
            events::ProducerOwner::Backend,index,c.event_capacity
          }
          );
        }
        recorder.emplace(Take<events::EventRecorder>(events::EventRecorder::Create(plan),"event_plan"));
        security::PinnedPeerClientConfig client;
        client.target=c.upstream_address;
        client.local_uri=c.local_uri;
        client.expected_server_uri=c.upstream_uri;
        client.root_certificate_pem=root;
        client.local_certificate_pem=cert;
        client.local_private_key_pem=key;
        if(c.role=="authority"){
          auto header=JournalHeader(c.journal_file);
          if(header.binding.epoch_id!=manifest.candidate.epoch_id||header.binding.policy_digest!=manifest.candidate.policy_digest)throw std::runtime_error("journal_binding");
          authority::LocalWitnessClientConfig wc;
          wc.socket_path=c.upstream_address;
          wc.binding=header.binding;
          wc.expected_server={
            c.supervisor_uid,{
              witness_peer->process.pid,witness_peer->process.pid_start_ticks,witness_peer->clock_identity
            }
          }
          ;
          witness=Take<std::unique_ptr<authority::LocalWitnessClient>>(authority::LocalWitnessClient::Create(std::move(wc),*clock,*probe),"witness_client");
          engine=Take<std::unique_ptr<authority::AuthorityEngine>>(authority::AuthorityEngine::Create(policy,header,manifest.candidate.clock_identity,*clock,*witness,*gate,drain_operation,Producer(owner,index)),"authority_engine");
          authority_service=Take<std::unique_ptr<authority::AuthorityService>>(authority::AuthorityService::Create(registry,*wall,*clock,*engine),"authority_service");
        }
        else if(c.role=="replica"){
          client.purpose=security::ClientCallPurpose::ReplicaToAuthority;
          authority_client.emplace(Take<admission::GrpcAuthorityClient>(admission::GrpcAuthorityClient::Create(std::move(client),registry,*wall,*clock,c.replica_slot,c.replica_incarnation),"authority_client"));
          admission_service=Take<std::unique_ptr<admission::AdmissionService>>(admission::AdmissionService::Create(registry,*wall,*authority_client,*clock,*gate,Producer(owner,index)),"admission_service");
        }
        else{
          client.purpose=security::ClientCallPurpose::AdapterToReplicaAdmission;
          adapter::SampleAdapterConfig ac{
            std::move(client),c.participant_id,c.replica_slot,c.replica_incarnation
          }
          ;
          sample=Take<std::unique_ptr<adapter::SampleAdapter>>(adapter::SampleAdapter::Create(std::move(ac),registry,*wall,*clock,*gate,Producer(owner,index)),"sample_adapter");
          resolver.emplace(Take<adapter::SyntheticRequestContextResolver>(adapter::SyntheticRequestContextResolver::Create(registry,c.local_uri,c.routes),"trusted_context"));
          offered.emplace(Producer(events::ProducerOwner::WorkloadGenerator,index));
          backend=std::make_unique<backend::CountingBackend>(*clock,Producer(events::ProducerOwner::Backend,index));
          LoadTrace();
        }
        if(c.role!="adapter"){
          std::vector<grpc::experimental::IdentityKeyCertPair> pairs{
            {
              key,cert
            }
          }
          ;
          auto provider=std::make_shared<grpc::experimental::StaticDataCertificateProvider>(root,pairs);
          grpc::experimental::TlsServerCredentialsOptions options(provider);
          options.watch_root_certs();
          options.watch_identity_key_cert_pairs();
          options.set_cert_request_type(GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
          options.set_certificate_verifier(grpc::experimental::ExternalCertificateVerifier::Create<security::PinnedPeerVerifier>(registry->peer_pins()));
          grpc::ServerBuilder builder;
          rpc::ConfigureStrictRpcServerLimits(builder);
          builder.AddListeningPort(c.listen_address,grpc::experimental::TlsServerCredentials(options));
          if(authority_service)builder.RegisterService(authority_service.get());
          else builder.RegisterService(admission_service.get());
          server=builder.BuildAndStart();
          if(!server)throw std::runtime_error("rpc_listen");
        }
        prepared=true;
      }
      nlohmann::json Status(){
        const bool clock_healthy=clock&&clock->Healthy();
        const bool wall_healthy=!wall||wall->Healthy();
        const bool recorder_stopped=recorder&&recorder->stopped();
        const bool witness_healthy=!witness_runtime||witness_runtime->healthy();
        const bool engine_draining=engine&&engine->draining();
        const bool workload_failed=failed.load();
        bool connection_attempted=false,connection_prepared=false;
        bool healthy=prepared&&!workload_failed&&clock_healthy&&wall_healthy&&!recorder_stopped&&witness_healthy&&!engine_draining;
        if(healthy&&!sealed){
          auto deadline=std::chrono::system_clock::now()+std::chrono::seconds(2);
          if(authority_client){
            connection_attempted=true;
            healthy=std::holds_alternative<security::ClientCallGuardPassed>(authority_client->PrepareConnection(deadline));
            connection_prepared=healthy;
          }
          if(sample){
            connection_attempted=true;
            healthy=std::holds_alternative<security::ClientCallGuardPassed>(sample->PrepareConnection(deadline));
            connection_prepared=healthy;
          }
        }
        nlohmann::json authority_drain = nullptr;
        if(engine){
          const auto drain=engine->drain_status();
          authority_drain={{"reason",authority::AuthorityDrainReasonName(drain.reason)},
              {"reason_code",static_cast<unsigned>(drain.reason)},
              {"witness_failure_present",drain.witness_failure.has_value()}};
          if(drain.witness_failure){
            authority_drain["witness_error"]=static_cast<unsigned>(drain.witness_failure->code);
            authority_drain["witness_commitment"]=static_cast<unsigned>(drain.witness_failure->commitment);
            authority_drain["witness_stage"]=static_cast<unsigned>(drain.witness_failure->stage);
            authority_drain["before_send_250us"]=static_cast<unsigned>(drain.witness_failure->before_send_250us);
            authority_drain["response_250us"]=static_cast<unsigned>(drain.witness_failure->response_250us);
            authority_drain["after_response_250us"]=static_cast<unsigned>(drain.witness_failure->after_response_250us);
            if(drain.witness_failure->process_failure_reason)
              authority_drain["witness_process_failure_reason"]=
                  static_cast<unsigned>(*drain.witness_failure->process_failure_reason);
          }
        }
        nlohmann::json witness_drain = nullptr;
        if(witness_runtime){
          if(const auto diagnostic=witness_runtime->journal_drain_diagnostic())
            witness_drain={{"stage",static_cast<unsigned>(diagnostic->stage)},
                           {"error",static_cast<unsigned>(diagnostic->error)}};
        }
        auto manifest=ReadManifest(c.manifest_file);
        return {
          {
            "state",sealed?"DRAINED":activated?"ACTIVE":"READY"
          }
          ,{
            "healthy",healthy
          }
          ,{
            "participant_id",c.participant_id
          }
          ,{
            "role",c.role
          }
          ,{
            "epoch_id",Hex(gate->candidate().epoch_id)
          }
          ,{
            "policy_digest",Hex(gate->candidate().policy_digest)
          }
          ,{
            "manifest_digest",Hex(Take<std::array<std::uint8_t,32>>(supervisor::ManifestDigestV1(manifest),"manifest_digest"))
          }
          ,{
            "generated",generated.load()
          }
          ,{
            "finished",finished.load()
          }
          ,{"authority_drain",std::move(authority_drain)}
          ,{"witness_drain",std::move(witness_drain)}
          ,{"failure_code",TraceFailureName(trace_failure.load())}
          ,{"failure_detail",trace_exception.load()}
          ,{"health_flags",{{"clock_healthy",clock_healthy},{"wall_healthy",wall_healthy},
              {"recorder_stopped",recorder_stopped},{"witness_healthy",witness_healthy},
              {"engine_draining",engine_draining},{"workload_failed",workload_failed},
              {"connection_attempted",connection_attempted},{"connection_prepared",connection_prepared}}}
          ,{"trace_progress",{{"offered",trace_offered.load()},{"invoked",trace_invoked.load()},
              {"confirmed_forwarded",confirmed_forwarded.value()},
              {"completed_invocations",generated.load()},{"scheduled",trace_scheduled.load()},
              {"delivered",trace_delivered.load()},{"missed",trace_missed.load()},
              {"summary_observed",trace_summary_observed.load()},
              {"summary_complete",trace_summary_complete.load()},{"output_failed",trace_output_failed.load()},
              {"output_bytes",trace_output_bytes.load()},{"recorder_stopped",recorder&&recorder->stopped()}}}
        }
        ;
      }
      void LoadTrace(){
        auto text=ReadBoundedFile(c.workload_trace_file,256*1024*1024);
        std::map<std::pair<std::string,std::string>,std::string> routes;
        for(const auto& route:c.routes)if(!routes.emplace(std::make_pair(route.tenant_id,route.operation_id),route.opaque_context).second)throw std::runtime_error("trace_ambiguous_route");
        std::size_t policy_index=0;
        bool found=false;
        for(const auto& slot:policy->replica_slots()){
          if(slot.slot_id==c.replica_slot){
            found=true;
            break;
          }
          ++policy_index;
        }
        if(!found)throw std::runtime_error("trace_slot");
        std::size_t begin=0;
        std::uint64_t ordinal=0,previous=0;
        while(begin<text.size()){
          auto end=text.find('\n',begin);
          if(end==std::string::npos||end-begin>4096)throw std::runtime_error("trace_line");
          auto j=nlohmann::json::parse(std::string_view(text.data()+begin,end-begin),nullptr,false);
          if(j.is_discarded()||!j.is_object()||j.size()!=8)throw std::runtime_error("trace_schema");
          evaluation::TraceRow row;
          for(auto key:{
            "ordinal","arrival_ns","cost_units","replica_index","deadline_duration_ns"
          }
          )if(!j.at(key).is_number_unsigned())throw std::runtime_error("trace_number");
          row.ordinal=j.at("ordinal").get<std::uint64_t>();
          row.arrival_ns=j.at("arrival_ns").get<std::uint64_t>();
          row.cost_units=j.at("cost_units").get<std::uint64_t>();
          row.replica_index=j.at("replica_index").get<std::uint64_t>();
          row.deadline_duration_ns=j.at("deadline_duration_ns").get<std::uint64_t>();
          row.tenant_id=j.at("tenant_id").get<std::string>();
          row.operation_id=j.at("operation_id").get<std::string>();
          row.measured=j.at("measured").get<bool>();
          if(row.ordinal!=ordinal++||row.arrival_ns<previous||row.arrival_ns>=90000000000ULL||row.deadline_duration_ns!=50000000ULL||row.replica_index>=policy->replica_slots().size()||ordinal>1000000)throw std::runtime_error("trace_order");
          previous=row.arrival_ns;
          if(row.replica_index==policy_index){
            auto route=routes.find({
              row.tenant_id,row.operation_id
            }
            );
            if(route==routes.end())throw std::runtime_error("trace_route");
            auto context=Take<adapter::TrustedRequestContext>(resolver->Resolve(route->second),"trace_context");
            if(context.cost_units()!=row.cost_units||trace.size()>=c.event_capacity)throw std::runtime_error("trace_cost_or_capacity");
            auto token=Take<adapter::PreparedAdapterAttempt>(sample->BeginAttempt(context),"trace_attempt");
            trace_index.emplace(row.ordinal,trace.size());
            trace.push_back(std::move(row));
            attempts.push_back(std::move(token));
          }
          begin=end+1;
        }
        if(trace.empty())throw std::runtime_error("trace_empty_partition");
      }
      void WorkTrace() noexcept{
        TraceFailure phase=TraceFailure::OutputSetup;
        trace_scheduled.store(trace.size());
        try{
          BoundedOutput output(c.observation_file,c.artifact_byte_limit);
          std::ostream observations(&output);
          auto invoke=[this](const evaluation::TraceRow& row){
            trace_invoked.fetch_add(1);
            const auto index=trace_index.at(row.ordinal);
            const auto deadline=trace_start+row.arrival_ns+row.deadline_duration_ns;
            auto mapped_deadline=platform::deadline_bridge::ToWall(platform::MonoNanos{deadline},
                platform::deadline_bridge::WallTime::max(),std::numeric_limits<std::uint64_t>::max(),
                []{return std::chrono::system_clock::now();},
                [&]() -> std::optional<platform::MonoNanos>{return Now(*clock);});
            auto system_deadline=platform::deadline_bridge::WallTime::min();
            if(const auto* converted=std::get_if<platform::deadline_bridge::WallTime>(&mapped_deadline))
              system_deadline=*converted;
            else if(std::get<platform::deadline_bridge::Failure>(mapped_deadline)!=
                    platform::deadline_bridge::Failure::Expired)
              throw std::runtime_error("clock_failed");
            auto result=sample->HandlePrepared(std::move(attempts[index]),{
              {
                deadline
              }
            }
            ,system_deadline,cancel,*backend);
            if(!confirmed_forwarded.Record(result.outcome)){
              TraceFailed(TraceFailure::ConfirmedForwardedCapacity);
              failed.store(true);
              cancel.store(true);
              (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
              throw std::runtime_error("trace_confirmed_forwarded_capacity");
            }
            generated.fetch_add(1);
            if(!result.admission_measurement){
              TraceFailed(TraceFailure::MissingMeasurement);
              failed.store(true);
              cancel.store(true);
              (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
              throw std::runtime_error("trace_admission_measurement");
            }
            const auto& measurement=*result.admission_measurement;
            std::string outcome;
            switch(measurement.outcome()){
              case adapter::AdmissionTerminalOutcome::Allow:outcome="ALLOW";
              break;
              case adapter::AdmissionTerminalOutcome::Limited:outcome="LIMITED";
              break;
              case adapter::AdmissionTerminalOutcome::Invalid:outcome="INVALID";
              break;
              case adapter::AdmissionTerminalOutcome::Unauthenticated:outcome="UNAUTHENTICATED";
              break;
              case adapter::AdmissionTerminalOutcome::Overloaded:outcome="OVERLOADED";
              break;
              case adapter::AdmissionTerminalOutcome::DeadlineExceeded:outcome="TIMEOUT";
              break;
              case adapter::AdmissionTerminalOutcome::Cancelled:outcome="CANCELLED";
              break;
              default:outcome="UNAVAILABLE";
              break;
            }
            if(recorder->stopped()){
              TraceFailed(TraceFailure::RecorderStopped);
              failed.store(true);
              cancel.store(true);
              (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
            }
            return evaluation::TraceResult{
              measurement.receipt_ns(),measurement.terminal_ns(),outcome,
              measurement.outcome()==adapter::AdmissionTerminalOutcome::Cancelled
                  ?std::optional<std::uint64_t>{measurement.terminal_ns()}:std::nullopt,
              Hex(result.attempt_id),true,FinalOutcomeName(result.outcome)
            }
            ;
          }
          ;
          auto offer=[this,&output](const evaluation::TraceRow& row){
            if(cancel.load()||output.failed()||recorder->stopped()){
              TraceFailed(output.failed()?TraceFailure::OutputFailed:
                  recorder->stopped()?TraceFailure::RecorderStopped:TraceFailure::Cancelled);
              trace_output_failed.store(output.failed());
              failed.store(true);
              cancel.store(true);
              (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
              throw std::runtime_error("trace_stopped");
            }
            auto reserved=offered->Reserve();
            if(!std::holds_alternative<events::EventRecorder::EventReservation>(reserved))
              TraceFailed(TraceFailure::OfferCapacity);
            auto reservation=Take<events::EventRecorder::EventReservation>(std::move(reserved),"offered_capacity");
            const auto now=Now(*clock);
            const auto& id=attempts[trace_index.at(row.ordinal)].id();
            if(offered->Publish(std::move(reservation),{
              events::Stage::Offered,events::Outcome::None,id,now.value,row.cost_units
            }
            )!=events::RecorderError::None){
              TraceFailed(TraceFailure::OfferPublish);
              throw std::runtime_error("offered_publish");
            }
            trace_offered.fetch_add(1);
          }
          ;
          phase=TraceFailure::Unexpected;
          auto summary=evaluation::RunTrace(trace,64,invoke,[this]{
            return Now(*clock).value;
          }
          ,observations,trace_start,offer);
          observation_bytes=output.bytes();
          trace_output_bytes.store(observation_bytes);
          trace_output_failed.store(output.failed());
          trace_scheduled.store(summary.scheduled);
          trace_delivered.store(summary.delivered);
          trace_missed.store(summary.missed);
          trace_summary_complete.store(summary.complete);
          trace_summary_observed.store(true);
          if(!summary.complete){
            TraceFailed(TraceFailure::TraceIncomplete);
            throw std::runtime_error("trace_incomplete");
          }
          phase=TraceFailure::OutputFinish;
          output.Finish();
        }
        catch(const std::exception& error){
          TraceFailed(phase);
          trace_exception.store(DiagnosticCode(error.what()).data());
          failed.store(true);
          cancel.store(true);
          (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
        }
        catch(...){
          TraceFailed(phase);
          failed.store(true);
          cancel.store(true);
          (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::IntegrityFailure);
        }
        finished.store(true);
      }
      void Drain(){
        if(sealed)return;
        cancel.store(true);
        (void)gate->BeginDrain(drain_operation,supervisor::DrainCause::Requested);
        if(work.joinable())work.join();
        if(witness_runtime)witness_runtime.reset();
        if(server){
          server->Shutdown(std::chrono::system_clock::now()+std::chrono::seconds(2));
          server->Wait();
        }
        if(engine)(void)engine->SealEvents();
        if(admission_service)(void)admission_service->SealEvents();
        if(sample)(void)sample->SealEvents();
        if(backend)(void)backend->SealEvents();
        if(offered){
          if(failed.load())(void)offered->SealIncomplete();
          else (void)offered->Seal();
        }
        sealed=true;
        if(recorder)ExportHistory(*recorder,c.history_file,c.artifact_byte_limit>observation_bytes?c.artifact_byte_limit-observation_bytes:0);
      }
    }
    ;
  }
  int RunRole(const RuntimeConfig& config){
#if !defined(__linux__)
    (void)config;
    throw std::runtime_error("linux_required");
#else
    RoleRuntime runtime(config);
    int listener=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(listener<0)throw std::runtime_error("control_socket");
    sockaddr_un address{
    }
    ;
    address.sun_family=AF_UNIX;
    std::copy(config.control_socket.begin(),config.control_socket.end(),address.sun_path);
    if(::bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0||::chmod(config.control_socket.c_str(),0600)!=0||::listen(listener,8)!=0){
      ::close(listener);
      throw std::runtime_error("control_bind");
    }
    while(!runtime.stop()){
      int fd=::accept4(listener,nullptr,nullptr,SOCK_CLOEXEC);
      if(fd<0)continue;
      timeval timeout{
        2,0
      }
      ;
      (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
      (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
      nlohmann::json response;
      try{
        if(!runtime.Authenticate(fd))throw std::runtime_error("control_unauthorized");
        std::string input;
        char b{
        }
        ;
        while(input.size()<1024){
          auto n=::recv(fd,&b,1,0);
          if(n!=1)throw std::runtime_error("control_read");
          if(b=='\n')break;
          input+=b;
        }
        if(b!='\n')throw std::runtime_error("control_size");
        auto command=nlohmann::json::parse(input);
        if(command.is_object()&&command.value("command",std::string{
        }
        )=="DELEGATE"&&command.size()==1){
          runtime.Delegate(fd);
          response={
            {
              "state","DELEGATED"
            }
          }
          ;
        }
        else response=runtime.Command(command);
      }
      catch(const ControlProcessError& e){
        response={{"state","REJECTED"},{"error_code","control_process_not_live"},{"native_reason",e.reason},{"native_disposition",e.disposition}};
      }
      catch(const std::exception& e){
        std::cerr << nlohmann::json{{"runtime_error",DiagnosticCode(e.what())}}.dump() << '\n';
        response={{"state","REJECTED"},{"error_code",std::string(DiagnosticCode(e.what()))}};
      }
      catch(...){
        std::cerr << "{\"runtime_error\":\"control_command_rejected\"}\n";
        response={
          {
            "state","REJECTED"
          }
        }
        ;
      }
      auto output=response.dump()+"\n";
      std::size_t pos=0;
      while(pos<output.size()){
        auto n=::send(fd,output.data()+pos,output.size()-pos,MSG_NOSIGNAL);
        if(n<=0)break;
        pos+=static_cast<std::size_t>(n);
      }
      ::close(fd);
    }
    ::close(listener);
    return 0;
#endif
  }
}
