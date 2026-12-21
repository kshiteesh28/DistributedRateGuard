#include "supervisor/recovery_close.h"
#include "supervisor/epoch_artifact_layout.h"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace rateguard::supervisor::detail {
struct RecoveryCloseTestAccess {
 struct Io final:RecoveryCloseStore::TestIo {
  int fault{-1};std::string source=std::string(40,'1');bool empty_executable{};
  bool Fail(RecoveryCloseStore::IoPoint point) noexcept override{return static_cast<int>(point)==fault;}
  std::string SourceRevision() override{return source;}
  std::array<std::uint8_t,32> ExecutableHash() override{std::array<std::uint8_t,32> h{};if(!empty_executable){h[0]=2;}return h;}
 };
 static RecoveryCloseResult Publish(RuntimeOwner& owner,const BootstrapRecoverySnapshot& before,
  const LaunchJournalSnapshot& closed,platform::IClock& clock,const std::atomic_bool& cancel,Io& io){
  return RecoveryCloseStore::Publish(owner,before,closed,clock,nullptr,nullptr,{1000000},cancel,&io);
 }
};
}
using namespace rateguard::supervisor;
namespace {
using Json=nlohmann::json;
void Check(bool condition,const char* message){if(!condition)throw std::runtime_error(message);}
template<std::size_t N>std::array<std::uint8_t,N> Bytes(unsigned n){std::array<std::uint8_t,N> b{};b[0]=static_cast<std::uint8_t>(n);return b;}
struct Clock final:rateguard::platform::IClock {
 rateguard::platform::ClockIdentity id{Bytes<16>(7),1,2,0,0,0,0,1};
 rateguard::platform::ClockResult<rateguard::platform::MonoNanos> Now()override{return rateguard::platform::MonoNanos{100};}
 rateguard::platform::ClockResult<rateguard::platform::ClockIdentity> Provenance()override{return id;}
 bool Healthy()const override{return true;}
};
void Write(const std::string& path,const std::string& bytes){std::ofstream f(path,std::ios::binary|std::ios::trunc);f.write(bytes.data(),static_cast<std::streamsize>(bytes.size()));f.close();Check(chmod(path.c_str(),0600)==0,"private fixture file");}
std::string Read(const std::string& path){std::ifstream f(path,std::ios::binary);return std::string((std::istreambuf_iterator<char>(f)),{});}
std::string Hash(std::string_view bytes){std::array<unsigned char,32> h{};unsigned size=0;Check(EVP_Digest(bytes.data(),bytes.size(),h.data(),&size,EVP_sha256(),nullptr)==1&&size==32,"test hash");constexpr char hex[]="0123456789abcdef";std::string out;for(auto b:h){out+=hex[b>>4];out+=hex[b&15];}return out;}
struct Fixture {
 std::string parent,root,epoch_path;Clock clock;std::atomic_bool cancel{};std::unique_ptr<RuntimeOwner> owner;
 LaunchJournalSnapshot closed;BootstrapRecoverySnapshot before;detail::RecoveryCloseTestAccess::Io io;
 Fixture(){char path[]="/tmp/rg-recovery-close-XXXXXX";Check(mkdtemp(path)!=nullptr,"fixture root");parent=path;root=parent+"/runtime";
  owner=std::move(std::get<std::unique_ptr<RuntimeOwner>>(RuntimeOwner::CreateNew(root,Bytes<16>(1))));
  BootstrapPlan plan;plan.domain_id=Bytes<16>(1);plan.epoch_id=Bytes<16>(2);plan.authority_incarnation=Bytes<16>(3);plan.policy_digest=Bytes<32>(4);plan.expected_clock_identity=clock.id;
  const ParticipantRole roles[]={ParticipantRole::Authority,ParticipantRole::Replica,ParticipantRole::Adapter,ParticipantRole::Witness};const char* names[]={"authority","replica","adapter","witness"};
  LaunchEpoch epoch;epoch.metadata=plan;epoch.phase=LaunchEpochPhase::Closed;epoch.close_operation=Bytes<16>(30);
  for(unsigned i=0;i<4;++i){PlannedParticipant p{roles[i],0,names[i],Bytes<16>(i==0?3:i+10),std::string(63,'0')+"1234"[i]};plan.participants.push_back(p);
   ContainerLaunchSpec s;s.participant=p;s.participant.container_id.clear();s.create_operation_id=Bytes<16>(i+40);s.image="rateguard/test@sha256:"+std::string(64,'a');s.control_directory=parent+"/control";s.history_directory=parent+"/history";
   LaunchRecord r;r.spec=s;r.container_id=p.container_id;r.create_name=DockerCreateName(plan.domain_id,plan.epoch_id,s.create_operation_id);r.phase=LaunchRecordPhase::Removed;r.observed=ObservedBootstrapIdentity{p,100+i,1000+i,clock.id};epoch.records.push_back(r);
  }
  auto intent=std::get<BootstrapInventory>(BootstrapInventory::Create(plan));for(const auto& r:epoch.records)intent=intent.RecordIdentity(*r.observed).next;
  const auto candidate=std::get<EpochCandidate>(intent.ReadyCandidate());ManifestV1 manifest{candidate,ManifestPhase::Active,2,Bytes<16>(31)};
  const auto directory=std::get<std::string>(epoch_layout_v1::FormatEpochDirectoryName(plan.epoch_id));epoch_path=root+"/"+directory;
  Check(mkdir(epoch_path.c_str(),0700)==0&&mkdir((epoch_path+"/manifest-store").c_str(),0700)==0,"epoch fixture directories");Write(epoch_path+"/intent.json",std::get<std::string>(EncodeBootstrapInventoryV1(intent)));Write(epoch_path+"/manifest-store/owner.lock","");Write(epoch_path+"/manifest-store/manifest.json",std::get<std::string>(EncodeManifestV1(manifest)));
  closed.domain=plan.domain_id;closed.revision=100;closed.epochs.push_back(epoch);WriteJournal();
  before.domain_id=plan.domain_id;before.scan_complete=true;auto original=closed;original.revision=90;original.epochs[0].phase=LaunchEpochPhase::Active;before.launch_journal=std::make_shared<LaunchJournalSnapshot>(original);
  RecoveryEpochDiagnostic diagnostic;diagnostic.directory_name=directory;diagnostic.inventory=std::make_shared<BootstrapInventory>(intent);diagnostic.canonical_digest=std::get<std::array<std::uint8_t,32>>(BootstrapDigestV1(intent));diagnostic.manifest_store.emplace();diagnostic.manifest_store->decoded_manifest=std::make_shared<ManifestV1>(manifest);diagnostic.manifest_store->canonical_digest=std::get<std::array<std::uint8_t,32>>(ManifestDigestV1(manifest));before.epochs.push_back(std::move(diagnostic));
  owner.reset();owner=std::move(std::get<std::unique_ptr<RuntimeOwner>>(RuntimeOwner::OpenExisting(root,plan.domain_id)));
 }
 void WriteJournal(){Write(root+"/"+kLaunchJournalFile,std::get<std::string>(EncodeLaunchJournalV1(closed)));}
 RecoveryCloseResult Publish(){return detail::RecoveryCloseTestAccess::Publish(*owner,before,closed,clock,cancel,io);}
 RecoveryCloseResult ReadClose(){return RecoveryCloseStore::Read(*owner,closed.epochs[0].metadata.epoch_id);}
 ~Fixture(){owner.reset();std::filesystem::remove_all(parent);}
};
void PublicationAndImmutableManifest(){Fixture f;const auto manifest=Read(f.epoch_path+"/manifest-store/manifest.json");auto result=f.Publish();Check(std::holds_alternative<RecoveryCloseRecord>(result),"derived close published");
 Check(Read(f.epoch_path+"/manifest-store/manifest.json")==manifest,"historical ACTIVE manifest left unchanged");const auto p=Json::parse(std::get<RecoveryCloseRecord>(result).canonical_bytes)["recovery_close"];
 Check(p["bindings"]["manifest"]["phase"]==2&&p["independent_inventory_verification"]=="required_not_attested_by_this_record","phase and attestation scope explicit");Check(std::holds_alternative<RecoveryCloseRecord>(f.ReadClose()),"reopened closure validates against artifacts");Check(std::holds_alternative<RecoveryCloseRecord>(f.Publish()),"same immutable sidecar is idempotently read, never replaced");}
void BindingMutations(){for(unsigned mutation=0;mutation<6;++mutation){Fixture f;Check(std::holds_alternative<RecoveryCloseRecord>(f.Publish()),"publish before mutation");
 if(mutation==0){f.closed.epochs[0].close_operation=Bytes<16>(99);f.WriteJournal();}
 if(mutation==1){f.closed.revision=99;f.WriteJournal();}
 if(mutation==2){auto value=Json::parse(Read(f.epoch_path+"/manifest-store/manifest.json"));value["manifest"]["generation"]="3";value["sha256"]=Hash(value["manifest"].dump());Write(f.epoch_path+"/manifest-store/manifest.json",value.dump());}
 if(mutation==3){Write(f.epoch_path+"/intent.json",Read(f.epoch_path+"/intent.json")+"x");}
 if(mutation==4){f.closed.revision+=1;f.WriteJournal();}
 if(mutation==5){auto value=Json::parse(Read(f.epoch_path+"/manifest-store/manifest.json"));value["manifest"]["policy_digest"]=std::string(64,'9');value["sha256"]=Hash(value["manifest"].dump());Write(f.epoch_path+"/manifest-store/manifest.json",value.dump());}
 Check(std::holds_alternative<RecoveryCloseError>(f.ReadClose()),"changed digest, close operation or current journal never matches old close");}}
void PrefixRetainedAfterSuccessor(){Fixture f;Check(std::holds_alternative<RecoveryCloseRecord>(f.Publish()),"publish old epoch");auto next=f.closed.epochs[0];next.metadata.epoch_id=Bytes<16>(22);next.metadata.authority_incarnation=Bytes<16>(23);next.phase=LaunchEpochPhase::Launching;next.close_operation={};
 for(auto& r:next.records){r.spec.participant.incarnation=Bytes<16>(r.spec.participant.role==ParticipantRole::Authority?23:24+static_cast<unsigned>(r.spec.participant.role));r.container_id.clear();r.observed.reset();r.phase=LaunchRecordPhase::Registered;r.create_name=DockerCreateName(f.closed.domain,next.metadata.epoch_id,r.spec.create_operation_id);}
 f.closed.epochs.push_back(next);f.closed.revision+=10;f.WriteJournal();Check(std::holds_alternative<RecoveryCloseRecord>(f.ReadClose()),"later legitimate epoch retains bound immutable closed prefix");f.closed.epochs[0].close_operation=Bytes<16>(98);f.WriteJournal();Check(std::holds_alternative<RecoveryCloseError>(f.ReadClose()),"mutated retained prefix rejected after successor");}
void IncompleteAndSource(){for(unsigned mutation=0;mutation<5;++mutation){Fixture f;
 if(mutation==0){f.closed.epochs[0].records[0].phase=LaunchRecordPhase::IdentityRecorded;Check(std::holds_alternative<LaunchError>(EncodeLaunchJournalV1(f.closed)),"closed journal itself rejects incomplete removal");}
 if(mutation==1)f.io.source="unrecorded";
 if(mutation==2)f.before.epochs[0].canonical_digest=Bytes<32>(99);
 if(mutation==3)f.clock.id.namespace_inode=99;
 if(mutation==4)f.io.empty_executable=true;
 Check(std::holds_alternative<RecoveryCloseError>(f.Publish()),"incomplete fence, source, digest or clock cannot publish closure");}}
void PublicationFaults(){for(int point=0;point<7;++point){Fixture f;f.io.fault=point;Check(std::holds_alternative<RecoveryCloseError>(f.Publish()),"publication uncertainty never reports success");
 if(point<5)Check(std::holds_alternative<RecoveryCloseError>(f.ReadClose()),"uncertain pre-reopen publication retains blocking temporary evidence");}}
void RehashedMalformedSidecar(){Fixture f;Check(std::holds_alternative<RecoveryCloseRecord>(f.Publish()),"publish before semantic mutation");auto value=Json::parse(Read(f.epoch_path+"/"+kRecoveryCloseFile));value["recovery_close"]["clock_evidence"]["current_clock"][0]=std::string(32,'0');value["sha256"]=Hash(value["recovery_close"].dump());Write(f.epoch_path+"/"+kRecoveryCloseFile,value.dump());Check(std::holds_alternative<RecoveryCloseError>(f.ReadClose()),"rehashed invalid clock is not closure evidence");}
void ManifestAbsence(){
 {Fixture f;std::filesystem::remove_all(f.epoch_path+"/manifest-store");f.before.epochs[0].manifest_store.reset();auto prior=std::make_shared<LaunchJournalSnapshot>(*f.before.launch_journal);prior->epochs[0].phase=LaunchEpochPhase::Launching;f.before.launch_journal=prior;
  auto published=f.Publish();Check(std::holds_alternative<RecoveryCloseRecord>(published),"known preactivation manifest absence recorded explicitly");Check(Json::parse(std::get<RecoveryCloseRecord>(published).canonical_bytes)["recovery_close"]["bindings"]["manifest"].is_null(),"no invented manifest digest or phase");}
 {Fixture f;std::filesystem::remove_all(f.epoch_path+"/manifest-store");f.before.epochs[0].manifest_store.reset();Check(std::holds_alternative<RecoveryCloseError>(f.Publish()),"missing previously active manifest is blocking evidence");}}
}
int main(){try{PublicationAndImmutableManifest();BindingMutations();PrefixRetainedAfterSuccessor();IncompleteAndSource();PublicationFaults();RehashedMalformedSidecar();ManifestAbsence();std::cout<<"recovery-close tests passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
