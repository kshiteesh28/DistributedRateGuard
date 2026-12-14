#include "supervisor/recovery_close.h"
#include "supervisor/epoch_artifact_layout.h"
#include "platform/file_io.h"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rateguard::supervisor {
namespace {
using Json=nlohmann::json;
using Error=RecoveryCloseError;
using platform::file::UniqueFd;
struct Failure { Error error; };
[[noreturn]] void Fail(Error error){throw Failure{error};}
void Need(bool yes,Error error=Error::BindingMismatch){if(!yes)Fail(error);}
bool Zero(const auto& bytes){return std::all_of(bytes.begin(),bytes.end(),[](auto b){return b==0;});}
std::string Hex(const auto& bytes){constexpr char h[]="0123456789abcdef";std::string s;for(auto b:bytes){s+=h[b>>4];s+=h[b&15];}return s;}
std::array<std::uint8_t,32> Hash(std::string_view bytes){std::array<std::uint8_t,32> out{};unsigned size=0;
 Need(EVP_Digest(bytes.data(),bytes.size(),out.data(),&size,EVP_sha256(),nullptr)==1&&size==out.size(),Error::InvalidArtifact);return out;}
bool IsHex(std::string_view s,std::size_t n){return s.size()==n&&std::all_of(s.begin(),s.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');});}
bool SourceRevision(std::string_view s){return(IsHex(s,40)||IsHex(s,64))&&s!=std::string(s.size(),'0');}
std::uint64_t Number(const Json& value){Need(value.is_string(),Error::InvalidArtifact);const auto s=value.get<std::string>();std::uint64_t n=0;
 const auto result=std::from_chars(s.data(),s.data()+s.size(),n);Need(!s.empty()&&result.ec==std::errc{}&&result.ptr==s.data()+s.size()&&std::to_string(n)==s,Error::InvalidArtifact);return n;}
Json Clock(const platform::ClockIdentity& c){return Json::array({Hex(c.boot_uuid),std::to_string(c.namespace_device),std::to_string(c.namespace_inode),
 std::to_string(c.monotonic_offset_seconds),std::to_string(c.monotonic_offset_nanoseconds),std::to_string(c.boottime_offset_seconds),std::to_string(c.boottime_offset_nanoseconds),std::to_string(c.clock_id)});}
void ValidClock(const Json& value){Need(value.is_array()&&value.size()==8&&value[0].is_string()&&IsHex(value[0].get<std::string>(),32)&&value[0]!=std::string(32,'0'),Error::InvalidArtifact);
 Need(Number(value[1])>0&&Number(value[2])>0&&Number(value[4])<1000000000&&Number(value[6])<1000000000&&value[7]=="1",Error::InvalidArtifact);
 for(const unsigned index:{3U,5U}){Need(value[index].is_string(),Error::InvalidArtifact);const auto text=value[index].get<std::string>();std::int64_t n=0;const auto parsed=std::from_chars(text.data(),text.data()+text.size(),n);Need(parsed.ec==std::errc{}&&parsed.ptr==text.data()+text.size()&&std::to_string(n)==text,Error::InvalidArtifact);}}
bool Same(const struct stat& a,const struct stat& b){
 if(a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_uid!=b.st_uid||a.st_mode!=b.st_mode||a.st_nlink!=b.st_nlink||a.st_size!=b.st_size)return false;
#if defined(__APPLE__)
 return a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec&&a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec;
#else
 return a.st_ctim.tv_sec==b.st_ctim.tv_sec&&a.st_ctim.tv_nsec==b.st_ctim.tv_nsec&&a.st_mtim.tv_sec==b.st_mtim.tv_sec&&a.st_mtim.tv_nsec==b.st_mtim.tv_nsec;
#endif
}
void Owner(const RuntimeOwner& owner){Need(std::holds_alternative<std::monostate>(owner.ValidateOwnership()),Error::InvalidOwner);}
UniqueFd Root(const RuntimeOwner& owner){Owner(owner);auto fd=owner.DuplicateRootFd();Need(std::holds_alternative<int>(fd),Error::InvalidOwner);return UniqueFd(std::get<int>(fd));}
UniqueFd Directory(int parent,const char* name){UniqueFd fd(openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));struct stat st{};
 Need(fd.get()>=0&&fstat(fd.get(),&st)==0&&S_ISDIR(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&07777)==0700,Error::InvalidArtifact);return fd;}
UniqueFd Epoch(int root,const EpochId& id){auto name=epoch_layout_v1::FormatEpochDirectoryName(id);Need(std::holds_alternative<std::string>(name),Error::InvalidArtifact);return Directory(root,std::get<std::string>(name).c_str());}
void NoTemp(int epoch){struct stat st{};Need(fstatat(epoch,kRecoveryCloseTemp,&st,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT,Error::DurabilityUnknown);}
void Absent(int parent,const char* name){struct stat st{};Need(fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT,Error::DurabilityUnknown);}
std::string File(int parent,const char* name,std::size_t cap){UniqueFd fd(openat(parent,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
 if(fd.get()<0)Fail(errno==ENOENT?Error::Missing:Error::InvalidArtifact);
 struct stat before{},after{},path{};Need(fstat(fd.get(),&before)==0&&S_ISREG(before.st_mode)&&before.st_uid==geteuid()&&(before.st_mode&07777)==0600&&before.st_nlink==1&&before.st_size>0&&static_cast<std::uint64_t>(before.st_size)<=cap,Error::InvalidArtifact);
 std::string bytes;Need(platform::file::ReadAll(fd.get(),bytes,static_cast<std::size_t>(before.st_size)),Error::IoFailure);
 Need(fstat(fd.get(),&after)==0&&fstatat(parent,name,&path,AT_SYMLINK_NOFOLLOW)==0&&Same(before,after)&&Same(before,path),Error::InvalidArtifact);return bytes;}
Json Parse(std::string_view bytes){Need(bytes.size()<=kMaxRecoveryCloseBytes,Error::InvalidArtifact);std::size_t nodes=0;
 auto callback=[&](int depth,Json::parse_event_t event,Json& value){Need(depth<=32&&++nodes<=100000,Error::InvalidArtifact);
  if((event==Json::parse_event_t::key||event==Json::parse_event_t::value)&&value.is_string()){
   Need(value.get_ref<const std::string&>().size()<=512,Error::InvalidArtifact);
  }
  return true;};
 auto parsed=Json::parse(bytes.begin(),bytes.end(),callback,false);Need(!parsed.is_discarded()&&parsed.dump()==bytes,Error::InvalidArtifact);return parsed;}
std::string JournalBytes(const LaunchJournalSnapshot& journal){auto encoded=EncodeLaunchJournalV1(journal);Need(std::holds_alternative<std::string>(encoded),Error::InvalidArtifact);return std::get<std::string>(std::move(encoded));}
struct Artifacts {BootstrapInventory intent;Json bindings;};
Artifacts Bindings(const RuntimeOwner& owner,int root,int epoch_fd,const LaunchJournalSnapshot& journal,std::size_t index){
 const auto& epoch=journal.epochs.at(index);Need(epoch.phase==LaunchEpochPhase::Closed&&!Zero(epoch.close_operation),Error::IncompleteFence);
 Absent(root,kLaunchJournalTemp);Absent(epoch_fd,epoch_layout_v1::kIntentTemporaryFileName);
 const auto intent_bytes=File(epoch_fd,epoch_layout_v1::kIntentFileName,kMaxBootstrapBytes);auto decoded=DecodeBootstrapInventoryV1(intent_bytes);
 Need(std::holds_alternative<BootstrapInventory>(decoded),Error::InvalidArtifact);auto intent=std::get<BootstrapInventory>(std::move(decoded));
 Need(intent.domain_id()==owner.domain_id()&&intent.epoch_id()==epoch.metadata.epoch_id&&intent.authority_incarnation()==epoch.metadata.authority_incarnation&&intent.policy_digest()==epoch.metadata.policy_digest&&intent.expected_clock_identity()==epoch.metadata.expected_clock_identity&&intent.records().size()==epoch.records.size());
 auto intent_digest=BootstrapDigestV1(intent);Need(std::holds_alternative<std::array<std::uint8_t,32>>(intent_digest),Error::InvalidArtifact);
 Json roster=Json::array();
 for(const auto& r:epoch.records){const auto match=std::find_if(intent.records().begin(),intent.records().end(),[&](const auto& b){auto p=r.spec.participant;p.container_id=r.container_id;return p==b.planned;});Need(match!=intent.records().end());
  Need(!match->identity_recorded||(r.observed&&r.observed->pid==match->pid&&r.observed->pid_start_ticks==match->pid_start_ticks&&r.observed->clock_identity==match->clock_identity));
  const bool removed=r.phase==LaunchRecordPhase::Removed&&!r.container_id.empty();const bool unsent=(r.phase==LaunchRecordPhase::Registered||r.phase==LaunchRecordPhase::CreateKnownUnsent)&&r.container_id.empty()&&!r.observed;
  Need(removed||unsent,Error::IncompleteFence);
  Json row={{"role",static_cast<unsigned>(r.spec.participant.role)},{"slot",std::to_string(r.spec.participant.slot_id)},{"participant",r.spec.participant.participant_id},{"incarnation",Hex(r.spec.participant.incarnation)},
   {"container_id",r.container_id},{"create_operation",Hex(r.spec.create_operation_id)},{"disposition",removed?"durable_removed":"never_created_known_unsent"},{"record_phase",static_cast<unsigned>(r.phase)}};
  row["historical_process"]=r.observed?Json{{"pid",std::to_string(r.observed->pid)},{"start_ticks",std::to_string(r.observed->pid_start_ticks)},{"clock",Clock(r.observed->clock_identity)}}:Json(nullptr);roster.push_back(std::move(row));
 }
 Json manifest=nullptr;struct stat st{};
 if(fstatat(epoch_fd,epoch_layout_v1::kManifestStoreDirectoryName,&st,AT_SYMLINK_NOFOLLOW)==0){auto dir=Directory(epoch_fd,epoch_layout_v1::kManifestStoreDirectoryName);Absent(dir.get(),epoch_layout_v1::kManifestTemporaryFileName);
  auto bytes=File(dir.get(),epoch_layout_v1::kManifestFileName,kMaxManifestBytes);auto m=DecodeManifestV1(bytes);Need(std::holds_alternative<ManifestV1>(m),Error::InvalidArtifact);const auto& value=std::get<ManifestV1>(m);
  auto candidate=intent.ReadyCandidate();Need(std::holds_alternative<EpochCandidate>(candidate)&&std::get<EpochCandidate>(candidate)==value.candidate);
  auto digest=ManifestDigestV1(value);Need(std::holds_alternative<std::array<std::uint8_t,32>>(digest),Error::InvalidArtifact);
  manifest={{"sha256",Hex(std::get<std::array<std::uint8_t,32>>(digest))},{"phase",static_cast<unsigned>(value.phase)},{"generation",std::to_string(value.generation)}};
 }else Need(errno==ENOENT,Error::InvalidArtifact);
 return {std::move(intent),Json{{"domain_id",Hex(journal.domain)},{"epoch_id",Hex(epoch.metadata.epoch_id)},{"policy_digest",Hex(epoch.metadata.policy_digest)},{"authority_incarnation",Hex(epoch.metadata.authority_incarnation)},
  {"old_clock",Clock(epoch.metadata.expected_clock_identity)},{"intent_sha256",Hex(std::get<std::array<std::uint8_t,32>>(intent_digest))},{"manifest",std::move(manifest)},{"roster",std::move(roster)},{"close_operation",Hex(epoch.close_operation)}}};
}
std::pair<std::string,std::array<std::uint8_t,32>> NativeSource(){
#if defined(__linux__) && defined(RATEGUARD_SOURCE_REVISION)
 const std::string revision=RATEGUARD_SOURCE_REVISION;Need(SourceRevision(revision),Error::SourceUnavailable);
 UniqueFd fd(open("/proc/self/exe",O_RDONLY|O_CLOEXEC));struct stat before{},after{};Need(fd.get()>=0&&fstat(fd.get(),&before)==0&&S_ISREG(before.st_mode)&&before.st_size>0&&before.st_size<=256*1024*1024,Error::SourceUnavailable);
 EVP_MD_CTX* raw=EVP_MD_CTX_new();Need(raw!=nullptr,Error::SourceUnavailable);std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(raw,EVP_MD_CTX_free);Need(EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr)==1,Error::SourceUnavailable);
 char block[16384];std::size_t total=0;for(;;){const auto n=read(fd.get(),block,sizeof(block));if(n<0){if(errno==EINTR){continue;}Fail(Error::SourceUnavailable);}if(n==0){break;}total+=static_cast<std::size_t>(n);Need(total<=256U*1024U*1024U&&EVP_DigestUpdate(ctx.get(),block,static_cast<std::size_t>(n))==1,Error::SourceUnavailable);}
 std::array<std::uint8_t,32> hash{};unsigned size=0;Need(total==static_cast<std::uint64_t>(before.st_size)&&EVP_DigestFinal_ex(ctx.get(),hash.data(),&size)==1&&size==hash.size()&&fstat(fd.get(),&after)==0&&Same(before,after),Error::SourceUnavailable);return {revision,hash};
#else
 Fail(Error::SourceUnavailable);
#endif
}
platform::ClockIdentity Current(platform::IClock& clock,platform::MonoNanos deadline,const std::atomic_bool& cancel){auto now=clock.Now();auto id=clock.Provenance();
 Need(!cancel.load()&&clock.Healthy()&&std::holds_alternative<platform::MonoNanos>(now)&&std::get<platform::MonoNanos>(now).value<deadline.value&&std::holds_alternative<platform::ClockIdentity>(id),Error::ClockMismatch);return std::get<platform::ClockIdentity>(id);}
RecoveryCloseRecord Record(std::string bytes){const auto parsed=Parse(bytes);Need(parsed.is_object()&&parsed.size()==2&&parsed.contains("recovery_close")&&parsed.contains("sha256"),Error::InvalidArtifact);
 const auto digest=Hash(parsed.at("recovery_close").dump());Need(parsed.at("sha256")==Hex(digest),Error::InvalidArtifact);return {std::move(bytes),digest};}
}

RecoveryCloseResult RecoveryCloseStore::Read(const RuntimeOwner& owner,const EpochId& epoch) noexcept {
 try{auto root=Root(owner);auto dir=Epoch(root.get(),epoch);NoTemp(dir.get());const auto record=Record(File(dir.get(),kRecoveryCloseFile,kMaxRecoveryCloseBytes));const auto p=Parse(record.canonical_bytes).at("recovery_close");
  Need(p.is_object()&&p.size()==11&&p.at("schema_version")==1&&p.at("kind")=="derived_recovery_close"&&p.at("removal_evidence")=="durable_source_removed_transition_delete204_get404",Error::InvalidArtifact);
  Need(p.at("source_revision").is_string()&&SourceRevision(p.at("source_revision").get<std::string>())&&p.at("executable_sha256").is_string()&&IsHex(p.at("executable_sha256").get<std::string>(),64)&&p.at("executable_sha256")!=std::string(64,'0'),Error::InvalidArtifact);
  const auto actual=File(root.get(),kLaunchJournalFile,kMaxLaunchJournalBytes);auto decoded=DecodeLaunchJournalV1(actual);Need(std::holds_alternative<LaunchJournalSnapshot>(decoded),Error::InvalidArtifact);auto journal=std::get<LaunchJournalSnapshot>(std::move(decoded));
  const auto revision=Number(p.at("closed_journal_revision"));const auto count=Number(p.at("closed_journal_epochs"));Need(count>0&&count<=journal.epochs.size()&&journal.revision>=revision&&journal.epochs[count-1].metadata.epoch_id==epoch);
  Need(count<journal.epochs.size()||journal.revision==revision);journal.epochs.resize(static_cast<std::size_t>(count));journal.revision=revision;Need(p.at("closed_journal_sha256")==Hex(Hash(JournalBytes(journal))));
  const auto bound=Bindings(owner,root.get(),dir.get(),journal,static_cast<std::size_t>(count)-1);Need(p.at("bindings")==bound.bindings);
  Need(p.at("independent_inventory_verification")=="required_not_attested_by_this_record",Error::InvalidArtifact);
  const auto& evidence=p.at("clock_evidence");Need(evidence.is_object()&&evidence.size()==3,Error::InvalidArtifact);ValidClock(evidence.at("current_clock"));
  if(evidence.at("kind")=="qualified_same_boot_exact_process_fence")Need(evidence.at("anchor_sha256").is_null()&&evidence.at("current_clock")==Clock(bound.intent.expected_clock_identity()));
  else {Need(evidence.at("kind")=="verified_same_host_prior_boot"&&evidence.at("current_clock")[0]!=Hex(bound.intent.expected_clock_identity().boot_uuid)&&evidence.at("anchor_sha256").is_string()&&IsHex(evidence.at("anchor_sha256").get<std::string>(),64)&&evidence.at("anchor_sha256")!=std::string(64,'0'),Error::InvalidArtifact);
   Need(std::holds_alternative<std::monostate>(HostBootAnchor::ValidateStored(owner))&&evidence.at("anchor_sha256")==Hex(Hash(File(root.get(),kHostBootAnchorFile,4096))),Error::BindingMismatch);}
  NoTemp(dir.get());Owner(owner);return record;
 }catch(const Failure& f){return f.error;}catch(const std::bad_alloc&){return Error::AllocationFailure;}catch(...){return Error::InvalidArtifact;}
}

RecoveryCloseResult RecoveryCloseStore::Publish(RuntimeOwner& owner,const BootstrapRecoverySnapshot& before,
 const LaunchJournalSnapshot& closed,platform::IClock& clock,const VerifiedHostBootTransition* reboot,
 HostBootAnchor* anchor,platform::MonoNanos deadline,const std::atomic_bool& cancel,TestIo* test) noexcept {
 try{Need(owner.mode()==RuntimeOwnerMode::RecoveryRequired&&before.domain_id==owner.domain_id()&&closed.domain==owner.domain_id()&&!closed.epochs.empty(),Error::InvalidOwner);
  Need(before.launch_journal&&before.scan_complete&&before.issues.empty()&&!before.issues_truncated&&before.launch_journal->revision<=closed.revision,Error::InvalidArtifact);
  const auto current=Current(clock,deadline,cancel);auto root=Root(owner);const auto& epoch=closed.epochs.back();auto dir=Epoch(root.get(),epoch.metadata.epoch_id);NoTemp(dir.get());
  Need(File(root.get(),kLaunchJournalFile,kMaxLaunchJournalBytes)==JournalBytes(closed));
  const auto observed=std::find_if(before.epochs.begin(),before.epochs.end(),[&](const auto& e){return e.inventory&&e.inventory->epoch_id()==epoch.metadata.epoch_id;});Need(observed!=before.epochs.end()&&observed->canonical_digest&&observed->issues.empty()&&!observed->issues_truncated,Error::InvalidArtifact);
  auto bound=Bindings(owner,root.get(),dir.get(),closed,closed.epochs.size()-1);Need(bound.bindings.at("intent_sha256")==Hex(*observed->canonical_digest));
  if(observed->manifest_store){Need(observed->manifest_store->canonical_digest&&bound.bindings.at("manifest").is_object()&&bound.bindings.at("manifest").at("sha256")==Hex(*observed->manifest_store->canonical_digest));}
  else {Need(bound.bindings.at("manifest").is_null());
   const auto prior=std::find_if(before.launch_journal->epochs.begin(),before.launch_journal->epochs.end(),[&](const auto& e){return e.metadata.epoch_id==epoch.metadata.epoch_id;});Need(prior!=before.launch_journal->epochs.end());
   Need(prior->phase==LaunchEpochPhase::Launching||!std::holds_alternative<EpochCandidate>(bound.intent.ReadyCandidate()),Error::InvalidArtifact);}
  Json evidence={{"current_clock",Clock(current)},{"anchor_sha256",nullptr},{"kind","qualified_same_boot_exact_process_fence"}};
  if(reboot){Need(anchor&&reboot->domain_id()==closed.domain&&reboot->old_epoch_id()==epoch.metadata.epoch_id&&reboot->old_clock()==epoch.metadata.expected_clock_identity&&reboot->new_clock()==current&&reboot->old_clock().boot_uuid!=current.boot_uuid&&!Zero(reboot->anchor_hash()),Error::ClockMismatch);evidence["kind"]="verified_same_host_prior_boot";evidence["anchor_sha256"]=Hex(reboot->anchor_hash());}
  else Need(current==epoch.metadata.expected_clock_identity,Error::ClockMismatch);
  const auto source=test?std::make_pair(test->SourceRevision(),test->ExecutableHash()):NativeSource();Need(SourceRevision(source.first)&&!Zero(source.second),Error::SourceUnavailable);
  Json payload={{"schema_version",1},{"kind","derived_recovery_close"},{"bindings",std::move(bound.bindings)},{"closed_journal_revision",std::to_string(closed.revision)},{"closed_journal_epochs",std::to_string(closed.epochs.size())},{"closed_journal_sha256",Hex(Hash(JournalBytes(closed)))},
   {"clock_evidence",std::move(evidence)},{"source_revision",source.first},{"executable_sha256",Hex(source.second)},{"removal_evidence","durable_source_removed_transition_delete204_get404"},{"independent_inventory_verification","required_not_attested_by_this_record"}};
  const auto bytes=Json{{"recovery_close",payload},{"sha256",Hex(Hash(payload.dump()))}}.dump();Need(bytes.size()<=kMaxRecoveryCloseBytes,Error::InvalidArtifact);
  struct stat st{};if(fstatat(dir.get(),kRecoveryCloseFile,&st,AT_SYMLINK_NOFOLLOW)==0){const auto existing=Read(owner,epoch.metadata.epoch_id);Need(std::holds_alternative<RecoveryCloseRecord>(existing),Error::AlreadyExists);
   Need(Current(clock,deadline,cancel)==current,Error::ClockMismatch);if(anchor){Need(std::holds_alternative<std::monostate>(anchor->Validate(deadline,cancel)),Error::ClockMismatch);}Owner(owner);return existing;}Need(errno==ENOENT,Error::InvalidArtifact);
  UniqueFd temp(openat(dir.get(),kRecoveryCloseTemp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));Need(temp.get()>=0,Error::IoFailure);
  Need(!(test&&test->Fail(IoPoint::Write))&&platform::file::WriteAll(temp.get(),bytes.data(),bytes.size()),Error::DurabilityUnknown);
  Need(!(test&&test->Fail(IoPoint::FileSync))&&platform::file::Sync(temp.get()),Error::DurabilityUnknown);
  Need(!(test&&test->Fail(IoPoint::Publish))&&linkat(dir.get(),kRecoveryCloseTemp,dir.get(),kRecoveryCloseFile,0)==0,Error::DurabilityUnknown);
  // Keep the temporary name until the published link is durably established.
  Need(!(test&&test->Fail(IoPoint::DirectorySync))&&platform::file::Sync(dir.get()),Error::DurabilityUnknown);
  Need(!(test&&test->Fail(IoPoint::UnlinkTemp))&&unlinkat(dir.get(),kRecoveryCloseTemp,0)==0,Error::DurabilityUnknown);
  Need(!(test&&test->Fail(IoPoint::FinalDirectorySync))&&platform::file::Sync(dir.get()),Error::DurabilityUnknown);
  Need(!(test&&test->Fail(IoPoint::Reopen)),Error::DurabilityUnknown);auto result=Read(owner,epoch.metadata.epoch_id);Need(std::holds_alternative<RecoveryCloseRecord>(result)&&std::get<RecoveryCloseRecord>(result).canonical_bytes==bytes,Error::DurabilityUnknown);
  Need(Current(clock,deadline,cancel)==current,Error::ClockMismatch);
  if(anchor){Need(std::holds_alternative<std::monostate>(anchor->Validate(deadline,cancel)),Error::ClockMismatch);}
  Owner(owner);return result;
 }catch(const Failure& f){return f.error;}catch(const std::bad_alloc&){return Error::AllocationFailure;}catch(...){return Error::InvalidArtifact;}
}
}  // namespace rateguard::supervisor
