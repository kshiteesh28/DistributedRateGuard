#include "supervisor/epoch_supervisor.h"
#include "supervisor/epoch_artifact_layout.h"
#include "supervisor/bootstrap_recovery_reader.h"
#include "supervisor/recovery_close.h"
#include <iterator>

namespace rateguard::supervisor {
namespace {
bool Ok(const LaunchStatus& s){return std::holds_alternative<std::monostate>(s);}
bool Durable(const ManifestWriteResult&r){return r.visibility==ManifestVisibility::Durable&&!r.error;}
}
EpochSupervisor::EpochSupervisor(RuntimeOwner&o,LaunchJournal&j,ContainerLauncher&l,
 platform::IClock&c,IParticipantReadiness&r,const std::atomic_bool&x,HostBootAnchor* anchor)
 :owner_(o),journal_(j),launcher_(l),clock_(c),readiness_(r),cancel_(x),host_anchor_(anchor){}
bool EpochSupervisor::active() const noexcept {std::lock_guard lock(mutex_);return active_;}
std::shared_ptr<EpochGate> EpochSupervisor::gate() const noexcept {std::lock_guard lock(mutex_);return gate_;}
LaunchStatus EpochSupervisor::ValidateHostAnchor(const platform::ClockIdentity* expected) noexcept {
 if(!host_anchor_)return std::monostate{};
 auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline))return LaunchError::FenceUnknown;
 const auto validated=host_anchor_->Validate(std::get<ControllerDeadline>(deadline).at,cancel_);
 if(!std::holds_alternative<std::monostate>(validated))return LaunchError::FenceUnknown;
 const auto current=clock_.Provenance();
 if(!clock_.Healthy()||!std::holds_alternative<platform::ClockIdentity>(current)||
    (expected&&std::get<platform::ClockIdentity>(current)!=*expected))return LaunchError::FenceUnknown;
 return std::monostate{};
}
LaunchStatus EpochSupervisor::StartInitial(InitialEpochClaim claim,const LaunchPlan&plan,const OperationId&op) noexcept {
 std::lock_guard lock(mutex_);
 if(journal_.recovery_only()||owner_.mode()!=RuntimeOwnerMode::Fresh||!journal_.Snapshot().epochs.empty())return LaunchError::RecoveryRequired;
 return Start(std::move(claim),plan,op);
}
LaunchStatus EpochSupervisor::Start(InitialEpochClaim claim,const LaunchPlan&plan,const OperationId&op) noexcept {
 try{
  if(active_||detail::AllZero(op)||claim.epoch_id()!=plan.epoch.epoch_id||claim.domain_id()!=plan.epoch.domain_id||
    plan.epoch.domain_id!=owner_.domain_id()||std::holds_alternative<RuntimeOwnerError>(claim.ValidateOwnership()))return LaunchError::InvalidPlan;
  const auto provenance=clock_.Provenance();if(!clock_.Healthy()||!std::holds_alternative<platform::ClockIdentity>(provenance)||
    std::get<platform::ClockIdentity>(provenance)!=plan.epoch.expected_clock_identity||cancel_.load())return LaunchError::IdentityUnavailable;
  if(!Ok(ValidateHostAnchor(&plan.epoch.expected_clock_identity)))return LaunchError::FenceUnknown;
  auto appended=journal_.Append(plan);if(!Ok(appended))return appended;
  const auto index=journal_.Snapshot().epochs.size()-1;
  const auto fail=[&](LaunchError error)->LaunchStatus{readiness_.DisableAdapters();active_=false;(void)DrainLocked(op);return error;};
  auto created=launcher_.CreateAll(index);if(!Ok(created))return fail(std::get<LaunchError>(created));
  auto full=plan.epoch;
  const auto epoch=journal_.Snapshot().epochs.back();
  for(const auto&r:epoch.records){auto p=r.spec.participant;p.container_id=r.container_id;full.participants.push_back(std::move(p));}
  // The complete fixed CID roster reaches fsync before any first Start.
  auto store=BootstrapStore::CreateNew(std::move(claim),full);if(!store.ok())return fail(LaunchError::StorageUncertain);
  bootstrap_=std::move(store.store);
  auto started=launcher_.StartAll(index,*bootstrap_);if(!Ok(started))return fail(std::get<LaunchError>(started));
  auto binding=CreateDockerEpochBinding(*bootstrap_,clock_,launcher_.controller(),cancel_);
  if(!std::holds_alternative<std::unique_ptr<DockerEpochBinding>>(binding))return fail(LaunchError::IdentityUnavailable);
  binding_=std::move(std::get<std::unique_ptr<DockerEpochBinding>>(binding));
  auto gate=EpochGate::Create(binding_->candidate(),binding_->controller());if(!std::holds_alternative<std::shared_ptr<EpochGate>>(gate))return fail(LaunchError::IdentityUnavailable);
  gate_=std::get<std::shared_ptr<EpochGate>>(std::move(gate));
  auto dirname=epoch_layout_v1::FormatEpochDirectoryName(full.epoch_id);if(!std::holds_alternative<std::string>(dirname))return fail(LaunchError::InvalidPlan);
  const auto path=owner_.root_path()+"/"+std::get<std::string>(dirname)+"/"+epoch_layout_v1::kManifestStoreDirectoryName;
  auto manifest=ManifestStore::CreateNew(path,binding_->candidate(),op);if(!std::holds_alternative<std::unique_ptr<ManifestStore>>(manifest))return fail(LaunchError::ManifestFailed);
  manifest_=std::move(std::get<std::unique_ptr<ManifestStore>>(manifest));
  if(!readiness_.Prepare(binding_->candidate(),path)||!readiness_.Ready(binding_->candidate()))return fail(LaunchError::ReadinessFailed);
  if(!std::holds_alternative<std::monostate>(gate_->Activate()))return fail(LaunchError::ReadinessFailed);
  auto snap=manifest_->snapshot();auto activated=manifest_->Transition(snap.generation,manifest_->digest(),ManifestPhase::Active,op);
  if(!Durable(activated))return fail(LaunchError::ManifestFailed);
  auto journal_active=journal_.SetPhase(index,LaunchEpochPhase::Active);if(!Ok(journal_active))return fail(std::get<LaunchError>(journal_active));
  // Adapter control independently reopens and verifies this durable ACTIVE
  // artifact before starting ingress. Earlier errors never enable adapters.
  if(!readiness_.EnableAdapters(binding_->candidate(),manifest_->digest()))return fail(LaunchError::ReadinessFailed);
  active_=true;recovered_=false;return std::monostate{};
 }catch(...){readiness_.DisableAdapters();active_=false;return LaunchError::StorageUncertain;}
}
LaunchStatus EpochSupervisor::DrainLocked(const OperationId&op,const VerifiedHostBootTransition* reboot) noexcept {
 try{
  if(detail::AllZero(op))return LaunchError::InvalidPlan;
  active_=false;readiness_.DisableAdapters();launcher_.JoinStarts();
  auto snap=journal_.Snapshot();if(snap.epochs.empty())return LaunchError::NotFound;
  const auto index=snap.epochs.size()-1;
  if(snap.epochs.back().phase==LaunchEpochPhase::Closed){
   // A durable marker alone is insufficient on a new supervisor; recheck
   // inventory before exposing any successor capability.
   return launcher_.Reconcile(index);
  }
  if(gate_){auto begin=gate_->BeginDrain(op,DrainCause::Requested);if(!std::holds_alternative<std::monostate>(begin))return LaunchError::Busy;}
  auto phase=journal_.SetPhase(index,LaunchEpochPhase::Draining,op);if(!Ok(phase))return phase;
  if(manifest_&&manifest_->writable()){
   auto m=manifest_->snapshot();if(m.phase==ManifestPhase::Prepared||m.phase==ManifestPhase::Active){
    if(!Durable(manifest_->Transition(m.generation,manifest_->digest(),ManifestPhase::Draining,op)))return LaunchError::ManifestFailed;
   }
  }
  // The gate's commit leases drain before resource fencing. With actual
  // process-backed controllers this supplies the ingress-before-authority
  // exact-process exit check; the launcher adds the monotonic CID removal.
  if(gate_&&!std::holds_alternative<std::monostate>(gate_->FenceAndClose(op)))return LaunchError::FenceUnknown;
  auto fenced=reboot?launcher_.FenceAfterVerifiedBootTransition(index,op,*reboot):launcher_.Fence(index,op);if(!Ok(fenced))return fenced;
  if(reboot&&!Ok(ValidateHostAnchor(&reboot->new_clock())))return LaunchError::FenceUnknown;
  if(manifest_&&manifest_->writable()){
   auto m=manifest_->snapshot();if(m.phase!=ManifestPhase::Closed&&
     !Durable(manifest_->Transition(m.generation,manifest_->digest(),ManifestPhase::Closed,op)))return LaunchError::ManifestFailed;
  }
  auto closed=journal_.SetPhase(index,LaunchEpochPhase::Closed,op);if(!Ok(closed))return closed;
  return std::monostate{};
 }catch(...){return LaunchError::FenceUnknown;}
}
LaunchStatus EpochSupervisor::Drain(const OperationId&op) noexcept {std::lock_guard lock(mutex_);return DrainLocked(op);}
LaunchStatus EpochSupervisor::Recover(const OperationId&op) noexcept {
 std::lock_guard lock(mutex_);
 try{
 recovered_=false;
 if(owner_.mode()!=RuntimeOwnerMode::RecoveryRequired||!journal_.recovery_only())return LaunchError::InvalidState;
 if(!Ok(journal_.Validate()))return LaunchError::CorruptJournal;
 auto scan=BootstrapRecoveryReader::Read(owner_);
 auto* diagnostic=std::get_if<std::shared_ptr<const BootstrapRecoverySnapshot>>(&scan);
 if(!diagnostic||!*diagnostic||!(*diagnostic)->launch_journal||(*diagnostic)->issues_truncated)return LaunchError::CorruptJournal;
 const auto journal=journal_.Snapshot();
 const auto provenance=clock_.Provenance();
 if(cancel_.load()||!clock_.Healthy()||!std::holds_alternative<platform::ClockIdentity>(provenance))return LaunchError::IdentityUnavailable;
 const auto current=std::get<platform::ClockIdentity>(provenance);
 std::optional<VerifiedHostBootTransition> last_reboot;
 std::optional<std::array<std::uint8_t,32>> anchor_hash;
 if((*diagnostic)->launch_journal->revision!=journal.revision)return LaunchError::CorruptJournal;
 for(const auto& issue:(*diagnostic)->issues) {
  // Before any BootstrapStore mkdir, a valid durable create-intent history
  // can be the only epoch artifact. This narrowly allows that known crash
  // window; unknown/malformed/mutated artifacts remain blocking.
  if(issue.code!=RecoveryIssueCode::NoValidIntents||!(*diagnostic)->epochs.empty())return LaunchError::CorruptJournal;
 }
 for(const auto& artifact:(*diagnostic)->epochs) {
  const auto id=epoch_layout_v1::ParseEpochDirectoryName(artifact.directory_name);
  const auto entry=std::find_if(journal.epochs.begin(),journal.epochs.end(),[&](const auto&e){return id&&e.metadata.epoch_id==*id;});
  if(entry==journal.epochs.end()||!artifact.inventory)return LaunchError::CorruptJournal;
  const auto& inv=*artifact.inventory;
  if(inv.domain_id()!=journal.domain||inv.epoch_id()!=entry->metadata.epoch_id||inv.policy_digest()!=entry->metadata.policy_digest||
    inv.authority_incarnation()!=entry->metadata.authority_incarnation||inv.expected_clock_identity()!=entry->metadata.expected_clock_identity||
    inv.records().size()!=entry->records.size())return LaunchError::CorruptJournal;
  for(const auto& record:inv.records()) {
   const auto it=std::find_if(entry->records.begin(),entry->records.end(),[&](const auto&r){auto p=r.spec.participant;p.container_id=r.container_id;return p==record.planned;});
   if(it==entry->records.end()||(record.identity_recorded&&(!it->observed||record.pid!=it->observed->pid||record.pid_start_ticks!=it->observed->pid_start_ticks||record.clock_identity!=it->observed->clock_identity)))return LaunchError::CorruptJournal;
  }
  if(inv.expected_clock_identity().boot_uuid!=current.boot_uuid){
   if(!host_anchor_)return LaunchError::FenceUnknown;
   auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline))return LaunchError::FenceUnknown;
   auto verified=host_anchor_->VerifyTransition(inv,std::get<ControllerDeadline>(deadline).at,cancel_);
   auto* proof=std::get_if<VerifiedHostBootTransition>(&verified);
   if(!proof||proof->domain_id()!=journal.domain||proof->domain_id()!=inv.domain_id()||proof->old_epoch_id()!=inv.epoch_id()||
      proof->old_clock()!=inv.expected_clock_identity()||proof->new_clock()!=current||detail::AllZero(proof->anchor_hash())||
      (anchor_hash&&*anchor_hash!=proof->anchor_hash()))return LaunchError::FenceUnknown;
   anchor_hash=proof->anchor_hash();
   if(entry==std::prev(journal.epochs.end()))last_reboot=*proof;
  }else if(inv.expected_clock_identity()!=current)return LaunchError::IdentityUnavailable;
 }
 // A pending epoch without a validated bootstrap inventory cannot supply
 // historical reboot provenance, even if its launch journal is readable.
 if(!journal.epochs.empty()&&journal.epochs.back().metadata.expected_clock_identity!=current&&!last_reboot)return LaunchError::FenceUnknown;
 auto result=DrainLocked(op,last_reboot?&*last_reboot:nullptr);
 if(Ok(result)){
  auto deadline=MakeDefaultInspectDeadline(clock_);if(!std::holds_alternative<ControllerDeadline>(deadline))result=LaunchError::FenceUnknown;
  else {auto published=RecoveryCloseStore::Publish(owner_,**diagnostic,journal_.Snapshot(),clock_,last_reboot?&*last_reboot:nullptr,host_anchor_,std::get<ControllerDeadline>(deadline).at,cancel_);
   if(!std::holds_alternative<RecoveryCloseRecord>(published))result=LaunchError::StorageUncertain;}
 }
 if(Ok(result)&&last_reboot&&!Ok(ValidateHostAnchor(&current)))result=LaunchError::FenceUnknown;
 recovered_=Ok(result);return result;
 }catch(...){return LaunchError::FenceUnknown;}
}
LaunchStatus EpochSupervisor::StartSuccessor(const LaunchPlan&plan,const OperationId&op) noexcept {
 std::lock_guard lock(mutex_);
 try{
  auto snap=journal_.Snapshot();if(active_||snap.epochs.empty()||snap.epochs.back().phase!=LaunchEpochPhase::Closed||!Ok(journal_.Validate()))return LaunchError::RecoveryRequired;
  // Reconcile domain resources again immediately before minting the private
  // successor claim. Removed IDs may not be silently reintroduced.
  if(!Ok(launcher_.Reconcile(snap.epochs.size()-1)))return LaunchError::FenceUnknown;
  if(journal_.recovery_only()&&!recovered_)return LaunchError::RecoveryRequired;
  if(journal_.recovery_only()&&!std::holds_alternative<RecoveryCloseRecord>(RecoveryCloseStore::Read(owner_,snap.epochs.back().metadata.epoch_id)))return LaunchError::StorageUncertain;
  for(const auto&e:snap.epochs) {
   for(const auto&r:e.records) {
    if(r.phase!=LaunchRecordPhase::Removed&&r.phase!=LaunchRecordPhase::Registered&&r.phase!=LaunchRecordPhase::CreateKnownUnsent) {
     return LaunchError::FenceUnknown;
    }
   }
  }
  if(std::any_of(snap.epochs.begin(),snap.epochs.end(),[&](const auto&e){return e.metadata.epoch_id==plan.epoch.epoch_id;}))return LaunchError::InvalidPlan;
  if(!Ok(ValidateHostAnchor(&plan.epoch.expected_clock_identity)))return LaunchError::FenceUnknown;
  auto claim=owner_.ClaimFencedSuccessor(plan.epoch.epoch_id);
  if(!std::holds_alternative<InitialEpochClaim>(claim))return LaunchError::OwnerLost;
  bootstrap_.reset();binding_.reset();gate_.reset();manifest_.reset();
  return Start(std::move(std::get<InitialEpochClaim>(claim)),plan,op);
 }catch(...){return LaunchError::FenceUnknown;}
}
}  // namespace rateguard::supervisor
