#include "supervisor/witness_protocol.h"
#include "policy/canonical_codec.h"
#include <openssl/evp.h>
#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace rateguard::supervisor::witness_v1 {
namespace {
struct Failure { Error code; };
void Require(bool ok, Error e=Error::InvalidRequest) { if(!ok) throw Failure{e}; }
template<class T> T Take(Result<T> r) { if(auto* e=std::get_if<Error>(&r))throw Failure{*e}; return std::move(std::get<T>(r)); }
template<class T,class F> Result<T> Guard(F&& f) noexcept {
  try { return f(); } catch(const Failure& e) { return e.code; }
  catch(const std::bad_alloc&) { return Error::AllocationFailure; }
  catch(const std::length_error&) { return Error::ResourceLimit; }
  catch(...) { return Error::EncodingFailure; }
}
template<class A> bool Zero(const A& a) { return std::all_of(a.begin(),a.end(),[](auto b){return b==0;}); }
struct Writer {
  std::vector<std::uint8_t> b;
  std::size_t limit{kMaxRecordBytes};
  void Raw(std::span<const std::uint8_t> x) {
    Require(b.size()<=limit && x.size()<=limit-b.size(),Error::ResourceLimit);
    b.insert(b.end(),x.begin(),x.end());
  }
  template<std::size_t N> void Domain(const char (&s)[N]) { Raw({reinterpret_cast<const std::uint8_t*>(s),N}); }
  void U8(std::uint8_t n) { Raw({&n,1}); }
  void U32(std::uint32_t n) { std::array<std::uint8_t,4> a{};for(int i=3;i>=0;--i){a[static_cast<std::size_t>(i)]=static_cast<std::uint8_t>(n);n>>=8;}Raw(a); }
  void U64(std::uint64_t n) { std::array<std::uint8_t,8> a{};for(int i=7;i>=0;--i){a[static_cast<std::size_t>(i)]=static_cast<std::uint8_t>(n);n>>=8;}Raw(a); }
  void Text(std::string_view s) { Require(ValidIdentifier(s));U32(static_cast<std::uint32_t>(s.size()));Raw({reinterpret_cast<const std::uint8_t*>(s.data()),s.size()}); }
};
struct Reader {
  std::span<const std::uint8_t> b;std::size_t pos{};
  std::span<const std::uint8_t> Raw(std::size_t n) { Require(pos<=b.size()&&n<=b.size()-pos,Error::InvalidRecord);auto r=b.subspan(pos,n);pos+=n;return r; }
  template<std::size_t N> void Domain(const char (&s)[N]) { const auto v=Raw(N);Require(std::equal(v.begin(),v.end(),reinterpret_cast<const std::uint8_t*>(s)),Error::InvalidRecord); }
  std::uint8_t U8(){return Raw(1)[0];}
  std::uint32_t U32(){std::uint32_t n=0;for(auto x:Raw(4))n=(n<<8)|x;return n;}
  std::uint64_t U64(){std::uint64_t n=0;for(auto x:Raw(8))n=(n<<8)|x;return n;}
  template<std::size_t N> std::array<std::uint8_t,N> Array(){std::array<std::uint8_t,N> a{};const auto v=Raw(N);std::copy(v.begin(),v.end(),a.begin());return a;}
  std::string Text(){auto n=U32();Require(n>0&&n<=128,Error::InvalidRecord);const auto v=Raw(n);std::string s(v.begin(),v.end());Require(ValidIdentifier(s),Error::InvalidRecord);return s;}
  void End(){Require(pos==b.size(),Error::InvalidRecord);}
};
void CheckRequest(const StrictRequest& r) {
  Require(ValidBinding(r.binding)&&ValidIdentifier(r.tenant_id)&&ValidIdentifier(r.operation_id));
  Require(r.mode==policy::Mode::Strict,Error::UnsupportedMode);
  Require(r.version!=0&&!Zero(r.attempt_id)&&r.cost_units>0&&r.cost_units<=1'000'000'000ULL);
}
void CheckCommit(const StrictCommit& c) {
  CheckRequest(c.request);
  Require(c.before.tenant_id==c.request.tenant_id&&c.after.tenant_id==c.request.tenant_id);
  Require(c.before.version!=std::numeric_limits<std::uint64_t>::max()&&c.before.version+1==c.request.version&&c.after.version==c.request.version);
  Require(c.before.balance_subunits<=1'000'000'000ULL*kScale&&c.after.balance_subunits<=1'000'000'000ULL*kScale);
  Require(c.before.last_refill_ns<=c.commit_ns&&c.after.last_refill_ns==c.commit_ns);
  Require((c.outcome==Outcome::Allow&&!c.retry_ns)||(c.outcome==Outcome::Limited&&c.retry_ns&&*c.retry_ns>0));
}
Digest DomainHash(const char* domain,std::size_t n,std::span<const std::uint8_t> data) {
  Writer w;w.limit=data.size()+n;w.Raw({reinterpret_cast<const std::uint8_t*>(domain),n});w.Raw(data);return Take(Hash(w.b));
}
bool ClockValid(const platform::ClockIdentity& c) {
  return !Zero(c.boot_uuid)&&c.namespace_device!=0&&c.namespace_inode!=0&&c.clock_id==1&&c.monotonic_offset_nanoseconds<kScale&&c.boottime_offset_nanoseconds<kScale;
}
}  // namespace

bool ValidIdentifier(std::string_view s) noexcept {
  if(s.empty()||s.size()>128)return false;
  for(unsigned char c:s)if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c=='-'))return false;
  return true;
}
bool ValidBinding(const EpochBinding& b) noexcept {return !Zero(b.domain_id)&&!Zero(b.epoch_id)&&!Zero(b.authority_incarnation)&&!Zero(b.policy_digest);}
Result<Digest> Hash(std::span<const std::uint8_t> data) noexcept {
  return Guard<Digest>([&]{
    std::unique_ptr<EVP_MD,decltype(&EVP_MD_free)> md(EVP_MD_fetch(nullptr,"SHA256",nullptr),EVP_MD_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    Digest h{};unsigned int n=0;
    Require(md&&ctx&&EVP_DigestInit_ex(ctx.get(),md.get(),nullptr)==1&&EVP_DigestUpdate(ctx.get(),data.data(),data.size())==1&&EVP_DigestFinal_ex(ctx.get(),h.data(),&n)==1&&n==h.size(),Error::CryptoFailure);
    return h;
  });
}
Result<Digest> StateHash(const EpochBinding& b,const BucketImage& s) noexcept {
  return Guard<Digest>([&]{Require(ValidBinding(b)&&ValidIdentifier(s.tenant_id)&&s.balance_subunits<=1'000'000'000ULL*kScale);Writer w;w.Domain("RGWITNESS-STATE-V1");w.U32(1);w.Raw(b.epoch_id);w.Raw(b.policy_digest);w.Text(s.tenant_id);w.U64(s.version);w.U64(s.balance_subunits);w.U64(s.last_refill_ns);return Take(Hash(w.b));});
}
Result<Digest> RequestFingerprint(const StrictRequest& r) noexcept {
  return Guard<Digest>([&]{CheckRequest(r);Writer w;w.Domain("RGWITNESS-REQUEST-V1");w.U32(1);w.U32(1);w.Raw(r.binding.epoch_id);w.Text(r.tenant_id);w.U64(r.version);w.Raw(r.attempt_id);w.Text(r.operation_id);w.U64(r.cost_units);w.Raw(r.binding.policy_digest);w.Raw(r.previous_state_hash);return Take(Hash(w.b));});
}
Result<std::vector<std::uint8_t>> EncodePayload(const StrictCommit& c) noexcept {
  return Guard<std::vector<std::uint8_t>>([&]{CheckCommit(c);Writer w;w.Raw(c.request.binding.epoch_id);w.Text(c.request.tenant_id);w.U64(c.request.version);w.Raw(Take(RequestFingerprint(c.request)));w.U32(1);w.Raw(c.request.attempt_id);w.Text(c.request.operation_id);w.U64(c.request.cost_units);w.Raw(c.request.binding.policy_digest);w.Raw(c.request.previous_state_hash);w.U64(c.commit_ns);w.U64(c.before.balance_subunits);w.U64(c.before.last_refill_ns);w.U64(c.after.balance_subunits);w.U64(c.after.last_refill_ns);w.U32(static_cast<std::uint32_t>(c.outcome));w.U8(c.retry_ns?1:0);if(c.retry_ns)w.U64(*c.retry_ns);w.Raw(c.new_state_hash);return std::move(w.b);});
}
Result<StrictCommit> DecodePayload(std::span<const std::uint8_t> bytes,const EpochBinding& b) noexcept {
  return Guard<StrictCommit>([&]{Require(bytes.size()<=kMaxRecordBytes&&ValidBinding(b),Error::InvalidRecord);Reader r{bytes};StrictCommit c;c.request.binding=b;Require(r.Array<16>()==b.epoch_id,Error::WrongEpochOrPolicy);c.request.tenant_id=r.Text();c.request.version=r.U64();const auto fp=r.Array<32>();c.request.mode=static_cast<policy::Mode>(r.U32());c.request.attempt_id=r.Array<16>();c.request.operation_id=r.Text();c.request.cost_units=r.U64();Require(r.Array<32>()==b.policy_digest,Error::WrongEpochOrPolicy);c.request.previous_state_hash=r.Array<32>();c.commit_ns=r.U64();Require(c.request.version>0,Error::InvalidRecord);c.before={c.request.tenant_id,c.request.version-1,r.U64(),r.U64()};c.after={c.request.tenant_id,c.request.version,r.U64(),r.U64()};c.outcome=static_cast<Outcome>(r.U32());const auto flag=r.U8();Require(flag<=1,Error::InvalidRecord);if(flag)c.retry_ns=r.U64();c.new_state_hash=r.Array<32>();r.End();CheckCommit(c);Require(Take(RequestFingerprint(c.request))==fp,Error::FingerprintConflict);return c;});
}
Result<Digest> PayloadHash(const StrictCommit& c) noexcept {
  return Guard<Digest>([&]{const auto p=Take(EncodePayload(c));constexpr char d[]="RGWITNESS-PAYLOAD-V1";return DomainHash(d,sizeof(d),p);});
}
Result<EncodedRecord> EncodeRecord(const StrictCommit& c,std::uint64_t index,const Digest& previous) noexcept {
  return Guard<EncodedRecord>([&]{Require(index>0&&((index==1&&Zero(previous))||(index>1&&!Zero(previous))));const auto p=Take(EncodePayload(c));Require(p.size()<=kMaxRecordBytes-137,Error::ResourceLimit);const auto ph=Take(PayloadHash(c));Writer w;w.Domain("RGWITNESS-JOURNAL-V1");w.U32(static_cast<std::uint32_t>(112+p.size()));w.U32(1);w.U64(index);w.Raw(previous);w.U32(static_cast<std::uint32_t>(p.size()));w.Raw(p);w.Raw(ph);const auto hash=Take(Hash(w.b));w.Raw(hash);return EncodedRecord{std::move(w.b),index,hash,ph};});
}
Result<DecodedRecord> DecodeRecord(std::span<const std::uint8_t> bytes,const EpochBinding& binding) noexcept {
  return Guard<DecodedRecord>([&]{Require(bytes.size()>=137&&bytes.size()<=kMaxRecordBytes,Error::InvalidRecord);Reader r{bytes};r.Domain("RGWITNESS-JOURNAL-V1");Require(r.U32()==bytes.size()-25&&r.U32()==1,Error::InvalidRecord);DecodedRecord out;out.index=r.U64();out.previous_hash=r.Array<32>();Require(out.index>0&&((out.index==1&&Zero(out.previous_hash))||(out.index>1&&!Zero(out.previous_hash))),Error::ChainMismatch);const auto n=r.U32();Require(n<=kMaxRecordBytes-137,Error::InvalidRecord);const auto payload=r.Raw(n);out.payload_hash=r.Array<32>();out.record_hash=r.Array<32>();r.End();Require(Take(Hash(bytes.first(bytes.size()-32)))==out.record_hash,Error::InvalidRecord);constexpr char d[]="RGWITNESS-PAYLOAD-V1";Require(DomainHash(d,sizeof(d),payload)==out.payload_hash,Error::InvalidRecord);out.commit=Take(DecodePayload(payload,binding));return out;});
}
Result<std::vector<std::uint8_t>> EncodeHeader(const JournalHeader& h) noexcept {
  return Guard<std::vector<std::uint8_t>>([&]{Require(ValidBinding(h.binding),Error::InvalidHeader);Writer w;w.Domain("RGWITNESS-FILE-V1");w.U32(156);w.U32(1);w.Raw(h.binding.domain_id);w.Raw(h.binding.epoch_id);w.Raw(h.binding.authority_incarnation);w.Raw(h.binding.policy_digest);w.U64(h.genesis_ns);w.Raw(h.genesis_root);constexpr char d[]="RGWITNESS-FILEHEADER-V1";w.Raw(DomainHash(d,sizeof(d),w.b));Require(w.b.size()==kFileHeaderBytes,Error::EncodingFailure);return std::move(w.b);});
}
Result<JournalHeader> DecodeHeader(std::span<const std::uint8_t> bytes) noexcept {
  return Guard<JournalHeader>([&]{Require(bytes.size()==kFileHeaderBytes,Error::InvalidHeader);Reader r{bytes};r.Domain("RGWITNESS-FILE-V1");Require(r.U32()==156&&r.U32()==1,Error::InvalidHeader);JournalHeader h;h.binding.domain_id=r.Array<16>();h.binding.epoch_id=r.Array<16>();h.binding.authority_incarnation=r.Array<16>();h.binding.policy_digest=r.Array<32>();h.genesis_ns=r.U64();h.genesis_root=r.Array<32>();auto hash=r.Array<32>();r.End();constexpr char d[]="RGWITNESS-FILEHEADER-V1";Require(ValidBinding(h.binding)&&DomainHash(d,sizeof(d),bytes.first(bytes.size()-32))==hash,Error::InvalidHeader);return h;});
}
Result<GenesisSeed> GenesisSeed::Create(std::shared_ptr<const policy::PolicySnapshot> p,const Id16& domain,platform::IClock& clock) noexcept {
  return Guard<GenesisSeed>([&]{Require(p&&!Zero(domain));Require(p->mode()==policy::Mode::Strict,Error::UnsupportedMode);Require(!p->tenants().empty()&&p->tenants().size()<=10'000,Error::ResourceLimit);
    Require(clock.Healthy(),Error::ClockUnavailable);const auto prov=clock.Provenance();const auto* identity=std::get_if<platform::ClockIdentity>(&prov);Require(identity&&ClockValid(*identity),Error::ClockUnavailable);const auto now=clock.Now();const auto* time=std::get_if<platform::MonoNanos>(&now);Require(time&&clock.Healthy(),Error::ClockUnavailable);const auto after=clock.Provenance();const auto* after_id=std::get_if<platform::ClockIdentity>(&after);Require(after_id&&*after_id==*identity,Error::ClockUnavailable);
    const auto digest=policy::CanonicalPolicyCodec::Digest(*p);const auto* pd=std::get_if<Digest>(&digest);Require(pd!=nullptr,Error::CryptoFailure);JournalHeader h{{domain,p->epoch_id(),p->authority_incarnation(),*pd},time->value,{}};Require(ValidBinding(h.binding));
    std::vector<const policy::TenantPolicy*> sorted;sorted.reserve(p->tenants().size());for(const auto& tenant:p->tenants())sorted.push_back(&tenant);std::sort(sorted.begin(),sorted.end(),[](auto* a,auto* b){return a->tenant_id<b->tenant_id;});Writer genesis;genesis.limit=25+32*sorted.size();genesis.Domain("RGWITNESS-GENESIS-V1");genesis.U32(static_cast<std::uint32_t>(sorted.size()));for(const auto* t:sorted){Require(t->capacity_units>0&&t->capacity_units<=1'000'000'000ULL&&t->rate_units_per_second>0&&t->rate_units_per_second<=1'000'000'000ULL);genesis.Raw(Take(StateHash(h.binding,{t->tenant_id,0,t->initial_balance_subunits(),h.genesis_ns})));}h.genesis_root=Take(Hash(genesis.b));
    const auto final_provenance = clock.Provenance();
    const auto* final_identity = std::get_if<platform::ClockIdentity>(&final_provenance);
    Require(clock.Healthy() && final_identity && *final_identity == *identity, Error::ClockUnavailable);
    return GenesisSeed{std::move(p),h,*identity};
  });
}
Result<std::size_t> MaxEncodedRecordBytes(const StrictRequest& request) noexcept {
  return Guard<std::size_t>([&] {
    CheckRequest(request);
    const std::size_t bound=378+request.tenant_id.size()+request.operation_id.size();
    Require(bound<=kMaxRecordBytes,Error::ResourceLimit);
    return bound;
  });
}

Result<Digest> GenesisRoot(const policy::PolicySnapshot& policy,
                          const EpochBinding& binding,std::uint64_t genesis_ns) noexcept {
  return Guard<Digest>([&] {
    Require(ValidBinding(binding)&&policy.mode()==policy::Mode::Strict&&
      policy.epoch_id()==binding.epoch_id&&policy.authority_incarnation()==binding.authority_incarnation,
      Error::WrongEpochOrPolicy);
    const auto digest=policy::CanonicalPolicyCodec::Digest(policy);
    const auto* pd=std::get_if<Digest>(&digest);
    Require(pd&&*pd==binding.policy_digest,Error::WrongEpochOrPolicy);
    Require(!policy.tenants().empty()&&policy.tenants().size()<=10'000,Error::ResourceLimit);
    std::vector<const policy::TenantPolicy*> tenants;
    tenants.reserve(policy.tenants().size());
    for(const auto& t:policy.tenants())tenants.push_back(&t);
    std::sort(tenants.begin(),tenants.end(),[](auto* a,auto* b){return a->tenant_id<b->tenant_id;});
    Writer w;w.limit=25+32*tenants.size();w.Domain("RGWITNESS-GENESIS-V1");
    w.U32(static_cast<std::uint32_t>(tenants.size()));
    for(const auto* t:tenants)w.Raw(Take(StateHash(binding,
      {t->tenant_id,0,t->initial_balance_subunits(),genesis_ns})));
    return Take(Hash(w.b));
  });
}
}  // namespace rateguard::supervisor::witness_v1
