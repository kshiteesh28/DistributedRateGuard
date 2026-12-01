#include "supervisor/witness_wire.h"

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <string>

namespace rateguard::supervisor::witness_ipc_v1 {
namespace {
using Bytes = std::vector<std::uint8_t>;
using Commit = witness_v1::StrictCommit;
using Request = witness_v1::StrictRequest;
using Image = witness_v1::BucketImage;
constexpr std::size_t kFrameHeaderBytes = 32;
constexpr std::size_t kBindingBytes = 80;
constexpr std::size_t kMaxIdentifierBytes = 128;

class Writer final {
 public:
  explicit Writer(std::size_t reserve) { bytes_.reserve(reserve); }
  void U8(std::uint8_t x) { bytes_.push_back(x); }
  void U16(std::uint16_t x) { for (int s = 8; s >= 0; s -= 8) U8(static_cast<std::uint8_t>(x >> s)); }
  void U32(std::uint32_t x) { for (int s = 24; s >= 0; s -= 8) U8(static_cast<std::uint8_t>(x >> s)); }
  void U64(std::uint64_t x) { for (int s = 56; s >= 0; s -= 8) U8(static_cast<std::uint8_t>(x >> s)); }
  void Raw(std::span<const std::uint8_t> bytes) { bytes_.insert(bytes_.end(), bytes.begin(), bytes.end()); }
  void Text(std::string_view text) {
    U16(static_cast<std::uint16_t>(text.size()));
    bytes_.insert(bytes_.end(), text.begin(), text.end());
  }
  Bytes Take() && { return std::move(bytes_); }
 private:
  Bytes bytes_;
};

class Reader final {
 public:
  explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}
  std::uint8_t U8() { Need(1); return bytes_[offset_++]; }
  std::uint16_t U16() { std::uint16_t x=0; for(int i=0;i<2;++i)x=static_cast<std::uint16_t>((x<<8)|U8()); return x; }
  std::uint32_t U32() { std::uint32_t x=0; for(int i=0;i<4;++i)x=(x<<8)|U8(); return x; }
  std::uint64_t U64() { std::uint64_t x=0; for(int i=0;i<8;++i)x=(x<<8)|U8(); return x; }
  template<std::size_t N> std::array<std::uint8_t,N> Array() {
    Need(N); std::array<std::uint8_t,N> x{}; std::copy_n(bytes_.begin()+static_cast<std::ptrdiff_t>(offset_),N,x.begin()); offset_+=N; return x;
  }
  Bytes Raw(std::size_t n) { Need(n); Bytes x(bytes_.begin()+static_cast<std::ptrdiff_t>(offset_),bytes_.begin()+static_cast<std::ptrdiff_t>(offset_+n)); offset_+=n; return x; }
  std::string Text() {
    const auto n=U16(); if(n==0||n>kMaxIdentifierBytes) Fail(WireError::InvalidValue);
    Need(n); std::string x(reinterpret_cast<const char*>(bytes_.data()+offset_),n); offset_+=n;
    if(!witness_v1::ValidIdentifier(x)) Fail(WireError::InvalidValue);
    return x;
  }
  void End() const { if(offset_!=bytes_.size()) Fail(WireError::TrailingBytes); }
 private:
  [[noreturn]] static void Fail(WireError e) { throw e; }
  void Need(std::size_t n) const { if(n>bytes_.size()-offset_) Fail(WireError::InvalidLength); }
  std::span<const std::uint8_t> bytes_; std::size_t offset_{};
};

template<class T,class F>
std::variant<T,WireError> Guard(F&& f) noexcept {
  try { return f(); }
  catch(WireError e) { return e; }
  catch(const std::bad_alloc&) { return WireError::AllocationFailure; }
  catch(...) { return WireError::InvalidValue; }
}

void WriteBinding(Writer& w,const witness_v1::EpochBinding& b) {
  w.Raw(b.domain_id); w.Raw(b.epoch_id); w.Raw(b.authority_incarnation); w.Raw(b.policy_digest);
}
witness_v1::EpochBinding ReadBinding(Reader& r) {
  return {r.Array<16>(),r.Array<16>(),r.Array<16>(),r.Array<32>()};
}
void WriteRequest(Writer& w,const Request& q) {
  w.U32(static_cast<std::uint32_t>(q.mode)); w.Text(q.tenant_id); w.U64(q.version);
  w.Raw(q.attempt_id); w.Text(q.operation_id); w.U64(q.cost_units); w.Raw(q.previous_state_hash);
}
Request ReadRequest(Reader& r,const witness_v1::EpochBinding& b) {
  Request q; q.binding=b; q.mode=static_cast<policy::Mode>(r.U32()); q.tenant_id=r.Text(); q.version=r.U64();
  q.attempt_id=r.Array<16>(); q.operation_id=r.Text(); q.cost_units=r.U64(); q.previous_state_hash=r.Array<32>();
  if(q.mode!=policy::Mode::Strict||q.version==0||q.cost_units==0) throw WireError::InvalidValue;
  return q;
}
void WriteImage(Writer& w,const Image& image) {
  w.U64(image.version); w.U64(image.balance_subunits); w.U64(image.last_refill_ns);
}
Image ReadImage(Reader& r,std::string tenant) {
  return {std::move(tenant),r.U64(),r.U64(),r.U64()};
}

std::variant<Bytes,WireError> EncodeReceiptFields(const authority::WitnessReceipt& r) noexcept {
  return Guard<Bytes>([&]{
    if(!witness_v1::ValidBinding(r.binding)||!witness_v1::ValidIdentifier(r.tenant_id)||r.version==0||r.journal_index==0)
      throw WireError::InvalidValue;
    Writer w(194+r.tenant_id.size()); WriteBinding(w,r.binding); w.Text(r.tenant_id); w.U64(r.version);
    w.Raw(r.fingerprint); w.Raw(r.payload_hash); w.U64(r.journal_index); w.Raw(r.record_hash); return std::move(w).Take();
  });
}

}  // namespace

PacketResult DecodePacket(std::span<const std::uint8_t> bytes) noexcept {
  return Guard<Packet>([&]{
    if(bytes.size()<kFrameHeaderBytes) throw WireError::TooShort;
    if(bytes.size()>kMaxPacketBytes) throw WireError::TooLarge;
    Reader r(bytes); if(r.U32()!=kMagic) throw WireError::BadMagic;
    if(r.U16()!=kVersion) throw WireError::UnsupportedVersion;
    const auto raw_op=r.U16(); if(raw_op<1||raw_op>4) throw WireError::UnknownOpcode;
    const auto flags=r.U16(); if(flags>1||r.U16()!=0) throw WireError::InvalidValue;
    const auto length=r.U32(); if(length!=bytes.size()) throw WireError::InvalidLength;
    Packet packet; packet.opcode=static_cast<Opcode>(raw_op); packet.response=flags==1;
    packet.correlation_id=r.U64(); packet.deadline.value=r.U64();
    if(packet.correlation_id==0||packet.deadline.value==0) throw WireError::InvalidValue;
    packet.payload=r.Raw(bytes.size()-kFrameHeaderBytes); r.End(); return packet;
  });
}

std::variant<Bytes,WireError> EncodePacket(const Packet& packet) noexcept {
  return Guard<Bytes>([&]{
    const auto op=static_cast<std::uint16_t>(packet.opcode);
    if(op<1||op>4||packet.correlation_id==0||packet.deadline.value==0||
       packet.payload.size()>kMaxPacketBytes-kFrameHeaderBytes) throw WireError::InvalidValue;
    Writer w(kFrameHeaderBytes+packet.payload.size()); w.U32(kMagic); w.U16(kVersion); w.U16(op);
    w.U16(packet.response?1:0); w.U16(0); w.U32(static_cast<std::uint32_t>(kFrameHeaderBytes+packet.payload.size()));
    w.U64(packet.correlation_id); w.U64(packet.deadline.value); w.Raw(packet.payload); return std::move(w).Take();
  });
}

std::variant<Bytes,WireError> EncodeStrictRequest(const Request& request,const Image& before) noexcept {
  return Guard<Bytes>([&]{
    if(!witness_v1::ValidBinding(request.binding)||request.mode!=policy::Mode::Strict||
       request.tenant_id!=before.tenant_id||!witness_v1::ValidIdentifier(request.tenant_id)||
       !witness_v1::ValidIdentifier(request.operation_id)||request.version==0||request.cost_units==0)
      throw WireError::InvalidValue;
    Writer w(kBindingBytes+4+2+request.tenant_id.size()+8+16+2+request.operation_id.size()+8+32+24);
    WriteBinding(w,request.binding); WriteRequest(w,request); WriteImage(w,before); return std::move(w).Take();
  });
}

std::variant<std::pair<Request,Image>,WireError> DecodeStrictRequest(
    std::span<const std::uint8_t> bytes,const witness_v1::EpochBinding& expected) noexcept {
  return Guard<std::pair<Request,Image>>([&]{
    Reader r(bytes); const auto binding=ReadBinding(r); if(binding!=expected) throw WireError::InvalidValue;
    auto request=ReadRequest(r,binding); auto image=ReadImage(r,request.tenant_id); r.End();
    if(image.version==std::numeric_limits<std::uint64_t>::max()||image.version+1!=request.version)
      throw WireError::InvalidValue;
    return std::pair<Request,Image>{std::move(request),std::move(image)};
  });
}

std::variant<Bytes,WireError> EncodeStrictCommit(const Commit& commit) noexcept {
  return Guard<Bytes>([&]{
    if(!witness_v1::ValidBinding(commit.request.binding)) throw WireError::InvalidValue;
    const auto encoded=witness_v1::EncodePayload(commit);
    const auto* payload=std::get_if<Bytes>(&encoded); if(!payload) throw WireError::InvalidValue;
    Writer w(kBindingBytes+payload->size()); WriteBinding(w,commit.request.binding); w.Raw(*payload); return std::move(w).Take();
  });
}

std::variant<Commit,WireError> DecodeStrictCommit(std::span<const std::uint8_t> bytes,
    const witness_v1::EpochBinding& expected) noexcept {
  return Guard<Commit>([&]{
    if(bytes.size()<kBindingBytes) throw WireError::InvalidLength;
    Reader r(bytes); if(ReadBinding(r)!=expected) throw WireError::InvalidValue;
    const auto payload=r.Raw(bytes.size()-kBindingBytes); r.End();
    const auto decoded=witness_v1::DecodePayload(payload,expected);
    const auto* commit=std::get_if<Commit>(&decoded); if(!commit) throw WireError::InvalidValue;
    return *commit;
  });
}

std::variant<Bytes,WireError> EncodeFailure(const authority::WitnessFailure& failure) noexcept {
  return Guard<Bytes>([&]{
    if(static_cast<std::uint8_t>(failure.code)>static_cast<std::uint8_t>(witness_v1::Error::ChainMismatch)||
       static_cast<std::uint8_t>(failure.commitment)>static_cast<std::uint8_t>(v1::contract::Commitment::Committed))
      throw WireError::InvalidValue;
    return Bytes{static_cast<std::uint8_t>(failure.code),static_cast<std::uint8_t>(failure.commitment)};
  });
}
std::variant<authority::WitnessFailure,WireError> DecodeFailure(std::span<const std::uint8_t> bytes) noexcept {
  return Guard<authority::WitnessFailure>([&]{
    if(bytes.size()!=2) throw WireError::InvalidLength;
    Reader r(bytes); const auto code=r.U8(), commitment=r.U8(); r.End();
    if(code>static_cast<std::uint8_t>(witness_v1::Error::ChainMismatch)||
       commitment>static_cast<std::uint8_t>(v1::contract::Commitment::Committed)) throw WireError::InvalidValue;
    return authority::WitnessFailure{static_cast<witness_v1::Error>(code),static_cast<v1::contract::Commitment>(commitment)};
  });
}

std::variant<Bytes,WireError> EncodePermit(const authority::WitnessPermit& permit) noexcept {
  return Guard<Bytes>([&]{
    if(permit.token==0||!witness_v1::ValidBinding(permit.request.binding)||!witness_v1::ValidIdentifier(permit.request.tenant_id))
      throw WireError::InvalidValue;
    Writer w(8+32); w.U64(permit.token); w.Raw(permit.fingerprint); return std::move(w).Take();
  });
}
std::variant<authority::WitnessPermit,WireError> DecodePermit(std::span<const std::uint8_t> bytes,
    const Request& request) noexcept {
  return Guard<authority::WitnessPermit>([&]{
    if(bytes.size()!=40) throw WireError::InvalidLength;
    Reader r(bytes); authority::WitnessPermit permit; permit.token=r.U64(); permit.request=request;
    permit.fingerprint=r.Array<32>(); r.End();
    const auto fp=witness_v1::RequestFingerprint(request);
    const auto* expected=std::get_if<witness_v1::Digest>(&fp);
    if(permit.token==0||expected==nullptr||permit.fingerprint!=*expected) throw WireError::InvalidValue;
    return permit;
  });
}

std::variant<Bytes,WireError> EncodeReceipt(const authority::WitnessReceipt& receipt) noexcept {
  return EncodeReceiptFields(receipt);
}
std::variant<authority::WitnessReceipt,WireError> DecodeReceipt(std::span<const std::uint8_t> bytes) noexcept {
  return Guard<authority::WitnessReceipt>([&]{
    Reader r(bytes); authority::WitnessReceipt receipt; receipt.binding=ReadBinding(r);
    receipt.tenant_id=r.Text(); receipt.version=r.U64(); receipt.fingerprint=r.Array<32>();
    receipt.payload_hash=r.Array<32>(); receipt.journal_index=r.U64(); receipt.record_hash=r.Array<32>(); r.End();
    if(!witness_v1::ValidBinding(receipt.binding)||receipt.version==0||receipt.journal_index==0)
      throw WireError::InvalidValue;
    return receipt;
  });
}

std::variant<Bytes,WireError> EncodeQuery(const authority::WitnessQuery& query) noexcept {
  return Guard<Bytes>([&]{
    Writer w(kMaxPacketBytes-kFrameHeaderBytes);
    switch(query.state) {
      case authority::WitnessQueryState::Durable:
        if(!query.receipt) throw WireError::InvalidValue;
        { auto r=EncodeReceipt(*query.receipt); const auto* bytes=std::get_if<Bytes>(&r); if(!bytes) throw WireError::InvalidValue;
          w.U8(1); w.Raw(*bytes); }
        break;
      case authority::WitnessQueryState::NotFound: if(query.receipt) throw WireError::InvalidValue; w.U8(2); break;
      case authority::WitnessQueryState::Unknown: if(query.receipt) throw WireError::InvalidValue; w.U8(3); break;
      default: throw WireError::InvalidValue;
    }
    return std::move(w).Take();
  });
}
std::variant<authority::WitnessQuery,WireError> DecodeQuery(std::span<const std::uint8_t> bytes) noexcept {
  return Guard<authority::WitnessQuery>([&]{
    Reader r(bytes); const auto state=r.U8(); authority::WitnessQuery query;
    if(state==1) { const auto rest=r.Raw(bytes.size()-1); auto receipt=DecodeReceipt(rest);
      const auto* value=std::get_if<authority::WitnessReceipt>(&receipt); if(!value) throw WireError::InvalidValue;
      query.state=authority::WitnessQueryState::Durable; query.receipt=*value;
    } else if(state==2) { query.state=authority::WitnessQueryState::NotFound; r.End(); }
    else if(state==3) { query.state=authority::WitnessQueryState::Unknown; r.End(); }
    else throw WireError::InvalidValue;
    return query;
  });
}

}  // namespace rateguard::supervisor::witness_ipc_v1
