#include "supervisor/witness_wire.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::supervisor::witness_ipc_v1;
using namespace rateguard::supervisor::witness_v1;
int failures = 0;
#define CHECK(x) do { if (!(x)) { std::cerr << __FILE__ << ':' << __LINE__ << " CHECK failed: " #x "\n"; ++failures; } } while (false)

template <std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t v) {
  std::array<std::uint8_t, N> out{};
  out.fill(v);
  return out;
}

void Put16(std::vector<std::uint8_t>& b, std::size_t at, std::uint16_t x) {
  b.at(at) = static_cast<std::uint8_t>(x >> 8);
  b.at(at + 1) = static_cast<std::uint8_t>(x);
}
void Put32(std::vector<std::uint8_t>& b, std::size_t at, std::uint32_t x) {
  for (int i = 0; i < 4; ++i) b.at(at + static_cast<std::size_t>(i)) = static_cast<std::uint8_t>(x >> (24 - 8 * i));
}
void Put64(std::vector<std::uint8_t>& b, std::size_t at, std::uint64_t x) {
  for (int i = 0; i < 8; ++i) b.at(at + static_cast<std::size_t>(i)) = static_cast<std::uint8_t>(x >> (56 - 8 * i));
}

std::vector<std::uint8_t> IndependentFrame(std::uint16_t op, std::uint16_t flags,
                                           std::uint64_t correlation, std::uint64_t deadline,
                                           std::span<const std::uint8_t> payload = {}) {
  std::vector<std::uint8_t> b(32 + payload.size(), 0);
  Put32(b, 0, 0x44524757U); Put16(b, 4, 1); Put16(b, 6, op);
  Put16(b, 8, flags); Put16(b, 10, 0); Put32(b, 12, static_cast<std::uint32_t>(b.size()));
  Put64(b, 16, correlation); Put64(b, 24, deadline);
  std::copy(payload.begin(), payload.end(), b.begin() + 32);
  return b;
}

void TestGoldenFrameAgainstIndependentEncoding() {
  Packet p{Opcode::Commit, true, 0x0102030405060708ULL,
           rateguard::platform::MonoNanos{0x1112131415161718ULL}, {0xaa, 0xbb}};
  const auto encoded = EncodePacket(p);
  const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&encoded);
  CHECK(bytes != nullptr);
  if (!bytes) return;
  const auto oracle = IndependentFrame(2, 1, p.correlation_id, p.deadline.value,
                                       std::array<std::uint8_t, 2>{0xaa, 0xbb});
  CHECK(*bytes == oracle);
  const auto decoded = DecodePacket(oracle);
  const auto* roundtrip = std::get_if<Packet>(&decoded);
  CHECK(roundtrip != nullptr);
  if (roundtrip) {
    CHECK(roundtrip->opcode == Opcode::Commit);
    CHECK(roundtrip->response);
    CHECK(roundtrip->correlation_id == p.correlation_id);
    CHECK(roundtrip->deadline.value == p.deadline.value);
    CHECK(roundtrip->payload == std::vector<std::uint8_t>({0xaa, 0xbb}));
  }
}

void TestResolutionHasDistinctOpcodeWithoutReinterpretingQueryAck() {
  const std::array<std::uint8_t,3> payload{0x11,0x22,0x33};
  const auto raw=IndependentFrame(5,0,42,100,payload);
  const auto decoded=DecodePacket(raw);
  CHECK(std::holds_alternative<Packet>(decoded));
  if(const auto* packet=std::get_if<Packet>(&decoded)) {
    CHECK(packet->opcode==Opcode::ResolveTimedOutCommit);
    CHECK(packet->opcode!=Opcode::QueryAck&&packet->opcode!=Opcode::Commit);
    CHECK(!packet->response&&packet->correlation_id==42&&packet->deadline.value==100);
    const auto encoded=EncodePacket(*packet);
    CHECK(std::holds_alternative<std::vector<std::uint8_t>>(encoded));
    if(const auto* bytes=std::get_if<std::vector<std::uint8_t>>(&encoded))CHECK(*bytes==raw);
  }
  CHECK(std::get<Packet>(DecodePacket(IndependentFrame(3,0,42,100))).opcode==Opcode::QueryAck);
}

void TestPacketMalformedBoundaries() {
  const auto valid = IndependentFrame(1, 0, 7, 100);
  CHECK(std::holds_alternative<Packet>(DecodePacket(valid)));

  auto malformed = valid;
  malformed[0] ^= 1;
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::BadMagic);
  malformed = valid; Put16(malformed, 4, 2);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::UnsupportedVersion);
  malformed = valid; Put16(malformed, 6, 6);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::UnknownOpcode);
  malformed = valid; Put16(malformed, 8, 2);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::InvalidValue);
  malformed = valid; Put16(malformed, 10, 1);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::InvalidValue);
  malformed = valid; Put32(malformed, 12, 31);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::InvalidLength);
  malformed = valid; Put64(malformed, 16, 0);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::InvalidValue);
  malformed = valid; Put64(malformed, 24, 0);
  CHECK(std::get<WireError>(DecodePacket(malformed)) == WireError::InvalidValue);
  CHECK(std::get<WireError>(DecodePacket(std::span<const std::uint8_t>(valid).first(31))) == WireError::TooShort);
  auto trailing = valid; trailing.push_back(0); // length must describe the complete seqpacket frame
  CHECK(std::get<WireError>(DecodePacket(trailing)) == WireError::InvalidLength);

  std::vector<std::uint8_t> too_large(kMaxPacketBytes + 1, 0);
  CHECK(std::get<WireError>(DecodePacket(too_large)) == WireError::TooLarge);
  Packet oversize{Opcode::Validate, false, 1, rateguard::platform::MonoNanos{1},
                  std::vector<std::uint8_t>(kMaxPacketBytes - 31, 0)};
  CHECK(std::get<WireError>(EncodePacket(oversize)) == WireError::InvalidValue);
  CHECK(std::get<WireError>(EncodePacket(Packet{static_cast<Opcode>(0), false, 1,
      rateguard::platform::MonoNanos{1}, {}})) == WireError::InvalidValue);
}

void TestStrictRequestPayloadBindingAndVersion() {
  EpochBinding binding{Fill<16>(0x11), Fill<16>(0x22), Fill<16>(0x33), Fill<32>(0x44)};
  StrictRequest request{binding, rateguard::policy::Mode::Strict, "tenant-a", 1,
                        Fill<16>(0x55), "read", 2, Fill<32>(0x66)};
  BucketImage before{"tenant-a", 0, 2'000'000'000ULL, 123};
  const auto encoded = EncodeStrictRequest(request, before);
  const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&encoded);
  CHECK(bytes != nullptr);
  if (!bytes) return;
  const auto decoded = DecodeStrictRequest(*bytes, binding);
  const auto* pair = std::get_if<std::pair<StrictRequest, BucketImage>>(&decoded);
  CHECK(pair != nullptr);
  if (pair) {
    CHECK(pair->first.binding == binding);
    CHECK(pair->first.tenant_id == "tenant-a");
    CHECK(pair->first.operation_id == "read");
    CHECK(pair->first.version == 1);
    CHECK(pair->first.cost_units == 2);
    CHECK(pair->second == before);
  }
  auto wrong_binding = binding; wrong_binding.epoch_id[0] ^= 1;
  CHECK(std::get<WireError>(DecodeStrictRequest(*bytes, wrong_binding)) == WireError::InvalidValue);

  auto trailing = *bytes; trailing.push_back(0);
  CHECK(std::get<WireError>(DecodeStrictRequest(trailing, binding)) == WireError::TrailingBytes);
  request.mode = rateguard::policy::Mode::Credit;
  CHECK(std::get<WireError>(EncodeStrictRequest(request, before)) == WireError::InvalidValue);
  request.mode = rateguard::policy::Mode::Strict;
  request.version = 2;
  const auto inconsistent = EncodeStrictRequest(request, before);
  CHECK(std::holds_alternative<std::vector<std::uint8_t>>(inconsistent));
  if (const auto* v = std::get_if<std::vector<std::uint8_t>>(&inconsistent))
    CHECK(std::get<WireError>(DecodeStrictRequest(*v, binding)) == WireError::InvalidValue);
}

void TestTypedResponsePayloadsRejectAmbiguity() {
  using rateguard::authority::WitnessFailure;
  using rateguard::authority::WitnessQuery;
  using rateguard::authority::WitnessQueryState;
  using rateguard::v1::contract::Commitment;
  WitnessFailure failure{Error::TimedOut, Commitment::Possible,
      rateguard::authority::WitnessFailureStage::AfterResponseDeadline,3,79,127};
  failure.process_failure_reason=rateguard::platform::LinuxProcessReason::DeadlineExpired;
  const auto encoded_failure = EncodeFailure(failure);
  const auto* failure_bytes = std::get_if<std::vector<std::uint8_t>>(&encoded_failure);
  CHECK(failure_bytes && failure_bytes->size() == 2);
  if (failure_bytes) {
    auto decoded = DecodeFailure(*failure_bytes);
    CHECK(std::holds_alternative<WitnessFailure>(decoded));
    CHECK(std::get<WitnessFailure>(decoded).code == failure.code);
    CHECK(std::get<WitnessFailure>(decoded).commitment == failure.commitment);
    // Local diagnostic additions must never change the two-byte wire record.
    CHECK(std::get<WitnessFailure>(decoded).stage ==
          rateguard::authority::WitnessFailureStage::Unspecified);
    CHECK(std::get<WitnessFailure>(decoded).before_send_250us == 0);
    CHECK(std::get<WitnessFailure>(decoded).response_250us == 0);
    CHECK(std::get<WitnessFailure>(decoded).after_response_250us == 0);
    CHECK(!std::get<WitnessFailure>(decoded).process_failure_reason); // Remote cannot assert a local timeout reason.
    auto extra = *failure_bytes; extra.push_back(0);
    CHECK(std::get<WireError>(DecodeFailure(extra)) == WireError::InvalidLength);
    auto unknown = *failure_bytes; unknown[0] = 0xff;
    CHECK(std::get<WireError>(DecodeFailure(unknown)) == WireError::InvalidValue);
  }
  const auto not_found = EncodeQuery(WitnessQuery{WitnessQueryState::NotFound, std::nullopt});
  const auto* query_bytes = std::get_if<std::vector<std::uint8_t>>(&not_found);
  CHECK(query_bytes && *query_bytes == std::vector<std::uint8_t>{2});
  if (query_bytes) {
    CHECK(std::get<WitnessQuery>(DecodeQuery(*query_bytes)).state == WitnessQueryState::NotFound);
    auto extra = *query_bytes; extra.push_back(0);
    CHECK(std::get<WireError>(DecodeQuery(extra)) == WireError::TrailingBytes);
  }
  CHECK(std::get<WireError>(EncodeQuery(WitnessQuery{WitnessQueryState::Durable, std::nullopt})) == WireError::InvalidValue);
}
}

int main() {
  TestGoldenFrameAgainstIndependentEncoding();
  TestResolutionHasDistinctOpcodeWithoutReinterpretingQueryAck();
  TestPacketMalformedBoundaries();
  TestStrictRequestPayloadBindingAndVersion();
  TestTypedResponsePayloadsRejectAmbiguity();
  if (failures) std::cerr << failures << " independent witness IPC checks failed\n";
  return failures ? 1 : 0;
}

