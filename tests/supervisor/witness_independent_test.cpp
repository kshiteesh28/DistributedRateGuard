#include "supervisor/witness_protocol.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <variant>
#include <vector>

namespace {
using namespace rateguard::supervisor::witness_v1;
int failures = 0;
#define CHECK(expr) do { if (!(expr)) { std::cerr << __FILE__ << ':' << __LINE__ \
  << ": CHECK failed: " #expr "\n"; ++failures; } } while (false)

template<std::size_t N>
std::array<std::uint8_t, N> Fill(std::uint8_t value) {
  std::array<std::uint8_t, N> out{};
  out.fill(value);
  return out;
}
std::vector<std::uint8_t> FromHex(std::string_view text) {
  std::vector<std::uint8_t> out;
  if (text.size() % 2 != 0) return out;
  out.reserve(text.size() / 2);
  auto digit = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const int hi = digit(text[i]);
    const int lo = digit(text[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}
template<std::size_t N>
std::array<std::uint8_t, N> ArrayFromHex(std::string_view text) {
  const auto bytes = FromHex(text);
  std::array<std::uint8_t, N> result{};
  if (bytes.size() == result.size()) std::copy(bytes.begin(), bytes.end(), result.begin());
  else CHECK(false);
  return result;
}
std::vector<std::uint8_t> Bytes(const auto& value) {
  return {value.begin(), value.end()};
}

const EpochBinding kBinding{Fill<16>(1), Fill<16>(2), Fill<16>(3), Fill<32>(4)};
const Digest kBeforeHash = ArrayFromHex<32>(
    "b037cf96078291bcce614b83e8535a862172e3953510870a39fc541ac17736dd");
const Digest kFingerprint = ArrayFromHex<32>(
    "ca9cc0dca9edd648359d6e6ee30127ba719380a5d0ffaa398dab3dcda88e244b");
const Digest kAfterHash = ArrayFromHex<32>(
    "6b4622e1bcb282b6601cbc39dd0ea0fe1efed51790585c34943e94655593a0ef");
const Digest kGenesisRoot = ArrayFromHex<32>(
    "3d9cdb0c2700bad64c8471dc9e9176afe4fd288726267a2109ca3d4a2af600e0");

StrictCommit AllowCommit() {
  StrictCommit c;
  c.request.binding = kBinding;
  c.request.mode = rateguard::policy::Mode::Strict;
  c.request.tenant_id = "tenant-a";
  c.request.version = 1;
  c.request.attempt_id = Fill<16>(5);
  c.request.operation_id = "read";
  c.request.cost_units = 1;
  c.request.previous_state_hash = kBeforeHash;
  c.commit_ns = 150;
  c.before = BucketImage{"tenant-a", 0, 2'000'000'000ULL, 100};
  c.after = BucketImage{"tenant-a", 1, 1'000'000'000ULL, 150};
  c.outcome = Outcome::Allow;
  c.retry_ns = std::nullopt;
  c.new_state_hash = kAfterHash;
  return c;
}

bool SameCommit(const StrictCommit& a, const StrictCommit& b) {
  const auto& x = a.request;
  const auto& y = b.request;
  return x.binding == y.binding && x.mode == y.mode && x.tenant_id == y.tenant_id &&
      x.version == y.version && x.attempt_id == y.attempt_id &&
      x.operation_id == y.operation_id && x.cost_units == y.cost_units &&
      x.previous_state_hash == y.previous_state_hash && a.commit_ns == b.commit_ns &&
      a.before == b.before && a.after == b.after && a.outcome == b.outcome &&
      a.retry_ns == b.retry_ns && a.new_state_hash == b.new_state_hash;
}

void TestIndependentGoldenEncodings() {
  const auto before = StateHash(kBinding, BucketImage{"tenant-a", 0, 2'000'000'000ULL, 100});
  CHECK(std::holds_alternative<Digest>(before));
  if (const auto* value = std::get_if<Digest>(&before)) CHECK(*value == kBeforeHash);

  const auto fingerprint = RequestFingerprint(AllowCommit().request);
  CHECK(std::holds_alternative<Digest>(fingerprint));
  if (const auto* value = std::get_if<Digest>(&fingerprint)) CHECK(*value == kFingerprint);

  const auto payload = EncodePayload(AllowCommit());
  const auto expected_payload = FromHex(
      "020202020202020202020202020202020000000874656e616e742d610000000000000001"
      "ca9cc0dca9edd648359d6e6ee30127ba719380a5d0ffaa398dab3dcda88e244b"
      "000000010505050505050505050505050505050500000004726561640000000000000001"
      "0404040404040404040404040404040404040404040404040404040404040404"
      "b037cf96078291bcce614b83e8535a862172e3953510870a39fc541ac17736dd"
      "000000000000009600000000773594000000000000000064000000003b9aca000000000000000096"
      "00000001006b4622e1bcb282b6601cbc39dd0ea0fe1efed51790585c34943e94655593a0ef");
  CHECK(std::holds_alternative<std::vector<std::uint8_t>>(payload));
  if (const auto* value = std::get_if<std::vector<std::uint8_t>>(&payload)) {
    CHECK(value->size() == 245);
    CHECK(*value == expected_payload);
  }

  const std::array<std::uint8_t, 32> zero{};
  const auto record = EncodeRecord(AllowCommit(), 1, zero);
  const auto expected_record = FromHex(
      "52475749544e4553532d4a4f55524e414c2d56310000000165000000010000000000000001"
      "0000000000000000000000000000000000000000000000000000000000000000000000f5"
      "020202020202020202020202020202020000000874656e616e742d610000000000000001"
      "ca9cc0dca9edd648359d6e6ee30127ba719380a5d0ffaa398dab3dcda88e244b"
      "000000010505050505050505050505050505050500000004726561640000000000000001"
      "0404040404040404040404040404040404040404040404040404040404040404"
      "b037cf96078291bcce614b83e8535a862172e3953510870a39fc541ac17736dd"
      "000000000000009600000000773594000000000000000064000000003b9aca000000000000000096"
      "00000001006b4622e1bcb282b6601cbc39dd0ea0fe1efed51790585c34943e94655593a0ef"
      "da477d6ae69ceedc00cc24903fbe5a8a10283bc877b8c35826040d1d05677d47"
      "9976985741398da2fe31d6b7403745ffa5ca477609109be12f3bca41e04cbd03");
  CHECK(std::holds_alternative<EncodedRecord>(record));
  if (const auto* value = std::get_if<EncodedRecord>(&record)) {
    CHECK(value->bytes.size() == 382);
    CHECK(value->bytes == expected_record);
    CHECK(value->payload_hash == ArrayFromHex<32>(
        "da477d6ae69ceedc00cc24903fbe5a8a10283bc877b8c35826040d1d05677d47"));
    CHECK(value->record_hash == ArrayFromHex<32>(
        "9976985741398da2fe31d6b7403745ffa5ca477609109be12f3bca41e04cbd03"));
    const auto decoded = DecodeRecord(value->bytes, kBinding);
    CHECK(std::holds_alternative<DecodedRecord>(decoded));
    if (const auto* d = std::get_if<DecodedRecord>(&decoded)) {
      CHECK(d->index == 1);
      CHECK(SameCommit(d->commit, AllowCommit()));
      CHECK(d->payload_hash == value->payload_hash);
      CHECK(d->record_hash == value->record_hash);
    }
  }

  JournalHeader header{kBinding, 100, kGenesisRoot};
  const auto encoded_header = EncodeHeader(header);
  const auto expected_header = FromHex(
      "52475749544e4553532d46494c452d5631000000009c00000001"
      "01010101010101010101010101010101"
      "02020202020202020202020202020202"
      "03030303030303030303030303030303"
      "0404040404040404040404040404040404040404040404040404040404040404"
      "0000000000000064"
      "3d9cdb0c2700bad64c8471dc9e9176afe4fd288726267a2109ca3d4a2af600e0"
      "e76a963225b41d5e3791b14d67d74f6742890405f617ac4b65f09270875e48bc");
  CHECK(std::holds_alternative<std::vector<std::uint8_t>>(encoded_header));
  if (const auto* value = std::get_if<std::vector<std::uint8_t>>(&encoded_header)) {
    CHECK(value->size() == 178);
    CHECK(*value == expected_header);
    const auto decoded = DecodeHeader(*value);
    CHECK(std::holds_alternative<JournalHeader>(decoded));
    if (const auto* d = std::get_if<JournalHeader>(&decoded))
      CHECK(d->binding == header.binding && d->genesis_ns == header.genesis_ns &&
            d->genesis_root == header.genesis_root);
  }
}

void TestStrictDecodeFailuresAndMutationDetection() {
  const auto commit = AllowCommit();
  auto payload_result = EncodePayload(commit);
  if (!std::holds_alternative<std::vector<std::uint8_t>>(payload_result)) {
    CHECK(false);
    return;
  }
  auto payload = std::get<std::vector<std::uint8_t>>(payload_result);
  auto decoded = DecodePayload(payload, kBinding);
  CHECK(std::holds_alternative<StrictCommit>(decoded));
  CHECK(SameCommit(std::get<StrictCommit>(decoded), commit));

  auto changed_fingerprint = payload;
  changed_fingerprint[36] ^= 1;
  auto fp_result = DecodePayload(changed_fingerprint, kBinding);
  CHECK(std::holds_alternative<Error>(fp_result));
  if (const auto* e = std::get_if<Error>(&fp_result)) CHECK(*e == Error::FingerprintConflict);

  auto unsupported = payload;
  unsupported[71] = 2; // mode:u32 is at offset 68; retain strict framing.
  auto mode_result = DecodePayload(unsupported, kBinding);
  CHECK(std::holds_alternative<Error>(mode_result));
  if (const auto* e = std::get_if<Error>(&mode_result)) CHECK(*e == Error::UnsupportedMode);

  auto trailing = payload;
  trailing.push_back(0);
  CHECK(std::holds_alternative<Error>(DecodePayload(trailing, kBinding)));

  std::array<std::uint8_t, 32> zero{};
  auto record = EncodeRecord(commit, 1, zero);
  CHECK(std::holds_alternative<EncodedRecord>(record));
  if (const auto* r = std::get_if<EncodedRecord>(&record)) {
    auto damaged = r->bytes;
    damaged.back() ^= 1;
    CHECK(std::holds_alternative<Error>(DecodeRecord(damaged, kBinding)));
    damaged = r->bytes;
    damaged.push_back(0);
    CHECK(std::holds_alternative<Error>(DecodeRecord(damaged, kBinding)));
  }
  CHECK(std::holds_alternative<Error>(EncodeRecord(commit, 2, zero)));

  JournalHeader header{kBinding, 100, kGenesisRoot};
  auto header_bytes = EncodeHeader(header);
  if (const auto* encoded = std::get_if<std::vector<std::uint8_t>>(&header_bytes)) {
    auto damaged = *encoded;
    damaged[106] ^= 1; // genesis_ns is persisted immediately after policy_digest.
    CHECK(std::holds_alternative<Error>(DecodeHeader(damaged)));
    damaged = *encoded;
    damaged.push_back(0);
    CHECK(std::holds_alternative<Error>(DecodeHeader(damaged)));
  }
}
} // namespace

int main() {
  TestIndependentGoldenEncodings();
  TestStrictDecodeFailuresAndMutationDetection();
  if (failures != 0) {
    std::cerr << failures << " independent witness protocol checks failed\n";
    return 1;
  }
  std::cout << "independent witness protocol vectors passed\n";
  return 0;
}
