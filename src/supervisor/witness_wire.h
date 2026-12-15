#pragma once

// Private version-1 framed binary protocol for the local authority/witness
// SOCK_SEQPACKET channel. It is not a public/network API.

#include "authority/witness_port.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <string_view>
#include <variant>
#include <vector>

namespace rateguard::supervisor::witness_ipc_v1 {

inline constexpr std::uint32_t kMagic = 0x44524757U;  // "DRGW"
inline constexpr std::uint16_t kVersion = 1;
inline constexpr std::size_t kMaxPacketBytes = 16U * 1024U;
inline constexpr std::uint64_t kMaxCallNanos = 20'000'000ULL;

enum class Opcode : std::uint16_t {
  Validate=1,Commit=2,QueryAck=3,Abort=4,
  // Read-only exact live-state continuity proof, never an accounting-only ACK.
  ResolveTimedOutCommit=5,
};
enum class WireError : std::uint8_t {
  TooShort, TooLarge, BadMagic, UnsupportedVersion, UnknownOpcode,
  InvalidLength, InvalidValue, TrailingBytes, AllocationFailure,
};

struct Packet final {
  Opcode opcode{};
  bool response{};
  std::uint64_t correlation_id{};
  platform::MonoNanos deadline{};
  std::vector<std::uint8_t> payload;
};

using PacketResult = std::variant<Packet, WireError>;

// Header bytes are fixed-width network byte order. The length includes the
// complete header and payload and must not exceed kMaxPacketBytes.
[[nodiscard]] PacketResult DecodePacket(std::span<const std::uint8_t>) noexcept;
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodePacket(
    const Packet&) noexcept;

// Payload helpers use the frozen witness protocol encodings for strict
// requests/commits and fixed-width fields for IPC correlation/results.
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodeStrictRequest(
    const witness_v1::StrictRequest&, const witness_v1::BucketImage&) noexcept;
[[nodiscard]] std::variant<std::pair<witness_v1::StrictRequest, witness_v1::BucketImage>, WireError>
DecodeStrictRequest(std::span<const std::uint8_t>, const witness_v1::EpochBinding&) noexcept;
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodeStrictCommit(
    const witness_v1::StrictCommit&) noexcept;
[[nodiscard]] std::variant<witness_v1::StrictCommit, WireError> DecodeStrictCommit(
    std::span<const std::uint8_t>, const witness_v1::EpochBinding&) noexcept;

[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodeFailure(
    const authority::WitnessFailure&) noexcept;
[[nodiscard]] std::variant<authority::WitnessFailure, WireError> DecodeFailure(
    std::span<const std::uint8_t>) noexcept;
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodePermit(
    const authority::WitnessPermit&) noexcept;
[[nodiscard]] std::variant<authority::WitnessPermit, WireError> DecodePermit(
    std::span<const std::uint8_t>, const witness_v1::StrictRequest&) noexcept;
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodeReceipt(
    const authority::WitnessReceipt&) noexcept;
[[nodiscard]] std::variant<authority::WitnessReceipt, WireError> DecodeReceipt(
    std::span<const std::uint8_t>) noexcept;
[[nodiscard]] std::variant<std::vector<std::uint8_t>, WireError> EncodeQuery(
    const authority::WitnessQuery&) noexcept;
[[nodiscard]] std::variant<authority::WitnessQuery, WireError> DecodeQuery(
    std::span<const std::uint8_t>) noexcept;

}  // namespace rateguard::supervisor::witness_ipc_v1
