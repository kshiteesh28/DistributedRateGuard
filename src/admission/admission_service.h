#pragma once

#include "admission/authority_client.h"
#include "platform/clock.h"
#include "rateguard/security/authorization_resolver.h"
#include "rateguard/security/peer_authenticator.h"
#include "src/events/event_recorder.h"
#include "supervisor/epoch_gate.h"
#include "proto/rateguard/v1/admission.grpc.pb.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <variant>

namespace rateguard::admission {

inline constexpr std::size_t kMaxPendingAdmissionCalls = 1024;

enum class AdmissionServiceCreateFailure : std::uint8_t {
  InvalidRegistryBinding,
  InvalidLocalReplica,
  GateBindingMismatch,
  EventProducerBindingMismatch,
  AllocationFailure,
};

enum class AdmissionFinalizeResult : std::uint8_t {
  SealedComplete,
  ActiveEpoch,
  Busy,
  RecorderFailure,
  AlreadyFinalized,
  SealedIncomplete,
};

class AdmissionService final : public rateguard::v1::AdmissionService::Service {
 public:
  AdmissionService(const AdmissionService&) = delete;
  AdmissionService& operator=(const AdmissionService&) = delete;
  ~AdmissionService() override;

  [[nodiscard]] static std::variant<std::unique_ptr<AdmissionService>,
                                    AdmissionServiceCreateFailure>
  Create(std::shared_ptr<const security::CertificateRegistry> registry,
         security::ITrustedWallClock& trusted_wall_clock,
         IAuthorityClient& authority_client,
         platform::IClock& monotonic_clock,
         supervisor::EpochGate& gate,
         events::EventRecorder::ProducerHandle&& event_producer) noexcept;

  grpc::Status CheckAdmission(grpc::ServerContext* context,
                              const rateguard::v1::CheckAdmissionRequest* request,
                              rateguard::v1::AdmissionDecision* response) override;

  // Finalize only after the supervisor has drained the gate and all handler
  // calls have left. No activation, fencing, or successor-epoch semantics.
  [[nodiscard]] AdmissionFinalizeResult SealEvents() noexcept;

 private:
  struct Impl;
  explicit AdmissionService(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace rateguard::admission
