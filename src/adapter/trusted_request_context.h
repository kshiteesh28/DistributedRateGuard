#pragma once

#include "rateguard/security/certificate_registry.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace rateguard::adapter {

enum class ContextError : std::uint8_t {
  InvalidConfiguration,
  ResourceLimit,
  UnknownContext,
  Unauthorized,
  AllocationFailure,
};

// Installed by the trusted embedding server at startup. opaque_context is an
// exact synthetic subject-plus-configured-route key, never a client header or
// a tenant/operation/cost asserted by a request. No public HTTP auth is supplied.
struct SyntheticRoute final {
  std::string opaque_context;
  std::string tenant_id;
  std::string operation_id;
};

class SyntheticRequestContextResolver;

// Possession proves resolution against one immutable certificate registry and
// its policy. Copies retain that exact registry, rather than a digest alone.
class TrustedRequestContext final {
 public:
  TrustedRequestContext(const TrustedRequestContext&) = default;
  TrustedRequestContext& operator=(const TrustedRequestContext&) = default;
  [[nodiscard]] const std::string& tenant_id() const noexcept { return data_->tenant_id; }
  [[nodiscard]] const std::string& operation_id() const noexcept { return data_->operation_id; }
  [[nodiscard]] std::uint64_t cost_units() const noexcept { return data_->cost_units; }
  [[nodiscard]] const std::string& adapter_uri() const noexcept { return data_->adapter_uri; }
  [[nodiscard]] const std::shared_ptr<const security::CertificateRegistry>& registry() const noexcept {
    return data_->registry;
  }

 private:
  friend class SyntheticRequestContextResolver;
  struct Payload final {
    std::shared_ptr<const security::CertificateRegistry> registry;
    std::string adapter_uri;
    std::string tenant_id;
    std::string operation_id;
    std::uint64_t cost_units;
  };
  explicit TrustedRequestContext(std::shared_ptr<const Payload> data) noexcept
      : data_(std::move(data)) {}
  std::shared_ptr<const Payload> data_;
};

class SyntheticRequestContextResolver final {
 public:
  static constexpr std::size_t kMaxRoutes = 100'000;
  static constexpr std::size_t kMaxStringBytes = 128;
  [[nodiscard]] static std::variant<SyntheticRequestContextResolver, ContextError> Create(
      std::shared_ptr<const security::CertificateRegistry> registry,
      std::string adapter_uri, std::vector<SyntheticRoute> routes) noexcept;
  [[nodiscard]] std::variant<TrustedRequestContext, ContextError> Resolve(
      std::string_view opaque_context) const noexcept;

 private:
  struct Entry final {
    std::string opaque_context;
    TrustedRequestContext context;
  };
  explicit SyntheticRequestContextResolver(std::vector<Entry> entries) noexcept
      : entries_(std::move(entries)) {}
  // Constructed once, sorted and unique; resolution never inserts or allocates.
  std::vector<Entry> entries_;
};

}  // namespace rateguard::adapter
