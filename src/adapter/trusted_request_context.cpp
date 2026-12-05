#include "adapter/trusted_request_context.h"

#include <algorithm>

namespace rateguard::adapter {
namespace {
bool Bounded(std::string_view value) noexcept {
  return !value.empty() && value.size() <= SyntheticRequestContextResolver::kMaxStringBytes &&
         value.find('\0') == std::string_view::npos;
}
}  // namespace

std::variant<SyntheticRequestContextResolver, ContextError>
SyntheticRequestContextResolver::Create(
    std::shared_ptr<const security::CertificateRegistry> registry,
    std::string adapter_uri, std::vector<SyntheticRoute> routes) noexcept {
  if (!registry || !Bounded(adapter_uri) || routes.empty())
    return ContextError::InvalidConfiguration;
  if (routes.size() > kMaxRoutes) return ContextError::ResourceLimit;
  const auto* registered = registry->Find(adapter_uri);
  const auto* principal = registry->policy().FindPrincipal(adapter_uri);
  if (!registered || registered->peer.role != security::PeerRole::kAdapter || !principal ||
      principal->role != policy::PrincipalRole::Adapter)
    return ContextError::Unauthorized;
  for (const auto& route : routes) {
    if (!Bounded(route.opaque_context) || !Bounded(route.tenant_id) ||
        !Bounded(route.operation_id)) return ContextError::InvalidConfiguration;
  }
  try {
    std::sort(routes.begin(), routes.end(), [](const auto& a, const auto& b) {
      return a.opaque_context < b.opaque_context;
    });
    std::vector<Entry> entries;
    entries.reserve(routes.size());
    for (std::size_t i = 0; i < routes.size(); ++i) {
      auto& route = routes[i];
      if (i != 0 && routes[i - 1].opaque_context == route.opaque_context)
        return ContextError::InvalidConfiguration;
      const auto* tenant = registry->policy().FindTenant(route.tenant_id);
      const auto* operation = tenant ? tenant->FindOperation(route.operation_id) : nullptr;
      if (!operation || operation->cost_units == 0 ||
          !registry->policy().IsAuthorized(adapter_uri, policy::PrincipalRole::Adapter,
                                           route.tenant_id, route.operation_id))
        return ContextError::Unauthorized;
      auto payload = std::make_shared<const TrustedRequestContext::Payload>(
          TrustedRequestContext::Payload{registry, adapter_uri, route.tenant_id,
                                        route.operation_id, operation->cost_units});
      entries.push_back(Entry{route.opaque_context, TrustedRequestContext(std::move(payload))});
    }
    return SyntheticRequestContextResolver(std::move(entries));
  } catch (...) {
    return ContextError::AllocationFailure;
  }
}

std::variant<TrustedRequestContext, ContextError>
SyntheticRequestContextResolver::Resolve(std::string_view opaque_context) const noexcept {
  if (!Bounded(opaque_context)) return ContextError::UnknownContext;
  const auto found = std::lower_bound(entries_.begin(), entries_.end(), opaque_context,
      [](const Entry& entry, std::string_view key) { return entry.opaque_context < key; });
  if (found == entries_.end() || found->opaque_context != opaque_context)
    return ContextError::UnknownContext;
  // Recheck the bound policy on every resolution; cost never comes from input.
  const auto& context = found->context;
  if (!context.registry()->policy().IsAuthorized(context.adapter_uri(),
          policy::PrincipalRole::Adapter, context.tenant_id(), context.operation_id()))
    return ContextError::Unauthorized;
  return context;
}

}  // namespace rateguard::adapter
