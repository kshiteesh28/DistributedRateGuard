#pragma once
#include "adapter/trusted_request_context.h"
#include "platform/linux_process_probe.h"
#include "supervisor/manifest_codec.h"
#include <nlohmann/json.hpp>
#include <string>
#include <vector>
namespace rateguard::runtime {
  struct RuntimeConfig {
    std::string role, participant_id, policy_file, root_certificate_file;
    std::vector<std::string> leaf_certificate_files;
    std::string local_certificate_file, private_key_file, local_uri;
    std::string listen_address, upstream_address, upstream_uri;
    std::uint32_t replica_slot{
    }
    ;
    policy::Id16 replica_incarnation{
    }
    ;
    std::string manifest_file, journal_file, control_socket, history_file;
    std::uint32_t supervisor_uid{
    }
    ;
    std::uint64_t supervisor_pid{
    }
    , supervisor_start_ticks{
    }
    ;
    platform::LinuxPidNamespaceIdentity observer_pidns{
    }
    ;
    std::uint64_t event_capacity{
    }
    ;
    std::uint64_t artifact_byte_limit{
    }
    ,max_journal_bytes{
    }
    ;
    std::string workload_trace_file, observation_file;
    std::vector<adapter::SyntheticRoute> routes;
  }
  ;
  // All failures are bounded diagnostic labels. Never return parser/key material.
  [[nodiscard]] std::string ReadBoundedFile(const std::string&,std::size_t,bool secret=false);
  [[nodiscard]] RuntimeConfig ParseRuntimeConfig(std::string_view);
  [[nodiscard]] RuntimeConfig LoadRuntimeConfig(const std::string&);
  [[nodiscard]] supervisor::ManifestV1 ReadManifest(const std::string&);
  [[nodiscard]] std::string Hex(std::span<const std::uint8_t>);
  template<std::size_t N> std::array<std::uint8_t,N> Unhex(const std::string& s) {
    if(s.size()!=N*2) throw std::runtime_error("invalid_hex");
    std::array<std::uint8_t,N> out{
    }
    ;
    auto digit=[](char c)->unsigned {
      if(c>='0'&&c<='9')return c-'0';
      if(c>='a'&&c<='f')return c-'a'+10;
      throw std::runtime_error("invalid_hex");
    }
    ;
    for(std::size_t i=0;i<N;++i) {
      out[i]=static_cast<std::uint8_t>(digit(s[2*i])*16+digit(s[2*i+1]));
    }
    return out;
  }
}
