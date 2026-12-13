#pragma once
#include "runtime/runtime_config.h"
#include "supervisor/runtime_owner.h"
#include <memory>
namespace rateguard::runtime {
  // Constructed only after a kernel-authenticated supervisor control exchange.
  // The received FD is a directory, never the runtime flock or anchor descriptor.
  class DelegatedWitnessOwner final : public supervisor::IWitnessArtifactOwner {
    public:
    static std::unique_ptr<DelegatedWitnessOwner> Receive(int authenticated_socket,const RuntimeConfig&,const supervisor::ManifestV1&,platform::IClock&,platform::IRecordedProcessProbe&);
    ~DelegatedWitnessOwner() override;
    supervisor::RuntimeOwnerMode mode() const noexcept override{
      return supervisor::RuntimeOwnerMode::Fresh;
    }
    const supervisor::RuntimeDomainId& domain_id() const noexcept override{
      return domain_;
    }
    std::string EpochPath(const supervisor::EpochId& epoch) const override;
    supervisor::RuntimeOwnerCheck ValidateOwnership() const noexcept override;
    supervisor::DuplicateFdResult DuplicateEpochFd(const supervisor::EpochId&,const supervisor::PolicyDigest&) const noexcept override;
    supervisor::DuplicateFdResult DuplicateVerifiedEpochFd(const supervisor::EpochId& epoch,const supervisor::PolicyDigest& digest) const noexcept override {
      // DuplicateEpochFd already proves both recorded processes and the
      // directory identity immediately before its CLOEXEC fcntl duplicate.
      return DuplicateEpochFd(epoch,digest);
    }
    bool AllowsEpoch(const supervisor::EpochId&,const supervisor::PolicyDigest&) const noexcept override;
    private:
    DelegatedWitnessOwner()=default;
    int fd_{
      -1
    }
    ;
    std::uint64_t device_{
    }
    ,inode_{
    }
    ;
    std::string path_;
    supervisor::RuntimeDomainId domain_{
    }
    ;
    supervisor::EpochId epoch_{
    }
    ;
    supervisor::PolicyDigest digest_{
    }
    ;
    platform::RecordedLinuxProcess owner_{
    }
    ,self_{
    }
    ;
    platform::IClock* clock_{
    }
    ;
    platform::IRecordedProcessProbe* probe_{
    }
    ;
  }
  ;
  // Authenticates the exact witness socket process before transferring a fresh
  // directory duplicate. Caller must already have persisted the complete roster.
  bool SendWitnessDelegation(int connected_socket,const supervisor::RuntimeOwner&,const supervisor::EpochCandidate&,const supervisor::Participant&,platform::IClock&,platform::IRecordedProcessProbe&) noexcept;
}
