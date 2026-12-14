# Runtime history retention v1

Implements SRD D7/FR-009/010 tooling support. Native lifecycle qualification and recovery from unfinalized crashes remain required; this is not full RG-005 acceptance.

`RuntimeExportRegistry` owns a private, bounded registry at `$RATEGUARD_LOCAL_EXPORT_REGISTRY`, or `~/.rateguard-local-exports`. It never adopts an unrelated directory. Every `release_a.collect()` invokes cleanup at startup, before native traffic, and publishes `retention-startup.json`. Cleanup errors block the collector rather than being hidden.

A newly created empty private run root receives an identity marker and a held exclusive guard. Before launching writers, the collector records exact planned correctness-history, adapter observation and copied-journal paths. `RuntimeExportRun.register()` binds produced regular files by UID/device/inode; `finalize()` binds remaining produced planned files only after native CLOSED and normal cleanup establish quiescence. `close()` releases descriptors and grants no quiescence or epoch-fencing evidence. The collector publishes `retention-result.json`; failed finalization prevents PASS.

At the next tool startup, age ≥604800 seconds expires a finalized export. Original creation time is immutable; copying or touching a file does not renew retention. Cleanup unlinks only registered regular, single-link files whose identities match beneath the original owned root. Descriptor-relative no-follow traversal protects path components. Unrelated files, symlinks, hardlinks, replaced roots/files, markers and directories are preserved. No recursive directory deletion or background timed-deletion promise is made.

The index caps at 256 runs, 1,024 files/run, 8,192 files total and 2 MiB. Overflow and partial unlink/write failures are visible. Active guarded runs are skipped explicitly. Unfinalized crashed runs and later-appearing unbound files remain INCOMPLETE and are preserved until verified lifecycle recovery; a wrapper crash is not proof that native producers stopped. This conservative crash-retention gap remains open.

Register only local synthetic correctness exports. Published versioned benchmark artifacts, PKI/configuration files and live authority/witness recovery state are outside this deletion scope. The registry trusts cooperating same-UID tools; it is not a boundary against a malicious same-UID process. Other export-producing tools still need lifecycle registration before their D7 coverage is claimed.
