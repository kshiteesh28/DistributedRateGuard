# Host and boot anchor v1

Status: proposed implementation contract; native qualification and an actual controlled VM reboot remain pending. Sources: SRD5 D4/D5, FR-008/022, RG006-AC03, AT-14/28. Quota bounds remain per epoch.

## Enrollment and ownership

After the initial RuntimeOwner claim and before first Docker Create, HostBootAnchor creates private `host-boot-anchor.json`. Its bounded canonical payload/checksum binds domain, root device/inode, enrolled clock, root-owned canonical `/etc/machine-id` and daemon ID obtained through the existing authenticated root-pinned local Docker transport. Temporary publication, fsync and stable file metadata checks are mandatory. Existing roots are never backfilled during recovery.

This operational binding assumes one trusted VM without migration or cloning. Machine/daemon IDs are not cryptographic protection against copied VM disks.

## Recovery proof

`OpenExisting` validates the retained anchor against stable current native observations. `ValidateStored` checks only durable encoding/ownership/binding and confers no recovery authority. Native qualification independently checks the shared Linux clock; a generic injected clock cannot authorize production recovery.

`VerifyTransition` consumes validated historical BootstrapInventory and constructs opaque VerifiedHostBootTransition only when its domain/epoch/clock bind the old inventory, the host/daemon anchor still matches, and the qualified current kernel boot differs. Missing provenance, changed host/daemon, copied root, same-boot namespace change, temporary files or damaged metadata fail closed.

The proof establishes cessation of old-kernel in-memory actors. It does not remove container Start capabilities. Recovery must still reconcile every exact durable identity, verify terminal runtime state/PID0 with matching labels and restart disabled, receive exact nonforce DELETE204, then observe exact404. Initial404 or uncertain deletion cannot substitute. Pending Starts never acquire fabricated new process identities. Ingress is fenced before authority/witness; CLOSED and final inventory reconciliation precede a distinct successor epoch.

Same-boot recovery retains normal recorded-process evidence. No clock offset, stop acknowledgement, diagnostic cleanup or bare boolean authorizes reset. Actual reboot, PID reuse, pending-Start, deletion-uncertainty, host mismatch and trust-rotation evidence remain release acceptance obligations.


Recovered terminal state is exported through [recovery-close v1](recovery-close-v1.md); a historical ACTIVE manifest is never relabeled or adopted. The token, sidecar and independent native reconciliation have distinct responsibilities.
