# Experimental gRPC fatal-output prototype

Status: proposed, unqualified. The production SDK lock is unchanged.

The existing credential-rotation contract requires a positively bracketed,
identity-bound certificate rejection alert. EOF, reset, timeout and generic RPC
failure do not qualify. Diagnostic run 50913234046 reproduced missing alerts
with the frozen SDK while its positive controls succeeded. The initial TLS 1.3
label was a requested cap; this prototype also enforces the minimum and records
completed-handshake versions. The baseline TLS 1.2 cases were fixed-version.

The two-file prototype preserves `TSI_PROTOCOL_FAILURE`, exposes at most 64 KiB
of already generated OpenSSL output, writes that output once, then fails the
handshake. It does not synthesize alerts, change trust roots, verification modes,
TLS algorithms, deadlines or application authorization. Successful transmission
of failure output cannot create an authenticated endpoint or dispatch a request.

`tools/sdk/build_grpc_prototype.py` downloads exactly Ubuntu source
`grpc=1.51.1-4.1build5` through signed APT source indexes. It verifies archive
checksums, extracts the distribution's quilt-applied source, checks exact
preimages, applies an exact local patch, checks postimages and builds into a
fresh private prefix. Source archive, local patch and output library identities
are recorded separately from the official binary SDK identity. A source mismatch
stops the prototype; it must be reviewed rather than bypassed.

The isolated workflow checks actual loaded library paths and runs normal and
ASan/UBSan controlled comparisons. Read-first cases must satisfy the original
certificate-alert predicate. Eager-write cases remain diagnostic observations.
Neither workflow success nor the component fixture establishes SDK or release
acceptance.

Before production adoption, independently execute bounded-output, zero-output,
repeated-failure, failed-write, immediate-callback, cancellation, original-deadline
and cleanup-race tests. Then perform two clean SDK/application reproductions,
review and freeze the new SDK manifest, regenerate image/tool identities, and
repeat all retained security, mutation, sanitizer, VM and numerical gates.

No patched SDK, VM recovery, performance result or release capability is claimed
to be implemented or accepted by this document.
