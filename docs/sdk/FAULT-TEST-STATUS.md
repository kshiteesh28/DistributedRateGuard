# Native SDK fault-test status

Status: authored; native compilation and execution are unverified.

The two isolated executables include the exact patched implementation files in test translation units. They do not alter the installed SDK's production APIs or introduce fault hooks into its libraries. Tests cover zero and bounded output, over-cap and null-buffer rejection, repeated fatal state, no successful result, immediate/deferred write completion, write error, shutdown, original HandshakeManager timer expiry, and endpoint/TSI cleanup. Valid TLS and the original certificate-alert predicate remain separate required controls.

The test-only CMake overlay is recorded in the prototype manifest. Its normal and sanitizer targets must compile and execute successfully before these sources count as evidence. Source-level review and portable source-identity tests do not substitute for native tests. Full SDK and project qualification remains pending.
