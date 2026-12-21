// Independent negative controls: a warmed memo is never an identity/time proof.
void TestMemoIndependentFailures(const std::string& path) {
  Fixture fixture(path);
  Check(fixture.registry && fixture.adapter, "memo independent fixture");
  if (!fixture.registry || !fixture.adapter) return;
  const auto& id = *fixture.adapter;
  const auto* record = fixture.registry->Find(id.registered.uri);
  Check(record != nullptr, "memo independent registered leaf");
  if (!record) return;
  TestClock clock(record->validity.not_before);
  sec::PeerAuthenticator auth(fixture.registry, clock);
  sec::RpcPeerCertificateMemo memo;
  {
    auto ephemeral = Context(id.registered.uri, id.certificate_pem);
    Check(std::holds_alternative<sec::AuthenticatedPeer>(auth.Authenticate(ephemeral, &memo)),
          "memo populated only by valid context");
  }
  // The context and its backing strings have died: the memo must own its bytes.
  auto exact = Context(id.registered.uri, id.certificate_pem);
  const auto before = clock.calls;
  Check(std::holds_alternative<sec::AuthenticatedPeer>(auth.Authenticate(exact, &memo)) &&
        clock.calls == before + 1, "owned memo still obtains fresh UTC sample");
  auto rejected = [&](const TestAuthContext& context, sec::PeerAuthFailureReason reason,
                      std::string_view label) {
    auto result = auth.Authenticate(context, &memo);
    const auto* failure = std::get_if<sec::PeerAuthFailure>(&result);
    Check(failure && failure->reason == reason, label);
  };
  auto duplicates = Context(id.registered.uri, id.certificate_pem);
  duplicates.Add(GRPC_PEER_URI_PROPERTY_NAME, id.registered.uri);
  rejected(duplicates, sec::PeerAuthFailureReason::MissingOrAmbiguousUri,
           "warmed memo cannot bypass duplicate URI");
  std::string nul = id.certificate_pem;
  nul.push_back('\0');
  auto nul_context = Context(id.registered.uri, nul);
  rejected(nul_context, sec::PeerAuthFailureReason::InvalidLeafPem,
           "warmed memo compares full PEM including NUL suffix");
  TestAuthContext unauthenticated(false);
  unauthenticated.Add(GRPC_TRANSPORT_SECURITY_TYPE_PROPERTY_NAME, GRPC_TLS_TRANSPORT_SECURITY_TYPE);
  unauthenticated.Add(GRPC_PEER_URI_PROPERTY_NAME, id.registered.uri);
  unauthenticated.Add(GRPC_X509_PEM_CERT_PROPERTY_NAME, id.certificate_pem);
  rejected(unauthenticated, sec::PeerAuthFailureReason::UnauthenticatedContext,
           "warmed memo cannot replace current authenticated transport identity");
  Fixture foreign(path);
  Check(foreign.registry && foreign.adapter, "foreign registry memo fixture");
  if (!foreign.registry || !foreign.adapter) return;
  const auto* foreign_record = foreign.registry->Find(foreign.adapter->registered.uri);
  Check(foreign_record != nullptr, "foreign registry leaf present");
  if (!foreign_record) return;
  TestClock foreign_clock(foreign_record->validity.not_before);
  sec::PeerAuthenticator foreign_auth(foreign.registry, foreign_clock);
  auto result = foreign_auth.Authenticate(exact, &memo);
  const auto* failure = std::get_if<sec::PeerAuthFailure>(&result);
  Check(failure && failure->reason == sec::PeerAuthFailureReason::LeafPinMismatch,
        "memo cannot cross registry snapshots even for identical URI and role");
}
