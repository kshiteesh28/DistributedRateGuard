#include "tools/probes/credential_rotation_contract.h"
#include <stdexcept>
#include <string>
#include <limits>
int main() {
  using rateguard::probe::RotationEvidence;
  using rateguard::probe::RotationAccepted;
  using namespace rateguard::probe;
  auto require = [](bool value) { if (!value) throw std::runtime_error("probe input boundary violated"); };
  require(LowerHex("0123456789abcdef", 8));
  require(!LowerHex("", 0) && !LowerHex("0", 1) && !LowerHex("00", 2));
  require(!LowerHex("AF", 1) && !LowerHex("00", std::numeric_limits<std::size_t>::max()));
  require(Selector("Aa09_.-") && Selector(std::string(128, 'a')));
  require(!Selector("") && !Selector(std::string(129, 'a')));
  // Exercise every byte without locale-dependent character classification.
  for (unsigned byte = 0; byte < 256; ++byte) {
    const char c = static_cast<char>(byte);
    const bool hex = (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
    const bool selector = hex || (byte >= 'g' && byte <= 'z') ||
        (byte >= 'A' && byte <= 'Z') || byte == '_' || byte == '.' || byte == '-';
    require(LowerHex(std::string(2, c), 1) == hex);
    require(Selector(std::string(1, c)) == selector);
  }
  for (int port : {1024, 9999, 10000, 65535})
    require(LoopbackPort("127.0.0.1:" + std::to_string(port)) == port);
  for (const auto* value : {"", "127.0.0.1:1023", "127.0.0.1:65536", "127.0.0.1:99999",
       "127.0.0.1:01024", "127.0.0.1:+1024", "127.0.0.1:1024/", "127.0.0.1:1024\n",
       "127.0.0.2:1024", "localhost:1024", "[::1]:1024", "127.0.0.1:102", "127.0.0.1:100000"})
    require(LoopbackPort(value) == 0);
  const std::string prefix = "spiffe://rateguard.local/replica/";
  const std::string epoch(32, 'a');
  require(ReplicaUri(prefix + "0/" + epoch) && ReplicaUri(prefix + "7/" + epoch));
  for (const auto& uri : {prefix + "8/" + epoch, prefix + "00/" + epoch,
       prefix + "0/" + std::string(31, 'a'), prefix + "0/" + std::string(33, 'a'),
       prefix + "0/" + std::string(32, 'A'), prefix + "0/" + epoch + "?q=x",
       prefix + "0/" + epoch + std::string(1, '\0'), "SPIFFE://rateguard.local/replica/0/" + epoch})
    require(!ReplicaUri(uri));
  const RotationEvidence good{3,3,48,true,true,true,true,true,true,true};
  if (!RotationAccepted(good)) throw std::runtime_error("valid evidence rejected");
  for (int code : {0,14,16,4}) {
    auto e=good; e.positive_before=code;
    if (RotationAccepted(e)) throw std::runtime_error("failed positive accepted");
    e=good; e.positive_after=code;
    if (RotationAccepted(e)) throw std::runtime_error("failed repeat accepted");
  }
  for (int alert : {0,40,45,49,116}) {
    auto e=good; e.fatal_alert=alert;
    if (RotationAccepted(e)) throw std::runtime_error("network/expiry/noncertificate evidence accepted");
  }
  for (unsigned field=0;field<7;++field) {
    auto e=good;
    switch(field) {
      case 0:e.old_chain_valid=false;break;
      case 1:e.old_key_matches=false;break;
      case 2:e.roots_differ=false;break;
      case 3:e.negative_server_chain=false;break;
      case 4:e.negative_server_pin=false;break;
      case 5:e.old_certificate_sent=false;break;
      default:e.negative_h2=false;break;
    }
    if (RotationAccepted(e)) throw std::runtime_error("missing identity evidence accepted");
  }
}
