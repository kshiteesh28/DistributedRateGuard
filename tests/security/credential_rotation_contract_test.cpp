#include "tools/probes/credential_rotation_contract.h"
#include <stdexcept>
int main() {
  using rateguard::probe::RotationEvidence;
  using rateguard::probe::RotationAccepted;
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
