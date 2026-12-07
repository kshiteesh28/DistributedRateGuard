#include "supervisor/recovery_close.h"
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

namespace {
template<std::size_t N> std::array<std::uint8_t,N> Id(const std::string& text) {
  if(text.size()!=2*N)throw std::runtime_error("invalid_id");
  std::array<std::uint8_t,N> result{};
  auto digit=[](char c)->unsigned {
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    throw std::runtime_error("invalid_id");
  };
  bool nonzero=false;
  for(std::size_t i=0;i<N;++i){
    result[i]=static_cast<std::uint8_t>(16*digit(text[2*i])+digit(text[2*i+1]));
    nonzero=nonzero||result[i]!=0;
  }
  if(!nonzero)throw std::runtime_error("invalid_id");
  return result;
}
}

// Offline operator export: exclusive ownership is required. This validates
// retained bindings, not present-day process exit or independent Docker state.
int main(int argc,char** argv) {
  using namespace rateguard::supervisor;
  try {
    std::map<std::string,std::string> options;
    for(int i=1;i<argc;i+=2){
      if(i+1>=argc||!options.emplace(argv[i],argv[i+1]).second)
        throw std::runtime_error("invalid_options");
    }
    if(options.size()!=3||!options.contains("--runtime-root")||
        !options.contains("--domain")||!options.contains("--epoch"))
      throw std::runtime_error("invalid_options");
    auto owner=RuntimeOwner::OpenExisting(options.at("--runtime-root"),Id<16>(options.at("--domain")));
    auto* owned=std::get_if<std::unique_ptr<RuntimeOwner>>(&owner);
    if(!owned)throw std::runtime_error("root_unavailable");
    auto result=RecoveryCloseStore::Read(**owned,Id<16>(options.at("--epoch")));
    auto* record=std::get_if<RecoveryCloseRecord>(&result);
    if(!record)throw std::runtime_error("recovery_close_invalid");
    std::cout<<record->canonical_bytes<<'\n';
    return 0;
  }catch(const std::exception&){
    std::cerr<<"{\"error\":\"recovery_close_export_unavailable\",\"scope\":\"structural_only\"}\n";
    return 1;
  }
}
