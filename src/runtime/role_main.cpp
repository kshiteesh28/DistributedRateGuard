#include "runtime/service_runtime.h"
#include "runtime/diagnostic_code.h"
#include <iostream>
int main(int argc,char** argv){
  try{
    if(argc!=4||std::string(argv[1])!="--runtime-config"||std::string(argv[3])!="--non-serving")throw std::runtime_error("usage");
    return rateguard::runtime::RunRole(rateguard::runtime::LoadRuntimeConfig(argv[2]));
  }
  catch(const std::exception& e){
    std::cerr<<"{\"runtime_error\":\""<<rateguard::runtime::DiagnosticCode(e.what())<<"\"}\n";
    return 2;
  }
  catch(...){
    std::cerr<<"{\"runtime_error\":\"startup_rejected\"}\n";
    return 2;
  }
}
