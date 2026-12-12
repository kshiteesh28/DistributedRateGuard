#include "supervisor/unix_http_transport.h"
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#if defined(__linux__)
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cstring>
#include <future>
#include <filesystem>
#endif
using namespace rateguard;
using namespace rateguard::supervisor;
namespace {
void Check(bool value,const char* label){if(!value)throw std::runtime_error(label);}
#if defined(__linux__)
struct Clock final:platform::IClock {
 platform::ClockResult<platform::MonoNanos> Now()override{return platform::MonoNanos{static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count())};}
 platform::ClockResult<platform::ClockIdentity> Provenance()override{return platform::ClockIdentity{};}
 bool Healthy()const override{return true;}
};
struct Server {
 std::string directory,path;int socket{-1};std::thread worker;std::promise<std::string> promise;
 Server(){char name[]="/tmp/rg-http-json-XXXXXX";auto* p=mkdtemp(name);Check(p,"temporary socket directory");directory=p;path=directory+"/socket";
  socket=::socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);Check(socket>=0,"server socket");sockaddr_un address{};address.sun_family=AF_UNIX;std::memcpy(address.sun_path,path.c_str(),path.size()+1);
  Check(bind(socket,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0&&listen(socket,1)==0,"server bind/listen");
  worker=std::thread([this]{int fd=accept4(socket,nullptr,nullptr,SOCK_CLOEXEC);if(fd<0){promise.set_value("accept failed");return;}std::string request;char bytes[2048];
   for(;;){const auto n=recv(fd,bytes,sizeof(bytes),0);if(n<=0)break;request.append(bytes,static_cast<std::size_t>(n));const auto end=request.find("\r\n\r\n");if(end==std::string::npos)continue;
    const auto key=request.find("Content-Length: ");if(key==std::string::npos)break;const auto length=std::stoul(request.substr(key+16));if(request.size()>=end+4+length)break;}
   const std::string response="HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";static_cast<void>(send(fd,response.data(),response.size(),MSG_NOSIGNAL));close(fd);promise.set_value(std::move(request));});
 }
 ~Server(){if(socket>=0){shutdown(socket,SHUT_RDWR);close(socket);}if(worker.joinable())worker.join();std::filesystem::remove_all(directory);}
};
void TestJson(){Server server;Clock clock;std::atomic_bool cancel{false};auto opened=CreateUnixHttpTransport({server.path,static_cast<std::uint32_t>(geteuid()),static_cast<std::uint32_t>(geteuid())},clock);Check(std::holds_alternative<std::unique_ptr<IUnixHttpTransport>>(opened),"native transport");auto& transport=*std::get<std::unique_ptr<IUnixHttpTransport>>(opened);
 const auto now=std::get<platform::MonoNanos>(clock.Now());const platform::MonoNanos deadline{now.value+1000000000};
 auto rejected=transport.RoundTripJson(UnixHttpMethod::Post,"/v1.57/containers/create",std::string(kUnixHttpMaxJsonRequestBodyBytes+1,'x'),deadline,cancel);Check(std::holds_alternative<UnixHttpFailure>(rejected)&&!std::get<UnixHttpFailure>(rejected).request_possibly_sent,"oversize body rejected unsent");
 const std::string body="{\"Image\":\"sha256:abc\",\"Labels\":{\"x\":\"line\\r\\nheader\"}}";
 auto result=transport.RoundTripJson(UnixHttpMethod::Post,"/v1.57/containers/create?name=owned",body,deadline,cancel);Check(std::holds_alternative<UnixHttpResponse>(result),"JSON POST completed");
 const auto request=server.promise.get_future().get();const std::string expected="POST /v1.57/containers/create?name=owned HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "+std::to_string(body.size())+"\r\n\r\n"+body;Check(request==expected,"fixed headers and exact bounded JSON bytes");}
void TestDelete(){Server server;Clock clock;std::atomic_bool cancel{false};auto opened=CreateUnixHttpTransport({server.path,static_cast<std::uint32_t>(geteuid()),static_cast<std::uint32_t>(geteuid())},clock);auto& transport=*std::get<std::unique_ptr<IUnixHttpTransport>>(opened);const auto now=std::get<platform::MonoNanos>(clock.Now());
 auto result=transport.RoundTrip(UnixHttpMethod::Delete,"/v1.57/containers/exact?force=0&v=0",{now.value+1000000000},cancel);Check(std::holds_alternative<UnixHttpResponse>(result),"DELETE completed");Check(server.promise.get_future().get()=="DELETE /v1.57/containers/exact?force=0&v=0 HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Length: 0\r\n\r\n","DELETE has exact fixed empty framing");}
#endif
}
int main(){try{
#if defined(__linux__)
 TestJson();TestDelete();std::cout<<"native JSON body/delete transport tests passed\n";
#else
 std::cout<<"native JSON transport requires Linux\n";
#endif
 return 0;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
