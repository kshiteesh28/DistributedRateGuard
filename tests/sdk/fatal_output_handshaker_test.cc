// Compile this TU against the exact source-built shared SDK, never production.
#include "src/core/lib/security/transport/security_handshaker.cc"
#include "src/core/tsi/transport_security.h"
#include <grpc/grpc.h>
#include <grpc/support/alloc.h>
#include <cstdlib>
#include <iostream>
#include <string>
#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

namespace {
int failures = 0;
void Check(bool ok, const char* label) { if (!ok) { ++failures; std::cerr << "FAIL " << label << '\n'; } }
struct Counts { std::atomic<int> writes{}, reads{}, shutdowns{}, destroyed{}, tsi_destroyed{}, peer_checks{}, completions{}; std::atomic<bool> completion_failed{}; std::atomic<std::size_t> sent{}; };
struct Endpoint {
  grpc_endpoint base{}; Counts* counts; grpc_closure* pending{};
  bool immediate; bool write_error; std::mutex mutex;
  Endpoint(const grpc_endpoint_vtable* v, Counts* c, bool i, bool e)
      : base{v}, counts(c), immediate(i), write_error(e) {}
};
Endpoint* E(grpc_endpoint* p) { return reinterpret_cast<Endpoint*>(p); }
void Read(grpc_endpoint* p, grpc_slice_buffer*, grpc_closure* cb, bool, int) {
  ++E(p)->counts->reads;
  grpc_core::ExecCtx::Run(DEBUG_LOCATION, cb, GRPC_ERROR_CREATE("unexpected read"));
}
void Write(grpc_endpoint* p, grpc_slice_buffer* slices, grpc_closure* cb, void*, int) {
  auto* e=E(p); ++e->counts->writes; e->counts->sent += slices->length;
  std::lock_guard<std::mutex> lock(e->mutex);
  Check(e->pending == nullptr, "at most one pending write");
  if (e->immediate) grpc_core::ExecCtx::Run(DEBUG_LOCATION,cb,e->write_error?GRPC_ERROR_CREATE("injected write error"):absl::OkStatus());
  else e->pending=cb;
}
void Poll(grpc_endpoint*, grpc_pollset*) {}
void PollSet(grpc_endpoint*, grpc_pollset_set*) {}
void Shutdown(grpc_endpoint* p, grpc_error_handle why) {
  auto* e=E(p); ++e->counts->shutdowns;
  grpc_closure* cb;
  { std::lock_guard<std::mutex> lock(e->mutex); cb=e->pending; e->pending=nullptr; }
  if (cb) grpc_core::ExecCtx::Run(DEBUG_LOCATION,cb,why);
}
void Destroy(grpc_endpoint* p) { ++E(p)->counts->destroyed; delete E(p); }
absl::string_view Name(grpc_endpoint*) { return "fake:fatal-output-test"; }
int Fd(grpc_endpoint*) { return -1; }
bool Tracking(grpc_endpoint*) { return false; }
const grpc_endpoint_vtable ep_vtable{Read,Write,Poll,PollSet,PollSet,Shutdown,Destroy,Name,Name,Fd,Tracking};
class Connector final : public grpc_security_connector {
 public:
  explicit Connector(Counts* counts):grpc_security_connector("test"),counts_(counts) {}
  void check_peer(tsi_peer peer, grpc_endpoint*, const grpc_core::ChannelArgs&,
      grpc_core::RefCountedPtr<grpc_auth_context>*,grpc_closure* cb) override {
    ++counts_->peer_checks; tsi_peer_destruct(&peer);
    grpc_core::ExecCtx::Run(DEBUG_LOCATION,cb,GRPC_ERROR_CREATE("unexpected peer check"));
  }
  void cancel_check_peer(grpc_closure*,grpc_error_handle) override {}
  int cmp(const grpc_security_connector* other) const override { return other==this?0:1; }
  grpc_core::UniqueTypeName type() const override { static grpc_core::UniqueTypeName::Factory name("fault-test"); return name.Create(); }
 private: Counts* counts_;
};
struct FakeTsi { tsi_handshaker base{}; Counts* counts; std::string bytes; tsi_result status; bool null_output=false; };
void TsiDestroy(tsi_handshaker* p) { auto* f=reinterpret_cast<FakeTsi*>(p); ++f->counts->tsi_destroyed; delete f; }
tsi_result Next(tsi_handshaker* p,const unsigned char*,size_t,const unsigned char** bytes,size_t* n,
                tsi_handshaker_result** result,tsi_handshaker_on_next_done_cb,void*,std::string*) {
  auto* f=reinterpret_cast<FakeTsi*>(p); *bytes=f->null_output?nullptr:reinterpret_cast<const unsigned char*>(f->bytes.data()); *n=f->bytes.size(); *result=nullptr; return f->status;
}
const tsi_handshaker_vtable tsi_vtable{nullptr,nullptr,nullptr,nullptr,nullptr,TsiDestroy,Next,nullptr};
void Done(void* p,grpc_error_handle error) { auto* c=static_cast<Counts*>(p); c->completion_failed=!error.ok(); ++c->completions; }
void Case(std::size_t bytes,bool immediate,bool write_error,bool cancel,tsi_result status=TSI_PROTOCOL_FAILURE,bool null_output=false) {
  Counts c;
  {
    grpc_core::ExecCtx exec;
    auto* ep=new Endpoint(&ep_vtable,&c,immediate,write_error);
    auto connector=grpc_core::MakeRefCounted<Connector>(&c);
    auto* tsi=new FakeTsi{{&tsi_vtable,false,false,false},&c,std::string(bytes,'x'),status};
    tsi->null_output=null_output;
    auto h=grpc_core::MakeRefCounted<grpc_core::SecurityHandshaker>(&tsi->base,connector.get(),grpc_core::ChannelArgs());
    grpc_core::HandshakerArgs args;
    args.endpoint=&ep->base;
    args.read_buffer=static_cast<grpc_slice_buffer*>(gpr_malloc(sizeof(grpc_slice_buffer)));
    grpc_slice_buffer_init(args.read_buffer);
    grpc_closure done;
    GRPC_CLOSURE_INIT(&done,Done,&c,grpc_schedule_on_exec_ctx);
    h->DoHandshake(nullptr,&done,&args);
    if (cancel) h->Shutdown(GRPC_ERROR_CREATE("original handshake deadline/cancellation"));
    if (ep->pending) {
      auto* cb=ep->pending;ep->pending=nullptr;
      grpc_core::ExecCtx::Run(DEBUG_LOCATION,cb,write_error?GRPC_ERROR_CREATE("injected write error"):absl::OkStatus());
    }
    exec.Flush();
    Check(c.completions==1 && c.completion_failed,"exactly one failed completion");
    Check(c.peer_checks==0,"failure never reaches peer verification");
    Check(args.endpoint==nullptr && args.read_buffer==nullptr,"failed endpoint never published");
    const bool eligible=bytes>0 && bytes<=65536 && status==TSI_PROTOCOL_FAILURE && !null_output;
    Check(c.writes==(eligible?1:0),"only eligible bounded protocol failure writes once");
    Check(c.sent==(eligible?bytes:0),"exact bounded output length");
    Check(c.reads==0,"no extra read after failure");
    h.reset();connector.reset();exec.Flush();
  }
  Check(c.destroyed==1 && c.tsi_destroyed==1,"owned endpoint and TSI destroyed exactly once");
}
void ManagerDone(void* p, grpc_error_handle error) {
  auto* args=static_cast<grpc_core::HandshakerArgs*>(p);
  auto* counts=static_cast<Counts*>(args->user_data);
  counts->completion_failed=!error.ok() && args->endpoint==nullptr && args->read_buffer==nullptr;
  ++counts->completions;
}
void OriginalDeadlineCase() {
  Counts c;
  auto manager=grpc_core::MakeRefCounted<grpc_core::HandshakeManager>();
  auto connector=grpc_core::MakeRefCounted<Connector>(&c);
  auto* tsi=new FakeTsi{{&tsi_vtable,false,false,false},&c,std::string(8,'x'),TSI_PROTOCOL_FAILURE};
  {
    grpc_core::ExecCtx exec;
    manager->Add(grpc_core::MakeRefCounted<grpc_core::SecurityHandshaker>(
        &tsi->base,connector.get(),grpc_core::ChannelArgs()));
    auto* ep=new Endpoint(&ep_vtable,&c,false,false);
    manager->DoHandshake(&ep->base,grpc_core::ChannelArgs(),
        grpc_core::Timestamp::Now()+grpc_core::Duration::Milliseconds(20),nullptr,ManagerDone,&c);
    exec.Flush();
  }
  const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
  while(c.completions.load()==0 && std::chrono::steady_clock::now()<end)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  Check(c.completions==1 && c.completion_failed,"original manager timer ends pending failed-output write");
  if(c.completions.load()==0) std::abort();
  Check(c.writes==1 && c.peer_checks==0 && c.reads==0,"timer neither renews write nor authenticates");
  {
    grpc_core::ExecCtx exec;
    manager.reset();connector.reset();exec.Flush();
  }
  const auto cleanup_end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
  while((c.destroyed.load()!=1 || c.tsi_destroyed.load()!=1) && std::chrono::steady_clock::now()<cleanup_end)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  Check(c.destroyed==1 && c.tsi_destroyed==1,"deadline path releases endpoint and TSI");
  if(c.destroyed.load()!=1 || c.tsi_destroyed.load()!=1) std::abort();
}
}
int main() {
  grpc_init();
  Case(0,true,false,false); Case(65537,true,false,false);
  Case(8,true,false,false); Case(65536,true,false,false);
  Case(8,true,true,false); Case(8,false,false,false);
  Case(8,false,true,false); Case(8,false,false,true);
  Case(8,true,false,true); Case(8,true,false,false,TSI_INTERNAL_ERROR);
  Case(8,true,false,false,TSI_PROTOCOL_FAILURE,true);
  OriginalDeadlineCase();
  grpc_shutdown();
  if(failures)return 1;
  std::cout << "PASS fatal-output failure completion and ownership controls\n";
}
