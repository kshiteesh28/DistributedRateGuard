#pragma once
#include <atomic>
#include <cstdint>
#include <fcntl.h>
#include <unistd.h>
#include <streambuf>
#include <string>
#include <stdexcept>
namespace rateguard::runtime {
  class BoundedOutput final : public std::streambuf {
    public:
    BoundedOutput(std::string destination,std::uint64_t cap):destination_(std::move(destination)),cap_(cap){
      if(destination_.empty()||destination_[0]!='/')throw std::runtime_error("output_path");
      temporary_=destination_+".tmp";
      fd_=::open(temporary_.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
      if(fd_<0)throw std::runtime_error("output_create");
    }
    ~BoundedOutput() override{
      if(fd_>=0)::close(fd_);
    }
    bool failed() const noexcept{
      return failed_.load();
    }
    std::uint64_t bytes() const noexcept{
      return used_;
    }
    void Finish(){
      if(failed()||::fsync(fd_)!=0)throw std::runtime_error("output_sync");
      if(::close(fd_)!=0){
        fd_=-1;
        throw std::runtime_error("output_close");
      }
      fd_=-1;
      if(::link(temporary_.c_str(),destination_.c_str())!=0||::unlink(temporary_.c_str())!=0)throw std::runtime_error("output_publish");
      auto parent=destination_.substr(0,destination_.find_last_of('/'));
      int dir=::open(parent.empty()?"/":parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
      if(dir<0)throw std::runtime_error("output_parent");
      const bool ok=::fsync(dir)==0;
      ::close(dir);
      if(!ok)throw std::runtime_error("output_directory_sync");
    }
    protected:
    std::streamsize xsputn(const char* data,std::streamsize count) override{
      if(count<0||static_cast<std::uint64_t>(count)>cap_-used_){
        failed_=true;
        return 0;
      }
      std::streamsize offset=0;
      while(offset<count){
        auto n=::write(fd_,data+offset,static_cast<std::size_t>(count-offset));
        if(n<=0){
          failed_=true;
          return offset;
        }
        offset+=n;
        used_+=static_cast<std::uint64_t>(n);
      }
      return count;
    }
    int_type overflow(int_type ch) override{
      if(traits_type::eq_int_type(ch,traits_type::eof()))return traits_type::not_eof(ch);
      char c=traits_type::to_char_type(ch);
      return xsputn(&c,1)==1?ch:traits_type::eof();
    }
    private:
    std::string destination_,temporary_;
    std::uint64_t cap_{
    }
    ,used_{
    }
    ;
    int fd_{
      -1
    }
    ;
    std::atomic_bool failed_{
      false
    }
    ;
  }
  ;
}
