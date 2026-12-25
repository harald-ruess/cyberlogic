#include "cl_time_wire.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static uint64_t get_u64(const uint8_t *p) {
    uint64_t x=0;
    for (size_t i=0;i<8;i++) x=(x<<8)|p[i];
    return x;
}
static uint16_t get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);
}
static void put_u32(uint8_t *p,uint32_t x) {
    p[0]=(uint8_t)(x>>24);p[1]=(uint8_t)(x>>16);p[2]=(uint8_t)(x>>8);p[3]=(uint8_t)x;
}
static void put_u64(uint8_t *p,uint64_t x) {
    for (size_t i=0;i<8;i++) p[i]=(uint8_t)(x>>(56U-8U*(unsigned)i));
}
static void put_u16(uint8_t *p,uint16_t x) {
    p[0]=(uint8_t)(x>>8);p[1]=(uint8_t)x;
}
static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)!=0) return -1;
    return (int64_t)ts.tv_sec*1000+(int64_t)(ts.tv_nsec/1000000L);
}
static int wait_fd(int fd,short events,int64_t deadline) {
    for (;;) {
        int64_t now=monotonic_ms();
        if (now<0 || now>=deadline) return -1;
        int64_t left=deadline-now;
        int timeout=left>INT32_MAX?INT32_MAX:(int)left;
        struct pollfd pfd={.fd=fd,.events=events,.revents=0};
        int rc=poll(&pfd,1,timeout);
        if (rc<0 && errno==EINTR) continue;
        if ((pfd.revents&events)!=0) return 0;
        if (rc<=0 || (pfd.revents&(POLLERR|POLLHUP|POLLNVAL))!=0) return -1;
    }
}
static int read_full(int fd,uint8_t *buf,size_t len,int64_t deadline) {
    size_t off=0;
    while (off<len) {
        if (wait_fd(fd,POLLIN,deadline)!=0) return -1;
        ssize_t n=read(fd,buf+off,len-off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        off+=(size_t)n;
    }
    return 0;
}
static int write_full(int fd,const uint8_t *buf,size_t len,int64_t deadline) {
    size_t off=0;
    while (off<len) {
        if (wait_fd(fd,POLLOUT,deadline)!=0) return -1;
#ifdef MSG_NOSIGNAL
        ssize_t n=send(fd,buf+off,len-off,MSG_NOSIGNAL);
#else
        ssize_t n=send(fd,buf+off,len-off,0);
#endif
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        off+=(size_t)n;
    }
    return 0;
}

cl_time_status_t cl_time_wire_serve_once(int fd,cl_time_service_t *service,
                                         uint32_t timeout_ms) {
    uint8_t prefix[4],request[CL_TIME_REQUEST_BODY_BYTES];
    int64_t now=monotonic_ms();
    if (fd<0 || !service || timeout_ms==0 || now<0 ||
        now>INT64_MAX-(int64_t)timeout_ms) return CL_TIME_INVALID_ARGUMENT;
#ifdef SO_NOSIGPIPE
    int no_sigpipe=1;
    if (setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&no_sigpipe,sizeof(no_sigpipe))!=0)
        return CL_TIME_VERIFY_ERROR;
#endif
    int64_t deadline=now+(int64_t)timeout_ms;
    if (read_full(fd,prefix,sizeof prefix,deadline)!=0 ||
        get_u32(prefix)!=CL_TIME_REQUEST_BODY_BYTES ||
        read_full(fd,request,sizeof request,deadline)!=0 ||
        memcmp(request,"CLTR",4)!=0 || request[4]!=CL_TIME_WIRE_VERSION)
        return CL_TIME_VERIFY_ERROR;
    cl_time_attestation_t a;
    cl_time_status_t st=cl_time_issue(service,request+5,&a);
    if (st!=CL_TIME_OK) return st;
    uint8_t body[CL_TIME_RESPONSE_MAX_BYTES];
    size_t pn=strnlen(a.principal,sizeof a.principal);
    if (pn==0 || pn>=sizeof a.principal || a.signature.len==0 ||
        a.signature.len>sizeof a.signature.bytes) return CL_TIME_SIGN_ERROR;
    size_t body_len=CL_TIME_RESPONSE_FIXED_BYTES+a.signature.len;
    memcpy(body,"CLTA",4);body[4]=CL_TIME_WIRE_VERSION;
    memset(body+5,0,CL_TIME_PRINCIPAL_BYTES);
    memcpy(body+5,a.principal,pn);
    put_u64(body+69,(uint64_t)a.unix_seconds);
    put_u32(body+77,a.nanoseconds);
    put_u64(body+81,a.sequence);
    put_u16(body+89,(uint16_t)a.signature.len);
    memcpy(body+CL_TIME_RESPONSE_FIXED_BYTES,a.signature.bytes,a.signature.len);
    put_u32(prefix,(uint32_t)body_len);
    now=monotonic_ms();
    if (now<0 || now>INT64_MAX-(int64_t)timeout_ms) return CL_TIME_CLOCK_ERROR;
    deadline=now+(int64_t)timeout_ms;
    if (write_full(fd,prefix,sizeof prefix,deadline)!=0 ||
        write_full(fd,body,body_len,deadline)!=0) return CL_TIME_VERIFY_ERROR;
    return CL_TIME_OK;
}

cl_time_status_t cl_time_wire_request_once(int fd,
                                           const uint8_t nonce[CL_TIME_NONCE_BYTES],
                                           cl_time_attestation_t *out,
                                           uint32_t timeout_ms) {
    uint8_t request[4+CL_TIME_REQUEST_BODY_BYTES],prefix[4];
    if (fd<0 || !nonce || !out || timeout_ms==0) return CL_TIME_INVALID_ARGUMENT;
    put_u32(request,CL_TIME_REQUEST_BODY_BYTES);
    memcpy(request+4,"CLTR",4);request[8]=CL_TIME_WIRE_VERSION;
    memcpy(request+9,nonce,CL_TIME_NONCE_BYTES);
    int64_t now=monotonic_ms();
    if (now<0 || now>INT64_MAX-(int64_t)timeout_ms) return CL_TIME_INVALID_ARGUMENT;
    int64_t deadline=now+(int64_t)timeout_ms;
    if (write_full(fd,request,sizeof request,deadline)!=0 ||
        read_full(fd,prefix,sizeof prefix,deadline)!=0) return CL_TIME_VERIFY_ERROR;
    uint32_t body_len=get_u32(prefix);
    if (body_len<CL_TIME_RESPONSE_FIXED_BYTES || body_len>CL_TIME_RESPONSE_MAX_BYTES)
        return CL_TIME_VERIFY_ERROR;
    uint8_t body[CL_TIME_RESPONSE_MAX_BYTES];
    if (read_full(fd,body,body_len,deadline)!=0 || memcmp(body,"CLTA",4)!=0 ||
        body[4]!=CL_TIME_WIRE_VERSION) return CL_TIME_VERIFY_ERROR;
    uint16_t sig_len=get_u16(body+89);
    if (sig_len==0 || body_len!=CL_TIME_RESPONSE_FIXED_BYTES+sig_len)
        return CL_TIME_VERIFY_ERROR;
    memset(out,0,sizeof(*out));
    size_t pn=0;
    while (pn<CL_TIME_PRINCIPAL_BYTES && body[5+pn]!=0) pn++;
    if (pn==0 || pn==CL_TIME_PRINCIPAL_BYTES) return CL_TIME_VERIFY_ERROR;
    for (size_t i=pn+1;i<CL_TIME_PRINCIPAL_BYTES;i++)
        if (body[5+i]!=0) return CL_TIME_VERIFY_ERROR;
    memcpy(out->principal,body+5,pn);
    memcpy(out->nonce,nonce,CL_TIME_NONCE_BYTES);
    uint64_t sec=get_u64(body+69),seq=get_u64(body+81);
    if (sec>(uint64_t)INT64_MAX) return CL_TIME_VERIFY_ERROR;
    out->unix_seconds=(int64_t)sec;out->nanoseconds=get_u32(body+77);
    out->sequence=seq;out->signature.len=sig_len;
    memcpy(out->signature.bytes,body+CL_TIME_RESPONSE_FIXED_BYTES,sig_len);
    if (out->nanoseconds>=1000000000U || seq==0 || seq>(uint64_t)INT64_MAX)
        return CL_TIME_VERIFY_ERROR;
    return CL_TIME_OK;
}
