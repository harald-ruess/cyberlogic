#include "cl_time_wire.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    cl_time_service_t *service;
    cl_time_status_t result;
} server_args_t;

static int fixed_clock(void *ctx,int64_t *sec,uint32_t *nsec) {
    (void)ctx;*sec=1800000000;*nsec=456789123U;return 0;
}
static void *serve_thread(void *arg) {
    server_args_t *a=(server_args_t *)arg;
    a->result=cl_time_wire_serve_once(a->fd,a->service,2000U);
    return NULL;
}
static int check(int yes,const char *name) {
    if (!yes) { fprintf(stderr,"[test_time_wire] FAIL: %s\n",name);return 0; }
    printf("[test_time_wire] PASS: %s\n",name);return 1;
}
static void put_u32(uint8_t *p,uint32_t n) {
    p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n;
}
static int integration_client(uint16_t port) {
    uint8_t seed[32]={0};seed[0]=0x42;
    cl_local_signer_t signer;
    if (cl_local_signer_init(&signer,"time_demo",seed)!=0) return 1;
    int fd=-1;
    for (unsigned attempt=0;attempt<30U;attempt++) {
        fd=socket(AF_INET,SOCK_STREAM,0);
        if (fd<0) return 1;
        struct sockaddr_in sa;memset(&sa,0,sizeof(sa));
        sa.sin_family=AF_INET;sa.sin_port=htons(port);
        (void)inet_pton(AF_INET,"127.0.0.1",&sa.sin_addr);
        if (connect(fd,(struct sockaddr *)&sa,sizeof(sa))==0) break;
        close(fd);fd=-1;
        struct timespec delay={0,50000000L};(void)nanosleep(&delay,NULL);
    }
    if (fd<0) return 1;
    uint8_t nonce[CL_TIME_NONCE_BYTES];memset(nonce,0x28,sizeof(nonce));
    cl_time_attestation_t a;
    cl_time_status_t st=cl_time_wire_request_once(fd,nonce,&a,2000U);
    close(fd);
    int rc=st==CL_TIME_OK &&
        cl_time_verify(&signer.pub,cl_default_signer_ops(),nonce,&a)==CL_TIME_OK &&
        strcmp(a.principal,"time_demo")==0;
    memset(&signer,0,sizeof(signer));
    return rc?0:1;
}

int main(int argc,char **argv) {
    if (argc==3 && strcmp(argv[1],"--connect")==0) {
        char *end=NULL;unsigned long p=strtoul(argv[2],&end,10);
        if (!end || *end!='\0' || p==0 || p>65535UL) return 2;
        int rc=integration_client((uint16_t)p);
        if (rc==0) puts("[test_time_wire] PASS: TCP time agent issue/verify");
        return rc;
    }
    uint8_t seed[32]={0};seed[0]=0x42;
    cl_local_signer_t signer;
    if (cl_local_signer_init(&signer,"time_unit",seed)!=0) return 1;
    cl_time_service_t service;
    if (cl_time_service_init(&service,"time_unit",cl_default_signer_ops(),
            &signer,fixed_clock,NULL)!=CL_TIME_OK) return 1;

    int ok=1,sv[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0) return 1;
    server_args_t args={sv[1],&service,CL_TIME_INVALID_ARGUMENT};
    pthread_t th;
    if (pthread_create(&th,NULL,serve_thread,&args)!=0) return 1;
    uint8_t nonce[32];memset(nonce,0x39,sizeof(nonce));cl_time_attestation_t a;
    cl_time_status_t st=cl_time_wire_request_once(sv[0],nonce,&a,2000U);
    (void)pthread_join(th,NULL);close(sv[0]);close(sv[1]);
    ok &= check(st==CL_TIME_OK && args.result==CL_TIME_OK &&
                cl_time_verify(&signer.pub,cl_default_signer_ops(),nonce,&a)==CL_TIME_OK,
                "framed TCP request returns verifiable signed time claim");

    if (socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0) return 1;
    args=(server_args_t){sv[1],&service,CL_TIME_INVALID_ARGUMENT};
    if (pthread_create(&th,NULL,serve_thread,&args)!=0) return 1;
    uint8_t bad_prefix[4];put_u32(bad_prefix,UINT32_MAX);
    (void)write(sv[0],bad_prefix,sizeof(bad_prefix));shutdown(sv[0],SHUT_RDWR);
    (void)pthread_join(th,NULL);close(sv[0]);close(sv[1]);
    ok &= check(args.result==CL_TIME_VERIFY_ERROR,
                "reject oversized request frame before body read");

    if (socketpair(AF_UNIX,SOCK_STREAM,0,sv)!=0) return 1;
    args=(server_args_t){sv[1],&service,CL_TIME_INVALID_ARGUMENT};
    if (pthread_create(&th,NULL,serve_thread,&args)!=0) return 1;
    uint8_t bad_request[4+CL_TIME_REQUEST_BODY_BYTES];
    put_u32(bad_request,CL_TIME_REQUEST_BODY_BYTES);
    memcpy(bad_request+4,"CLTR",4);
    bad_request[8]=(uint8_t)(CL_TIME_WIRE_VERSION+1U);
    memset(bad_request+9,0x51,CL_TIME_NONCE_BYTES);
    (void)write(sv[0],bad_request,sizeof(bad_request));
    (void)pthread_join(th,NULL);close(sv[0]);close(sv[1]);
    ok &= check(args.result==CL_TIME_VERIFY_ERROR,
                "reject unsupported request protocol version");
    memset(&signer,0,sizeof(signer));
    return ok?0:1;
}
