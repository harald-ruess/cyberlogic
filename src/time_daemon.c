#include "cl_time_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested=0;
static void stop_handler(int sig) { (void)sig; stop_requested=1; }

static int parse_u64(const char *s,uint64_t max,uint64_t *out) {
    if (!s || !*s || !out || *s=='-' || *s=='+') return 0;
    errno=0; char *end=NULL; unsigned long long v=strtoull(s,&end,10);
    if (errno!=0 || end==s || *end!='\0' || (uint64_t)v>max) return 0;
    *out=(uint64_t)v; return 1;
}
static int valid_id(const char *s) {
    if (!s) return 0;
    size_t n=strlen(s);
    if (n==0 || n>=CL_TIME_PRINCIPAL_BYTES) return 0;
    for (size_t i=0;i<n;i++) {
        unsigned char c=(unsigned char)s[i];
        if (!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
              (c>='0'&&c<='9')||c=='.'||c=='_'||c=='-')) return 0;
    }
    return 1;
}
static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)!=0) return -1;
    return (int64_t)ts.tv_sec*1000+(int64_t)(ts.tv_nsec/1000000L);
}
static void usage(FILE *f) {
    (void)fprintf(f,"usage: cyberlogic-time --dev-stub [--id NAME] [--bind 127.0.0.1] [--port PORT] [--run-ms N]\n");
}

int main(int argc,char **argv) {
    const char *id="time_demo",*bind_ip="127.0.0.1";
    uint64_t port64=9100,run_ms=0; int dev_stub=0;
    for (int i=1;i<argc;i++) {
        if (strcmp(argv[i],"--help")==0) { usage(stdout); return 0; }
        if (strcmp(argv[i],"--version")==0) {
            (void)puts("cyberlogic-time " CYBERLOGIC_VERSION); return 0;
        }
        if (strcmp(argv[i],"--dev-stub")==0) { dev_stub=1; continue; }
        if (strcmp(argv[i],"--id")==0 || strcmp(argv[i],"--bind")==0 ||
            strcmp(argv[i],"--port")==0 || strcmp(argv[i],"--run-ms")==0) {
            if (i+1>=argc) { usage(stderr); return 2; }
            const char *value=argv[++i];
            if (strcmp(argv[i-1],"--id")==0) id=value;
            else if (strcmp(argv[i-1],"--bind")==0) bind_ip=value;
            else if (strcmp(argv[i-1],"--port")==0) {
                if (!parse_u64(value,65535U,&port64) || port64==0) return 2;
            } else if (!parse_u64(value,UINT64_MAX,&run_ms)) return 2;
        } else { usage(stderr); return 2; }
    }
    if (!dev_stub || !valid_id(id)) {
        (void)fprintf(stderr,"production signer unavailable; loopback test mode requires --dev-stub and a valid --id\n");
        return 2;
    }
    struct in_addr addr;
    if (inet_pton(AF_INET,bind_ip,&addr)!=1 ||
        (ntohl(addr.s_addr)&0xff000000U)!=0x7f000000U) {
        (void)fprintf(stderr,"development time agent only binds an IPv4 loopback address\n");
        return 2;
    }

    uint8_t seed[32]={0}; seed[0]=0x42;
    cl_local_signer_t signer;
    if (cl_local_signer_init(&signer,id,seed)!=0) return 1;
    cl_time_service_t service;
    if (cl_time_service_init(&service,id,cl_default_signer_ops(),&signer,
                             cl_time_system_clock,NULL)!=CL_TIME_OK) return 1;

    int fd=socket(AF_INET,SOCK_STREAM,0);
    if (fd<0) return 1;
    int one=1;
    (void)setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in sa; memset(&sa,0,sizeof(sa));
    sa.sin_family=AF_INET;sa.sin_addr=addr;sa.sin_port=htons((uint16_t)port64);
    if (bind(fd,(struct sockaddr *)&sa,sizeof(sa))!=0 || listen(fd,16)!=0) {
        (void)fprintf(stderr,"cyberlogic-time: listen failed: %s\n",strerror(errno));
        close(fd); return 1;
    }
    signal(SIGINT,stop_handler);signal(SIGTERM,stop_handler);
    int64_t started=monotonic_ms();
    if (started<0) { close(fd); return 1; }
    (void)printf("cyberlogic-time dev-stub listening on %s:%u as %s\n",
                 bind_ip,(unsigned)port64,id);(void)fflush(stdout);
    while (!stop_requested) {
        if (run_ms>0) {
            int64_t now=monotonic_ms();
            if (now<0 || (uint64_t)(now-started)>=run_ms) break;
        }
        struct pollfd pfd={.fd=fd,.events=POLLIN,.revents=0};
        int rc=poll(&pfd,1,100);
        if (rc<0 && errno==EINTR) continue;
        if (rc<0) break;
        if (rc==0 || (pfd.revents&POLLIN)==0) continue;
        int client=accept(fd,NULL,NULL);
        if (client<0) { if (errno==EINTR) continue; break; }
        (void)cl_time_wire_serve_once(client,&service,2000U);
        close(client);
    }
    close(fd); memset(&signer,0,sizeof(signer));
    return 0;
}
