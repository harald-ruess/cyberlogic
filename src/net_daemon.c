#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "cl_net.h"
#include "cl_sha256.h"

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

typedef struct {
    bool                in_use;
    char                agent_id[32];
    struct sockaddr_in  udp_addr;
    uint16_t            tcp_port;
    uint64_t            last_seen_ms;
    uint8_t             export_bloom[CL_BLOOM_BYTES];
} peer_entry_t;

static int open_udp_unicast(uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int open_tcp_listener(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int open_mcast_listener(const char *mcast_ip, uint16_t mcast_port, bool *is_mcast_out) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(mcast_port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr.s_addr = inet_addr(mcast_ip);
    mreq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);

    if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) == 0) {
        unsigned char loop = 1;
        (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
        struct in_addr iface;
        iface.s_addr = htonl(INADDR_LOOPBACK);
        (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &iface, sizeof(iface));
        *is_mcast_out = true;
    } else {
        /* Fallback cleanly in restricted container sandboxes lacking multicast routes */
        *is_mcast_out = false;
    }
    return fd;
}

int main(int argc, char **argv) {
    const char *agent_id = "agent0";
    uint16_t port = 9001;
    char mcast_ip[64] = "239.255.67.76";
    uint16_t mcast_port = 9000;
    uint16_t seed_ports[16];
    size_t num_seeds = 0;
    uint64_t run_ms = 0; /* 0 = run until SIGINT/SIGTERM */

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            agent_id = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mcast") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            const char *colon = strchr(arg, ':');
            if (colon) {
                size_t len = (size_t)(colon - arg);
                if (len < sizeof(mcast_ip)) {
                    memcpy(mcast_ip, arg, len);
                    mcast_ip[len] = '\0';
                }
                mcast_port = (uint16_t)atoi(colon + 1);
            }
        } else if (strcmp(argv[i], "--seed-port") == 0 && i + 1 < argc) {
            if (num_seeds < 16U) {
                seed_ports[num_seeds++] = (uint16_t)atoi(argv[++i]);
            }
        } else if (strcmp(argv[i], "--run-ms") == 0 && i + 1 < argc) {
            run_ms = (uint64_t)atoll(argv[++i]);
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    int udp_fd = open_udp_unicast(port);
    int tcp_fd = open_tcp_listener(port);
    bool mcast_enabled = false;
    int disc_fd = open_mcast_listener(mcast_ip, mcast_port, &mcast_enabled);

    if (udp_fd < 0 || tcp_fd < 0) {
        fprintf(stderr, "[%s] failed to bind TCP/UDP port %u: %s\n",
                agent_id, (unsigned)port, strerror(errno));
        return 1;
    }

    cl_beacon_payload_t self_beacon;
    memset(&self_beacon, 0, sizeof(self_beacon));
    strncpy(self_beacon.agent_id, agent_id, sizeof(self_beacon.agent_id) - 1U);
    self_beacon.tcp_port = port;
    self_beacon.udp_port = port;
    cl_bloom_add(self_beacon.export_bloom, "settled", 4);
    cl_bloom_add(self_beacon.export_bloom, "escrow_ok", 2);

    peer_entry_t peers[CL_MAX_PEERS];
    memset(peers, 0, sizeof(peers));

    uint64_t start_ms = now_ms();
    uint64_t last_beacon_ms = 0;
    uint64_t last_ping_ms = 0;

    printf("[%s] listening on TCP/UDP :%u (mcast=%s:%u enabled=%d)\n",
           agent_id, (unsigned)port, mcast_ip, (unsigned)mcast_port,
           mcast_enabled ? 1 : 0);
    fflush(stdout);

    while (!g_stop) {
        uint64_t t = now_ms();
        if (run_ms > 0 && (t - start_ms) >= run_ms) {
            break;
        }

        /* 1. Periodic Discovery Beacon (multicast + optional localhost seeds) */
        if (t - last_beacon_ms >= 300ULL) {
            uint8_t pkt[sizeof(cl_frame_hdr_t) + sizeof(cl_beacon_payload_t)];
            cl_frame_hdr_t hdr;
            memset(&hdr, 0, sizeof(hdr));
            memcpy(hdr.magic, CL_MAGIC_BYTES, 4U);
            hdr.version = CL_PROTO_VERSION;
            hdr.msg_type = CL_MSG_BEACON;
            hdr.lease_ms = 1500U;
            hdr.payload_len = (uint32_t)sizeof(self_beacon);

            memcpy(pkt, &hdr, sizeof(hdr));
            memcpy(pkt + sizeof(hdr), &self_beacon, sizeof(self_beacon));

            if (mcast_enabled && disc_fd >= 0) {
                struct sockaddr_in dst;
                memset(&dst, 0, sizeof(dst));
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = inet_addr(mcast_ip);
                dst.sin_port = htons(mcast_port);
                (void)sendto(disc_fd, pkt, sizeof(pkt), 0,
                             (struct sockaddr *)&dst, sizeof(dst));
            }
            for (size_t s = 0; s < num_seeds; ++s) {
                if (seed_ports[s] == port) continue;
                struct sockaddr_in sdst;
                memset(&sdst, 0, sizeof(sdst));
                sdst.sin_family = AF_INET;
                sdst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sdst.sin_port = htons(seed_ports[s]);
                (void)sendto(udp_fd, pkt, sizeof(pkt), 0,
                             (struct sockaddr *)&sdst, sizeof(sdst));
            }
            last_beacon_ms = t;
        }

        /* 2. Periodic Tier-1 SWIM Ping & Tier-2 Cohort Lease Heartbeat */
        if (t - last_ping_ms >= 400ULL) {
            for (size_t i = 0; i < CL_MAX_PEERS; ++i) {
                if (!peers[i].in_use) continue;
                cl_frame_hdr_t ping;
                memset(&ping, 0, sizeof(ping));
                memcpy(ping.magic, CL_MAGIC_BYTES, 4U);
                ping.version = CL_PROTO_VERSION;
                ping.msg_type = CL_MSG_PING;
                ping.lease_ms = 1500U;
                (void)sendto(udp_fd, &ping, sizeof(ping), 0,
                             (struct sockaddr *)&peers[i].udp_addr,
                             sizeof(peers[i].udp_addr));
            }
            last_ping_ms = t;
        }

        struct pollfd fds[3];
        nfds_t nfds = 0;
        fds[nfds++] = (struct pollfd){ .fd = udp_fd, .events = POLLIN };
        fds[nfds++] = (struct pollfd){ .fd = tcp_fd, .events = POLLIN };
        if (disc_fd >= 0) {
            fds[nfds++] = (struct pollfd){ .fd = disc_fd, .events = POLLIN };
        }

        int rc = poll(fds, nfds, 100);
        if (rc <= 0) continue;

        /* Handle incoming UDP unicast & multicast packets */
        int rx_fds[2] = { udp_fd, disc_fd };
        for (int rf = 0; rf < 2; ++rf) {
            int rfd = rx_fds[rf];
            if (rfd < 0) continue;
            bool ready = false;
            for (nfds_t k = 0; k < nfds; ++k) {
                if (fds[k].fd == rfd && (fds[k].revents & POLLIN)) ready = true;
            }
            if (!ready) continue;

            uint8_t buf[1024];
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(rfd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&src, &slen);
            if (n < (ssize_t)sizeof(cl_frame_hdr_t)) continue;

            cl_frame_hdr_t hdr;
            memcpy(&hdr, buf, sizeof(hdr));
            if (memcmp(hdr.magic, CL_MAGIC_BYTES, 4U) != 0) continue;

            if (hdr.msg_type == CL_MSG_BEACON &&
                (size_t)n >= sizeof(cl_frame_hdr_t) + sizeof(cl_beacon_payload_t)) {
                cl_beacon_payload_t b;
                memcpy(&b, buf + sizeof(cl_frame_hdr_t), sizeof(b));
                b.agent_id[sizeof(b.agent_id) - 1U] = '\0';
                if (strcmp(b.agent_id, agent_id) == 0 && b.udp_port == port) {
                    continue; /* Ignore own beacon */
                }
                int slot = -1;
                for (int i = 0; i < CL_MAX_PEERS; ++i) {
                    if (peers[i].in_use && strcmp(peers[i].agent_id, b.agent_id) == 0) {
                        slot = i;
                        break;
                    }
                    if (!peers[i].in_use && slot < 0) slot = i;
                }
                if (slot >= 0) {
                    bool is_new = !peers[slot].in_use;
                    peers[slot].in_use = true;
                    strncpy(peers[slot].agent_id, b.agent_id, sizeof(peers[slot].agent_id) - 1U);
                    peers[slot].udp_addr = src;
                    peers[slot].udp_addr.sin_port = htons(b.udp_port);
                    peers[slot].tcp_port = b.tcp_port;
                    peers[slot].last_seen_ms = now_ms();
                    memcpy(peers[slot].export_bloom, b.export_bloom, CL_BLOOM_BYTES);
                    if (is_new) {
                        printf("[%s] discovered peer '%s' on port %u (exports settled/4=%d)\n",
                               agent_id, peers[slot].agent_id, (unsigned)b.udp_port,
                               cl_bloom_may_contain(b.export_bloom, "settled", 4) ? 1 : 0);
                        fflush(stdout);
                    }
                }
            } else if (hdr.msg_type == CL_MSG_PING) {
                cl_frame_hdr_t pong = hdr;
                pong.msg_type = CL_MSG_PONG;
                pong.payload_len = 0;
                (void)sendto(udp_fd, &pong, sizeof(pong), 0,
                             (struct sockaddr *)&src, slen);
            } else if (hdr.msg_type == CL_MSG_PONG) {
                for (int i = 0; i < CL_MAX_PEERS; ++i) {
                    if (peers[i].in_use &&
                        peers[i].udp_addr.sin_port == src.sin_port) {
                        peers[i].last_seen_ms = now_ms();
                    }
                }
            }
        }
    }

    size_t live_peers = 0;
    for (int i = 0; i < CL_MAX_PEERS; ++i) {
        if (peers[i].in_use) live_peers++;
    }
    printf("[%s] clean shutdown (known_peers=%zu)\n", agent_id, live_peers);
    fflush(stdout);

    if (disc_fd >= 0) close(disc_fd);
    close(tcp_fd);
    close(udp_fd);
    return 0;
}
