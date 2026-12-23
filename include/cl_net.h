#ifndef CL_NET_H
#define CL_NET_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define CL_MAGIC_BYTES      "CYBL"
#define CL_PROTO_VERSION    1
#define CL_BLOOM_BYTES      32 /* 256-bit capability Bloom filter */
#define CL_MAX_PEERS        64

typedef enum {
    CL_MSG_BEACON       = 1, /* UDP multicast capability advertisement    */
    CL_MSG_PING         = 2, /* Tier-1 SWIM peer liveness probe           */
    CL_MSG_PONG         = 3, /* Tier-1 SWIM liveness reply                */
    CL_MSG_GOAL_REQ     = 4, /* Query for (Peer |> Goal) or open void     */
    CL_MSG_ASK_SUBGOAL  = 5, /* Guarded backward query during negotiation */
    CL_MSG_GOAL_PROOF   = 6, /* Proof term / collapsed attestation        */
    CL_MSG_GOAL_FAIL    = 7, /* Finite failure -> backtrack               */
    CL_MSG_TX_HEARTBEAT = 8, /* Tier-2 active goal-cohort lease renewal   */
    CL_MSG_TX_PREPARE   = 9, /* Evidential 2PC prepare check              */
    CL_MSG_TX_COMMIT    = 10,/* Final binding transaction certificate     */
    CL_MSG_TX_ABORT     = 11 /* Cancel branch & release holds             */
} cl_msg_type_t;

typedef struct {
    uint8_t  magic[4];         /* "CYBL"                                  */
    uint8_t  version;          /* 1                                       */
    uint8_t  msg_type;         /* cl_msg_type_t                           */
    uint16_t flags;
    uint8_t  tx_id[16];        /* Root transaction UUID                   */
    uint8_t  goal_id[16];      /* Subgoal UUID (cycle check)              */
    uint8_t  sender_pk_id[32]; /* SHA-256 of sender public key            */
    uint32_t lease_ms;         /* Cohort lease TTL                        */
    uint32_t payload_len;
} cl_frame_hdr_t;

typedef struct {
    char     agent_id[32];
    uint16_t tcp_port;
    uint16_t udp_port;
    uint8_t  incarnation[16];
    uint8_t  export_bloom[CL_BLOOM_BYTES];
} cl_beacon_payload_t;

void cl_bloom_add(uint8_t bloom[CL_BLOOM_BYTES], const char *pred, uint16_t arity);
bool cl_bloom_may_contain(const uint8_t bloom[CL_BLOOM_BYTES],
                          const char *pred, uint16_t arity);

#endif /* CL_NET_H */
