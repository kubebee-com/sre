#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

static int g_guard_enabled = 0;
static int g_block_dns = 0;

__attribute__((constructor))
static void init_sre_egress_guard(void) {
    const char *v = getenv("SRE_EGRESS_GUARD");
    if (v && (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "TRUE") == 0)) {
        g_guard_enabled = 1;
    }
    const char *bd = getenv("SRE_EGRESS_BLOCK_DNS");
    if (bd && strcmp(bd, "1") == 0) {
        g_block_dns = 1;
    }
}

static int is_guard_enabled(void) {
    return g_guard_enabled;
}

static int is_ipv4_imds_or_linklocal(uint32_t ip_host_order) {
    /* 169.254.0.0/16 (IMDS / link-local) */
    if ((ip_host_order & 0xFFFF0000U) == 0xA9FE0000U) {
        return 1;
    }
    /* 100.100.100.200 (Alibaba cloud IMDS) */
    if (ip_host_order == 0x646464C8U) {
        return 1;
    }
    return 0;
}

static int is_ipv4_loopback(uint32_t ip_host_order) {
    return (ip_host_order & 0xFF000000U) == 0x7F000000U;
}

static int is_ipv6_loopback(const struct in6_addr *a) {
    static const uint8_t lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return memcmp(a->s6_addr, lo, 16) == 0;
}

static int is_ipv6_v4mapped(const struct in6_addr *a, uint32_t *out_host_order) {
    static const uint8_t prefix[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if (memcmp(a->s6_addr, prefix, 12) == 0) {
        uint32_t net_order;
        memcpy(&net_order, &a->s6_addr[12], 4);
        *out_host_order = ntohl(net_order);
        return 1;
    }
    return 0;
}

static int is_ipv6_imds_or_ula(const struct in6_addr *a) {
    /* fe80::/10 link-local */
    if (a->s6_addr[0] == 0xFE && (a->s6_addr[1] & 0xC0) == 0x80) {
        return 1;
    }
    /* fc00::/7 ULA including AWS/GCP IPv6 IMDS fd00:ec2::254, fd00:c1::a9fe:a9fe */
    if ((a->s6_addr[0] & 0xFE) == 0xFC) {
        return 1;
    }
    return 0;
}

static int check_sockaddr_allowed(const struct sockaddr *addr, socklen_t addrlen) {
    if (!is_guard_enabled() || addr == NULL) {
        return 1;
    }
    if (addr->sa_family == AF_UNIX || addr->sa_family == AF_LOCAL ||
        addr->sa_family == AF_NETLINK || addr->sa_family == AF_UNSPEC) {
        return 1;
    }
    if (addr->sa_family == AF_INET) {
        if (addrlen < sizeof(struct sockaddr_in)) {
            return 0;
        }
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        uint16_t port = ntohs(sin->sin_port);
        if (is_ipv4_imds_or_linklocal(ip)) {
            return 0;
        }
        if (is_ipv4_loopback(ip)) {
            return 1;
        }
        if (port == 53) {
            return !g_block_dns;
        }
        /* All direct non-loopback TCP/UDP sockets must traverse the guardrail proxy. */
        return 0;
    }
    if (addr->sa_family == AF_INET6) {
        if (addrlen < sizeof(struct sockaddr_in6)) {
            return 0;
        }
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        uint16_t port = ntohs(sin6->sin6_port);
        uint32_t mapped_v4 = 0;
        if (is_ipv6_v4mapped(&sin6->sin6_addr, &mapped_v4)) {
            if (is_ipv4_imds_or_linklocal(mapped_v4)) {
                return 0;
            }
            if (is_ipv4_loopback(mapped_v4)) {
                return 1;
            }
            return port == 53 && !g_block_dns;
        }
        if (is_ipv6_imds_or_ula(&sin6->sin6_addr)) {
            return 0;
        }
        if (is_ipv6_loopback(&sin6->sin6_addr)) {
            return 1;
        }
        if (port == 53) {
            return !g_block_dns;
        }
        return 0;
    }
    return 0;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
    static connect_fn real_connect = NULL;
    if (!real_connect) {
        real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    }
    if (!check_sockaddr_allowed(addr, addrlen)) {
        errno = EACCES;
        return -1;
    }
    return real_connect(sockfd, addr, addrlen);
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    typedef ssize_t (*sendto_fn)(int, const void *, size_t, int,
                                 const struct sockaddr *, socklen_t);
    static sendto_fn real_sendto = NULL;
    if (!real_sendto) {
        real_sendto = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    }
    if (dest_addr != NULL && !check_sockaddr_allowed(dest_addr, addrlen)) {
        errno = EACCES;
        return -1;
    }
    return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
    static sendmsg_fn real_sendmsg = NULL;
    if (!real_sendmsg) {
        real_sendmsg = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");
    }
    if (msg != NULL && msg->msg_name != NULL &&
        !check_sockaddr_allowed((const struct sockaddr *)msg->msg_name, msg->msg_namelen)) {
        errno = EACCES;
        return -1;
    }
    return real_sendmsg(sockfd, msg, flags);
}
