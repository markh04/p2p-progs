#include "p2p.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t cookie[] = {0x21, 0x12, 0xa4, 0x42};

static uint16_t u16(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

static bool split(char *text, char **service)
{
    char *colon = strrchr(text, ':');
    if (!colon || colon == text) return false;
    uint16_t port;
    *service = colon + 1;
    *colon = '\0';
    return parse_port(*service, &port);
}

struct sockaddr_in resolve_stun(const char *endpoint)
{
    char buf[264], *service;
    if (strlen(endpoint) >= sizeof(buf) || !split(strcpy(buf, endpoint), &service)) {
        fprintf(stderr, "Expected STUN_HOST:PORT\n");
        exit(EXIT_FAILURE);
    }
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM,
                             .ai_flags = AI_NUMERICSERV}, *result;
    int rc = getaddrinfo(buf, service, &hints, &result);
    if (rc) {
        fprintf(stderr, "STUN %s: %s\n", endpoint, gai_strerror(rc));
        exit(EXIT_FAILURE);
    }
    struct sockaddr_in addr = *(const struct sockaddr_in *)result->ai_addr;
    freeaddrinfo(result);
    return addr;
}

static bool mapped_address(const uint8_t *p, size_t n, const uint8_t *request,
                           struct sockaddr_in *addr)
{
    if (n < 20 || u16(p) != 0x0101 || u16(p + 2) != n - 20 ||
        memcmp(p + 4, request + 4, 16)) return false;
    bool found = false;
    for (size_t pos = 20; pos < n; ) {
        if (n - pos < 4) return false;
        uint16_t type = u16(p + pos), len = u16(p + pos + 2);
        size_t padded = ((size_t)len + 3) & ~(size_t)3;
        pos += 4;
        if (padded > n - pos) return false;
        if (type == 0x0020 && len == 8 && p[pos + 1] == 1 && !found) {
            addr->sin_family = AF_INET;
            addr->sin_port = htons(u16(p + pos + 2) ^ u16(cookie));
            uint8_t ip[4];
            for (size_t i = 0; i < 4; ++i) ip[i] = p[pos + 4 + i] ^ cookie[i];
            memcpy(&addr->sin_addr, ip, 4);
            found = addr->sin_port != 0;
        }
        pos += padded;
    }
    return found;
}

static bool discover(int fd, const struct sockaddr_in *stun, struct sockaddr_in *mapped)
{
    uint8_t req[20] = {0, 1};
    memcpy(req + 4, cookie, 4);
    random_bytes(req + 8, 12);
    for (int delay = 500; delay <= 4000; delay *= 2) {
        if (sendto(fd, req, sizeof(req), 0, (const struct sockaddr *)stun, sizeof(*stun)) < 0)
            fail("STUN sendto");
        int64_t until = now_ms() + delay, left;
        while ((left = until - now_ms()) > 0) {
            struct pollfd item = {.fd = fd, .events = POLLIN};
            int rc = poll(&item, 1, (int)left);
            if (rc < 0 && errno == EINTR) continue;
            if (rc < 0) fail("STUN poll");
            if (!rc) break;
            uint8_t reply[2048];
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(fd, reply, sizeof(reply), 0, (struct sockaddr *)&from, &flen);
            if (n >= 0 && (size_t)n < sizeof(reply) && same_address(&from, stun) &&
                mapped_address(reply, (size_t)n, req, mapped)) return true;
        }
    }
    return false;
}

bool parse_peer(const char *text, struct sockaddr_in *peer)
{
    const char *colon = strchr(text, ':');
    char host[INET_ADDRSTRLEN];
    uint16_t port;
    if (!colon || (size_t)(colon - text) >= sizeof(host) || !parse_port(colon + 1, &port))
        return false;
    size_t len = (size_t)(colon - text);
    memcpy(host, text, len);
    host[len] = '\0';
    *peer = (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port)};
    return inet_pton(AF_INET, host, &peer->sin_addr) == 1;
}

struct sockaddr_in select_peer(int fd, const struct sockaddr_in *stun,
                               const struct sockaddr_in *given)
{
    struct sockaddr_in mapped = {0}, last = {0}, peer;
    for (;;) {
        if (!discover(fd, stun, &mapped)) {
            fprintf(stderr, "STUN timeout. Check UDP connectivity and STUN_HOST:PORT.\n");
            exit(EXIT_FAILURE);
        }
        if (!same_address(&last, &mapped)) {
            printf("Public endpoint: %s:%u\n", inet_ntoa(mapped.sin_addr), ntohs(mapped.sin_port));
            if (given) return *given;
            puts("Enter peer IPv4:port");
            last = mapped;
        }
        struct pollfd input = {.fd = STDIN_FILENO, .events = POLLIN};
        int rc = poll(&input, 1, 15000);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) fail("stdin poll");
        if (rc == 0) continue;
        char line[128];
        if (!fgets(line, sizeof(line), stdin)) {
            fprintf(stderr, "Input closed before peer address was entered.\n");
            exit(EXIT_FAILURE);
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (parse_peer(line, &peer)) return peer;
        fputs("Enter a numeric IPv4 address and port, e.g. 192.0.2.1:40000\n", stderr);
    }
}
