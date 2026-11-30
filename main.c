#include "p2p.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

int64_t now_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) < 0) fail("clock_gettime");
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

void random_bytes(void *dst, size_t size)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(dst, 1, size, f) != size) fail("/dev/urandom");
    fclose(f);
}

bool parse_port(const char *s, uint16_t *port)
{
    if (!*s || s[strspn(s, "0123456789")]) return false;
    long value = strtol(s, NULL, 10);
    if (value < 1 || value > 65535) return false;
    *port = (uint16_t)value;
    return true;
}

bool same_address(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
}

int main(int argc, char **argv)
{
    uint16_t app_port, p2p_port = 0;
    struct sockaddr_in peer;
    bool peer_given = argc > 1 && strchr(argv[1], ':') != NULL;
    if (peer_given && !parse_peer(argv[1], &peer)) {
        fprintf(stderr, "Expected peer IPv4:port, e.g. 192.0.2.1:40000\n");
        return EXIT_FAILURE;
    }
    int app_arg = peer_given ? 2 : 1;
    int remaining = argc - app_arg;
    if (remaining < 1 || remaining > 3 || !parse_port(argv[app_arg], &app_port) ||
        (remaining == 3 && !parse_port(argv[app_arg + 2], &p2p_port))) {
        fprintf(stderr, "Usage: %s [PEER_IPV4:PORT] APP_PORT [STUN_HOST:PORT [P2P_PORT]]\n", argv[0]);
        return EXIT_FAILURE;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sockaddr_in stun = resolve_stun(remaining >= 2 ? argv[app_arg + 1] : "stun.cloudflare.com:3478");
    struct session s = {.fd = socket(AF_INET, SOCK_DGRAM, 0), .server = SERVER_ROLE};
    if (s.fd < 0) fail("P2P socket");
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(p2p_port)};
    if (bind(s.fd, (struct sockaddr *)&local, sizeof(local)) < 0) fail("P2P bind");

    peer = select_peer(s.fd, &stun, peer_given ? &peer : NULL);
    if (connect(s.fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) fail("UDP connect");
    random_bytes(s.self, sizeof(s.self));
    handshake(&s);
    relay(&s, app_port);
    return 0;
}
