#include "p2p.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { HELLO = 1, ACK, DATA, CONTROL_SIZE = 21, ASSEMBLIES = 32 };
static const uint8_t magic[4] = {'U', 'P', '2', 1};

static uint8_t kind(bool server, int type)
{
    return (uint8_t)(type | (server ? 0x80 : 0));
}

static void send_control(const struct session *s, int type, const uint8_t *echo)
{
    uint8_t p[CONTROL_SIZE] = {0};
    memcpy(p, magic, 4);
    p[4] = kind(s->server, type);
    memcpy(p + 5, s->self, 8);
    if (echo) memcpy(p + 13, echo, 8);
    if (send(s->fd, p, sizeof(p), 0) < 0 && errno != ECONNREFUSED)
        perror("P2P control send");
}

void keepalive(const struct session *s)
{
    send_control(s, HELLO, NULL);
}

static bool is_control(const struct session *s, const uint8_t *p, size_t n, int type)
{
    return n == CONTROL_SIZE && !memcmp(p, magic, 4) && p[4] == kind(!s->server, type);
}

bool control(const struct session *s, const uint8_t *p, size_t n)
{
    if (is_control(s, p, n, HELLO) && !memcmp(p + 5, s->peer, 8)) {
        send_control(s, ACK, s->peer);
        return true;
    }
    return is_control(s, p, n, ACK) && !memcmp(p + 5, s->peer, 8) &&
           !memcmp(p + 13, s->self, 8);
}

void handshake(struct session *s)
{
    puts("Probing peer...");
    int64_t end = now_ms() + 120000, next = 0;
    while (now_ms() < end) {
        int64_t now = now_ms();
        if (now >= next) {
            keepalive(s);
            next = now + 400;
        }
        struct pollfd item = {.fd = s->fd, .events = POLLIN};
        int rc = poll(&item, 1, (int)(next - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) fail("P2P poll");
        if (rc == 0) continue;
        uint8_t p[CONTROL_SIZE + 1];
        ssize_t n = recv(s->fd, p, sizeof(p), 0);
        if (n < 0) continue;
        if (is_control(s, p, (size_t)n, HELLO))
            send_control(s, ACK, p + 5);
        if (is_control(s, p, (size_t)n, ACK) && !memcmp(p + 13, s->self, 8)) {
            memcpy(s->peer, p + 5, 8);
            send_control(s, ACK, s->peer);
            return;
        }
    }
    fputs("P2P timeout. Check peer endpoints, NAT and UDP firewall rules.\n", stderr);
    exit(EXIT_FAILURE);
}

static uint32_t read32(const uint8_t *p)
{
    uint32_t x;
    memcpy(&x, p, sizeof(x));
    return ntohl(x);
}

static void write32(uint8_t *p, uint32_t value)
{
    value = htonl(value);
    memcpy(p, &value, sizeof(value));
}

/* Data header: magic/version, role/type, recipient nonce, flow, datagram ID,
   original length and fragment index. An empty datagram has one empty fragment. */
void send_data(const struct session *s, uint32_t flow, const uint8_t *data, size_t n)
{
    static uint32_t seq;
    uint8_t p[WIRE_MAX];
    memcpy(p, magic, 4);
    p[4] = kind(s->server, DATA);
    memcpy(p + 5, s->peer, 8);
    write32(p + 13, flow);
    write32(p + 17, ++seq);
    p[21] = (uint8_t)(n >> 8);
    p[22] = (uint8_t)n;
    size_t off = 0;
    do {
        size_t piece = n - off < CHUNK ? n - off : CHUNK;
        p[23] = (uint8_t)(off / CHUNK);
        memcpy(p + HEADER, data + off, piece);
        if (send(s->fd, p, HEADER + piece, 0) < 0) {
            perror("P2P send");
            return;
        }
        off += piece;
    } while (off < n);
}

struct assembly {
    uint32_t seq, flow;
    size_t total;
    int64_t expires;
    uint64_t seen;
    uint8_t data[UDP_MAX];
};

static struct assembly *assembly_for(uint32_t seq, uint32_t flow, size_t total)
{
    static struct assembly slots[ASSEMBLIES];
    int64_t now = now_ms();
    struct assembly *oldest = slots;
    for (size_t i = 0; i < ASSEMBLIES; ++i) {
        struct assembly *slot = &slots[i];
        if (slot->expires > now && slot->seq == seq &&
            slot->flow == flow && slot->total == total) return slot;
        if (slot->expires < oldest->expires) oldest = slot;
    }
    oldest->expires = now + 5000;
    oldest->seq = seq;
    oldest->flow = flow;
    oldest->total = total;
    oldest->seen = 0;
    return oldest;
}

bool receive_data(const struct session *s, const uint8_t *p, size_t n,
                  uint32_t *flow, const uint8_t **data, size_t *size)
{
    if (n < HEADER || memcmp(p, magic, 4) || p[4] != kind(!s->server, DATA) ||
        memcmp(p + 5, s->self, 8)) return false;
    *flow = read32(p + 13);
    *size = (size_t)p[21] << 8 | p[22];
    size_t index = p[23], offset = index * CHUNK;
    if (!*flow || *size > UDP_MAX || (index && offset >= *size)) return false;
    size_t piece = *size - offset < CHUNK ? *size - offset : CHUNK;
    if (n != HEADER + piece) return false;
    *data = p + HEADER;
    if (*size <= CHUNK) return true;

    struct assembly *a = assembly_for(read32(p + 17), *flow, *size);
    memcpy(a->data + offset, *data, piece);
    a->seen |= UINT64_C(1) << index;
    size_t count = (*size + CHUNK - 1) / CHUNK;
    if (a->seen != (UINT64_C(1) << count) - 1) return false;
    *data = a->data;
    a->expires = 0;
    return true;
}
