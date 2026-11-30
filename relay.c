#include "p2p.h"
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { FLOWS = 128, IDLE_MS = 300000 };

struct flow {
    uint32_t id;
    int fd;
    int64_t used;
    struct sockaddr_in source;
};

struct relay_state {
    struct flow flows[FLOWS];
    uint32_t last_id;
    int local_fd; /* Client listener or the server socket reserved for the first flow. */
    struct sockaddr_in app;
};

static int app_socket(const struct sockaddr_in *app, bool server)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in local = *app;
    if (server) local.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0 ||
        (server && connect(fd, (const struct sockaddr *)app, sizeof(*app)) < 0)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

static struct flow *find_flow(struct relay_state *r, uint32_t id,
                              const struct sockaddr_in *source, bool create)
{
    struct flow *free_slot = NULL;
    for (size_t i = 0; i < FLOWS; ++i) {
        struct flow *f = &r->flows[i];
        if (!f->id) {
            if (!free_slot) free_slot = f;
        } else if (source ? same_address(source, &f->source) : f->id == id) {
            return f;
        }
    }
    if (!create || !free_slot) return NULL;
    if (source) {
        do { ++r->last_id; } while (!r->last_id || find_flow(r, r->last_id, NULL, false));
        free_slot->source = *source;
        free_slot->id = r->last_id;
    } else {
        int fd = r->local_fd;
        if (fd < 0) fd = app_socket(&r->app, true);
        if (fd < 0) {
            perror("application socket");
            return NULL;
        }
        r->local_fd = -1;
        free_slot->fd = fd;
        free_slot->id = id;
    }
    return free_slot;
}

static void from_app(const struct session *s, struct relay_state *r, struct flow *f)
{
    uint8_t data[UDP_MAX];
    ssize_t n;
    if (s->server) {
        n = recv(f->fd, data, sizeof(data), 0);
    } else {
        struct sockaddr_in source;
        socklen_t len = sizeof(source);
        n = recvfrom(r->local_fd, data, sizeof(data), 0, (struct sockaddr *)&source, &len);
        if (n >= 0 && (ntohl(source.sin_addr.s_addr) >> 24) != 127) return;
        if (n >= 0) f = find_flow(r, 0, &source, true);
    }
    if (n < 0) {
        perror("application receive");
    } else if (f) {
        f->used = now_ms();
        send_data(s, f->id, data, (size_t)n);
    }
}

static void from_peer(const struct session *s, struct relay_state *r, int64_t *last_seen)
{
    uint8_t packet[WIRE_MAX + 1];
    ssize_t n = recv(s->fd, packet, sizeof(packet), 0);
    if (n < 0) {
        if (errno != ECONNREFUSED) perror("P2P receive");
        return;
    }
    if (control(s, packet, (size_t)n)) {
        *last_seen = now_ms();
        return;
    }
    uint32_t id;
    const uint8_t *data;
    size_t size;
    if (!receive_data(s, packet, (size_t)n, &id, &data, &size)) return;
    *last_seen = now_ms();
    struct flow *f = find_flow(r, id, NULL, s->server);
    if (!f) return;
    f->used = *last_seen;
    ssize_t sent = s->server ? send(f->fd, data, size, 0) :
        sendto(r->local_fd, data, size, 0, (struct sockaddr *)&f->source, sizeof(f->source));
    if (sent < 0) perror("application send");
}

void relay(const struct session *s, uint16_t port)
{
    struct relay_state r = {.app = {.sin_family = AF_INET, .sin_port = htons(port),
                                    .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}}};
    r.local_fd = app_socket(&r.app, s->server);
    if (r.local_fd < 0) fail("loopback application socket");
    printf("P2P ready. %s 127.0.0.1:%u\n", s->server ? "Forwarding to" : "Listening on", port);

    int64_t last_seen = now_ms(), next_ping = last_seen + 10000;
    for (;;) {
        int64_t now = now_ms();
        if (now - last_seen >= 90000) {
            fputs("Peer timed out. Restart both endpoints to reconnect.\n", stderr);
            exit(EXIT_FAILURE);
        }
        if (now >= next_ping) {
            keepalive(s);
            next_ping = now + 10000;
        }
        struct pollfd items[FLOWS + 2] = {{.fd = s->fd, .events = POLLIN}};
        struct flow *owners[FLOWS + 2] = {0};
        nfds_t count = 1;
        if (!s->server) items[count++] = (struct pollfd){.fd = r.local_fd, .events = POLLIN};
        for (size_t i = 0; i < FLOWS; ++i) {
            struct flow *f = &r.flows[i];
            if (!f->id) continue;
            if (now - f->used >= IDLE_MS) {
                if (s->server) close(f->fd);
                f->id = 0;
            } else if (s->server) {
                owners[count] = f;
                items[count++] = (struct pollfd){.fd = f->fd, .events = POLLIN};
            }
        }
        int rc = poll(items, count, (int)(next_ping - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) fail("relay poll");
        for (nfds_t i = 1; i < count; ++i)
            if (items[i].revents) from_app(s, &r, owners[i]);
        if (items[0].revents) from_peer(s, &r, &last_seen);
    }
}
