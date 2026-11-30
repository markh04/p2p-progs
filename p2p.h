#ifndef UDP_P2P_H
#define UDP_P2P_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { UDP_MAX = 65507, CHUNK = 1176, HEADER = 24, WIRE_MAX = HEADER + CHUNK };

struct session {
    int fd;
    bool server;
    uint8_t self[8], peer[8];
};

int64_t now_ms(void);
void random_bytes(void *dst, size_t size);
void fail(const char *operation);
bool parse_port(const char *s, uint16_t *port);
bool same_address(const struct sockaddr_in *a, const struct sockaddr_in *b);
struct sockaddr_in resolve_stun(const char *endpoint);
bool parse_peer(const char *text, struct sockaddr_in *peer);
struct sockaddr_in select_peer(int fd, const struct sockaddr_in *stun,
                               const struct sockaddr_in *given);
void handshake(struct session *s);
void keepalive(const struct session *s);
bool control(const struct session *s, const uint8_t *p, size_t n);
void send_data(const struct session *s, uint32_t flow, const uint8_t *p, size_t n);
bool receive_data(const struct session *s, const uint8_t *p, size_t n,
                  uint32_t *flow, const uint8_t **data, size_t *size);
void relay(const struct session *s, uint16_t port);
#endif
