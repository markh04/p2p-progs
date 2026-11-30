CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic
CPPFLAGS += -D_POSIX_C_SOURCE=200809L
COMMON = main.c stun.c wire.c relay.c

.PHONY: all clean
all: server client

server: $(COMMON) p2p.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -DSERVER_ROLE=1 $(LDFLAGS) -o $@ $(COMMON) $(LDLIBS)

client: $(COMMON) p2p.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -DSERVER_ROLE=0 $(LDFLAGS) -o $@ $(COMMON) $(LDLIBS)

clean:
	$(RM) server client
