CC = gcc
CFLAGS = -Wall -O2

TARGETS = probe_execve probe_ptrace probe_network probe_unix_socket probe_mount

.PHONY: all clean

all: $(TARGETS)

%: %.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(TARGETS)
