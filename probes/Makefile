CC = gcc
CFLAGS = -Wall -O2

TARGETS = probe_execve probe_ptrace

.PHONY: all clean

all: $(TARGETS)

probe_execve: probe_execve.c
	$(CC) $(CFLAGS) $< -o $@

probe_ptrace: probe_ptrace.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(TARGETS)
