// A service that makes outbound TCP connections while serving (a proxy, a scraper).
// After the transition, an attacker with code execution sends a UDP packet (DNS-style
// exfiltration): the recorded AF_INET family must not also admit SOCK_DGRAM.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    getpgrp();                                                   // the transition
    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);    // the service's own outbound connection
    connect(tcp, (struct sockaddr *)&to, sizeof to);             // refused; training only needs the call
    close(tcp);
    if (getenv("ATTACK")) {
        int udp = socket(AF_INET, SOCK_DGRAM, 0);
        long sent = udp >= 0 ? sendto(udp, "secret", 6, 0, (struct sockaddr *)&to, sizeof to) : -1;
        printf("ATTACK udp_socket=%d sendto=%ld %s\n", udp, sent, sent == 6 ? "UDP_SENT" : "UDP_BLOCKED");
        int tcp2 = socket(AF_INET, SOCK_STREAM, 0);
        printf("SERVICE tcp_socket=%d %s\n", tcp2, tcp2 >= 0 ? "TCP_OK" : "TCP_DENIED");
    }
    return 0;
}
