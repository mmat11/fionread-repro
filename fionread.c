// ioctl(FIONREAD) always returns 0 for a TCP socket sitting in a BPF
// sockmap/sockhash without a verdict program.
// Introduced by kernel commit 929e30f93125 ("bpf, sockmap: Fix FIONREAD for sockmap").
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif

static int fionread(int fd)
{
    int n = -1;
    if (ioctl(fd, FIONREAD, &n) != 0)
        return -errno;
    return n;
}

static void drain(int fd, int want)
{
    char buf[8192];
    int got = 0;
    while (got < want) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0)
            break;
        got += r;
    }
}

int main(void)
{
    int map_fd = bpf_map_create(BPF_MAP_TYPE_SOCKHASH, "sock_dir",
                                sizeof(__u64), sizeof(__u64), 8, NULL);
    if (map_fd < 0) {
        perror("bpf_map_create");
        return 1;
    }

    int lsn = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int one = 1;
    setsockopt(lsn, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(lsn, (struct sockaddr *)&addr, sizeof(addr)) || listen(lsn, 1)) {
        perror("bind/listen");
        return 1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(lsn, (struct sockaddr *)&addr, &alen);

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(cli, (struct sockaddr *)&addr, sizeof(addr))) {
        perror("connect");
        return 1;
    }
    int srv = accept(lsn, NULL, NULL);

    const int N = 4096;
    char payload[4096];
    memset(payload, 'x', sizeof(payload));

#define SEND_AND_CHECK(stage)                                                  \
    do {                                                                       \
        if (write(srv, payload, N) != N) {                                     \
            perror("write");                                                   \
            return 1;                                                          \
        }                                                                      \
        usleep(200 * 1000);                                                    \
        int avail = fionread(cli);                                             \
        printf("%-14s FIONREAD=%d (expect %d) %s\n", stage, avail, N,          \
               avail == N ? "OK" : "BROKEN");                                  \
        drain(cli, N);                                                         \
    } while (0)

    SEND_AND_CHECK("pre-insert");

    __u64 cookie = 0;
    socklen_t clen = sizeof(cookie);
    if (getsockopt(cli, SOL_SOCKET, SO_COOKIE, &cookie, &clen)) {
        perror("SO_COOKIE");
        return 1;
    }
    __u64 val = (__u64)cli;
    if (bpf_map_update_elem(map_fd, &cookie, &val, BPF_ANY)) {
        perror("sockhash insert");
        return 1;
    }
    SEND_AND_CHECK("in-sockhash");

    if (bpf_map_delete_elem(map_fd, &cookie)) {
        perror("sockhash delete");
        return 1;
    }
    SEND_AND_CHECK("post-delete");

    return 0;
}
