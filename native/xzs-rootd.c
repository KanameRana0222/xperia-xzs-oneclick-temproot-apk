/*
 * xzs-rootd - tiny root shell daemon for Xperia XZs temporary root.
 *
 * Started by the modprobe_path helper script while the kernel usermodehelper
 * runs with uid 0 (init_cred) and SELinux permissive.
 *
 * Listens on 127.0.0.1:31337 and spawns /system/bin/sh -i for each connection.
 *
 * From the host:
 *   adb forward tcp:31337 tcp:31337
 *   nc 127.0.0.1 31337
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOTD_PORT 31337

int main(int argc, char **argv)
{
    int port = ROOTD_PORT;
    if (argc > 1)
        port = atoi(argv[1]);

    if (geteuid() != 0) {
        fprintf(stderr, "xzs-rootd: must be started as root (euid=%d)\n", (int)geteuid());
        return 1;
    }

    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        perror("socket");
        return 1;
    }

    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }
    if (listen(s, 8) < 0) {
        perror("listen");
        return 1;
    }

    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0)
            continue;
        pid_t p = fork();
        if (p == 0) {
            dup2(c, STDIN_FILENO);
            dup2(c, STDOUT_FILENO);
            dup2(c, STDERR_FILENO);
            if (c > 2)
                close(c);
            close(s);
            execl("/system/bin/sh", "sh", "-i", (char *)NULL);
            perror("exec sh");
            _exit(1);
        }
        close(c);
    }
}
