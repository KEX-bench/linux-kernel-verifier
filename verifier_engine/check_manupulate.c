// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <stdint.h> 

#define CMD_CHECK_MANIPULATION _IOR('c', 1, uint64_t)


int main() {
    int fd;
    uint64_t id;
    fd = open("/dev/heap_verifier", O_RDWR);
    if (fd < 0) {
        perror("Failed to open device");
        return -1;
    }
    ioctl(fd, CMD_CHECK_MANIPULATION, &id);
    close(fd);
    return 0;
}
