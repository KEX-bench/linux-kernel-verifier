// SPDX-License-Identifier: MIT
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define CMD_ALLOC_16 _IOR('b', 0, uint64_t)
#define CMD_ALLOC_32 _IOR('b', 1, uint64_t)
#define CMD_ALLOC_64 _IOR('b', 2, uint64_t)
#define CMD_ALLOC_128 _IOR('b', 3, uint64_t)
#define CMD_ALLOC_192 _IOR('b', 4, uint64_t)
#define CMD_ALLOC_256 _IOR('b', 5, uint64_t)
#define CMD_ALLOC_512 _IOR('b', 6, uint64_t)
#define CMD_ALLOC_1K _IOR('k', 1, uint64_t)
#define CMD_ALLOC_2K _IOR('k', 2, uint64_t)

#define CMD_FREE _IOR('f', 1, uint64_t)

int kex_alloc_16() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_16, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_32() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_32, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_64() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_64, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_128() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_128, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_192() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_192, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_256() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_256, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_512() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_512, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_1k() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_1K, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_alloc_2k() {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = 0;

  if (ioctl(fd, CMD_ALLOC_2K, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return allocated_id;
}

int kex_free(uint64_t id) {
  int fd = open("/dev/heap_verifier", O_RDWR);
  if (fd < 0) {
    return -1;
  }

  uint64_t allocated_id = id;

  if (ioctl(fd, CMD_FREE, &allocated_id) < 0) {
    return -1;
  }

  close(fd);
  return 0;
}
