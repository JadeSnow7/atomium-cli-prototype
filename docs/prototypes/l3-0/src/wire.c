#include "wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int transfer(int fd, void *p, size_t left, int writing) {
  while (left) {
    ssize_t n = writing ? write(fd, p, left) : read(fd, p, left);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return -1;
    left -= n;
    p = (char *)p + n;
  }
  return 0;
}
int send_frame(int fd, const char *msg, int pass_fd) {
  uint32_t len = htonl((uint32_t)strlen(msg));
  struct iovec io = {&len, sizeof len};
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } control = {0};
  struct msghdr h = {0};
  h.msg_iov = &io;
  h.msg_iovlen = 1;
  if (pass_fd >= 0) {
    h.msg_control = control.buf;
    h.msg_controllen = sizeof control;
    struct cmsghdr *c = CMSG_FIRSTHDR(&h);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &pass_fd, sizeof pass_fd);
  }
  ssize_t n = sendmsg(fd, &h, 0);
  if (n <= 0 || transfer(fd, (char *)&len + n, sizeof len - n, 1))
    return -1;
  return transfer(fd, (void *)msg, strlen(msg), 1);
}
int receive_frame(int fd, char *msg, int capacity, int *received_fd) {
  uint32_t len = 0;
  struct iovec io = {&len, sizeof len};
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } control;
  struct msghdr h = {0};
  h.msg_iov = &io;
  h.msg_iovlen = 1;
  h.msg_control = control.buf;
  h.msg_controllen = sizeof control;
  *received_fd = -1;
  ssize_t n = recvmsg(fd, &h, 0);
  if (n <= 0 || (h.msg_flags & MSG_CTRUNC))
    return -1;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(sizeof(int)))
      return -1;
    memcpy(received_fd, CMSG_DATA(c), sizeof(int));
    if (fcntl(*received_fd, F_SETFD, FD_CLOEXEC) < 0)
      return -1;
  }
  if (transfer(fd, (char *)&len + n, sizeof len - n, 0))
    return -1;
  len = ntohl(len);
  if (len >= (uint32_t)capacity || transfer(fd, msg, len, 0))
    return -1;
  msg[len] = 0;
  return (int)len;
}
int ready_exchange(int fd) {
  char buf[6];
  if (transfer(fd, buf, 6, 0) || memcmp(buf, "Ready\n", 6) ||
      transfer(fd, buf, 6, 1) || transfer(fd, buf, 3, 0) ||
      memcmp(buf, "OK\n", 3))
    return -1;
  return 0;
}
int bridge_gateway(int fd) {
  int peer = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un addr = {0};
  addr.sun_family = AF_UNIX;
  strcpy(addr.sun_path, "tmp/mock.sock");
  if (peer < 0)
    return -1;
  if (connect(peer, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(peer);
    return -1;
  }
  struct pollfd sides[2] = {{fd, POLLIN, 0}, {peer, POLLIN, 0}};
  int open = 2, err = 0;
  while (open && !err) {
    int r = poll(sides, 2, 30000);
    if (r < 0 && errno == EINTR)
      continue;
    if (r <= 0) {
      err = -1;
      break;
    }
    for (int i = 0; i < 2; i++)
      if (sides[i].fd >= 0 && sides[i].revents) {
        char buf[8192];
        ssize_t n = read(sides[i].fd, buf, sizeof buf);
        int target = i == 0 ? peer : fd;
        if (n == 0) {
          sides[i].fd = -1;
          open--;
          shutdown(target, SHUT_WR);
        } else if (n < 0 || transfer(target, buf, n, 1)) {
          err = -1;
          break;
        }
      }
  }
  close(peer);
  return err;
}
