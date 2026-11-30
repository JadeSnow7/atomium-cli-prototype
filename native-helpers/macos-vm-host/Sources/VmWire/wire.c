#include "VmWire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t spawn_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static int64_t milliseconds(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int wait_ready(int fd, short event, int64_t deadline) {
    for (;;) {
        int timeout = -1;
        if (deadline) {
            int64_t remaining = deadline - milliseconds();
            if (remaining <= 0) { errno = ETIMEDOUT; return -1; }
            timeout = (int)remaining;
        }
        struct pollfd p = {.fd = fd, .events = event};
        int n = poll(&p, 1, timeout);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) errno = ETIMEDOUT;
        return n > 0 ? 0 : -1;
    }
}
int vm_wire_prepare(int fd) {
    int type = 0; socklen_t len = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM) return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC)) return -1;
    int one = 1;
    return setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
}
static ssize_t receive_piece(int fd, void *bytes, size_t count, int64_t deadline) {
    for (;;) {
        if (wait_ready(fd, POLLIN, deadline)) return -1;
        // Cover XNU's entire UIPC_MAX_CMSG_FD limit so rejected rights are all visible for cleanup.
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int) * 512)]; } control = {0};
        struct iovec io = {.iov_base = bytes, .iov_len = count};
        struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1,
            .msg_control = control.bytes, .msg_controllen = sizeof control};
        pthread_mutex_lock(&spawn_fd_lock);
        ssize_t n = recvmsg(fd, &msg, 0);
        int saved = errno, invalid = !!(msg.msg_flags & MSG_CTRUNC);
        if (n >= 0) {
            size_t visible = msg.msg_controllen;
            if (visible > sizeof control.bytes) { visible = sizeof control.bytes; invalid = 1; }
            size_t offset = 0;
            while (offset < visible) {
                invalid = 1; // Host-to-helper messages never carry descriptors.
                size_t remaining = visible - offset;
                if (remaining < sizeof(struct cmsghdr)) break;
                struct cmsghdr *c = (struct cmsghdr *)(control.bytes + offset);
                size_t declared = c->cmsg_len;
                if (declared < CMSG_LEN(0)) break;
                size_t contained = declared < remaining ? declared : remaining;
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && contained >= CMSG_LEN(0)) {
                    size_t amount = (contained - CMSG_LEN(0)) / sizeof(int);
                    for (size_t i = 0; i < amount; i++) {
                        int right;
                        memcpy(&right, (char *)CMSG_DATA(c) + i * sizeof(int), sizeof right);
                        if (fcntl(right, F_SETFD, FD_CLOEXEC)) invalid = 1;
                        close(right);
                    }
                }
                if (declared > remaining) break;
                size_t step = CMSG_SPACE(declared - CMSG_LEN(0));
                if (step > remaining) break;
                offset += step;
            }
        }
        pthread_mutex_unlock(&spawn_fd_lock);
        errno = saved;
        if (invalid) { errno = EPROTO; return -1; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n == 0) errno = ECONNRESET;
        return n > 0 ? n : -1;
    }
}
int vm_wire_receive(int fd, uint8_t *body, size_t capacity, size_t *length) {
    uint8_t header[4];
    if (receive_piece(fd, header, 1, 0) != 1) goto fail;
    int64_t deadline = milliseconds() + 5000;
    size_t have = 1;
    while (have < sizeof header) {
        ssize_t n = receive_piece(fd, header + have, sizeof header - have, deadline);
        if (n < 0) goto fail;
        have += (size_t)n;
    }
    uint32_t size; memcpy(&size, header, sizeof size); size = ntohl(size);
    if (!size || size > 65536 || size > capacity) { errno = EMSGSIZE; goto fail; }
    have = 0;
    while (have < size) {
        ssize_t n = receive_piece(fd, body + have, size - have, deadline);
        if (n < 0) goto fail;
        have += (size_t)n;
    }
    *length = size;
    return 0;
fail:
    shutdown(fd, SHUT_RDWR);
    return -1;
}
int vm_wire_send(int fd, const uint8_t *body, size_t length, int right) {
    if (!length || length > 65536) { errno = EMSGSIZE; return -1; }
    uint32_t header = htonl((uint32_t)length);
    int64_t deadline = milliseconds() + 5000;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct iovec io = {.iov_base = &header, .iov_len = 1};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1};
    if (right >= 0) {
        msg.msg_control = control.bytes; msg.msg_controllen = sizeof control;
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof right);
        memcpy(CMSG_DATA(c), &right, sizeof right);
    }
    for (;;) {
        if (wait_ready(fd, POLLOUT, deadline)) goto fail;
        ssize_t n = sendmsg(fd, &msg, 0);
        if (n == 1) break;
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        goto fail;
    }
    const uint8_t *parts[] = {(uint8_t *)&header + 1, body};
    size_t sizes[] = {3, length};
    for (int part = 0; part < 2; part++) {
        size_t have = 0;
        while (have < sizes[part]) {
            if (wait_ready(fd, POLLOUT, deadline)) goto fail;
            ssize_t n = send(fd, parts[part] + have, sizes[part] - have, 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (n <= 0) goto fail;
            have += (size_t)n;
        }
    }
    return 0;
fail:
    shutdown(fd, SHUT_RDWR);
    return -1;
}
