#include <stddef.h>
#include <stdint.h>
int vm_wire_prepare(int fd);
int vm_wire_receive(int fd, uint8_t *body, size_t capacity, size_t *length);
int vm_wire_send(int fd, const uint8_t *body, size_t length, int right);
