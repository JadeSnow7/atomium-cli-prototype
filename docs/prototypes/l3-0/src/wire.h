#include <stdint.h>
int send_frame(int fd, const char *msg, int pass_fd);
int receive_frame(int fd, char *msg, int capacity, int *received_fd);
int ready_exchange(int fd);
int bridge_gateway(int fd);
