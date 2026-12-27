#include "../mobile_traffic.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    uint8_t ip[44] = {[0] = 0x45, [3] = 40, [9] = 6, [33] = 2};
    assert(mobile_expects_reply(ip, 40));
    for (size_t i = 0; i < 40; i++) assert(!mobile_expects_reply(ip, i));
    ip[33] = 0x12;
    assert(!mobile_expects_reply(ip, 40));
    ip[9] = 17;
    assert(!mobile_expects_reply(ip, 40));
    ip[9] = 1;
    assert(!mobile_expects_reply(ip, 40));
    ip[20] = 8;
    assert(mobile_expects_reply(ip, 40));
    ip[7] = 1;
    assert(!mobile_expects_reply(ip, 40));
    ip[7] = 0;
    ip[0] = 0x46;
    assert(!mobile_expects_reply(ip, 40));
    ip[24] = 8;
    assert(mobile_expects_reply(ip, 40));
    ip[0] = 0x4f;
    assert(!mobile_expects_reply(ip, sizeof ip));
    puts("PASS TCP SYN, ICMP echo, fragments, options, truncated headers and UDP");
}
