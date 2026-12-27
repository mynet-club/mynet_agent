#pragma once
#include <stdint.h>
#include <stddef.h>

// Same evidence as iOS TunnelProgress. Do not infer loss from UDP uploads,
// TCP data or a non-initial fragment. No packet contents are retained.
static inline int mobile_expects_reply(const uint8_t *ip, size_t n) {
    if (n < 20 || ip[0] >> 4 != 4 || (ip[6] & 31) || ip[7]) return 0;
    size_t h = (ip[0] & 15) * 4u;
    size_t len = ((size_t)ip[2] << 8) | ip[3];
    if (h < 20 || len > n || len < h + 8) return 0;
    if (ip[9] == 1) return ip[h] == 8;
    return ip[9] == 6 && len >= h + 20 && (ip[h + 13] & 0x12) == 2;
}
