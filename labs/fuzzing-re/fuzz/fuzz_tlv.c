#include "tlv_parser.h"
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tlv_packet_t pkt;
    tlv_parse_buffer(data, size, &pkt);
    tlv_packet_free(&pkt);
    return 0;
}
