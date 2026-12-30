#ifndef TLV_PARSER_H
#define TLV_PARSER_H

#include <stddef.h>
#include <stdint.h>

#define TLV_MAGIC "TLOG"
#define TLV_VERSION 1
#define TLV_MAX_HOSTNAME 63
#define TLV_MAX_TAGS 64
#define TLV_MAX_RECORDS 128

#define TLV_TYPE_HOSTNAME    0x01
#define TLV_TYPE_MESSAGE     0x02
#define TLV_TYPE_TAG_ARRAY   0x03
#define TLV_TYPE_METADATA_KV 0x04

typedef struct {
    char name[28];
    uint32_t weight;
} tlv_tag_entry_t;

typedef struct {
    char *hostname;
    char *message;
    tlv_tag_entry_t *tags;
    uint16_t tag_count;
    uint32_t kv_checksum;
    uint16_t records_parsed;
    int last_error;
    const char *error_reason;
} tlv_packet_t;

/* Error codes */
#define TLV_OK                     0
#define TLV_ERR_TRUNCATED         -1
#define TLV_ERR_BAD_MAGIC         -2
#define TLV_ERR_BAD_VERSION       -3
#define TLV_ERR_TOO_MANY_RECORDS  -4
#define TLV_ERR_HOSTNAME_TOO_LONG -5
#define TLV_ERR_KV_OOB_LENGTH     -6
#define TLV_ERR_TAG_COUNT_OVERFLOW -7
#define TLV_ERR_ALLOC             -8
#define TLV_ERR_UNKNOWN_TYPE      -9

int tlv_parse_buffer(const uint8_t *buf, size_t len, tlv_packet_t *out);
void tlv_packet_free(tlv_packet_t *pkt);

#endif /* TLV_PARSER_H */
