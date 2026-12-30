/*
 * Intentionally vulnerable TLV binary log-record parser for educational
 * fuzzing (libFuzzer + ASan/UBSan) and reverse-engineering (Ghidra) labs.
 *
 * Planted memory-safety defects:
 *   1. CWE-122 (Heap-based Buffer Overflow) in parse_hostname()
 *   2. CWE-125 (Out-of-bounds Read) in parse_metadata_kv()
 *   3. CWE-190 (Integer Overflow -> Undersized Heap Alloc) in parse_tag_array()
 */
#include "tlv_parser.h"

#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* BUG 1 (CWE-122): allocates fixed 64-byte heap buffer but allows len up to 255. */
__attribute__((noinline))
static int parse_hostname(const uint8_t *payload, uint16_t len, tlv_packet_t *out) {
    if (len == 0 || len > 255) {
        out->last_error = TLV_ERR_HOSTNAME_TOO_LONG;
        out->error_reason = "hostname_length_invalid";
        return TLV_ERR_HOSTNAME_TOO_LONG;
    }
    char *host = (char *)malloc(64);
    if (!host) {
        out->last_error = TLV_ERR_ALLOC;
        out->error_reason = "alloc_failed";
        return TLV_ERR_ALLOC;
    }
    /* Vulnerable: copies up to 255 bytes into 64-byte heap buffer */
    memcpy(host, payload, len);
    host[len < 64 ? len : 63] = '\0';
    free(out->hostname);
    out->hostname = host;
    return TLV_OK;
}

__attribute__((noinline))
static int parse_message(const uint8_t *payload, uint16_t len, tlv_packet_t *out) {
    if (len > 1024) {
        return TLV_ERR_TRUNCATED;
    }
    char *msg = (char *)malloc((size_t)len + 1);
    if (!msg) {
        out->last_error = TLV_ERR_ALLOC;
        out->error_reason = "alloc_failed";
        return TLV_ERR_ALLOC;
    }
    if (len > 0) {
        memcpy(msg, payload, len);
    }
    msg[len] = '\0';
    free(out->message);
    out->message = msg;
    return TLV_OK;
}

/* BUG 3 (CWE-190): 16-bit multiplication wraparound leads to undersized malloc. */
__attribute__((noinline))
static int parse_tag_array(const uint8_t *payload, uint16_t len, tlv_packet_t *out) {
    if (len < 2) {
        out->last_error = TLV_ERR_TRUNCATED;
        out->error_reason = "tag_array_truncated";
        return TLV_ERR_TRUNCATED;
    }
    uint16_t count = read_be16(payload);
    if (count == 0) {
        return TLV_OK;
    }
    /* Vulnerable: count * 32 wraps in uint16_t when count >= 2048 */
    uint16_t alloc_bytes = (uint16_t)(count * (uint16_t)sizeof(tlv_tag_entry_t));
    tlv_tag_entry_t *tags = (tlv_tag_entry_t *)malloc((size_t)alloc_bytes + 16);
    if (!tags) {
        out->last_error = TLV_ERR_ALLOC;
        out->error_reason = "alloc_failed";
        return TLV_ERR_ALLOC;
    }
    const uint8_t *cursor = payload + 2;
    size_t rem = (size_t)(len - 2);
    for (uint16_t i = 0; i < count; i++) {
        memset(&tags[i], 0, sizeof(tlv_tag_entry_t));
        size_t copy_n = rem < 27 ? rem : 27;
        if (copy_n > 0) {
            memcpy(tags[i].name, cursor, copy_n);
            cursor += copy_n;
            rem -= copy_n;
        }
        tags[i].weight = (uint32_t)(i + 1);
    }
    free(out->tags);
    out->tags = tags;
    out->tag_count = count;
    return TLV_OK;
}

/* BUG 2 (CWE-125): trusts embedded key_len/val_len without bounds check against len. */
__attribute__((noinline))
static int parse_metadata_kv(const uint8_t *payload, uint16_t len, tlv_packet_t *out) {
    if (len < 3) {
        out->last_error = TLV_ERR_TRUNCATED;
        out->error_reason = "kv_header_truncated";
        return TLV_ERR_TRUNCATED;
    }
    uint8_t key_len = payload[0];
    uint16_t val_len = read_be16(payload + 1);
    const uint8_t *key_ptr = payload + 3;
    const uint8_t *val_ptr = key_ptr + key_len;

    /* Vulnerable: never verifies 3 + key_len + val_len <= len */
    uint32_t acc = out->kv_checksum;
    for (size_t i = 0; i < key_len; i++) {
        acc = (acc * 31u) ^ key_ptr[i];
    }
    for (size_t i = 0; i < val_len; i++) {
        acc = (acc * 31u) ^ val_ptr[i];
    }
    out->kv_checksum = acc;
    return TLV_OK;
}

int tlv_parse_buffer(const uint8_t *buf, size_t len, tlv_packet_t *out) {
    if (!buf || !out) {
        return TLV_ERR_TRUNCATED;
    }
    memset(out, 0, sizeof(*out));
    if (len < 7) {
        out->last_error = TLV_ERR_TRUNCATED;
        out->error_reason = "header_truncated";
        return TLV_ERR_TRUNCATED;
    }
    if (memcmp(buf, TLV_MAGIC, 4) != 0) {
        out->last_error = TLV_ERR_BAD_MAGIC;
        out->error_reason = "bad_magic";
        return TLV_ERR_BAD_MAGIC;
    }
    if (buf[4] != TLV_VERSION) {
        out->last_error = TLV_ERR_BAD_VERSION;
        out->error_reason = "bad_version";
        return TLV_ERR_BAD_VERSION;
    }
    uint16_t record_count = read_be16(buf + 5);
    if (record_count > TLV_MAX_RECORDS) {
        out->last_error = TLV_ERR_TOO_MANY_RECORDS;
        out->error_reason = "too_many_records";
        return TLV_ERR_TOO_MANY_RECORDS;
    }

    size_t offset = 7;
    for (uint16_t r = 0; r < record_count; r++) {
        if (offset + 3 > len) {
            out->last_error = TLV_ERR_TRUNCATED;
            out->error_reason = "record_header_truncated";
            return TLV_ERR_TRUNCATED;
        }
        uint8_t rtype = buf[offset];
        uint16_t rlen = read_be16(buf + offset + 1);
        offset += 3;
        if (offset + rlen > len) {
            out->last_error = TLV_ERR_TRUNCATED;
            out->error_reason = "record_payload_truncated";
            return TLV_ERR_TRUNCATED;
        }
        const uint8_t *payload = buf + offset;
        int rc = TLV_OK;
        switch (rtype) {
            case TLV_TYPE_HOSTNAME:
                rc = parse_hostname(payload, rlen, out);
                break;
            case TLV_TYPE_MESSAGE:
                rc = parse_message(payload, rlen, out);
                break;
            case TLV_TYPE_TAG_ARRAY:
                rc = parse_tag_array(payload, rlen, out);
                break;
            case TLV_TYPE_METADATA_KV:
                rc = parse_metadata_kv(payload, rlen, out);
                break;
            default:
                out->last_error = TLV_ERR_UNKNOWN_TYPE;
                out->error_reason = "unknown_record_type";
                return TLV_ERR_UNKNOWN_TYPE;
        }
        if (rc != TLV_OK) {
            return rc;
        }
        out->records_parsed++;
        offset += rlen;
    }
    return TLV_OK;
}

void tlv_packet_free(tlv_packet_t *pkt) {
    if (!pkt) return;
    free(pkt->hostname);
    free(pkt->message);
    free(pkt->tags);
    memset(pkt, 0, sizeof(*pkt));
}
