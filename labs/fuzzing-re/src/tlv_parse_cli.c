/*
 * CLI wrapper around tlv_parse_buffer() that reads a binary .tlog file
 * and prints a single structured JSON telemetry line to stdout.
 */
#include "tlv_parser.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <input.tlog>\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 2;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 2;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || fsize > 1024 * 1024) {
        fclose(fp);
        return 2;
    }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)fsize + 1);
    if (!buf) {
        fclose(fp);
        return 2;
    }
    size_t nread = fread(buf, 1, (size_t)fsize, fp);
    fclose(fp);

    tlv_packet_t pkt;
    int rc = tlv_parse_buffer(buf, nread, &pkt);
    printf("{\"service\":\"tlv_log_parser\",\"event_type\":\"%s\",\"status_code\":%d,\"reason\":\"%s\",\"records_parsed\":%u,\"input_bytes\":%zu}\n",
           rc == TLV_OK ? "parser_ok" : "parser_error",
           rc,
           pkt.error_reason ? pkt.error_reason : "ok",
           (unsigned)pkt.records_parsed,
           nread);
    tlv_packet_free(&pkt);
    free(buf);
    return rc == TLV_OK ? 0 : 1;
}
