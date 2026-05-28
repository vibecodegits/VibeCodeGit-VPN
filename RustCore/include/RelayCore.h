#ifndef RELAY_CORE_H
#define RELAY_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RelayCore RelayCore;

typedef struct RelayBuffer {
    uint8_t *ptr;
    uintptr_t len;
} RelayBuffer;

RelayCore *relay_core_new(const char *config_json, RelayBuffer *error_out);
void relay_core_free(RelayCore *core);

RelayBuffer relay_core_config_summary(RelayCore *core);
RelayBuffer relay_core_stats_json(RelayCore *core);

RelayBuffer relay_core_seal_packet(
    RelayCore *core,
    const uint8_t *packet_ptr,
    uintptr_t packet_len
);

RelayBuffer relay_core_open_packet(
    RelayCore *core,
    const uint8_t *envelope_ptr,
    uintptr_t envelope_len
);

void relay_core_buffer_free(RelayBuffer buffer);

#ifdef __cplusplus
}
#endif

#endif
