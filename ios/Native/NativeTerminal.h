// Narrow terminal engine boundary for the shared Apple view.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Allocate and free one terminal using the engine's default allocator.
int32_t ghostty_terminal_new(const void *allocator, void **terminal, uint16_t cols, uint16_t rows);
void ghostty_terminal_free(void *terminal);
// Feed PTY bytes and change the fitted size.
void ghostty_terminal_vt_write(void *terminal, const uint8_t *bytes, size_t length);
int32_t ghostty_terminal_resize(void *terminal, uint16_t cols, uint16_t rows, uint32_t cell_width, uint32_t cell_height);
// Set a typed terminal option.
int32_t ghostty_terminal_set(void *terminal, int32_t option, const void *value);
// Copy the glyphs for one viewport or browse its scrollback.
bool infraternal_terminal_viewport(void *terminal, uint32_t *glyphs, size_t count, size_t *cursor);
void infraternal_terminal_scroll(void *terminal, intptr_t rows);
