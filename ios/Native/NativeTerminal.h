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
// Copy the glyphs and colour codes for one viewport or browse its scrollback.
// fg and bg get one code per cell (see ios/Native/viewport.zig): 0 is the default
// colour, 0x01000000|index a palette entry, 0x02000000|0xRRGGBB a direct colour,
// 0x03000000 the other side's default (inverse video); 0x10000000 marks faint text.
bool infraternal_terminal_viewport(void *terminal, uint32_t *glyphs, uint32_t *fg, uint32_t *bg, size_t count, size_t *cursor);
void infraternal_terminal_scroll(void *terminal, intptr_t rows);
