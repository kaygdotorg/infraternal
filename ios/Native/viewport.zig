//! Reads and scrolls one live viewport for the Apple terminal renderer.
//!
//! `copy` hands the renderer each visible cell's code point and its two colours. The
//! colours are small codes, not resolved RGB: the app resolves palette entries against
//! the account's theme, so a theme change never needs the engine (#726).
const c = @import("terminal/c/terminal.zig");
const lib = @import("terminal/lib.zig");
const style = @import("terminal/style.zig");
const color = @import("terminal/color.zig");

/// The cell uses the terminal's default colour for this side.
pub const default_colour: u32 = 0;
/// Low byte: an index into the 256-colour palette.
pub const palette_tag: u32 = 0x0100_0000;
/// Low 24 bits: 0xRRGGBB.
pub const rgb_tag: u32 = 0x0200_0000;
/// The default colour of the other side, from inverse video: the page colour as
/// foreground, or the text colour as background.
pub const swapped_default: u32 = 0x0300_0000;
/// Set on a foreground drawn dim (SGR 2).
pub const faint_flag: u32 = 0x1000_0000;

/// One side's colour as a code.
fn encode(value: style.Style.Color) u32 {
    return switch (value.tag) {
        .none => default_colour,
        .palette => palette_tag | @as(u32, @as(u8, @truncate(value.data))),
        .rgb => blk: {
            const rgb: color.RGB = @bitCast(value.data);
            break :blk rgb_tag | (@as(u32, rgb.r) << 16) | (@as(u32, rgb.g) << 8) | rgb.b;
        },
    };
}

/// Copies a viewport and its active cursor in one call, including scrolled rows.
/// `fg` and `bg` get each cell's colour codes with inverse, faint and invisible applied.
pub fn copy(handle: c.Terminal, out: [*]u32, fg: [*]u32, bg: [*]u32, len: usize, cursor: *usize) callconv(lib.calling_conv) bool {
    const terminal = c.zigTerminal(handle) orelse return false;
    const cols: usize = terminal.cols;
    const rows: usize = terminal.rows;
    if (len != cols * rows) return false;
    @memset(out[0..len], 0);
    @memset(fg[0..len], default_colour);
    @memset(bg[0..len], default_colour);
    const screen = terminal.screens.active;
    const pages = &screen.pages;
    cursor.* = if (pages.viewport == .active and terminal.modes.get(.cursor_visible))
        @as(usize, screen.cursor.y) * cols + @as(usize, screen.cursor.x)
    else
        len;
    for (0..rows) |y| {
        const pin = pages.pin(.{ .viewport = .{ .x = 0, .y = @intCast(y) } }) orelse continue;
        const cells = pin.cells(.all);
        for (cells[0..@min(cols, cells.len)], 0..) |*cell, x| {
            const at = y * cols + x;
            out[at] = cell.codepoint();
            if (cell.style_id == style.default_id) continue;
            const look = pin.style(cell);
            var front = encode(look.fg_color);
            var back = encode(look.bg_color);
            if (look.flags.inverse) {
                const was = front;
                front = if (back == default_colour) swapped_default else back;
                back = if (was == default_colour) swapped_default else was;
            }
            if (look.flags.invisible) front = if (back == default_colour) swapped_default else back;
            if (look.flags.faint) front |= faint_flag;
            fg[at] = front;
            bg[at] = back;
        }
    }
    return true;
}

/// Moves through retained scrollback. Zero returns to the active screen.
pub fn scroll(handle: c.Terminal, rows: isize) callconv(lib.calling_conv) void {
    _ = c.scroll_viewport(handle, if (rows == 0)
        .{ .tag = .bottom, .value = undefined }
    else
        .{ .tag = .delta, .value = .{ .delta = rows } });
}
