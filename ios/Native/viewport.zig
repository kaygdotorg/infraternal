//! Reads and scrolls one live viewport for the Apple terminal renderer.
const c = @import("terminal/c/terminal.zig");
const lib = @import("terminal/lib.zig");

/// Copies a viewport and its active cursor in one call, including scrolled rows.
pub fn copy(handle: c.Terminal, out: [*]u32, len: usize, cursor: *usize) callconv(lib.calling_conv) bool {
    const terminal = c.zigTerminal(handle) orelse return false;
    const cols: usize = terminal.cols;
    const rows: usize = terminal.rows;
    if (len != cols * rows) return false;
    @memset(out[0..len], 0);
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
            out[y * cols + x] = cell.codepoint();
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
