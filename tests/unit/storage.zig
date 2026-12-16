const std = @import("std");
const postgres = @import("postgres-zig");
const Bump = postgres.conn_mod.Bump;
const parseResultOids = postgres.conn_mod.parseResultOids;
const testing = std.testing;

test "per-connection footprint stays lightweight" {
    // The pool may hold many Conns; guard against inline-buffer bloat
    // creeping back (was ~196KB: 90KB statement cache + 64KB socket
    // buffers + 34KB TLS buffers).
    try std.testing.expect(@sizeOf(postgres.Conn) < 100_000);
    try std.testing.expect(@sizeOf(postgres.types.Enc) <= 24);
}

test "Bump serves aligned slices, grows chunks and resets" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var b = Bump{ .arena = arena_state.allocator() };
    const a = b.allocator();

    const first = try a.alloc(u8, 10);
    try std.testing.expectEqual(@as(usize, 10), first.len);
    @memset(first, 0xaa);

    const wide = try a.alloc(u64, 4);
    try std.testing.expectEqual(@as(usize, 4), wide.len);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(wide.ptr) % @alignOf(u64));
    for (wide, 0..) |*v, i| v.* = @intCast(i);

    const big = try a.alloc(u8, Bump.max_chunk * 2);
    try std.testing.expectEqual(Bump.max_chunk * 2, big.len);
    big[0] = 1;
    big[big.len - 1] = 2;

    try std.testing.expectEqual(@as(u8, 0xaa), first[0]);
    try std.testing.expectEqual(@as(u64, 3), wide[3]);

    const before = big.ptr;
    b.reset();
    const again = try a.alloc(u8, 64);
    try std.testing.expectEqual(before, again.ptr);

    try std.testing.expectEqual(@as(usize, 0), (try a.alloc(u8, 0)).len);
}

fn rowDescription(comptime cols: []const u32) []const u8 {
    return struct {
        const built = build(cols);
        fn build(comptime cs: []const u32) []const u8 {
            var len: usize = 2;
            for (cs, 0..) |_, k| {
                const name = switch (k) {
                    0 => "a",
                    1 => "bb",
                    else => "ccc",
                };
                len += name.len + 1 + 18;
            }
            var buf: [len]u8 = undefined;
            std.mem.writeInt(u16, buf[0..2], @intCast(cols.len), .big);
            var i: usize = 2;
            for (cs, 0..) |o, k| {
                const name = switch (k) {
                    0 => "a",
                    1 => "bb",
                    else => "ccc",
                };
                @memcpy(buf[i..][0..name.len], name);
                i += name.len;
                buf[i] = 0;
                i += 1;
                std.mem.writeInt(u32, buf[i..][0..4], 16384, .big);
                std.mem.writeInt(i16, buf[i + 4 ..][0..2], @intCast(k + 1), .big);
                std.mem.writeInt(u32, buf[i + 6 ..][0..4], o, .big);
                std.mem.writeInt(i16, buf[i + 10 ..][0..2], -1, .big);
                std.mem.writeInt(i32, buf[i + 12 ..][0..4], -1, .big);
                std.mem.writeInt(u16, buf[i + 16 ..][0..2], 0, .big);
                i += 18;
            }
            const fin: [len]u8 = buf;
            return &fin;
        }
    }.built;
}

test "parseResultOids reads every column OID" {
    var out: [8]u32 = undefined;
    const msg = rowDescription(&.{ 20, 23, 16, 2950, 1184, 25 })[0..];
    const n = parseResultOids(msg, &out);
    try std.testing.expectEqual(@as(usize, 6), n);
    try std.testing.expectEqualSlices(u32, &.{ 20, 23, 16, 2950, 1184, 25 }, out[0..n]);

    try std.testing.expectEqual(@as(usize, 0), parseResultOids(&.{0}, &out));
    try std.testing.expectEqual(@as(usize, 0), parseResultOids(msg[0 .. msg.len - 3], &out));
    try std.testing.expectEqual(@as(usize, 0), parseResultOids(msg, out[0..3]));
    const empty = rowDescription(&.{});
    try std.testing.expectEqual(@as(usize, 0), parseResultOids(empty[0..], &out));
}

test "Bump chunks stay aligned after unaligned arena allocations" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const junk = try arena.alloc(u8, 13);
    @memset(junk, 0x5a);

    var b = Bump{ .arena = arena };
    const wide = try b.allocator().alloc(u64, 4);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(wide.ptr) % @alignOf(u64));
    for (wide, 0..) |*v, i| v.* = @intCast(i + 100);
    try std.testing.expectEqual(@as(u64, 103), wide[3]);

    const filler = try b.allocator().alloc(u8, Bump.max_chunk);
    @memset(filler, 0xa5);
    const wide2 = try b.allocator().alloc(u64, 2);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(wide2.ptr) % @alignOf(u64));
    wide2[0] = 7;
    try std.testing.expectEqual(@as(u64, 7), wide2[0]);
    try std.testing.expectEqual(@as(u64, 100), wide[0]);
}

test "parseParameterStatus strips the trailing NUL" {
    const ps = try postgres.Conn.parseParameterStatus("server_version\x0019.0\x00");
    try std.testing.expectEqualStrings("server_version", ps.name);
    try std.testing.expectEqualStrings("19.0", ps.value);

    const bare = try postgres.Conn.parseParameterStatus("integer_datetimes\x00on");
    try std.testing.expectEqualStrings("on", bare.value);

    try std.testing.expectError(error.ProtocolError, postgres.Conn.parseParameterStatus("no-nul-here"));
}

test "resolve rejects control characters and zero-size pool" {
    try std.testing.expectError(error.InvalidUrl, postgres.options.resolve(std.testing.allocator, .{ .url = "postgres://us\x00er:pw@localhost/db" }));
    try std.testing.expectError(error.InvalidUrl, postgres.options.resolve(std.testing.allocator, .{ .url = "postgres://u:p@localhost/db", .max = 0 }));
    try std.testing.expectError(error.InvalidUrl, postgres.options.resolve(std.testing.allocator, .{ .url = "postgres://u:p@localhost/db?application_name=bad\nname" }));
}
