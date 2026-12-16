const std = @import("std");
const postgres = @import("postgres-zig");

test "query builder: classic injection payloads cannot enter SQL text" {
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(std.testing.allocator);
    var encs: std.ArrayList(postgres.types.Enc) = .empty;
    defer encs.deinit(std.testing.allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(std.testing.allocator);

    var ctx = postgres.query.RenderCtx{
        .gpa = std.testing.allocator,
        .sql = &sql,
        .encs = &encs,
        .scratch = &scratch,
    };

    const payload = "' OR 1=1 --";
    try postgres.query.renderQuery(&ctx, "select * from users where name = {}", .{payload});
    try std.testing.expectEqualStrings("select * from users where name = $1", sql.items);
    try std.testing.expectEqual(@as(usize, 1), encs.items.len);
    try std.testing.expectEqualStrings(payload, encs.items[0].bytes);

    const payload2 = "Robert'); DROP TABLE students;--";
    sql.clearRetainingCapacity();
    encs.clearRetainingCapacity();
    try postgres.query.renderQuery(&ctx, "insert into t values ({})", .{payload2});
    try std.testing.expectEqualStrings("insert into t values ($1)", sql.items);
    try std.testing.expectEqualStrings(payload2, encs.items[0].bytes);
}

test "query builder: raw fragment is explicit" {
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(std.testing.allocator);
    var encs: std.ArrayList(postgres.types.Enc) = .empty;
    defer encs.deinit(std.testing.allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(std.testing.allocator);
    var ctx = postgres.query.RenderCtx{
        .gpa = std.testing.allocator,
        .sql = &sql,
        .encs = &encs,
        .scratch = &scratch,
    };
    try postgres.query.renderQuery(&ctx, "select 1 where {}", .{postgres.raw("1=1")});
    try std.testing.expectEqualStrings("select 1 where 1=1", sql.items);
}

test "statement name derives from content" {
    var buf: [20]u8 = undefined;
    var buf2: [20]u8 = undefined;
    const n = postgres.query.stmtNameRuntime("select 1", &buf);
    try std.testing.expectEqualStrings("pgz_", n[0..4]);
    try std.testing.expectEqual(@as(usize, 20), n.len);

    const n2 = postgres.query.stmtNameRuntime("select 1", &buf2);
    try std.testing.expectEqualStrings(n, n2);

    const n3 = postgres.query.stmtNameRuntime("select 2", &buf2);
    try std.testing.expect(!std.mem.eql(u8, n, n3));
}

test "stmtNameForOids distinguishes parameter OIDs" {
    var b1: [20]u8 = undefined;
    var b2: [20]u8 = undefined;
    var b3: [20]u8 = undefined;
    const n1 = postgres.query.stmtNameForOids("select $1 as v", &.{20}, &b1);
    const n2 = postgres.query.stmtNameForOids("select $1 as v", &.{23}, &b2);
    const n3 = postgres.query.stmtNameForOids("select $1 as v", &.{20}, &b3);
    try std.testing.expectEqualStrings(n1, n3);
    try std.testing.expect(!std.mem.eql(u8, n1, n2));
    try std.testing.expect(std.mem.startsWith(u8, n1, "pgz_"));
    try std.testing.expectEqual(@as(usize, 20), n1.len);
}

test "deny_unsafe rejects raw fragments at render time" {
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(std.testing.allocator);
    var encs: std.ArrayList(postgres.types.Enc) = .empty;
    defer encs.deinit(std.testing.allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(std.testing.allocator);

    var ctx = postgres.query.RenderCtx{
        .gpa = std.testing.allocator,
        .sql = &sql,
        .encs = &encs,
        .scratch = &scratch,
        .deny_unsafe = true,
    };
    try std.testing.expectError(error.UnsafeDenied, postgres.query.renderQuery(&ctx, "select 1 where {}", .{postgres.raw("1=1")}));
}

test "oid8 params encode binary (PostgreSQL 19+)" {
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(std.testing.allocator);
    var encs: std.ArrayList(postgres.types.Enc) = .empty;
    defer encs.deinit(std.testing.allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(std.testing.allocator);

    var ctx = postgres.query.RenderCtx{
        .gpa = std.testing.allocator,
        .sql = &sql,
        .encs = &encs,
        .scratch = &scratch,
    };

    try postgres.query.renderQuery(&ctx, "select {} as v", .{postgres.typed(std.math.maxInt(u64), postgres.types.oid.oid8)});
    try std.testing.expectEqualStrings("select $1 as v", sql.items);
    try std.testing.expectEqual(@as(usize, 1), encs.items.len);
    try std.testing.expectEqual(postgres.types.oid.oid8, encs.items[0].oid);
    try std.testing.expectEqual(@as(u8, 1), encs.items[0].format);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 255, 255, 255, 255, 255, 255, 255, 255 }, encs.items[0].bytes);

    sql.clearRetainingCapacity();
    encs.clearRetainingCapacity();
    try std.testing.expectError(error.InvalidValue, postgres.query.renderQuery(&ctx, "select {} as v", .{postgres.typed(@as(i64, -1), postgres.types.oid.oid8)}));

    sql.clearRetainingCapacity();
    encs.clearRetainingCapacity();
    scratch.clearRetainingCapacity();
    const arr = [_]u64{ std.math.maxInt(u64), 0, 42 };
    try postgres.query.renderQuery(&ctx, "select {} as v", .{postgres.typed(arr[0..], postgres.types.oid._oid8)});
    try std.testing.expectEqual(postgres.types.oid._oid8, encs.items[0].oid);
    try std.testing.expectEqual(postgres.types.oid.oid8, std.mem.readInt(u32, encs.items[0].bytes[8..12], .big));
}

test "param arena keeps encoded bytes valid across list growth" {
    var param_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer param_arena.deinit();

    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(std.testing.allocator);
    var encs: std.ArrayList(postgres.types.Enc) = .empty;
    defer encs.deinit(std.testing.allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(std.testing.allocator);

    var ctx = postgres.query.RenderCtx{
        .gpa = std.testing.allocator,
        .sql = &sql,
        .encs = &encs,
        .scratch = &scratch,
        .param_arena = &param_arena,
    };

    // 100 runtime params force several growth reallocations of encs/scratch;
    // every recorded byte slice must still hold its own value afterwards.
    const vals = comptime blk: {
        var a: [100]i64 = undefined;
        for (&a, 0..) |*v, i| v.* = @intCast(@as(i64, @intCast(i)) * 7 - 13);
        break :blk a;
    };
    const slice: []const i64 = &vals;
    try postgres.query.renderQuery(&ctx, "select {}", .{postgres.valueList(slice)});
    try std.testing.expectEqual(@as(usize, 100), encs.items.len);
    for (encs.items, 0..) |e, i| {
        try std.testing.expectEqual(vals[i], std.mem.readInt(i64, e.bytes[0..8], .big));
    }

    // Arrays and scalars mixed, arena reset like the Conn does per query.
    sql.clearRetainingCapacity();
    encs.clearRetainingCapacity();
    scratch.clearRetainingCapacity();
    _ = param_arena.reset(.retain_capacity);
    const arr = [_]i32{ 1, 2, 3 };
    try postgres.query.renderQuery(&ctx, "select {}, {}, {}", .{ @as(i64, -5), arr[0..], "hello" });
    try std.testing.expectEqual(@as(i64, -5), std.mem.readInt(i64, encs.items[0].bytes[0..8], .big));
    try std.testing.expectEqual(postgres.types.oid._int4, encs.items[1].oid);
    try std.testing.expectEqual(@as(usize, 20 + 3 * 8), encs.items[1].bytes.len);
    try std.testing.expectEqualStrings("hello", encs.items[2].bytes);
}
