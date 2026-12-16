const std = @import("std");
const postgres = @import("postgres-zig");
const errors = postgres.errors;
const testing = std.testing;
const Diagnostics = errors.Diagnostics;
const parseErrorFields = errors.parseErrorFields;

test "parseErrorFields reads every field and tolerates truncation" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var d = Diagnostics{};
    try parseErrorFields("SERROR\x00VERROR\x00C23505\x00Mdup key\x00Fscram.sasl\x00\x00", a, &d);
    try testing.expectEqualStrings("23505", d.code);
    try testing.expectEqualStrings("dup key", d.message);
    try testing.expectEqualStrings("ERROR", d.severity);
    try testing.expectEqualStrings("scram.sasl", d.file);

    var d2 = Diagnostics{};
    try parseErrorFields("C23505", a, &d2);
    try testing.expectEqualStrings("23505", d2.code);
    try testing.expectEqualStrings("", d2.message);

    var d3 = Diagnostics{};
    try parseErrorFields("\x00Mignored\x00", a, &d3);
    try testing.expectEqualStrings("", d3.message);
}

test "parseErrorFieldsBorrowed slices into the payload without allocating" {
    const payload = "SNOTICE\x00C42501\x00Mdenied\x00Zunknown\x00\x00";
    var d = Diagnostics{};
    errors.parseErrorFieldsBorrowed(payload, &d);
    try std.testing.expectEqualStrings("NOTICE", d.severity);
    try std.testing.expectEqualStrings("42501", d.code);
    try std.testing.expectEqualStrings("denied", d.message);
    // Borrowed: field storage aliases the payload bytes (offset of "42501").
    try std.testing.expectEqual(@intFromPtr(payload.ptr) + 9, @intFromPtr(d.code.ptr));
}
