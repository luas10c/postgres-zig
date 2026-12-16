const std = @import("std");

pub const Error = error{
    PgError,
    UnsafeTransaction,
    MessageNotSupported,
    SaslSignatureMismatch,
    AuthTypeNotImplemented,
    AuthFailed,
    ConnectionClosed,
    ConnectionEnded,
    ConnectionDestroyed,
    ConnectTimeout,
    ConnectFailed,
    CopyInProgress,
    Timeout,
    Cancelled,
    MessageTooLarge,
    ResultTooLarge,
    ProtocolError,
    TlsFailed,
    TlsRequired,
    TlsAlert,
    TypeMismatch,
    InvalidIdent,
    InvalidQuery,
    InvalidUrl,
    InvalidScramMessage,
    InvalidValue,
    UndefinedColumn,
    UnknownHostName,
    StatementTooLarge,
    UnsafeDenied,
    OutOfMemory,
    ReadFailed,
    WriteFailed,
    WouldBlock,
    SystemResources,
    Unexpected,
};

pub const Diagnostics = struct {
    severity: []const u8 = "",
    severity_non_local: []const u8 = "",
    code: []const u8 = "",
    message: []const u8 = "",
    detail: []const u8 = "",
    hint: []const u8 = "",
    position: []const u8 = "",
    internal_position: []const u8 = "",
    internal_query: []const u8 = "",
    where: []const u8 = "",
    schema: []const u8 = "",
    table: []const u8 = "",
    column: []const u8 = "",
    datatype: []const u8 = "",
    constraint: []const u8 = "",
    file: []const u8 = "",
    line: []const u8 = "",
    routine: []const u8 = "",
    query: []const u8 = "",

    pub fn isUniqueViolation(d: Diagnostics) bool {
        return std.mem.eql(u8, d.code, "23505");
    }
    pub fn isSerializationFailure(d: Diagnostics) bool {
        return std.mem.eql(u8, d.code, "40001");
    }
    pub fn isQueryCanceled(d: Diagnostics) bool {
        return std.mem.eql(u8, d.code, "57014");
    }
    pub fn isUndefinedTable(d: Diagnostics) bool {
        return std.mem.eql(u8, d.code, "42P01");
    }
};

fn copied(arena: ?std.mem.Allocator, value: []const u8) ![]const u8 {
    if (arena) |a| return try a.dupe(u8, value);
    return value;
}

fn parseFields(payload: []const u8, arena: ?std.mem.Allocator, d: *Diagnostics) !void {
    var i: usize = 0;
    while (i < payload.len) {
        const code = payload[i];
        if (code == 0) return;
        i += 1;
        const start = i;
        while (i < payload.len and payload[i] != 0) : (i += 1) {}
        const value = payload[start..i];
        if (i < payload.len) i += 1;
        // Only recognized fields are copied/stored; unknown codes are skipped
        // without allocating (the old code duped every field, then discarded
        // the unknown ones).
        switch (code) {
            'S' => d.severity = try copied(arena, value),
            'V' => d.severity_non_local = try copied(arena, value),
            'C' => d.code = try copied(arena, value),
            'M' => d.message = try copied(arena, value),
            'D' => d.detail = try copied(arena, value),
            'H' => d.hint = try copied(arena, value),
            'P' => d.position = try copied(arena, value),
            'p' => d.internal_position = try copied(arena, value),
            'q' => d.internal_query = try copied(arena, value),
            'W' => d.where = try copied(arena, value),
            's' => d.schema = try copied(arena, value),
            't' => d.table = try copied(arena, value),
            'c' => d.column = try copied(arena, value),
            'd' => d.datatype = try copied(arena, value),
            'n' => d.constraint = try copied(arena, value),
            'F' => d.file = try copied(arena, value),
            'L' => d.line = try copied(arena, value),
            'R' => d.routine = try copied(arena, value),
            else => {},
        }
    }
}

pub fn parseErrorFields(payload: []const u8, arena: std.mem.Allocator, d: *Diagnostics) !void {
    try parseFields(payload, arena, d);
}

/// Zero-allocation variant: fields slice directly into `payload`. The caller
/// must consume the diagnostics before `payload` is overwritten (notice hooks
/// are invoked synchronously, so this is safe there and saves an arena copy
/// per NOTICE).
pub fn parseErrorFieldsBorrowed(payload: []const u8, d: *Diagnostics) void {
    parseFields(payload, null, d) catch unreachable;
}
