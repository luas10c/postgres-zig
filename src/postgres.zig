const std = @import("std");
const errors = @import("error.zig");
const options = @import("options.zig");
const conn_mod = @import("connection.zig");
const pool_mod = @import("pool.zig");
const result_mod = @import("result.zig");
const qb = @import("query.zig");
const types = @import("types.zig");

const Conn = conn_mod.Conn;
const Result = result_mod.Result;
const Row = result_mod.Row;
const Describe = result_mod.Describe;
const Column = types.Column;
const Value = types.Value;

pub const QueryOptions = struct {
    timeout_ns: ?u64 = null,
    prepare: ?bool = null,
    raw_results: bool = false,
};

pub const UnsafeOptions = struct {
    prepare: bool = false,
};

pub const EndOptions = struct {
    timeout_ns: ?u64 = null,
};

pub fn connect(io: std.Io, gpa: std.mem.Allocator, opts: options.Options) errors.Error!*Postgres {
    const p = gpa.create(Postgres) catch return error.OutOfMemory;
    errdefer gpa.destroy(p);
    p.* = .{
        .gpa = gpa,
        .io = io,
        .resolved = try options.resolve(gpa, opts),
        .diag_arena = std.heap.ArenaAllocator.init(gpa),
    };
    errdefer p.resolved.deinit();
    p.conn_ctx = .{
        .gpa = gpa,
        .io = io,
        .resolved = &p.resolved,
        .tls = &p.tls_ctx,
        .on_notice = opts.on_notice,
        .on_notice_data = opts.on_notice_data,
        .on_parameter = opts.on_parameter,
        .on_parameter_data = opts.on_parameter_data,
        .allow_insecure_auth = opts.allow_insecure_auth,
        .deny_unsafe = opts.deny_unsafe,
        .max_message_bytes = opts.max_message_bytes,
        .max_result_bytes = opts.max_result_bytes,
        .binary_first_exec = opts.binary_first_exec,
    };
    p.pool = pool_mod.Pool.init(gpa, io, &p.conn_ctx);
    p.transform = opts.transform_column;
    p.deny_unsafe = opts.deny_unsafe;
    p.on_unsafe = opts.on_unsafe;
    p.on_unsafe_data = opts.on_unsafe_data;
    p.prepare_default = opts.prepare;
    p.query_timeout_default = opts.query_timeout;
    p.max_result_bytes = opts.max_result_bytes;
    return p;
}

pub const Postgres = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    resolved: options.Resolved,
    tls_ctx: conn_mod.TlsCtx = .{},
    conn_ctx: conn_mod.ConnCtx = undefined,
    pool: pool_mod.Pool = undefined,

    transform: options.ColumnTransform = .none,
    deny_unsafe: bool = false,
    on_unsafe: ?options.UnsafeHook = null,
    on_unsafe_data: ?*anyopaque = null,
    prepare_default: bool = true,
    query_timeout_default: ?u64 = null,
    max_result_bytes: usize = std.math.maxInt(usize),

    diag_arena: std.heap.ArenaAllocator,
    diag_mutex: std.Io.Mutex = .init,
    last_diag: errors.Diagnostics = .{},

    pub fn deinit(self: *Postgres) void {
        self.pool.end(null) catch {};
        self.pool.deinit();
        self.tls_ctx.bundle.deinit(self.gpa);
        self.diag_arena.deinit();
        self.resolved.deinit();
        self.gpa.destroy(self);
    }

    pub fn end(self: *Postgres, o: EndOptions) errors.Error!void {
        return self.pool.end(o.timeout_ns);
    }

    pub fn close(self: *Postgres) void {
        self.deinit();
    }

    pub fn lastDiagnostics(self: *Postgres) errors.Diagnostics {
        self.diag_mutex.lockUncancelable(self.io);
        defer self.diag_mutex.unlock(self.io);
        return self.last_diag;
    }

    fn recordDiag(self: *Postgres, c: *Conn) void {
        self.diag_mutex.lockUncancelable(self.io);
        defer self.diag_mutex.unlock(self.io);
        _ = self.diag_arena.reset(.retain_capacity);
        self.last_diag = c.copyDiagnostics(self.diag_arena.allocator());
    }

    fn returnConn(self: *Postgres, c: *Conn, err: ?errors.Error) void {
        if (err) |e| {
            self.recordDiag(c);
            if (e == error.PgError) {
                c.drainToReady() catch {
                    self.pool.discard(c);
                    return;
                };
                self.pool.release(c);
            } else {
                self.pool.discard(c);
            }
        } else {
            self.pool.release(c);
        }
    }

    pub fn query(self: *Postgres, comptime q: []const u8, args: anytype) errors.Error!Result {
        return self.queryOpts(q, args, .{});
    }

    pub fn queryOpts(self: *Postgres, comptime q: []const u8, args: anytype, o: QueryOptions) errors.Error!Result {
        const c = try self.pool.acquire();
        var res = Result{
            .arena_state = std.heap.ArenaAllocator.init(self.gpa),
            .transform = self.transform,
        };
        var exec_err: ?errors.Error = null;
        {
            var sink = conn_mod.RowsSink.init(res.arena(), self.max_result_bytes);

            const eo = conn_mod.Conn.ExecOptions{
                .sink = .{ .rows = &sink },
                .prepare = if (o.prepare) |p| p else self.prepare_default,
                .raw_results = o.raw_results,
            };
            exec_err = self.execTimed(c, q, args, eo, o.timeout_ns orelse self.query_timeout_default);

            if (exec_err == null) {
                self.fillResult(c, &sink, &res) catch |e| {
                    exec_err = e;
                };
            }
        }
        self.returnConn(c, exec_err);
        if (exec_err) |e| {
            res.deinit();
            return e;
        }
        return res;
    }

    fn execTimed(
        self: *Postgres,
        c: *Conn,
        comptime q: []const u8,
        args: anytype,
        eo: conn_mod.Conn.ExecOptions,
        timeout_ns: ?u64,
    ) ?errors.Error {
        const t = timeout_ns orelse {
            c.execQuery(q, args, eo) catch |e| return e;
            return null;
        };
        var wd = Watchdog{
            .conn_ctx = &self.conn_ctx,
            .io = self.io,
            .host_idx = c.host_idx,
            .pid = c.pid,
            .secret_key = blk: {
                var b: [256]u8 = undefined;
                @memcpy(b[0..c.secret_len], c.secret_key[0..c.secret_len]);
                break :blk b;
            },
            .secret_len = c.secret_len,
            .deadline_ns = @as(i128, std.Io.Timestamp.now(self.io, .real).nanoseconds) + @as(i128, @intCast(t)),
        };
        // Async watchdog on the caller's Io (thread-pool backed) instead of
        // a fresh OS thread per timed query: it sleeps once until the
        // deadline — no 2ms polling loop and no join latency after the exec.
        var group: std.Io.Group = .init;
        group.async(self.io, Watchdog.run, .{&wd});
        var exec_err: ?errors.Error = null;
        c.execQuery(q, args, eo) catch |e| {
            exec_err = e;
        };
        group.cancel(self.io);
        if (wd.fired and c.diagnostics.isQueryCanceled()) return error.Timeout;
        if (exec_err) |e| return e;
        return null;
    }

    fn fillResult(self: *Postgres, c: *Conn, sink: *conn_mod.RowsSink, res: *Result) errors.Error!void {
        _ = self;
        res.columns = sink.columns.items;
        sink.columns.items.len = 0;
        res.rows = sink.rows.items;
        sink.rows.items.len = 0;
        res.count = sink.count;
        res.command_tag = sink.command_tag;
        res.state = .{ .pid = c.pid, .secret = res.arena().dupe(u8, c.secret_key[0..c.secret_len]) catch return error.OutOfMemory };
    }

    pub fn simple(self: *Postgres, sql: []const u8) errors.Error!Result {
        const c = try self.pool.acquire();
        var res = Result{ .arena_state = std.heap.ArenaAllocator.init(self.gpa), .transform = self.transform };
        var exec_err: ?errors.Error = null;
        {
            var sink = conn_mod.RowsSink.init(res.arena(), self.max_result_bytes);
            c.execSimple(sql, .{ .sink = .{ .rows = &sink } }) catch |e| {
                exec_err = e;
            };
            if (exec_err == null) {
                self.fillResult(c, &sink, &res) catch |e| {
                    exec_err = e;
                };
            }
        }
        self.returnConn(c, exec_err);
        if (exec_err) |e| {
            res.deinit();
            return e;
        }
        return res;
    }

    pub fn unsafe(self: *Postgres, sql: []const u8, args: anytype, o: UnsafeOptions) errors.Error!Result {
        if (self.deny_unsafe) return error.UnsafeDenied;
        if (self.on_unsafe) |hook| {
            hook(self.on_unsafe_data, sql) catch return error.UnsafeDenied;
        }

        const c = try self.pool.acquire();
        var res = Result{ .arena_state = std.heap.ArenaAllocator.init(self.gpa), .transform = self.transform };
        var exec_err: ?errors.Error = null;
        {
            var sink = conn_mod.RowsSink.init(res.arena(), self.max_result_bytes);

            const has_args = blk: {
                const info = @typeInfo(@TypeOf(args));
                if (info != .@"struct") break :blk false;
                break :blk info.@"struct".field_names.len > 0;
            };

            if (has_args) {
                c.encodePositional(args) catch |e| {
                    exec_err = e;
                };
                if (exec_err == null) {
                    const name: []const u8 = if (o.prepare) c.effectiveStmtName(qb.stmtNameRuntime(sql, &c.name_buf), c.encs_buf.items) else "";
                    c.execExtended(sql, name, .{ .sink = .{ .rows = &sink }, .prepare = o.prepare }) catch |e| {
                        exec_err = e;
                    };
                }
            } else {
                c.execSimple(sql, .{ .sink = .{ .rows = &sink } }) catch |e| {
                    exec_err = e;
                };
            }
            if (exec_err == null) {
                self.fillResult(c, &sink, &res) catch |e| {
                    exec_err = e;
                };
            }
        }
        self.returnConn(c, exec_err);
        if (exec_err) |e| {
            res.deinit();
            return e;
        }
        return res;
    }

    pub fn file(self: *Postgres, path: []const u8, args: anytype, o: UnsafeOptions) errors.Error!Result {
        const sql_text = std.fs.cwd().readFileAlloc(self.gpa, path, 16 * 1024 * 1024) catch return error.InvalidQuery;
        defer self.gpa.free(sql_text);
        return self.unsafe(sql_text, args, o);
    }

    pub fn describe(self: *Postgres, comptime q: []const u8, args: anytype) errors.Error!Describe {
        const c = try self.pool.acquire();
        var desc = Describe{ .arena_state = std.heap.ArenaAllocator.init(self.gpa) };
        var exec_err: ?errors.Error = null;
        {
            var sink = conn_mod.RowsSink.init(desc.arena_state.allocator(), self.max_result_bytes);

            var param_oids: std.ArrayList(u32) = .empty;
            defer param_oids.deinit(self.gpa);

            const sql = try c.renderQueryArgs(q, args);
            const Args = @TypeOf(args);
            const base_name: []const u8 = if (comptime qb.allValues(Args))
                comptime qb.stmtName(qb.finalSql(q, Args))
            else
                qb.stmtNameRuntime(sql, &c.name_buf);
            const name: []const u8 = c.effectiveStmtName(base_name, c.encs_buf.items);

            c.execExtended(sql, name, .{
                .no_execute = true,
                .sink = .{ .rows = &sink },
                .param_oids_out = &param_oids,
            }) catch |e| {
                exec_err = e;
            };
            if (exec_err == null) {
                const a = desc.arena_state.allocator();
                desc.sql = a.dupe(u8, sql) catch return error.OutOfMemory;
                desc.columns = sink.columns.items;
                sink.columns.items.len = 0;
                desc.param_oids = a.dupe(u32, param_oids.items) catch return error.OutOfMemory;
                desc.statement_name = a.dupe(u8, name) catch return error.OutOfMemory;
            }
        }
        self.returnConn(c, exec_err);
        if (exec_err) |e| {
            desc.deinit();
            return e;
        }
        return desc;
    }

    pub fn forEach(self: *Postgres, ctx: anytype, comptime cb: anytype, comptime q: []const u8, args: anytype) errors.Error!void {
        const conn = try self.pool.acquire();
        var row_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer row_arena.deinit();

        var columns_arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer columns_arena_state.deinit();

        const Ctx = @TypeOf(ctx);
        var ctx_var = ctx;
        const Wrap = struct {
            fn call(wctx: ?*anyopaque, cols: []const Column, vals: []const Value) errors.Error!void {
                const user_ctx: *Ctx = @ptrCast(@alignCast(wctx.?));
                return cb(user_ctx.*, .{ .values = vals, .columns = cols });
            }
        };

        var sink = conn_mod.StreamSink{
            .gpa = self.gpa,
            .ctx = @ptrCast(&ctx_var),
            .cb = Wrap.call,
            .row_arena = &row_arena,
            .columns_arena = columns_arena_state.allocator(),
        };

        const eo = conn_mod.Conn.ExecOptions{ .sink = .{ .stream = &sink } };
        var exec_err: ?errors.Error = null;
        if (self.query_timeout_default) |t| {
            exec_err = self.execTimed(conn, q, args, eo, t);
        } else {
            conn.execQuery(q, args, eo) catch |e| {
                exec_err = e;
            };
        }
        self.returnConn(conn, exec_err);
        if (exec_err) |e| return e;
    }

    pub fn pipeline(self: *Postgres, queries: anytype) errors.Error![]Result {
        const c = try self.pool.acquire();
        var exec_err: ?errors.Error = null;
        var results: []Result = &.{};
        if (self.pipelineOn(c, queries)) |r| {
            results = r;
        } else |e| {
            exec_err = e;
        }
        self.returnConn(c, exec_err);
        if (exec_err) |e| {
            for (results) |*r| r.deinit();
            if (results.len > 0) self.gpa.free(results);
            return e;
        }
        return results;
    }

    fn pipelineOn(self: *Postgres, c: *Conn, queries: anytype) errors.Error![]Result {
        var stage = std.heap.ArenaAllocator.init(self.gpa);
        defer stage.deinit();
        const sa = stage.allocator();

        const n = queries.len;
        const StageItem = struct { sql: []const u8, name: []const u8, encs: []const types.Enc, oids: []const u32 };
        const staged = sa.alloc(StageItem, n) catch return error.OutOfMemory;

        inline for (queries, 0..) |item, i| {
            const qsql = item[0];
            const qargs = item[1];
            const Args = @TypeOf(qargs);
            const sql = try c.renderQueryArgs(qsql, qargs);

            const sql_copy = sa.dupe(u8, sql) catch return error.OutOfMemory;
            const encs_src = c.encs_buf.items;
            const encs_copy = sa.alloc(types.Enc, encs_src.len) catch return error.OutOfMemory;
            const oids_copy = sa.alloc(u32, encs_src.len) catch return error.OutOfMemory;
            // Encoded bytes live in the Conn param arena (reset by the next
            // render), so stage a private copy of every non-empty payload.
            for (encs_src, 0..) |e, k| {
                encs_copy[k] = e;
                oids_copy[k] = e.oid;
                if (e.bytes.len > 0) {
                    encs_copy[k].bytes = sa.dupe(u8, e.bytes) catch return error.OutOfMemory;
                }
            }
            const base_name: []const u8 = if (comptime qb.allValues(Args))
                comptime qb.stmtName(qb.finalSql(qsql, Args))
            else
                qb.stmtNameRuntime(sql_copy, &c.name_buf);
            var nb: [20]u8 = undefined;
            const eff_name: []const u8 = if (oids_copy.len <= conn_mod.max_cached_params)
                qb.stmtNameForOids(base_name, oids_copy, &nb)
            else
                "";
            const name = sa.dupe(u8, eff_name) catch return error.OutOfMemory;
            staged[i] = .{ .sql = sql_copy, .name = name, .encs = encs_copy, .oids = oids_copy };
        }

        const cached_flags = sa.alloc(bool, n) catch return error.OutOfMemory;
        for (staged, 0..) |it, i| {
            cached_flags[i] = c.cacheHas(it.name, it.oids);
            if (!cached_flags[i]) {
                try c.writeParse(it.name, it.sql, it.oids);
            }
            try c.writeDescribeStatement(it.name);
            const result_formats: ?[]const u8 = if (cached_flags[i]) c.cachedResultFormats(it.name, it.oids) else null;
            try c.writeBind(it.name, it.encs, result_formats);
            try c.writeExecute(0);
        }
        try c.writeSyncMessage();
        try c.flushOut();

        const results = self.gpa.alloc(Result, n) catch return error.OutOfMemory;
        var got: usize = 0;
        errdefer {
            for (results[0..got]) |*r| r.deinit();
            self.gpa.free(results);
        }
        for (staged, 0..) |it, i| {
            results[i] = .{ .arena_state = std.heap.ArenaAllocator.init(self.gpa), .transform = self.transform };
            var sink = conn_mod.RowsSink.init(results[i].arena(), self.max_result_bytes);
            var eo = conn_mod.Conn.ExecOptions{ .sink = .{ .rows = &sink } };
            if (cached_flags[i]) {
                if (c.cachedResultFormats(it.name, it.oids)) |fmts| eo.result_formats = fmts;
            }
            try c.readStatement(eo);
            try self.fillResult(c, &sink, &results[i]);
            if (!cached_flags[i]) c.cacheRecord(it.name, it.oids);
            results[i].statement_name = results[i].arena().dupe(u8, it.name) catch return error.OutOfMemory;
            got = i + 1;
        }
        const ready = try c.readMessage();
        if (ready.tag != conn_mod.back.ready_for_query or ready.data.len != 1) return error.ProtocolError;
        c.tx_status = ready.data[0];
        return results;
    }

    pub fn begin(self: *Postgres, opts: []const u8) errors.Error!Tx {
        if (opts.len > 0) try validateBeginOpts(opts);
        const c = try self.pool.acquire();
        var buf: [128]u8 = undefined;
        const sql = if (opts.len == 0)
            "BEGIN"
        else
            std.fmt.bufPrint(&buf, "BEGIN {s}", .{opts}) catch return error.InvalidQuery;
        c.execSimple(sql, .{}) catch |e| {
            self.recordDiag(c);
            c.drainToReady() catch {
                self.pool.discard(c);
                return e;
            };
            self.pool.discard(c);
            return e;
        };
        return .{ .pg = self, .conn = c };
    }

    pub fn beginFn(self: *Postgres, ctx: anytype, comptime func: anytype) anyerror!BeginRet(func) {
        var tx = try self.begin("");
        errdefer if (!tx.finished) tx.rollback() catch {};
        const value = try func(ctx, &tx);
        try tx.commit();
        return value;
    }

    fn BeginRet(comptime func: anytype) type {
        const Ret = @typeInfo(@TypeOf(func)).@"fn".return_type.?;
        return @typeInfo(Ret).error_union.payload;
    }

    pub fn reserve(self: *Postgres) errors.Error!Reserved {
        const c = try self.pool.acquire();
        return .{ .pg = self, .conn = c };
    }

    pub fn cursor(self: *Postgres, batch: u32, comptime q: []const u8, args: anytype) errors.Error!Cursor {
        const c = try self.pool.acquire();
        var cur = Cursor{
            .pg = self,
            .conn = c,
            .batch = if (batch == 0) 1 else batch,
            .batch_arena = std.heap.ArenaAllocator.init(self.gpa),
            .cols_arena = std.heap.ArenaAllocator.init(self.gpa),
        };
        cur.pending = conn_mod.RowsSink.init(cur.batch_arena.allocator(), self.max_result_bytes);
        var suspended = false;
        c.execQuery(q, args, .{
            .use_sync = false,
            .rows_limit = cur.batch,
            .sink = .{ .rows = &cur.pending },
            .suspended = &suspended,
            .no_sync_terminator = true,
        }) catch |e| {
            self.recordDiag(c);
            cur.batch_arena.deinit();
            if (e == error.PgError) {
                c.drainToReady() catch {
                    self.pool.discard(c);
                    return e;
                };
                self.pool.release(c);
            } else {
                self.pool.discard(c);
            }
            return e;
        };
        cur.done = !suspended;
        cur.have_pending = true;
        {
            const ca = cur.cols_arena.allocator();
            const src = cur.pending.columns.items;
            const cols = ca.alloc(Column, src.len) catch {
                cur.batch_arena.deinit();
                cur.cols_arena.deinit();
                self.pool.discard(c);
                return error.OutOfMemory;
            };
            for (src, 0..) |col, i| {
                cols[i] = col;
                cols[i].name = ca.dupe(u8, col.name) catch {
                    cur.batch_arena.deinit();
                    cur.cols_arena.deinit();
                    self.pool.discard(c);
                    return error.OutOfMemory;
                };
            }
            cur.columns = std.ArrayList(Column).initBuffer(cols);
            cur.columns.items.len = cols.len;
        }
        cur.pending.columns.items.len = 0;
        cur.format_len = @min(c.last_exec_format_len, cur.formats.len);
        @memcpy(cur.formats[0..cur.format_len], c.last_result_formats[0..cur.format_len]);
        return cur;
    }

    pub fn writable(self: *Postgres, comptime q: []const u8, args: anytype) errors.Error!CopyWriter {
        const c = try self.pool.acquire();
        c.execQuery(q, args, .{ .use_sync = false, .sink = .none }) catch |e| {
            return self.copyStartFailed(c, e);
        };
        if (c.in_copy != .in) {
            self.pool.release(c);
            return error.InvalidQuery;
        }
        return .{ .pg = self, .conn = c };
    }

    pub fn readable(self: *Postgres, comptime q: []const u8, args: anytype) errors.Error!CopyReader {
        const c = try self.pool.acquire();
        c.execQuery(q, args, .{ .use_sync = false, .sink = .none }) catch |e| {
            return self.copyStartFailed(c, e);
        };
        if (c.in_copy != .out) {
            self.pool.release(c);
            return error.InvalidQuery;
        }
        return .{ .pg = self, .conn = c };
    }

    fn copyStartFailed(self: *Postgres, c: *Conn, e: errors.Error) errors.Error {
        self.recordDiag(c);
        if (e == error.PgError) {
            c.drainToReady() catch {
                self.pool.discard(c);
                return e;
            };
            self.pool.release(c);
        } else {
            self.pool.discard(c);
        }
        return e;
    }

    pub fn notify(self: *Postgres, channel: []const u8, payload: []const u8) errors.Error!Result {
        return self.query("select pg_notify({}, {})", .{ channel, payload });
    }

    pub fn listen(self: *Postgres, channel: []const u8) errors.Error!Listener {
        const c = try self.pool.acquire();

        var ident_buf: [160]u8 = undefined;
        const quoted = qb.quoteIdentInto(&ident_buf, channel) catch {
            self.pool.release(c);
            return error.InvalidIdent;
        };
        var qbuf: [200]u8 = undefined;
        const sql = std.fmt.bufPrint(&qbuf, "LISTEN {s}", .{quoted}) catch {
            self.pool.release(c);
            return error.InvalidIdent;
        };
        c.execSimple(sql, .{}) catch |e| {
            self.recordDiag(c);
            self.pool.discard(c);
            return e;
        };
        const chan_copy = self.gpa.dupe(u8, channel) catch {
            self.pool.release(c);
            return error.OutOfMemory;
        };
        return .{ .pg = self, .conn = c, .channel = chan_copy };
    }
};

const Watchdog = struct {
    conn_ctx: *const conn_mod.ConnCtx,
    io: std.Io = undefined,
    host_idx: usize,
    pid: u32,
    secret_key: [256]u8,
    secret_len: usize,
    deadline_ns: i128,
    fired: bool = false,

    fn run(wd: *Watchdog) std.Io.Cancelable!void {
        const now: i128 = @as(i128, std.Io.Timestamp.now(wd.conn_ctx.io, .real).nanoseconds);
        const remaining = wd.deadline_ns - now;
        if (remaining > 0) {
            const d: u64 = @intCast(@min(remaining, @as(i128, std.math.maxInt(u64))));
            // Canceled by group.cancel() when the exec finishes first.
            try wd.io.sleep(std.Io.Duration.fromNanoseconds(d), .awake);
        }
        wd.fired = true;
        conn_mod.sendCancelRequest(wd.conn_ctx, wd.host_idx, wd.pid, wd.secret_key[0..wd.secret_len]) catch {};
    }
};

/// `BEGIN <opts>` is sent through the simple-query protocol, where a stray
/// `;` would stack statements. Restrict opts to the transaction-mode keyword
/// vocabulary (combinations are still validated by the server).
fn validateBeginOpts(opts: []const u8) errors.Error!void {
    const allowed = [_][]const u8{
        "WORK",         "TRANSACTION", "ISOLATION",   "LEVEL",
        "READ",         "COMMITTED",   "UNCOMMITTED", "REPEATABLE",
        "SERIALIZABLE", "ONLY",        "WRITE",       "DEFERRABLE",
        "NOT",
    };
    if (opts.len == 0 or opts.len > 100) return error.InvalidQuery;
    var it = std.mem.tokenizeAny(u8, opts, " \t,");
    var any = false;
    while (it.next()) |tok| {
        any = true;
        var ok = false;
        inline for (allowed) |word| {
            if (std.ascii.eqlIgnoreCase(tok, word)) ok = true;
        }
        if (!ok) return error.InvalidQuery;
    }
    if (!any) return error.InvalidQuery;
}

test "validateBeginOpts allows transaction modes, rejects injection" {
    try validateBeginOpts("READ ONLY");
    try validateBeginOpts("ISOLATION LEVEL SERIALIZABLE, READ ONLY");
    try validateBeginOpts("work");
    try validateBeginOpts("NOT DEFERRABLE");

    try std.testing.expectError(error.InvalidQuery, validateBeginOpts("READ ONLY; DROP TABLE t"));
    try std.testing.expectError(error.InvalidQuery, validateBeginOpts("READ ONLY -- comment"));
    try std.testing.expectError(error.InvalidQuery, validateBeginOpts("'"));
    try std.testing.expectError(error.InvalidQuery, validateBeginOpts("*/"));
    try std.testing.expectError(error.InvalidQuery, validateBeginOpts(""));
    try std.testing.expectError(error.InvalidQuery, validateBeginOpts("READ ONLY /* comment */"));
}

pub const Tx = struct {
    pg: *Postgres,
    conn: *Conn,
    finished: bool = false,

    pub fn query(self: *Tx, comptime q: []const u8, args: anytype) errors.Error!Result {
        return self.queryOpts(q, args, .{});
    }

    pub fn queryOpts(self: *Tx, comptime q: []const u8, args: anytype, o: QueryOptions) errors.Error!Result {
        const c = self.conn;
        var res = Result{
            .arena_state = std.heap.ArenaAllocator.init(self.pg.gpa),
            .transform = self.pg.transform,
        };
        var sink = conn_mod.RowsSink.init(res.arena(), self.pg.max_result_bytes);

        const eo = conn_mod.Conn.ExecOptions{
            .sink = .{ .rows = &sink },
            .prepare = if (o.prepare) |p| p else self.pg.prepare_default,
            .raw_results = o.raw_results,
        };
        c.execQuery(q, args, eo) catch |e| {
            self.pg.recordDiag(c);
            c.drainToReady() catch {};
            res.deinit();
            return e;
        };
        self.pg.fillResult(c, &sink, &res) catch |e| {
            res.deinit();
            return e;
        };
        return res;
    }

    pub fn simple(self: *Tx, sql: []const u8) errors.Error!Result {
        const c = self.conn;
        var res = Result{
            .arena_state = std.heap.ArenaAllocator.init(self.pg.gpa),
            .transform = self.pg.transform,
        };
        var sink = conn_mod.RowsSink.init(res.arena(), self.pg.max_result_bytes);
        c.execSimple(sql, .{ .sink = .{ .rows = &sink } }) catch |e| {
            self.pg.recordDiag(c);
            c.drainToReady() catch {};
            res.deinit();
            return e;
        };
        self.pg.fillResult(c, &sink, &res) catch |e| {
            res.deinit();
            return e;
        };
        return res;
    }

    pub fn pipeline(self: *Tx, queries: anytype) errors.Error![]Result {
        return self.pg.pipelineOn(self.conn, queries) catch |e| {
            self.pg.recordDiag(self.conn);
            self.conn.drainToReady() catch {};
            return e;
        };
    }

    pub fn commit(self: *Tx) errors.Error!void {
        if (self.finished) return error.UnsafeTransaction;
        self.finished = true;
        defer self.pg.pool.release(self.conn);
        try self.conn.execSimple("COMMIT", .{});
    }

    pub fn rollback(self: *Tx) errors.Error!void {
        if (self.finished) return error.UnsafeTransaction;
        self.finished = true;
        defer self.pg.pool.release(self.conn);
        self.conn.execSimple("ROLLBACK", .{}) catch |e| {
            self.pg.recordDiag(self.conn);
            self.conn.drainToReady() catch {};
            return e;
        };
    }

    fn finishForce(self: *Tx) void {
        if (!self.finished) {
            self.finished = true;
            self.pg.pool.release(self.conn);
        }
    }

    pub fn savepoint(self: *Tx, name: []const u8) errors.Error!Savepoint {
        // Quote (never interpolate raw): a name like `x; DROP TABLE t` must
        // stay a single identifier in the simple-query protocol.
        var qbuf: [160]u8 = undefined;
        const quoted = qb.quoteIdentInto(&qbuf, name) catch return error.InvalidIdent;
        var buf: [192]u8 = undefined;
        const sql = std.fmt.bufPrint(&buf, "SAVEPOINT {s}", .{quoted}) catch return error.InvalidIdent;
        try self.conn.execSimple(sql, .{});
        return .{ .tx = self, .name = self.pg.gpa.dupe(u8, name) catch return error.OutOfMemory };
    }

    pub fn prepareTransaction(self: *Tx, gid: []const u8) errors.Error!void {
        if (self.finished) return error.UnsafeTransaction;
        if (gid.len > 100) return error.InvalidQuery;
        var esc_buf: [200]u8 = undefined;
        var o: usize = 0;
        for (gid) |ch| {
            if (ch == '\'') {
                if (o + 2 >= esc_buf.len) return error.InvalidQuery;
                esc_buf[o] = '\'';
                o += 1;
            }
            if (ch < 0x20) return error.InvalidQuery;
            if (o >= esc_buf.len) return error.InvalidQuery;
            esc_buf[o] = ch;
            o += 1;
        }
        var sql_buf: [256]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "PREPARE TRANSACTION '{s}'", .{esc_buf[0..o]}) catch return error.InvalidQuery;
        self.conn.execSimple(sql, .{}) catch |e| {
            self.pg.recordDiag(self.conn);
            self.conn.drainToReady() catch {};
            return e;
        };
        self.finishForce();
    }
};

pub const Savepoint = struct {
    tx: *Tx,
    name: []const u8,

    pub fn rollback(self: *Savepoint) errors.Error!void {
        var qbuf: [160]u8 = undefined;
        const quoted = qb.quoteIdentInto(&qbuf, self.name) catch return error.InvalidIdent;
        var buf: [192]u8 = undefined;
        const sql = std.fmt.bufPrint(&buf, "ROLLBACK TO SAVEPOINT {s}", .{quoted}) catch return error.InvalidIdent;
        try self.tx.conn.execSimple(sql, .{});
    }

    pub fn release(self: *Savepoint) errors.Error!void {
        var qbuf: [160]u8 = undefined;
        const quoted = qb.quoteIdentInto(&qbuf, self.name) catch return error.InvalidIdent;
        var buf: [192]u8 = undefined;
        const sql = std.fmt.bufPrint(&buf, "RELEASE SAVEPOINT {s}", .{quoted}) catch return error.InvalidIdent;
        try self.tx.conn.execSimple(sql, .{});
        if (self.name.len > 0) self.tx.pg.gpa.free(self.name);
        self.name = "";
    }
};

pub const Reserved = struct {
    pg: *Postgres,
    conn: *Conn,

    pub fn query(self: *Reserved, comptime q: []const u8, args: anytype) errors.Error!Result {
        var tx = Tx{ .pg = self.pg, .conn = self.conn, .finished = true };
        return tx.queryOpts(q, args, .{});
    }

    pub fn simple(self: *Reserved, sql: []const u8) errors.Error!Result {
        var tx = Tx{ .pg = self.pg, .conn = self.conn, .finished = true };
        return tx.simple(sql);
    }

    pub fn release(self: *Reserved) void {
        self.pg.pool.release(self.conn);
    }
};

pub const Cursor = struct {
    pg: *Postgres,
    conn: *Conn,
    batch: u32,
    done: bool = false,
    have_pending: bool = false,
    batch_arena: std.heap.ArenaAllocator,
    cols_arena: std.heap.ArenaAllocator,
    columns: std.ArrayList(Column) = .empty,
    formats: [conn_mod.max_cached_columns]u8 = undefined,
    format_len: usize = 0,
    broken: bool = false,
    released: bool = false,
    pending: conn_mod.RowsSink = undefined,

    pub fn next(self: *Cursor) errors.Error!?[]Row {
        if (self.have_pending) {
            self.have_pending = false;
            return self.buildRows();
        }
        if (self.done) return null;

        _ = self.batch_arena.reset(.retain_capacity);
        self.pending = conn_mod.RowsSink.init(self.batch_arena.allocator(), self.pg.max_result_bytes);
        self.pending.columns = self.columns;

        var suspended = false;
        self.conn.writeExecute(self.batch) catch |e| return self.fail(e);
        self.conn.writeFlushMessage() catch |e| return self.fail(e);
        self.conn.flushOut() catch |e| return self.fail(e);
        self.conn.readQueryResults(.{
            .sink = .{ .rows = &self.pending },
            .suspended = &suspended,
            .no_sync_terminator = true,
            .result_formats = if (self.format_len > 0) self.formats[0..self.format_len] else null,
        }) catch |e| return self.fail(e);

        self.done = !suspended;
        if (self.done) {
            if (self.finish()) |_| {} else |e| return self.fail(e);
        }
        return self.buildRows();
    }

    fn finish(self: *Cursor) errors.Error!void {
        self.conn.writeSyncMessage() catch return error.WriteFailed;
        self.conn.flushOut() catch return error.WriteFailed;
        self.conn.drainToReady() catch return error.ConnectionClosed;
        self.pg.pool.release(self.conn);
        self.released = true;
    }

    fn buildRows(self: *Cursor) errors.Error!?[]Row {
        const rows = self.pending.rows.items;
        if (rows.len == 0 and self.done) return null;
        return rows;
    }

    fn fail(self: *Cursor, e: errors.Error) errors.Error {
        self.broken = true;
        self.pg.recordDiag(self.conn);
        self.conn.writeSyncMessage() catch {
            self.pg.pool.discard(self.conn);
            self.batch_arena.deinit();
            self.cols_arena.deinit();
            return e;
        };
        self.conn.flushOut() catch {
            self.pg.pool.discard(self.conn);
            self.batch_arena.deinit();
            self.cols_arena.deinit();
            return e;
        };
        self.conn.drainToReady() catch {
            self.pg.pool.discard(self.conn);
            self.batch_arena.deinit();
            return e;
        };
        self.pg.pool.discard(self.conn);
        self.batch_arena.deinit();
        return e;
    }

    pub fn close(self: *Cursor) errors.Error!void {
        defer {
            self.batch_arena.deinit();
            self.cols_arena.deinit();
        }
        if (self.broken) return error.ConnectionClosed;
        if (self.released) return;
        if (!self.done) {
            self.conn.writeSyncMessage() catch {};
            self.conn.flushOut() catch {};
            self.conn.drainToReady() catch {
                self.broken = true;
                self.pg.pool.discard(self.conn);
                return error.ConnectionClosed;
            };
        }
        self.pg.pool.release(self.conn);
        self.released = true;
    }
};

pub const CopyWriter = struct {
    pg: *Postgres,
    conn: *Conn,

    pub fn writeAll(self: *CopyWriter, data: []const u8) errors.Error!void {
        if (self.conn.in_copy != .in) return error.CopyInProgress;
        try self.conn.writeCopyData(data);
    }

    pub fn end(self: *CopyWriter) errors.Error!i64 {
        const n = self.conn.finishCopyIn() catch |e| {
            self.pg.recordDiag(self.conn);
            self.pg.pool.discard(self.conn);
            return e;
        };
        self.pg.pool.release(self.conn);
        return n;
    }

    pub fn fail(self: *CopyWriter, err_msg: []const u8) errors.Error!void {
        self.conn.abortCopyIn(err_msg) catch |e| {
            self.pg.recordDiag(self.conn);
            self.pg.pool.discard(self.conn);
            return e;
        };
        self.pg.recordDiag(self.conn);
        self.pg.pool.release(self.conn);
        return error.PgError;
    }
};

pub const CopyReader = struct {
    pg: *Postgres,
    conn: *Conn,

    pub fn next(self: *CopyReader) errors.Error!?[]const u8 {
        while (true) {
            const msg = self.conn.readMessage() catch |e| {
                self.pg.pool.discard(self.conn);
                return e;
            };
            switch (msg.tag) {
                conn_mod.back.copy_data => return msg.data,
                conn_mod.back.copy_done => {
                    self.conn.finishCopyOut() catch |e| {
                        self.pg.recordDiag(self.conn);
                        self.pg.pool.discard(self.conn);
                        return e;
                    };
                    self.pg.pool.release(self.conn);
                    return null;
                },
                conn_mod.back.error_response => {
                    const e = self.conn.raiseError(msg.data);
                    self.conn.drainToReady() catch {};
                    self.pg.pool.discard(self.conn);
                    return e;
                },
                conn_mod.back.notice_response => self.conn.dispatchNotice(msg.data),
                else => {
                    self.pg.pool.discard(self.conn);
                    return error.ProtocolError;
                },
            }
        }
    }

    pub fn finish(self: *CopyReader) errors.Error!void {
        while (true) {
            const msg = self.conn.readMessage() catch |e| {
                self.pg.pool.discard(self.conn);
                return e;
            };
            switch (msg.tag) {
                conn_mod.back.copy_done => {
                    self.conn.finishCopyOut() catch |e| {
                        self.pg.recordDiag(self.conn);
                        self.pg.pool.discard(self.conn);
                        return e;
                    };
                    self.pg.pool.release(self.conn);
                    return;
                },
                conn_mod.back.copy_data => {},
                conn_mod.back.error_response => {
                    const e = self.conn.raiseError(msg.data);
                    self.conn.drainToReady() catch {};
                    self.pg.pool.discard(self.conn);
                    return e;
                },
                conn_mod.back.notice_response => self.conn.dispatchNotice(msg.data),
                else => {
                    self.pg.pool.discard(self.conn);
                    return error.ProtocolError;
                },
            }
        }
    }

    pub fn close(self: *CopyReader) errors.Error!void {
        return self.finish();
    }
};

pub const Listener = struct {
    pg: *Postgres,
    conn: *Conn,
    channel: []const u8,

    pub fn poll(self: *Listener) errors.Error!conn_mod.Conn.Notification {
        while (true) {
            const msg = self.conn.readMessage() catch |e| {
                self.pg.pool.discard(self.conn);
                return e;
            };
            switch (msg.tag) {
                conn_mod.back.notification_response => return Conn.parseNotification(msg.data),
                conn_mod.back.parameter_status => try self.conn.handleParameterStatus(msg.data),
                conn_mod.back.notice_response => self.conn.dispatchNotice(msg.data),
                conn_mod.back.error_response => return self.conn.raiseError(msg.data),
                else => return error.MessageNotSupported,
            }
        }
    }

    pub fn close(self: *Listener) void {
        var ident_buf: [160]u8 = undefined;
        const quoted = qb.quoteIdentInto(&ident_buf, self.channel) catch {
            self.pg.pool.discard(self.conn);
            self.pg.gpa.free(self.channel);
            return;
        };
        var sql_buf: [192]u8 = undefined;
        const sql = std.fmt.bufPrint(&sql_buf, "UNLISTEN {s}", .{quoted}) catch {
            self.pg.pool.discard(self.conn);
            self.pg.gpa.free(self.channel);
            return;
        };
        self.conn.execSimple(sql, .{}) catch {
            self.pg.pool.discard(self.conn);
            self.pg.gpa.free(self.channel);
            return;
        };
        self.pg.pool.release(self.conn);
        self.pg.gpa.free(self.channel);
    }
};
