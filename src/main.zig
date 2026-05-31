const std = @import("std");

// RFC1157-SNMP DEFINITIONS ::= BEGIN
//
//  IMPORTS
//       ObjectName, ObjectSyntax, NetworkAddress, IpAddress, TimeTicks
//               FROM RFC1155-SMI;
//
//
//  -- top-level message
//
//          Message ::=
//                  SEQUENCE {
//                       version        -- version-1 for this RFC
//                          INTEGER {
//                              version-1(0)
//                          },
//
//                      community      -- community name
//                          OCTET STRING,
//
//                      data           -- e.g., PDUs if trivial
//                          ANY        -- authentication is being used
//                  }

const Parser = struct {
    allocator: std.mem.Allocator,
    buffer: []u8,
    reader: std.Io.Reader,
    items: std.ArrayList(TLV) = undefined,

    fn init(allocator: std.mem.Allocator, data: []u8) !@This() {
        const reader = std.Io.Reader.fixed(data);
        const items = try std.ArrayList(TLV).initCapacity(allocator, 0);
        return .{ .allocator = allocator, .buffer = data, .reader = reader, .items = items };
    }

    fn deinit(self: *@This()) void {
        self.items.deinit(self.allocator);
    }

    fn parse(self: *@This()) !void {
        const id = self.reader.takeStruct(Identifier, .big) catch |err| switch (err) {
            error.EndOfStream => return,
            else => |e| return e,
        };
        const len = try self.reader.takeByte();
        const raw_len: []const u8 = if (len & 0x80 == 0x80) try self.reader.take(len & 0x7f) else &[_]u8{len};
        var actual_len: u64 = 0;

        for (raw_len, 0..) |byte, i| {
            actual_len |= @as(u64, byte) << @intCast((raw_len.len - i - 1) * 8);
        }

        const value = if (id.constructed == 1 or id.class == .context_specific) try self.reader.peek(actual_len) else try self.reader.take(actual_len);

        const tlv: TLV = .{ .tag = id, .len = actual_len, .value = value };

        try self.items.append(self.allocator, tlv);
        try self.parse();
    }

    fn getActualLen(self: @This(), len: u8, T: anytype) @TypeOf(T) {
        switch (@TypeOf(T)) {
            u8 => return len,
            _ => return std.mem.nativeToBig(T, std.mem.bytesToValue(T, try self.reader.take(len & 0x7f))),
        }
    }

    fn getTLVList(self: *@This()) std.ArrayList(TLV) {
        return self.items;
    }
};

const Identifier = packed struct {
    tag: Tag,
    constructed: u1,
    class: Class,

    const Tag = enum(u5) {
        reserved1,
        boolean,
        integer,
        bitstring,
        octetstring,
        null,
        object_id,
        object_desc,
        external,
        real,
        enumerated,
        embedded_pdv,
        utf8_string,
        relative_object_id,
        time,
        reserved2,
        sequence,
        set,
        ch_str1,
        ch_str2,
        ch_str3,
        ch_str4,
        ch_str5,
        utc_time,
        generalized_time,
        ch_str6,
        ch_str7,
        ch_str8,
        ch_str9,
        ch_str10,
        ch_str11,
        date,
    };

    const Class = enum(u2) {
        universal,
        application,
        context_specific,
        private,
    };
};

const TLV = struct {
    tag: Identifier,
    len: u64,
    value: []u8,
};

pub fn main(init: std.process.Init) !void {
    const src = try std.Io.net.IpAddress.parse("127.0.0.1", 2345);
    const socket = try src.bind(init.io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(init.io);

    const destination = try std.Io.net.IpAddress.parse("127.0.0.1", 161);
    var file = try std.Io.Dir.cwd().openFile(init.io, "packet", .{ .mode = .read_only });
    var reader = file.reader(init.io, &.{});

    const packet = try reader.interface.allocRemaining(init.gpa, .unlimited);
    defer init.gpa.free(packet);

    var parser = try Parser.init(init.gpa, packet);
    defer parser.deinit();

    try socket.send(init.io, &destination, packet);
    std.debug.print("sent: {x}\n", .{packet});

    try parser.parse();
    var tlv_list = parser.getTLVList();

    for (tlv_list.items) |tlv| {
        std.debug.print("{any}\n", .{tlv});
    }

    var buffer: [4096]u8 = undefined;
    const message = try socket.receive(init.io, &buffer);
    std.debug.print("\n\nreceived: {x}\n", .{message.data});

    var resp_parser = try Parser.init(init.gpa, message.data);
    defer resp_parser.deinit();
    try resp_parser.parse();

    tlv_list = resp_parser.getTLVList();

    for (tlv_list.items) |tlv| {
        std.debug.print("{any}\n", .{tlv});
        if (tlv.tag.tag == .octetstring) std.debug.print("{s}\n", .{tlv.value});
    }
}
