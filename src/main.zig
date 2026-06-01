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
        const tlv = self.parseTLV() catch |err| switch (err) {
            error.EndOfStream => return,
            else => |e| return e,
        };
        try self.items.append(self.allocator, tlv);
        try self.parse();
    }

    fn parseTLV(self: *@This()) !TLV {
        const id = try self.parseIdentifier();
        const len = try self.parseLen();
        const value = if (id.constructed or id.class == .context_specific) try self.reader.peek(len) else try self.reader.take(len);

        return .{ .id = id, .len = len, .value = value };
    }

    fn parseLen(self: *@This()) !u64 {
        const maybe_len = try self.reader.takeByte();
        const raw_len: []const u8 = if (maybe_len & 0x80 == 0x80) try self.reader.take(maybe_len & 0x7f) else &[_]u8{maybe_len};

        return toU64(raw_len);
    }

    fn parseIdentifier(self: *@This()) !Identifier {
        const maybe_id = try self.reader.takeByte();
        const class: u2 = @intCast(maybe_id >> 6);
        const constructed: u1 = @intCast((maybe_id & 0x3f) >> 5);

        var tag: u64 = 0;
        if (maybe_id & 0x1f == 0x1f) {
            while (true) {
                const octet = try self.reader.takeByte();
                tag += octet & 0x7f;
                if (octet & 0x80 != 0x80) break;
            }
        } else {
            tag = @intCast(maybe_id & 0x1f);
        }
        return Identifier{
            .class = @enumFromInt(class),
            .constructed = if (constructed == 1) true else false,
            .tag = @enumFromInt(tag),
        };
    }

    fn getTLVList(self: *@This()) std.ArrayList(TLV) {
        return self.items;
    }
};

fn toU64(bytes: []const u8) u64 {
    var len: u64 = 0;
    for (bytes, 0..) |byte, i| {
        len |= @as(u64, byte) << @intCast((bytes.len - i - 1) * 8);
    }

    return len;
}

const Identifier = struct {
    class: Class,
    constructed: bool,
    tag: Tag,

    const Tag = enum(u64) {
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
        time_of_day,
        date_time,
        duration,
        inter_oid,
        relative_inter_oid,
        _,
    };

    const Class = enum(u2) {
        universal,
        application,
        context_specific,
        private,
    };
};

const TLV = struct {
    id: Identifier,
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

    try parser.parse();
    var tlv_list = parser.getTLVList();

    std.debug.print("sent:\n", .{});
    for (tlv_list.items) |tlv| {
        if (!tlv.id.constructed) std.debug.print("{any}\n", .{tlv});
    }

    var buffer: [4096]u8 = undefined;
    const message = try socket.receive(init.io, &buffer);

    var resp_parser = try Parser.init(init.gpa, message.data);
    defer resp_parser.deinit();
    try resp_parser.parse();

    tlv_list = resp_parser.getTLVList();

    std.debug.print("\nreceived:\n", .{});
    for (tlv_list.items) |tlv| {
        if (!tlv.id.constructed) std.debug.print("{any}\n", .{tlv});
        if (tlv.id.tag == .octetstring) std.debug.print("{s}\n", .{tlv.value});
    }
}
