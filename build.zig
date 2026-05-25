const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const taget = b.standardTargetOptions(.{});

    const exe = b.addExecutable(.{ .name = "snmpme", .root_module = b.createModule(.{
        .optimize = optimize,
        .target = taget,
        .root_source_file = b.path("src/main.zig"),
    }) });

    b.installArtifact(exe);
}
