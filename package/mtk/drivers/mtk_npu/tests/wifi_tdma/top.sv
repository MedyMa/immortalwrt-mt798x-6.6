// SPDX-License-Identifier: BSD-3-Clause
// Standalone same-clock reference, not a physical MT7988 interface.
module wifi_tdma (
    input wire clk, rst, enable, accepted, sop, eop, is_copy,
    input wire [3:0] src, dst,
    input wire [127:0] data,
    input wire [4:0] nbytes,
    input wire [23:0] consumer,
    input wire [3:0] online,
    input wire writable,
    output wire [63:0] selected, committed, sent, missed_full, malformed,
    output wire write_en, publish,
    output wire [1:0] ring, done_ring,
    output wire [5:0] slot, done_slot,
    output wire [6:0] offset,
    output wire [127:0] wdata,
    output wire [31:0] desc1, desc2, desc4
);
    wire ready, valid, first, last, copy_flag;
    wire [3:0] orig_src, orig_dst, target;
    wire [10:0] length;
    wire [127:0] payload;
    wire [4:0] count;
    wifi_tap tap(.*);
    rx_writer sink(.*);
endmodule
