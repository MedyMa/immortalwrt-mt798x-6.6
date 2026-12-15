// SPDX-License-Identifier: BSD-3-Clause
// Model adapter for four private, same-clock, 52-slot SRAM rings.
// The sink accepts one 128-bit write per cycle. Completion is registered
// after the final data write. This is NOT a system bus or MMIO master.
module rx_writer (
    input wire clk, rst,
    input wire valid, first, last, copy_flag,
    input wire [3:0] orig_src, orig_dst, target,
    input wire [10:0] length,
    input wire [127:0] payload,
    input wire [4:0] count,
    output wire ready,
    input wire [23:0] consumer, // last retired slot per ring
    input wire [3:0] online,   // only affects admission of a new packet
    input wire writable,
    output wire write_en,
    output wire [1:0] ring,
    output wire [5:0] slot,
    output wire [6:0] offset,
    output wire [127:0] wdata,
    output reg publish,
    output reg [1:0] done_ring,
    output reg [5:0] done_slot,
    output reg [31:0] desc1, desc2, desc4
);
    reg [5:0] producer [0:3];
    reg [1:0] cursor, owner;
    reg active;
    reg [6:0] index;
    wire [3:0] free_ring;
    genvar i;
    generate for (i=0;i<4;i=i+1) begin: ports
        wire [5:0] crx = consumer[6*i+:6];
        assign free_ring[i] = online[i] && crx < 52 && producer[i] != crx;
    end endgenerate
    wire [1:0] next1 = cursor + 2'd1, next2 = cursor + 2'd2;
    wire [1:0] chosen = free_ring[cursor] ? cursor :
                        free_ring[next1] ? next1 :
                        free_ring[next2] ? next2 : cursor + 2'd3;
    assign ring = active ? owner : chosen;
    assign slot = producer[ring];
    assign offset = index;
    assign wdata = payload;
    // The tap guarantees complete non-interleaved frames. Never use a
    // reserved or invalid slot. Only the producer can advance its index.
    wire allowed = copy_flag && target == 10 && first == !active &&
                   length >= 16 && length <= 1600 && count > 0 && count <= 16 &&
                   (last ? ({index,4'b0} + count == length) :
                           (count == 16 && {index,4'b0} + 16 < length));
    assign ready = !rst && writable && (active || (|free_ring)) && (!valid || allowed);
    assign write_en = valid && ready;
    integer k;
    always @(posedge clk) begin
        publish <= 0;
        if (rst) begin
            for (k=0;k<4;k=k+1)
                producer[k] <= 0;
            cursor <= 0;
            active <= 0;
            owner <= 0;
            index <= 0;
        end else if (write_en) begin
            active <= !last;
            owner <= ring;
            index <= last ? 0 : index + 1'b1;
            if (last) begin
                publish <= 1;
                done_ring <= ring;
                done_slot <= slot;
                producer[ring] <= slot == 51 ? 0 : slot + 1'b1;
                cursor <= ring + 1'b1;
                desc1 <= {2'b11,11'b0,length,8'b0};
                desc2 <= {20'b0,orig_dst,8'b0};
                desc4 <= {12'b0,orig_src,16'b0};
            end
        end
    end
endmodule
