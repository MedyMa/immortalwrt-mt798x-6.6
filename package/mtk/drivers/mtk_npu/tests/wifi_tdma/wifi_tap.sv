// SPDX-License-Identifier: BSD-3-Clause
// Standalone RTL reference. This bus is a design contract, not an MT7988 pinout.
// Observe only accepted beats. No signal goes back to the original path.
// Reserve a whole packet at SOP and expose it only after a validated EOP.
module wifi_tap (
    input wire clk, rst, enable,
    input wire accepted, sop, eop, is_copy,
    input wire [3:0] src, dst,
    input wire [127:0] data,
    input wire [4:0] nbytes,
    input wire ready,
    output wire valid, first, last,
    output wire [127:0] payload,
    output wire [4:0] count,
    output wire [3:0] orig_src, orig_dst, target,
    output wire copy_flag,
    output wire [10:0] length,
    output reg [63:0] selected, committed, sent, missed_full, malformed
);
    // A long frame can hold up 100 single-beat frames even with a
    // line-rate consumer. Pack variable lengths into a shared word FIFO.
    // Reserve room for the maximum packet before accepting any of its data.
    reg [127:0] mem [0:1023];
    reg [18:0] meta [0:127];
    reg [7:0] wr, rd;
    reg [10:0] base, fetch;
    reg [6:0] beat, pos;
    reg capturing;
    reg [7:0] route;
    wire [6:0] head = rd[6:0], tail = wr[6:0];
    wire [10:0] used = base - fetch;
    wire full = (tail == head && wr[7] != rd[7]) || used > 11'd924;

    function automatic wifi(input [3:0] p);
        wifi = (p == 8 || p == 9 || p == 13);
    endfunction
    wire eligible = enable && !is_copy && (wifi(src) || wifi(dst));
    wire [6:0] index = sop ? 0 : beat;
    wire [10:0] total = {index,4'b0} + {6'b0,nbytes};
    wire [9:0] put = base[9:0] + index;
    wire bad = nbytes == 0 || nbytes > 16 ||
               (!eop && (nbytes != 16 || index == 99)) ||
               (eop && total < 16);
    wire store = accepted && (sop ? (eligible && !full) : capturing);
    // Source metadata sampled at SOP only. Interior bubbles are allowed.
    always @(posedge clk) begin
        if (rst) begin
            wr <= 0;
            base <= 0;
            beat <= 0;
            capturing <= 0;
            route <= 0;
            selected <= 0;
            committed <= 0;
            missed_full <= 0;
            malformed <= 0;
        end else if (accepted) begin
            if (sop) begin
                capturing <= 0;
                route <= {src,dst};
                if (eligible) begin
                    selected <= selected + 1'b1;
                    if (full)
                        missed_full <= missed_full + 1'b1;
                end
            end
            // A new SOP can abandon an incomplete frame and be malformed itself.
            malformed <= malformed + (sop && capturing) + (store && bad);
            if (store) begin
                capturing <= !bad && !eop;
                if (!bad) begin
                    beat <= index + 1'b1;
                    if (eop) begin
                        wr <= wr + 1'b1;
                        base <= base + index + 1'b1;
                        committed <= committed + 1'b1;
                    end
                end
            end
        end
    end

    // Mask unused tail bytes even when the source bus contains another frame.
    wire [6:0] shift = (16 - nbytes) * 8;
    wire [127:0] masked = data & ({128{1'b1}} >> shift);
    always @(posedge clk) begin
        if (!rst && store && !bad) begin
            mem[put] <= masked;
            if (eop)
                meta[tail] <= {sop ? {src,dst} : route, total};
        end
    end

    // Synchronous read, freeze the entire output register under backpressure.
    reg pending;
    reg [127:0] word;
    reg [18:0] info;
    reg [6:0] word_pos;
    assign valid = pending && !rst;
    assign first = word_pos == 0;
    assign {orig_src,orig_dst,length} = info;
    wire [10:0] remaining = length - {word_pos,4'b0};
    assign last = remaining <= 16;
    assign count = last ? remaining[4:0] : 5'd16;
    assign payload = valid ? word : 0;
    assign target = 4'd10;
    assign copy_flag = valid;
    wire issue = (!pending || ready) && (wr != rd);
    wire [10:0] queued_len = meta[head][10:0];
    wire issue_last = (queued_len - {pos,4'b0}) <= 16;
    always @(posedge clk) begin
        if (issue) begin
            word <= mem[fetch[9:0]];
            info <= meta[head];
            word_pos <= pos;
        end
        if (rst) begin
            rd <= 0;
            fetch <= 0;
            pos <= 0;
            pending <= 0;
            sent <= 0;
        end else begin
            if (!pending || ready)
                pending <= issue;
            if (issue) begin
                fetch <= fetch + 1'b1;
                pos <= issue_last ? 0 : pos + 1'b1;
                // The last beat is now held independently in the output register.
                if (issue_last)
                    rd <= rd + 1'b1;
            end
            if (valid && ready && last)
                sent <= sent + 1'b1;
        end
    end
endmodule
