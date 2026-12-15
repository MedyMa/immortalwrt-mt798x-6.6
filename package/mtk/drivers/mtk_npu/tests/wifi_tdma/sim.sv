// SPDX-License-Identifier: BSD-3-Clause
// Record only accepted output beats. Never use live packet contents here.
module sim;
    reg clk = 0, rst, enable, accepted, sop, eop, is_copy, writable;
    reg [3:0] src,dst;
    reg [127:0] data;
    reg [4:0] nbytes;
    wire [63:0] selected,committed,sent,missed_full,malformed;
    wire write_en,publish;
    wire [1:0] ring,done_ring;
    wire [5:0] slot,done_slot;
    wire [6:0] offset;
    wire [127:0] wdata;
    wire [31:0] desc1,desc2,desc4;
    reg [3:0] online;
    reg [23:0] consumer;
    reg retire;
    wifi_tdma dut(.*);
    wire valid = dut.valid, ready = dut.ready;
    wire first = dut.first, last = dut.last, copy_flag = dut.copy_flag;
    wire [3:0] orig_src = dut.orig_src, orig_dst = dut.orig_dst, target = dut.target;
    wire [10:0] length = dut.length;
    wire [127:0] payload = dut.payload;
    wire [4:0] count = dut.count;
    integer fd, log_fd, n, cycle = 0;
    reg stalled = 0;
    reg [158:0] held;
    wire [158:0] bus = {first,last,orig_src,orig_dst,length,payload,count,target,copy_flag};
    initial begin
        fd = $fopen("input.txt","r");
        log_fd = $fopen("output.txt","w");
        if (!fd || !log_fd) $fatal(1,"open");
        while (!$feof(fd)) begin
            n = $fscanf(fd,"%d %d %d %d %d %d %d %d %d %d %d %d %h\n",
                        rst,enable,accepted,sop,eop,is_copy,src,dst,nbytes,writable,online,retire,data);
            if (n != 13) $fatal(1,"short input");
            #1;
            if (rst) begin
                if (valid !== 0) $fatal(1,"reset");
                stalled = 0;
                consumer <= {4{6'd51}};
            end else begin
                if (stalled && (!valid || held !== bus)) $fatal(1,"changed while stalled");
                if (valid && (^bus === 1'bx || target != 10 || !copy_flag)) $fatal(1,"route");
                stalled = valid && !ready;
                held = bus;
                if (publish) begin
                    $fdisplay(log_fd,"done %0d %0d %0d %08h %08h %08h",cycle,done_ring,done_slot,desc1,desc2,desc4);
                    if (retire) consumer[6*done_ring+:6] <= done_slot;
                end
                if (write_en)
                    $fdisplay(log_fd,"beat %0d %0d %0d %0d %0d %0d %0d %0d %0d %0d %032h",
                              cycle,ring,slot,offset,first,last,orig_src,orig_dst,length,count,wdata);
            end
            #1 clk = 1;
            #1 clk = 0;
            cycle = cycle+1;
        end
        $fdisplay(log_fd,"counts %0d %0d %0d %0d %0d",
                  selected,committed,sent,missed_full,malformed);
        $fclose(log_fd);
        $fclose(fd);
        $finish;
    end
endmodule
