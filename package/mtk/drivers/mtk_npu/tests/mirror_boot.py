#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise actual default-core and probe retry logic with a simulated mailbox."""
from pathlib import Path
import os
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / 'src'


def function(path, signature):
    text = (src / path).read_text()
    i = text.index(signature + '\n{')
    return text[i:text.index('\n}', i) + 2] + '\n'


code = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define WRITE_ONCE(x,v) ((x)=(v))
#define NPU_ERR(...)
#define NPU_WARN(...)
#define MCU_STATE_TYPE_INIT 0
#define MCU_CMD_TYPE_NULL 0
#define NPU_MGMT_IMG 0
#define NPU_OFFLOAD_IMG 1
struct platform_device {int dev;};
static int mcu_states[2];
static struct {
    bool stopping, mcu_bring_up_done, state_trans_fail, in_reset, in_recover;
    bool netsys_fe_ser, shuting_down, mem_verified, mirror_attempted, powered;
    int pending_act, ctrl_done, ctrl_done_cmd, ctrl_msg, mcu_ctrl_thread;
    int *cur_state;
} mcu;
static bool mirror_capable,rx_capable,rx_observer,mirror_fw,of_root;
static int match, attempt, selected, scenario, runtime, box, thread, net, clean;
#define of_property_match_string(n,p,s) (match)
static int mtk_npu_fw_bring_up_core(int id,bool *mirror,bool *used) {
    if(id==NPU_MGMT_IMG && scenario==1) *mirror=false;
    if(id==NPU_OFFLOAD_IMG && *mirror) {
        assert(attempt==1);
        selected++; *used=true;
    }
    return 0;
}
#define has_mirror_contract() (scenario!=2)
""" + function('firmware.c','int mtk_npu_fw_bring_up_default_cores(bool *mirror_attempted)') + r"""
#define pm_runtime_enable(d) assert(!runtime++)
#define pm_runtime_disable(d) assert(!--runtime)
#define mtk_npu_mcu_register_mbox() (scenario==8 ? -EIO : box++)
#define mtk_npu_mcu_unregister_mbox() assert(!--box)
#define kthread_run(...) (scenario==9 ? -ENOMEM : ++thread)
#define IS_ERR(t) ((t)<0)
#define PTR_ERR(t) (t)
#define kthread_stop(t) assert(mcu.stopping && !--thread)
#define del_timer_sync(t) assert(!thread)
#define mtk_npu_mcu_stop_recovery() (mcu.stopping=true)
#define mtk_pce_disable() assert(mcu.powered)
#define mtk_npu_net_dev_disable() (--net)
#define mcu_power_off() (mcu.powered=false)
#define mtk_npu_fw_clean_up() do { assert(!mcu.powered);clean++; } while (0)
static int mtk_npu_mcu_cold_boot(void) {
    assert(!mcu.stopping && !mcu.powered && thread==1 && box==1);
    assert(++attempt<=2);
    mcu.powered=true;
    mcu.cur_state=&mcu_states[scenario==6];
    int rc=mtk_npu_fw_bring_up_default_cores(&mcu.mirror_attempted);
    if(rc) return -EINVAL; /* state_trans_fail in mtk_npu_mcu_wait_done */
    if(scenario==7) {mcu.mcu_bring_up_done=true; net++; return -ETIME;}
    if(scenario==10 || (attempt==1 && (scenario==3 || scenario==6))) return -ETIME;
    if(attempt==1 && scenario==4) return -EINVAL;
    if(scenario==5) return -EINTR;
    mcu.mcu_bring_up_done=true;return 0;
}
""" + function('mcu.c','static void mtk_npu_mcu_reset_state(void)') + function(
    'mcu.c','int mtk_npu_mcu_bring_up(struct platform_device *pdev)') + r"""
int main(void) {
    struct platform_device p={0};int n=0;
    for(int board=0;board<4;board++)
    for(int enable=0;enable<2;enable++)
    for(int rx=0;rx<2;rx++)
    for(scenario=0;scenario<=10;scenario++) {
        of_root=board!=3;match=board==2 ? -1 : board;
        mirror_fw=enable;rx_observer=rx;
        mtk_npu_mcu_reset_state();
        attempt=selected=runtime=box=thread=clean=net=0;
        int rc=mtk_npu_mcu_bring_up(&p);
        bool boot=scenario!=8 && scenario!=9;
        bool ext=boot && !board && enable && scenario!=1;
        bool retry=ext && (scenario==2 || scenario==3 || scenario==4 || scenario==10);
        bool ok=scenario<=2 || (retry && scenario!=10);
        assert((!rc)==ok && attempt==boot+retry && selected==ext && !net);
        assert(runtime==ok && box==ok && thread==ok && clean==attempt-ok);
        if(boot) assert(!mirror_fw);
        if(ok) assert(mirror_capable==(ext && !retry) && rx_capable==(rx && mirror_capable));
        n++;
    }
    printf("PASS %d NPU probe cases: R4 vs fallback compatible, v6/v7, single stock retry, late INIT and teardown\n",n);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / 'mirror'
    subprocess.run([os.getenv('HOSTCC', 'cc'), '-std=gnu11', '-x', 'c', '-O2',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-no-pie', '-', '-o', out], input=code, text=True, check=True)
    subprocess.run([out], check=True)
