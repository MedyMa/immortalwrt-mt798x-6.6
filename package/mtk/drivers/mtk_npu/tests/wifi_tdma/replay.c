// SPDX-License-Identifier: BSD-3-Clause
// Standalone Xtensa simulator. The synthetic descriptor SRAM is private.
typedef unsigned int u32;
extern int rx(volatile unsigned short *, u32);
#define REG(a) (*(volatile u32 *)(a))
#define CHECK(ok) do { if (!(ok)) return __LINE__; } while (0)
int test(void)
{
    volatile u32 *ctl = (volatile u32 *)0x4e10f000;
    volatile unsigned short *task = (volatile unsigned short *)0x40002000;
    volatile u32 *image = (volatile u32 *)0x40100000;
    task[8] = 1;
    ctl[0] = 7988;
    REG(0x15106204) = 4;
    for (u32 j = 0; j < 4; ++j) {
        volatile u32 *r = (volatile u32 *)(0x15106100 + 16*j);
        volatile u32 *s = ctl + 32*(j+1);
        volatile u32 *scratch = ctl + 32*(j+5);
        task[86] = j;
        r[0] = 0x09818000 + j*0x3250;
        r[1] = 52;
        r[2] = 51;
        r[3] = 51;
        // descriptor words 1, 2 and 4 followed by 1600 bytes per slot
        for (u32 k = 0; k < 51; ++k) {
            volatile u32 *d = (volatile u32 *)(r[0] + k*32);
            volatile u32 *buf = (volatile u32 *)(0x09700200 + j*0x40000 + k*2048);
            d[0] = (u32)buf;
            d[2] = image[1];
            d[4] = image[2];
            for (u32 i = 0; i < 400; ++i)
                buf[i] = image[i+3];
            d[1] = image[0];
            image += 403;
        }
        // Allow the existing observer to yield on its cycle budget.
        for (u32 i = 0; i < 51 && s[1] < 51; ++i)
            CHECK(rx(task, 23) == 7);
        CHECK(s[1] == 51 && !s[9] && s[4] == 51);
        CHECK(rx(task, 23) == 7 && s[1] == 51 && r[2] == 51 && r[3] == 51);
        for (u32 i = 0; i < 32; ++i) {
            CHECK(!scratch[i]);
            REG(0x4000a000 + j*128 + i*4) = s[i];
        }
    }
    return 0;
}
