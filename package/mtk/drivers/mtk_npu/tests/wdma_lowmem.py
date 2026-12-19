#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the lab-only low-memory preference with a synthetic allocator."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

tree = next(p / 'target/linux/mediatek' for p in Path(__file__).resolve().parents
            if (p / 'target/linux/mediatek').is_dir())
header, = tree.glob('files-*/include/linux/mtk_wdma_shadow_mem.h')
stubs = r"""
#include <assert.h>
#include <stdio.h>
#include <stddef.h>
typedef unsigned int gfp_t;
#define GFP_ATOMIC 1u
#define GFP_NOWAIT 2u
#define GFP_DMA32 4u
#define __GFP_NOMEMALLOC 8u
#define __GFP_NOWARN 16u
#define __GFP_ZERO 32u
#define __GFP_COMP 64u
struct page_frag_cache { int spare; };
static struct page_frag_cache pool;
static unsigned int fail_calls, calls, flags[2], low, high;
static void *allocate(gfp_t mask)
{
    assert(calls<2);
    flags[calls++] = mask;
    if (calls<=fail_calls) return NULL;
    return mask & GFP_DMA32 ? &low : &high;
}
static void *page_frag_alloc(struct page_frag_cache *cache, unsigned len, gfp_t mask)
{
    assert(cache==&pool && len==1920);
    return allocate(mask);
}
static unsigned long __get_free_pages(gfp_t mask, unsigned order)
{
    assert(order==4);
    return (unsigned long)allocate(mask);
}
"""
check = r"""
int main(void)
{
    const gfp_t prefer = GFP_NOWAIT | GFP_DMA32 | __GFP_NOMEMALLOC | __GFP_NOWARN;
    const gfp_t header = __GFP_ZERO | __GFP_COMP;
    for (fail_calls=0; fail_calls<=2; ++fail_calls) {
        calls=0;
        void *want = fail_calls ? (fail_calls==1 ? &high : NULL) : &low;
        assert(mtk_shadow_frag(&pool,1920,GFP_ATOMIC)==want);
        assert(flags[0]==prefer && calls==(fail_calls ? 2u : 1u));
        if (fail_calls) assert(flags[1]==GFP_ATOMIC);
        calls=0;
        assert(mtk_shadow_hif_pages()==want);
        assert(flags[0]==(prefer | header) && calls==(fail_calls ? 2u : 1u));
        if (fail_calls) assert(flags[1]==(GFP_ATOMIC | header));
        calls=0;
        assert(mtk_shadow_frag(&pool,1920,GFP_ATOMIC | GFP_DMA32)==(fail_calls ? NULL : &low));
        assert(calls==1 && flags[0]==(GFP_ATOMIC | GFP_DMA32));
    }
    puts("PASS DMA32 first choice, fallback, original low-only caller, both exhausted");
    return 0;
}
"""
if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='wdma-low-') as d:
        test = Path(d) / 'low'
        subprocess.run([os.getenv('HOSTCC', 'cc'), '-std=gnu11', '-O1', '-g', '-no-pie',
                        '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                        '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', str(test)],
                       text=True, input=stubs + re.sub(r'^#include .*$', '', header.read_text(),
                                                      flags=re.M) + check, check=True)
        subprocess.run([str(test)], check=True)
