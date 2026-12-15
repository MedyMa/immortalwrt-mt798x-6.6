// SPDX-License-Identifier: GPL-2.0-only
#define UNIT_TEST
#include "../files/lldp-rx.c"
#include <assert.h>
#include <string.h>
int main(void)
{
    uint8_t test[1600]={2,7,4,0,1,2,3,4,5,4,2,7,1,6,2,0,120,10,2,1,1,0,0};
    for(size_t n=0;n<23;n++) assert(!valid_lldp(test,n));
    assert(valid_lldp(test,23) && valid_lldp(test,sizeof(test)));
    test[16]=0;
    assert(valid_lldp(test,23));
    uint8_t bad[1600];
    unsigned offsets[]={0,1,2,9,10,11,13,14,17,18,21,22};
    unsigned values[]={4,255,8,2,1,0,4,1,6,255,4,8};
    for(unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++){
        memcpy(bad,test,sizeof(test));bad[offsets[i]]=values[i];assert(!valid_lldp(bad,23));
    }
    for (unsigned i=0;i<100000;i++) {
        unsigned n=rand()%sizeof(test);
        if(n) { memcpy(bad,test, n); bad[rand()%n]=rand(); }
        volatile int ok=valid_lldp(bad,n);
        (void)ok;
    }
    puts("PASS LLDP TLV boundaries, invalid fields, shutdown, padding, 100000 mutations");
}
