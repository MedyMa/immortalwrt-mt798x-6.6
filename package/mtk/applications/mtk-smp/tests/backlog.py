# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess as sp
import sys
import os
base=Path(sys.argv[1])
smp=base/'package/mtk/applications'/('smp_util' if (base/'package/mtk/applications/smp_util').exists() else 'mtk-smp')
src=base/'target/linux/mediatek/filogic_a73/base-files/etc/hotplug.d/net/90-r4-rx-backlog'
with TemporaryDirectory() as d:
 d=Path(d)
 ctl=d/'ctl'
 config=d/'policy.conf'
 dev=d/'eth2'
 dev.mkdir()
 sh=(d/'hook')
 sh.write_text(src.read_text().replace('/sys/class/net/eth2',str(dev)).replace('/proc/sys/net/core/netdev_max_backlog',str(ctl)).replace('/etc/sysctl.d/',str(d)+'/').replace('/etc/sysctl.conf',str(d)+'/etc.conf'))
 boot=d/'mtk_smp'
 boot.write_text((smp/'files/mtk_smp.init').read_text().replace('/etc/hotplug.d/net/90-r4-rx-backlog',str(sh)))
 def call(value,expect,action='add',interface='eth2',board='bananapi,bpi-r4',policy='',late=False):
  ctl.write_text(str(value)+'\n')
  config.write_text(policy)
  cmd='board_name(){ echo "$B"; }; . "$H";'
  if late:cmd+=' start(){ return 0; }; boot'
  sp.run(['sh','-c',cmd],env=dict(os.environ,B=board,ACTION=action,INTERFACE=interface,H=str(boot if late else sh)),check=True)
  assert ctl.read_text().strip()==str(expect),(value,expect,policy,ctl.read_text())
 for v in (1000,2000,4096,8192,1720):
  for i in ('eth2','wwan0','wwan0_1','rmnet_mhi0','eth0','lo'):
   call(v,4096 if i not in ('eth0','lo') and v in (1000,2000) else v,interface=i)
 for p in ('net.core.netdev_max_backlog=2000',' -net/core/netdev_max_backlog = 1000','/proc/sys/net/core/netdev_max_backlog=8192'):
  call(2000,2000,policy=p)
 call(2000,4096,policy='# net.core.netdev_max_backlog=1000')
 call(2000,2000,action='remove')
 call(2000,2000,board='other')
 call(2000,4096,late=True)
 call(1280,1280,late=True)
 dev.rmdir()
 call(2000,2000,late=True)
 print('PASS 39 queue policy cases, including late boot, explicit sysctl policy and other boards')
 init=d/'lldp'
 init.write_text((smp/'files/lldp.init').read_text().replace('/sys/class/net/eth2',str(dev)).replace('/etc/init.d/lldpd',str(d)+'/lldpd'))
 def run(board,expected):
  p=sp.check_output(['sh','-c','board_name(){ echo "$B"; }; procd_open_instance(){ echo open; }; procd_close_instance(){ :; }; procd_set_param(){ :; }; . "$H"; start_service'],env=dict(os.environ,B=board,H=str(init)))
  assert (p==b'open\n')==expected
 run('bananapi,bpi-r4',False)
 dev.mkdir()
 run('bananapi,bpi-r4',True)
 run('other',False)
 lldpd=d/'lldpd'
 lldpd.write_text('#!/bin/sh\nexit 0\n')
 lldpd.chmod(0o755)
 run('bananapi,bpi-r4',False)
 print('PASS 4 service activation cases')
