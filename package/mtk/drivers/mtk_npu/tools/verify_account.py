#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline ACC6 record verifier. Capture only on an isolated recoverable standard R4."""
import argparse
from contextlib import ExitStack, contextmanager
import stat
import fcntl
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

COMMAND = 0xc8445274
TRACE_COMMAND = 0xc87c5280
RECEIPT = struct.Struct("<10I2Q")
MAGIC = 0x52344d31
CORES = ('Core0', 'Core1', 'Core2', 'Core3', 'CoreM')
BASE = '/proc/npu/'
USAGE = '/usr/bin/mtk-npu-usage'
KERNEL_RELEASE = '6.6.165'
MODULE = f'/lib/modules/{KERNEL_RELEASE}/npu.ko'
FILES = {
    MODULE: '813ad9b38273d0ba821a8b874556ff57e3e4f665700ad5eb61b88e1ae35dd6aa',
    USAGE: 'af01926902807230b502580d1a8989889cf0f0029db0b1e2ec4f9e5c80f23ec2',
    '/lib/firmware/mediatek/tops-mgmt.img': '06e851c7f7c8fb42b797cfbaeca7a60ebbe94b23df6010c6d0efa2b5bf43fee0',
    '/lib/firmware/mediatek/tops-offload-rx.img': '7a9bb87a0878505451ad8e23b441b217677a0524d095b6610ebe89320a7664c8',
    '/lib/firmware/mediatek/tops-offload-mirror.img': '645ce39c15b84f74d78d39dba43618631e0bb461f9d0b6c5de4e7ea94b6e78a5',
    '/lib/firmware/mediatek/tops-offload.img': '029354b8e39d655e4d272efc965d423912d6e5f8c6a4dce13b6eaba6cd60f955',
}
# f195e6c changed both ReBB images and the host multicast ABI. Never
# combine the new blobs with the historical npu.ko hash above.
REBB_F195E6C = {
    '/lib/firmware/mediatek/tops-mgmt.img': 'a328f61c31d6a4f6f30bf416b78be29159bceeba7883875d6714d3be9924d5de',
    '/lib/firmware/mediatek/tops-offload-rx.img': '01ec10d7ac086403eb97c55a60798ee037121797c8c2d095bd96c32b0c3d71a7',
    '/lib/firmware/mediatek/tops-offload-mirror.img': 'd83e9b5c44860bb11d80658b7835976f2aa514ef2472191a8687904f0a3bee8a',
    '/lib/firmware/mediatek/tops-offload.img': 'afab55917f3b9c3e55fbe8deb9696442218f182157e76e3789a726f9d11372e2',
}


# Same vendor pair, new native RX observer. Select from the module,
# never from the supplied .img file. Refuse mixed or ambiguous pins.
REBB_RX7 = dict(REBB_F195E6C)
REBB_RX7['/lib/firmware/mediatek/tops-offload-rx.img'] = '507e945e05927522c844d3966ae2f90f2f493033654dc08039f64a96ef9f3f25'


def rebb_pins(blob):
    matches = [pins for pins in (REBB_F195E6C, REBB_RX7)
               if all(v.encode('ascii') + b'\0' in blob for v in pins.values())]
    check(len(matches) == 1, 'missing or ambiguous firmware generation')
    return dict(matches[0])


def check(value, msg):
    if not value:
        raise ValueError(msg)


def unique(pairs):
    check(len(dict(pairs)) == len(pairs), 'duplicate key')
    return dict(pairs)


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def integer(v, maximum=2**64-1):
    check(type(v) is int and 0 <= v <= maximum, 'bad integer')
    return v


def decimal(v):
    check(type(v) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}', v), 'bad decimal')
    return integer(int(v))


def vector(challenge):
    # Documentation addresses only. The marker reaches all 128 challenge
    # bits through the four 48-bit counters. Never submit live packet data.
    check(type(challenge) is str and re.fullmatch('[0-9a-f]{32}',challenge) and
          int(challenge,16), 'need a fresh nonzero 128-bit challenge')
    numbers = struct.unpack('<4I',bytes.fromhex(challenge))
    buf = bytearray(2116)
    struct.pack_into('<I',buf,0,4)
    for i,(family,proto,port) in enumerate(((4,6,443),(6,17,53),(4,0,443))):
        struct.pack_into('!BBBBHH16x',buf,4+24*i,family,0,proto,0,port,port)
    totals, ids = [0]*43, bytearray(32)
    for i,(family,proto,port,rule) in enumerate(((4,6,443,1),(6,17,53,2),
                                                (4,17,443,3),(6,6,80,0))):
        size = (1<<32) + numbers[i]
        src, dst = (('c0000201','c6336402') if family==4 else
                    ('20010db8000000000000000000000001','20010db8000000000000000000000002'))
        struct.pack_into('!BBHH16s16sBB',buf,196+48*i,family,proto,4000+i,port,
                         bytes.fromhex(src),bytes.fromhex(dst),i,i%2)
        struct.pack_into('<Q',buf,236+48*i,size)
        totals[i] = size
        totals[32+(proto==17)] += size
        totals[34+rule] += size
        ids[i] = rule
    best = max(range(32),key=totals.__getitem__)
    return buf, struct.pack('<43QI32s4x',*totals,best,ids)


def state(row):
    check(integer(row['schema'])==1 and row['firmware_ready'] is True and row['mcu_alive'] is True
          and row['host_counter_unit']=='events' and row['packet_offload_verified'] is False
          and row['traffic_byte_source']=='PPE_MIB_to_conntrack', 'MCU state')
    return integer(row['registered_tunnel_types'],2**32-1)


def load(row):
    check(integer(row['schema'])==1 and row['available'] is True and row['coverage']=='complete'
          and row['unit']=='mean_core_busy_percent' and integer(row['core_count'])==5 and
          set(row['cores'])==set(CORES), 'missing TRM measurements')
    values=[integer(row['cores'][n],100000) for n in CORES]
    check(integer(row['percent_milli'])==(max(1,sum(values)//5) if sum(values) else 0),
          'inconsistent TRM')
    # A one-shot capture requires recovery headroom on all five cores.
    check(max(values)<90000, 'insufficient headroom')
    return max(values)


def cycles(line):
    check(type(line) is str and len(line)<=256, 'bad load line')
    fields=line.split()
    parts=unique([item.split('=') for item in fields])
    check(set(parts)=={'clock_hz','cycles','busy_ns','window_ns','core0_milli'}, 'load layout')
    hz,total,busy,window,peak=[decimal(parts[k]) for k in
                               ('clock_hz','cycles','busy_ns','window_ns','core0_milli')]
    check(1000<=hz<2**32 and 0<window<=6_000_000_000 and busy==total*10**9//hz and
          peak==(min(100000,max(1,busy*100000//window)) if total else 0), 'cycle consistency')
    return hz,total


def mailbox(row, *, diagnostic=False):
    check(integer(row['schema'])==1 and row['source']=='host_mailbox_transport' and
          row['heartbeat_available'] is False and type(row['cores']) is list and
          len(row['cores'])==5,'mailbox schema')
    stamp=decimal(row['sampled_ms'])
    for i,c in enumerate(row['cores']):
        check(integer(c['core'])==i and type(c['last_error']) is int and
              (c['last_error']==0 or (diagnostic and -4095<=c['last_error']<0)),
              'core or transport error')
        a,s,k,e,t,sent,ack,expired=[decimal(c[n]) for n in
            ('attempts','submitted','acknowledged','errors','timeouts','last_send_ms',
             'last_ack_ms','last_timeout_ms')]
        check(a==s+e and k<=s and t<=e and max(sent,ack,expired)<=stamp, 'counter inconsistency')
        integer(c['last_command'],31)
    return stamp


def phase(left,right,account):
    begin,end=mailbox(left),mailbox(right)
    check(0<=end-begin<=500, 'phase duration')
    counts=[]
    for i,(a,b) in enumerate(zip(left['cores'],right['cores'])):
        if account and i!=0:
            check(a==b, 'concurrent mailbox activity')
            continue
        changes=[decimal(b[k])-decimal(a[k]) for k in ('attempts','submitted','acknowledged')]
        check(changes[0] in ((1,2) if account else (1,)) and len(set(changes))==1 and
              all(a[k]==b[k] for k in ('errors','timeouts','last_timeout_ms')), 'transport delta')
        check(begin<=decimal(b['last_send_ms'])<=decimal(b['last_ack_ms'])<=end and
              integer(b['last_command'])==(1 if account else 3) and
              integer(b['last_argument'])==(MAGIC if account else 1), 'command or time')
        counts.append(changes[0])
    return counts


def exchange_window(e):
    # mbox_health_record uses CLOCK_MONOTONIC, rounded down to ms.
    # A matching NET counter in the wider sampling interval is insufficient.
    issued,done=integer(e['issue_ns']),integer(e['return_ns'])
    count=phase(e['ready'],e['returned'],True)[0]
    core=e['returned']['cores'][0]
    check(issued<done and done-integer(e['begin_ns'])<500_000_000 and
          issued//10**6<=decimal(core['last_send_ms'])<=decimal(core['last_ack_ms'])<=done//10**6,
          'NET exchange outside ioctl window')
    return count


def check_prefix(e, *, concurrent_baseline=False):
    state(e['before'])
    peak=load(e['load_before'])
    phase(e['start'],e['ready'],False)
    hz,base=cycles(e['idle'])
    check(concurrent_baseline or not base, 'prior rolling cycles')
    return peak,hz


def check_receipt(e, buf, expected, acks, hz, total):
    """Cross-check the four mailbox words against this exact ACC6 transaction."""
    text = e['receipt_hex']
    check(type(text) is str and re.fullmatch('[0-9a-f]{112}', text), 'receipt encoding')
    ver, gen, net, freq, seq, count, a, b, c, tag, sent, done = RECEIPT.unpack(bytes.fromhex(text))
    check(ver == 1 and gen and net == acks and freq == hz and seq == c and
          tag == 0x36434341 and 1 <= count <= 32 and count == struct.unpack_from('<I',buf)[0],
          'receipt identity')
    core = e['returned']['cores'][0]
    check(integer(e['issue_ns']) <= sent < done <= integer(e['return_ns']) and
          sent//10**6 <= decimal(core['last_send_ms']) <= decimal(core['last_ack_ms']) <= done//10**6,
          'receipt transport time')
    elapsed = a ^ (MAGIC ^ 0xffffffff)
    check(0 < elapsed <= 3*(hz//1000) and elapsed == total, 'receipt cycles or concurrent work')
    # Firmware covers all eight rules, active records only, and all result bytes.
    digest = 2166136261 ^ seq ^ count ^ tag
    for value in buf[4:196 + 48*count] + expected:
        digest = ((digest ^ value) * 16777619) & 0xffffffff
    check(b == ((((digest ^ elapsed) * 16777619) & 0xffffffff) ^ tag), 'receipt mismatch')
    return dict(driver_generation=gen, sequence=seq, mailbox_ns=done-sent, call_cycles=elapsed)


def verify(e, challenge, *, traced=False, observation=None):
    # The ordinary, independently challenged vector keeps the idle baseline
    # and fixed four rows. An ASM observation is reconstructed from the
    # separate endpoint report by the caller, never from this receipt.
    if observation is None:
        buf,expected=vector(challenge)
        schema,command= (2,TRACE_COMMAND) if traced else (1,COMMAND)
    else:
        check(traced and challenge==observation.challenge,'wrong ASM challenge')
        buf,expected=observation.vector()
        schema,command=3,observation.command
    check(integer(e['schema'])==schema and ('receipt_hex' in e)==traced and
          e['kind'] in ('isolated-r4','host-model') and
          e['challenge']==challenge and e['files']==FILES and integer(e['ioctl'])==command and
          integer(e['rc'])==0 and 'failure' not in e,'record identity')
    profile=validate_boot(e) if e['kind']=='isolated-r4' else None
    peak,hz=check_prefix(e,concurrent_baseline=observation is not None)
    check(e['request_sha256']==hashlib.sha256(buf[:1732]).hexdigest() and
          e['result_hex']==expected.hex(),'inconsistent ACC6 output')
    acks=exchange_window(e)
    phase(e['returned'],e['end'],False)
    check(state(e['before'])==state(e['after']),'tunnel registry changed')
    peak=max(peak,load(e['load_after']))
    new_hz,n=cycles(e['measured'])
    # A live DPDK observer can have prior CX0 work in the rolling window.
    # Accept only the exact new cycles covered by this transaction's ACK.
    # Rotation or overlapping exchanges may discard a run, never add credit.
    if observation is not None:
        n-=cycles(e['idle'])[1]
        observation.check_age(e)
    check(hz==new_hz and 0<n<=3*(hz//1000), 'missing or inconsistent measured cycles')
    first,issued,done,last=[integer(e[k]) for k in ('begin_ns','issue_ns','return_ns','finish_ns')]
    check(first<=issued<done<=last and last-first<500_000_000 and
          first//10**6<=mailbox(e['start'])<=mailbox(e['ready'])<=issued//10**6 and
          done//10**6<=mailbox(e['returned'])<=mailbox(e['end'])<=last//10**6,
          'late or incoherent trace')
    receipt = check_receipt(e,buf,expected,acks,hz,n) if traced else {}
    return dict(scope=e['kind'],file_profile=profile,challenge=challenge,semantic_match=True,
                submitted_rows=struct.unpack_from('<I',buf)[0],transport_acks=acks,trm_acks=10,peak_milli=peak,
                observed_cycles=n,ioctl_ns=done-issued,receipt_origin_authenticated=False,
                active_image_verified=False,per_call_cycles_verified=traced,**receipt,
                hardware_fork_verified=False,production_traffic_measured=False)


def read_node(name,limit=4096):
    with open(name,'rb') as stream:
        data=stream.read(limit+1)
    check(0<len(data)<=limit, 'missing or oversized node')
    return data


# 24.10.6 reference images 32687f5 and c617bf0, not a claim about the image currently executing.
RELEASES = {
    'ef04ecca5547407d96251717b8d0a561899654061d4ed6fddf7d75f048a2939d': 'r33893-32687f5',
    '59e458bbf8b8d9ffdcfe3cab5e564185e52ba24de41355341d89ed8891c09bac': 'r33896-c617bf0',
}
AUTOLOAD = 'fb68fb33b08927f54fff4b1ca7943970d6f00cdfda57d675421476384792f54f'
VETO = ('/etc/config/.traffic-cx0.fault', '/etc/traffic/cx0.fault', '/tmp/traffic-cx0/cx0.fault', '/tmp/traffic/cx0.fault',
        '/tmp/traffic-cx0/cx0.cooling', '/tmp/traffic/cx0.cooling')


STORAGE_LOCK = '/tmp/.mtk-nvme-lock'
GUARDS = ('/tmp/traffic-cx0/cx0.lock', '/tmp/traffic/cx0.lock', STORAGE_LOCK)


@contextmanager
def collector_locks():
    # Use the same order as Traffic after approval. Do not create any
    # collector state. The shared storage lock also covers first export.
    with ExitStack() as stack:
        pins = {}
        for path in GUARDS:
            storage = path == STORAGE_LOCK
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            try:
                fd = os.open(path, flags | (os.O_CREAT if storage else 0), 0o600)
            except FileNotFoundError:
                if storage:
                    raise
                pins[path] = None
                continue
            stack.callback(os.close, fd)
            fcntl.flock(fd, (fcntl.LOCK_SH if storage else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                  info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                  'unsafe collector lock')
            pins[path] = info

        def stable():
            for path, old in pins.items():
                try:
                    now = os.lstat(path)
                except FileNotFoundError:
                    check(old is None, 'collector lock disappeared')
                else:
                    check(old is not None and os.path.samestat(old, now) and
                          stat.S_ISDIR(os.lstat(os.path.dirname(path)).st_mode),
                          'collector lock changed')
            check_veto()

        stable()
        yield stable


def check_veto():
    for name in VETO:
        try:
            os.lstat(name)
        except FileNotFoundError:
            continue
        raise ValueError('collector fault, cooling or pending exchange')


def image_profile(reference):
    # Optional *external* release file from the independently checked FIT.
    # Only the build revision may differ from the pinned 24.10.6 image.
    # Module, firmware, board, running kernel and autoload pins stay fixed.
    raw = read_node(reference, 512)
    rev = re.findall(rb"^DISTRIB_REVISION='(r[1-9][0-9]{4,6}-[0-9a-f]{7,40})'$", raw, re.M)
    check(len(rev) == 1 and raw.count(rev[0]) == 2, 'bad reference revision')
    known = raw.replace(rev[0], b'r33896-c617bf0')
    check(hashlib.sha256(known).hexdigest() ==
          '59e458bbf8b8d9ffdcfe3cab5e564185e52ba24de41355341d89ed8891c09bac',
          'wrong reference image')
    return hashlib.sha256(raw).hexdigest(), rev[0].decode('ascii')


def reference_profile(root, *, with_features=False):
    """Pin one independent, extracted FIT for both capture and offline replay."""
    root = root.resolve(strict=True)
    check(root != Path('/'), 'need an independent reference root')

    def external(name):
        live = Path(name)
        ref = (root / name.lstrip('/')).resolve(strict=True)
        check(root in ref.parents and ref.is_file() and
              (not live.exists() or not ref.samefile(live)), 'not an independent file')
        return ref

    key, revision = image_profile(external('/etc/openwrt_release'))
    blob = read_node(external(MODULE), 8 << 20)
    check(blob[:6] == b'\x7fELF\x02\x01' and blob[16:20] == b'\x01\x00\xb7\x00' and
          b'\x00name=npu\x00' in blob and f'vermagic={KERNEL_RELEASE} '.encode('ascii') in blob,
          'wrong module or firmware generation')
    pins = rebb_pins(blob)
    pins[MODULE] = hashlib.sha256(blob).hexdigest()
    pins[USAGE] = FILES[USAGE]
    for name, digest in {**pins, '/etc/modules.d/70-npu-autoload': AUTOLOAD}.items():
        check(hashlib.sha256(read_node(external(name), 8 << 20)).hexdigest() == digest,
              'mixed reference files')
    # Never probe by retrying the ioctl with the older ABI. A trace-capable
    # module in the independent reference requires the trace during replay too.
    profile = ({key: revision}, pins)
    if with_features:
        return (*profile, b'\x00mtk_acc6_receipt=1\x00' in blob)
    return profile


def boot_profile(challenge):
    check_veto()
    release=hashlib.sha256(read_node('/etc/openwrt_release')).hexdigest()
    auto=hashlib.sha256(read_node('/etc/modules.d/70-npu-autoload')).hexdigest()
    check(release in RELEASES and auto==AUTOLOAD,'release or autoload mismatch')
    boot=read_node('/proc/sys/kernel/random/boot_id',64).strip()
    check(re.fullmatch(rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot)
          and int(boot.replace(b'-',b''),16), 'missing boot ID')
    # No raw boot ID. A challenge-scoped correlation tag is not attestation.
    return dict(release_sha256=release,autoload_sha256=auto,
                boot_tag=hashlib.sha256(bytes.fromhex(challenge)+boot).hexdigest())


def validate_boot(e):
    a=e['boot_before']
    check(type(a) is dict and a==e['boot_after'] and
          set(a)=={'release_sha256','autoload_sha256','boot_tag'} and
          a['release_sha256'] in RELEASES and a['autoload_sha256']==AUTOLOAD and
          type(a['boot_tag']) is str and re.fullmatch('[a-f0-9]{64}',a['boot_tag']) and
          int(a['boot_tag'],16), 'wrong or mixed boot profile')
    return RELEASES[a['release_sha256']]


def board():
    check(os.geteuid()==0 and os.uname().machine=='aarch64' and os.uname().release==KERNEL_RELEASE
          and read_node('/proc/device-tree/compatible').split(b'\0')[0]==b'bananapi,bpi-r4'
          and read_node('/tmp/sysinfo/board_name').strip()==b'bananapi,bpi-r4','wrong board')
    actual={k:hashlib.sha256(Path(k).read_bytes()).hexdigest() for k in FILES}
    check(actual==FILES, 'installed file mismatch')
    check(read_node(BASE+'telemetry-capabilities').strip()==b'schema=1 mailbox_bounded=1 utilization_cores=5',
          'telemetry unavailable')
    check(os.path.isfile(BASE+'cpu-utilization-milli'), 'need precise TRM')
    paths=glob.glob('/sys/bus/platform/drivers/mediatek,npu/*/npu/mcu/state')
    check(len(paths)==1, 'no unique MCU')
    return paths[0],actual


def health(*, diagnostic=False):
    row=parse(read_node(BASE+'communication'))
    mailbox(row,diagnostic=diagnostic)
    # Do not retain unrelated first arguments.
    for c in row['cores']:
        if (c['last_command'],c['last_argument']) not in ((1,MAGIC),(3,1)):
            c['last_argument']=None
    return row


def measure():
    result=subprocess.run([USAGE],capture_output=True,timeout=1,check=True,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    return parse(result.stdout)


TRAFFIC = Path('/usr/share/traffic')
LAB = Path(__file__).resolve().parent
POLICY_SHA = '03047e0f8ab80e78f6bc78088b74492d6bc2da49f3f71264d02542c897b16214'
PREVIOUS_POLICY_SHA = '8d925411cdbd3b0b5c175f4cd65830583cfb6cd2d2fc73d8e6b5a4fb30376a4a'
FITRW_POLICY_SHA = '1a745b1e4340393d2944e681492f888643741e99210e89a3eff58a6e27becb87'
V201_R1_SHA = 'a2e3a371e3b3ff68bfb4453468fb135e8eaf0d529772bbe285bef771304e9edb'
R64_SHA = '139c6088058c993845983ba0d588d0bd24afb579ad301409b4c399674b454e29'
R61_SHA = 'a52a850d8891bce8007b3af7cf9de9b4b70e158fc7134cb8786f97815d1fe503'
R54_SHA = '21fa2eb4e6c7d6f31093b72ea3d785deaa8c897dd95b93fd81bfddbd424bc751'
R53_SHA = '8f6564b04b521828b7406384f48879654046a56571b0e091f232f823a199073a'


def quiet_legacy():
    # The r53/r59 collector has no participating lock. A process snapshot can veto this
    # run but cannot serialize starts. Require a quiescent recovery lab.
    for pid in os.listdir('/proc'):
        if not pid.isdecimal():
            continue
        try:
            with open('/proc/'+pid+'/cmdline', 'rb') as stream:
                args = stream.read(4097)
        except (FileNotFoundError, ProcessLookupError):
            continue
        check(len(args) <= 4096 and not any(
            arg.rsplit(b'/', 1)[-1] in (b'collector.sh', b'identity.py')
            for arg in args.split(b'\0')), 'legacy collector not quiescent')


def boot_gate():
    # Legacy collectors may use the new checks from this tool only if
    # their exact previous policy (or the r53 absence) is pinned too.
    def pin(path, directory=False):
        info = os.lstat(path)
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        check(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
              'unsafe boot policy')
        return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size

    installed = TRAFFIC/'cx0_boot.py'
    collector = TRAFFIC/'identity.py'
    parent = pin(TRAFFIC, True)
    ident = pin(collector)
    check(0 < ident[3] <= 131072, 'wrong collector size')
    version = hashlib.sha256(collector.read_bytes()).hexdigest()
    legacy = None
    try:
        os.lstat(installed)
    except FileNotFoundError:
        check(version == R53_SHA,
              'policy missing on unknown Traffic version')
        path = LAB/'cx0_boot.py'
    else:
        check(version in (R54_SHA, R61_SHA, R64_SHA, V201_R1_SHA), 'mixed collector and installed policy')
        path = installed
        if version in (R54_SHA, R61_SHA):
            info = pin(installed)
            check(0 < info[3] <= 16384, 'wrong policy size')
            if hashlib.sha256(installed.read_bytes()).hexdigest() == PREVIOUS_POLICY_SHA:
                legacy = info
                path = LAB/'cx0_boot.py'
    folder = pin(path.parent, True)
    policy = pin(path)
    check(0 < policy[3] <= 16384, 'wrong policy size')
    source = path.read_bytes()
    # Only the installed Traffic 2.0.1 collector can use its fitrw boot
    # witness. Keep the legacy lab copy and the other collectors pinned.
    digest = hashlib.sha256(source).hexdigest()
    check(digest == POLICY_SHA or (digest == FITRW_POLICY_SHA and path == installed
          and version == V201_R1_SHA), 'boot policy mismatch')
    # Execute only the pinned source already read. No import search, second
    # file read, bytecode cache or persistent writes on a lab target.
    scope = {'__name__': 'cx0_boot', '__file__': str(path)}
    exec(compile(source, str(path), 'exec'), scope)

    def admission():
        check(pin(TRAFFIC, True) == parent and pin(collector) == ident and
              pin(path.parent, True) == folder and pin(path) == policy,
              'policy or package changed')
        if legacy is not None:
            check(pin(installed) == legacy, 'legacy policy changed')
        elif path != installed:
            try:
                os.lstat(installed)
            except FileNotFoundError:
                quiet_legacy()
            else:
                raise ValueError('collector changed')
        return scope['admission']()
    return admission


def capture(e, *, traced=False, observation=None):
    if observation is None:
        buf,expected=vector(e['challenge'])
    else:
        check(traced and e['challenge']==observation.challenge,'bad observation')
        buf,expected=observation.vector()
    e['boot_before']=boot_profile(e['challenge'])
    admission = boot_gate()
    grant, reason = admission()
    check(grant is not None and reason is None, 'missing independent boot approval')

    def confirmed():
        stable()
        check(admission() == (grant, None), 'root or approval changed')

    path,e['files']=board()
    if traced:
        buf.extend(bytes(RECEIPT.size))
    e.update(schema=2 if traced else 1,kind='isolated-r4',ioctl=TRACE_COMMAND if traced else COMMAND,
             request_sha256=hashlib.sha256(buf[:1732]).hexdigest())
    if observation is not None:
        e.update(schema=3,ioctl=observation.command)
        if observation.selector:
            # Native mode sends only the 28-byte selector. Never let a
            # caller supply the observed counters to a capable driver.
            buf=bytearray(observation.selector)+bytearray(len(buf))
    with collector_locks() as stable, open(BASE+'communication','rb') as guard:
        # Cooperating captures only. Other consumers are not paused or killed.
        fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        e['before']=parse(read_node(path))
        state(e['before'])
        e['begin_ns']=time.monotonic_ns()
        e['start']=health()
        confirmed()
        e['load_before']=measure()
        e['ready']=health()
        e['idle']=read_node(BASE+'mirror-load',256).decode()
        check_prefix(e,concurrent_baseline=observation is not None)
        confirmed()
        with open(BASE+'mirror','rb',buffering=0) as fd:
            confirmed()
            e['issue_ns']=time.monotonic_ns()
            check(e['begin_ns']//10**6<=mailbox(e['start'])<=mailbox(e['ready'])<=e['issue_ns']//10**6
                  and 0<=e['issue_ns']-e['begin_ns']<500_000_000, 'expired before dispatch')
            if observation is not None:
                observation.check_age(e)
            try:
                e['rc']=fcntl.ioctl(fd,e['ioctl'],buf,True)
            except OSError as error:
                e['return_ns']=time.monotonic_ns()
                e['rc']=-error.errno
                # No second submission and no more TRM work after failure.
                # A passive transport snapshot may still be available.
                try:
                    e['returned']=health(diagnostic=True)
                except (ValueError, KeyError, TypeError, OSError):
                    pass
                raise
            e['return_ns']=time.monotonic_ns()
        confirmed()
        e['returned']=health()
        if observation is not None:
            original,_=observation.vector()
            offset=len(observation.selector)
            check(buf[:offset]==observation.selector and buf[offset:offset+1732]==original[:1732],
                  'driver observation differs from independent rings')
            buf=buf[offset:]
        e['result_hex']=buf[1732:2116].hex()
        check(buf[1732:2116]==expected and e['rc']==0,'wrong result')
        check(e['return_ns']-e['begin_ns']<500_000_000,'late response')
        acks = exchange_window(e)
        e['measured']=read_node(BASE+'mirror-load',256).decode()
        if traced:
            e['receipt_hex'] = buf[2116:].hex()
            hz, total = cycles(e['measured'])
            check(hz == cycles(e['idle'])[0], 'clock changed')
            if observation is not None:
                total-=cycles(e['idle'])[1]
            check_receipt(e,buf,expected,acks,hz,total)
        confirmed()
        # Do not issue a second set of five TRM reads on expired evidence.
        check(0<=time.monotonic_ns()-e['begin_ns']<500_000_000, 'expired before postflight')
        e['load_after']=measure()
        e['end']=health()
        e['after']=parse(read_node(path))
        e['finish_ns']=time.monotonic_ns()
        e['boot_after']=boot_profile(e['challenge'])
        check(board()==(path,e['files']),'board changed during capture')
        confirmed()
        verify(e,e['challenge'],traced=traced,observation=observation)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest='mode',required=True)
    v=sub.add_parser('verify')
    v.add_argument('record')
    v.add_argument('challenge')
    c=sub.add_parser('capture')
    c.add_argument('--isolated-recovery-board',action='store_true',required=True)
    c.add_argument('challenge')
    for cmd in (v, c):
        cmd.add_argument('--require-receipt', action='store_true',
                         help='require a trace-capable module in --reference-root and a per-call ACC6 reply')
        refs = cmd.add_mutually_exclusive_group()
        refs.add_argument('--reference-root', type=Path,
                          help='independently verified, extracted FIT root (never the live root)')
        refs.add_argument('--reference-release', type=Path,
                         help='independent /etc/openwrt_release copy extracted from the verified FIT')
    args=cli.parse_args()
    data={'challenge':args.challenge}
    try:
        traced = False
        if args.reference_root:
            RELEASES, FILES, traced = reference_profile(args.reference_root, with_features=True)
        elif args.reference_release:
            ref = args.reference_release
            check(ref.resolve() != Path('/etc/openwrt_release') and
                  (not Path('/etc/openwrt_release').exists() or
                   not os.path.samefile(ref, '/etc/openwrt_release')), 'use an independent image reference')
            key, revision = image_profile(ref)
            RELEASES[key] = revision
        check(traced or not args.require_receipt, 'trace-capable reference root required')
        if args.mode=='verify':
            data=parse(read_node(args.record,32768))
            print(json.dumps(verify(data,args.challenge,traced=traced)))
        else:
            capture(data,traced=traced)
            print(json.dumps(data))
    except (ValueError,TypeError,KeyError,AttributeError,OSError,subprocess.SubprocessError,RecursionError) as error:
        if args.mode=='capture':
            data['failure']=dict(error=type(error).__name__,errno=getattr(error,'errno',None))
            print(json.dumps(data))
        sys.exit('incomplete or rejected record: '+type(error).__name__)
