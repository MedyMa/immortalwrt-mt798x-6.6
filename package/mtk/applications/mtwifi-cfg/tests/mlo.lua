-- Lua 5.1, from mtwifi-cfg. Exercise the real control logic without reloading Wi-Fi.
local dir = 'files/mtwifi-cfg/'
local file = assert(io.open(dir .. 'mtwifi_mlo'))
local script = file:read('*a'):match('^[^\n]*\n(.-)local script =')
file:close()
local now, pending, dirty, reloads = 100, false, false, 0
local state = {groups={}}
local rows, runtime, bridges = {}, {}, { lan = 'br-lan', wan = 'br-wan' }
local c = {}
function c:get_all(pkg, name)
    if pkg == 'network' then return {['.type']='interface', device=bridges[name]} end
    return rows[name]
end
function c:get(pkg, name, key) return self:get_all(pkg,name)[key] end
function c:foreach(pkg, kind, fn)
    for _,row in pairs(rows) do if row['.type']==kind then fn(row) end end
end
function c:set(pkg, name, key, value) rows[name][key]=value; return true end
function c:delete(pkg, name, key) rows[name][key]=nil end
function c:commit() assert(not dirty); return true end
function c:changes() return dirty and {wireless=true} or {} end
for i=1,2 do
    local name, device = 'ap'..i, 'radio'..i
    rows[device]={type='mtwifi', htmode='EHT80'}
    rows[name]={['.name']=name,['.type']='wifi-iface',mode='ap',network='lan',device=device,
        ssid=name,encryption='sae',key='test-only',ieee80211w='2',mlo='0'}
    runtime[device]={up=true,pending=false,retry_setup_failed=false,
        interfaces={{section=name,config=rows[name]}}}
end
package.loaded.uci={cursor=function() return c end}
package.loaded.nixio={syslog=function() error('internal error') end}
package.loaded['nixio.fs']={stat=function() return nil end}
package.loaded.mtwifi_defs=dofile(dir..'mtwifi_defs.lua')
package.loaded.cjson={encode=function(value)
    if type(value[1])=='table' and type(value[1][1])=='string' then
        return table.concat(value[1],'|')
    end
    return 'revision'
end}
os.time=function() return now end
local control, status, matches, mock_ap = assert(loadstring(script..[[
    local io = ...
    load_state=function() return io.state end
    save_state=function() return true end
    acquire_lock=function() return true end
    reload_wifi=io.reload
    wireless_runtime_status=io.runtime
    return control, build_status, wireless_runtime_matches, function(aps)
        fs.stat=function(path) return path == "/usr/share/ucode/mtwifi/cfg.uc" end
        bounded_exec=function(argv) return true, argv[3] end
        cjson.decode=function(key) return aps[key] end
    end
]]))({state=state,reload=function() reloads=reloads+1; return true end,
      runtime=function() if not pending then return runtime end end})
local function change(action, ssid)
    return control(action,{id=1, members={'ap1','ap2'},ssid=ssid,revision='revision'})
end
assert(change('create','group').state=='applying')
assert(change('poll').state=='saved')
now, pending = 1000, true
assert(change('edit','new').state=='applying')
local poll = change('poll')
assert(poll.state=='applying' and reloads==2, poll.state)
assert(state.groups[1].reload_attempts==1)
now=1181
dirty=true
for _,action in ipairs({'poll','recover','recover-startup','close'}) do
    assert(change(action).code=='pending_changes')
end
assert(rows.ap1.ssid=='new' and reloads==2)
dirty=false
rows.ap1.be14_ucg_managed='1'
assert(change('recover-startup').code=='conflict' and rows.ap1.ssid=='new')
rows.ap1.be14_ucg_managed=nil
assert(change('recover').state=='restoring')
pending=false
assert(change('poll').state=='rolled_back')
assert(change('edit','retry').state=='applying')
pending=true
now=now+181
assert(change('poll').state=='restoring')
pending=false
assert(change('poll').state=='rolled_back' and rows.ap1.ssid=='group')
dirty=true
assert(change('edit','blocked').code=='pending_changes')
dirty=false
assert(change('close').state=='restoring')
assert(change('poll').state=='restored' and rows.ap1.ssid=='ap1')
for _,key in ipairs({'be14_ucg_managed','be14_ucg_scheduled','be14_ucg_mlo','be14_direct','be14_native_trial'}) do
    rows.ap1[key]='1'
    assert(not change('create','blocked').ok,key)
    rows.ap1[key]=nil
end
local primary = {'default_MT7990_1_1','default_MT7990_1_2'}
for i,name in ipairs(primary) do
    local ap = 'ap'..i
    rows[name],rows[ap] = rows[ap],nil
    rows[name]['.name'] = name
    runtime['radio'..i].interfaces[1].section = name
end
local function native(action,ssid)
    return control(action,{id=1,members=primary,ssid=ssid,revision='revision'})
end
local one,two = rows[primary[1]],rows[primary[2]]
assert(native('create','lan-group').state=='applying')
assert(native('poll').state=='saved')
one.network,one.be14_native = 'wan','lan'
assert(native('close').code=='conflict' and status().groups[1].runtime=='not_ready')
two.network,two.be14_native_trial = 'wan','1'
assert(native('close').code=='conflict')
two.be14_native_trial = nil
assert(native('close').code=='conflict')
two.be14_native = 'lan'
bridges.wan='br-other'
assert(native('close').code=='conflict')
bridges.wan='br-wan'
assert(status().groups[1].runtime=='unverified')
assert(native('edit','wan-group').state=='applying')
local live = runtime.radio1.interfaces[1]
live.config = setmetatable({network={'lan'}},{__index=one})
assert(native('poll').pending)
live.config = one
assert(native('poll').state=='saved')
assert(native('close').state=='restoring')
assert(native('poll').state=='restored' and one.network=='wan' and one.be14_native=='lan')
assert(native('create','second').state=='applying')
assert(native('poll').state=='saved')
for _,row in ipairs({one,two}) do row.network,row.be14_native='lan',nil end
assert(native('close').state=='restoring')
assert(native('poll').state=='restored' and one.network=='lan' and not one.be14_native)
assert(native('create','links').state=='applying')
local record = state.groups[1]
local aps = {}
for i=1,2 do
    local ifname = 'ra'..i
    runtime['radio'..i].interfaces[1].ifname = ifname
    aps['hostapd.'..ifname] = {status='ENABLED',beacon_ready=true,freq=5000,
        link_id=i-1,mld_addr='02:01:02:03:04:ab'}
end
mock_ap(aps)
local second = aps['hostapd.ra2']
local function confirmed() return matches(runtime,record.members,record.expected,c) end
second.mld_addr = '02:01:02:03:04:AB'
assert(confirmed())
for _,id in ipairs({0, 0.5, -1, 16}) do
    second.link_id = id
    assert(not confirmed())
end
second.link_id = 1
for _,addr in ipairs({'02:01:02:03:04:ac','ff:ff:ff:ff:ff:ff','broken','00:00:00:00:00:00'}) do
    second.mld_addr = addr
    assert(not confirmed())
end
second.mld_addr = '02:01:02:03:04:ab'
assert(native('poll').runtime=='links_confirmed')
one.ssid,one.mldgroup,one.mlo='ap1',nil,'0'
assert(status().groups[1].state=='conflict' and status().groups[1].runtime=='not_ready')
print('PASS MLO deadlines, recovery, ownership and confirmed native bridge moves')
