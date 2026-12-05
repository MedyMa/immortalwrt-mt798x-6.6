local root = (arg[0]:match("^(.*/)") or "") .. "../files/"
local mu = dofile(root .. "multi_user.lua")
local profile = "SSID1=Home\r\nSSID2= Guest=2 \r\nSSID3=Lab\r\nMUTxRxEnable=3\r\n" ..
    "PpMuMimoDlEnable=1;0;1\nPpMuMimoUlEnable=0;1;\nPpOfdmaDlEnable=0;;1\nPpOfdmaUlEnable=1;0;bad\n"
local read = assert(mu.profile(profile, "EHT160"))
local a, b, c = read(1, "Home"), read(2, " Guest=2 "), read(3, "Lab")
assert(a.mumimo_dl and a.mumimo_ul == false and a.ofdma_dl == false and a.ofdma_ul)
assert(b.mumimo_dl == false and b.mumimo_ul and b.ofdma_dl == nil and b.ofdma_ul == false)
assert(c.mumimo_dl and c.mumimo_ul == nil and c.ofdma_dl and c.ofdma_ul == nil)
assert(not read(2, "Home") and not read(2, "Guest=2") and not read(4, "Lab"))
assert(not mu.profile(profile, "VHT80") and not mu.profile(nil, "EHT40"))
local he = profile:gsub("PpMuMimo", "MuMimo"):gsub("PpOfdma", "MuOfdma")
assert(mu.profile(he, "HE40")(1, "Home").mumimo_dl)
local off = mu.profile(he:gsub("MUTxRxEnable=3","MUTxRxEnable=0"), "HE40")(1, "Home")
assert(off.mumimo_dl == false and off.mumimo_ul == false and off.ofdma_ul)
local partial = mu.profile(he:gsub("MUTxRxEnable=3","Other=3"), "HE40")(1, "Home")
assert(partial.mumimo_dl == nil and partial.mumimo_ul == false)

-- Exercise both writers and the read-back through wireless.lua. No driver,
-- UCI, or network call leaves the test process.
local req, reply, staged, reads, commits = {}, nil, {}, 0, 0
local config = {enabled="1", auto_provision="1", management_network="wan", wlan_id="controller-wlan"}
local sections, order, radios, devices = {}, {}, {}, {}
local function section(name, row)
    row[".name"] = name
    order[#order+1], sections[name] = name, row
end
for i, r in ipairs({{"2g","ra","EHT40","1"},{"5g","rai","HE160","0"},{"6g","rax","EHT320","1"}}) do
    local name, iface = "r"..i, r[2].."0"
    devices[name] = {INDEX="MT7990", band=r[1], ext_ifname=r[2], main_ifname=iface, profile_path=name..".dat"}
    sections[name] = {htmode=r[3], mu_beamformer=r[4]}
    section("home"..i, {device=name, mode="ap", ssid="Home"..i, network="lan"})
    radios[name] = {up=true, config={htmode=r[3]}, interfaces={{section="home"..i, ifname=iface}}}
end
local cursor = {}
function cursor:get_all() return config end
function cursor:get(_, sec, key)
    if sections[sec] then
        if key then return sections[sec][key] end
        return "wifi-iface"
    end
end
function cursor:foreach(_, kind, fn)
    if kind == "wifi-iface" then for _, name in ipairs(order) do if sections[name] then fn(sections[name]) end end end
end
function cursor:set(_, name, key, value)
    if value == nil then assert(key=="wifi-iface" and not sections[name]); section(name,{})
    else sections[name][key]=value end
    return true
end
function cursor:delete(_,name,key)
    if key then sections[name][key]=nil else sections[name]=nil end
    return true
end
function cursor:changes() return {} end
function cursor:commit() commits=commits+1; return true end
package.loaded.uci = {cursor=function() return cursor end}
package.loaded.cjson = {decode=function() return req end, encode=function(value) reply=value; return "" end}
package.loaded.l1dat_parser = {load_l1_profile=function() return {devname_ridx=devices} end,
    device_band=function(d) return d.band end, token_get=function() end}
package.loaded.mtwifi_defs = {disabled=function(v) return v=="1" end, max_mbssid=16}
package.loaded.nixio = {open_flags=function() end, open=function() return {lock=function() return true end, close=function() end} end}
package.loaded["nixio.fs"] = {
    stat=function(p) if p:match("^/sys/class/net/") then return "dir" end end,
    readlink=function() return "/sys/class/net/br-wan" end,
    readfile=function(path) if path:match("%.dat$") then reads=reads+1; return profile:gsub("SSID1=Home", "SSID1=Home1") end end,
}
local bus = {}
function bus:call(obj, method, data)
    if obj=="network.wireless" then return radios end
    if obj=="network.interface.wan" then return {device="br-wan"} end
    if obj=="uci" and method=="add" then staged[data.name]=data.values; return {section=data.name} end
    if obj=="iwinfo" and method=="info" then
        for _, radio in pairs(radios) do
            for _, v in ipairs(radio.interfaces) do
                if data.device==v.ifname then return {ssid=sections[v.section].ssid, bssid="02:00:00:00:01:00"} end
            end
        end
    end
    return {}
end
package.loaded.ubus = {connect=function() return bus end}
local function run(request)
    req, reply = request, nil
    local chunk = assert(loadfile(root.."wireless.lua"))
    setfenv(chunk, setmetatable({io={read=function() return "" end}, print=function() end,
        dofile=function(path) return dofile(root..path:match("[^/]+$")) end}, {__index=_G}))
    chunk()
    return reply
end
local new="be14_ucg_auto_ng"
config.section={new}
local function replace(name, code, device, before, after, create, remove)
    run({op="replace", wlan_id=config.wlan_id, automatic=true, network="wan", stations=false,
        rollback=remove, changes={[code]={section=name, device=device, before=before, after=after, create=create, remove=remove}}})
end
local after = {ssid="Guest", network="wan", be14_ucg_managed="1", key="first passphrase"}
replace(new, "ng", "r1", {}, after, true)
assert(sections[new].mumimo_dl=="1" and sections[new].mumimo_ul=="1" and sections[new].mldgroup=="0")
table.insert(radios.r1.interfaces, {section=new, ifname="ra1"})
sections[new].mumimo_ul, sections[new].ofdma_dl="0","0"
local changed={ssid="Renamed", network="wan", be14_ucg_managed="1", key="next passphrase"}
replace(new,"ng","r1",after,changed)
assert(sections[new].mumimo_ul=="0" and sections[new].ofdma_dl=="0" and sections[new].key==changed.key)
replace(new,"ng","r1",changed,changed)
assert(commits==3 and sections[new].mumimo_ul=="0" and sections.home1.network=="lan")
local before_reads=reads
local basic=run({op="overview"})
assert(reads==before_reads+1 and not basic.aps[1].multi_user)
before_reads=reads
local detail=run({op="overview",radio_details=true})
assert(reads==before_reads+3)
local found=false
for _, ap in ipairs(detail.aps) do
    if ap.name=="ra0" then found=true; assert(ap.multi_user.mumimo_dl) end
    if ap.name=="ra1" then assert(not ap.multi_user) end
end
assert(found)
replace(new,"ng","r1",changed,{},false,true)
assert(not sections[new] and sections.home1.ssid=="Home1")
radios.r1.interfaces[2]=nil
section("spare",{device="r1",mode="ap",ssid="Spare",network="wan",disabled="1",mumimo_dl="0",ofdma_ul="0"})
config.section={"spare"}
replace("spare","ng","r1",{ssid="Spare",network="wan",disabled="1"},after)
assert(sections.spare.mumimo_dl=="0" and sections.spare.mumimo_ul==nil and sections.spare.ofdma_ul=="0")
run({op="stage_direct",network="wan",ssid="Direct",key="a passphrase",id="direct",session="session",
    aps={{section="direct1",device="r1"},{section="direct2",device="r2"}}})
assert(staged.direct1.mumimo_ul=="1" and staged.direct1.mldgroup=="0" and staged.direct1.network=="wan")
assert(staged.direct2.mumimo_ul==nil and staged.direct2.mumimo_dl==nil and staged.direct2.encryption=="sae")

-- Only live links of the same applied MLD are marked on the radio tab.
local function badges()
    local result = {}
    for _, ap in ipairs(run({op="overview", radio_details=true}).aps) do result[ap.name] = ap.mlo_enabled end
    return result
end
for i, radio in ipairs({"r1", "r3"}) do
    local home = radios[radio].interfaces[1]
    sections[home.section].ssid = "Multi=link"
    home.config = {ssid="Multi=link", mldgroup=1}
end
local previous_read = package.loaded["nixio.fs"].readfile
package.loaded["nixio.fs"].readfile = function(path)
    if path == "r1.dat" or path == "r3.dat" then return "SSID1=Multi=link\nSSID2=Other\nMldGroup=1;0\n" end
    return previous_read(path)
end
local marked = badges()
assert(marked.ra0 and marked.rax0 and not marked.rai0)
radios.r3.pending = true
assert(not badges().ra0)
radios.r3.pending = false
radios.r3.interfaces[1].config.ssid = "previous"
assert(not badges().rax0)
radios.r3.interfaces[1].config.ssid = "Multi=link"
package.loaded["nixio.fs"].readfile = function(path)
    if path == "r3.dat" then return "SSID1=Multi=link\nMldGroup=;1\n" end
    if path == "r1.dat" then return "SSID1=Multi=link\nMldGroup=1\n" end
    return previous_read(path)
end
assert(not badges().ra0)

sections.r1.htmode="VHT80"
assert(mu.new_ap(cursor,"r1").mumimo_dl==nil)
print("Multi-user profile and provisioning checks passed.")
