-- Run the actual snapshot against a restored local AP, without touching UCI or ubus.
local function snapshot(device, changes, running, request, managed, profile)
    local req = request or {op="snapshot"}
    local cfg = {enabled="1", management_network="wan", provision_network="wan",
        auto_provision="1", section=managed and {"old_ap"} or nil, wlan_id="42"}
    local ap = {[".name"]="old_ap", device=device, mode="ap", network="lan",
        encryption="sae", ssid="ImmortalWrt", mlo="1"}
    for k,v in pairs(changes or {}) do ap[k] = v end
    local config = {mode="ap", network={"lan"}, encryption="sae", ssid=ap.ssid, mlo=true}
    for k,v in pairs(running or {}) do config[k] = v end
    local radios = {r2={up=false}, r5={up=true, config={htmode="EHT80"},
        interfaces={{section="old_ap", ifname="rai0", config=config}}}, r6={up=false}}
    local bus = {}
    function bus:call(obj, method, data)
        if obj == "network.wireless" then return radios end
        local name = obj:match("^network%.interface%.(%w+)$")
        if name then return {up=true, l3_device="br-"..name, device="br-"..name} end
        if obj == "iwinfo" and method == "info" then
            return {ssid=ap.ssid, bssid="02:00:00:00:00:01", channel=40}
        end
        if obj == "iwinfo" and method == "assoclist" then
            return {results={{mac="02:00:00:00:00:02", connected_time=10,
                rx={eht=true, rate=54000, mhz=80}, tx={eht=true, rate=96000, mhz=80}}}}
        end
        if obj == "luci-rpc" then return {} end
        error(obj .. " " .. method)
    end
    local cursor = {get_all=function() return cfg end, get=function() return nil end}
    function cursor:foreach(pkg, section, callback)
        if pkg == "wireless" and section == "wifi-iface" then callback(ap) end
    end
    local function dev(band, prefix)
        return {INDEX="MT7990", band=band, ext_ifname=prefix, main_ifname=prefix.."0", profile_path=band}
    end
    local modules = {
        cjson={decode=function() return req end, encode=function(data) return data end},
        uci={cursor=function() return cursor end}, ubus={connect=function() return bus end},
        l1dat_parser={device_band=function(r) return r.band end, load_l1_profile=function()
            return {devname_ridx={r2=dev("2g","ra"), r5=dev("5g","rai"), r6=dev("6g","rax")}}
        end},
        mtwifi_defs={max_mbssid=16, disabled=function(v) return v==true or v==1 or v=="1" end},
        ["nixio.fs"]={stat=function() end, readfile=function(path)
            if path=="5g" then return "SSID1=ImmortalWrt\nMldGroup=" .. (profile or "1") .. "\n" end
        end}
    }
    local result
    local env = setmetatable({arg={}, io={read=function() return "" end},
        require=function(k) return assert(modules[k], k) end, dofile=function() return function() end end,
        print=function(data) result=data end}, {__index=_G})
    setfenv(assert(loadfile(arg[1])),env)()
    return assert(result)
end

local function local_ap(s)
    assert(not s.vap_inventory_incomplete and #s.aps==1, "live local AP omitted")
    local ap = s.aps[1]
    assert(ap.inform_binding=="local" and ap.address_device=="br-lan")
    assert(ap.sta_table[1].rx_rate==54000 and ap.sta_table[1].tx_rate==96000)
    assert(not next(s.bindings) and not next(s.slots))
    return ap
end
assert(local_ap(snapshot("r5")).inform_mlo=="sae")
assert(local_ap(snapshot({"r5"})).inform_mlo=="sae")
assert(local_ap(snapshot("r5",{mlo="true"})).inform_mlo=="sae")
assert(local_ap(snapshot({"r5"},{mlo="true"},{mlo=false})).inform_mlo==nil)
assert(local_ap(snapshot("r5",{mlo="true"},{mldgroup=0})).inform_mlo==nil)
assert(local_ap(snapshot("r5",{mlo="true"},nil,nil,nil,"0")).inform_mlo==nil)
for _,dev in ipairs({{},{"r5","r6"},{[1]="r5",[3]="r6"},{"r5",x="r6"},{"r2"}}) do
    local s = snapshot(dev)
    assert(s.vap_inventory_incomplete and #s.aps==0)
end
for _,marker in ipairs({"be14_ucg_managed","be14_ucg_mlo","be14_ucg_scheduled"}) do
    assert(snapshot({"r5"},{[marker]="1"}).vap_inventory_incomplete)
end
assert(snapshot({"r5"},nil,nil,nil,true).missing_selection)
local prior = {op="snapshot",applied_binding={"42",true,"wan",{{"na","r5","old_ap"}}}}
assert(snapshot({"r5"},nil,nil,prior).vap_inventory_incomplete)
assert(snapshot({"r5"},nil,{mode="other"}).vap_inventory_incomplete)
assert(snapshot({"r5"},nil,nil,{op="snapshot",direct=true}).vap_inventory_incomplete)
assert(snapshot({"r5"},nil,nil,{op="snapshot", stations=false}).aps[1]==nil)
local overview = snapshot({"r5"},nil,nil,{op="overview",network="wan",provision_network="wan"})
assert(#overview.aps==1 and not next(overview.candidates) and not overview.aps[1].inform_binding)
for _,conflict in ipairs({{network="guest"},{dynamic_vlan=1},{encryption="psk2"},{disabled=true}}) do
    assert(snapshot({"r5"},nil,conflict).aps[1].inform_binding==nil)
end
local single = local_ap(snapshot("r5",{mlo="0"},{mlo=false},nil,nil,"0"))
assert(single.standalone and not single.inform_mlo)
assert(not local_ap(snapshot("r5")).standalone)
assert(not local_ap(snapshot("r5",{mlo="0"},{mlo=true},nil,nil,"0")).standalone)
assert(not local_ap(snapshot("r5",{mlo="0"},{mlo=false},nil,nil,"1")).standalone)
print("restored local AP inventory, MLO, ownership and conflicts passed")
