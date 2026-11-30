-- Run with Lua 5.1, from any working directory.
local clock, files, calls, records, adverts, mdns_hosts, can_write
local mac = "02:11:22:33:44:55"
local other = "02:11:22:33:44:66"
local ip, bridge = "192.168.2.152", "br-lan"
local hints = {[mac]={name="Mac.lan", ipaddrs={ip}}}
local function copy(t)
    if type(t) ~= "table" then return t end
    local c = {}
    for k, v in pairs(t) do c[k] = copy(v) end
    return c
end
package.loaded["cjson"] = {encode=copy, decode=copy}
package.loaded["nixio.fs"] = {
    readlink=function() return "../" .. bridge end,
    readfile=function(path) return files[path] end,
    writefile=function(path, value) files[path]=value; return true end,
    rename=function(a, b) files[b],files[a]=files[a],nil end,
}
package.loaded.nixio = {sysinfo=function() return {uptime=clock} end, open_flags=function() end,
    open=function() return {lock=function() return can_write end, close=function() end} end}
local discover = dofile((arg[0]:match("^(.*/)") or "") .. "../files/client_models.lua")
local function reset()
    clock, files, calls, records, adverts, mdns_hosts, can_write = 10, {}, {}, {}, {}, {}, true
end
local function ubus(obj, method, args)
    assert(obj == "umdns")
    if method == "hosts" then return mdns_hosts end
    if method == "browse" then return adverts end
    assert(args.interface == bridge)
    local key = args.question .. "/" .. args.type
    if method == "query" then calls[key]=(calls[key] or 0)+1; return {} end
    assert(method == "fetch")
    return {records=records[key] or {}}
end
local function snapshot(hosts, manual)
    local host = hosts[mac]
    local row = {mac=mac, hostname=host.name, ip=(host.ipaddrs or {})[1], ipv6=host.ip6addrs,
        device_name=manual, model_source=manual and "manual"}
    discover({{name="rai0",sta_table={row}}}, hosts, ubus, function(s)
        return type(s) == "string" and s ~= "" and #s <= 96 and not s:find("[%c<>]") and s
    end)
    return row.device_name, row.model_source
end
local function device_info(instance, model)
    local name = instance .. "._device-info._tcp.local"
    records[name .. "/16"] = {{name=name,type="TXT",data={"MODEL="..model}}}
end
reset()
assert(snapshot(hints) == nil)
assert(calls["Mac._device-info._tcp.local/16"] == 1 and calls["Mac.local/1"] == 1)
assert(calls["_googlecast._tcp.local/12"] == 1)
snapshot(hints)
assert(calls["Mac._device-info._tcp.local/16"] == 1)
device_info("Mac", "Mac16,10")
assert(snapshot(hints) == nil) -- The matching name alone is insufficient.
records["Mac.local/255"] = {{name="Mac.local",type="A",target=ip}}
local model, source = snapshot(hints)
assert(model == "Mac16,10" and source == "mdns")
records = {}
assert(snapshot(hints) == "Mac16,10") -- No broadcast on this poll.
assert(snapshot(hints, "Edited") == "Edited")
assert(snapshot({[mac]={name="Another.lan",ipaddrs={ip}}}) == nil)
reset()
adverts = {["_smb._tcp"]={["Office Mac"]={iface=bridge,host="Mac.local"}}}
mdns_hosts = {["Mac.local"]={ipv4=ip}}
device_info("Office Mac","Mac16,11")
assert(snapshot(hints) == "Mac16,11")
adverts["_smb._tcp"]["Office Mac"].iface = "br-other"
clock=clock+901
assert(snapshot(hints) == nil)
reset()
adverts = {["_googlecast._tcp"]={Display={iface=bridge,host="TV.local",txt="md=Chromecast Ultra"}}}
local v6="fe80::aa11"
mdns_hosts = {["TV.local"]={ipv6={v6}}}
local tv = {[mac]={ip6addrs={v6 .. "%br-lan"}}}
assert(snapshot(tv) == "Chromecast Ultra")
tv[other]={ip6addrs={v6}}
assert(snapshot(tv) == nil)
reset()
adverts = {["_airplay._tcp"]={A={ipv4={ip},txt={"model=First"}},B={ipv4=ip,txt={"model=Second"}}}}
assert(snapshot(hints) == nil)
adverts["_device-info._tcp"]={Mac={ipv4={ip},txt={"model=Mac16,10"}}}
assert(snapshot(hints) == "Mac16,10")
adverts["_device-info._tcp"].Other={ipv4=ip,txt={"model=Mac16,11"}}
assert(snapshot(hints) == nil) -- Equal-strength conflict also invalidates cached data.
reset()
can_write=false
assert(snapshot(hints)==nil and not next(calls)) -- Concurrent reader.
adverts = {["_raop._tcp"]={Audio={ipv4=ip,txt={"am=HomePod"}}}}
assert(snapshot(hints)=="HomePod")
reset()
assert(snapshot(hints, "Private alias") == "Private alias" and not next(calls))
print("PASS scoped DNS-SD discovery, source priority, cache expiry, ambiguity, manual overrides and concurrent readers")
