-- Feed real DNS-SD collection code dual-stack and conflicting ownership.
local function discover(other, wrong_bridge, second)
    local stations={{mac="aa",ip="192.0.2.7"}}
    local hosts={aa={ipaddrs={"192.0.2.7"},ip6addrs={"2001:db8::7"}}}
    if other then hosts.bb={ip6addrs={"2001:db8::7"}} end
    local function service(name)
        return {iface=wrong_bridge and "br-test" or "br-lan",ipv4={"192.0.2.7"},
                ipv6={"2001:db8::7","fe80::7"},txt={"model="..name}}
    end
    local function call(_,method)
        if method=="browse" then
            return {["_airplay._tcp"]={one=service("Mac16,10"),two=second and service("Mac16,11") or nil}}
        end
        return {}
    end
    local modules = {
        ["nixio.fs"]={readfile=function() end, readlink=function() return "/net/br-lan" end},
        nixio={open_flags=function() end, open=function() end, sysinfo=function() return {uptime=10} end},
        cjson={decode=function() return {} end},
    }
    local env=setmetatable({require=function(n) return modules[n] end},{__index=_G})
    local f=assert(loadfile((arg[1]:gsub("wireless.lua$","client_models.lua"))))
    setfenv(f,env)()({{name="rai0",sta_table=stations}},hosts,call,function(v) return v end)
    return stations[1]
end
local ok=discover()
assert(ok.model_address=="192.0.2.7" and ok.model_interface=="br-lan" and ok.device_name=="Mac16,10")
assert(not discover(true).device_name)
assert(not discover(false,true).device_name)
assert(not discover(false,false,true).device_name)
print("PASS DNS-SD dual-stack ownership, other bridge and conflicting models")
