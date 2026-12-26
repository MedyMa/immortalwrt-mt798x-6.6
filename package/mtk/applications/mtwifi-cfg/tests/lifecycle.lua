-- Run from mtwifi-cfg with Lua 5.1. Use real L1, DAT templates and setup
-- logic, with an in-memory filesystem and no external processes.
local base = "../../drivers/wifi-profile/files/mt7990/"
local config = "/etc/wireless/mediatek/"
local target = config .. "mt7990.b1.dat"
local templates = {}
for _, name in ipairs({"1", "b0", "b1", "b2", "l1profile"}) do
    local file = name == "l1profile" and "l1profile.dat" or "mt7990." .. name .. ".dat"
    local fd = assert(io.open(base .. file))
    templates[config .. file] = fd:read("*a")
    fd:close()
end

local disk, devices, faults, calls, state, desired, ticks, disabled
local logs, elapsed, requests
local function reset()
    logs, elapsed, requests = {}, 0, 0
    disk, faults, calls, state = {}, {}, {}, {}
    devices = {ra0 = 11, rai0 = 12, rax0 = 13}
    desired, ticks, disabled = "1", 0, false
    for path, bytes in pairs(templates) do disk[path] = bytes end
    for name in pairs(devices) do state[name] = "1" end
end

local function names()
    local list = {}
    for name in pairs(devices) do list[#list + 1] = name end
    table.sort(list)
    return list
end

local function record(command)
    calls[#calls + 1] = command
end

local function expect(expected)
    local actual = table.concat(calls, " ")
    assert(actual == expected, "expected [" .. expected .. "], got [" .. actual .. "]")
    calls = {}
end

local function fields(path)
    local data = {}
    for key, value in disk[path]:gmatch("([%w_]+)=([^\r\n]*)") do data[key] = value end
    return data
end

local function success() return true end
local function readfile(path)
    if path == "/proc/uptime" and not faults.no_clock then
        return string.format("%.2f 0.00", 100 + elapsed / 1000)
    end
    local name, attr = path:match("^/sys/class/net/(%w+)/(%w+)$")
    if not name or devices[name] == nil then return disk[path] end
    if attr == "address" then
        if faults.zero and ticks < faults.zero then return "00:00:00:00:00:00" end
        return "02:00:00:00:00:01"
    end
    if attr == "carrier" then return faults.carrier end
    if attr == "flags" and devices[name] == -21 and ticks < (faults.flags_delay or 0) then return nil end
    if attr == "flags" and devices[name] == 21 and ticks < (faults.admin_delay or 0) then return "0x1002" end
    if attr == "ifindex" then return tostring(math.abs(devices[name])) end
    if attr == "flags" and faults.flags ~= name then
        return devices[name] > 0 and "0x1003\n" or "0x1002\n"
    end
end

local open = io.open
io.open = function(path)
    if path == "/etc/wireless/l1profile.dat" then
        if faults.l1 then return {lines = function() return faults.l1:gmatch("[^\n]+") end, close = success} end
        return open(base .. "l1profile.dat")
    end
    if disk[path] then return {read = function() return disk[path] end, close = success} end
end
io.popen = function(cmd)
    assert(cmd == "ls /etc/wireless/")
    return {}
end
os.remove = function(p) disk[p] = nil; return true end
os.rename = function(p, q) disk[q], disk[p] = assert(disk[p]), nil; return true end
package.loaded["nixio.fs"] = {
    realpath = function(path) return path end, readfile = readfile,
    writefile = function(path, data)
        if faults.cache then return nil end
        disk[path] = data
        return #data
    end,
    dir = function(path)
        if path ~= "/sys/class/net" then return nil end
        local list, i = names(), 0
        return function() i = i + 1; return list[i] end
    end
}
package.loaded.nixio = {
    syslog = function(_, msg) logs[#logs + 1] = msg end, open_flags = success, getpid = function() return 1 end,
    nanosleep = function(sec, ns)
        assert(sec == 0 and ns > 0 and ns <= 100000000)
        elapsed = elapsed + ns / 1000000
        if elapsed > 15000 then error("exceeded shared wait budget") end
        ticks = ticks + 1
        if ticks == faults.primary then devices.ra0 = -21 end
        if ticks == faults.mbss then devices.rai2 = -25 end
        if ticks == faults.delay then devices.rai0 = -22 end
    end,
    open = function(path)
        return {sync = success, close = success,
            writeall = function(_, bytes) disk[path] = bytes; return #bytes end}
    end
}
package.loaded.datconf = { openfile = function(path)
    if not disk[path] then return nil end
    local data = fields(path)
    return {
        close = success, getall = function() return data end,
        unset = function(_, key) data[key] = nil end,
        merge = function(_, values) for k,v in pairs(values) do data[k] = v end end,
        commit = function()
            local lines = {}
            for k, v in pairs(data) do lines[#lines + 1] = k .. "=" .. tostring(v) end
            disk[path] = table.concat(lines, "\n")
            return 0
        end
    }
end }
package.loaded.uci = { cursor = function()
    return {
        get = function(_, _, _, key)
            if key == "whnat" then return desired end
            if key == "htmode" and faults.peer then return "EHT80" end
            if key == "type" then return "mtwifi" end
        end,
        close = success,
        load = function() return not faults.unreadable_uci end,
        foreach = function(_, _, type, cb)
            if type == "wifi-iface" then
                if faults.peer then cb(faults.peer) end
                for _, name in ipairs(faults.radios or {"MT7990_1_1", "MT7990_1_2", "MT7990_2"}) do
                    if name ~= faults.removed then
                        local radio = faults.aliases and faults.aliases[name] or name
                        cb({device = radio, mode = faults.station == name and "sta" or "ap",
                            disabled = name == faults.off_ap and "1" or "0"})
                        if faults.extra == name then cb({device = radio, mode = "ap"}) end
                        if faults.inactive == name then cb({device = radio, mode = "ap", disabled = "1"}) end
                    end
                end
                return
            end
            if type ~= "wifi-device" then return end
            for _, name in ipairs(faults.radios or {"MT7990_1_1", "MT7990_1_2", "MT7990_2"}) do
                cb({[".name"] = faults.aliases and faults.aliases[name] or name, devname = name, type = "mtwifi",
                    disabled = (disabled and name == "MT7990_2" or faults.off == name) and "1" or "0"})
            end
        end
    }
end }
package.loaded.cjson = {decode = function(cfg) return cfg end, encode = function(t) return t.device end}
package.path = "files/l1util/?.lua;files/mtwifi-cfg/?.lua"
local utils = require "mtwifi_utils"
utils.exists = function(path)
    return path:match("^/sys/module/") or devices[path:match("/sys/class/net/(%w+)")] ~= nil
end
utils.read_pipe = function(cmd) error("unexpected command " .. cmd) end
os.execute = function(cmd)
    local vif, value = cmd:match("^iwpriv '(%w+)' set whnat_en=(%d)$")
    if vif then
        if faults.interrupt == vif then error("interrupted", 0) end
        record(vif .. "=" .. value)
        if faults.setter == vif or faults.rollback == vif .. value then
            faults.setter = nil
            return 1
        end
        state[vif] = value
    elseif cmd:match("^ifconfig ") then
        local name, action = cmd:match("^ifconfig (%w+) (%w+)$")
        record(name .. "/" .. action)
        if not devices[name] or faults.ifconfig == name .. "/" .. action or
            (faults.unwind == name and action == "down" and math.abs(devices[name]) >= 20) then
            return 1
        end
        devices[name] = math.abs(devices[name]) * (action == "up" and 1 or -1)
        if name == "rai0" and action == "up" then
            devices.rai1 = -24
            if not faults.mbss then devices.rai2 = -25 end
        end
        if name == "ra0" and action == "up" then
            elapsed = elapsed + (faults.cost or 0)
            if faults.primary_mbss then devices.ra1 = -24 end
        end
    elseif cmd == "rmmod mt_wifi" then
        record("unload")
        devices = {}
    elseif cmd == "modprobe mt_wifi" then
        record("probe")
        if not faults.primary then devices.ra0 = -21 end
        if not faults.delay then devices.rai0 = -22 end
        if not faults.missing then devices.rax0 = -23 end
    elseif cmd:match("^%(ubus ") then
        assert(cmd:match("9>&%- &$"))
        requests = requests + 1
        for op, name in cmd:gmatch("ubus call network.wireless (%w+) '([%w_]+)'") do
            record(op .. "/" .. name)
        end
    elseif cmd:match("^/usr/bin/8021xd ") then
        assert(cmd:match("9>&%-$"))
        record("dot1x")
    else
        assert(cmd:match("^iwpriv "), cmd)
    end
    return 0
end

local load = assert(loadfile("files/mtwifi-cfg/mtwifi_cfg"))
arg = {}
local function setup(count, radius)
    local cfg = {device = faults.target or "MT7990_1_2", config = {band = "5g", htmode = "EHT80",
        country = "CN", channel = 36}, interfaces = {}}
    for i = 0, count - 1 do
        local ap = {mode = "ap", ssid = "test" .. i, encryption = "none", mlo = false}
        if faults.peer and i == 0 then
            ap.mldgroup, ap.mlo, ap.network = 2, true, {"wan"}
        end
        if radius and i == 0 then
            ap.encryption, ap.auth_server, ap.ownip, ap.auth_secret =
                "wpa2", "192.0.2.1", "192.0.2.2", "test-radius"
        end
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "rai" .. i, config = ap}
    end
    cfg.mtwifi_primary = faults.primary_ready
    cfg.mtwifi_waiters = faults.waiters
    return mtwifi_cfg_setup(cfg)
end

local function test(name, fn)
    reset()
    load()
    fn()
    print("ok - " .. name)
end

test("split MLD keeps APs independent, then rejoins a coherent network", function()
    faults.peer = {device = "MT7990_1_1", mode = "ap", ssid = "test0",
        encryption = "none", mldgroup = "2", network = "lan"}
    assert(setup(2))
    assert(fields(target).MldGroup:match("^0;"))
    faults.peer.network = "wan"
    assert(setup(2))
    assert(fields(target).MldGroup:match("^2;"))
    faults.peer.ssid = "unrelated"
    assert(not setup(2))
end)

test("a Lua exception requires checked unwind even when the shell survives", function()
    local read, exit, decode = io.read, os.exit, package.loaded.cjson.decode
    local status
    arg = {"setup"}
    io.read = function() return "{}" end
    os.exit = function(code) status = code; error("exit") end
    package.loaded.cjson.decode = function()
        return {device = "MT7990_1_2", config = {}, interfaces = {}}
    end
    local band = package.loaded.l1dat_parser.device_band
    package.loaded.l1dat_parser.device_band = function() error("driver exception") end
    local completed = pcall(load)
    io.read, os.exit, package.loaded.cjson.decode = read, exit, decode
    package.loaded.l1dat_parser.device_band = band
    arg = {}
    assert(not completed and status == 78)
end)

local all = "ra0=1 rai0=1 rax0=1"
test("prefer main AP, skip confirmed setters, retry changed interface", function()
    devices.apclii0 = 14
    assert(mtwifi_cfg_whnat())
    expect(all)
    load()
    assert(mtwifi_cfg_whnat())
    expect("")
    devices.rai0 = 32
    assert(mtwifi_cfg_whnat())
    expect("rai0=1")
    devices.rai0 = -32
    assert(mtwifi_cfg_whnat())
    expect("apclii0=1")
end)

test("interrupted DAT publication to runtime handoff", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.interrupt = "0", "ra0"
    local ok, err = pcall(mtwifi_cfg_whnat)
    assert(not ok and err == "interrupted")
    for _, name in ipairs({"1", "b0", "b1", "b2"}) do
        assert(fields(config .. "mt7990." .. name .. ".dat").WHNAT == "0")
    end
    faults.interrupt = nil
    load()
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
end)

test("do not acknowledge unreadable flags, roll back and retry", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.flags = "0", "rax0"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 ra0=1 rai0=1")
    assert(fields(target).WHNAT == "1")
    faults.flags = nil
    load()
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
    assert(state.rax0 == "0")
end)

test("rollback after runtime failure and retry", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    local original = disk[target]
    desired, faults.setter = "0", "rax0"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0 " .. all)
    assert(disk[target] == original and state.ra0 == "1" and state.rai0 == "1")
    assert(mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0")
end)

test("a failed rollback does not strand later radios", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    desired, faults.setter, faults.rollback = "0", "rax0", "ra01"
    assert(not mtwifi_cfg_whnat())
    expect("ra0=0 rai0=0 rax0=0 " .. all)
    assert(state.ra0 == "0" and state.rai0 == "1")
    desired, faults.rollback = "1", nil
    assert(mtwifi_cfg_whnat())
    expect("ra0=1")
end)

test("uncached setters and explicit refresh", function()
    faults.cache = true
    for i = 1, 2 do assert(mtwifi_cfg_whnat()); expect(all) end
    faults.cache = nil
    assert(mtwifi_cfg_whnat())
    expect(all)
    assert(mtwifi_cfg_whnat(true))
    expect(all)
end)

test("radio restart with the same ifindex and unchanged siblings", function()
    assert(mtwifi_cfg_whnat())
    expect(all)
    assert(setup(1))
    expect("rai0/down rai0/up rai0=1")
    desired = "0"
    assert(setup(1))
    expect("rai0/down rai0/up ra0=0 rai0=0 rax0=0")
end)

test("secondary radios and BSS close before primary", function()
    devices.rax1, devices.rai1, devices.apclii0 = 14, 15, 16
    assert(mtwifi_cfg_down())
    expect("rax1/down rax0/down rai1/down apclii0/down rai0/down ra0/down")
end)

test("UCI aliases do not change the physical close order", function()
    faults.aliases = {MT7990_1_1 = "zzz", MT7990_1_2 = "b", MT7990_2 = "a"}
    load()
    assert(mtwifi_cfg_down())
    expect("rax0/down rai0/down ra0/down")
end)

local function remove_slot(name, slot, unwind)
    local getenv = os.getenv
    os.getenv = function(key)
        if key == "MTWIFI_REMOVED_SLOT" then return slot end
        return getenv(key)
    end
    load()
    os.getenv = getenv
    return mtwifi_cfg_down(name, unwind)
end

test("removed alias only tears down its saved unclaimed slot", function()
    faults.radios = {"MT7990_1_2", "MT7990_2"}
    assert(not remove_slot("zzz", "1:2"))
    assert(not remove_slot("zzz", "9:9"))
    assert(not remove_slot("zzz", "1:1", true))
    expect("")
    assert(remove_slot("zzz", "1:1"))
    expect("ra0/down")
end)

test("stale removal yields only to the same live UCI owner and physical slot", function()
    faults.aliases = {MT7990_1_1 = "zzz"}
    for _, unwind in ipairs({true, false}) do
        local ok, reason = remove_slot("zzz", "1:1", unwind)
        assert(not ok and reason == 79)
        assert(select(2, remove_slot("zzz", "1:2", unwind)) == nil)
    end
    expect("")
    local function readd(name, slot)
        local getenv = os.getenv
        os.getenv = function(key)
            if key == "MTWIFI_OWNER_SLOT" then return slot end
            return getenv(key)
        end
        load()
        os.getenv = getenv
        return mtwifi_cfg_down(name)
    end
    assert(not readd("zzz", "1:2"))
    assert(not readd("MT7990_1_1", "1:1"))
    faults.unreadable_uci = true
    assert(not readd("zzz", "1:1"))
    faults.unreadable_uci = false
    expect("")
    assert(readd("zzz", "1:1"))
    expect("ra0/down")
end)

test("never tear down a replacement owner or rely on unreadable UCI", function()
    faults.aliases = {MT7990_1_1 = "replacement"}
    assert(not remove_slot("zzz", "1:1"))
    assert(not remove_slot("MT7990_1_1", "1:1"))
    faults.radios, faults.unreadable_uci = {}, true
    assert(not remove_slot("zzz", "1:1"))
    expect("")
    faults.unreadable_uci = false
    assert(remove_slot("zzz", "1:1"))
    expect("ra0/down")
end)

test("never unload the driver if the active BSS state is unknown", function()
    faults.flags = "rax0"
    disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
    local original = disk[target]
    assert(not setup(3) and disk[target] == original)
    for _, op in ipairs(calls) do assert(op ~= "unload") end
end)

test("stop a global shutdown on a failed secondary", function()
    faults.flags = "rax0"
    assert(not mtwifi_cfg_down())
    expect("")
    faults.flags, faults.ifconfig = nil, "rai0/down"
    assert(not mtwifi_cfg_down())
    expect("rax0/down rai0/down")
    assert(devices.ra0 > 0)
end)

local function reload_primary()
    local path = config .. "mt7990.b0.dat"
    disk[path] = disk[path]:gsub("BssidNum=%d+", "BssidNum=1")
    local original = disk[path]
    local cfg = {device = "MT7990_1_1", config = {band = "2g", htmode = "EHT20",
        country = "CN", channel = 6}, interfaces = {}}
    for i = 0, 1 do
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "ra" .. i,
            config = {mode = "ap", ssid = "test" .. i, encryption = "none", mlo = false}}
    end
    local ok, reason = mtwifi_cfg_setup(cfg)
    assert(not ok and reason == 75 and disk[path] == original)
    assert(devices.ra0 > 0)
end

test("rollback leaves the untouched primary and siblings running", function()
    faults.flags = "rax0"
    reload_primary()
    expect("")
    assert(devices.rai0 > 0 and devices.rax0 > 0)
end)

test("only recover a sibling already stopped before a later error", function()
    faults.flags = "rai0"
    reload_primary()
    expect("rax0/down down/MT7990_2 up/MT7990_2")
    assert(devices.rai0 > 0)
end)

test("a partially started target is still cleaned up", function()
    faults.ifconfig = "rai1/up"
    local original = disk[target]
    assert(not setup(2) and disk[target] == original)
    expect("rai0/down rai0/up rai1/up rai0/down")
    assert(devices.rai0 < 0 and devices.ra0 > 0 and devices.rax0 > 0)
end)

for _, delay in ipairs({0, 3, 150, 151}) do
    test("target registration after " .. delay .. " ticks with disabled sibling absent", function()
        disabled, devices.rax0, faults.missing = true, -13, true
        if delay > 0 then faults.delay = delay end
        disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
        local original = disk[target]
        local ok = setup(3, true)
        local before = "rai0/down ra0/down unload probe ra0/up "
        assert(ticks == math.min(delay, 150))
        if delay <= 150 then
            assert(ok and fields(target).BssidNum == "3")
            expect(before .. "rai0/up rai1/up rai2/up dot1x ra0=1 rai0=1 reconf/MT7990_1_1")
        else
            assert(not ok and disk[target] == original)
            expect(before .. "reconf/MT7990_1_1")
        end
    end)
end

local function reload()
    disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
    local original = disk[target]
    local ok = setup(3)
    if not ok then assert(disk[target] == original) end
    return ok
end

local function logged(text)
    return table.concat(logs, "\n"):find(text, 1, true)
end

local before = "rax0/down rai0/down ra0/down unload probe "
local up = "ra0/up rai0/up rai1/up rai2/up rax0/up "
test("one ordered reconf batch, deferred admin-up and no claim about AP readiness", function()
    faults.radios = {"MT7990_2", "MT7990_1_2", "MT7990_1_1"}
    faults.primary, faults.flags_delay, faults.admin_delay = 1, 2, 4
    faults.carrier = "1"
    assert(reload() and requests == 1 and ticks == 4)
    expect(before .. up .. all .. " reconf/MT7990_1_1 reconf/MT7990_2")
    assert(logged("ra0 registered elapsed_ms=200") and logged("ra0 admin_up elapsed_ms=400"))
    assert(logged("carrier=1 ap_ready=unverified"))
end)

test("only previously active radios resume, with UCI aliases", function()
    faults.aliases = {MT7990_1_1 = "zzz", MT7990_2 = "a"}
    devices.rax0 = -13
    load()
    assert(reload() and ticks == 0)
    expect("rai0/down ra0/down unload probe ra0/up rai0/up rai1/up rai2/up ra0=1 rai0=1 reconf/zzz")
end)

test("do not wait on a disabled primary", function()
    faults.primary, faults.off = 200, "MT7990_1_1"
    devices.ra0 = -11
    assert(reload() and ticks == 0)
    expect("rax0/down rai0/down unload probe rai0/up rai1/up rai2/up rax0/up rai0=1 rax0=1 reconf/MT7990_2")
end)

test("reload a secondary without the primary UCI section", function()
    faults.radios = {"MT7990_1_2", "MT7990_2"}
    faults.primary, devices.ra0 = 200, -11
    load()
    assert(reload() and ticks == 0)
    expect("rax0/down rai0/down unload probe rai0/up rai1/up rai2/up rax0/up rai0=1 rax0=1 reconf/MT7990_2")
end)

for _, delay in ipairs({150, 151}) do
    test("shared primary, target and MBSS deadline at tick " .. delay, function()
        faults.primary, faults.delay, faults.mbss = 120, 144, delay
        assert(reload() == (delay == 150))
        assert(ticks == 150 and elapsed == 15000)
        if delay > 150 then
            assert(logged("rai2 timeout=registered elapsed_ms=15000"))
            assert(devices.ra0 > 0 and devices.rai0 < 0 and devices.rai1 < 0)
        end
    end)
end

test("elapsed time includes ifconfig and caps the final sleep", function()
    faults.cost, faults.delay = 14970, 2
    assert(not reload() and elapsed == 15000 and ticks == 1)
    assert(logged("rai0 timeout=registered"))
end)

test("admin up timeout prevents a secondary start even without procfs", function()
    faults.no_clock, faults.admin_delay = true, 151
    assert(not reload() and ticks == 150)
    assert(logged("ra0 timeout=admin_up"))
    expect(before .. "ra0/up down/MT7990_1_1 up/MT7990_1_1 down/MT7990_2 up/MT7990_2")
end)

test("unregistered active primary blocks the secondary", function()
    faults.primary = 151
    assert(not reload() and ticks == 150)
    expect(before .. "down/MT7990_1_1 up/MT7990_1_1 down/MT7990_2 up/MT7990_2")
end)

test("failed secondary shutdown never cycles the primary", function()
    faults.ifconfig = "rai0/down"
    assert(not reload() and devices.ra0 > 0)
    expect("rax0/down rai0/down down/MT7990_2 up/MT7990_2")
end)

test("do not replay a disabled or removed sibling AP", function()
    faults.off_ap = "MT7990_2"
    assert(reload() and devices.rax0 < 0)
    expect(before .. "ra0/up rai0/up rai1/up rai2/up ra0=1 rai0=1 reconf/MT7990_1_1 down/MT7990_2 up/MT7990_2")
    reset()
    faults.removed = "MT7990_2"
    assert(reload() and devices.rax0 < 0)
end)

test("late failure unwinds reopened secondary before target", function()
    faults.setter = "rai0"
    assert(not reload())
    assert(devices.ra0 > 0 and devices.rai0 < 0 and devices.rax0 < 0)
    assert(table.concat(calls, " "):find("rax0/down rai2/down rai1/down rai0/down", 1, true))
    assert(not disk["/var/run/mtwifi-reopened-rax0"])
end)

test("registered but inactive primary cannot release a secondary", function()
    devices.ra0 = -11
    disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
    local original = disk[target]
    local ok, reason = setup(3)
    assert(not ok and reason == 77 and disk[target] == original)
    assert(requests == 0 and ticks == 0 and devices.ra0 < 0 and devices.rai0 > 0)
    expect("")
end)

for _, change in ipairs({"station", "extra", "inactive"}) do
    test("changed primary defers before DAT publication or teardown: " .. change, function()
        local primary = "MT7990_1_1"
        faults[change] = primary
        disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
        local original = disk[target]
        local ok, reason = setup(3)
        assert(not ok and reason == 77 and disk[target] == original)
        assert(requests == 0 and ticks == 0 and devices.ra0 > 0 and devices.rai0 > 0)
        expect("")
        faults.primary_ready = primary
        ok, reason = setup(3)
        if change == "inactive" then
            assert(ok and devices.ra0 > 0 and devices.rai0 > 0)
        else
            assert(not ok and reason == 77 and disk[target] == original)
            expect("")
        end
    end)
end

test("netifd owns the changed primary and no waiter starts in its reload", function()
    faults.target = "MT7990_1_1"
    faults.waiters = { MT7990_1_2 = true, MT7990_2 = true }
    local path = config .. "mt7990.b0.dat"
    disk[path] = disk[path]:gsub("BssidNum=%d+", "BssidNum=1")
    local cfg = {device = faults.target, mtwifi_waiters = faults.waiters,
        config = {band = "2g", htmode = "EHT20", country = "CN", channel = 6}, interfaces = {}}
    for i = 0,1 do
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "ra" .. i, config = {mode = "ap",
            ssid = "test" .. i, encryption = "none", mlo = false}}
    end
    faults.primary_mbss = true
    assert(mtwifi_cfg_setup(cfg))
    expect(before .. "ra0/up ra1/up ra0=1")
    assert(requests == 0 and devices.ra0 > 0 and devices.rai0 < 0 and devices.rax0 < 0)
end)

test("late WHNAT error and failed secondary unwind block target cleanup", function()
    faults.setter, faults.unwind = "rai0", "rax0"
    disk[target] = disk[target]:gsub("BssidNum=4", "BssidNum=2")
    local original = disk[target]
    local ok, reason = setup(3)
    assert(not ok and reason == 78 and disk[target] == original)
    assert(logged("could not unwind MT7990_2") and requests == 0)
    assert(devices.ra0 > 0 and devices.rai0 > 0 and devices.rax0 > 0)
    assert(not table.concat(calls, " "):match("probe .*rai0/down"))
    assert(not mtwifi_cfg_down("MT7990_1_2", true) and devices.rai0 > 0)
    faults.unwind = nil
    assert(mtwifi_cfg_down("MT7990_2"))
    assert(mtwifi_cfg_down("MT7990_1_2", true) and devices.rai0 < 0)
end)

test("a failed unwind on the main radio returns a distinct error", function()
    faults.setter, faults.unwind, faults.primary_mbss = "ra0", "rai0", true
    local path = config .. "mt7990.b0.dat"
    disk[path] = disk[path]:gsub("BssidNum=%d+", "BssidNum=1")
    local original = disk[path]
    local cfg = {device = "MT7990_1_1", config = {band = "2g", htmode = "EHT20",
        country = "CN", channel = 6}, interfaces = {}}
    for i = 0,1 do
        cfg.interfaces[tostring(i)] = {mtwifi_ifname = "ra" .. i, config = {mode = "ap",
            ssid = "test" .. i, encryption = "none", mlo = false}}
    end
    local ok, reason = mtwifi_cfg_setup(cfg)
    assert(not ok and reason == 78 and disk[path] == original)
    assert(logged("could not unwind MT7990_1_2") and requests == 0)
    assert(devices.rax0 < 0 and devices.rai0 > 0 and devices.ra0 > 0)
    assert(not table.concat(calls, " "):match("probe .*ra0/down"))
    assert(not mtwifi_cfg_down(cfg.device, true) and devices.ra0 > 0)
end)

test("reconf handoff is one-shot and tied to the live ifindex", function()
    assert(setup(1))
    calls = {}
    local path = "/var/run/mtwifi-reopened-rai0"
    disk[path] = "rai0=12"
    assert(setup(1) and not disk[path])
    expect("")
    assert(setup(1))
    expect("rai0/down rai0/up rai0=1")
    disk[path] = "rai0=41"
    assert(setup(1))
    expect("rai0/down rai0/up rai0=1")
end)

local fd = assert(open(base .. "../mt7992/l1profile.dat"))
local dual = fd:read("*a")
fd:close()

test("dual band without a band hint and with reversed frequencies", function()
    faults.radios = {"MT7992_1_2", "MT7992_1_1"}
    for _, band in ipairs({"", "\nINDEX0_band=5g;2g\n"}) do
        faults.l1 = dual .. band
        devices.ra0, devices.rai0 = 11, 12
        load()
        assert(mtwifi_cfg_down() and devices.rax0 > 0)
        expect("rai0/down ra0/down")
    end
end)

test("single radio with missing optional band metadata", function()
    faults.l1 = dual:gsub(";[^\n]+", "")
    faults.radios = {"MT7992_1"}
    load()
    assert(mtwifi_cfg_down() and devices.rai0 > 0)
    expect("ra0/down")
end)

test("legacy DBDC uses its own primary and leaves an identical card alone", function()
    local first = dual:gsub("INDEX0_init_path=[^\n]+", ""):gsub("=ra0;rai0", "=zz0;zzi0")
        :gsub("=ra;rai", "=zz;zzi")
    local second = dual:gsub("INDEX0", "INDEX1"):gsub("INDEX1_init_path=[^\n]+", "")
        :gsub("mt7992.b0.dat", "dbdc1.dat"):gsub("mt7992.b1.dat", "dbdc2.dat")
    faults.l1 = first .. "\n" .. second
    faults.radios = {"MT7992_1_1", "MT7992_1_2", "MT7992_2_1", "MT7992_2_2"}
    faults.target, faults.zero = "MT7992_2_2", 3
    devices.zz0, devices.zzi0 = 31, 32
    disk[config .. "dbdc1.dat"] = disk[config .. "mt7990.b0.dat"]
    disk[config .. "dbdc2.dat"] = disk[target]:gsub("WdsEnable=[^\n]+", "WdsEnable=0")
    load()
    assert(setup(1))
    expect("rai0/down ra0/down ra0/up ra0/down ra0/up rai0/up reconf/MT7992_2_1")
    assert(ticks == 3 and devices.zz0 == 31 and devices.zzi0 == 32)
end)
