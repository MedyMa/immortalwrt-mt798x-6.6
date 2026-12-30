#!/usr/bin/lua
-- Local interface between the inform client and the WEXT manager.
local json, uci, ubus = require("cjson"), require("uci"), require("ubus")
local l1, defs = require("l1dat_parser"), require("mtwifi_defs")
local fs = require("nixio.fs")
local multi_user
local function mu()
    if not multi_user then multi_user = dofile("/usr/lib/be14-ucg/multi_user.lua") end
    return multi_user
end
local fields = {"ssid", "encryption", "key", "ieee80211w", "hidden", "isolate"}
local policy_fields = {"bss_transition", "uapsd", "dtim_period", "wpa_group_rekey", "macfilter", "maclist",
    "macfile", "sae_anti_clogging", "sae_sync", "beacon_ap_name", "prefer_5ghz"}
local bus = assert(ubus.connect())
local req = json.decode(io.read("*a"))
local cursor = uci.cursor(nil, arg[1])
local config = assert(cursor:get_all("be14_ucg", "main"))
local automatic = config.auto_provision == "1"
assert(config.enabled == "1" or req.op == "overview" or req.op == "stage_direct", "agent disabled")

local function call(obj, method, data)
    return bus:call(obj, method, data or {}) or {}
end

local function network_status(name)
    assert(type(name) == "string" and name:match("^[%w_]+$"), "invalid network")
    local iface = call("network.interface." .. name, "status")
    local dev = iface.l3_device or iface.device
    if dev and dev:match("^[%w_.-]+$") then return iface, dev end
    return iface, nil
end

local function device_mac(dev)
    local value = dev and fs.readfile("/sys/class/net/" .. dev .. "/address")
    return value and value:match("%S+")
end

-- Existing installations used the management network for their dedicated APs.
local provision_net = config.provision_network
if not provision_net or provision_net == "" then provision_net = config.management_network end
local previous = req.applied_binding
local previous_networks = {}
if previous and req.applied_url == config.inform_url and previous[1] == config.wlan_id
        and previous[2] == true and type(previous[4]) == "table" then
    for _, row in ipairs(previous[4]) do
        previous_networks[row[3]] = {band=row[1], device=row[2], network=previous[3]}
    end
end

local function same_option(a, b)
    if type(a) ~= "table" or type(b) ~= "table" then return a == b end
    if #a ~= #b then return false end
    for i, v in ipairs(a) do if v ~= b[i] then return false end end
    return true
end

local function selected()
    local selected = {}
    local names = config.section or {}
    if type(names) == "string" then names = {names} end
    for _, name in ipairs(names) do
        assert(name:match(automatic and "^[%w_]+$" or "^be14_ucg_[%w_]+$") and not selected[name], "invalid local AP binding")
        selected[name] = true
    end
    return selected
end

local codes = { ["2g"] = "ng", ["5g"] = "na", ["6g"] = "6e" }
local radio_names = { ng = "wifi0", na = "wifi1", ["6e"] = "wifi2" }

-- netifd status is observation, not configuration. A failed query, a
-- missing radio, or an incomplete interface inventory is not a down radio
-- or an empty association list.
local function iface_disabled(value)
    -- netifd also accepts the common UCI spellings beyond mtwifi_defs' "1".
    local text = type(value) == "string" and value:lower()
    return defs.disabled(value) or text == "true" or text == "yes" or text == "on"
end

-- The agent can also run alongside pre-r43 wireless packages.
local function allows_mlo(cap)
    return cap == nil or cap == "" or (type(cap) == "string" and cap:upper() == "EHT")
end

local function controller_mlo(c)
    return c.be14_ucg_managed == "1" and type(c.be14_ucg_mlo) == "string" and c.be14_ucg_mlo ~= ""
        and c.mldgroup == "1" and not iface_disabled(c.mlo)
end

-- Only export the old SSID and member count, never the restoration blob.
local function report_origin(ap, c, device)
    if type(c.mtk_mlo_origin) ~= "string" then return end
    local ok, rec = pcall(json.decode, c.mtk_mlo_origin)
    if not ok or type(rec) ~= "table" or rec.ssid ~= ap.essid or (rec.count ~= 2 and rec.count ~= 3)
        or type(rec.member) ~= "table" or rec.member.section ~= ap.section or rec.member.device ~= device
        or type(rec.member.identity) ~= "table" or rec.member.identity.device ~= device
        or type(rec.original) ~= "table" then return end
    local old = rec.original.ssid
    if type(old) == "table" and old.present == true and type(old.value) == "string"
        and #old.value >= 1 and #old.value <= 32 and not old.value:find("[%z\r\n]") then
        ap.original_essid, ap.original_members = old.value, rec.count
    end
end

local function group_reserved()
    local path = "/etc/mtwifi-cfg/mlo-groups.json"
    if not fs.stat(path) then return false end
    local ok, state = pcall(json.decode, fs.readfile(path) or "")
    if not ok or type(state) ~= "table" or type(state.groups) ~= "table" then return true end
    for _, record in pairs(state.groups) do
        -- An old CLI journal can outlive a native LuCI close. Only release
        -- a fully restored member or a later standalone rename, never a
        -- pending recovery. Old wireless packages still require an exact match.
        if type(record) ~= "table" or record.phase ~= "applied" or type(record.members) ~= "table"
            or #record.members < 2 or type(record.original) ~= "table" then return true end
        for _, m in ipairs(record.members) do
            if type(m) ~= "table" or type(m.section) ~= "string" then return true end
            local original = record.original[m.section]
            if type(original) ~= "table" or cursor:get("wireless", m.section) ~= "wifi-iface" then return true end
            for _, key in ipairs({"ssid", "mldgroup", "mlo"}) do
                local f = original[key]
                if type(f) ~= "table" or type(f.present) ~= "boolean"
                    or (f.present and type(f.value) ~= "string") then return true end
                if cursor:get("wireless", m.section, key) ~= (f.present and f.value or nil)
                    and not (key == "ssid" and defs.standalone_rename
                        and defs.standalone_rename(cursor, m, record)) then return true end
            end
        end
    end
    return false
end

-- rpcd uses a separate delta directory per session. A plain UCI cursor
-- cannot see a local MLO group between Save and Apply. Check only on writes.
local function pending_local_group()
    local root = "/var/run/rpcd/"
    local dirs = fs.dir(root)
    if not dirs then return false end
    for dir in dirs do
        if dir:match("^uci%-%w+$") and fs.stat(root .. dir .. "/wireless") then
            local pending = uci.cursor(nil, root .. dir)
            local busy = false
            pending:foreach("wireless", "wifi-iface", function(v)
                if v.mode == "ap" and not controller_mlo(v) and (v.mtk_mlo_origin
                    or (tonumber(v.mldgroup) or 0) > 0
                    or ((not v.mldgroup or v.mldgroup == "") and iface_disabled(v.mlo))) then
                    busy = true
                end
            end)
            if busy then return true end
        end
    end
    return false
end

local function profile_group(dev, iface, profile, ssid)
    local slot = iface and tonumber(iface:match("^" .. dev.ext_ifname .. "(%d+)$"))
    if not slot or not profile then return end
    local text = "\n" .. profile
    if ssid and text:match("\nSSID" .. (slot + 1) .. "=([^\r\n]*)") ~= ssid then return end
    local tokens = text:match("\nMldGroup=([^\r\n]+)")
    if not tokens then return end
    for value in (tokens .. ";"):gmatch("([^;]*);") do
        if slot == 0 then return value end
        slot = slot - 1
    end
end

local function profile_policy(dev, iface, profile, ssid)
    local slot = iface and tonumber(iface:match("^" .. dev.ext_ifname .. "(%d+)$"))
    if not slot or not profile then return {} end
    local text = "\n" .. profile
    local function field(key) return text:match("\n" .. key .. "=([^\r\n]*)") end
    if field("SSID" .. (slot + 1)) ~= ssid then return {} end
    local function token(key)
        local pos = 0
        for v in ((field(key) or "") .. ";"):gmatch("([^;]*);") do
            if pos == slot then return v end
            pos = pos + 1
        end
    end
    local actual = {bss_transition=token("WNMEnable"), dtim_period=token("DtimPeriod"),
        sae_anti_clogging=token("SaeAntiClogging"), sae_sync=token("SaeSync"),
        prefer_5ghz=token("Prefer5GHz"), beacon_ap_name=field("BeaconApName" .. (slot + 1))}
    if field("UAPSDCapable") then actual.uapsd = token("UAPSDCapable")
    else actual.uapsd = token("APSDCapable") end
    local method = token("RekeyMethod")
    actual.wpa_group_rekey = method == "DISABLE" and "0" or method == "TIME" and token("RekeyInterval") or nil
    actual.macfilter = ({["0"]="disable", ["1"]="allow", ["2"]="deny"})[field("AccessPolicy" .. slot)]
    local list = field("AccessControlList" .. slot)
    if list and list ~= "" then
        actual.maclist = {}
        for addr in list:gmatch("[^;]+") do actual.maclist[#actual.maclist + 1] = addr:lower() end
    end
    return actual
end

local function dbm(value)
    if type(value) ~= "number" then return end
    -- rpcd serializes dBm in a 32-bit ubus integer.
    if value >= 2^31 then value = value - 2^32 end
    if value % 1 == 0 and value < 0 and value >= -128 then return value end
end

local function label(value)
    if type(value) == "string" and #value <= 96 and value:find("%S") and not value:find("[%c<>]") then
        return value
    end
end

local function identities()
    local hosts = {}
    for mac, host in pairs(call("luci-rpc", "getHostHints")) do hosts[mac:lower()] = host end
    return hosts
end

-- A per-direction rate sample, not a station capability or negotiated maximum.
local phy_codes = {ht={4, "is_11n"}, vht={5, "is_11ac"}, he={6, "is_11ax"}, eht={7, "is_11be"}}
-- Network 11.1.61 decodes the station chwidth as TOTAL MHz; code 4 is
-- 240 MHz, not split 80+80. There is no split-layout inform code.
local channel_width_code = {[20]=0, [40]=1, [80]=2, [160]=3, [240]=4, [320]=5}
local other_width = {[1]=true, [2]=true, [4]=true, [5]=true, [8]=true, [10]=true, [16]=true}
local function sampled_width(stats)
    local mhz, layout = stats.mhz, stats.width_layout
    if not (channel_width_code[mhz] or other_width[mhz]) then return end
    if mhz ~= 160 then return mhz, tostring(mhz) end
    -- Generic rates can fold split 80+80 into 160. Only retain explicit
    -- directional metadata; the AP configuration is never station evidence.
    if layout == "160" or layout == "80+80" then return mhz, layout end
    return mhz
end
local function sampled_phy(stats)
    -- The driver decodes the mode independently of rate/MCS/NSS validity.
    -- A missing bitrate must not erase a known mode, including at MCS 0.
    local code
    for field, mode in pairs(phy_codes) do
        if stats[field] == true or stats[field] == 1 then
            if code then return nil, true end
            code = mode
        end
    end
    return code
end

local function station_table(stations, hosts, ap)
    local rows, seen = {}, {}
    for _, sta in ipairs(stations) do
        local mac = type(sta.mac) == "string" and sta.mac:lower() or ""
        -- Preserve duplicate evidence for InformIdentity.finish(). Picking
        -- the first row can attach a stale PHY sample to the current peer.
        if mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") and mac ~= "00:00:00:00:00:00"
            and tonumber(mac:sub(1, 2), 16) % 2 == 0
            and (req.op == "snapshot" or req.op == "overview" or not seen[mac]) then
            seen[mac] = true
            local host = hosts[mac] or {}
            local override = label(cursor:get("be14_ucg", "client_" .. mac:gsub(":", ""), "model"))
            local row = {mac=mac, vap_name=ap.name, radio=ap.radio, channel=ap.channel,
                uptime=sta.connected_time, signal=dbm(sta.signal), noise=dbm(sta.noise),
                ip=(host.ipaddrs or {})[1], hostname=label(host.name),
                device_name=override, model_source=override and "manual"}
            if req.op == "snapshot" and (ap.standalone or ap.lan_primary)
                and ap.inform_binding == "local"
                and type(sta.inactive) == "number" and type(row.uptime) == "number"
                and sta.inactive >= 0 and sta.inactive <= row.uptime * 1000 then
                ap.local_idle = ap.local_idle or {}
                ap.local_idle[mac] = math.floor(sta.inactive / 1000)
            end
            if #(host.ip6addrs or {}) > 0 then row.ipv6 = host.ip6addrs end
            -- Older iwinfo versions may wrap an out-of-range noise floor
            -- or report signal == noise when the SNR query failed.
            if row.signal and row.signal <= -127 then row.signal = nil end
            if ap.identity_network and type(sta.noise) == "number" and sta.noise > 0 and sta.noise <= 127
                and type(sta.tx) == "table" and sta.tx.bytes == 0 and sta.tx.rate == 0 and sta.tx.mhz == 0 then
                row.signal = nil
            end
            if row.signal and row.noise and row.signal > row.noise then
                row.rssi = row.signal - row.noise
            else
                row.noise = nil
            end
            local widths = {}
            for _, dir in ipairs({"rx", "tx"}) do
                local stats = sta[dir] or {}
                row[dir .. "_bytes"] = stats.bytes
                row[dir .. "_packets"] = stats.packets
                local mode, contradictory = sampled_phy(stats)
                -- MTK clears rate, NSS and MCS together on an invalid HE/EHT
                -- tuple. A real MCS 0 can still be present without a bitrate.
                local unknown = req.op == "snapshot" and mode and mode[1] >= 6
                    and stats.nss == 0 and stats.rate == 0 and stats.mcs == 0
                if stats.mcs and not unknown then row[dir .. "_mcs"] = stats.mcs end
                if type(stats.nss) == "number" and stats.nss > 0 then row[dir .. "_nss"] = stats.nss end
                if mode then
                    row[mode[2]] = true
                    if req.op == "overview" then row[dir .. "_wifi"] = mode[1] end
                end
                -- rpcd emits zero without a PHY sample. Older WEXT tables
                -- can also decode an empty rate word as legacy CCK 1 Mbit/s.
                local rate = stats.rate
                if not contradictory and type(rate) == "number" and rate > 0 and rate % 1 == 0
                    and (ap.radio == "ng" or mode or rate ~= 1000) then
                    row[dir .. "_rate"] = rate
                elseif req.op == "overview" and not contradictory and rate == 0 then
                    local issue = stats.rate_issue
                    if issue == "invalid_cck" and not mode then
                        row[dir .. "_rate_issue"] = issue
                    elseif (issue == "mu_no_ru" or issue == "tb_no_ru") and mode and mode[1] >= 6 then
                        row[dir .. "_rate_issue"] = issue
                    end
                end
                -- A tagged PHY sample can carry a real width without usable
                -- kbps (e.g. MU lacking RU size or EHT DUP). An untagged
                -- zero WEXT word and genuine 1 Mbps CCK are indistinguishable.
                if not contradictory and (mode or (row[dir .. "_rate"] and rate ~= 1000)) then
                    local mhz, layout = sampled_width(stats)
                    widths[dir] = mhz
                    if req.op == "overview" then
                        row[dir .. "_width_mhz"], row[dir .. "_width_layout"] = mhz, layout
                        if dir == "rx" and mode and mode[1] == 7 and mhz == 320
                            and stats.allocation_mhz == 240 and row.rx_rate then
                            row.rx_allocation_mhz = 240
                        end
                    end
                end
            end
            -- Network accepts one width and stream count per link. Only
            -- publish a common value supported by both directional samples.
            if widths.rx and widths.rx == widths.tx then row.chwidth = channel_width_code[widths.rx] end
            if row.rx_rate and row.tx_rate and row.rx_nss == row.tx_nss then row.nss = row.rx_nss end
            rows[#rows+1] = row
        end
    end
    return rows
end

-- Only try once, inside the identity census. A second query may see
-- an accepted uplink vector or a decodable SU transmission. Never
-- combine an allocation with another sample's MCS, width or streams.
local function missing_ru(sample)
    if type(sample) ~= "table" or sample.rate ~= 0 then return false end
    local mode = sampled_phy(sample)
    return mode and mode[1] == 7 and
        (sample.rate_issue == "mu_no_ru" or sample.rate_issue == "tb_no_ru")
end

local function retry_rates(ap, stations)
    if not ap.identity_network or #stations == 0 then return end
    local by_mac, needed = {}, false
    for _, sta in ipairs(stations) do
        if type(sta.mac) ~= "string" or by_mac[sta.mac] then return end
        by_mac[sta.mac] = sta
        needed = needed or missing_ru(sta.rx) or missing_ru(sta.tx)
    end
    if not needed then return end
    local ok, reply = pcall(call, "iwinfo", "assoclist", {device=ap.name})
    local fresh = ok and type(reply) == "table" and reply.results
    if type(fresh) ~= "table" or #fresh ~= #stations then return end
    local seen = {}
    for _, sta in ipairs(fresh) do
        if type(sta) ~= "table" then return end
        local old = by_mac[sta.mac]
        if not old or seen[sta.mac] or type(old.connected_time) ~= "number" or
            type(sta.connected_time) ~= "number" or sta.connected_time < old.connected_time or
            sta.connected_time > old.connected_time + 1 then return end
        seen[sta.mac] = true
    end
    for _, sta in ipairs(fresh) do
        local old = by_mac[sta.mac]
        for _, dir in ipairs({"rx", "tx"}) do
            local sample = sta[dir]
            if missing_ru(old[dir]) and type(sample) == "table" and not sample.rate_issue and
                type(sample.rate) == "number" and sample.rate > 0 and sample.rate <= 2147483647 and
                sample.rate % 1 == 0 then
                local mode = sampled_phy(sample)
                if mode and mode[1] == 7 then
                    sample.bytes, sample.packets = old[dir].bytes, old[dir].packets
                    old[dir] = sample
                end
            end
        end
    end
end

-- A driver assigns AP indices in UCI order. Insert or enable only after the last
-- active AP, so existing BSSes keep their interface names and primary BSSID.
local function secondary_slots(name, code, dev, radio, live)
    local aps, last, main_live = {}, 0, false
    cursor:foreach("wireless", "wifi-iface", function(c)
        if c.device == name and c.mode == "ap" then
            aps[#aps+1] = c
            if not defs.disabled(c.disabled) then last = #aps end
            if live[c[".name"]] and live[c[".name"]].ifname == dev.main_ifname then main_live = true end
        end
    end)
    local options, managed, active, first = {}, {}, 0, nil
    for index, c in ipairs(aps) do
        if not defs.disabled(c.disabled) then
            active = active + 1
            first = first or index
        end
    end
    local spare = radio.up and main_live and active < defs.max_mbssid and
        fs.stat("/sys/class/net/" .. dev.ext_ifname .. active) ~= nil
    for index, c in ipairs(aps) do
        local section = c[".name"]
        local network = c.network
        if type(network) == "table" and #network == 1 then network = network[1] end
        if not c[".anonymous"] and not c.be14_direct and (network == nil or type(network) == "string") and
                (c.mldgroup == nil or c.mldgroup == "0" or controller_mlo(c)) and not iface_disabled(c.mlo) then
            local owned = c.be14_ucg_managed == "1"
            local running = live[section]
            local prior = previous_networks[section]
            local known_network = network == provision_net or
                (prior and prior.band == code and prior.device == name and network == prior.network)
            managed[section] = owned and known_network and first and index > first
                and (not running or running.ifname ~= dev.main_ifname)
            if (managed[section] and running) or
                    (spare and index > last and defs.disabled(c.disabled)) then
                options[section] = {section=section, band=code, ssid=c.ssid}
            end
        end
    end
    local new = "be14_ucg_auto_" .. code
    if spare and not cursor:get("wireless", new) then
        options[new] = {section=new, band=code, create=true}
    end
    return options, new, managed, spare
end

-- netifd can put several logical interfaces (often wan and wan6) on one bridge.
local function address_services(net, iface, dev)
    local conflicts = {}
    local enabled = {["1"]=true, on=true, yes=true, ["true"]=true, enabled=true}
    local main_dhcp = false
    cursor:foreach("dhcp", "odhcpd", function(c)
        if c.maindhcp ~= nil then main_dhcp = enabled[c.maindhcp] end
    end)
    cursor:foreach("dhcp", "dhcp", function(s)
        local name = s.interface or s[".name"]
        if type(name) ~= "string" or name == "" then return end
        local owner = name == net and iface or call("network.interface." .. name, "status")
        if (owner.l3_device or owner.device) ~= dev then return end

        local row = {interface=name}
        -- dnsmasq creates IPv4 ranges only for static networks with an IPv4 subnet.
        -- Its ignore flag does not turn off odhcpd's explicitly configured services.
        local addr = (owner["ipv4-address"] or {})[1]
        local pool = s.interface and owner.proto == "static" and addr and addr.address and
            not enabled[s.ignore] and s.dhcpv4 ~= "disabled"
        if pool or (main_dhcp and s.dhcpv4 == "server") then row.dhcpv4 = "server" end
        for _, key in ipairs({"ra", "dhcpv6"}) do
            local mode = s[key]
            -- A relay master listens upstream. A downstream hybrid may act as a server.
            if mode == "server" or (not enabled[s.master] and (mode == "hybrid" or mode == "relay")) then
                row[key] = mode
            end
        end
        if row.dhcpv4 or row.ra or row.dhcpv6 then conflicts[#conflicts+1] = row end
    end)
    return conflicts
end

-- This classification is intentionally narrower than all supported WLANs. A
-- configured enterprise/dynamic, ambiguous, or unapplied network is not a
-- static cross-VAP identity domain. Never return keys or RADIUS attributes.
local fixed_security = {
    sae=true, ["sae+ccmp"]=true, ["sae+gcmp"]=true, ["sae+ccmp256"]=true, ["sae+gcmp256"]=true,
    ["sae-mixed"]=true, ["sae-mixed+ccmp"]=true, psk2=true, ["psk2+ccmp"]=true, ["psk2+aes"]=true,
    owe=true, ["owe+ccmp"]=true,
}
local function fixed_network(cfg, applied, ordinary)
    if type(cfg) ~= "table" or type(applied) ~= "table" or cfg.encryption ~= applied.encryption
        or not (fixed_security[cfg.encryption] or (ordinary and cfg.encryption == "none")) then return end
    local function one(s)
        for k, v in pairs(s) do
            if type(k) == "string" and (k:lower():find("vlan", 1, true) or k:lower():find("radius", 1, true)
                or k == "auth_server" or k == "auth_servers" or k == "wpa_psk_file" or k == "wpa_psk_radius"
                or k == "hostapd_options" or k == "hostapd_bss_options" or k == "psk_file" or k == "sae_password" or k == "sae_password_file" or k == "ppsk"
                or k == "per_sta_vif" or k == "wds" or k == "mwds" or k == "mac_repeater") then
                -- For inform, accept the same explicit disabled state as L3
                -- only when netifd independently confirms the boolean.
                local off = (ordinary or req.op == "snapshot") and k == "mac_repeater"
                    and v == "false" and applied[k] == false
                if not off and v ~= "0" and v ~= 0 and v ~= false and v ~= "" then return end
            end
        end
        local n = s.network
        if type(n) == "table" and #n == 1 then n = n[1] end
        if type(n) == "string" and n:match("^[%w_%-]+$") then return n end
    end
    local a, b = one(cfg), one(applied)
    if a and a == b then return a end
end

-- Cache per snapshot only. A network status outage is not evidence that
-- the BSS went away. Never authorize addresses with a configured device.
local function network_evidence(name)
    local ok, state = pcall(bus.call, bus, "network.interface." .. name, "status", {})
    if not ok or state == nil then state = {} end
    if type(state) ~= "table" or (next(state) and state.up ~= true)
        or (state.pending ~= nil and state.pending ~= false)
        or (state.disabled ~= nil and state.disabled ~= false)
        or (state.available ~= nil and state.available ~= true) then return false end

    local device = state.device
    if req.op == "snapshot" then
        local read, configured = pcall(cursor.get, cursor, "network", name, "device")
        local known, disabled = pcall(cursor.get, cursor, "network", name, "disabled")
        if not read or not known or iface_disabled(disabled) then return false end
        -- A previous L3 device may linger across migration to another bridge.
        -- Resolve contradictions before considering *either* kind of proof.
        if device ~= nil and configured ~= nil and device ~= configured then return false end
        if device == nil then device = configured end
        if device ~= nil and state.l3_device ~= nil and device ~= state.l3_device then return false end
    end
    if state.l3_device ~= nil then
        if type(state.l3_device) ~= "string" or state.l3_device == "" then return false end
        return {address=state.l3_device}
    end
    if req.op ~= "snapshot" or type(device) ~= "string" or not device:match("^[%w_.-]+$") then return false end
    return {bridge=device}
end

local function known_non_ap(mode)
    return mode == "sta" or mode == "mesh" or mode == "adhoc" or mode == "monitor" or mode == "wds"
end

local function radio_inventory(status, name, prefix)
    local raw = type(status) == "table" and status[name]
    if type(raw) ~= "table" or type(raw.up) ~= "boolean" then return {}, {}, true end
    local radio = {up=raw.up, config=type(raw.config) == "table" and raw.config or nil,
        pending=raw.pending, setup_failed=raw.setup_failed, retry_setup_failed=raw.retry_setup_failed,
        teardown_failed=raw.teardown_failed}
    local uncertain = (raw.pending ~= nil and raw.pending ~= false) or (raw.setup_failed ~= nil and raw.setup_failed ~= false)
        or (raw.retry_setup_failed ~= nil and raw.retry_setup_failed ~= false)
        or (raw.teardown_failed ~= nil and raw.teardown_failed ~= false)
    if not radio.up then
        -- netifd reports up=false even while cleanup or setup is unfinished.
        if uncertain then radio.up = nil end
        return radio, {}, uncertain
    end
    local live, blocked, names, list = {}, {}, {}, raw.interfaces
    if type(list) ~= "table" then return radio, live, true end
    local entries, last = 0, 0
    for idx, vif in pairs(list) do
        entries = entries + 1
        if type(idx) == "number" and idx > last then last = idx end
        if type(idx) ~= "number" or idx < 1 or idx % 1 ~= 0 or type(vif) ~= "table" then
            uncertain = true
        else
            local mode = type(vif.config) == "table" and vif.config.mode
            if known_non_ap(mode) then
                -- STA/mesh/etc. sections are outside the AP inventory whether
                -- or not netifd assigned them an interface name.
            elseif type(vif.ifname) ~= "string" or vif.ifname == "" then
                -- An AP or unclassified section without an ifname may be a
                -- missing BSS, so the association list is incomplete.
                uncertain = true
            elseif vif.ifname:match("^" .. prefix .. "%d+$") then
                local section = vif.section
                if type(section) ~= "string" or section == "" then
                    uncertain = true
                elseif blocked[section] or live[section] or names[vif.ifname] then
                    uncertain = true
                    blocked[section], live[section] = true, nil
                    local other = names[vif.ifname]
                    if other then blocked[other], live[other] = true, nil end
                    names[vif.ifname] = section
                elseif vif.config ~= nil and type(vif.config) ~= "table" then
                    uncertain = true
                    blocked[section] = true
                else
                    live[section], names[vif.ifname] = vif, section
                end
            else
                -- A named but unexpected interface can still be an AP. Do
                -- not silently treat it as an empty, complete AP inventory.
                uncertain = true
            end
        end
    end
    return radio, live, uncertain or entries ~= last
end

local function snapshot()
    local profile = assert(l1.load_l1_profile(l1.L1_DAT_PATH))
    local status = call("network.wireless", "status")
    local measuring = (req.op == "overview" or req.op == "snapshot") and req.stations ~= false
    local vap_inventory_incomplete = false
    local radios, aps, bindings, candidates = {}, {}, {}, {}
    local slots, other_ssids, direct_radios = {}, {}, {}
    local mlo_members = {}
    local hosts, need_models
    local networks = {}
    local owned = selected()
    local stale_mlo = {}
    -- This boot only. Never reconstruct a group just detached by S18
    -- from the restored schedule or an immediate controller replay.
    local recovered = automatic and config.wlan_id and config.wlan_id ~= ""
        and fs.readfile("/var/run/be14-ucg-mlo-recovered") == config.wlan_id .. "\n"
    local mlo_busy = automatic and (recovered or group_reserved()) or false
    for name, dev in pairs(profile.devname_ridx) do
        local band = l1.device_band(dev)
        local code = codes[band]
        if dev.INDEX == "MT7990" and code then
            assert(not radios[code], "ambiguous BE14 radio")
            local radio, live, incomplete, up
            if measuring then
                radio, live, incomplete = radio_inventory(status, name, dev.ext_ifname)
                up = radio.up
            else
                -- Leave the configuration/provisioning snapshot contract unchanged.
                radio, live = status[name] or {}, {}
                up = radio.up == true
                for _, vif in ipairs(radio.interfaces or {}) do
                    if radio.up and vif.ifname and vif.ifname:match("^" .. dev.ext_ifname .. "%d+$") then
                        live[vif.section] = vif
                    end
                end
            end
            local row = { name = radio_names[code], radio = code, up = up,
                incomplete_associations = incomplete or nil,
                ifname = dev.main_ifname, applied_htmode = (radio.config or {}).htmode }
            -- Older LuCI consumers index up directly. Keep explicit null only
            -- in the local overview, never label an unreadable radio down.
            if req.op == "overview" and row.up == nil then row.up = json.null end
            if type(row.applied_htmode) ~= "string" then row.applied_htmode = nil end
            local eht = (row.applied_htmode or ""):match("^EHT") ~= nil
            radios[code] = row
            local main = radio.up and call("iwinfo", "info", {device=dev.main_ifname}) or {}
            row.channel, row.tx_power = main.channel, main.txpower
            row.frequency, row.country = main.frequency, main.country
            row.live_htmode = main.htmode
            local unseen = {}
            for section in pairs(live) do unseen[section] = true end
            local dat, mu_profile
            local function radio_profile()
                if dat == nil then dat = fs.readfile(dev.profile_path) or false end
                return dat or nil
            end
            if req.op == "overview" and req.radio_details and next(live) then
                local profile = radio_profile()
                mu_profile = mu().profile(profile, row.applied_htmode)
                -- Report only the configured edge mask, never infer active
                -- subchannels from the nominal 320 MHz operating width.
                if code == "6e" and profile and (row.applied_htmode or ""):match("^EHT320") then
                    local value = ("\n" .. profile):match("\nEht240Bitmap=(%d+)\r?\n")
                    if value == "61440" or value == "15" then
                        row.puncture_config = tonumber(value)
                    end
                end
                if eht then
                    local policy = {}
                    for _, key in ipairs({"eht_emlsr", "eht_eml_timeout", "eht_eml_omn", "eht_t2lm"}) do
                        local value = tonumber(radio.config[key])
                        if value and value >= 0 and value % 1 == 0 and
                           (value <= 1 or (key == "eht_eml_timeout" and value <= 10) or
                            (key == "eht_t2lm" and value == 3)) then policy[key] = value end
                    end
                    if next(policy) then row.mlo_policy = policy end
                end
            end
            local options, new, managed = {}, nil, {}
            if automatic or req.op == "overview" then
                local spare
                options, new, managed, spare = secondary_slots(name, code, dev, radio, live)
                if req.direct and spare then direct_radios[code] = name end
                for _, option in pairs(options) do slots[#slots+1] = option end
            end
            cursor:foreach("wireless", "wifi-iface", function(c)
                if c.mode ~= "ap" then return end
                local section, device = c[".name"], c.device
                -- netifd also accepts list device. Only observe an unbound local
                -- singleton. Never broaden slot selection or provisioning.
                local listed = type(device) == "table"
                if automatic and (device == name or (listed and device[1] == name)) and not controller_mlo(c)
                    and (c.mtk_mlo_origin or (tonumber(c.mldgroup) or 0) > 0
                         or ((not c.mldgroup or c.mldgroup == "") and iface_disabled(c.mlo))) then
                    mlo_busy = true
                end
                if listed then
                    if not measuring or req.direct or device[1] ~= name or next(device) ~= 1
                        or next(device, 1) ~= nil or owned[section] or previous_networks[section]
                        or c.be14_ucg_managed or c.be14_ucg_mlo or c.be14_ucg_scheduled then return end
                    local current = live[section]
                    if current and (not current.config or current.config.mode ~= "ap") then return end
                elseif device ~= name then return end
                local legacy_group = (c.mldgroup == nil or c.mldgroup == "") and iface_disabled(c.mlo)
                if not listed and automatic and (c.mldgroup == "1" or legacy_group) then
                    if not (controller_mlo(c) and managed[section]) then
                        mlo_busy = true
                    elseif not owned[section] then
                        stale_mlo[section] = c.be14_ucg_mlo
                    end
                end
                if not listed and req.op == "overview" and live[section] and live[section].ifname ~= dev.main_ifname
                    and section:match("^be14_ucg_[%w_]+$") and c.mldgroup == "0"
                    and not iface_disabled(c.mlo) and not defs.disabled(c.disabled) then
                    candidates[#candidates+1] = {section=section, band=code}
                end
                local vif = live[section]
                unseen[section] = nil
                if measuring and radio.up and not vif and not iface_disabled(c.disabled) then row.incomplete_associations = true end
                local iface = vif and vif.ifname
                -- A complete main BSS reading already belongs to this radio
                -- snapshot. Retry incomplete reads and keep provisioning and
                -- secondary BSS checks independent of the primary.
                local info
                if measuring and not req.direct and iface and iface == dev.main_ifname
                    and main.bssid and main.ssid and main.ssid ~= "" and main.channel
                    and main.ssid == c.ssid and vif.config and main.ssid == vif.config.ssid then
                    info = main
                else
                    info = iface and call("iwinfo", "info", {device=iface}) or {}
                end
                local observed = iface and info.ssid and info.ssid ~= "" and info.ssid or nil
                row.channel = row.channel or info.channel
                row.tx_power = row.tx_power or info.txpower
                row.frequency = row.frequency or info.frequency
                row.country = row.country or info.country
                row.live_htmode = row.live_htmode or info.htmode
                if not listed and c.ssid and not defs.disabled(c.disabled) and not (automatic and owned[section]) then
                    other_ssids[c.ssid] = true
                    if observed then other_ssids[observed] = true end
                end
                local bound = owned[section]
                if bound then
                    assert(automatic or (c.mldgroup == "0" and not iface_disabled(c.mlo) and not defs.disabled(c.disabled)),
                        "bind an enabled independent test AP with mldgroup 0")
                    assert(not bindings[code], "multiple AP bindings on one band")
                    local applied = {}
                    local binding = {section=section, observed=observed, applied=applied, device=name}
                    for _, names in ipairs({fields, policy_fields}) do
                        for _, k in ipairs(names) do
                            binding[k] = c[k]
                            local value = vif and vif.config and vif.config[k]
                            if type(value) == "table" then
                                if #value > 0 then applied[k] = value end
                            elseif value ~= nil then
                                applied[k] = value == true and "1" or value == false and "0" or tostring(value)
                            end
                        end
                    end
                    if req.stations == false and (req.op == "snapshot" or req.op == "replace") then
                        binding.profile_policy = profile_policy(dev, iface, radio_profile(), c.ssid)
                    end
                    bindings[code] = binding
                    if automatic then
                        bindings[code].eligible = options[section] ~= nil
                        bindings[code].managed_secondary = managed[section] == true
                        bindings[code].disabled = c.disabled
                        bindings[code].be14_ucg_managed = c.be14_ucg_managed
                        bindings[code].network = c.network
                        bindings[code].mldgroup = c.mldgroup
                        bindings[code].be14_ucg_mlo = c.be14_ucg_mlo
                        bindings[code].be14_ucg_scheduled = c.be14_ucg_scheduled
                        -- The AP ceiling can be lower than the radio's EHT mode.
                        bindings[code].mlo_capable = eht and allows_mlo(c.phymode)
                            and allows_mlo(vif and vif.config and vif.config.phymode)
                            and not iface_disabled(c.wds) and not iface_disabled(c.mwds)
                            and not iface_disabled(c.mac_repeater)
                        local applied_group = vif and vif.config and vif.config.mldgroup
                        if applied_group ~= nil then applied.mldgroup = tostring(applied_group) end
                        if c.be14_ucg_managed == "1" and iface and c.ssid and not radio.pending
                            and not radio.setup_failed and not radio.retry_setup_failed and not radio.teardown_failed then
                            bindings[code].profile_group = profile_group(dev, iface, radio_profile(), c.ssid)
                        end
                        local master = iface and fs.readlink("/sys/class/net/" .. iface .. "/master")
                        bindings[code].master = master and master:match("([^/]+)$")
                    end
                    owned[section] = nil
                end
                -- Provisioning needs the live BSS and bridge, not station discovery.
                if req.stations == false and not req.direct then return end
                if observed and info.bssid then
                    local ap = {section=section, name=iface, radio=code, radio_name=row.name,
                        essid=observed, bssid=info.bssid:lower(), channel=info.channel,
                        tx_power=info.txpower or row.tx_power, up=true}
                    if (req.op == "snapshot" or req.op == "overview") and req.stations ~= false and not radio.pending and not radio.setup_failed
                        and not radio.retry_setup_failed and vif and vif.config
                        and c.ssid == observed and vif.config.ssid == observed then
                        local group = profile_group(dev, iface, radio_profile(), observed)
                        if group == "1" and allows_mlo(c.phymode) and allows_mlo(vif.config.phymode) then
                            ap.identity_network = fixed_network(c, vif.config)
                        end
                        local n = not radio.teardown_failed and fixed_network(c, vif.config, true)
                        -- A catalogue match cannot prove ownership during a
                        -- change between local and managed APs of one name.
                        if req.op == "snapshot" and n and not iface_disabled(c.disabled)
                            and not iface_disabled(vif.config.disabled) then
                            local applied = vif.config.mldgroup
                            if applied == nil and iface_disabled(vif.config.mlo) then applied = 1 end
                            -- Legacy flags still require netifd and DAT confirmation.
                            local grouped = group == "1" and ap.identity_network and eht
                                and (c.mldgroup == "1" or legacy_group) and tostring(applied) == "1"
                            if bound and (not automatic or (c.be14_ucg_managed == "1" and n == provision_net)) then
                                if grouped and controller_mlo(c) and c.be14_ucg_mlo == config.wlan_id then
                                    ap.inform_binding, ap.inform_mlo = config.wlan_id, c.encryption
                                elseif group == "0" and not c.be14_ucg_mlo and not legacy_group
                                    and (not c.mldgroup or c.mldgroup == "0")
                                    and (applied == nil or tostring(applied) == "0") then
                                    ap.inform_binding = config.wlan_id
                                end
                            elseif not bound and not c.be14_ucg_managed and not c.be14_ucg_mlo
                                and not c.be14_ucg_scheduled and not previous_networks[section] then
                                ap.inform_binding = "local"
                                if grouped then ap.inform_mlo = c.encryption end
                                -- A standalone AP or a verified complete local group can
                                -- opt in to statistical association with a WLAN.
                                local function off(v)
                                    return v == nil or v == "0" or v == 0 or v == false or v == "false" or v == "no" or v == "off"
                                end
                                if group == "0" and off(c.mldgroup) and off(applied) and off(c.mlo)
                                    and off(vif.config.mlo) and not c.be14_direct and vif.config.mode == "ap" then
                                    ap.standalone = true
                                end
                                -- Read-only telemetry for legacy profiles that could
                                -- not be migrated. Never claim a trial or a manual VLAN.
                                if not automatic and iface == dev.main_ifname and not c.be14_direct
                                    and (ap.standalone or grouped) and vif.config.mode == "ap"
                                    and n == "wan" and c.be14_native == "lan" and not c.be14_native_trial then
                                    ap.native_default = true
                                    if not ap.channel and main.bssid == info.bssid and main.ssid == observed then
                                        ap.channel = main.channel
                                    end
                                end
                                -- Statistical scope only. Never infer a controller WLAN
                                -- assignment, or include a guest, trial or direct BSS.
                                if n == "lan"
                                    and iface == dev.main_ifname and vif.config.mode == "ap"
                                    and (ap.standalone or grouped) and not c.be14_direct
                                    and not c.be14_native and not c.be14_native_trial then
                                    ap.lan_primary = true
                                    if grouped then report_origin(ap, c, name) end
                                    if not ap.channel and main.bssid == info.bssid and main.ssid == observed then
                                        ap.channel = main.channel
                                    end
                                end
                            end
                        end
                        if n then
                            if networks[n] == nil then networks[n] = network_evidence(n) end
                            local evidence = networks[n]
                            if evidence and evidence.address then
                                ap.address_network, ap.address_device = n, evidence.address
                            elseif evidence and ap.inform_mlo and ap.identity_network == n then
                                ap.bridge_device = evidence.bridge
                            end
                        end
                    end
                    if req.op == "overview" and req.radio_details and eht and not radio.pending and
                        not radio.setup_failed and not radio.retry_setup_failed and vif.config and
                        observed == c.ssid and observed == vif.config.ssid then
                        local applied = vif.config.mldgroup
                        if applied == nil and iface_disabled(vif.config.mlo) then applied = 1 end
                        if (c.mldgroup == "1" or legacy_group) and tostring(applied) == "1"
                            and allows_mlo(c.phymode) and allows_mlo(vif.config.phymode)
                            and profile_group(dev, iface, radio_profile(), observed) == "1" then
                            mlo_members[#mlo_members+1] = ap
                        end
                    end
                    if mu_profile then
                        local index = tonumber(iface:match("^" .. dev.ext_ifname .. "(%d+)$"))
                        if index then ap.multi_user = mu_profile(index + 1, observed) end
                    end
                    local stations = req.stations ~= false and call("iwinfo", "assoclist", {device=iface}).results
                    if type(stations) == "table" then
                        if #stations > 0 and not hosts then hosts = identities() end
                        -- New MT7990 drivers resample only the missing direction
                        -- inside the original association snapshot.
                        if ap.identity_network and #stations > 0 and
                            not fs.stat("/sys/module/mt_wifi/parameters/be14_rate_retry_abi") then
                            retry_rates(ap, stations)
                        end
                        ap.sta_table = station_table(stations, hosts or {}, ap)
                        if not need_models then
                            for _, sta in ipairs(ap.sta_table) do
                                if not sta.device_name then need_models = true; break end
                            end
                        end
                    end
                    aps[#aps+1] = ap
                elseif iface then
                    row.incomplete_associations = true
                end
            end)
            if measuring and next(unseen) then row.incomplete_associations = true end
            if measuring and row.incomplete_associations then vap_inventory_incomplete = true end
            if automatic and owned[new] and not cursor:get("wireless", new) then
                assert(not bindings[code], "multiple AP bindings on one band")
                bindings[code] = {section=new, device=name, missing=true, eligible=options[new] ~= nil, mlo_capable=eht}
                owned[new] = nil
            end
        end
    end
    if #mlo_members >= 2 then
        local bands, valid = {}, true
        for _, ap in ipairs(mlo_members) do
            if bands[ap.radio] or ap.essid ~= mlo_members[1].essid then valid = false end
            bands[ap.radio] = true
        end
        if valid then
            for _, ap in ipairs(mlo_members) do ap.mlo_enabled = true end
        end
    end
    assert(radios.ng and radios.na and radios["6e"], "BE14 tri-band L1 profile required")
    assert(automatic or not next(owned), "bound test AP missing")
    if need_models then
        local ok, err = pcall(function()
            local discover_models = dofile("/usr/lib/be14-ucg/client_models.lua")
            discover_models(aps, hosts, call, label)
        end)
        if not ok then io.stderr:write("DNS-SD client discovery: ", tostring(err), "\n") end
    end
    local mgmt_net = req.op == "overview" and req.network or config.management_network
    local mgmt, mgmt_dev = network_status(mgmt_net)
    assert(mgmt_dev or req.op == "overview", "management interface unavailable")
    local addr = (mgmt["ipv4-address"] or {})[1]
    local net = req.op == "overview" and req.provision_network or provision_net
    local iface, dev = mgmt, mgmt_dev
    if net ~= mgmt_net then iface, dev = network_status(net) end
    local upstream_error, conflicts
    if not dev then
        upstream_error = "upstream_device"
    elseif fs.stat("/sys/class/net/" .. dev .. "/bridge", "type") ~= "dir" then
        upstream_error = "upstream_bridge"
    else
        conflicts = address_services(net, iface, dev)
        if #conflicts > 0 then upstream_error = "upstream_dhcp" end
    end
    local gateways = {}
    for _, route in ipairs(iface.route or {}) do
        if route.target == "0.0.0.0" and tonumber(route.mask) == 0 and route.nexthop then
            gateways[#gateways+1] = route.nexthop
        end
    end
    for _, binding in pairs(bindings) do
        binding.bridge_attached = dev ~= nil and binding.master == dev
    end
    local mld_models = {}
    if measuring then
        cursor:foreach("be14_ucg", "mld", function(c)
            local key = c[".name"]
            if key and key:match("^mld_%x+$") then
                if c.discover == "1" then mld_models[key] = ""
                else mld_models[key] = label(c.model) end
            end
        end)
    end
    return {radios=radios, aps=aps, bindings=bindings, mac=device_mac(mgmt_dev),
        mld_models=next(mld_models) and mld_models or nil,
        vap_inventory_incomplete=vap_inventory_incomplete or nil,
        management_device=mgmt_dev, ip=addr and addr.address, url=config.inform_url, wlan_id=config.wlan_id or "",
        firmware_version=config.firmware_version, candidates=candidates, sshd_port=tonumber(config.sshd_port or 22),
        automatic=automatic, slots=slots, direct_radios=req.direct and direct_radios or nil,
        dpi_reporting=(config.dpi_reporting or "1") == "1",
        driver_policy=fs.stat("/sys/module/mt_wifi/parameters/bss_policy") ~= nil,
        mlo_recovered=recovered or nil, mlo_busy=mlo_busy, stale_mlo=next(stale_mlo) and stale_mlo or nil,
        other_ssids=other_ssids, missing_selection=next(owned) ~= nil,
        management_network=mgmt_net, provision_network=net, provision_device=dev, provision_mac=device_mac(dev),
        upstream_bridge=upstream_error == nil, upstream_error=upstream_error,
        upstream_conflicts=upstream_error == "upstream_dhcp" and conflicts or nil,
        upstream_gateways=gateways, wired_host_enabled=config.wired_host == "1"}
end

if req.op == "snapshot" or req.op == "overview" then
    print(json.encode(snapshot()))
elseif req.op == "stage_direct" then
    -- Keep the new passphrase on stdin and on the local bus, out of process arguments.
    for _, ap in ipairs(req.aps) do
        assert(not cursor:get("wireless", ap.section), "direct AP section already exists")
        local values = mu().new_ap(cursor, ap.device)
        values.network, values.ssid = req.network, req.ssid
        values.encryption, values.ieee80211w, values.key = "sae", "2", req.key
        values.mldgroup, values.be14_direct = "0", req.id
        local added = assert(bus:call("uci", "add", {ubus_rpc_session=req.session, config="wireless",
            type="wifi-iface", name=ap.section, values=values}))
        assert(added.section == ap.section, "could not stage direct AP")
    end
    print("{}")
elseif req.op == "settings" then
    local _, dev = network_status(config.management_network)
    print(json.encode({url=config.inform_url, mac=device_mac(dev)}))
elseif req.op == "replace" or req.op == "release_stale_mlo" then
    -- Compare all fields we own and validate all bindings before staging one UCI commit.
    local lock
    if automatic then
        local nixio = require("nixio")
        lock = assert(nixio.open("/var/lock/mtwifi-mlo-manager.lock", nixio.open_flags("rdwr", "creat"), "600"))
        assert(lock:lock("tlock"), "MLO manager busy")
    end
    local normal = uci.cursor()
    assert(not next(normal:changes("wireless") or {}), "pending local wireless edits")
    local state = snapshot()
    if automatic and req.op == "replace" and req.group_fields and not state.mlo_busy then
        for _, change in pairs(req.changes) do
            if change.after.be14_ucg_mlo then
                state.mlo_busy = pending_local_group()
                break
            end
        end
    end
    if req.op == "release_stale_mlo" then
        assert(automatic and state.wlan_id ~= "", "automatic WLAN binding required")
        local remaining = {}
        for _, b in pairs(state.bindings) do
            if b.managed_secondary and b.be14_ucg_mlo and b.mldgroup == "1" then
                local id = b.be14_ucg_mlo
                remaining[id] = remaining[id] or {}
                table.insert(remaining[id], b.section)
            end
        end
        local function ungroup(section)
            assert(cursor:set("wireless", section, "mldgroup", "0"))
            assert(cursor:delete("wireless", section, "be14_ucg_mlo"))
        end
        for section, id in pairs(state.stale_mlo or {}) do
            ungroup(section)
            if id == state.wlan_id then assert(cursor:set("wireless", section, "disabled", "1")) end
            local links = remaining[id]
            if links and #links == 1 then
                ungroup(links[1])
                remaining[id] = nil
            end
        end
        if state.stale_mlo then assert(cursor:commit("wireless")) end
        lock:close()
        print("{}")
        return
    end
    assert(state.wlan_id == req.wlan_id, "WLAN binding changed")
    assert(automatic == (req.automatic == true), "WLAN management mode changed")
    if automatic then
        assert(not state.missing_selection and state.provision_network == req.network, "upstream binding changed")
    end
    local allowed = {}
    for _, k in ipairs(fields) do allowed[k] = true end
    if req.policy_fields then
        for _, k in ipairs(policy_fields) do allowed[k] = true end
        if automatic then allowed.be14_ucg_scheduled = true end
    end
    if automatic then allowed.disabled = true; allowed.be14_ucg_managed = true; allowed.network = true end
    -- Saved transactions from older versions did not snapshot the group fields.
    if automatic and req.group_fields then allowed.mldgroup = true; allowed.be14_ucg_mlo = true end
    -- Recheck unchanged links under the same lock as the UCI write. A peer
    -- edited after planning can otherwise turn a valid pair into a singleton.
    for code, target in pairs(req.mlo_peers or {}) do
        local current = assert(state.bindings[code])
        local peer = target.settings
        assert(automatic and req.group_fields and not req.changes[code]
            and current.section == target.section and current.device == target.device
            and current.managed_secondary and peer.be14_ucg_mlo == state.wlan_id
            and peer.mldgroup == "1", "MLO peer ownership changed")
        for k in pairs(allowed) do
            assert(same_option(current[k], peer[k]), "MLO peer changed locally")
        end
    end
    for code, change in pairs(req.changes) do
        local current = assert(state.bindings[code])
        assert(current.section == change.section and current.device == change.device, "AP binding changed")
        if automatic then
            if change.after.be14_ucg_mlo then
                assert(not state.mlo_busy and not state.stale_mlo and current.mlo_capable
                    and change.after.mldgroup == "1" and change.after.be14_ucg_managed == "1",
                    "MLO group unavailable")
            end
            -- Detaching the last owned MLO link during a withdrawal is safe with the uplink down.
            if req.closing_only and change.after.disabled ~= "1" then
                assert(change.before.be14_ucg_mlo == state.wlan_id and change.before.mldgroup == "1"
                    and not change.after.be14_ucg_mlo and change.after.mldgroup == "0" and not change.create
                    and not change.remove, "expected withdrawal of an owned MLO link")
                for field in pairs(allowed) do
                    assert(field == "mldgroup" or field == "be14_ucg_mlo" or
                        same_option(change.before[field], change.after[field]), "unexpected change during MLO withdrawal")
                end
            end
            if req.rollback or change.after.disabled == "1" or req.closing_only then
                assert(current.managed_secondary, "AP ownership changed")
            else
                assert(state.upstream_bridge and current.eligible and change.after.network == state.provision_network
                    and not state.other_ssids[change.after.ssid],
                    "secondary AP unavailable or duplicate SSID")
            end
            if change.create then assert(current.missing and current.section == "be14_ucg_auto_" .. code) end
            if change.remove then assert(req.rollback and current.section == "be14_ucg_auto_" .. code) end
        end
        for k in pairs(allowed) do
            local now = cursor:get("wireless", current.section, k)
            local was = change.before[k]
            assert((type(now) ~= "table" or k == "maclist" or #now == 1) and same_option(now, was),
                "AP changed locally")
        end
        for k in pairs(change.after) do assert(allowed[k], "unsupported AP setting") end
    end
    for _, c in pairs(req.changes) do
        if automatic and c.remove then
            assert(cursor:delete("wireless", c.section))
        else
            if automatic and c.create then
                assert(cursor:set("wireless", c.section, "wifi-iface"))
                for k, value in pairs(mu().new_ap(cursor, c.device)) do
                    assert(cursor:set("wireless", c.section, k, value))
                end
                if not req.group_fields then assert(cursor:set("wireless", c.section, "mldgroup", "0")) end
            end
            for k in pairs(allowed) do
                if c.after[k] then
                    assert(cursor:set("wireless", c.section, k, c.after[k]))
                elseif c.before[k] then
                    assert(cursor:delete("wireless", c.section, k))
                end
            end
        end
    end
    assert(cursor:commit("wireless"), "wireless commit failed")
    if lock then lock:close() end
    print("{}")
else
    error("unknown local operation")
end
