-- On-demand WEXT configuration review. Never return a raw UCI, DAT or
-- network.wireless record: all three may contain credentials.
local bandwidth = require "mtwifi_bandwidth"
local defs = require "mtwifi_defs"
local M = {}

local function flag(value)
    if value == nil or value == "" then return "unset" end
    if type(value) == "string" then value = value:lower() end
    if value == true or value == 1 or value == "1" or value == "on" or
        value == "yes" or value == "true" then return "on" end
    if value == false or value == 0 or value == "0" or value == "off" or
        value == "no" or value == "false" then return "off" end
    return "invalid"
end

-- A missing token in the middle of a DAT list must not shift later BSSes.
local function dat_flag(value, slot)
    for token in (tostring(value or "") .. ";"):gmatch("([^;]*);") do
        slot = slot - 1
        if slot == 0 then
            if token == "0" or token == "1" then return flag(token) end
            return token == "" and "missing" or "invalid"
        end
    end
    return "missing"
end

local function compare_mu(row, iface, dats, be14)
    local mimo, ofdma = bandwidth.mu_prefixes(row.family, be14)
    if not mimo then return end
    local matched = row.dat_slot == "present" and row.dat_ssid == "match" and row.live_ssid ~= "mismatch" and
        row.live_ssid ~= "slot_mismatch" and not row.disabled
    for direction, suffix in pairs({ dl = "DlEnable", ul = "UlEnable" }) do
        for option, prefix in pairs({ mumimo = mimo, ofdma = ofdma }) do
            local key = option .. "_" .. direction
            local mu = (option == "mumimo" and "MuMimo" or "MuOfdma") .. suffix
            local pp = (option == "mumimo" and "PpMuMimo" or "PpOfdma") .. suffix
            local field = { uci = flag(iface[key]), writer_key = prefix .. suffix,
                mu = dat_flag(dats[mu], row.slot), pp = dat_flag(dats[pp], row.slot) }
            if (field.mu == "on" or field.mu == "off") and
                (field.pp == "on" or field.pp == "off") and field.mu ~= field.pp then
                field.conflict = { mu, pp }
            end
            local expected = field.uci
            if expected == "unset" then expected = flag(defs.vif_cfgs[field.writer_key]) end
            field.expected_dat = expected
            local actual = field.writer_key == mu and field.mu or field.pp
            if matched and expected ~= "invalid" and (actual == "on" or actual == "off") then
                field.dat_matches = actual == expected
            end
            if option == "mumimo" and actual == "on" and dats.MUTxRxEnable == "0" then
                field.master_disabled = true
            end
            row[key] = field
        end
    end
end

-- Optional ubus/rpcd bindings. Missing replies are unknown, including
-- when a stopped radio still has a DAT file and registered netdevices.
local function observations(name)
    local ok, bus = pcall(function() return require("ubus").connect() end)
    local function call(object, method, data)
        if ok and bus then
            local success, reply = pcall(bus.call, bus, object, method, data or {})
            if success and type(reply) == "table" then return reply end
        end
        return {}
    end
    local status = call("network.wireless", "status")[name]
    local live = {}
    if status and status.up == true and not status.pending then
        for _, vif in ipairs(status.interfaces or {}) do
            if vif.section and vif.ifname then live[vif.section] = vif end
        end
    end
    return live, function(method, ifname)
        return call("iwinfo", method, { device = ifname })
    end
end

local function driver_channels(list)
    local channels
    for _, row in ipairs(list or {}) do
        local channel, mhz = tonumber(row.channel), tonumber(row.mhz)
        if channel and mhz and mhz == 5950 + channel * 5 and bandwidth.valid_channel("6g", channel) then
            channels = channels or {}
            if row.restricted == nil or flag(row.restricted) == "off" then channels[channel] = true end
        end
    end
    return channels
end

local function compare_ssid(expected, actual)
    if type(actual) ~= "string" or actual == "" then return "unavailable" end
    if type(expected) ~= "string" or expected == "" then return "invalid_uci" end
    return expected == actual and "match" or "mismatch"
end

function M.describe(cfg, dev, profile, radio_error, country, region, percent)
    local radio, dats = setmetatable({}, { __index = cfg.config }), profile or {}
    local power = { source = not percent and "invalid" or radio.txpower == nil and "default" or
        percent == 0 and "legacy_zero" or "explicit", target_percent = percent,
        dat_percent = tonumber(dats.TxPower), dat_percentage_enable = flag(dats.PERCENTAGEenable),
        driver_report = "unavailable", driver_unit = "dBm" }
    if percent == nil then
        power.error = "INVALID_TXPOWER_PERCENT"
    else
        -- Mirror the driver's SIOCGIWTXPOW reporting steps only. Zero is
        -- a legacy unattenuated setting, never an instruction to mute RF.
        power.readout_attenuation_db = (percent == 0 or percent > 90) and 0
            or percent > 60 and 1 or percent > 30 and 3 or percent > 15 and 6
            or percent > 9 and 9 or 12
        power.target_percentage_enable = percent < 100 and "on" or "off"
        if power.dat_percent and (power.dat_percentage_enable == "on" or power.dat_percentage_enable == "off") then
            power.dat_matches = power.dat_percent == percent and
                power.dat_percentage_enable == power.target_percentage_enable
        end
    end
    if radio.band == "6g" then
        power.absolute_dbm_verified = false
        power.limits_20mhz = { unit = "dBm", state = "not_read" }
    end
    local result = { device = cfg.device, main_ifname = dev.main_ifname, band = radio.band,
        radio_error = radio_error, dat_available = profile ~= nil, power = power,
        bss = {}, scheduler_activity = "unknown", dat_mu_master = dats.MUTxRxEnable,
        mu_beamformer = flag(radio.mu_beamformer), dat_bssid_count = tonumber(dats.BssidNum) }
    local count = result.dat_bssid_count
    if count and (count < 0 or count > defs.max_mbssid or count % 1 ~= 0) then
        count, result.dat_bssid_count = nil, nil
        result.dat_error = "INVALID_BSSID_COUNT"
    end
    local live, iwinfo = observations(cfg.device)
    local apcli_slots, apcli_enabled, channels, queried = 0, false, nil, false
    for _, item in ipairs(cfg.interfaces) do
        local iface = item.config
        local disabled = flag(iface.disabled) == "on" or flag(radio.disabled) == "on"
        if iface.mode == "sta" then
            apcli_slots = apcli_slots + 1
            if not disabled then apcli_enabled = true end
        elseif iface.mode == "ap" then
            local slot = #result.bss + 1
            local cap = iface.phymode
            if disabled then cap = nil end
            local _, family = bandwidth.bss_mode(radio, cap)
            local row = { slot = slot, section = item.section, disabled = disabled, family = family,
                dat_slot = not count and "unknown" or slot <= count and "present" or "missing",
                dat_ssid = compare_ssid(iface.ssid, dats["SSID" .. slot]),
                live_ssid = disabled and "disabled" or "unavailable" }
            if not family then row.error = "INVALID_PHY_MODE" end
            local vif = live[item.section]
            if not disabled and vif and slot <= defs.max_mbssid then
                if vif.ifname ~= dev.ext_ifname .. (slot - 1) or not vif.config or
                    vif.config.mode ~= "ap" or vif.config.ssid ~= iface.ssid then
                    row.live_ssid = "slot_mismatch"
                else
                    local info = iwinfo("info", vif.ifname)
                    row.live_ssid = compare_ssid(iface.ssid, info.ssid)
                    if row.live_ssid == "match" and type(info.txpower) == "number" and not power.driver_dbm then
                        power.driver_dbm, power.driver_report, power.ifname = info.txpower, "iwinfo", vif.ifname
                    end
                    if row.live_ssid == "match" and radio.band == "6g" and not queried then
                        queried = true
                        channels = driver_channels(iwinfo("freqlist", vif.ifname).results)
                    end
                end
            end
            compare_mu(row, iface, dats, dev.INDEX == "MT7990")
            result.bss[slot] = row
        end
    end
    result.apcli_enabled, result.apcli_slots = apcli_enabled, apcli_slots
    local ap_slots = #result.bss
    for slot = ap_slots + 1, count or 0 do
        result.bss[slot] = { slot = slot, dat_slot = "reserved", disabled = true }
    end
    if result.mu_beamformer ~= "invalid" then
        result.expected_mu_master = result.mu_beamformer == "on" and (apcli_enabled and "3" or "1") or "0"
    end
    if radio_error then return result end

    -- Preserve observed DAT values and channel geometry separately from the
    -- scratch fields modified by the regular writer. Never publish this copy.
    local base = setmetatable({}, { __index = dats })
    if region ~= nil then
        base.CountryCode = country
        base[radio.band == "2g" and "CountryRegion" or "CountryRegionABand"] = region
    end
    local scratch = setmetatable({ BssidNum = math.min(ap_slots, defs.max_mbssid) }, { __index = base })
    local ap_dev = ap_slots > 0 and apcli_slots == 0 and dev or nil
    radio.eht240 = flag(radio.eht240) == "on"
    radio.acs_exclude_dfs = flag(radio.acs_exclude_dfs) == "on"
    local ok, issue = bandwidth.apply(radio, scratch, ap_dev)
    if ok then ok, issue = bandwidth.set_channel(radio, scratch) end
    result.bandwidth_error = issue
    result.eht320 = bandwidth.preview320(radio, base, ap_dev, channels, ok and scratch.AcsPrimaryChannels or false)
    if result.eht320 and ok then result.eht320.target_bitmap = scratch.Eht240Bitmap or 0 end
    return result
end

return M
