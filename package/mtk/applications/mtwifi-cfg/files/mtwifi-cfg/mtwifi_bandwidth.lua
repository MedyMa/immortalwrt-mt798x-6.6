local M = {}

local wireless_modes = {
    ["2g"] = { NOHT = 0, HT = 9, HE = 16, EHT = 22 },
    ["5g"] = { NOHT = 2, HT = 8, VHT = 14, HE = 17, EHT = 23 },
    ["6g"] = { HE = 18, EHT = 24 }
}

local generation = { NOHT = 1, HT = 2, VHT = 3, HE = 4, EHT = 5 }

-- Limit a single BSS, never the radio channel, peer BSSes or AP client.
-- A higher requested ceiling follows the radio (including 2.4 GHz 11b).
function M.bss_mode(radio, cap)
    local family = tostring(radio.htmode or ""):match("^%u+")
    local modes = wireless_modes[radio.band]
    if not modes or not modes[family] then return nil end
    if cap ~= nil and cap ~= "" then
        if type(cap) ~= "string" then return nil end
        cap = cap:upper()
        if not modes[cap] then return nil end
        if generation[cap] < generation[family] then family = cap end
    end
    if family == "NOHT" and radio.band == "2g" and radio.hwmode == "11b" then
        return 1, family
    end
    return modes[family], family
end

function M.mu_prefixes(family, be14)
    if family == "EHT" and not be14 then return "PpMuMimo", "PpOfdma" end
    if family == "EHT" or family == "HE" then return "MuMimo", "MuOfdma" end
end

local function channels(step, ...)
    local result = {}
    local ranges = { ... }
    for i = 1, #ranges, 2 do
        for channel = ranges[i], ranges[i + 1], step do
            result[#result + 1] = channel
        end
    end
    return result
end

-- Country_Region*_ChDesc in the private driver. Used for offline selectors;
-- the running driver's channel list can be narrower due to hardware or DFS.
M.region_channels = {
    ["2g"] = {
        ["0"] = channels(1, 1, 11), ["1"] = channels(1, 1, 13),
        ["5"] = channels(1, 1, 14),
    },
    ["5g"] = {
        ["0"] = channels(4, 36, 64, 149, 165),
        ["1"] = channels(4, 36, 64, 100, 140),
        ["2"] = channels(4, 36, 64),
        ["3"] = channels(4, 52, 64, 149, 161),
        ["4"] = channels(4, 149, 165),
        ["5"] = channels(4, 149, 161),
        ["9"] = channels(4, 36, 64, 100, 116, 132, 140, 149, 165),
        ["13"] = channels(4, 36, 64, 100, 144, 149, 165),
        ["26"] = channels(4, 36, 64, 100, 144, 149, 177),
    },
    ["6g"] = { ["0"] = channels(4, 1, 233), ["1"] = channels(4, 1, 93) },
}

local all_channels = {
    ["2g"] = M.region_channels["2g"]["5"],
    ["5g"] = channels(4, 34, 46, 36, 64, 100, 144, 149, 177, 184, 196),
    ["6g"] = M.region_channels["6g"]["0"],
}

function M.valid_channel(band, value)
    if not tostring(value or ""):match("^[1-9]%d*$") then return false end
    local channel = tonumber(value)
    for _, candidate in ipairs(all_channels[band] or {}) do
        if channel == candidate then return true end
    end
    return band == "6g" and channel == 2
end

local function radio_channels(band, dats)
    local region = tonumber(dats[band == "2g" and "CountryRegion" or "CountryRegionABand"])
    if band == "5g" and dats.CountryCode == "US" then region = 26 end
    return M.region_channels[band][tostring(region and region % 128)]
end

local function has_block(available, first, count)
    if not available then return true end
    for channel = first, first + (count - 1) * 4, 4 do
        if not available[channel] then return false end
    end
    return true
end

local function center320(channel, layout, available)
    for index = 0, 5 do
        local first = 1 + index * 32
        if (layout == 0 or index % 2 + 1 == layout) and
            channel >= first and channel <= first + 60 and (channel - first) % 4 == 0 and
            has_block(available, first, 16) then
            return first + 30
        end
    end
end

local function channel_index(channels)
    if not channels then return nil end
    local index = {}
    for _, channel in ipairs(channels) do index[channel] = true end
    return index
end

local function channel_set(band, values, allow_ranges)
    local set = {}
    if values == nil or values == "" then return set end
    if type(values) ~= "table" then values = { values } end
    for _, value in ipairs(values) do
        if type(value) ~= "string" and type(value) ~= "number" then return nil end
        for token in tostring(value):gmatch("[^%s,;]+") do
            local first, last = token:match("^([1-9]%d*)%-([1-9]%d*)$")
            if allow_ranges and first and M.valid_channel(band, first) and
                M.valid_channel(band, last) and tonumber(first) <= tonumber(last) then
                for channel = tonumber(first), tonumber(last) do
                    if M.valid_channel(band, channel) then set[channel] = true end
                end
            elseif M.valid_channel(band, token) then
                set[tonumber(token)] = true
            else
                return nil
            end
        end
    end
    return set
end

function M.set_channel(config, dats)
    local automatic = config.channel == "auto"
    dats.AutoChannelSelect = automatic and 3 or 0
    dats.Channel = automatic and 0 or config.channel
    dats.AcsPrimaryChannels = ""
    if not automatic then return true end

    local band = config.band
    local allowed = channel_set(band, config.chanlist, true)
    local excluded = channel_set(band, config.acs_skiplist, false)
    if not allowed or not excluded then return nil, "INVALID_ACS_CHANNEL_LIST" end
    local restricted = next(allowed) ~= nil
    local skip_dfs = band == "5g" and (config.acs_exclude_dfs == true or
        tostring(config.acs_exclude_dfs) == "1" or config.doth == "0" or config.dfs == "0")
    local layout = dats.Eht320Layout or 0
    if not restricted and not next(excluded) and not skip_dfs and layout == 0 then return true end

    local candidates = {}
    local region_list = radio_channels(band, dats)
    local available = channel_index(region_list)
    local template_skip = channel_set(band, dats.AutoChannelSkipList, false) or {}
    for _, channel in ipairs(region_list or all_channels[band]) do
        local dfs = channel >= 52 and channel <= 144
        if (not restricted or allowed[channel]) and not excluded[channel] and not template_skip[channel] and
            not (skip_dfs and dfs) and (layout == 0 or center320(channel, layout, available)) then
            candidates[#candidates + 1] = channel
        end
    end
    if #candidates == 0 then return nil, "ACS_NO_ELIGIBLE_CHANNEL" end
    dats.AcsPrimaryChannels = table.concat(candidates, ";")
    return true
end

local function center80(band, channel)
    if type(channel) == "string" and not channel:match("^%d+$") then return nil end
    channel = tonumber(channel)
    if not channel then return nil end
    if band == "6g" and channel >= 1 and channel <= 221 and channel % 4 == 1 then
        return 7 + 16 * math.floor((channel - 1) / 16)
    elseif band == "5g" then
        for _, center in ipairs({42, 58, 106, 122, 138, 155, 171}) do
            if channel >= center - 6 and channel <= center + 6 and (channel - center + 6) % 4 == 0 then
                return center
            end
        end
    end
end

local function pp240_unavailable(dev, band, dats)
    if not dev then return "requires_ap_without_apcli" end
    if band ~= "6g" or dev.INDEX ~= "MT7990" then return "unsupported_radio" end
    if dats.PPEnable == nil then return "pp_configuration_unknown" end
    if tonumber(dats.PPEnable) ~= 1 then return "pp_disabled" end
    local abi = io.open("/sys/module/mt_wifi/parameters/be14_pp240_abi", "r")
    if not abi then return "pp_driver_abi_unavailable" end
    local version = abi:read("*l")
    abi:close()
    if version ~= "1" then return "unsupported_pp_driver_abi" end
end

function M.pp240_supported(dev, band, dats)
    return not pp240_unavailable(dev, band, dats)
end

local function pp240_blocked(dats)
    for country in tostring(dats.PPBlackList or ""):gmatch("[^;]+") do
        if country:upper() == tostring(dats.CountryCode):upper() then return true end
    end
end

local function pp240_bitmap(primary, center)
    return primary < center and 61440 or 15
end

function M.apply(config, dats, dev)
    local htmode = config.htmode
    local family, width, suffix
    if htmode == "NOHT" then
        family, width, suffix = "NOHT", 20, ""
    elseif type(htmode) == "string" then
        family, width, suffix = htmode:match("^(%u+)(%d+)(.*)$")
        width = tonumber(width)
    end
    local split = suffix == "_80" and width == 80 and (family == "VHT" or family == "HE")
    local layout = family == "EHT" and width == 320 and
        tonumber(suffix:match("^%-([12])$")) or 0
    local modes = wireless_modes[config.band]
    local wmode = modes and modes[family] or nil
    if wmode == nil or not width or
        (width ~= 20 and width ~= 40 and width ~= 80 and width ~= 160 and width ~= 320) or
        (suffix ~= "" and not split and layout == 0 and not (width == 40 and (suffix == "+" or suffix == "-"))) or
        (family == "HT" and width > 40) or
        (config.band == "2g" and width > 40) or
        (width == 320 and (config.band ~= "6g" or family ~= "EHT")) then
        return nil, "invalid mode or bandwidth for this band"
    end
    local primary = tonumber(config.channel)
    local available = channel_index(radio_channels(config.band, dats))
    if config.channel ~= "auto" and (not M.valid_channel(config.band, config.channel) or
        (available and not available[primary]) or (width == 320 and not center320(primary, layout, available))) then
        return nil, "invalid primary channel for this band or bandwidth"
    end
    if config.band == "6g" and tonumber(config.channel) == 2 and width ~= 20 then
        return nil, "6 GHz channel 2 requires a 20 MHz channel"
    end
    if split then
        local first, second = center80(config.band, config.channel), center80(config.band, config.channel2)
        if not first or not second or math.abs(first - second) <= 16 or
            not has_block(available, first - 6, 4) or not has_block(available, second - 6, 4) then
            return nil, "80+80 MHz requires two fixed, non-adjacent 80 MHz channel segments"
        end
    end
    if family == "NOHT" and config.band == "2g" and config.hwmode == "11b" then
        wmode = 1
    end

    -- 240 MHz is a punctured EHT320 channel, never a new PHY width.
    if config.eht240 == true or tonumber(config.eht240) == 1 then
        local center = primary and available and layout ~= 0 and center320(primary, layout, available)
        if not center or not M.pp240_supported(dev, config.band, dats) then
            return nil, "240 MHz requires a fixed, permitted 6 GHz EHT320 AP and static PP support"
        end
        if pp240_blocked(dats) then return nil, "preamble puncturing unavailable in this country" end
        dats.Eht240Bitmap = pp240_bitmap(primary, center)
    elseif dats.Eht240Bitmap ~= nil then
        dats.Eht240Bitmap = 0
    end
    dats.HT_BW, dats.VHT_BW, dats.EHT_ApBw, dats.Eht320Layout = 0, 0, 0, layout
    if width >= 40 then
        dats.HT_BW = 1
        dats.VHT_BW = width >= 160 and 2 or width == 80 and 1 or 0
        if family == "EHT" then
            dats.EHT_ApBw = ({ [40] = 1, [80] = 2, [160] = 3, [320] = 4 })[width]
        end
    end
    if width == 40 then
        local noscan = config.noscan
        dats.HT_BSSCoexistence = (noscan == true or noscan == 1 or noscan == "1") and 0 or 1
    end
    if suffix == "+" then
        dats.HT_EXTCHA = 1
    elseif suffix == "-" or width == 320 then
        dats.HT_EXTCHA = 0
    end
    local secondary = {}
    for i = 1, tonumber(dats.BssidNum) or 1 do
        secondary[i] = split and tostring(config.channel2) or "0"
    end
    dats.VHT_Sec80_Channel = table.concat(secondary, ";")
    if split then dats.VHT_BW = 3 end

    return true, nil, wmode
end

-- Check the existing DAT against its own primary, even if a pending UCI
-- change would move to the other overlapping block.
local function bitmap_issue(dats)
    if dats.Eht240Bitmap == nil then return end
    local mask = tonumber(dats.Eht240Bitmap)
    if not mask or mask < 0 or mask > 65535 or mask % 1 ~= 0 then return "invalid_bitmap" end
    if mask == 0 then return end
    local primary, layout = tonumber(dats.Channel), tonumber(dats.Eht320Layout)
    local center = primary and (layout == 1 or layout == 2) and center320(primary, layout)
    if not center or tonumber(dats.EHT_ApBw) ~= 4 then return "requires_fixed_eht320" end
    local bit = (primary - center + 30) / 4
    if math.floor(mask / 2^bit) % 2 == 1 then return "primary_punctured" end
    if mask ~= pp240_bitmap(primary, center) then return "invalid_edge_bitmap" end
end

-- The country table, ACS primary list and live channel list have different
-- meanings. A punctured edge still requires all sixteen permitted channels.
-- Never predict an automatic selection or infer a running bitmap from DAT.
function M.preview320(config, dats, dev, live, acs)
    local mode = tostring(config.htmode or "")
    local pp = config.eht240 == true or tonumber(config.eht240) == 1
    if config.band ~= "6g" or (not mode:match("^EHT320") and not pp and
        (dats.Eht240Bitmap == nil or tonumber(dats.Eht240Bitmap) == 0)) then return end
    local layout = tonumber(mode:match("^EHT320%-([12])$")) or 0
    local primary = tonumber(config.channel)
    local automatic = config.channel == "auto"
    local available = channel_index(radio_channels("6g", dats))
    local info = { htmode = mode, primary_channel = primary or config.channel, requested_layout = layout,
        puncture_requested = pp, candidates = {}, region_known = available ~= nil,
        driver_channels_known = live ~= nil, runtime_bitmap = "unknown",
        dat_primary_channel = tonumber(dats.Channel), dat_layout = tonumber(dats.Eht320Layout),
        dat_bitmap = tonumber(dats.Eht240Bitmap), dat_bitmap_issue = bitmap_issue(dats) }
    if pp then
        info.puncture_excluded = (automatic or layout == 0) and "requires_fixed_eht320" or
            (pp240_blocked(dats) and "pp_country_blocked") or pp240_unavailable(dev, config.band, dats)
    end
    local allowed = acs and acs ~= "" and channel_set("6g", acs, false) or nil
    for index = 0, 5 do
        local first, variant = 1 + index * 32, 1 + index % 2
        local center = first + 30
        if automatic or (primary and center320(primary, variant) == center) then
            local row = { center_channel = center, layout = variant }
            if not automatic and pp then row.bitmap = pp240_bitmap(primary, center) end
            if layout ~= 0 and layout ~= variant then row.excluded = "other_layout"
            elseif not available then row.excluded = "region_unknown"
            elseif not has_block(available, first, 16) then row.excluded = "region_forbidden"
            elseif not has_block(live, first, 16) then
                row.excluded, row.unavailable_channels = "missing_driver_subchannel", {}
                for channel = first, first + 60, 4 do
                    if not live[channel] then
                        row.unavailable_channels[#row.unavailable_channels + 1] = channel
                    end
                end
            elseif info.puncture_excluded then row.excluded = info.puncture_excluded
            elseif automatic and acs == false then row.excluded = "invalid_acs_configuration"
            elseif automatic and allowed then
                row.excluded = "no_eligible_acs_primary"
                for channel = first, first + 60, 4 do
                    if allowed[channel] then row.excluded = nil; break end
                end
            end
            info.candidates[#info.candidates + 1] = row
        end
    end
    if #info.candidates == 0 then info.excluded = "primary_outside_320_blocks" end
    return info
end

return M
