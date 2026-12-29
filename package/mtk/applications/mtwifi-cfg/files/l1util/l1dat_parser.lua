#!/usr/bin/env lua

--[[
 * A lua library to manipulate mtk's wifi driver. used in luci-app-mtk.
 *
 * Copyright (C) 2016 MTK <support@mediatek.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 2.1
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
]]

local l1dat_parser = {
    L1_DAT_PATH = "/etc/wireless/l1profile.dat",
    IF_RINDEX = "ifname_ridx",
    DEV_RINDEX = "devname_ridx",
    MAX_NUM_APCLI = 1,
    MAX_NUM_WDS = 4,
    MAX_NUM_MESH = 1,
    MAX_NUM_EXTIF = 16,
    MAX_NUM_DBDC_BAND = 2,
}

local l1cfg_options = {
    ext_ifname="",
    apcli_ifname="apcli",
    wds_ifname="wds",
    mesh_ifname="mesh"
}

function l1dat_parser.__trim(s)
  if s then return (s:gsub("^%s*(.-)%s*$", "%1")) end
end

function l1dat_parser.__cfg2list(str)
    -- delimeter == ";"
    local i = 1
    local list = {}
    for k in string.gmatch(str, "([^;]+)") do
        list[i] = k
        i = i + 1
    end
    return list
end

function l1dat_parser.token_get(str, n, v)
    -- n starts from 1
    -- v is the backup in case token n is nil
    if not str then return v end
    local tmp = l1dat_parser.__cfg2list(str)
    return tmp[tonumber(n)] or v
end

-- One L1 row describes a physical card. A third band can have a second
-- compatibility row for the two-band parser. Join it only on an exact
-- interface/profile pair, never by chipset, UCI name or channel frequency.
function l1dat_parser.radio_order(devs)
    local slots, names = {}, {}
    for card, row in ipairs(devs) do
        for slot, ifname in ipairs(l1dat_parser.__cfg2list(row.main_ifname)) do
            local dev = devs.ifname_ridx[ifname]
            if dev and dev.INDEX == row.INDEX and dev.main_ifname == ifname then
                local own = dev.mainidx == row.mainidx
                local alias = slot > l1dat_parser.MAX_NUM_DBDC_BAND and
                    row.init_path and row.init_path ~= "" and
                    dev.profile_path == l1dat_parser.token_get(row.profile_path, slot)
                if alias or (own and not slots[dev]) then
                    slots[dev] = { card = card, slot = slot }
                end
            end
        end
    end
    for name, dev in pairs(devs.devname_ridx) do
        if not slots[dev] then return nil end
        names[#names + 1] = name
    end
    table.sort(names, function(a, b)
        local x, y = slots[devs.devname_ridx[a]], slots[devs.devname_ridx[b]]
        if x.card ~= y.card then return x.card < y.card end
        if x.slot ~= y.slot then return x.slot < y.slot end
        return a < b
    end)
    return names, slots
end

function l1dat_parser.whnat_groups(devs)
    local groups, seen = {}, {}
    for _, entry in ipairs(devs) do
        local path = entry.init_path
        if path and path ~= "" and not seen[path] then
            local profiles, first = {}, nil
            for profile in (entry.profile_path or ""):gmatch("[^;]+") do
                first = first or profile
                profiles[profile] = true
            end
            local master
            for name, dev in pairs(devs.devname_ridx) do
                if dev.profile_path == first and dev.INDEX == entry.INDEX and
                    dev.mainidx == entry.mainidx then
                    master = name
                    break
                end
            end
            if master then
                groups[#groups + 1] = {path = path, profiles = profiles, master = master}
                seen[path] = true
            end
        end
    end
    return groups
end

function l1dat_parser.whnat_owners(devs)
    local owners = {}
    for _, group in ipairs(l1dat_parser.whnat_groups(devs)) do
        for name, dev in pairs(devs.devname_ridx) do
            if group.profiles[dev.profile_path] then owners[name] = group.master end
        end
    end
    -- Older DBDC profiles have no separate init_path.
    for name, dev in pairs(devs.devname_ridx) do
        if not owners[name] then
            owners[name] = name
            for primary, candidate in pairs(devs.devname_ridx) do
                if candidate.INDEX == dev.INDEX and candidate.mainidx == dev.mainidx and
                    candidate.subidx == 1 then
                    owners[name] = primary
                    break
                end
            end
        end
    end
    return owners
end

function l1dat_parser.add_default_value(l1cfg)
    for k, v in ipairs(l1cfg) do

        for opt, default in pairs(l1cfg_options) do
            if ( opt == "ext_ifname" ) then
                v[opt] = v[opt] or v["main_ifname"].."_"
            else
                v[opt] = v[opt] or default..k.."_"
            end
        end
    end

    return l1cfg
end

function l1dat_parser.device_band(dev)
    if dev.band == "2.4g" then return "2g" end
    if dev.band == "2g" or dev.band == "5g" or dev.band == "6g" then return dev.band end
    if dev.INDEX ~= "MT7990" then return nil end
    if dev.main_ifname == "ra0" then return "2g" end
    if dev.main_ifname == "rai0" then return "5g" end
    if dev.main_ifname == "rax0" then return "6g" end
end

function l1dat_parser.get_value_by_idx(devidx, mainidx, subidx, key)
    --print("Enter l1dat_parser.get_value_by_idx("..devidx..","..mainidx..", "..subidx..", "..key..")<br>")
    if not devidx or not mainidx or not key then return end

    local devs = l1dat_parser.load_l1_profile(l1dat_parser.L1_DAT_PATH)
    if not devs then return end

    local dev_ridx = l1dat_parser.DEV_RINDEX
    local sidx = subidx or 1
    local devname1  = devidx.."_"..mainidx
    local devname2  = devidx.."_"..mainidx.."_"..sidx

    --print("devnam1=", devname1, "devname2=", devname2, "<br>")
    return devs[dev_ridx][devname2] and devs[dev_ridx][devname2][key]
           or devs[dev_ridx][devname1] and devs[dev_ridx][devname1][key]
end

function l1dat_parser.l1_ifname_to_datpath(ifname)
    if not ifname then return end

    local devs = l1dat_parser.load_l1_profile(l1dat_parser.L1_DAT_PATH)
    if not devs then return end

    local ridx = l1dat_parser.IF_RINDEX
    return devs[ridx][ifname] and devs[ridx][ifname].profile_path
end

function l1dat_parser.l1_ifname_to_zone(ifname)
    if not ifname then return end

    local devs = l1dat_parser.load_l1_profile(l1dat_parser.L1_DAT_PATH)
    if not devs then return end

    local ridx = l1dat_parser.IF_RINDEX
    return devs[ridx][ifname] and devs[ridx][ifname].nvram_zone
end

function l1dat_parser.l1_zone_to_ifname(zone)
    if not zone then return end

    local devs = l1dat_parser.load_l1_profile(l1dat_parser.L1_DAT_PATH)
    if not devs then return end

    local zone_dev
    for _, dev in pairs(devs[l1dat_parser.DEV_RINDEX]) do
        if dev.nvram_zone == zone then
            zone_dev = dev
        end
    end

    if not zone_dev  then
        return nil
    else
        return zone_dev.main_ifname, zone_dev.ext_ifname, zone_dev.apcli_ifname, zone_dev.wds_ifname, zone_dev.mesh_ifname
    end
end

-- input: L1 profile path.
-- output A table, devs, contains
--   1. devs[%d] = table of each INDEX# in the L1 profile
--   2. devs.ifname_ridx[ifname]
--         = table of each ifname and point to relevant contain in dev[$d]
--   3. devs.devname_ridx[devname] similar to devs.ifnameridx, but use devname.
--      devname = INDEX#_value.mainidx(.subidx)
-- Using *_ridx do not need to handle name=k1;k2 case of DBDC card.
function l1dat_parser.load_l1_profile(path, unclaimed, claimed, physical)
    local devs = setmetatable({}, {__index=
                     function(tbl, key)
                           --local util = require("luci.util")
                           --print("metatable function:", util.serialize_data(tbl), key)
                           --print("-----------------------------------------------")
                           if ( string.match(key, "^%d+")) then
                               tbl[key] = {}
                               return tbl[key]
                           end
                     end
                 })
    --local nixio = require("nixio")
    local chipset_num = {}
    local dir = io.popen("ls /etc/wireless/")
    if not dir then return end
    local fd = io.open(path, "r")
    if not fd then return end

    -- convert l1 profile into lua table
    for line in fd:lines() do
        line = l1dat_parser.__trim(line)
        if string.byte(line) ~= string.byte("#") then
            local i = string.find(line, "=")
            if i then
                local k, v, k1, k2
                k = l1dat_parser.__trim( string.sub(line, 1, i-1) )
                v = l1dat_parser.__trim( string.sub(line, i+1) )
                k1, k2 = string.match(k, "INDEX(%d+)_(.+)")
                if k1 then
                    k1 = tonumber(k1) + 1
                    --if devs[k1][k2] then
                    --    nixio.syslog("warning", "skip repeated key"..line)
                    --end
                    devs[k1][k2] = v or ""
                else
                    k1 = string.match(k, "INDEX(%d+)")
                    k1 = tonumber(k1) + 1
                    devs[k1]["INDEX"] = v

                    chipset_num[v] = (not chipset_num[v] and 1) or chipset_num[v] + 1
                    devs[k1]["mainidx"] = chipset_num[v]
                end
            --else
            --    nixio.syslog("warning", "skip line without '=' "..line)
            end
        --else
        --    nixio.syslog("warning", "skip comment line "..line)
        end
    end

    l1dat_parser.add_default_value(devs)
    --local util = require("luci.util")
    --local seen2 = {}
    -- print("Before setup ridx", util.serialize_data(devs, seen2))

    -- Force to setup reverse indice for quick search.
    -- Benifit:
    --   1. O(1) search with ifname, devname
    --   2. Seperate DBDC name=k1;k2 format in the L1 profile into each
    --      ifname, devname.
    local dbdc_if = {}
    local ridx = l1dat_parser.IF_RINDEX
    local dridx = l1dat_parser.DEV_RINDEX
    local band_num = l1dat_parser.MAX_NUM_DBDC_BAND
    local k, v, dev, i , j, last
    local devname
    devs[ridx] = {}
    devs[dridx] = {}
    for _, dev in ipairs(devs) do
        dbdc_if[band_num] = l1dat_parser.token_get(dev.main_ifname, band_num, nil)
        if dbdc_if[band_num] then
            for i = 1, band_num - 1 do
                dbdc_if[i] = l1dat_parser.token_get(dev.main_ifname, i, nil)
            end
            for i = 1, band_num do
                devs[ridx][dbdc_if[i]] = {}
                devs[ridx][dbdc_if[i]]["subidx"] = i

                for k, v in pairs(dev) do
                    if  k == "INDEX" or k == "EEPROM_offset" or k == "EEPROM_size"
                       or k == "mainidx" then
                        devs[ridx][dbdc_if[i]][k] = v
                    else
                        devs[ridx][dbdc_if[i]][k] = l1dat_parser.token_get(v, i, "")
                    end
                end
                devname = dev.INDEX.."_"..dev.mainidx.."_"..devs[ridx][dbdc_if[i]]["subidx"]
                devs[dridx][devname] = devs[ridx][dbdc_if[i]]
            end

            local apcli_if, wds_if, ext_if, mesh_if = {}, {}, {}, {}

            for i = 1, band_num do
                ext_if[i] = l1dat_parser.token_get(dev.ext_ifname, i, nil)
                apcli_if[i] = l1dat_parser.token_get(dev.apcli_ifname, i, nil)
                wds_if[i] = l1dat_parser.token_get(dev.wds_ifname, i, nil)
                mesh_if[i] = l1dat_parser.token_get(dev.mesh_ifname, i, nil)
            end

            for i = 1, l1dat_parser.MAX_NUM_EXTIF - 1 do -- ifname idx is from 0
                for j = 1, band_num do
                    devs[ridx][ext_if[j]..i] = devs[ridx][dbdc_if[j]]
                end
            end

            for i = 0, l1dat_parser.MAX_NUM_APCLI - 1 do
                for j = 1, band_num do
                    devs[ridx][apcli_if[j]..i] = devs[ridx][dbdc_if[j]]
                end
            end

            for i = 0, l1dat_parser.MAX_NUM_WDS - 1 do
                for j = 1, band_num do
                    devs[ridx][wds_if[j]..i] = devs[ridx][dbdc_if[j]]
                end
            end

            for i = 0, l1dat_parser.MAX_NUM_MESH - 1 do
                for j = 1, band_num do
                    if mesh_if[j] then
                        devs[ridx][mesh_if[j]..i] = devs[ridx][dbdc_if[j]]
                    end
                end
            end

        else
            devs[ridx][dev.main_ifname] = dev

            devname = dev.INDEX.."_"..dev.mainidx
            devs[dridx][devname] = dev

            for i = 1, l1dat_parser.MAX_NUM_EXTIF - 1 do  -- ifname idx is from 0
                devs[ridx][dev.ext_ifname..i] = dev
            end

            for i = 0, l1dat_parser.MAX_NUM_APCLI - 1 do  -- ifname idx is from 0
                devs[ridx][dev.apcli_ifname..i] = dev
            end

            for i = 0, l1dat_parser.MAX_NUM_WDS - 1 do  -- ifname idx is from 0
                devs[ridx][dev.wds_ifname..i] = dev
            end

            for i = 0, l1dat_parser.MAX_NUM_MESH - 1 do  -- ifname idx is from 0
                devs[ridx][dev.mesh_ifname..i] = dev
            end
        end
    end

    -- Read-only preflight needs canonical bindings even when two UCI aliases
    -- compete for the same slot. Only the filtered map below grants ownership.
    if physical then
        for name, dev in pairs(devs[dridx]) do physical[name] = dev end
    end

    -- Preserve UCI radio names when returning from the new manager to WEXT.
    local ok, uci = pcall(require, "uci")
    if ok then
        local cursor = uci.cursor()
        local physical = devs[dridx]
        local names, canonical, ambiguous, blocked, mapped = {}, {}, {}, {}, {}
        -- foreach returns false for a valid package with no radios too.
        local listed = (unclaimed or claimed) and cursor:load("wireless")
        cursor:foreach("wireless", "wifi-device", function(section)
            if section.type ~= "mtwifi" then return end
            local by_name = physical[section[".name"]]
            local by_dev = physical[section.devname]
            local by_phy = devs[ridx][section.phy]
            if by_phy and by_phy.main_ifname ~= section.phy then by_phy = nil end
            local dev = by_dev or by_name or by_phy
            if (section.devname and not by_dev) or
                (by_name and by_name ~= dev) or (by_phy and by_phy ~= dev) then
                -- Neither side of a contradictory binding is a missing radio.
                if by_name then blocked[by_name] = true end
                if by_phy then blocked[by_phy] = true end
                if by_dev then blocked[by_dev] = true end
                return
            end
            if dev then
                if names[dev] and names[dev] ~= section[".name"] then ambiguous[dev] = true end
                names[dev] = section[".name"]
                if physical[section[".name"]] == dev then canonical[dev] = section[".name"] end
            end
        end)
        cursor:close()
        local aliases = {}
        for name, dev in pairs(physical) do
            local owner = canonical[dev] or (not ambiguous[dev] and (names[dev] or name))
            -- Conflicting aliases without a canonical owner must not create
            -- a new default AP beside the saved configuration.
            if owner and not blocked[dev] then
                -- A deleted UCI alias can only be retired on an unowned slot.
                if unclaimed and listed and not names[dev] then unclaimed[name] = true end
                if claimed and listed and not ambiguous[dev] and names[dev] == owner then
                    claimed[owner] = true
                end
                mapped[owner] = dev
                aliases[name] = dev
            end
        end
        devs[dridx] = setmetatable(mapped, { __index = aliases })
    end
    fd:close()
    return devs
end

return l1dat_parser
