local M = {}

local function prefix(mode)
    if type(mode) ~= "string" then return end
    if mode:match("^EHT") then return "PpMuMimo", "PpOfdma" end
    if mode:match("^HE") then return "MuMimo", "MuOfdma" end
end

function M.new_ap(cursor, device)
    local ap = {mode="ap", device=device}
    local enabled = cursor:get("wireless", device, "mu_beamformer")
    if prefix(cursor:get("wireless", device, "htmode")) and
        (enabled == "1" or enabled == "on" or enabled == "yes" or enabled == "true") then
        ap.mumimo_dl, ap.mumimo_ul = "1", "1"
    end
    return ap
end

-- A DAT list is indexed by live BSS number. Preserve empty slots and check the
-- observed SSID so an interface renumbered during reload cannot borrow a row.
function M.profile(text, mode)
    local mimo, ofdma = prefix(mode)
    if not mimo or not text then return end
    -- Older EHT profiles carry explicit PP overrides. New BE14 profiles use MU keys.
    if mimo == "PpMuMimo" and not ("\n" .. text):find("\nPpMuMimo[DU]lEnable=")
            and not ("\n" .. text):find("\nPpOfdma[DU]lEnable=") then
        mimo, ofdma = "MuMimo", "MuOfdma"
    end
    local values = {}
    for line in text:gmatch("[^\r\n]+") do
        local key, value = line:match("^([%w_]+)=(.*)$")
        if key and (key:match("^SSID%d+$") or key == "MUTxRxEnable" or
            key == mimo.."DlEnable" or key == mimo.."UlEnable" or
            key == ofdma.."DlEnable" or key == ofdma.."UlEnable") then
            values[key] = value
        end
    end

    local function flag(key, index)
        local n = 0
        for token in ((values[key] or "") .. ";"):gmatch("([^;]*);") do
            n = n + 1
            if n == index then
                if token == "1" or token == "0" then return token == "1" end
                return
            end
        end
    end

    return function(slot, ssid)
        if not slot or values["SSID"..slot] ~= ssid then return end
        local result = {ofdma_dl=flag(ofdma.."DlEnable", slot), ofdma_ul=flag(ofdma.."UlEnable", slot)}
        for dir, suffix in pairs({dl="DlEnable", ul="UlEnable"}) do
            local per_ap = flag(mimo..suffix, slot)
            local master = values.MUTxRxEnable
            if master == "0" or per_ap == false then
                result["mumimo_"..dir] = false
            elseif master == "1" or master == "3" then
                result["mumimo_"..dir] = per_ap
            end
        end
        if next(result) then return result end
    end
end

return M
