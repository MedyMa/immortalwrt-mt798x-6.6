-- Identify associated clients from DNS-SD TXT records on their access-point bridge.
local fs, nixio, json = require("nixio.fs"), require("nixio"), require("cjson")
local services = {
    ["_device-info._tcp"] = {key="model", rank=3},
    ["_companion-link._tcp"] = {key="rpmd", rank=2},
    ["_airplay._tcp"] = {key="model", rank=2},
    ["_raop._tcp"] = {key="am", rank=1},
    ["_googlecast._tcp"] = {key="md", rank=2},
}
local cachefile = "/var/run/be14-ucg-mdns.json"

local function values(value)
    if type(value) == "table" then return value end
    return type(value) == "string" and {value} or {}
end

local function address(value)
    local ip = type(value) == "string" and value:lower():match("^([^%%]+)")
    if ip and ip:match("^[%x:.]+$") and ip:find("[.:]") then return ip end
end

-- An address seen under two MACs, or a DNS record pointing at two owners, is ambiguous.
local function merge(owner, other)
    if owner == nil then return other end
    if other ~= nil and owner ~= other then return false end
    return owner
end

-- Multiple addresses on the same bridge may name a single device. Keep
-- one deterministic address for the live neighbor check. The owner merge
-- still vetoes *every* disagreement, including between address families.
local function source_address(current, addr)
    if type(addr) ~= "string" then return current end
    if type(current) ~= "string" then return addr end
    if current:find(":", 1, true) and not addr:find(":", 1, true) then return addr end
    return current
end

local function addresses_owner(owners, rec)
    local owner, source
    for _, key in ipairs({"ipv4", "ipv6"}) do
        for _, ip in ipairs(values(rec[key])) do
            local addr = address(ip)
            owner = merge(owner, owners[addr])
            if owners[addr] then source = source_address(source, addr) end
        end
    end
    return owner, source
end

local function consider(candidate, txt, spec, label, source, iface)
    for _, entry in ipairs(values(txt)) do
        if type(entry) == "string" then
            local key, model = entry:match("^([^=]+)=(.+)$")
            if key and key:lower() == spec.key and label(model) then
                if spec.rank > candidate.rank then
                    candidate.rank, candidate.model, candidate.source, candidate.iface = spec.rank, model, source, iface
                elseif spec.rank == candidate.rank then
                    candidate.model = merge(candidate.model, model)
                    candidate.source = source_address(candidate.source, source)
                    candidate.iface = merge(candidate.iface, iface)
                end
            end
        end
    end
end

local function local_name(name)
    if type(name) ~= "string" then return end
    local short = name:match("^([^.]+)")
    if short and #short <= 63 and not short:find("[%c\\/]") then return short end
end

return function(aps, hosts, call, label)
    local owners, stations = {}, {}
    for mac, host in pairs(hosts) do
        for _, key in ipairs({"ipaddrs", "ip6addrs"}) do
            for _, value in ipairs(values(host[key])) do
                local ip = address(value)
                if ip then owners[ip] = merge(owners[ip], mac) end
            end
        end
    end
    for _, ap in ipairs(aps) do
        local master = fs.readlink("/sys/class/net/" .. ap.name .. "/master")
        local bridge = master and master:match("([^/]+)$")
        for _, row in ipairs(ap.sta_table or {}) do
            if not row.device_name then
                local item = stations[row.mac] or {rows={}, names={}, rank=0, bridge=bridge}
                item.rows[#item.rows+1] = row
                if item.bridge ~= bridge then item.bridge = false end
                local name = local_name(row.hostname)
                if name then item.names[name] = true end
                stations[row.mac] = item
            end
        end
    end
    if not next(stations) then return end

    local host_owners, host_sources = {}, {}
    for hostname, record in pairs(call("umdns", "hosts", {array=true})) do
        local owner, source = addresses_owner(owners, record)
        host_owners[hostname:lower()] = merge(host_owners[hostname:lower()], owner)
        host_sources[hostname:lower()] = source_address(host_sources[hostname:lower()], source)
        local name = local_name(hostname)
        if name and owner and stations[owner] then stations[owner].names[name] = true end
    end
    -- macOS can publish device-info as TXT only, using a sharing service's
    -- instance name (e.g. "Office Mac") instead of its DHCP name ("Mac.lan").
    local browse = call("umdns", "browse", {array=true, address=true})
    local instances, sources = {}, {}
    for service, records in pairs(browse) do
        for instance, record in pairs(records) do
            local host = type(record.host) == "string" and record.host:lower()
            local owner, source = addresses_owner(owners, record)
            owner, source = merge(owner, host_owners[host]), source_address(source, host_sources[host])
            local item = stations[owner]
            if item and (not record.iface or record.iface == item.bridge) and services[service] then
                consider(item, record.txt, services[service], label, source, record.iface)
            end
            if record.iface and local_name(instance) == instance then
                local names = instances[record.iface] or {}
                instances[record.iface] = names
                names[instance] = merge(names[instance], owner)
                local ips = sources[record.iface] or {}
                sources[record.iface] = ips
                ips[instance] = source_address(ips[instance], source)
            end
        end
    end
    for bridge, names in pairs(instances) do
        for name, mac in pairs(names) do
            if mac and stations[mac] and stations[mac].bridge == bridge then
                stations[mac].names[name] = "service"
            end
        end
    end

    -- The agent and LuCI can sample at the same time. Only one sends new queries
    -- or updates the volatile cache. Neither waits for a multicast response.
    local lock = nixio.open(cachefile .. ".lock", nixio.open_flags("rdwr", "creat"), "600")
    local writer = lock and lock:lock("tlock")
    local ok, state = pcall(json.decode, fs.readfile(cachefile) or "")
    if not ok or type(state) ~= "table" then state = {} end
    local now = nixio.sysinfo().uptime
    local changed, queries = false, {}
    for key, entry in pairs(state) do
        if type(entry) ~= "table" or (tonumber(entry.expires) or 0) <= now then
            state[key], changed = nil, true
        end
    end
    local function query(bridge, question, kind)
        local key = bridge .. "/" .. question:lower() .. "/" .. kind
        if writer and not state[key] and not queries[key] then
            queries[key] = {interface=bridge, question=question, type=kind}
        end
    end
    local function fetch(bridge, question, kind)
        return call("umdns", "fetch", {interface=bridge, question=question, type=kind}).records or {}
    end
    for mac, item in pairs(stations) do
        local bridge = item.bridge
        if bridge and item.rank < services["_device-info._tcp"].rank then
            for name, evidence in pairs(item.names) do
                local hostname, instance = name .. ".local", name .. "._device-info._tcp.local"
                local records = fetch(bridge, instance, 16)
                if #records > 0 then
                    local owner = evidence == "service" and mac or nil
                    local source
                    if evidence == "service" then source = (sources[bridge] or {})[name] end
                    for _, rec in ipairs(fetch(bridge, hostname, 255)) do
                        if (rec.type == "A" or rec.type == "AAAA") and rec.name:lower() == hostname:lower() then
                            local addr = address(rec.target)
                            owner = merge(owner, owners[addr])
                            if owners[addr] then source = source_address(source, addr) end
                        end
                    end
                    local linked = (instances[bridge] or {})[name]
                    if owner == mac and (linked == nil or linked == mac) then
                        for _, rec in ipairs(records) do
                            if rec.type == "TXT" and rec.name:lower() == instance:lower() then
                                consider(item, rec.data, services["_device-info._tcp"], label, source, bridge)
                            end
                        end
                    end
                end
                if item.rank < services["_device-info._tcp"].rank then
                    if evidence ~= "service" then
                        query(bridge, hostname, 1)
                        query(bridge, hostname, 28)
                    end
                    query(bridge, instance, 16)
                end
            end
            if item.rank == 0 then
                for service in pairs(services) do query(bridge, service .. ".local", 12) end
            end
        end

        local row = item.rows[1]
        local ip = address(row.ip) or address((row.ipv6 or {})[1])
        local cached = state[mac]
        local model, proof, iface = item.model, item.source, item.iface
        if bridge and ip and owners[ip] == mac then
            if model then
                if not cached or cached.model ~= model or cached.bridge ~= bridge or cached.ip ~= ip or
                    cached.hostname ~= row.hostname or cached.proof ~= proof or cached.proof_iface ~= iface
                    or cached.expires < now + 840 then
                    state[mac] = {model=model, bridge=bridge, ip=ip, hostname=row.hostname,
                        expires=now+900, proof=proof, proof_iface=iface}
                    changed = true
                end
            elseif item.rank == 0 and cached and cached.bridge == bridge and cached.ip == ip and
                    cached.hostname == row.hostname then
                model, proof, iface = label(cached.model), cached.proof, cached.proof_iface
            end
        end
        if not model and cached then state[mac], changed = nil, true end
        if model then
            for _, station in ipairs(item.rows) do
                station.device_name, station.model_source = model, "mdns"
                -- The address that selected the winning TXT, not the first
                -- global host hint. Older cache entries have no proof.
                if type(proof) == "string" and owners[proof] == mac and type(iface) == "string" then
                    station.model_address, station.model_interface = proof, iface
                end
            end
        end
    end
    if writer then
        local sent = 0
        for key, args in pairs(queries) do
            call("umdns", "query", args)
            state[key], changed = {expires=now+60}, true
            sent = sent + 1
            if sent == 24 then break end
        end
        if changed and fs.writefile(cachefile .. ".new", json.encode(state)) then
            fs.rename(cachefile .. ".new", cachefile)
        end
    end
    if lock then lock:close() end
end
