-- Run only the unmodified station-table and retry functions. No ubus access.
local file = assert(io.open(arg[1], "rb"))
local source = file:read("*a")
file:close()
local section = assert(source:match("(local function dbm.-)local function secondary_slots"))
local code = assert(loadstring("local req,cursor,call=...\n" .. section .. "\nreturn station_table,retry_rates"))
local req, cursor, reads, fresh = {op="overview"}, {get=function() return nil end}, 0, {}
local station_table, retry_rates = code(req, cursor, function()
    reads = reads + 1
    return {results=fresh}
end)
local a,b="02:00:00:00:00:a1","02:00:00:00:00:b2"
local function sta(mac,rate)
    return {mac=mac,connected_time=10,rx={eht=true,rate=rate,mhz=80,bytes=0,packets=0},
            tx={rate=0,bytes=123,mhz=0},signal=-50}
end
for _,name in ipairs({"rai0","rai1"}) do
    local ap={name=name,radio="na",identity_network="lan"}
    for _,mode in ipairs({"overview","snapshot"}) do
        req.op=mode
        local rows=station_table({sta(a,54000),sta(a:upper(),960000),sta(b,12000),
                sta("ff:ff:ff:ff:ff:ff",10),sta("00:00:00:00:00:00",10)}, {}, ap)
        assert(#rows==3 and rows[1].mac==a and rows[2].mac==a and rows[3].mac==b)
        assert(rows[1].rx_rate==54000 and rows[2].rx_rate==960000 and rows[1].tx_rate==nil)
        assert(rows[1].rx_bytes==0 and rows[1].tx_bytes==123)
        assert((rows[1].rx_wifi==7)==(mode=="overview"))
    end
    req.op="overview"
    local function missing()
        local s=sta(a,0)
        s.rx.rate_issue="mu_no_ru"
        return s
    end
    local old={missing(),sta(b,80000)}
    reads=0
    fresh={sta(a,125000),sta(a,5000)}
    retry_rates(ap,old)
    assert(reads==1 and old[1].rx.rate==0 and old[2].rx.rate==80000)
    fresh={sta(b,90000),sta(a,123456)}
    fresh[2].connected_time=3
    retry_rates(ap,old)
    assert(reads==2 and old[1].rx.rate==0)
    fresh[2].connected_time=11
    fresh[2].rx.bytes=800
    retry_rates(ap,old)
    assert(reads==3 and old[1].rx.rate==123456 and old[1].rx.bytes==0 and old[2].rx.rate==80000)
    print("PASS",name,"duplicates, invalid MAC, true zero, absent rates, retry duplicates, reassociation, reordered samples")
end

req.op="snapshot"
local ap={name="rai0",radio="na",standalone=true,inform_binding="local"}
local s=sta(a,54000)
s.inactive=2300
local row=station_table({s}, {}, ap)[1]
assert(ap.local_idle[a]==2 and row.idletime==nil)
ap.local_idle=nil
s.inactive=11000
station_table({s}, {}, ap)
assert(ap.local_idle==nil)
s.inactive=0
ap.inform_binding="42"
station_table({s}, {}, ap)
assert(ap.local_idle==nil)
print("PASS idle age, previous association and managed interface")
