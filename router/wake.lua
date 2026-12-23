local socket = require("socket")
local mac, broadcast = arg[1], arg[2]
assert(mac and mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$"), "Invalid MAC")
assert(broadcast and broadcast:match("^%d+%.%d+%.%d+%.%d+$"), "Invalid broadcast")
local bytes = {}
for part in mac:gmatch("%x%x") do bytes[#bytes+1] = string.char(tonumber(part,16)) end
local payload = string.rep(string.char(255),6)..string.rep(table.concat(bytes),16)
local s = assert(socket.udp())
assert(s:setoption("broadcast",true))
assert(s:sendto(payload,broadcast,9))
s:close()
print("WOL packet sent")
