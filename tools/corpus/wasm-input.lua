local t = {}
for i = 1, 200 do t[i] = (i * 7919) % 1009 + i / 3 end
table.sort(t)
local s = 0
for i, v in ipairs(t) do s = s + v * i end
print(string.format("%.6f", s), math.sqrt(s), math.floor(s / 7))
local words = {}
for w in ("the quick brown fox jumps over the lazy dog"):gmatch("%a+") do words[#words + 1] = w:upper() end
print(table.concat(words, ","))
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print(fib(20), string.rep("ab", 5), ("%5.2f|%x|%q"):format(math.pi, 255, "a\nb"))
local m = setmetatable({}, {__index = function(t, k) return k * 2 end, __add = function(a, b) return 42 end})
print(m[21], m + m, #arg, select("#", 1, nil, 3), tostring(nil), 7 // 2, 7.5 // 2, -7 % 3, 2^10, 1 << 62, 0x7fffffffffffffff + 1 == math.mininteger)
local acc = {}
for k, v in pairs({a = 1, b = 2, c = 3}) do acc[#acc + 1] = k .. "=" .. v end
table.sort(acc)
print(table.concat(acc, " "), utf8.char(72, 228, 8364), #utf8.char(8364), string.byte("A"), ("x"):rep(3, "-"))
