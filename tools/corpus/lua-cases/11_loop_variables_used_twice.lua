local function f(x) return x end
local t = { q = 1 }
for i, v in ipairs({ 4, 5, 6 }) do print(t.q, -f(v) - (f(nil) or 8), f(70000 + f(i))) end
