local n = 0
local function f(x) return x end
repeat
  n = n + 1
  if f(n) < f(2) or f(n) == 7 then local s = tostring(n) .. tostring(f(n)) end
until n >= 3 or (8 < 1)
print(n)
