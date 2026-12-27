local function f(x) return x end
local n = 0
repeat
  n = n + 1
  if (f(n) < f(1)) or (f(n) > 1) then else break end
until n >= 3
print(n)
