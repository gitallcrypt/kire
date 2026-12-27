local n, out = 0, 0
local function f() return 5 end
while n < 4 do
  n = n + 1
  local a, b, c = tostring(n), (f(n) == 1) or (f(1) > f(2) and f(3) >= 2), f()
  out = out + #a
end
print(n, out)
