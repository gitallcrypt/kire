-- Expressions whose text needs parentheses, numbers that keep their type,
-- strings with bytes, functions stored in tables, and a goto.
local x, t = ...
print((x + 1) * 2, x - (x - 1), 2 ^ -x, (-x) ^ 2, 1 << x, x >> 1)
print(3.0, 1e16, -0.0, "a\1" .. "2", "\255\0z")
print(({ 10, 20 })[2], ("abc"):upper(), #t .. "")
t[1] = function(a) return a end
for i = 1, 3 do
  if i == 2 then goto continue end
  print(i)
  ::continue::
end
print(5 + x, 5.2 + x, 2 - x, x << 1, x >> 2, 3 << x, x - 1 == x)
