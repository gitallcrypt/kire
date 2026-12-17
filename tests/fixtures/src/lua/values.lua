-- Values chosen by tests, tables built with keys and `...`, a local in a
-- `do` block of the same name as one outside it, `return` before more code.
local x, a, b, c = ...
local z = x > 1 and "a" or "b"
local y = a and b.c or c(x)
local w = a == b or c
local u = a or b or c
local mt = getmetatable(_G) or {}
local s = not a and string.find(b, "x");
(Message or print)("message")
local t = { [0] = 10, 20, 30, n = select("#", ...), ... }
local i = 10
do local i = 100; assert(i == 100) end
assert(i == 10)
local function f(n)
  if n > 0 then return n end
  do return -n end
  print("never")
end
print(z, y, w, u, mt, s, t, f(-1), ("%d"):format(3))
