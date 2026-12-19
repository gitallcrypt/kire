-- Values chosen by tests, tables built with keys and `...`, a local in a
-- `do` block of the same name as one outside it, `return` before more code;
-- conditions with all of a call's values and a metamethod's fallback; a
-- loop's label after the locals set before it; values read before the
-- variable they read is given another (a local, an upvalue); a `goto` back
-- to the start of a loop, after a condition that is no `while`'s. Also
-- built stripped (`-s`): values of tests in registers used again. Calls
-- in a multiple assignment, in their order. A loop's variable set before
-- it; a function taking a variable of the one that makes it; a table of
-- more than 8 values. Negative keys set in a constructor; a parameter
-- given a value. A function and a table each read more than once; a
-- table of 60 values (two batches in the same registers); a constructor's
-- keys from calls; a variable set to nil, then in a loop. A `do` block
-- whose local function hides a global after it; `goto` out of a `do`
-- block; `goto` the end of a loop's body. A new table as an operand of a
-- condition of several tests. Loops left by `break` only.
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
local n = #t
assert(select(n, table.unpack(t)) == n and select("#", table.unpack(t)) == n)
assert(#t == 3 and t[1] == n - 2)
assert(not s and string.find(z, string.rep("a", 2)))
print(z, y, w, u, mt, s, t, f(-1), ("%d"):format(3))
do
  local lo, hi = 0, 20
  while lo < hi do
    local m = (lo + hi) // 2
    if m > 5 then lo = m + 1 else hi = m end
  end
  print(lo)
end
do
  local p, q, r
  p = {"a"}; q = 1; r = p
  q, p[q], p = 2, q, q
  print(p, q, r[1])
  local function g() r.x, r = 10, 20 end
  g()
end
local tries = 0
::again::
tries = tries + 1
local r3 = tries * 3
if not (r3 > 7 and tries > 2) then goto again end
print(tries)
print(#table.move({10, 20, 30}, 1, 3, 2))
local log = {}
local function side(k) log[#log + 1] = k; return k end
local g1, g2
g1, g2 = side(1), side(2)
print(g1, g2, log[1])
local flag = nil
while not flag do flag = 0 end
local count = 0
local function bump() count = count + 1; return count end
bump()
local big = {nil, nil, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
print(flag, count, #big)
local neg = {[-10] = 1, [-9] = 2, [-8] = 3}
local function withdef(fn) if not fn then fn = function(x) return x end end return fn(7) end
print(neg[-9], withdef())
local function twice(a, ...) local x = {n = select('#', ...), ...}; return x.n + #x end
print(twice({twice}, twice, 2))
local sixty = {"s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15", "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23", "s24", "s25", "s26", "s27", "s28", "s29", "s30", "s31", "s32", "s33", "s34", "s35", "s36", "s37", "s38", "s39", "s40", "s41", "s42", "s43", "s44", "s45", "s46", "s47", "s48", "s49", "s50", "s51", "s52", "s53", "s54", "s55", "s56", "s57", "s58", "s59", "s60"}
print(#sixty, sixty[55])
local byk = {[side(3)] = "a", [side(4)] = "b"}
print(byk[3], byk[4])
local ff
for i = 1, 3 do ff = function() return i end break end
print(ff())
local xd = 1
do
  local function fd(n) return n end
  print(fd(2))
end
fd = print
do
  local yd = 12
  goto ld1
  ::ld2:: xd = xd + 1; goto ld3
  ::ld1:: xd = yd; goto ld2
end
::ld3::
for i = 1, 3 do
  if i == 2 then goto cont end
  fd(i)
  ::cont::
end
assert(type(nil) == "nil" and type{} == "table" and type(type) == "function")
local acc = {}
while 1 do
  local v = side(#acc)
  if v > 2 then break end
  acc[#acc + 1] = v
end
local wn = 0
while true do
  wn = wn + 1
  if wn > 3 then break end
end
print(#acc, wn)
