-- Conditions of several tests: in an `if`, as a value, and a `break`.
local st, msg, x = ...
assert(not st and not msg and x == 1)
local ok = x ~= nil and x < 10
if st and (msg or x) then print(1) end
while x > 0 and not st do
  x = x - 1
  if x == 5 or msg then break end
end
print(ok)
