local function f(x) return x end
local function g(a, b) if not (f(a) <= f(b)) then return 1 elseif 0.5 <= f(b) and f(a) >= f(b) then return 2 elseif -7 < f(a) then return 3 end end
print(g(2, 1), g(1, 1), g(0, 3), g(-9, 3))
