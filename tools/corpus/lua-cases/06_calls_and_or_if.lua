local function f(x) return x end
local function g(a, b, c) if (f(a) < 1 and f(b) == f(a) + 2) or c then print('yes') else print('no') end end
g(0, 2) g(0, 3, true) g(5, 2)
