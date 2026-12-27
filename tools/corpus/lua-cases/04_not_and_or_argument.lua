local function f(x) return x end
print(select(2, pcall(f, (not (f(10) < f(3))) and (-2) or 8)))
