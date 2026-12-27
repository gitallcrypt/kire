local function count(...) local n = 0 for k in ... do n = n + 1 end return n end
print(count(next, { a = 1, b = 2 }))
