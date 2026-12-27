local n = 0
repeat
  n = n + 1
  do break end
until n >= 2 or n * 1000 < 1
print(n)
