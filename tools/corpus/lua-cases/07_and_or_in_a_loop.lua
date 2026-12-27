local v = 'q'
for k = 3, 1, -1 do
  local n = 0
  while n < 3 do n = n + 1 v = (#v > 0) and (k and k .. v or v) end
end
print(#v)
