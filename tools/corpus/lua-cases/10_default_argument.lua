local function pad(s, n, c)
  if c == nil then c = ' ' end
  n = n or 5
  if type(s) ~= 'string' then s = tostring(s) end
  while #s < n do s = s .. c end
  return s
end
print(pad('a') .. '|', pad(12, 4, '-'), pad('xyz', 2))
