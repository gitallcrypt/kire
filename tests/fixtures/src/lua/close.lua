-- To-be-closed variables without names (change 975): the first is closed
-- before the second, and its register is another's in between.
local log = {}
local function closing(name)
  return setmetatable({}, { __close = function() log[#log + 1] = name end })
end
local function run()
  do
    local z <close> = closing("z")
  end
  log[#log + 1] = "between"
  local y <close> = closing("y")
  return 10
end
assert(run() == 10)
assert(table.concat(log, " ") == "z between y")
