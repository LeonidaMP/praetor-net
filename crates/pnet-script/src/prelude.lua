-- Praetor resource runtime, Lua side. Loaded into every resource's Lua state
-- before its own files. __lmp_host, __lmp_now and __lmp_functions come from the
-- runtime and are removed from the globals here.
local host, now, functions, side = __lmp_host, __lmp_now, __lmp_functions, __lmp_side
__lmp_host, __lmp_now, __lmp_functions, __lmp_side = nil, nil, nil, nil

local handlers, nets, commands, timers, ticks = {}, {}, {}, {}, {}
local nextTimer = 1
local pack, unpack = table.pack, table.unpack

local function report(where, err)
  host("log", pack("error", where .. ": " .. tostring(err)))
end

local function add(list, name, fn, what)
  if type(name) ~= "string" or type(fn) ~= "function" then
    error(what .. " expects (name, function)", 3)
  end
  local l = list[name]
  if not l then l = {}; list[name] = l end
  l[#l + 1] = fn
  return fn
end

function on(name, fn) return add(handlers, name, fn, "on") end
function onNet(name, fn) return add(nets, name, fn, "onNet") end
function off(name, fn)
  for _, list in ipairs({ handlers, nets }) do
    local l = list[name]
    if l then
      for i = #l, 1, -1 do if l[i] == fn then table.remove(l, i) end end
    end
  end
end
function emit(name, ...) host("emit", pack(name, ...)) end
if side == "server" then
  function emitClient(name, target, ...) host("emitClient", pack(name, target, ...)) end
else
  function emitServer(name, ...) host("emitServer", pack(name, ...)) end
end

function setTimeout(fn, ms)
  if type(fn) ~= "function" then error("setTimeout expects (function, ms)", 2) end
  local id = nextTimer
  nextTimer = id + 1
  timers[id] = { fn = fn, at = now() + math.max(0, tonumber(ms) or 0) }
  return id
end
function setInterval(fn, ms)
  local id = setTimeout(fn, ms)
  timers[id].every = math.max(1, tonumber(ms) or 0)
  return id
end
function clearTimer(id) timers[id] = nil end
clearTimeout, clearInterval = clearTimer, clearTimer

function registerCommand(name, fn, restricted)
  if type(name) ~= "string" or type(fn) ~= "function" then
    error("registerCommand expects (name, function[, restricted])", 2)
  end
  commands[name] = fn
  host("registerCommand", pack(name, restricted == true))
end

function onTick(fn)
  if type(fn) ~= "function" then error("onTick expects a function", 2) end
  ticks[#ticks + 1] = fn
  return fn
end

function print(...)
  local parts = pack(...)
  for i = 1, parts.n do parts[i] = tostring(parts[i]) end
  host("log", pack("info", table.concat(parts, " ", 1, parts.n)))
end

for _, name in ipairs(functions) do
  _G[name] = function(...) return host(name, pack(...)) end
end

local function call(where, fn, args)
  local ok, result = xpcall(fn, debug and debug.traceback or tostring, unpack(args, 1, args.n or #args))
  if not ok then report(where, result); return nil end
  return result
end

function __lmp_dispatch(kind, name, args)
  if kind == "command" then
    local fn = commands[name]
    if fn then call("command /" .. name, fn, args) end
    return true
  end
  local list = (kind == "net") and nets[name] or handlers[name]
  if not list then return true end
  local copy = { unpack(list) }
  local keep = true
  for _, fn in ipairs(copy) do
    if call(kind .. " " .. name, fn, args) == false then keep = false end
  end
  return keep
end

function __lmp_timers()
  local t = now()
  local due = {}
  for id, timer in pairs(timers) do
    if timer.at <= t then due[#due + 1] = id end
  end
  table.sort(due)
  for _, id in ipairs(due) do
    local timer = timers[id]
    if timer then
      if timer.every then timer.at = t + timer.every else timers[id] = nil end
      call("timer", timer.fn, { n = 0 })
    end
  end
end

function __lmp_tick()
  for _, fn in ipairs(ticks) do call("tick", fn, { n = 0 }) end
end
