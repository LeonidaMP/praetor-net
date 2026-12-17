// Praetor resource runtime, JavaScript side. Loaded into every resource's
// JavaScript context before its own files. __lmp_host, __lmp_now,
// __lmp_functions and __lmp_side come from the runtime and are removed here.
(function (g) {
  const host = g.__lmp_host;
  const now = g.__lmp_now;
  const functions = JSON.parse(g.__lmp_functions);
  const side = g.__lmp_side;
  delete g.__lmp_host;
  delete g.__lmp_now;
  delete g.__lmp_functions;
  delete g.__lmp_side;

  const call = (name, args) => {
    const text = host(name, JSON.stringify(args, (k, v) => (v === undefined ? null : v)));
    return text === undefined || text === null || text === "" ? undefined : JSON.parse(text);
  };
  const report = (where, error) => {
    const text = error && error.stack ? String(error) + "\n" + error.stack : String(error);
    call("log", ["error", where + ": " + text]);
  };

  const handlers = new Map();
  const nets = new Map();
  const commands = new Map();
  const timers = new Map();
  const ticks = [];
  let nextTimer = 1;

  const add = (map, name, fn, what) => {
    if (typeof name !== "string" || typeof fn !== "function") {
      throw new TypeError(what + " expects (name, function)");
    }
    if (!map.has(name)) map.set(name, []);
    map.get(name).push(fn);
    return fn;
  };

  g.on = (name, fn) => add(handlers, name, fn, "on");
  g.onNet = (name, fn) => add(nets, name, fn, "onNet");
  g.off = (name, fn) => {
    for (const map of [handlers, nets]) {
      const list = map.get(name);
      if (!list) continue;
      for (let i = list.length - 1; i >= 0; i--) if (list[i] === fn) list.splice(i, 1);
    }
  };
  g.emit = (name, ...args) => { call("emit", [name, ...args]); };
  if (side === "server") {
    g.emitClient = (name, target, ...args) => { call("emitClient", [name, target, ...args]); };
  } else {
    g.emitServer = (name, ...args) => { call("emitServer", [name, ...args]); };
  }

  g.setTimeout = (fn, ms) => {
    if (typeof fn !== "function") throw new TypeError("setTimeout expects (function, ms)");
    const id = nextTimer++;
    timers.set(id, { fn, at: now() + Math.max(0, Number(ms) || 0), every: 0 });
    return id;
  };
  g.setInterval = (fn, ms) => {
    const id = g.setTimeout(fn, ms);
    timers.get(id).every = Math.max(1, Number(ms) || 0);
    return id;
  };
  g.clearTimer = (id) => { timers.delete(id); };
  g.clearTimeout = g.clearTimer;
  g.clearInterval = g.clearTimer;

  g.registerCommand = (name, fn, restricted) => {
    if (typeof name !== "string" || typeof fn !== "function") {
      throw new TypeError("registerCommand expects (name, function[, restricted])");
    }
    commands.set(name, fn);
    call("registerCommand", [name, restricted === true]);
  };
  g.onTick = (fn) => {
    if (typeof fn !== "function") throw new TypeError("onTick expects a function");
    ticks.push(fn);
    return fn;
  };

  const line = (args) => args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" ");
  g.console = {
    log: (...a) => call("log", ["info", line(a)]),
    info: (...a) => call("log", ["info", line(a)]),
    warn: (...a) => call("log", ["warn", line(a)]),
    error: (...a) => call("log", ["error", line(a)]),
  };
  g.print = g.console.log;

  for (const name of functions) {
    g[name] = (...args) => call(name, args);
  }

  const run = (where, fn, args) => {
    try {
      return fn(...args);
    } catch (error) {
      report(where, error);
      return undefined;
    }
  };

  g.__lmp_dispatch = (kind, name, argsJson) => {
    const args = JSON.parse(argsJson);
    if (kind === "command") {
      const fn = commands.get(name);
      if (fn) run("command /" + name, fn, args);
      return "true";
    }
    const list = (kind === "net" ? nets : handlers).get(name);
    if (!list) return "true";
    let keep = true;
    for (const fn of list.slice()) {
      if (run(kind + " " + name, fn, args) === false) keep = false;
    }
    return keep ? "true" : "false";
  };

  g.__lmp_timers = () => {
    const t = now();
    const due = [];
    for (const [id, timer] of timers) if (timer.at <= t) due.push(id);
    due.sort((a, b) => a - b);
    for (const id of due) {
      const timer = timers.get(id);
      if (!timer) continue;
      if (timer.every) timer.at = t + timer.every;
      else timers.delete(id);
      run("timer", timer.fn, []);
    }
  };

  g.__lmp_tick = () => {
    for (const fn of ticks) run("tick", fn, []);
  };
})(globalThis);
