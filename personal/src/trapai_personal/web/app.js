"use strict";
// Every name here can be chosen by an attacker, such as a program's file name. So text only
// ever goes in through textContent, never as HTML.

const KEY = "trapai-key";
const EVERY = 3000;
const KINDS = {
  document: "Document", canary_file: "Note", credential: "Password file",
  database_records: "Customer list", api_endpoint: "Web service", mcp_tool: "AI tool (MCP)",
};
const ADDABLE = ["document", "credential", "database_records", "canary_file"];

const state = {
  view: "alerts", data: null, seen: "", chosen: null, alert: null, routine: false,
  computer: null, check: null, busy: false, ended: false,
  stale: false, draft: { kind: ADDABLE[0], place: "" },
};
const $ = (id) => document.getElementById(id);

function make(tag, options = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(options)) {
    if (["click", "change", "input", "submit"].includes(name)) node.addEventListener(name, value);
    else if (name === "class") node.className = value;
    else if (value === true) node.setAttribute(name, "");
    else if (value !== false && value !== null) node.setAttribute(name, value);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null));
  return node;
}

// Talking to TrapAI ---------------------------------------------------------------------

async function call(path, body) {
  const options = { headers: { "X-TrapAI-Key": sessionStorage.getItem(KEY) || "" } };
  if (body) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let answer;
  try {
    answer = await fetch("/api/" + path, options);
  } catch {
    throw Object.assign(new Error("The dashboard was closed."), { ended: true });
  }
  const data = await answer.json();
  if (!answer.ok) throw Object.assign(new Error(data.error), { ended: answer.status === 403 });
  return data;
}

async function connect() {
  const code = location.hash.slice(1);
  if (code) {
    history.replaceState(null, "", "/"); // keep the code out of the browser's history
    const { key } = await call("key", { code });
    sessionStorage.setItem(KEY, key);
  }
}

function end(error) {
  state.ended = true;
  $("watch").replaceChildren();
  say("");
  document.querySelectorAll("nav button").forEach((button) => { button.disabled = true; });
  $("main").replaceChildren(make("div", { class: "card" },
    make("h2", {}, "The dashboard is not connected"),
    make("p", {}, error.message),
    make("p", {}, "To open it again, run ", make("code", {}, "trapai dashboard"), " in a terminal."),
    make("p", { class: "quiet" }, "If TrapAI was watching your decoys, it still is.")));
}

function say(text, bad = false) {
  const box = $("message");
  box.hidden = !text;
  box.className = bad ? "bad" : "";
  box.textContent = text;
}

async function refresh() {
  const data = await call("overview");
  const text = JSON.stringify(data);
  if (text !== state.seen) {
    Object.assign(state, { data, seen: text, stale: true });
    drawWatch();
  }
  // Typing must not be interrupted. The rest of the view then waits until it is over.
  if (state.stale && !document.activeElement?.closest("main form")) draw();
}

// Run something the user asked for, and say how it went.
async function act(path, body, question, yes) {
  if (state.busy || (question && !(await ask(question, yes)))) return false;
  state.busy = true;
  drawWatch();
  try {
    const { message } = await call(path, body);
    say(message);
    return true;
  } catch (error) {
    if (error.ended) end(error); else say(error.message, true);
    return false;
  } finally {
    state.busy = false;
    if (!state.ended) {
      drawWatch();
      await refresh().catch(end);
    }
  }
}

function ask(text, yes) {
  const box = $("ask");
  $("ask-text").textContent = text;
  $("ask-yes").textContent = yes;
  box.returnValue = "no";
  box.showModal();
  return new Promise((resolve) => {
    box.addEventListener("close", () => resolve(box.returnValue === "yes"), { once: true });
  });
}

// Drawing -------------------------------------------------------------------------------

function drawWatch() {
  if (!state.data) return;
  const on = state.data.running;
  $("watch").replaceChildren(
    make("span", { class: "state " + (on ? "on" : "off") }, on ? "Watching" : "Not watching"),
    make("button", {
      type: "button", disabled: state.busy, class: on ? "" : "main",
      click: () => on
        ? act("stop", {}, "Stop watching? Nothing will be noticed until you start again.", "Stop watching")
        : act("start", {}),
    }, state.busy ? "One moment…" : on ? "Stop" : "Start watching"));
}

function draw() {
  if (state.ended || !state.data) return;
  state.stale = false;
  const focus = document.activeElement?.dataset?.id;
  const views = { alerts: drawAlerts, decoys: drawDecoys, computer: drawComputer };
  $("main").replaceChildren(views[state.view]());
  document.querySelectorAll("nav button").forEach((button) => {
    if (button.dataset.view === state.view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  if (focus) document.querySelector(`[data-id="${CSS.escape(focus)}"]`)?.focus();
}

const time = (text) => new Date(text).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const bullets = (items) => make("ul", {}, items.map((text) => make("li", {}, text)));

function level(name) {
  return make("span", { class: "level " + name }, name[0].toUpperCase() + name.slice(1));
}

function drawAlerts() {
  const { alerts, decoys, most_shown: most } = state.data;
  const routine = (alert) => alert.level === "informational" || alert.allowed;
  const shown = alerts.filter((alert) => state.routine || !routine(alert));
  const hidden = alerts.filter(routine).length;
  const list = shown.length
    ? make("ul", { class: "list" }, shown.map((alert) => make("li", {},
      make("button", {
        type: "button", class: "pick", "data-id": alert.id, "aria-pressed": String(alert.id === state.chosen),
        click: () => open(alert.id),
      },
      make("strong", {}, alert.headline),
      make("span", { class: "small quiet" }, level(alert.level), " · ", time(alert.when), " · ",
        alert.decoy, alert.allowed ? " · allowed" : "")))))
    : make("div", { class: "card" }, decoys.length
      ? [make("h2", {}, "Nothing has touched your decoys"),
        make("p", {}, state.data.running ? "TrapAI is watching. An alert appears here by itself."
          : "TrapAI is not watching now, so it would not notice.")]
      : [make("h2", {}, "You have no decoys yet"),
        make("p", {}, "TrapAI notices when a program touches a fake file. Add one to begin."),
        make("button", { type: "button", class: "main", click: () => go("decoys") }, "Add a decoy")]);
  return make("div", { class: "split" + (state.chosen ? " reading" : "") },
    make("section", { class: "overview", "aria-label": "Alerts" },
      make("label", { class: "check", hidden: !hidden },
        checkbox(state.routine, (on) => { state.routine = on; draw(); }),
        `Show routine and allowed activity (${hidden})`),
      list,
      alerts.length === most
        ? make("p", { class: "small quiet" }, `The newest ${most} are shown. For more: trapai alerts --limit 1000`)
        : null),
    shown.length || state.chosen ? drawAlert() : make("div"));
}

function checkbox(on, change) {
  const box = make("input", { type: "checkbox", "data-id": "routine", change: () => change(box.checked) });
  box.checked = on;
  return box;
}

function drawAlert() {
  const it = state.alert;
  if (!it) return make("section", { class: "card quiet" }, "Choose an alert to see what happened.");
  return make("section", { class: "card", id: "alert", tabindex: "-1", "aria-label": "Alert" },
    make("p", { class: "back" }, make("button", { type: "button", click: () => { state.chosen = state.alert = null; draw(); } }, "Back to all alerts")),
    make("h2", {}, it.headline),
    make("dl", {}, it.facts.map(([name, text]) => [make("dt", {}, name), make("dd", {}, text)])),
    make("h3", {}, "What to do"),
    make("p", { class: "todo" }, it.what_to_do),
    it.allowed ? make("p", { class: "quiet" }, "You allowed this program to use this decoy. You can change that under Decoys.")
      : it.can_allow ? make("button", {
        type: "button",
        click: async () => {
          const wide = it.by_script ? "" : " This covers every use of that program, whoever starts it.";
          if (await act("allow", { id: it.id }, `Stop alerting when ${it.facts[0][1]} uses this decoy?${wide} It is still recorded.`, "Allow")) open(it.id);
        },
      }, "Allow this program") : null,
    make("h3", {}, "Why you are seeing this"), bullets(it.why),
    it.thinks.length ? [make("h3", {}, "What TrapAI thinks (not proven)"), bullets(it.thinks)] : null,
    make("h3", {}, "Keep in mind"), bullets(it.keep_in_mind));
}

async function open(id) {
  try {
    const alert = await call("alert/" + encodeURIComponent(id));
    Object.assign(state, { chosen: id, alert });
    draw();
    if (matchMedia("(max-width: 56rem)").matches) $("alert").focus();
  } catch (error) {
    if (error.ended) end(error); else say(error.message, true);
  }
}

function drawDecoys() {
  const { decoys, allowed } = state.data;
  const { draft } = state; // drawing again must not lose what was typed
  const kind = make("select", { required: true, change: () => { draft.kind = kind.value; } }, ADDABLE.map((name) => make("option", { value: name }, KINDS[name])));
  const place = make("input", {
    required: true, placeholder: "~/Documents", autocomplete: "off", spellcheck: "false",
    input: () => { draft.place = place.value; },
  });
  kind.value = draft.kind;
  place.value = draft.place;
  return make("div", { class: "stack" },
    make("section", { class: "card" },
      make("h2", {}, "Add a decoy"),
      make("p", { class: "quiet" }, "TrapAI puts one fake file there. It never changes or replaces your own files."),
      make("form", {
        class: "row",
        submit: async (event) => {
          event.preventDefault();
          if (await act("add-decoy", { kind: kind.value, place: place.value })) { draft.place = ""; draw(); }
        },
      },
      make("label", {}, "What", kind),
      make("label", { class: "grow" }, "Folder", place),
      make("button", { class: "main" }, "Add decoy")),
      make("p", { class: "small quiet" }, "For a fake web service or AI tool, use the terminal: ",
        make("code", {}, "trapai decoy add api_endpoint"), " or ", make("code", {}, "mcp_tool"))),
    make("section", {},
      make("h2", {}, `Your decoys (${decoys.length})`),
      decoys.length ? make("ul", { class: "list" }, decoys.map((decoy) => make("li", { class: "item" },
        make("div", {}, make("strong", {}, decoy.label),
          make("span", { class: "small quiet" }, `${KINDS[decoy.kind]} · ${decoy.location} · added ${time(decoy.created)}`)),
        make("button", {
          type: "button", "aria-label": `Remove ${decoy.label}`,
          click: () => act("remove-decoy", { id: decoy.id }, `Remove the decoy ${decoy.location}? If someone changed the file, it is kept.`, "Remove"),
        }, "Remove")))) : make("p", { class: "quiet" }, "None yet.")),
    allowed.length ? make("section", {},
      make("h2", {}, "Programs you allowed"),
      make("ul", { class: "list" }, allowed.map((rule) => make("li", { class: "item" },
        make("div", {}, make("strong", {}, rule.program), make("span", { class: "small quiet" }, `may use ${rule.decoy}`)),
        make("button", {
          type: "button", "aria-label": `Alert me again about ${rule.program}`,
          click: async () => { if (await act("alert-again", { id: rule.id }) && state.chosen) { state.chosen = state.alert = null; } },
        }, "Alert me again"))))) : null);
}

function drawComputer() {
  const { sensor } = state.data;
  const it = state.computer;
  const yes = (on) => on ? "Yes" : "No";
  if (!it) {
    call("computer").then((data) => { state.computer = data; draw(); },
      (error) => { if (error.ended) end(error); else say(error.message, true); });
  }
  const check = state.check;
  return make("div", { class: "stack" },
    make("section", { class: "card" },
      make("h2", {}, "What TrapAI can notice here"),
      make("dl", {},
        make("dt", {}, "A decoy is opened"), make("dd", {}, yes(sensor.detects_open)),
        make("dt", {}, "Changed or deleted"), make("dd", {}, yes(sensor.detects_change)),
        make("dt", {}, "Which program it was"), make("dd", {}, yes(sensor.attributes_process))),
      make("h3", {}, "Limits"), bullets(sensor.limitations)),
    it ? [make("section", { class: "card" },
      make("h2", {}, "AI agents running now"),
      it.agents.length ? bullets(it.agents.map((agent) => `${agent.name} (${agent.program})`))
        : make("p", {}, it.can_find_agents ? "None found." : "TrapAI cannot look for them on this system yet."),
      make("h3", {}, "MCP servers in known configuration files"),
      it.servers.length ? bullets(it.servers.map((server) => `${server.client}: ${server.name} (${server.kind})`)) : make("p", {}, "None found."),
      it.unreadable.length ? bullets(it.unreadable.map((path) => `Could not read ${path}`)) : null,
      make("p", { class: "small quiet" }, "Agents are recognised by name. Unknown ones are not listed."),
      make("button", { type: "button", "data-id": "look", click: () => { state.computer = null; draw(); } }, "Look again")),
    make("section", { class: "card" },
      make("h2", {}, "Your data"),
      make("dl", {},
        make("dt", {}, "Kept in"), make("dd", {}, it.folder),
        make("dt", {}, "Deleted after"), make("dd", {}, `${it.retention_days} days`),
        make("dt", {}, "Sent elsewhere"), make("dd", {}, "Nothing"),
        make("dt", {}, "Starts at login"), make("dd", {}, yes(it.starts_at_login)),
        make("dt", {}, "Notifications"), make("dd", {}, it.notifications ? "On, where this system supports them" : "Off")),
      make("div", { class: "row" }, make("button", {
        type: "button", "data-id": "check",
        click: async () => {
          try { state.check = await call("verify", {}); draw(); } catch (error) { if (error.ended) end(error); else say(error.message, true); }
        },
      }, "Check the history")),
      check ? make("div", { role: "status" },
        make("p", { class: "state " + (check.ok ? "on" : "off") }, check.ok ? "The history is intact." : "The history was changed or damaged."),
        make("p", { class: "quiet" }, `${check.records} records checked, ${check.purged} with deleted content.`),
        bullets([...check.problems, ...check.warnings])) : null)]
      : make("p", { class: "quiet" }, "Looking…"));
}

function go(view) {
  state.view = view;
  if (view === "computer") state.computer = state.check = null;
  say("");
  draw();
}

// Start ---------------------------------------------------------------------------------

async function main() {
  document.querySelectorAll("nav button").forEach((button) => {
    button.addEventListener("click", () => go(button.dataset.view));
  });
  try {
    await connect();
    await refresh();
  } catch (error) {
    return end(error);
  }
  setInterval(() => {
    if (!state.busy && !state.ended) refresh().catch((error) => { if (error.ended) end(error); else say(error.message, true); });
  }, EVERY);
}
main();
