const state = {
  lang: localStorage.getItem("emb-lang") || ((navigator.language || "").toLowerCase().startsWith("ru") ? "ru" : "en"),
  theme: localStorage.getItem("emb-theme") || "lamp",
  user: null,
  view: "servers",
  serverId: null,
  servers: [],
  draft: false,
  consoleSource: null,
};

const app = document.querySelector("#app");

function t(key, params) {
  const pack = window.EMB_I18N[state.lang] || window.EMB_I18N.en;
  let text = pack[key] || window.EMB_I18N.en[key] || key;
  if (params) {
    for (const [name, value] of Object.entries(params)) {
      text = text.replaceAll("{" + name + "}", String(value));
    }
  }
  return text;
}

function applyChrome() {
  document.documentElement.lang = state.lang;
  document.documentElement.dataset.theme = state.theme;
  document.title = t("app_title");
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "text") node.textContent = value;
    else if (key === "class") node.className = value;
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, value);
  }
  for (const child of [].concat(children)) {
    if (child == null) continue;
    node.append(child);
  }
  return node;
}

function toast(message) {
  document.querySelector(".toast")?.remove();
  const node = el("div", { class: "toast", role: "status", text: message });
  document.body.append(node);
  setTimeout(() => node.remove(), 5000);
}

function errorText(payload) {
  if (!payload || !payload.error) return t("err_internal");
  return t("err_" + payload.error);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (options.method && options.method !== "GET" && state.user?.csrf) {
    headers["X-CSRF-Token"] = state.user.csrf;
  }
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  const data = await response.json().catch(() => ({ error: "internal" }));
  if (!response.ok) {
    const err = new Error(errorText(data));
    err.payload = data;
    throw err;
  }
  return data;
}

function cap(name) {
  return state.user?.caps?.includes(name);
}

function currentServer() {
  return state.servers.find((item) => item.id === state.serverId) || null;
}

function field(label, control) {
  return el("label", {}, [el("span", { text: label }), control]);
}

function switchField(label, control) {
  control.classList.add("switch-input");
  return el("label", { class: "switch" }, [
    el("span", { text: label }),
    el("span", { class: "switch-ui" }, [control, el("span", { class: "switch-track", "aria-hidden": "true" })]),
  ]);
}

const NAV_ICONS = {
  servers: "M4 6h16M4 12h16M4 18h10",
  overview: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  console: "M5 7l5 5-5 5M12 17h7",
  version: "M12 3l8 4.5v9L12 21l-8-4.5v-9z",
  content: "M4 8h16M4 12h16M4 16h10",
  assistant: "M12 3a7 7 0 017 7c0 2.4-1.2 4-2.5 5.2-.5.5-1.5 1.3-1.5 2.3V19H9v-1.5c0-1-.9-1.8-1.5-2.3C6.2 14 5 12.4 5 10a7 7 0 017-7z",
  access: "M8 11V8a4 4 0 118 0v3M6 11h12v9H6z",
  settings: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v2M12 20v2M2 12h2M20 12h2",
};

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", NAV_ICONS[name] || NAV_ICONS.servers);
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("stroke-linejoin", "round");
  path.setAttribute("stroke-width", "1.8");
  svg.append(path);
  return svg;
}

async function boot() {
  applyChrome();
  try {
    state.user = await api("/api/me");
    state.lang = state.user.lang || state.lang;
    state.theme = state.user.theme || state.theme;
    applyChrome();
    if (!state.user.must_change_password) await refreshServers();
  } catch (_err) {
    state.user = null;
  }
  render();
}

async function refreshServers() {
  const data = await api("/api/servers");
  state.servers = data.servers;
  if (state.serverId && !currentServer()) state.serverId = state.servers[0]?.id || null;
}

function render() {
  closeConsole();
  app.replaceChildren();
  if (!state.user) {
    app.append(renderLogin(false));
    return;
  }
  if (state.user.must_change_password) {
    app.append(renderPassword());
    return;
  }
  app.append(renderShell());
}

function renderLogin(invite) {
  const form = el("form", { class: "stack" });
  form.append(el("p", { class: "muted", text: invite ? t("invite_token_help") : t("local_owner_help") }));
  if (invite) {
    form.append(field(t("invite_code"), el("input", {
      name: "code",
      class: "token-input",
      required: true,
      minlength: "30",
      maxlength: "30",
      spellcheck: "false",
      autocomplete: "off",
    })));
  }
  form.append(
    field(t("username"), el("input", { name: "username", required: true, autocomplete: "username" })),
    field(t("password"), el("input", { name: "password", type: "password", required: true, minlength: "10", autocomplete: invite ? "new-password" : "current-password" })),
    el("button", { class: "btn primary", type: "submit", text: invite ? t("create_account") : t("sign_in") }),
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(form));
    try {
      if (invite) {
        await api("/api/register", { method: "POST", body: JSON.stringify(body) });
        render();
        toast(t("back_to_login"));
        return;
      }
      state.user = await api("/api/login", { method: "POST", body: JSON.stringify(body) });
      state.lang = state.user.lang || state.lang;
      state.theme = state.user.theme || state.theme;
      if (!state.user.must_change_password) await refreshServers();
      render();
    } catch (err) {
      toast(err.message);
    }
  });
  return el("div", { class: "gate" }, [
    el("section", { class: "card stack" }, [
      el("div", { class: "brand-mark", text: "EM" }),
      el("h1", { text: t("app_title") }),
      el("p", { class: "muted", text: t("tagline") }),
      form,
      el("button", {
        class: "btn ghost",
        type: "button",
        text: invite ? t("back_to_login") : t("have_invite"),
        onclick: () => app.replaceChildren(renderLogin(!invite)),
      }),
    ]),
  ]);
}

function renderPassword() {
  const form = el("form", { class: "stack" });
  form.append(
    field(t("current_password"), el("input", { name: "current", type: "password", required: true })),
    field(t("new_password"), el("input", { name: "password", type: "password", required: true, minlength: "10" })),
    el("button", { class: "btn primary", type: "submit", text: t("save") }),
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await api("/api/me/password", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(form))) });
      state.user = null;
      render();
    } catch (err) {
      toast(err.message);
    }
  });
  return el("div", { class: "gate" }, [
    el("section", { class: "card stack" }, [
      el("h1", { text: t("password_change_title") }),
      el("p", { class: "muted", text: t("password_change_help") }),
      form,
    ]),
  ]);
}

function renderShell() {
  const nav = el("nav");
  const items = [
    ["servers", "nav_servers", "read"],
    ["overview", "nav_overview", "read"],
    ["console", "nav_console", "read"],
    ["version", "nav_version", "read"],
    ["content", "nav_content", "read"],
    ["assistant", "nav_assistant", "read"],
    ["access", "nav_access", "invite"],
    ["settings", "nav_settings", "read"],
  ];
  for (const [view, key, need] of items) {
    if (need === "invite" && !cap("invite") && !cap("share") && !cap("users")) continue;
    nav.append(el("button", {
      type: "button",
      "aria-current": state.view === view ? "page" : null,
      onclick: () => { state.view = view; state.draft = false; render(); },
    }, [icon(view), el("span", { text: t(key) })]));
  }
  const lang = el("select", { "aria-label": t("language") }, [
    el("option", { value: "en", text: "English", selected: state.lang === "en" }),
    el("option", { value: "ru", text: "Русский", selected: state.lang === "ru" }),
  ]);
  const theme = el("select", { "aria-label": t("theme") }, ["lamp", "daylight", "deepslate", "contrast"].map((name) =>
    el("option", { value: name, text: t("theme_" + name), selected: state.theme === name })));
  lang.addEventListener("change", () => savePrefs({ lang: lang.value }));
  theme.addEventListener("change", () => savePrefs({ theme: theme.value }));
  const main = el("main");
  const server = currentServer();
  if (server && !state.draft && state.view !== "servers") main.append(serverBar(server));
  main.append(renderView());
  return el("div", { class: "shell" }, [
    el("aside", {}, [
      el("div", { class: "brand" }, [el("div", { class: "brand-mark", text: "EM" }), el("strong", { text: t("app_title") })]),
      nav,
      el("div", { class: "aside-foot" }, [
        el("div", { class: "muted", text: state.user.username }),
        lang,
        theme,
        el("button", { class: "btn ghost", type: "button", text: t("sign_out"), onclick: signOut }),
      ]),
    ]),
    main,
  ]);
}

function serverBar(server) {
  const power = el("div", { class: "row" });
  if (cap("power")) {
    if (server.running) {
      power.append(
        el("button", { class: "btn", type: "button", text: t("restart"), onclick: () => act(server, "restart") }),
        el("button", { class: "btn danger", type: "button", text: t("stop"), onclick: () => act(server, "stop") }),
      );
    } else {
      power.append(el("button", { class: "btn primary power", type: "button", text: t("start"), onclick: () => act(server, "start") }));
    }
  }
  const version = [server.loader, server.mc_version].filter(Boolean).join(" ");
  return el("header", { class: "serverbar" }, [
    el("div", {}, [
      el("div", { class: "serverbar-title" }, [
        el("h1", { text: server.name }),
        el("span", { class: server.running ? "pill on" : "pill off", text: server.running ? t("running") : t("stopped") }),
      ]),
      el("p", { class: "muted serverbar-meta", text: `${version} · ${server.memory_mb} MB · :${server.game_port}` }),
    ]),
    power,
  ]);
}

async function savePrefs(body) {
  state.lang = body.lang || state.lang;
  state.theme = body.theme || state.theme;
  localStorage.setItem("emb-lang", state.lang);
  localStorage.setItem("emb-theme", state.theme);
  applyChrome();
  try {
    state.user = await api("/api/me", { method: "PUT", body: JSON.stringify(body) });
  } catch (err) {
    toast(err.message);
  }
  render();
}

async function signOut() {
  try { await api("/api/logout", { method: "POST", body: "{}" }); } catch (_err) { /* cookie cleared best-effort */ }
  state.user = null;
  render();
}

function renderView() {
  if (state.view === "servers") return viewServers();
  if (state.view === "version" && (state.draft || currentServer())) return viewVersion();
  const server = currentServer();
  if (!server && state.view !== "access" && state.view !== "settings") return viewServers();
  if (state.view === "overview") return viewOverview(server);
  if (state.view === "console") return viewConsole(server);
  if (state.view === "content") return viewContent(server);
  if (state.view === "assistant") return viewAssistant(server);
  if (state.view === "access") return viewAccess();
  if (state.view === "settings") return viewSettings(server);
  return viewServers();
}

function viewServers() {
  const list = el("div", { class: "grid" });
  if (!state.servers.length) list.append(el("p", { class: "muted", text: t("servers_empty") }));
  for (const server of state.servers) {
    list.append(el("button", {
      class: "server-card",
      type: "button",
      onclick: () => { state.serverId = server.id; state.view = "console"; render(); },
    }, [
      el("div", { class: "serverbar-title" }, [
        el("h2", { text: server.name }),
        el("span", { class: server.running ? "pill on" : "pill off", text: server.running ? t("running") : t("stopped") }),
      ]),
      el("div", { class: "meta", text: `${server.loader} ${server.mc_version || ""} · ${server.memory_mb} MB` }),
    ]));
  }
  const bar = el("div", { class: "top" }, [el("h1", { text: t("servers_title") })]);
  if (cap("install")) {
    bar.append(el("button", { class: "btn primary", type: "button", text: t("new_server"), onclick: () => { state.draft = true; state.view = "version"; render(); } }));
  }
  const note = el("p", { class: "muted", text: t("local_owner_help") });
  api("/api/network").then((data) => {
    const urls = (data.urls || []).join("  ·  ");
    if (urls) note.textContent = `${t("lan_urls")}: ${urls}`;
  }).catch(() => {});
  return el("div", { class: "stack" }, [bar, note, list]);
}

function viewVersion() {
  const server = state.draft ? null : currentServer();
  const root = el("div", { class: "stack" });
  root.append(el("h1", { text: t("version_title") }), el("p", { class: "muted", text: t("version_help") }));
  const form = el("form", { class: "stack" });
  const name = el("input", { name: "name", required: true, value: server?.name || "", maxlength: "32" });
  if (server) name.readOnly = true;
  const memory = el("input", { name: "memory_mb", type: "number", min: "512", max: "32768", value: String(server?.memory_mb || 2048) });
  const port = el("input", { name: "game_port", type: "number", min: "1024", max: "65535", value: String(server?.game_port || 25565) });
  const operator = el("input", { name: "operator", value: server?.operator_name || "", maxlength: "16" });
  const versions = el("select", { name: "mc_version" });
  const builds = el("select", { name: "loader_version" });
  const snapshots = el("input", { type: "checkbox", name: "snapshots" });
  const eula = el("input", { type: "checkbox", name: "eula", checked: server ? true : false });
  const local = el("input", { type: "checkbox", name: "localhost_only", checked: server?.localhost_only ? true : false });
  const loaderBox = el("div", { class: "loaders" });
  let loader = server?.loader || "paper";
  const loaderIds = ["vanilla", "paper", "purpur", "folia", "fabric", "quilt", "forge", "neoforge"];
  function paintLoaders() {
    loaderBox.replaceChildren();
    for (const id of loaderIds) {
      loaderBox.append(el("button", {
        type: "button",
        text: id,
        "aria-pressed": loader === id ? "true" : "false",
        onclick: () => { loader = id; paintLoaders(); loadVersions(); },
      }));
    }
  }
  async function loadVersions() {
    versions.replaceChildren(el("option", { text: t("loading") }));
    try {
      const data = await api(`/api/versions?loader=${encodeURIComponent(loader)}&snapshots=${snapshots.checked ? "1" : "0"}`);
      versions.replaceChildren();
      for (const item of data.versions) versions.append(el("option", { value: item, text: item, selected: item === server?.mc_version }));
      if (!versions.value && data.versions[0]) versions.value = data.versions[0];
      await loadBuilds();
      const info = await api("/api/java?mc=" + encodeURIComponent(versions.value || "1.21.1"));
      java.textContent = info.ok ? t("java_ok", info) : t("java_bad", info);
    } catch (err) {
      versions.replaceChildren();
      toast(err.message);
    }
  }
  async function loadBuilds() {
    builds.replaceChildren();
    if (loader === "vanilla") return;
    const data = await api(`/api/loader-versions?loader=${encodeURIComponent(loader)}&mc=${encodeURIComponent(versions.value)}&snapshots=${snapshots.checked ? "1" : "0"}`);
    for (const item of data.versions) {
      builds.append(el("option", { value: item.id, text: item.label, selected: item.id === server?.loader_version }));
    }
  }
  const java = el("p", { class: "muted", text: "" });
  versions.addEventListener("change", loadBuilds);
  snapshots.addEventListener("change", loadVersions);
  paintLoaders();
  loadVersions();
  form.append(
    field(t("server_name"), name),
    el("div", {}, [el("span", { class: "muted", text: t("loader") }), loaderBox]),
    switchField(t("snapshots"), snapshots),
    field(t("mc_version"), versions),
    field(t("loader_build"), builds),
    field(t("memory"), memory),
    field(t("port"), port),
    field(t("operator"), operator),
    el("p", { class: "muted", text: t("operator_help") }),
    switchField(t("localhost_only"), local),
    el("p", { class: "muted", text: t("localhost_help") }),
    el("label", { class: "row" }, [eula, el("span", { text: t("eula_label") }), el("a", { href: "https://aka.ms/MinecraftEULA", target: "_blank", rel: "noreferrer", text: t("eula_link") })]),
    java,
  );
  if (server) form.append(el("p", { class: "warn", text: t("reinstall_warn") }));
  form.append(el("button", { class: "btn primary", type: "submit", text: server ? t("reinstall") : t("install"), disabled: !cap("install") }));
  const progress = el("pre", { class: "console", text: "" });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = {
      name: name.value,
      loader,
      mc_version: versions.value,
      loader_version: builds.value || null,
      memory_mb: Number(memory.value),
      game_port: Number(port.value),
      operator: operator.value,
      eula: eula.checked,
      localhost_only: local.checked,
    };
    try {
      const created = server
        ? await api(`/api/servers/${server.id}/install`, { method: "POST", body: JSON.stringify(body) })
        : await api("/api/servers", { method: "POST", body: JSON.stringify(body) });
      state.serverId = created.id;
      state.draft = false;
      await refreshServers();
      pollInstall(created.id, progress);
    } catch (err) {
      toast(err.message);
    }
  });
  root.append(form, el("h2", { text: t("install_progress") }), progress);
  if (server) pollInstall(server.id, progress);
  return root;
}

async function pollInstall(id, progress) {
  for (let i = 0; i < 600; i += 1) {
    if (!document.body.contains(progress)) return;
    const job = await api(`/api/servers/${id}/install`);
    progress.textContent = (job.lines || []).join("\n");
    if (job.state === "done" || job.state === "error") {
      if (job.error) toast(t("err_" + job.error));
      await refreshServers();
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

function viewOverview(server) {
  const root = el("div", { class: "stack" });
  root.append(el("p", { text: server.localhost_only ? t("local_only") : t("lan_note") }));
  const props = el("form", { class: "grid" });
  props.append(el("p", { class: "muted", text: t("loading") }));
  root.append(props);
  api(`/api/servers/${server.id}/properties`).then((data) => {
    props.replaceChildren();
    const values = data.properties || {};
    const motd = el("input", { name: "motd", value: values.motd || server.name, maxlength: "59" });
    const players = el("input", { name: "max-players", type: "number", min: "1", max: "100", value: values["max-players"] || "20" });
    const difficulty = selectOf(["peaceful", "easy", "normal", "hard"], values.difficulty || "easy");
    const mode = selectOf(["survival", "creative", "adventure", "spectator"], values.gamemode || "survival");
    const online = el("input", { type: "checkbox", checked: (values["online-mode"] || "true") !== "false" });
    props.append(
      field(t("motd"), motd),
      field(t("max_players"), players),
      field(t("difficulty"), difficulty),
      field(t("gamemode"), mode),
      field(t("online_mode"), online),
    );
    if (cap("settings")) {
      props.append(el("button", { class: "btn primary", type: "submit", text: t("apply_properties") }));
    }
    props.addEventListener("submit", async (event) => {
      event.preventDefault();
      const turningOff = !online.checked;
      if (turningOff && !window.confirm(t("online_mode_warn"))) return;
      try {
        await api(`/api/servers/${server.id}/properties`, {
          method: "PUT",
          body: JSON.stringify({
            confirm_offline: turningOff,
            values: {
              motd: motd.value,
              "max-players": Number(players.value),
              difficulty: difficulty.value,
              gamemode: mode.value,
              "online-mode": online.checked,
            },
          }),
        });
        toast(t("save"));
      } catch (err) {
        toast(err.message);
      }
    });
  }).catch((err) => toast(err.message));
  root.append(el("p", { class: "muted", text: t("properties_hint") }));
  if (cap("power")) {
    root.append(el("button", { class: "btn", type: "button", text: t("refresh_players"), onclick: () => sendCommand(server, "list") }), el("p", { class: "muted", text: t("players_hint") }));
  }
  if (cap("backup")) {
    root.append(el("button", { class: "btn", type: "button", text: t("backup"), onclick: () => makeBackup(server) }));
  }
  const backups = el("div", { class: "stack" });
  root.append(el("h2", { text: t("backups") }), backups);
  loadBackups(server, backups);
  return root;
}

function selectOf(options, current) {
  return el("select", {}, options.map((item) => el("option", { value: item, text: item, selected: item === current })));
}

async function act(server, action) {
  try {
    await api(`/api/servers/${server.id}/${action}`, { method: "POST", body: "{}" });
    await refreshServers();
    render();
  } catch (err) {
    toast(err.message);
  }
}

async function sendCommand(server, command) {
  try {
    await api(`/api/servers/${server.id}/command`, { method: "POST", body: JSON.stringify({ command }) });
  } catch (err) {
    toast(err.message);
  }
}

async function makeBackup(server) {
  try {
    await api(`/api/servers/${server.id}/backups`, { method: "POST", body: "{}" });
    render();
  } catch (err) {
    toast(err.message);
  }
}

async function loadBackups(server, box) {
  try {
    const data = await api(`/api/servers/${server.id}/backups`);
    box.replaceChildren();
    if (!data.backups.length) {
      box.append(el("p", { class: "muted", text: t("no_backups") }));
      return;
    }
    for (const name of data.backups) {
      box.append(el("div", { class: "hit" }, [
        el("span", { text: name }),
        cap("backup") ? el("a", { href: `/api/servers/${server.id}/backups/${name}`, text: t("download") }) : null,
      ]));
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

function viewConsole(server) {
  const log = el("pre", { class: "console", id: "console" });
  const input = el("input", { name: "command", placeholder: t("command_placeholder"), maxlength: "256", autocomplete: "off" });
  const form = el("form", { class: "console-dock" }, [
    input,
    el("button", { class: "btn primary", type: "submit", text: t("send"), disabled: !cap("console") }),
  ]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!input.value.trim()) return;
    await sendCommand(server, input.value.trim());
    input.value = "";
  });
  state.consoleSource = new EventSource(`/api/servers/${server.id}/console`);
  state.consoleSource.onmessage = (event) => {
    log.textContent += (log.textContent ? "\n" : "") + event.data;
    log.scrollTop = log.scrollHeight;
  };
  return el("div", { class: "console-wrap" }, [log, form]);
}

function closeConsole() {
  if (state.consoleSource) {
    state.consoleSource.close();
    state.consoleSource = null;
  }
}

function viewContent(server) {
  const query = el("input", { name: "q", placeholder: t("search_placeholder") });
  const hits = el("div", { class: "stack" });
  const installed = el("div", { class: "stack" });
  const form = el("form", { class: "row" }, [query, el("button", { class: "btn primary", type: "submit", text: t("search") })]);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const data = await api(`/api/servers/${server.id}/content?q=${encodeURIComponent(query.value)}`);
      hits.replaceChildren();
      if (!data.hits.length) hits.append(el("p", { class: "muted", text: t("no_results") }));
      for (const hit of data.hits) {
        hits.append(el("article", { class: "hit" }, [
          el("div", {}, [el("strong", { text: hit.title || hit.slug }), el("div", { class: "muted", text: hit.description || "" })]),
          cap("content") ? el("button", { class: "btn", type: "button", text: t("install"), onclick: () => installSlug(server, hit.slug) }) : null,
        ]));
      }
    } catch (err) {
      toast(err.message);
    }
  });
  loadInstalled(server, installed);
  return el("div", { class: "stack" }, [el("h1", { text: t("content_title") }), form, hits, el("h2", { text: t("installed") }), installed]);
}

async function installSlug(server, slug) {
  try {
    await api(`/api/servers/${server.id}/content`, { method: "POST", body: JSON.stringify({ slug }) });
    toast(t("installed"));
    if (server.running && window.confirm(t("restart_now"))) await act(server, "restart");
    else render();
  } catch (err) {
    toast(err.message);
  }
}

async function loadInstalled(server, box) {
  try {
    const data = await api(`/api/servers/${server.id}/content`);
    box.replaceChildren();
    if (!data.installed.length) {
      box.append(el("p", { class: "muted", text: t("content_empty") }));
      return;
    }
    for (const item of data.installed) {
      box.append(el("div", { class: "hit" }, [
        el("span", { text: item.file }),
        cap("content") ? el("button", {
          class: "btn danger",
          type: "button",
          text: t("remove"),
          onclick: async () => {
            await api(`/api/servers/${server.id}/content/${encodeURIComponent(item.file)}`, { method: "DELETE", body: "{}" });
            render();
          },
        }) : null,
      ]));
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

function viewAssistant(server) {
  const box = el("div", { class: "stack" });
  const root = el("div", { class: "stack" }, [
    el("h1", { text: t("assistant_title") }),
    el("p", { class: "muted", text: t("assistant_help") }),
    el("button", { class: "btn primary", type: "button", text: t("analyze"), onclick: () => runAnalyze(server, box) }),
    box,
  ]);
  return root;
}

async function runAnalyze(server, box) {
  box.replaceChildren(el("p", { text: t("loading") }));
  try {
    const data = await api(`/api/servers/${server.id}/analyze`);
    box.replaceChildren();
    if (!data.suggestions.length) {
      box.append(el("p", { text: t("no_issues") }));
      return;
    }
    for (const item of data.suggestions) {
      const line = el("article", { class: "panel stack" }, [
        el("p", { text: t("suggestion_" + item.id, item.params || {}) }),
      ]);
      const needs = item.action?.type === "install_project" ? "content" : "install";
      if (["install_project", "accept_eula", "increase_ram"].includes(item.action?.type) && cap(needs)) {
        line.append(el("div", { class: "row" }, [
          el("button", { class: "btn primary", type: "button", text: t("yes"), onclick: () => applyAction(server, item.action) }),
          el("button", { class: "btn", type: "button", text: t("no") }),
        ]));
      }
      box.append(line);
    }
  } catch (err) {
    box.textContent = err.message;
  }
}

async function applyAction(server, action) {
  try {
    const result = await api(`/api/servers/${server.id}/assistant`, { method: "POST", body: JSON.stringify({ action }) });
    if (result.restart_required && window.confirm(t("restart_now"))) await act(server, "restart");
    else toast(t("save"));
  } catch (err) {
    toast(err.message);
  }
}

function viewAccess() {
  const root = el("div", { class: "stack" }, [el("h1", { text: t("access_title") }), el("p", { class: "muted", text: t("access_help") })]);
  if (cap("invite")) root.append(invitePanel());
  if (cap("share")) root.append(sharePanel());
  if (cap("users")) root.append(usersPanel());
  return root;
}

function invitePanel() {
  const box = el("section", { class: "panel stack" }, [el("h2", { text: t("invites") })]);
  const role = el("select", {}, ["admin", "operator", "viewer"].filter((item) => item !== state.user.role || state.user.role === "owner").map((item) =>
    el("option", { value: item, text: t("role_" + item) })));
  const hours = el("select", {}, [1, 24, 168, 0].map((item) => el("option", { value: String(item), text: t("hours_" + item), selected: item === 24 })));
  const uses = el("input", { type: "number", min: "1", max: "10", value: "1" });
  const form = el("form", { class: "grid" }, [
    field(t("invite_role"), role),
    field(t("invite_hours"), hours),
    field(t("invite_uses"), uses),
    el("button", { class: "btn primary", type: "submit", text: t("create_invite") }),
  ]);
  const hint = el("p", { class: "muted" });
  const code = el("input", { class: "token-input", readonly: true, spellcheck: "false" });
  code.hidden = true;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const data = await api("/api/invites", { method: "POST", body: JSON.stringify({ role: role.value, hours: Number(hours.value), max_uses: Number(uses.value) }) });
      hint.textContent = t("invite_once");
      code.hidden = false;
      code.value = data.code;
      code.focus();
      code.select();
      loadInvites(list);
    } catch (err) {
      toast(err.message);
    }
  });
  const list = el("div", { class: "stack" });
  box.append(form, hint, code, el("h3", { text: t("invite_menu") }), list);
  loadInvites(list);
  return box;
}

async function loadInvites(list) {
  const data = await api("/api/invites");
  list.replaceChildren();
  if (!data.invites.length) list.append(el("p", { class: "muted", text: t("no_invites") }));
  for (const item of data.invites) {
    const when = item.forever ? t("hours_0") : new Date(item.expires_at * 1000).toLocaleString();
    const toggle = el("input", { type: "checkbox", checked: !item.disabled });
    toggle.classList.add("switch-input");
    toggle.addEventListener("change", async () => {
      try {
        await api(`/api/invites/${item.id}`, { method: "PUT", body: JSON.stringify({ enabled: toggle.checked }) });
      } catch (err) {
        toggle.checked = !toggle.checked;
        toast(err.message);
      }
    });
    list.append(el("div", { class: "hit" }, [
      el("span", { text: `${t("role_" + item.role)} · ${item.uses}/${item.max_uses} · ${when}` }),
      el("label", { class: "switch compact" }, [
        el("span", { class: "switch-ui" }, [toggle, el("span", { class: "switch-track", "aria-hidden": "true" })]),
      ]),
      el("button", { class: "btn", type: "button", text: t("revoke"), onclick: async () => {
        await api(`/api/invites/${item.id}`, { method: "DELETE", body: "{}" });
        loadInvites(list);
      } }),
    ]));
  }
}

function sharePanel() {
  const box = el("section", { class: "panel stack" }, [el("h2", { text: t("share_title") })]);
  const status = el("div", { class: "stack" });
  box.append(status);
  api("/api/share").then((data) => {
    status.append(el("p", { text: data.cloudflared_installed ? (data.cloudflared_url || t("cloud_url")) : t("cloud_missing") }));
    if (data.cloudflared_url && /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/.test(data.cloudflared_url)) {
      status.append(el("a", { href: data.cloudflared_url, text: data.cloudflared_url, target: "_blank", rel: "noreferrer" }));
    }
    const actions = el("div", { class: "row" });
    if (data.cloudflared_installed) {
      actions.append(el("button", { class: "btn primary", type: "button", text: t("cloud_start"), onclick: async () => {
        try {
          const result = await api("/api/share/cloudflared", { method: "POST", body: "{}" });
          toast(result.url || t("cloud_url"));
          render();
        } catch (err) { toast(err.message); }
      } }));
      if (data.cloudflared_running) {
        actions.append(el("button", { class: "btn", type: "button", text: t("cloud_stop"), onclick: async () => {
          await api("/api/share/cloudflared", { method: "DELETE", body: "{}" });
          render();
        } }));
      }
    }
    status.append(actions, el("p", { class: "muted", text: t("cloud_panel_only") }));
    const host = el("input", { value: data.relay_host || "", placeholder: "play.example.com" });
    const port = el("input", { type: "number", value: String(data.relay_port || 7000) });
    const mcPort = el("input", { type: "number", min: "1", max: "65535", value: String(data.relay_mc_port || 25565) });
    const play = data.play_address || (data.relay_host ? (Number(data.relay_mc_port || 25565) === 25565 ? data.relay_host : `${data.relay_host}:${data.relay_mc_port || 25565}`) : "");
    const fp = el("input", { value: data.relay_fingerprint || "", spellcheck: "false" });
    const token = el("code", { text: "" });
    status.append(
      el("h3", { text: t("relay_title") }),
      el("p", { class: "muted", text: t("relay_help") }),
      el("p", { text: data.relay_connected ? t("relay_connected") : t("relay_offline") }),
      field(t("play_address"), el("input", { class: "token-input", readonly: true, value: play })),
      field(t("relay_host"), host),
      field(t("relay_mc_port"), mcPort),
      field(t("relay_port"), port),
      field(t("relay_fingerprint"), fp),
      el("div", { class: "row" }, [
        el("button", { class: "btn primary", type: "button", text: t("relay_connect"), onclick: async () => {
          try {
            await api("/api/share/relay", { method: "POST", body: JSON.stringify({ host: host.value, port: Number(port.value), minecraft_port: Number(mcPort.value), fingerprint: fp.value }) });
            render();
          } catch (err) { toast(err.message); }
        } }),
        el("button", { class: "btn", type: "button", text: t("relay_disconnect"), onclick: async () => {
          await api("/api/share/relay", { method: "DELETE", body: "{}" });
          render();
        } }),
        el("button", { class: "btn", type: "button", text: t("show_token"), onclick: async () => {
          const result = await api("/api/share/token", { method: "POST", body: "{}" });
          token.textContent = result.token;
        } }),
      ]),
      field(t("relay_token"), token),
    );
  }).catch((err) => status.append(el("p", { text: err.message })));
  return box;
}

function usersPanel() {
  const box = el("section", { class: "panel stack" }, [el("h2", { text: t("users") })]);
  const list = el("div", { class: "stack" });
  const audit = el("div", { class: "stack" });
  box.append(list, el("h3", { text: t("audit") }), audit);
  api("/api/users").then((data) => {
    for (const user of data.users) {
      list.append(el("div", { class: "hit" }, [
        el("span", { text: `${user.username} · ${t("role_" + user.role)}` }),
        user.username === state.user.username ? null : el("button", {
          class: "btn danger", type: "button", text: t("remove_user"),
          onclick: async () => {
            await api(`/api/users/${user.id}`, { method: "DELETE", body: "{}" });
            render();
          },
        }),
      ]));
    }
  }).catch((err) => list.append(el("p", { text: err.message })));
  api("/api/audit").then((data) => {
    for (const item of data.audit) {
      audit.append(el("div", { class: "muted", text: `${item.action}: ${item.detail}` }));
    }
  }).catch(() => {});
  return box;
}

function viewSettings(server) {
  const root = el("div", { class: "stack" }, [el("h1", { text: t("settings_title") })]);
  const java = el("p", { class: "muted", text: t("loading") });
  root.append(el("h2", { text: t("java") }), java);
  api("/api/java?mc=" + encodeURIComponent(server?.mc_version || "1.21.1")).then((info) => {
    java.textContent = info.ok ? t("java_ok", info) : t("java_bad", info);
  }).catch((err) => { java.textContent = err.message; });
  const form = el("form", { class: "stack" });
  form.append(
    field(t("current_password"), el("input", { name: "current", type: "password", required: true })),
    field(t("new_password"), el("input", { name: "password", type: "password", required: true, minlength: "10" })),
    el("button", { class: "btn primary", type: "submit", text: t("save") }),
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await api("/api/me/password", { method: "POST", body: JSON.stringify(Object.fromEntries(new FormData(form))) });
      state.user = null;
      render();
    } catch (err) {
      toast(err.message);
    }
  });
  root.append(form);
  if (server && cap("destroy")) {
    const name = el("input", { placeholder: server.name });
    root.append(
      el("h2", { text: t("delete_server") }),
      el("p", { class: "muted", text: t("delete_help") }),
      field(t("confirm_name"), name),
      el("button", { class: "btn danger", type: "button", text: t("delete"), onclick: async () => {
        try {
          await api(`/api/servers/${server.id}`, { method: "DELETE", body: JSON.stringify({ confirm_name: name.value }) });
          state.serverId = null;
          state.view = "servers";
          await refreshServers();
          render();
        } catch (err) {
          toast(err.message);
        }
      } }),
    );
  }
  return root;
}

boot();
