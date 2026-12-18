"use strict";

const $ = id => document.getElementById(id);
let version = null;   // versione di config/access.json letta con l'ultima lista o salvataggio
let users = [];       // elenco corrente
let me = null;        // utente collegato
let editing = null;   // null = nessun modulo aperto; "new" = creazione; altrimenti nome originale

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, credentials: "same-origin" };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, init);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) throw new Error("Accedi prima dalla pagina principale del keyring.");
  if (!r.ok) throw new Error(data.error || `Errore ${r.status}`);
  return data;
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove("show"), 2200);
}

function el(tag, props = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "disabled") n.disabled = v;
    else n.setAttribute(k, v);
  }
  for (const c of children) n.append(c);
  return n;
}

/* ---------- lista ---------- */
async function load() {
  try {
    const r = await api("api/admin/users");
    version = r.version;
    users = r.users;
    $("listErr").textContent = "";
    render();
  } catch (err) {
    $("listErr").textContent = err.message;
  }
}

function render() {
  const q = $("filter").value.trim().toLowerCase();
  const shown = users.filter(u => !q || [u.name, u.entraOid, u.role, String(u.level), u.entries]
    .some(v => String(v).toLowerCase().includes(q)));
  const rows = shown.map(u => el("tr", {},
    el("td", { text: u.name }),
    el("td", { text: u.role }),
    el("td", { text: String(u.level) }),
    el("td", { text: u.entraOid || "—", class: "mono" }),
    el("td", { text: u.entries === ".*" ? "tutte" : u.entries, class: "mono" }),
    el("td", { text: u.admin ? "sì" : "no" }),
    el("td", { class: "actions-cell" },
      el("button", { type: "button", text: "Modifica", onclick: () => openEditor(u) }),
      el("button", {
        type: "button", class: "danger", text: "Elimina",
        disabled: !!me && u.name === me.user,
        title: me && u.name === me.user ? "Non puoi eliminare il tuo stesso account" : "",
        onclick: () => remove(u),
      }),
    ),
  ));
  $("rows").replaceChildren(...rows);
  $("empty").hidden = shown.length > 0;
}

$("filter").addEventListener("input", render);

/* ---------- modulo ---------- */
function openEditor(u) {
  editing = u ? u.name : "new";
  $("editorErr").textContent = "";
  $("title").textContent = u ? `Modifica: ${u.name}` : "Nuovo utente";
  $("f-name").value = u ? u.name : "";
  $("f-entraOid").value = u ? u.entraOid : "";
  $("f-publicKey").value = u ? u.publicKey : "";
  $("f-role").value = u ? u.role : "read";
  $("f-level").value = String(u ? u.level : 1);
  $("f-entries").value = u && u.entries !== ".*" ? u.entries : "";
  $("f-admin").checked = u ? u.admin : false;
  $("editor").hidden = false;
  $("f-name").focus();
  $("editor").scrollIntoView({ behavior: "smooth", block: "start" });
}

function closeEditor() {
  editing = null;
  $("editor").hidden = true;
}

$("new").addEventListener("click", () => openEditor(null));
$("cancel").addEventListener("click", closeEditor);

$("userForm").addEventListener("submit", async e => {
  e.preventDefault();
  $("editorErr").textContent = "";
  const body = {
    version,
    name: $("f-name").value,
    entraOid: $("f-entraOid").value.trim(),
    publicKey: $("f-publicKey").value.trim(),
    role: $("f-role").value,
    level: Number($("f-level").value),
    entries: $("f-entries").value.trim(),
    admin: $("f-admin").checked,
  };
  try {
    const r = editing === "new"
      ? await api("api/admin/users", { method: "POST", body })
      : await api("api/admin/users/" + encodeURIComponent(editing), { method: "PUT", body });
    version = r.version;
    toast(editing === "new" ? `Utente ${r.user.name} creato` : `Utente ${r.user.name} salvato`);
    closeEditor();
    await load();
  } catch (err) {
    $("editorErr").textContent = err.message;
  }
});

/* ---------- eliminazione ---------- */
async function remove(u) {
  if (!confirm(`Eliminare l'utente "${u.name}" da config/access.json?\nLe sue voci nel keyring restano invariate.`)) return;
  try {
    const r = await api(`api/admin/users/${encodeURIComponent(u.name)}?version=${encodeURIComponent(version)}`, { method: "DELETE" });
    version = r.version;
    toast(`Utente ${u.name} eliminato`);
    if (editing === u.name) closeEditor();
    await load();
  } catch (err) {
    $("listErr").textContent = err.message;
    await load(); // la versione può essere cambiata: ricarica prima di riprovare
  }
}

/* ---------- avvio ---------- */
(async function init() {
  try {
    me = await api("api/me");
    $("who").textContent = `${me.user} · amministratore`;
  } catch (err) {
    $("listErr").textContent = err.message;
    return;
  }
  await load();
})();
