(() => {
  "use strict";

  const LIFETIME_THRESHOLD = 4000000000000;
  let licenseFilter = "all";
  let managedUsername = null;
  let cachedAppSecret = "app_secret";

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove("show"), 2000);
  }

  async function api(path, options = {}) {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    const res = await fetch(path, { ...options, headers });
    const raw = await res.text();
    let data;
    try {
      data = raw ? JSON.parse(raw) : null;
    } catch {
      data = null;
    }
    if (!data) {
      throw new Error("Servidor Node.js não encontrado nesta URL.");
    }
    if (!res.ok || !data.success) {
      throw new Error(data.message || "Erro na requisição.");
    }
    return data;
  }

  function productBadge(product) {
    const cls =
      product === "Private"
        ? "badge-private"
        : product === "Macro"
        ? "badge-macro"
        : "badge-spoofer";
    return `<span class="badge ${cls}">${product}</span>`;
  }

  function formatExp(ts) {
    if (!ts) return "-";
    if (ts >= LIFETIME_THRESHOLD) return "Lifetime";
    return new Date(ts).toLocaleDateString("pt-BR");
  }

  function formatDateTime(ts) {
    return new Date(ts).toLocaleString("pt-BR");
  }

  function copyValue(text) {
    navigator.clipboard.writeText(text).then(
      () => showToast("Copiado!"),
      () => showToast("Erro ao copiar.")
    );
  }

  function renderDashSnippet() {
    const lang = $("dash-lang").value;
    const base = window.location.origin;
    const secret = cachedAppSecret;

    if (lang === "csharp") {
      $("dash-snippet").value =
`// C# (.NET HttpClient) — yzxsoftware
var body = JsonSerializer.Serialize(new {
    username = "cliente",
    password = "123",
    hwid = WindowsIdentity.GetCurrent().User.Value,
    app_secret = "${secret}"
});
var res = await http.PostAsync("${base}/api/v1/login",
    new StringContent(body, Encoding.UTF8, "application/json"));`;
    } else if (lang === "cpp") {
      $("dash-snippet").value =
`// C++ (WinHTTP) — POST ${base}/api/v1/login
std::string payload =
  "{\\"username\\":\\"cliente\\",\\"password\\":\\"123\\","
  "\\"hwid\\":\\"HWID_DO_PC\\",\\"app_secret\\":\\"${secret}\\"}";`;
    } else if (lang === "python") {
      $("dash-snippet").value =
`# Python (requests) — yzxsoftware
import requests
r = requests.post("${base}/api/v1/login", json={
    "username": "cliente",
    "password": "123",
    "hwid": "HWID_DO_PC",
    "app_secret": "${secret}"
})
print(r.json())`;
    } else {
      $("dash-snippet").value =
`// JavaScript (fetch) — yzxsoftware
const res = await fetch("${base}/api/v1/login", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    username: "cliente", password: "123",
    hwid: "HWID_DO_PC", app_secret: "${secret}"
  })
});`;
    }
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-view").forEach((v) => {
      v.classList.toggle("active", v.id === `tab-${tab}`);
    });

    if (tab === "dashboard") loadDashboard();
    else if (tab === "licenses") loadLicenses();
    else if (tab === "users") loadUsers();
    else if (tab === "tokens" || tab === "api") loadApiSettings();
    else if (tab === "subscriptions") loadSubscriptions();
    else if (tab === "logs") loadDashboard();
  }

  async function loadDashboard() {
    try {
      const [{ data }, keysRes] = await Promise.all([
        api("/api/admin/stats"),
        api("/api/admin/settings/keys")
      ]);
      cachedAppSecret = keysRes.data.app_secret;
      renderDashSnippet();

      $("stat-total-users").textContent = data.totalUsers;
      $("app-meta-users").textContent = data.totalUsers;
      $("stat-active-subs").textContent = data.activeSubs;
      $("stat-total-keys").textContent = data.totalKeys;
      $("stat-unused-keys").textContent = data.unusedKeys;
      $("stat-banned-users").textContent = data.bannedUsers;

      $("logs-table").innerHTML = data.recentLogs
        .map(
          (l) => `
          <tr>
            <td><code>${l.action}</code></td>
            <td>${l.actor || "-"}</td>
            <td>${l.target || "-"}</td>
            <td class="muted">${l.details || "-"}</td>
            <td class="muted">${formatDateTime(l.created_at)}</td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadLicenses() {
    try {
      const search = encodeURIComponent($("license-search").value.trim());
      const { data } = await api(`/api/admin/licenses?filter=${licenseFilter}&search=${search}`);
      $("licenses-table").innerHTML = data
        .map((l) => {
          const status = l.banned
            ? '<span class="badge badge-danger">Banida</span>'
            : l.used
            ? '<span class="badge badge-muted">Usada</span>'
            : '<span class="badge badge-private">Disponível</span>';
          return `
            <tr>
              <td><code>${l.license_key}</code></td>
              <td>${productBadge(l.product)}</td>
              <td>${l.days >= 99999 ? "Lifetime" : `${l.days}d`}</td>
              <td class="muted">${l.note || "-"}</td>
              <td>${status}</td>
              <td>${l.used_by || "-"}</td>
              <td>
                <button class="btn btn-ghost btn-sm" data-copy-key="${l.license_key}">Copiar</button>
                <button class="btn btn-danger btn-sm" data-ban-key="${l.id}">${l.banned ? "Desbanir" : "Banir"}</button>
                <button class="btn btn-danger btn-sm" data-del-key="${l.id}">Excluir</button>
              </td>
            </tr>`;
        })
        .join("");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadUsers() {
    try {
      const search = encodeURIComponent($("user-search").value.trim());
      const { data } = await api(`/api/admin/users?search=${search}`);
      $("users-table").innerHTML = data
        .map((u) => {
          const hwidBadge = u.hwid
            ? `<span class="badge badge-spoofer" title="${u.hwid}">Vinculado</span>`
            : '<span class="badge badge-muted">Livre</span>';
          const statusBadge = u.banned
            ? '<span class="badge badge-danger">Banido</span>'
            : Date.now() > u.expires_at
            ? '<span class="badge badge-danger">Expirado</span>'
            : '<span class="badge badge-private">Ativo</span>';
          return `
            <tr>
              <td><strong>${u.username}</strong></td>
              <td>${productBadge(u.product)}</td>
              <td>${formatExp(u.expires_at)}</td>
              <td>${hwidBadge}</td>
              <td>${statusBadge}</td>
              <td>
                <button class="btn btn-ghost btn-sm" data-manage-user="${u.username}">Gerenciar</button>
              </td>
            </tr>`;
        })
        .join("");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadSubscriptions() {
    try {
      const { data } = await api("/api/admin/subscriptions");
      $("subs-grid").innerHTML = data
        .map(
          (s) => `
          <div class="card">
            <div class="card-head-row">
              ${productBadge(s.name)}
              <span class="muted">Level ${s.level}</span>
            </div>
            <div class="field" style="margin-top:12px;">
              <label>Descrição</label>
              <input type="text" id="sub-desc-${s.id}" value="${s.description}" />
            </div>
            <button class="btn btn-primary btn-sm" data-save-sub="${s.id}">Salvar Nível</button>
          </div>`
        )
        .join("");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadApiSettings() {
    try {
      const { data } = await api("/api/admin/settings/keys");
      const base = window.location.origin;
      cachedAppSecret = data.app_secret;
      $("api-base-url").value = base;
      $("api-app-secret").value = data.app_secret;
      $("api-seller-key").value = data.seller_key;

      $("code-csharp").value = `using System.Net.Http;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

string hwid = WindowsIdentity.GetCurrent().User.Value;
using var http = new HttpClient();

// 1. LOGIN
var loginBody = JsonSerializer.Serialize(new {
    username = "cliente",
    password = "123",
    hwid = hwid,
    app_secret = "${data.app_secret}"
});
var loginRes = await http.PostAsync("${base}/api/v1/login",
    new StringContent(loginBody, Encoding.UTF8, "application/json"));
string loginJson = await loginRes.Content.ReadAsStringAsync();

// 2. REGISTRO COM KEY
var regBody = JsonSerializer.Serialize(new {
    username = "cliente",
    password = "123",
    license_key = "SPOOFER-XXXX-XXXX",
    hwid = hwid,
    app_secret = "${data.app_secret}"
});
var regRes = await http.PostAsync("${base}/api/v1/register",
    new StringContent(regBody, Encoding.UTF8, "application/json"));
string regJson = await regRes.Content.ReadAsStringAsync();`;

      $("code-cpp").value = `#include <windows.h>
#include <winhttp.h>
#include <string>
#pragma comment(lib, "winhttp.lib")

// 1. LOGIN -> POST ${base}/api/v1/login
std::string loginPayload =
  "{\\"username\\":\\"cliente\\",\\"password\\":\\"123\\","
  "\\"hwid\\":\\"HWID_DO_PC\\",\\"app_secret\\":\\"${data.app_secret}\\"}";

// 2. REGISTRO -> POST ${base}/api/v1/register
std::string regPayload =
  "{\\"username\\":\\"cliente\\",\\"password\\":\\"123\\","
  "\\"license_key\\":\\"SPOOFER-XXXX-XXXX\\","
  "\\"hwid\\":\\"HWID_DO_PC\\",\\"app_secret\\":\\"${data.app_secret}\\"}";`;
    } catch (err) {
      showToast(err.message);
    }
  }

  // EVENTOS
  $("btn-refresh-dash").addEventListener("click", loadDashboard);
  $("btn-refresh-logs").addEventListener("click", loadDashboard);
  $("dash-lang").addEventListener("change", renderDashSnippet);
  $("btn-copy-snippet").addEventListener("click", () => copyValue($("dash-snippet").value));

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("page-search").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const q = e.target.value.trim().toLowerCase();
    if (q.includes("lic") || q.includes("key")) switchTab("licenses");
    else if (q.includes("user") || q.includes("usu")) switchTab("users");
    else if (q.includes("tok") || q.includes("sec")) switchTab("tokens");
    else if (q.includes("sub")) switchTab("subscriptions");
    else if (q.includes("web")) switchTab("webhooks");
    else if (q.includes("log")) switchTab("logs");
    else if (q.includes("api") || q.includes("set")) switchTab("api");
    else switchTab("dashboard");
  });

  $("key-product").addEventListener("change", () => {
    const p = $("key-product").value.toUpperCase();
    $("key-mask").placeholder = `${p}-XXXX-XXXX`;
  });

  $("gen-keys-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const { data, message } = await api("/api/admin/licenses/generate", {
        method: "POST",
        body: JSON.stringify({
          product: $("key-product").value,
          days: Number($("key-days").value),
          amount: Number($("key-amount").value),
          mask: $("key-mask").value.trim(),
          note: $("key-note").value.trim()
        })
      });
      $("generated-keys-box").value = data.join("\n");
      showToast(message);
      loadLicenses();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-copy-generated").addEventListener("click", () => {
    const v = $("generated-keys-box").value;
    if (v) copyValue(v);
  });

  document.querySelectorAll(".pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      licenseFilter = pill.dataset.filter;
      loadLicenses();
    });
  });

  $("license-search").addEventListener("input", loadLicenses);
  $("user-search").addEventListener("input", loadUsers);

  $("licenses-table").addEventListener("click", async (e) => {
    const copyKey = e.target.dataset.copyKey;
    const banId = e.target.dataset.banKey;
    const delId = e.target.dataset.delKey;
    if (copyKey) return copyValue(copyKey);
    try {
      if (banId) {
        const res = await api(`/api/admin/licenses/${banId}/ban`, { method: "POST" });
        showToast(res.message);
        loadLicenses();
      } else if (delId) {
        const res = await api(`/api/admin/licenses/${delId}`, { method: "DELETE" });
        showToast(res.message);
        loadLicenses();
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-open-create-user").addEventListener("click", () => {
    $("modal-create-user").classList.remove("hidden");
  });
  $("btn-close-create-user").addEventListener("click", () => {
    $("modal-create-user").classList.add("hidden");
  });

  $("create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/admin/users", {
        method: "POST",
        body: JSON.stringify({
          username: $("new-u-name").value.trim(),
          password: $("new-u-pass").value,
          product: $("new-u-product").value,
          days: Number($("new-u-days").value)
        })
      });
      showToast(res.message);
      $("create-user-form").reset();
      $("modal-create-user").classList.add("hidden");
      loadUsers();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-reset-all-hwid").addEventListener("click", async () => {
    try {
      const res = await api("/api/admin/users/reset-all-hwid", { method: "POST" });
      showToast(res.message);
      loadUsers();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("users-table").addEventListener("click", (e) => {
    const uname = e.target.dataset.manageUser;
    if (!uname) return;
    managedUsername = uname;
    $("manage-u-title").textContent = uname;
    $("modal-manage-user").classList.remove("hidden");
  });

  $("btn-close-manage-user").addEventListener("click", () => {
    $("modal-manage-user").classList.add("hidden");
  });

  async function updateManagedUser(payload) {
    if (!managedUsername) return;
    try {
      const res = await api(`/api/admin/users/${encodeURIComponent(managedUsername)}/update`, {
        method: "POST",
        body: JSON.stringify(payload)
      });
      showToast(res.message);
      loadUsers();
    } catch (err) {
      showToast(err.message);
    }
  }

  $("modal-manage-user").addEventListener("click", async (e) => {
    if (e.target.dataset.upgrade) {
      await updateManagedUser({ newProduct: e.target.dataset.upgrade });
    } else if (e.target.dataset.addDays) {
      await updateManagedUser({ addDays: Number(e.target.dataset.addDays) });
    } else if (e.target.dataset.lifetime) {
      await updateManagedUser({ setLifetime: true });
    }
  });

  $("btn-manage-reset-hwid").addEventListener("click", () => updateManagedUser({ resetHwid: true }));
  $("btn-manage-toggle-ban").addEventListener("click", () => updateManagedUser({ toggleBan: true }));
  $("btn-manage-delete").addEventListener("click", async () => {
    if (!managedUsername) return;
    try {
      const res = await api(`/api/admin/users/${encodeURIComponent(managedUsername)}`, {
        method: "DELETE"
      });
      showToast(res.message);
      $("modal-manage-user").classList.add("hidden");
      loadUsers();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("subs-grid").addEventListener("click", async (e) => {
    const id = e.target.dataset.saveSub;
    if (!id) return;
    try {
      const desc = $(`sub-desc-${id}`).value;
      const res = await api(`/api/admin/subscriptions/${id}`, {
        method: "POST",
        body: JSON.stringify({ description: desc })
      });
      showToast(res.message);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const el = $(btn.dataset.copyTarget);
      if (el) copyValue(el.value);
    });
  });

  $("btn-regen-app").addEventListener("click", async () => {
    try {
      const res = await api("/api/admin/settings/regenerate", {
        method: "POST",
        body: JSON.stringify({ target: "app_secret" })
      });
      showToast(res.message);
      loadApiSettings();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-regen-seller").addEventListener("click", async () => {
    try {
      const res = await api("/api/admin/settings/regenerate", {
        method: "POST",
        body: JSON.stringify({ target: "seller_key" })
      });
      showToast(res.message);
      loadApiSettings();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("btn-send-webhook").addEventListener("click", async () => {
    const url = $("wh-url").value.trim();
    const msg = $("wh-msg").value.trim();
    if (!url || !msg) return showToast("Preencha a URL e a mensagem.");
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: "yzxsoftware",
          embeds: [{ title: "yzxsoftware", description: "```\n" + msg.slice(0, 3800) + "\n```", color: 0xef4444 }]
        })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      showToast("Enviado para o Discord!");
    } catch (err) {
      showToast(`Erro Discord: ${err.message}`);
    }
  });

  loadDashboard();
})();
