pub const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Neosco Launcher</title>
<style>
  :root { color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --danger:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
  header { padding:20px 24px; border-bottom:1px solid var(--line); display:flex; align-items:center; justify-content:space-between; gap:12px; }
  header h1 { font-size:16px; margin:0; font-weight:600; letter-spacing:.2px; }
  header span { color:var(--muted); font-size:12px; }
  main { padding:24px; display:grid; gap:16px; max-width:1080px; }
  .env { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
  .row { display:flex; align-items:center; justify-content:space-between; gap:12px; }
  .slug { font-weight:600; font-family:ui-monospace,SFMono-Regular,monospace; }
  .meta { color:var(--muted); font-size:12px; }
  .state { padding:2px 8px; border-radius:999px; border:1px solid var(--line); font-size:11px; }
  .state.RUNNING,.state.SERVING { color:var(--accent); border-color:#255c47; }
  .state.FAILED,.state.DEGRADED { color:var(--danger); border-color:#6b2b2b; }
  .components { margin-top:12px; display:grid; gap:6px; }
  .component { display:grid; grid-template-columns:140px 100px 1fr auto; gap:8px; font-size:12px; padding:6px 0; border-top:1px solid var(--line); }
  button { background:#22272b; color:var(--text); border:1px solid var(--line); border-radius:7px; padding:6px 12px; cursor:pointer; font-size:12px; }
  button:hover { border-color:#3b4248; }
  button.primary { border-color:#255c47; color:var(--accent); }
  button.danger { border-color:#6b2b2b; color:var(--danger); }
  button.logout { background:none; border:0; color:var(--muted); padding:0; }
  .form { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; margin-top:12px; }
  .form .full { grid-column:1/-1; }
  .form input,.form select,.form textarea { width:100%; background:#0f1113; border:1px solid var(--line); color:var(--text); border-radius:7px; padding:7px 9px; font-size:12px; }
  .form textarea { min-height:60px; resize:vertical; font-family:ui-monospace,SFMono-Regular,monospace; }
  .checks { display:flex; flex-wrap:wrap; gap:14px; align-items:center; grid-column:1/-1; }
  .checks label { display:flex; gap:6px; align-items:center; font-size:12px; color:var(--muted); }
  .checks input { width:auto; }
  .message { font-size:12px; min-height:18px; grid-column:1/-1; }
  .message.error { color:var(--danger); }
  .message.ok { color:var(--accent); }
  a { color:var(--accent); }
  table { width:100%; border-collapse:collapse; font-size:12px; margin-top:8px; }
  th,td { text-align:left; padding:6px 8px; border-top:1px solid var(--line); vertical-align:top; }
  th { color:var(--muted); font-weight:500; }
  code { font-family:ui-monospace,SFMono-Regular,monospace; font-size:11px; color:var(--text); }
  #events { font-family:ui-monospace,SFMono-Regular,monospace; font-size:11px; color:var(--muted); max-height:160px; overflow:auto; white-space:pre-wrap; }
  .empty { color:var(--muted); }
  .actions { display:flex; flex-wrap:wrap; gap:6px; }
  .inline { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-top:10px; }
  .inline select,.inline input { width:auto; min-width:130px; }
</style>
</head>
<body>
<header>
  <div><h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Neosco Launcher</h1><span id="count"></span></div>
  <form method="post" action="/neosco-launcher/logout"><button class="logout" type="submit">sign out</button></form>
</header>
<main>
  <section class="env">
    <div class="row"><strong>New environment</strong><span class="meta">database and components</span></div>
    <form id="create-environment" class="form" autocomplete="off">
      <input name="slug" placeholder="slug (site-prod)" pattern="[a-z0-9-]+" required>
      <input name="displayName" placeholder="display name (optional)">
      <input name="client" placeholder="client (site)" required>
      <select name="channel">
        <option value="stable">stable</option>
        <option value="preview">preview</option>
      </select>
      <input name="databaseUrl" placeholder="jdbc:postgresql://host:5432/database" required>
      <input name="databaseUser" placeholder="database user" required>
      <input name="databasePassword" type="password" placeholder="database password" autocomplete="new-password" required>
      <input name="portBase" type="number" min="1" placeholder="port block base (optional, e.g. 41000)">
      <input class="full" name="components" placeholder="components (comma separated)" required>
      <div id="create-message" class="message"></div>
      <button class="primary full" type="submit">Create environment</button>
    </form>
  </section>

  <section id="environments" class="empty">loading...</section>

  <section class="env">
    <div class="row"><strong>Release source</strong><span id="release-state" class="meta">checking...</span></div>
    <div id="release-body"></div>
  </section>

  <section class="env">
    <div class="row"><strong>Ports</strong><span id="ports-state" class="meta">loading...</span></div>
    <div id="ports-body"></div>
  </section>

  <section class="env">
    <div class="row"><strong>Backups</strong><span id="backup-state" class="meta">select an environment</span></div>
    <div class="inline">
      <select id="backup-env" onchange="loadBackupPanel()"></select>
      <button onclick="loadBackupPanel()">refresh</button>
    </div>
    <form id="backup-policy" class="form" autocomplete="off">
      <div class="checks">
        <label><input type="checkbox" name="enabled"> scheduled backups</label>
        <label><input type="checkbox" name="beforeDeploy"> before deploy</label>
        <label><input type="checkbox" name="encrypt"> encrypt backups</label>
      </div>
      <input name="intervalHours" type="number" min="1" value="24" placeholder="interval hours">
      <input name="retention" type="number" min="1" value="7" placeholder="retention">
      <input class="full" name="password" type="password" placeholder="backup password (required to enable encryption)" autocomplete="new-password">
      <input class="full" name="confirm" type="password" placeholder="confirm backup password" autocomplete="new-password">
      <div id="backup-message" class="message"></div>
      <div class="actions full">
        <button class="primary" type="submit">Save policy</button>
        <button type="button" onclick="backupNow()">Backup now</button>
        <button type="button" onclick="lockBackup()">Lock encryption</button>
      </div>
    </form>
    <div id="backup-list" class="meta">No environment selected.</div>
  </section>

  <section class="env">
    <div class="row"><strong>System check</strong><button onclick="runDoctor()">Run doctor</button></div>
    <div id="doctor-body" class="meta"></div>
  </section>

  <section class="env">
    <div class="row"><strong>Activity</strong><span class="meta">permanent SQLite audit history</span></div>
    <div class="inline">
      <select id="activity-category" onchange="loadActivity()">
        <option value="">all categories</option>
        <option value="security">security</option>
        <option value="lifecycle">lifecycle</option>
        <option value="registry">registry</option>
        <option value="backup">backup</option>
        <option value="maintenance">maintenance</option>
        <option value="ports">ports</option>
        <option value="secrets">secrets</option>
        <option value="settings">settings</option>
        <option value="api">api</option>
      </select>
      <button onclick="loadActivity()">refresh</button>
    </div>
    <div id="activity" class="meta">loading...</div>
  </section>
</main>
<script>
const API = '/neosco-launcher/api/v1';
const root = document.getElementById('environments');

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[character]));
}

async function api(path, options) {
  const response = await fetch(API + path, { headers: { 'content-type': 'application/json' }, ...options });
  if (response.status === 401) {
    window.location.href = '/neosco-launcher/';
    throw new Error('signed out');
  }
  if (!response.ok) {
    let message = await response.text();
    try { message = JSON.parse(message).message || message; } catch (_) {}
    throw new Error(message);
  }
  if (response.status === 204) return null;
  return response.json();
}

function statusClass(state) { return String(state || '').replace(/[^A-Z_]/g, ''); }

function message(text, error) {
  const element = document.getElementById('create-message');
  element.textContent = text;
  element.className = 'message ' + (error ? 'error' : 'ok');
}

async function createEnvironment(event) {
  event.preventDefault();
  const form = event.target;
  const data = new FormData(form);
  const slug = String(data.get('slug') || '').trim();
  const components = {};
  const names = String(data.get('components') || '').split(',').map((name) => name.trim()).filter(Boolean);
  for (const name of names) {
    if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(name)) { message('Invalid component name: ' + name, true); return; }
    components[name] = { enabled: true, config: {} };
  }
  if (!Object.keys(components).length) { message('Enter at least one component name.', true); return; }
  const portBase = String(data.get('portBase') || '').trim();
  const document = {
    schemaVersion: '1',
    slug,
    displayName: String(data.get('displayName') || '').trim() || null,
    client: String(data.get('client') || '').trim(),
    channel: String(data.get('channel') || 'stable'),
    requireTags: [],
    ...(portBase ? { portBase: Number(portBase) } : {}),
    database: {
      mode: 'external',
      url: String(data.get('databaseUrl') || '').trim(),
      username: String(data.get('databaseUser') || '').trim(),
      passwordRef: 'db-password'
    },
    components
  };
  try {
    await api('/environments', { method: 'POST', body: JSON.stringify(document) });
  } catch (error) {
    message(error.message, true);
    return;
  }
  const password = String(data.get('databasePassword') || '');
  try {
    if (password) {
      await api('/environments/' + encodeURIComponent(slug) + '/secrets/db-password', {
        method: 'PUT',
        body: JSON.stringify({ value: password })
      });
    }
    message('Created ' + slug + '. Press start when releases are available.', false);
    form.reset();
    await refresh();
    await loadPorts();
  } catch (error) {
    message('Environment created, but the database secret failed: ' + error.message, true);
    await refresh();
    await loadPorts();
  }
}

async function act(slug, verb) {
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/' + verb, { method: 'POST' });
    await refresh();
    await loadPorts();
  } catch (error) {
    alert(verb + ' failed: ' + error.message);
  }
}

async function updateComponent(slug, component) {
  const version = prompt('Version to install for ' + component + ' (blank = newest):', '');
  if (version === null) return;
  const label = version ? 'version ' + version : 'the newest release';
  if (!confirm('Update ' + component + ' in ' + slug + ' to ' + label + '? The launcher will stage it and keep the previous version for rollback.')) return;
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/update', {
      method: 'POST',
      body: JSON.stringify({ component, version: version || null })
    });
    await refresh();
    await loadPorts();
  } catch (error) {
    alert('update failed: ' + error.message);
  }
}

async function rollbackComponent(slug, component) {
  if (!confirm('Roll back ' + component + ' in ' + slug + ' to the previous version? The database schema will not be reverted.')) return;
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/rollback', {
      method: 'POST',
      body: JSON.stringify({ component })
    });
    await refresh();
    await loadPorts();
  } catch (error) {
    alert('rollback failed: ' + error.message);
  }
}

async function removeEnvironment(slug) {
  if (!confirm('Delete environment ' + slug + '?')) return;
  try {
    await api('/environments/' + encodeURIComponent(slug), { method: 'DELETE' });
    await refresh();
    await loadPorts();
  } catch (error) {
    alert('delete failed: ' + error.message);
  }
}

function render(environments) {
  document.getElementById('count').textContent = environments.length + ' environment(s)';
  const backupSelect = document.getElementById('backup-env');
  const selectedBackup = backupSelect.value;
  backupSelect.innerHTML = '<option value="">select environment</option>' +
    environments.map((environment) => `<option value="${esc(environment.slug)}">${esc(environment.slug)}</option>`).join('');
  if (environments.some((environment) => environment.slug === selectedBackup)) {
    backupSelect.value = selectedBackup;
  }
  if (!environments.length) {
    root.className = 'empty env';
    root.textContent = 'No environments yet. Create one above.';
    return;
  }
  root.className = '';
  root.innerHTML = environments.map((environment) => {
    const document = environment.document || {};
    const database = document.database || {};
    const selected = document.components || {};
    const components = Object.keys(selected)
      .filter((name) => selected[name].enabled)
      .map((name) => {
        const status = (environment.components || []).find((item) => item.component === name) || {};
        return `
          <div class="component">
            <span>${esc(name)}</span>
            <span class="state ${statusClass(status.state)}">${esc(status.state || 'STOPPED')}</span>
            <span class="meta">${esc(status.version || '')}${status.port ? ' :' + esc(status.port) : ''}</span>
            <span class="meta">${esc(status.health || '')}</span>
            <span class="actions">
              <button onclick="updateComponent('${esc(environment.slug)}','${esc(name)}')">update</button>
              <button onclick="rollbackComponent('${esc(environment.slug)}','${esc(name)}')">rollback</button>
            </span>
          </div>`;
      }).join('');
    return `
      <article class="env">
        <div class="row">
          <div>
            <div class="slug">${esc(environment.slug)}</div>
            <div class="meta">${esc(document.client)} · ${esc(document.channel)} · ${esc(environment.desiredState)}</div>
            <div class="meta">${esc(database.mode || '')} ${esc(database.url || '')}</div>
            <div class="meta">${environment.portBase ? 'Ports ' + esc(environment.portBase) + '–' + esc(environment.portEnd) : 'Ports unallocated'}</div>
          </div>
          <div class="actions">
            <button class="primary" onclick="act('${esc(environment.slug)}','start')">start</button>
            <button onclick="act('${esc(environment.slug)}','stop')">stop</button>
            <button onclick="act('${esc(environment.slug)}','restart')">restart</button>
            <button class="danger" onclick="removeEnvironment('${esc(environment.slug)}')">delete</button>
          </div>
        </div>
        <div class="components">${components}</div>
      </article>`;
  }).join('');
}

async function refresh() {
  try {
    const environments = await api('/environments');
    render(environments);
  } catch (error) {
    root.className = 'empty env';
    root.textContent = 'Launcher API unavailable: ' + error.message;
  }
}

function renderArtifacts(artifacts) {
  const results = document.getElementById('artifact-results');
  if (!artifacts.length) { results.textContent = 'No entitled artifacts.'; return; }
  results.innerHTML = `
    <table>
      <thead><tr><th>Component</th><th>Version</th><th>Platform</th><th>Path</th><th>Size</th></tr></thead>
      <tbody>${artifacts.map((artifact) => `
        <tr>
          <td>${esc(artifact.component)}</td>
          <td>${esc(artifact.version)}</td>
          <td>${esc(artifact.os + '/' + artifact.arch)}</td>
          <td>${esc(artifact.path)}</td>
          <td>${esc(artifact.size)}</td>
        </tr>`).join('')}</tbody>
    </table>`;
}

async function queryArtifacts(event) {
  event.preventDefault();
  const data = new FormData(event.target);
  const params = new URLSearchParams({
    channel: String(data.get('channel') || 'stable')
  });
  const component = String(data.get('component') || '').trim();
  if (component) params.set('component', component);
  const results = document.getElementById('artifact-results');
  results.textContent = 'loading...';
  try {
    const body = await api('/release/artifacts?' + params.toString());
    renderArtifacts(body.artifacts || []);
  } catch (error) {
    results.textContent = error.message;
  }
}

function releaseForm(info) {
  const url = (info && info.url) || '';
  const repo = (info && info.repo) || '';
  return `
    <form id="release-config" class="form" autocomplete="off">
      <input class="full" name="url" placeholder="https://your-artifact-domain" value="${esc(url)}" required>
      <input name="repo" placeholder="client repository" value="${esc(repo)}" required>
      <textarea class="full" name="token" placeholder="read-only repository token (leave blank to keep the saved token)"></textarea>
      <div class="meta full">The read token is encrypted with the launcher master key. Enter the private artifact domain and the client-specific token on first launch.</div>
      <div id="release-message" class="message"></div>
      <button class="primary full" type="submit">Save and connect</button>
    </form>`;
}

async function loadPorts() {
  const body = document.getElementById('ports-body');
  try {
    const report = await api('/ports');
    document.getElementById('ports-state').textContent =
      report.range.start + '–' + report.range.end + ' · block ' + report.range.blockSize;
    const rows = (report.environments || []).map((environment) => {
      const active = (environment.components || [])
        .map((component) => `${esc(component.component)} ${esc(component.port)}`)
        .join(', ');
      return `<tr><td>${esc(environment.slug)}</td><td>${environment.base ?? '-'}–${environment.end ?? '-'}</td><td>${active || '-'}</td></tr>`;
    }).join('');
    let html = `<table><thead><tr><th>Environment</th><th>Block</th><th>Active</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="meta">No environments.</td></tr>'}</tbody></table>`;
    if (report.conflicts && report.conflicts.length) {
      html += `<div class="message error">Port conflicts: ${report.conflicts.join(', ')}. Stop the conflicting process or change the block.</div>`;
    }
    html += `
      <form id="port-set" class="inline">
        <input name="slug" placeholder="environment slug" required>
        <input name="base" type="number" placeholder="block base" required>
        <button type="submit">Set block</button>
      </form>
      <div id="port-message" class="message"></div>`;
    body.innerHTML = html;
    document.getElementById('port-set').addEventListener('submit', setPortBlock);
  } catch (error) {
    body.textContent = 'Ports unavailable: ' + error.message;
  }
}

async function setPortBlock(event) {
  event.preventDefault();
  const data = new FormData(event.target);
  const slug = String(data.get('slug') || '').trim();
  const base = Number(data.get('base'));
  const message = document.getElementById('port-message');
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/ports', {
      method: 'PUT',
      body: JSON.stringify({ base })
    });
    await refresh();
    await loadPorts();
  } catch (error) {
    message.textContent = error.message;
    message.className = 'message error';
  }
}

async function runDoctor() {
  const body = document.getElementById('doctor-body');
  body.textContent = 'checking...';
  try {
    const report = await api('/doctor');
    const rows = (report.checks || []).map((check) => {
      const detail = typeof check.detail === 'string' ? check.detail : JSON.stringify(check.detail);
      return `<tr><td>${esc(check.name)}</td><td>${esc(check.status)}</td><td>${esc(detail)}</td></tr>`;
    }).join('');
    body.innerHTML = `<div class="message ${report.ok ? 'ok' : 'error'}">${report.ok ? 'All checks passed' : 'Doctor found errors'}</div><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (error) {
    body.textContent = error.message;
  }
}

async function loadRelease() {
  try {
    const info = await api('/release');
    const state = document.getElementById('release-state');
    state.textContent = info.configured ? 'connected' : (info.url ? 'URL set, no credentials' : 'not configured');
    let html = '';
    if (info.url) {
      const base = String(info.url).replace(/\/+$/, '');
      html += `<div class="meta">${esc(base)}</div>`;
      html += `<div class="inline"><a href="${esc(base)}" target="_blank" rel="noopener">Open release source</a></div>`;
    }
    if (info.repo) html += `<div class="meta">repository ${esc(info.repo)}</div>`;
    if (info.configured) {
      html += `
        <form id="artifact-query" class="inline">
          <input name="component" placeholder="component (blank = all)">
          <select name="channel"><option value="stable">stable</option><option value="preview">preview</option></select>
          <button type="submit">Check artifacts</button>
        </form>
        <div id="artifact-results" class="meta"></div>
        <div class="inline">
          <button onclick="toggleReleaseForm()">Change connection</button>
          <button class="danger" onclick="disconnectRelease()">Disconnect</button>
        </div>`;
    }
    html += `<div id="release-form-wrap" ${info.configured ? 'hidden' : ''}>${releaseForm(info)}</div>`;
    document.getElementById('release-body').innerHTML = html;
    const query = document.getElementById('artifact-query');
    if (query) query.addEventListener('submit', queryArtifacts);
    const config = document.getElementById('release-config');
    if (config) config.addEventListener('submit', saveRelease);
  } catch (error) {
    document.getElementById('release-state').textContent = 'unavailable';
    document.getElementById('release-body').textContent = error.message;
  }
}

function toggleReleaseForm() {
  const wrap = document.getElementById('release-form-wrap');
  if (wrap) wrap.hidden = !wrap.hidden;
}

async function saveRelease(event) {
  event.preventDefault();
  const data = new FormData(event.target);
  const body = {
    url: String(data.get('url') || '').trim(),
    repo: String(data.get('repo') || '').trim() || null,
    token: String(data.get('token') || '').trim() || null
  };
  const element = document.getElementById('release-message');
  element.textContent = 'saving...';
  element.className = 'message';
  try {
    await api('/release/config', { method: 'PUT', body: JSON.stringify(body) });
    await loadRelease();
  } catch (error) {
    element.textContent = error.message;
    element.className = 'message error';
  }
}

async function disconnectRelease() {
  if (!confirm('Remove the saved release source connection?')) return;
  try {
    await api('/release/config', { method: 'DELETE' });
    await loadRelease();
  } catch (error) {
    alert('disconnect failed: ' + error.message);
  }
}

async function loadActivity() {
  const body = document.getElementById('activity');
  const category = document.getElementById('activity-category').value;
  try {
    const query = category ? '&category=' + encodeURIComponent(category) : '';
    const data = await api('/activity?limit=100' + query);
    if (!data.events.length) {
      body.innerHTML = '<p class="empty">No recorded activity yet.</p>';
      return;
    }
    body.innerHTML = '<table><thead><tr><th>time</th><th>severity</th><th>actor</th><th>event</th><th>message</th></tr></thead><tbody>' +
      data.events.map((event) => `<tr><td>${esc(event.createdAt)}</td><td>${esc(event.severity)}</td><td>${esc(event.actor)}</td><td>${esc(event.kind)}</td><td>${esc(event.message)}</td></tr>`).join('') +
      '</tbody></table>';
  } catch (error) {
    body.textContent = error.message;
  }
}

function backupSlug() {
  return document.getElementById('backup-env').value;
}

function backupMessage(text, error) {
  const element = document.getElementById('backup-message');
  element.textContent = text;
  element.className = 'message ' + (error ? 'error' : 'ok');
}

async function unlockBackup(slug, password) {
  await api('/environments/' + encodeURIComponent(slug) + '/backup/unlock', {
    method: 'POST',
    body: JSON.stringify({ password })
  });
}

async function loadBackupPanel() {
  const slug = backupSlug();
  const state = document.getElementById('backup-state');
  const list = document.getElementById('backup-list');
  if (!slug) {
    state.textContent = 'select an environment';
    list.textContent = 'No environment selected.';
    return;
  }
  try {
    const record = await api('/environments/' + encodeURIComponent(slug) + '/backup-policy');
    const policy = record.policy || {};
    const form = document.getElementById('backup-policy');
    form.elements.enabled.checked = !!policy.enabled;
    form.elements.beforeDeploy.checked = !!policy.beforeDeploy;
    form.elements.encrypt.checked = !!policy.encrypt;
    form.elements.intervalHours.value = policy.intervalHours || 24;
    form.elements.retention.value = policy.retention || 7;
    form.elements.password.value = '';
    form.elements.confirm.value = '';
    state.textContent = policy.encrypt
      ? (record.unlocked ? 'encryption enabled and unlocked for this session' : 'encryption enabled and locked; enter the password to backup or restore')
      : 'unencrypted';
    const backups = await api('/environments/' + encodeURIComponent(slug) + '/backups');
    if (!backups.length) {
      list.innerHTML = '<p class="empty">No backups yet.</p>';
      return;
    }
    list.innerHTML = '<table><thead><tr><th>name</th><th>size</th><th>created</th><th></th></tr></thead><tbody>' +
      backups.map((backup) => `<tr><td>${esc(backup.name)}</td><td>${esc(backup.size)}</td><td>${esc(backup.createdAt)}</td><td><button onclick="restoreBackup('${esc(backup.name)}')">restore</button></td></tr>`).join('') +
      '</tbody></table>';
  } catch (error) {
    state.textContent = 'unavailable';
    list.textContent = error.message;
  }
}

async function saveBackupPolicy(event) {
  event.preventDefault();
  const slug = backupSlug();
  if (!slug) { backupMessage('Select an environment first.', true); return; }
  const form = event.target;
  const data = new FormData(form);
  const encrypt = data.get('encrypt') === 'on';
  const password = String(data.get('password') || '');
  const confirm = String(data.get('confirm') || '');
  if (encrypt) {
    if (!password) { backupMessage('Enter the backup password to enable encryption.', true); return; }
    if (password !== confirm) { backupMessage('Backup passwords do not match.', true); return; }
    try { await unlockBackup(slug, password); } catch (error) { backupMessage(error.message, true); return; }
  }
  const policy = {
    enabled: data.get('enabled') === 'on',
    intervalHours: Number(data.get('intervalHours') || 24),
    retention: Number(data.get('retention') || 7),
    beforeDeploy: data.get('beforeDeploy') === 'on',
    encrypt
  };
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/backup-policy', {
      method: 'PUT',
      body: JSON.stringify(policy)
    });
    form.elements.password.value = '';
    form.elements.confirm.value = '';
    backupMessage('Backup policy saved.', false);
    await loadBackupPanel();
  } catch (error) {
    backupMessage(error.message, true);
  }
}

async function backupNow() {
  const slug = backupSlug();
  if (!slug) { backupMessage('Select an environment first.', true); return; }
  const form = document.getElementById('backup-policy');
  let password = String(form.elements.password.value || '');
  try {
    if (form.elements.encrypt.checked && password) await unlockBackup(slug, password);
    let response;
    try {
      response = await api('/environments/' + encodeURIComponent(slug) + '/backup', { method: 'POST' });
    } catch (error) {
      if (form.elements.encrypt.checked && /locked|unlock/i.test(error.message)) {
        password = prompt('Backup password:') || '';
        if (!password) return;
        await unlockBackup(slug, password);
        response = await api('/environments/' + encodeURIComponent(slug) + '/backup', { method: 'POST' });
      } else {
        throw error;
      }
    }
    backupMessage('Backup created: ' + response.name, false);
    form.elements.password.value = '';
    form.elements.confirm.value = '';
    await loadBackupPanel();
  } catch (error) {
    backupMessage(error.message, true);
  }
}

async function restoreBackup(name) {
  const slug = backupSlug();
  if (!slug) return;
  let password = null;
  if (String(name).endsWith('.enc')) {
    password = prompt('Backup password for ' + name + ':');
    if (!password) return;
  }
  if (!confirm('Restore ' + name + ' over the current database? This is destructive.')) return;
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/restore', {
      method: 'POST',
      body: JSON.stringify({ name, confirm: true, password })
    });
    backupMessage('Restored ' + name + '.', false);
    await refresh();
  } catch (error) {
    backupMessage(error.message, true);
  }
}

async function lockBackup() {
  const slug = backupSlug();
  if (!slug) return;
  try {
    await api('/environments/' + encodeURIComponent(slug) + '/backup/unlock', { method: 'DELETE' });
    backupMessage('Backup encryption locked.', false);
  } catch (error) {
    backupMessage(error.message, true);
  }
}

function connectEvents() {
  const source = new EventSource(API + '/events');
  source.onmessage = () => {
    loadActivity();
    refresh();
  };
}

document.getElementById('create-environment').addEventListener('submit', createEnvironment);
document.getElementById('backup-policy').addEventListener('submit', saveBackupPolicy);
window.act = act;
window.updateComponent = updateComponent;
window.rollbackComponent = rollbackComponent;
window.removeEnvironment = removeEnvironment;
window.toggleReleaseForm = toggleReleaseForm;
window.disconnectRelease = disconnectRelease;
window.runDoctor = runDoctor;
window.loadActivity = loadActivity;
window.loadBackupPanel = loadBackupPanel;
window.backupNow = backupNow;
window.restoreBackup = restoreBackup;
window.lockBackup = lockBackup;
refresh();
loadPorts();
loadRelease();
loadActivity();
loadBackupPanel();
connectEvents();
setInterval(refresh, 5000);
</script>
</body>
</html>
"##;

const LOGIN_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Neosco Launcher · Sign in</title>
<style>
  :root { color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --danger:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
  form { width:min(380px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:24px; display:grid; gap:12px; }
  h1 { font-size:16px; margin:0 0 4px; }
  p { color:var(--muted); margin:0 0 8px; font-size:12px; }
  input { width:100%; background:#0f1113; border:1px solid var(--line); color:var(--text); border-radius:8px; padding:10px 12px; }
  button { background:#255c47; border:1px solid #2f7a5e; color:var(--accent); border-radius:8px; padding:10px 12px; cursor:pointer; font-weight:600; }
  .error { color:var(--danger); font-size:12px; }
</style>
</head>
<body>
<form method="post" action="/neosco-launcher/login">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Neosco Launcher</h1>
  <p>Enter the admin password, or the admin token when this installation uses one.</p>
  <!--error-->
  <input type="password" name="password" autocomplete="current-password" autofocus required>
  <button type="submit">Sign in</button>
</form>
</body>
</html>
"#;

const SETUP_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Neosco Launcher · First run</title>
<style>
  :root { color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --danger:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
  form { width:min(400px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:24px; display:grid; gap:12px; }
  h1 { font-size:16px; margin:0 0 4px; }
  p { color:var(--muted); margin:0 0 8px; font-size:12px; }
  input { width:100%; background:#0f1113; border:1px solid var(--line); color:var(--text); border-radius:8px; padding:10px 12px; }
  button { background:#255c47; border:1px solid #2f7a5e; color:var(--accent); border-radius:8px; padding:10px 12px; cursor:pointer; font-weight:600; }
  .error { color:var(--danger); font-size:12px; }
</style>
</head>
<body>
<form method="post" action="/neosco-launcher/setup">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Create the admin password</h1>
  <p>First run. This password protects the launcher UI and control API on this machine.</p>
  <!--error-->
  <input type="password" name="password" minlength="8" autocomplete="new-password" placeholder="password (8+ characters)" autofocus required>
  <input type="password" name="confirm" minlength="8" autocomplete="new-password" placeholder="confirm password" required>
  <button type="submit">Create password</button>
</form>
</body>
</html>
"#;

fn error_block(error: Option<&str>) -> String {
    error
        .map(|text| format!("<div class=\"error\">{}</div>", escape_html(text)))
        .unwrap_or_default()
}

pub fn login_html(error: Option<&str>) -> String {
    LOGIN_PAGE.replace("<!--error-->", &error_block(error))
}

pub fn setup_html(error: Option<&str>) -> String {
    SETUP_PAGE.replace("<!--error-->", &error_block(error))
}

use crate::supervisor::PublicStatus;

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn maintenance_html(message: &str, starts_at: &str, ends_at: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Scheduled maintenance</title>
<style>
  :root {{ color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#fbbf24; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
  main {{ width:min(520px, calc(100vw - 32px)); background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:28px; }}
  h1 {{ margin:0 0 8px; font-size:20px; color:var(--accent); }}
  p {{ margin:0 0 12px; color:var(--muted); }}
  dl {{ display:grid; grid-template-columns:110px 1fr; gap:6px 12px; margin:18px 0; font-size:13px; }}
  dt {{ color:var(--muted); }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<main>
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Maintenance in progress</h1>
  <p>{message}</p>
  <dl>
    <dt>Starts</dt><dd>{starts}</dd>
    <dt>Ends</dt><dd>{ends}</dd>
  </dl>
  <p>Status and schedule: <a href="/neosco-launcher/status">/neosco-launcher/status</a></p>
</main>
</body>
</html>"#,
        message = escape_html(message),
        starts = escape_html(starts_at),
        ends = escape_html(ends_at),
    )
}

pub fn public_status_html(status: &PublicStatus) -> String {
    let mut cards = String::new();
    for client in &status.clients {
        let mut components = String::new();
        for component in &client.components {
            components.push_str(&format!(
                "<div class=\"component\"><span>{}</span><span>{}</span><span class=\"health {}\">{}</span></div>",
                escape_html(&component.component),
                escape_html(component.version.as_deref().unwrap_or("-")),
                escape_html(&component.health.to_ascii_lowercase()),
                escape_html(&component.health),
            ));
        }
        let mut maintenance = String::new();
        for window in &client.maintenance {
            maintenance.push_str(&format!(
                "<div class=\"window\"><span>{}</span><span>{}</span>{}</div>",
                escape_html(&window.starts_at),
                escape_html(&window.ends_at),
                window
                    .message
                    .as_deref()
                    .map(|message| format!("<span>{}</span>", escape_html(message)))
                    .unwrap_or_default(),
            ));
        }
        cards.push_str(&format!(
            r#"<article class="client">
  <header>
    <div><strong>{client}</strong><div class="env">{environment}</div></div>
    <span class="status {status_class}">{status}</span>
  </header>
  <div class="components">{components}</div>
  {maintenance}
</article>"#,
            client = escape_html(&client.client),
            environment = escape_html(client.display_name.as_deref().unwrap_or(&client.environment)),
            status = escape_html(&client.status),
            status_class = escape_html(&client.status),
            components = components,
            maintenance = if maintenance.is_empty() {
                String::new()
            } else {
                format!("<div class=\"maintenance\"><div class=\"label\">Maintenance</div>{maintenance}</div>")
            },
        ));
    }
    if cards.is_empty() {
        cards.push_str("<p class=\"empty\">No environments are configured.</p>");
    }
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/neosco-launcher/favicon.ico">
<link rel="apple-touch-icon" href="/neosco-launcher/icon.png">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Neosco service status</title>
<style>
  :root {{ color-scheme: dark; --bg:#111315; --panel:#181b1e; --line:#2a2f34; --text:#e7e9ea; --muted:#9aa3ab; --accent:#6ee7b7; --warn:#fbbf24; --bad:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
  header.page {{ padding:28px 24px 12px; max-width:980px; margin:0 auto; }}
  h1 {{ margin:0; font-size:20px; }}
  .meta {{ color:var(--muted); font-size:12px; margin-top:4px; }}
  main {{ max-width:980px; margin:0 auto; padding:12px 24px 40px; display:grid; gap:14px; }}
  .client {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }}
  .client > header {{ display:flex; justify-content:space-between; gap:12px; align-items:flex-start; }}
  .env {{ color:var(--muted); font-size:12px; }}
  .status {{ font-size:11px; padding:3px 9px; border-radius:999px; border:1px solid var(--line); text-transform:uppercase; letter-spacing:.04em; }}
  .status.operational {{ color:var(--accent); border-color:#255c47; }}
  .status.maintenance {{ color:var(--warn); border-color:#6b5320; }}
  .status.degraded, .status.stopped {{ color:var(--bad); border-color:#6b2b2b; }}
  .components {{ margin-top:14px; display:grid; gap:6px; }}
  .component {{ display:grid; grid-template-columns:120px 1fr 90px; gap:8px; font-size:12px; padding:6px 0; border-top:1px solid var(--line); }}
  .health {{ text-align:right; color:var(--muted); }}
  .health.up, .health.serving {{ color:var(--accent); }}
  .health.down {{ color:var(--bad); }}
  .maintenance {{ margin-top:14px; border-top:1px solid var(--line); padding-top:10px; font-size:12px; }}
  .label {{ color:var(--warn); margin-bottom:6px; }}
  .window {{ display:grid; grid-template-columns:1fr 1fr; gap:4px 12px; color:var(--muted); }}
  .empty {{ color:var(--muted); }}
  a {{ color:var(--accent); }}
</style>
</head>
<body>
<header class="page">
  <h1><img src="/neosco-launcher/icon.png" alt="" style="width:28px;height:28px;border-radius:6px;vertical-align:middle;margin-right:8px">Neosco service status</h1>
  <div class="meta">Generated {generated}. Public summary only.</div>
</header>
<main>{cards}</main>
</body>
</html>"#,
        generated = escape_html(&status.generated_at),
        cards = cards,
    )
}
