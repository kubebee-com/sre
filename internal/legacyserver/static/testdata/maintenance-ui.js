'use strict';
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

class ClassList {
  constructor() {
    this.set = new Set();
  }
  add(...names) { names.forEach(n => this.set.add(n)); }
  remove(...names) { names.forEach(n => this.set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) { this.set.delete(name); return false; }
      this.set.add(name); return true;
    }
    if (force) { this.set.add(name); return true; }
    this.set.delete(name); return false;
  }
  contains(name) { return this.set.has(name); }
}

class Element {
  constructor(tag, text = '') {
    this.tag = tag;
    this.tagName = tag.toUpperCase();
    this.textContent = text;
    this.children = [];
    this.listeners = {};
    this._attrs = {};
    this.dataset = {};
    this.classList = new ClassList();
    this.attributes = new Proxy(this._attrs, {
      get: (target, prop) => (prop in target ? { name: String(prop), value: target[prop] } : undefined)
    });
    this.disabled = false;
    this.checked = false;
    this.hidden = false;
    this.value = '';
    this.href = '';
    this.className = '';
  }
  set innerHTML(_) {
    throw new Error('Untrusted Auto-Maintenance content reached innerHTML');
  }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = [...items]; }
  setAttribute(key, value) { this._attrs[key] = String(value); }
  getAttribute(key) { return key in this._attrs ? this._attrs[key] : null; }
  removeAttribute(key) { delete this._attrs[key]; }
  addEventListener(event, listener) { this.listeners[event] = listener; }
}

function walk(el) {
  return [el, ...(el.children || []).flatMap(walk)];
}

function buildMaintenanceDOM() {
  const byId = new Map();
  const reg = (id, tag = 'div') => {
    const el = new Element(tag);
    el.id = id;
    byId.set(id, el);
    return el;
  };

  for (const tab of ['approvals', 'anomalies', 'metrics', 'analyzers', 'hygiene', 'chat', 'playbooks', 'maintenance', 'settings']) {
    const sec = reg(`section-${tab}`, 'div');
    if (tab !== 'anomalies') sec.classList.add('hidden');
    const btn = reg(`tab-${tab}`, 'button');
    btn.dataset.tab = tab;
  }

  const navMaint = reg('nav-maintenance', 'button');
  navMaint.dataset.tab = 'maintenance';

  for (const id of [
    'maint-form', 'maint-readiness-pill', 'maint-gate-badges', 'nav-dot-maintenance',
    'maint-next-window', 'maint-next-tz', 'maint-reboot-count', 'maint-reboot-nodes',
    'maint-k3s-versions', 'maint-k3s-status', 'maint-k3s-meta', 'maint-k3s-concurrency-text',
    'maint-error-banner', 'maint-warning-banner', 'maint-open-pr-banner', 'maint-result-panel',
    'maint-save-bar', 'maint-dirty-text', 'maint-status-message'
  ]) reg(id, 'div');

  for (const id of [
    'maint-os-auto-install', 'maint-os-auto-reboot', 'maint-k3s-enabled',
    'maint-gate-vault', 'maint-gate-longhorn', 'maint-gate-cnpg', 'maint-gate-nodes', 'maint-gate-critical'
  ]) {
    const el = reg(id, 'input');
    el.type = 'checkbox';
  }
  for (const id of ['maint-os-start', 'maint-os-end', 'maint-k3s-start', 'maint-k3s-end']) {
    const el = reg(id, 'input');
    el.type = 'time';
  }
  const tz = reg('maint-os-tz', 'select');
  for (const v of ['America/Los_Angeles', 'UTC']) {
    const opt = new Element('option', v);
    opt.value = v;
    tz.append(opt);
  }
  const cooldown = reg('maint-os-cooldown', 'select');
  for (const v of ['0s', '15m', '30m', '45m', '1h']) {
    const opt = new Element('option', v);
    opt.value = v;
    cooldown.append(opt);
  }

  for (const groupId of ['maint-os-days', 'maint-k3s-days']) {
    const group = reg(groupId, 'div');
    for (const day of ['su', 'mo', 'tu', 'we', 'th', 'fr', 'sa']) {
      const btn = new Element('button', day);
      btn.setAttribute('data-day', day);
      btn.setAttribute('aria-pressed', 'false');
      group.append(btn);
    }
  }

  const channel = reg('maint-k3s-channel', 'div');
  for (const [val, label] of [['patch', 'Patch only (1.35.x)'], ['minor', 'Minor (Manual approval)']]) {
    const btn = new Element('button', label);
    btn.setAttribute('data-value', val);
    btn.setAttribute('aria-pressed', 'false');
    channel.append(btn);
  }

  const approval = reg('maint-k3s-approval', 'div');
  for (const [val, label] of [['pr', 'Open PR'], ['auto_merge_patch_cve', 'Auto-merge patch CVEs']]) {
    const btn = new Element('button', label);
    btn.setAttribute('data-value', val);
    btn.setAttribute('aria-pressed', 'false');
    approval.append(btn);
  }

  for (const [id, text] of [['maint-discard', 'Discard'], ['maint-preview', 'Preview Diff'], ['maint-apply', 'Create GitOps PR'], ['maint-reload', 'Reload status']]) {
    const btn = reg(id, 'button');
    btn.textContent = text;
  }

  reg('auth-panel', 'section').classList.add('hidden');
  reg('auth-message', 'p');
  reg('auth-panel-sso-link', 'a').classList.add('hidden');

  return byId;
}

async function runLiveServerE2E(baseURL, token) {
  const dom = buildMaintenanceDOM();
  const observed = [];
  const sessionMap = new Map([['sre-agent-api-token', token]]);

  // Load real /static/app.js from the live legacyserver over authenticated HTTP.
  const scriptRes = await fetch(baseURL + '/static/app.js', {
    headers: { Authorization: `Bearer ${token}` }
  });
  assert.equal(scriptRes.status, 200, 'GET /static/app.js must return 200 with Bearer auth');
  const appScript = await scriptRes.text();

  const ctx = {
    console, Date, URL, URLSearchParams, Headers, Element,
    sessionStorage: {
      getItem: k => (sessionMap.has(k) ? sessionMap.get(k) : null),
      setItem: (k, v) => sessionMap.set(k, String(v)),
      removeItem: k => sessionMap.delete(k)
    },
    window: { location: { pathname: '/', search: '', hash: '' }, addEventListener() {} },
    document: {
      readyState: 'loading',
      visibilityState: 'visible',
      addEventListener() {},
      getElementById: id => dom.get(id) || null,
      createElement: tag => new Element(tag),
      querySelectorAll: sel => {
        if (sel === '#left-nav [data-action="nav-section"]') return [dom.get('nav-maintenance')];
        return [];
      }
    },
    fetch: async (input, opts = {}) => {
      const targetURL = typeof input === 'string' && input.startsWith('/') ? baseURL + input : String(input);
      const res = await fetch(targetURL, opts);
      observed.push({ url: String(input), method: opts.method || 'GET', status: res.status });
      return res;
    }
  };

  vm.createContext(ctx);
  vm.runInContext(appScript, ctx);
  vm.runInContext(`loadStatus = async () => {};`, ctx);

  // 1. Switch to Auto-Maintenance tab -> live GET /api/v1/maintenance/status + GET /api/v1/maintenance/settings.
  ctx.switchTab('maintenance');
  await new Promise(resolve => setTimeout(resolve, 150));

  assert.equal(dom.get('maint-readiness-pill').textContent, 'Ready', 'live status readiness should be Ready');
  assert.equal(dom.get('nav-dot-maintenance').className, 'rail-dot dot-ready');
  assert.equal(dom.get('maint-reboot-count').textContent, '1 / 1');
  assert.match(dom.get('maint-reboot-nodes').textContent, /sjc-1-1/);
  assert.equal(dom.get('maint-k3s-versions').textContent, 'v1.35.6+k3s1 → v1.35.7+k3s1');
  assert.equal(dom.get('maint-k3s-status').textContent, 'Patch available');
  assert.equal(dom.get('maint-os-tz').value, 'America/Los_Angeles');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'false');

  // 2. Modify settings -> Preview Diff via live POST /api/v1/maintenance/settings?dry_run=true.
  const wedBtn = dom.get('maint-os-days').children.find(b => b.getAttribute('data-day') === 'we');
  wedBtn.listeners.click();
  dom.get('maint-os-cooldown').value = '45m';
  dom.get('maint-os-cooldown').listeners.change();
  dom.get('maint-k3s-approval').children.find(b => b.getAttribute('data-value') === 'auto_merge_patch_cve').listeners.click();

  await dom.get('maint-preview').listeners.click();
  const dryRunCall = observed.find(r => r.url === '/api/v1/maintenance/settings?dry_run=true' && r.method === 'POST');
  assert.ok(dryRunCall && dryRunCall.status === 200, 'live dry-run POST must return 200');
  assert.equal(dom.get('maint-result-panel').hidden, false);
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /lock_release_delay:\s*"45m"/.test(n.textContent)), 'real YAML diff must contain lock_release_delay: "45m"');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'true');

  // 3. Apply -> Create GitOps PR via live POST /api/v1/maintenance/settings (expects HTTP 201 Created).
  await dom.get('maint-apply').listeners.click();
  const applyCall = observed.find(r => r.url === '/api/v1/maintenance/settings' && r.method === 'POST');
  assert.ok(applyCall && applyCall.status === 201, 'live PR creation POST must return 201 Created');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'false');
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /GitOps Pull Request #12 created/.test(n.textContent)));
  const prLink = walk(dom.get('maint-result-panel')).find(n => n.tag === 'a');
  assert.equal(prLink.href, 'https://github.com/acme/myk3s/pull/12');
  assert.equal(dom.get('maint-open-pr-banner').hidden, false);

  // 4. Background 15s refresh must NOT hammer GitHub API or revert post-PR form values back to main.
  const reqCountBeforeBg = observed.length;
  ctx.refreshActiveTab({ background: true });
  await new Promise(resolve => setTimeout(resolve, 60));
  assert.equal(observed.length, reqCountBeforeBg, 'background refresh must not poll maintenance endpoints once loaded');
  assert.equal(dom.get('maint-os-cooldown').value, '45m', 'post-PR cooldown must not be reverted by background refresh');

  // 5. Invalid token -> real 401 triggers showAuthRequired() and fails closed on reload.
  sessionMap.set('sre-agent-api-token', 'invalid-expired-token');
  await ctx.loadMaintenance({ preserveDirty: false });
  assert.equal(dom.get('auth-panel').classList.contains('hidden'), false, '401 must surface auth panel');
  assert.equal(dom.get('maint-readiness-pill').textContent, 'Unavailable');
  assert.equal(dom.get('maint-apply').disabled, true);

  console.log('legacyserver live-server auto-maintenance E2E passed');
}

async function main() {
  const dom = buildMaintenanceDOM();
  const requests = [];

  let statusResponse = {
    ok: true,
    status: 200,
    body: {
      checked_at: '2027-01-02T18:00:00Z',
      readiness: {
        status: 'ready',
        ready_for_maintenance: true,
        summary: 'All enabled safety gates passed; cluster is ready for scheduled maintenance.',
        blocking_reasons: []
      },
      safety_gates: [
        { id: 'vault_unsealed', label: 'Vault Unsealed', enabled: true, status: 'pass', detail: '1/1 Vault pods ready and unsealed' },
        { id: 'longhorn_ready', label: 'Longhorn Storage Ready', enabled: true, status: 'pass', detail: '3/3 Longhorn pods ready' }
      ],
      blocking_alerts: [],
      kured: {
        daemonset_present: true,
        locked: false,
        nodes_pending_reboot: 0,
        nodes_rebooting: 0,
        nodes_stuck_draining: 0
      },
      nodes: [
        { name: 'node-1', ready: true, k3s_version: 'v1.35.6+k3s1', reboot_required: false },
        { name: 'node-2', ready: true, k3s_version: 'v1.35.6+k3s1', reboot_required: false },
        { name: 'node-3', ready: true, k3s_version: 'v1.35.6+k3s1', reboot_required: false }
      ],
      k3s: {
        configured_version: 'v1.35.6+k3s1',
        current_versions: ['v1.35.6+k3s1'],
        min_version: 'v1.35.6+k3s1',
        max_version: 'v1.35.6+k3s1',
        version_skew: false,
        latest_version: 'v1.35.7+k3s1',
        update_available: true,
        channel: 'patch'
      },
      next_window: {
        time_zone: 'America/Los_Angeles',
        os_reboot: {
          enabled: true,
          active_now: false,
          start_at: '2027-01-03T10:00:00Z',
          end_at: '2027-01-03T13:00:00Z',
          local_start: '2027-01-03 02:00 PST',
          local_end: '2027-01-03 05:00 PST',
          day: 'su'
        },
        k3s_upgrade: {
          enabled: true,
          active_now: false,
          start_at: '2027-01-03T11:00:00Z',
          end_at: '2027-01-03T13:00:00Z',
          local_start: '2027-01-03 03:00 PST',
          local_end: '2027-01-03 05:00 PST',
          day: 'su'
        }
      },
      sources: { kubernetes: 'ok', alertmanager: 'ok', k3s_releases: 'ok', gitops: 'ok' }
    }
  };

  let settingsResponse = {
    ok: true,
    status: 200,
    body: {
      settings: {
        os_updates: {
          unattended_upgrades_enabled: true,
          auto_reboot_enabled: true,
          reboot_days: ['su'],
          start_time: '02:00',
          end_time: '05:00',
          time_zone: 'Pacific/Auckland',
          lock_release_delay: '20m'
        },
        k3s_upgrade: {
          enabled: true,
          channel: 'patch',
          day: 'su',
          window: '03:00-05:00',
          concurrency: 1,
          approval_mode: 'pr'
        },
        safety_gates: {
          require_vault_unsealed: true,
          require_longhorn_ready: true,
          require_cnpg_healthy: true,
          require_nodes_ready: true,
          abort_on_critical_alerts: true
        }
      },
      defaults: {},
      schema: { version: 'v1', config_path: 'data/configs/cluster.yml', yaml_root_path: 'cluster.auto_maintenance' },
      source: {
        configured: true,
        base_branch: 'main',
        file_path: 'data/configs/cluster.yml',
        configured_k3s_version: 'v1.35.6+k3s1',
        open_pr: {
          number: 18,
          url: 'https://github.com/example/infra/pull/18',
          branch: 'sre-fix/auto-maintenance-settings',
          base_branch: 'main',
          state: 'open',
          updated: false
        }
      }
    }
  };

  let postHandler = async (url, body) => {
    if (url.includes('dry_run=true')) {
      return {
        ok: true,
        status: 200,
        body: {
          dry_run: true,
          changed: true,
          file_path: 'data/configs/cluster.yml',
          base_branch: 'main',
          branch: 'sre-fix/auto-maintenance-settings',
          settings: body.settings,
          summary: 'Update cluster.auto_maintenance in data/configs/cluster.yml',
          diff: '--- a/data/configs/cluster.yml\n+++ b/data/configs/cluster.yml\n+    lock_release_delay: 45m',
          pr: null
        }
      };
    }
    return {
      ok: true,
      status: 200,
      body: {
        dry_run: false,
        changed: true,
        file_path: 'data/configs/cluster.yml',
        base_branch: 'main',
        branch: 'sre-fix/auto-maintenance-settings',
        settings: body.settings,
        summary: 'Update cluster.auto_maintenance in data/configs/cluster.yml',
        diff: '...',
        pr: {
          number: 42,
          url: 'https://github.com/example/infra/pull/42',
          branch: 'sre-fix/auto-maintenance-settings',
          base_branch: 'main',
          state: 'open',
          draft: false,
          updated: false
        }
      }
    };
  };

  const sessionMap = new Map([['sre-agent-api-token', 'test-session-token']]);
  const ctx = {
    console, Date, URL, URLSearchParams, Headers, Element,
    sessionStorage: {
      getItem: k => (sessionMap.has(k) ? sessionMap.get(k) : null),
      setItem: (k, v) => sessionMap.set(k, String(v)),
      removeItem: k => sessionMap.delete(k)
    },
    window: { location: { pathname: '/', search: '', hash: '' }, addEventListener() {} },
    document: {
      readyState: 'loading',
      visibilityState: 'visible',
      addEventListener() {},
      getElementById: id => dom.get(id) || null,
      createElement: tag => new Element(tag),
      querySelectorAll: sel => {
        if (sel === '#left-nav [data-action="nav-section"]') return [dom.get('nav-maintenance')];
        return [];
      }
    },
    fetch: async (url, opts = {}) => {
      const headersObj = {};
      if (opts.headers && typeof opts.headers.forEach === 'function') {
        opts.headers.forEach((v, k) => { headersObj[k.toLowerCase()] = v; });
      }
      const parsedBody = opts.body ? JSON.parse(opts.body) : null;
      requests.push({
        url,
        method: opts.method || 'GET',
        credentials: opts.credentials,
        headers: headersObj,
        body: parsedBody
      });

      if (url === '/api/status') {
        return { ok: true, status: 200, json: async () => ({ active_issues_count: 0, pending_proposals_count: 0, completed_proposals_count: 0, openai_provider: 'rule' }) };
      }
      if (url === '/api/v1/maintenance/status') {
        return { ok: statusResponse.ok, status: statusResponse.status, json: async () => statusResponse.body };
      }
      if (url.startsWith('/api/v1/maintenance/settings') && (opts.method || 'GET') === 'GET') {
        return { ok: settingsResponse.ok, status: settingsResponse.status, json: async () => settingsResponse.body };
      }
      if (url.startsWith('/api/v1/maintenance/settings') && opts.method === 'POST') {
        const res = await postHandler(url, parsedBody);
        return { ok: res.ok, status: res.status, json: async () => res.body };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    }
  };

  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../app.js'), 'utf8'), ctx);
  vm.runInContext(`loadStatus = async () => {};`, ctx);

  // 1. Navigating to Auto-Maintenance tab triggers authenticated load via apiFetch
  ctx.switchTab('maintenance');
  // Flush microtasks for async loadMaintenance
  await new Promise(resolve => setTimeout(resolve, 20));

  assert.equal(dom.get('section-maintenance').classList.contains('hidden'), false, 'maintenance section visible');
  assert.equal(dom.get('tab-maintenance').getAttribute('aria-selected'), 'true');
  assert.equal(dom.get('nav-maintenance').getAttribute('aria-current'), 'page');
  assert.ok(requests.some(r => r.url === '/api/v1/maintenance/status' && r.headers.authorization === 'Bearer test-session-token' && r.credentials === 'same-origin'));
  assert.ok(requests.some(r => r.url === '/api/v1/maintenance/settings' && r.headers.authorization === 'Bearer test-session-token' && r.credentials === 'same-origin'));

  assert.equal(dom.get('maint-readiness-pill').textContent, 'Ready');
  assert.equal(dom.get('nav-dot-maintenance').className, 'rail-dot dot-ready');
  assert.match(dom.get('maint-next-window').textContent, /Sun 2027-01-03 02:00–05:00/);
  assert.match(dom.get('maint-next-tz').textContent, /OS reboot · America\/Los_Angeles/);
  assert.equal(dom.get('maint-reboot-count').textContent, '0 / 3');
  assert.equal(dom.get('maint-k3s-versions').textContent, 'v1.35.6+k3s1 → v1.35.7+k3s1');
  assert.equal(dom.get('maint-k3s-status').textContent, 'Patch available');
  assert.equal(dom.get('maint-os-tz').value, 'Pacific/Auckland', 'custom timezone preserved');
  assert.equal(dom.get('maint-os-cooldown').value, '20m', 'custom cooldown preserved');
  assert.equal(dom.get('maint-open-pr-banner').hidden, false);
  assert.equal(walk(dom.get('maint-open-pr-banner')).find(n => n.tag === 'a').href, 'https://github.com/example/infra/pull/18');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'false');
  assert.equal(dom.get('maint-apply').disabled, true);

  // 2. Interactive edits across OS days, cooldown, single-select K3s day, channel, approval, safety gate
  const wedBtn = dom.get('maint-os-days').children.find(b => b.getAttribute('data-day') === 'we');
  wedBtn.listeners.click();
  assert.equal(wedBtn.getAttribute('aria-pressed'), 'true');
  dom.get('maint-os-cooldown').value = '45m';
  dom.get('maint-os-cooldown').listeners.change();
  const k3sSat = dom.get('maint-k3s-days').children.find(b => b.getAttribute('data-day') === 'sa');
  const k3sSun = dom.get('maint-k3s-days').children.find(b => b.getAttribute('data-day') === 'su');
  k3sSat.listeners.click();
  assert.equal(k3sSat.getAttribute('aria-pressed'), 'true');
  assert.equal(k3sSun.getAttribute('aria-pressed'), 'false', 'K3s upgrade day must be single-select');
  dom.get('maint-k3s-channel').children.find(b => b.getAttribute('data-value') === 'minor').listeners.click();
  dom.get('maint-k3s-approval').children.find(b => b.getAttribute('data-value') === 'auto_merge_patch_cve').listeners.click();
  dom.get('maint-gate-cnpg').checked = false;
  dom.get('maint-gate-cnpg').listeners.change();

  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'true');
  assert.match(dom.get('maint-dirty-text').textContent, /6 settings modified/);

  // 3. Reload blocked status with untrusted XSS strings (must stay pure text nodes) + preserve unsaved edits
  const xssAlert = 'VaultNotReady<img src=x onerror=alert(1)>';
  statusResponse = {
    ok: true,
    status: 200,
    body: {
      checked_at: '2027-01-02T18:05:00Z',
      readiness: {
        status: 'blocked',
        ready_for_maintenance: false,
        summary: 'Maintenance blocked by 2 failing safety condition(s).',
        blocking_reasons: ['Vault sealed']
      },
      safety_gates: [
        { id: 'vault_unsealed', label: 'Vault Unsealed', enabled: true, status: 'fail', detail: 'VaultNotReady firing' },
        { id: 'longhorn_ready', label: 'Longhorn Storage Ready', enabled: true, status: 'fail', detail: '2/3 Longhorn pods ready' }
      ],
      blocking_alerts: [{ name: xssAlert, severity: 'critical', gate: 'vault_unsealed', summary: '<script>evil()</script>' }],
      kured: { daemonset_present: true, locked: true, nodes_pending_reboot: 2, nodes_rebooting: 0, nodes_stuck_draining: 1 },
      nodes: [
        { name: 'node-1', ready: true, k3s_version: 'v1.35.7+k3s1', reboot_required: true },
        { name: 'node-2', ready: true, k3s_version: 'v1.35.7+k3s1', reboot_required: true },
        { name: 'node-3', ready: true, k3s_version: 'v1.35.7+k3s1', reboot_required: false }
      ],
      k3s: { min_version: 'v1.35.7+k3s1', max_version: 'v1.35.7+k3s1', latest_version: 'v1.35.7+k3s1', update_available: false },
      next_window: { time_zone: 'America/Los_Angeles', os_reboot: { enabled: false }, k3s_upgrade: { enabled: false } }
    }
  };
  await dom.get('maint-reload').listeners.click();
  assert.equal(dom.get('maint-readiness-pill').textContent, 'Blocked');
  assert.equal(dom.get('nav-dot-maintenance').className, 'rail-dot dot-blocked');
  const badgeTexts = dom.get('maint-gate-badges').children.map(c => c.textContent);
  assert.ok(badgeTexts.includes(xssAlert));
  assert.ok(badgeTexts.includes('Longhorn Storage Ready'));
  assert.equal(dom.get('maint-reboot-count').textContent, '2 / 3');
  assert.match(dom.get('maint-reboot-nodes').textContent, /node-1, node-2/);
  assert.match(dom.get('maint-reboot-nodes').textContent, /1 stuck draining/);
  assert.equal(dom.get('maint-next-window').textContent, 'Not scheduled');
  assert.equal(dom.get('maint-k3s-status').textContent, 'Up to date');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'true', 'unsaved edits preserved on reload');

  // 4. Degraded status renders Degraded pill + warning badge
  statusResponse = {
    ok: true,
    status: 200,
    body: {
      readiness: { status: 'degraded', ready_for_maintenance: false, summary: 'Telemetry missing', blocking_reasons: [] },
      safety_gates: [{ id: 'vault_unsealed', label: 'Vault Unsealed', enabled: true, status: 'unknown', detail: 'Unavailable' }],
      blocking_alerts: [],
      kured: { nodes_pending_reboot: 0 },
      nodes: [],
      k3s: {}
    }
  };
  await dom.get('maint-reload').listeners.click();
  assert.equal(dom.get('maint-readiness-pill').textContent, 'Degraded');
  assert.equal(dom.get('maint-gate-badges').children[0].className, 'gate-badge gate-badge-warn');

  // 5. Dry-run preview (?dry_run=true) emits strict Track 3 UpdateSettingsRequest with Content-Type: application/json
  await dom.get('maint-preview').listeners.click();
  const dryRunReq = requests[requests.length - 1];
  assert.equal(dryRunReq.method, 'POST');
  assert.equal(dryRunReq.url, '/api/v1/maintenance/settings?dry_run=true');
  assert.equal(dryRunReq.headers['content-type'], 'application/json');
  assert.equal(dryRunReq.headers.authorization, 'Bearer test-session-token');
  assert.deepEqual(Object.keys(dryRunReq.body).sort(), ['dry_run', 'settings']);
  assert.equal(dryRunReq.body.dry_run, true);
  assert.deepEqual(Object.keys(dryRunReq.body.settings).sort(), ['k3s_upgrade', 'os_updates', 'safety_gates']);
  assert.deepEqual(Object.keys(dryRunReq.body.settings.os_updates).sort(), [
    'auto_reboot_enabled', 'end_time', 'lock_release_delay', 'reboot_days', 'start_time', 'time_zone', 'unattended_upgrades_enabled'
  ]);
  assert.deepEqual(Object.keys(dryRunReq.body.settings.k3s_upgrade).sort(), [
    'approval_mode', 'channel', 'concurrency', 'day', 'enabled', 'window'
  ]);
  assert.deepEqual(Object.keys(dryRunReq.body.settings.safety_gates).sort(), [
    'abort_on_critical_alerts', 'require_cnpg_healthy', 'require_longhorn_ready', 'require_nodes_ready', 'require_vault_unsealed'
  ]);
  assert.deepEqual(dryRunReq.body.settings.os_updates.reboot_days, ['su', 'we']);
  assert.equal(dryRunReq.body.settings.os_updates.lock_release_delay, '45m');
  assert.equal(dryRunReq.body.settings.k3s_upgrade.day, 'sa');
  assert.equal(dryRunReq.body.settings.k3s_upgrade.window, '03:00-05:00');
  assert.equal(dryRunReq.body.settings.k3s_upgrade.approval_mode, 'auto_merge_patch_cve');
  assert.equal(dryRunReq.body.settings.safety_gates.require_cnpg_healthy, false);
  assert.equal(dom.get('maint-result-panel').hidden, false);
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /lock_release_delay: 45m/.test(n.textContent)));
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'true');

  // 6. Client validation blocks < 30m window, accepts overnight window
  dom.get('maint-os-start').value = '23:00';
  dom.get('maint-os-start').listeners.change();
  dom.get('maint-os-end').value = '23:15';
  dom.get('maint-os-end').listeners.change();
  const reqCountBeforeInvalid = requests.length;
  await dom.get('maint-apply').listeners.click();
  assert.equal(requests.length, reqCountBeforeInvalid, 'validation blocks < 30m window');
  assert.ok(walk(dom.get('maint-error-banner')).some(n => /at least 30 minutes/.test(n.textContent)));

  // 6b. Client validation rejects sub-second cooldown durations to match Track 3 whole-second rule
  dom.get('maint-os-end').value = '02:00';
  dom.get('maint-os-end').listeners.change();
  const subSecOpt = new Element('option', '500ms');
  subSecOpt.value = '500ms';
  dom.get('maint-os-cooldown').append(subSecOpt);
  dom.get('maint-os-cooldown').value = '500ms';
  dom.get('maint-os-cooldown').listeners.change();
  const reqCountBeforeSubSec = requests.length;
  await dom.get('maint-apply').listeners.click();
  assert.equal(requests.length, reqCountBeforeSubSec, 'validation blocks sub-second cooldown');
  assert.ok(walk(dom.get('maint-error-banner')).some(n => /whole-second/.test(n.textContent)));

  dom.get('maint-os-cooldown').value = '45m';
  dom.get('maint-os-cooldown').listeners.change();
  await dom.get('maint-apply').listeners.click();
  const prReq = requests[requests.length - 1];
  assert.equal(prReq.method, 'POST');
  assert.equal(prReq.url, '/api/v1/maintenance/settings');
  assert.equal(prReq.body.dry_run, false);
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'false');
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /GitOps Pull Request #42 created/.test(n.textContent)));
  const prLink = walk(dom.get('maint-result-panel')).find(n => n.tag === 'a');
  assert.equal(prLink.href, 'https://github.com/example/infra/pull/42');
  assert.equal(prLink.getAttribute('rel'), 'noopener noreferrer');

  // 6c. Background refreshActiveTab({ background: true }) does not poll or revert post-PR settings
  const reqCountBeforeBackground = requests.length;
  ctx.refreshActiveTab({ background: true });
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(requests.length, reqCountBeforeBackground, 'background refresh must skip maintenance reload when loaded');
  assert.equal(dom.get('maint-os-cooldown').value, '45m', 'post-PR settings preserved across background ticks');

  // 7. Reject javascript: PR URLs and handle changed:false no-op
  dom.get('maint-os-cooldown').value = '1h';
  dom.get('maint-os-cooldown').listeners.change();
  postHandler = async (_u, body) => ({
    ok: true,
    status: 200,
    body: { changed: true, settings: body.settings, pr: { number: 42, url: 'javascript:alert(1)', updated: true } }
  });
  await dom.get('maint-apply').listeners.click();
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /GitOps Pull Request #42 updated/.test(n.textContent)));
  assert.equal(walk(dom.get('maint-result-panel')).find(n => n.tag === 'a'), undefined, 'javascript: URL blocked');

  dom.get('maint-os-cooldown').value = '30m';
  dom.get('maint-os-cooldown').listeners.change();
  postHandler = async (_u, body) => ({
    ok: true,
    status: 200,
    body: { changed: false, settings: body.settings, summary: 'No changes needed', pr: null }
  });
  await dom.get('maint-apply').listeners.click();
  assert.ok(walk(dom.get('maint-result-panel')).some(n => /No manifest changes needed/.test(n.textContent)));

  // 8. Track 3 HTTP 400 validation_errors surfaced cleanly while preserving dirty state
  dom.get('maint-os-cooldown').value = '15m';
  dom.get('maint-os-cooldown').listeners.change();
  postHandler = async () => ({
    ok: false,
    status: 400,
    body: {
      error: 'auto-maintenance settings validation failed',
      validation_errors: [{ field: 'os_updates.lock_release_delay', message: 'must be between 0s and 4h0m0s' }]
    }
  });
  await dom.get('maint-apply').listeners.click();
  assert.equal(dom.get('maint-error-banner').hidden, false);
  assert.ok(walk(dom.get('maint-error-banner')).some(n => /os_updates\.lock_release_delay: must be between 0s and 4h0m0s/.test(n.textContent)));
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'true');

  // 9. Discard reverts edits
  dom.get('maint-discard').listeners.click();
  assert.equal(dom.get('maint-os-cooldown').value, '30m');
  assert.equal(dom.get('maint-save-bar').getAttribute('data-dirty'), 'false');

  // 10. Disabling all 5 safety gates displays warning banner
  for (const id of ['maint-gate-vault', 'maint-gate-longhorn', 'maint-gate-cnpg', 'maint-gate-nodes', 'maint-gate-critical']) {
    dom.get(id).checked = false;
    dom.get(id).listeners.change();
  }
  assert.equal(dom.get('maint-warning-banner').hidden, false);

  // 11. resetMaintenanceState fails closed
  ctx.resetMaintenanceState('Signed out.');
  assert.equal(dom.get('maint-open-pr-banner').hidden, true);
  assert.equal(dom.get('maint-result-panel').hidden, true);
  assert.equal(dom.get('maint-os-auto-install').disabled, true);
  assert.equal(dom.get('maint-apply').disabled, true);

  // 12. Fail closed when maintenance endpoints return 503
  statusResponse = { ok: false, status: 503, body: { error: 'maintenance service unavailable' } };
  settingsResponse = { ok: false, status: 503, body: { error: 'maintenance settings unavailable' } };
  await ctx.loadMaintenance({ preserveDirty: false });
  assert.equal(dom.get('maint-readiness-pill').textContent, 'Unavailable');
  assert.equal(dom.get('maint-os-auto-install').disabled, true);
  assert.equal(dom.get('maint-apply').disabled, true);

  console.log('legacyserver auto-maintenance UI contracts passed');
}

if (process.env.MAINT_LIVE_BASE_URL) {
  runLiveServerE2E(process.env.MAINT_LIVE_BASE_URL, process.env.MAINT_LIVE_TOKEN || '').catch(err => {
    console.error(err);
    process.exitCode = 1;
  });
} else {
  main().catch(err => {
    console.error(err);
    process.exitCode = 1;
  });
}
