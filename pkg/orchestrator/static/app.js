'use strict';
let scopes = [], selectedScope = null, incidentID = '', csrf = '', actorID = '', generation = 0;
let activeView = 'incidents';
const VIEWS = ['incidents', 'approvals', 'maintenance', 'health'];
const THEME_MODES = ['system', 'light', 'dark'];
const THEME_LABELS = { system: 'System', light: 'Light', dark: 'Dark' };
let themeMode = 'system';

const $ = id => document.getElementById(id);
function node(tag, text, className) {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (className) n.className = className;
  return n;
}
function scopeQuery(scope) { return new URLSearchParams(scope).toString(); }

function readAttr(el, name) {
  if (!el) return '';
  if (typeof el.getAttribute === 'function') return el.getAttribute(name) || '';
  const v = el.attributes ? el.attributes[name] : '';
  return typeof v === 'string' ? v : (v && typeof v.value === 'string' ? v.value : '');
}

function removeAttr(el, name) {
  if (!el) return;
  if (typeof el.removeAttribute === 'function') el.removeAttribute(name);
  else if (el.attributes) delete el.attributes[name];
}

function toggleClass(el, name, enabled) {
  if (!el || !el.classList) return;
  if (enabled) el.classList.add(name);
  else el.classList.remove(name);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: { 'Content-Type': 'application/json', 'X-SRE-CSRF': csrf, ...(options.headers || {}) }
  });
  let data = null;
  try { data = await response.json(); } catch (_) { data = null; }
  if (!response.ok) {
    const err = new Error((data && (data.error || data.message)) || 'Request unavailable');
    err.status = response.status;
    err.data = data;
    throw err;
  }
  return data;
}

function status(message, failed = false) {
  const el = $('status');
  if (!el) return;
  el.textContent = message;
  el.className = failed ? 'toolbar-status error' : 'toolbar-status';
}

function setNavBadge(id, count) {
  const el = $(id);
  if (!el) return;
  const n = Number(count) || 0;
  el.textContent = String(n);
  el.hidden = n <= 0;
}

function setNavDrawerOpen(open) {
  const rail = $('side-rail'), toggle = $('nav-toggle'), backdrop = $('rail-backdrop');
  toggleClass(rail, 'is-open', Boolean(open));
  if (toggle) toggle.setAttribute('aria-expanded', String(Boolean(open)));
  if (backdrop) backdrop.hidden = !open;
}

function setActiveView(view, options = {}) {
  const next = VIEWS.includes(view) ? view : 'incidents';
  activeView = next;
  for (const name of VIEWS) {
    const panel = $('view-' + name);
    const navBtn = $('nav-' + name);
    const isCurrent = name === next;
    if (panel) panel.hidden = !isCurrent;
    if (navBtn) {
      if (isCurrent) navBtn.setAttribute('aria-current', 'page');
      else removeAttr(navBtn, 'aria-current');
    }
  }
  setNavDrawerOpen(false);
  if (options.syncHash !== false && typeof window !== 'undefined' && window.history && typeof window.history.replaceState === 'function' && window.location) {
    const url = window.location.pathname + window.location.search + '#' + next;
    try { window.history.replaceState(null, '', url); } catch (_) {}
  }
  if (next === 'maintenance' && typeof refreshMaintenance === 'function') {
    refreshMaintenance({ preserveDirty: true });
  }
}

function applyTheme(mode) {
  themeMode = THEME_MODES.includes(mode) ? mode : 'system';
  if (typeof document !== 'undefined' && document.documentElement) {
    if (themeMode === 'system') removeAttr(document.documentElement, 'data-theme');
    else document.documentElement.setAttribute('data-theme', themeMode);
  }
  const label = $('theme-label'), btn = $('theme-toggle');
  const text = THEME_LABELS[themeMode];
  if (label) label.textContent = text;
  if (btn) btn.setAttribute('aria-label', 'Theme: ' + text);
  if (typeof localStorage !== 'undefined') {
    try {
      if (themeMode === 'system') localStorage.removeItem('kubebee-theme');
      else localStorage.setItem('kubebee-theme', themeMode);
    } catch (_) {}
  }
}

function initShell() {
  if (typeof localStorage !== 'undefined') {
    try {
      const stored = localStorage.getItem('kubebee-theme');
      if (stored && THEME_MODES.includes(stored)) applyTheme(stored);
    } catch (_) {}
  }
  const themeBtn = $('theme-toggle');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const idx = THEME_MODES.indexOf(themeMode);
      applyTheme(THEME_MODES[(idx + 1) % THEME_MODES.length]);
    });
  }
  const toggleBtn = $('nav-toggle');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      setNavDrawerOpen(readAttr(toggleBtn, 'aria-expanded') !== 'true');
    });
  }
  const backdrop = $('rail-backdrop');
  if (backdrop) backdrop.addEventListener('click', () => setNavDrawerOpen(false));

  const navEntries = VIEWS.map(v => [v, $('nav-' + v)]).filter(([, el]) => Boolean(el));
  navEntries.forEach(([viewName, btn], idx) => {
    btn.addEventListener('click', () => setActiveView(viewName));
    btn.addEventListener('keydown', event => {
      if (!event) return;
      let targetIdx = -1;
      if (event.key === 'ArrowDown') targetIdx = (idx + 1) % navEntries.length;
      else if (event.key === 'ArrowUp') targetIdx = (idx - 1 + navEntries.length) % navEntries.length;
      else if (event.key === 'Home') targetIdx = 0;
      else if (event.key === 'End') targetIdx = navEntries.length - 1;
      if (targetIdx >= 0) {
        if (typeof event.preventDefault === 'function') event.preventDefault();
        const targetBtn = navEntries[targetIdx][1];
        if (typeof targetBtn.focus === 'function') targetBtn.focus();
      }
    });
  });

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('keydown', event => {
      if (event && event.key === 'Escape') {
        const toggle = $('nav-toggle');
        if (readAttr(toggle, 'aria-expanded') === 'true') {
          setNavDrawerOpen(false);
          if (typeof toggle.focus === 'function') toggle.focus();
        }
      }
    });
    window.addEventListener('hashchange', () => {
      const hashView = window.location && window.location.hash ? window.location.hash.replace(/^#/, '') : '';
      if (VIEWS.includes(hashView) && hashView !== activeView) setActiveView(hashView, { syncHash: false });
    });
  }

  let initialView = 'incidents';
  if (typeof window !== 'undefined' && window.location) {
    const params = new URLSearchParams(window.location.search || '');
    const paramView = params.get('view');
    const hashView = (window.location.hash || '').replace(/^#/, '');
    if (params.get('incident_id')) initialView = 'incidents';
    else if (VIEWS.includes(paramView)) initialView = paramView;
    else if (VIEWS.includes(hashView)) initialView = hashView;
  }
  setActiveView(initialView, { syncHash: false });
}

function clearIncident() {
  incidentID = '';
  $('evidence').replaceChildren();
  $('claims').replaceChildren();
  $('incident-heading').replaceChildren(node('h2', 'Select an incident'));
  $('diagnose').hidden = true;
  if ($('workflows')) $('workflows').replaceChildren();
}

async function connect() {
  try {
    const session = await api('/api/session');
    csrf = session.csrf || '';
    actorID = session.principal.id;
    const loginLink = $('auth-login-link'), userBadge = $('auth-user'), logoutBtn = $('auth-logout');
    if (loginLink) loginLink.hidden = true;
    if (userBadge) {
      userBadge.textContent = session.principal.email || session.principal.preferred_username || session.principal.name || session.principal.id;
      userBadge.hidden = false;
    }
    if (logoutBtn) logoutBtn.hidden = false;
    scopes = await api('/api/scopes');
    const setupScopes = await api('/api/setup-scopes');
    for (const scope of setupScopes) {
      if (!scopes.some(s => scopeQuery(s) === scopeQuery(scope))) scopes.push(scope);
    }
    $('scope').replaceChildren(node('option', 'Select an application'));
    scopes.forEach((scope, index) => {
      const option = node('option', `${scope.organization_id} / ${scope.cluster_id} / ${scope.application_id}`);
      option.value = String(index);
      $('scope').append(option);
    });
    $('scope').selectedIndex = 0;
    status(scopes.length ? 'Select your application scope.' : 'No application access is assigned to this identity.');
    if (typeof window !== 'undefined' && window.location) {
      const deepLink = new URLSearchParams(window.location.search);
      const index = scopes.findIndex(s => ['organization_id', 'cluster_id', 'application_id'].every(k => s[k] === deepLink.get(k)));
      if (index >= 0) {
        $('scope').selectedIndex = index + 1;
        selectedScope = scopes[index];
        await refresh();
        const linked = deepLink.get('incident_id');
        if (linked) {
          setActiveView('incidents');
          await loadIncident(linked, { ...selectedScope });
        }
      }
    }
    if (activeView === 'maintenance' && typeof refreshMaintenance === 'function') {
      refreshMaintenance({ preserveDirty: true });
    }
  } catch (error) {
    const loginLink = $('auth-login-link'), userBadge = $('auth-user'), logoutBtn = $('auth-logout');
    if (loginLink) loginLink.hidden = false;
    if (userBadge) userBadge.hidden = true;
    if (logoutBtn) logoutBtn.hidden = true;
    if (typeof resetMaintenanceState === 'function') {
      resetMaintenanceState('Sign in to review cluster maintenance status and settings.');
    }
    status('Sign in to review investigations and manage cluster maintenance.', true);
  }
}

async function refresh() {
  const current = ++generation;
  clearIncident();
  $('incidents').replaceChildren();
  setNavBadge('nav-badge-incidents', 0);
  if (typeof clearScopePanels === 'function') clearScopePanels();
  const approvalsHint = $('approvals-empty-hint');
  if (approvalsHint) approvalsHint.hidden = Boolean(selectedScope);
  if (!selectedScope) {
    if (activeView === 'maintenance' && typeof refreshMaintenance === 'function') {
      refreshMaintenance({ preserveDirty: true });
    }
    return;
  }
  if (typeof refreshSetup === 'function') refreshSetup({ ...selectedScope }, current);
  if (typeof refreshLearning === 'function') refreshLearning({ ...selectedScope }, current);
  if (typeof refreshInbox === 'function') refreshInbox({ ...selectedScope });
  if (typeof refreshOperations === 'function') refreshOperations({ ...selectedScope });
  if (activeView === 'maintenance' && typeof refreshMaintenance === 'function') {
    refreshMaintenance({ preserveDirty: true });
  }
  const scope = { ...selectedScope };
  status('Refreshing application incidents…');
  try {
    const incidents = await allPages('/api/incidents?', scope);
    if (current !== generation) return;
    setNavBadge('nav-badge-incidents', incidents.length);
    incidents.forEach(incident => {
      const button = node('button', `${incident.id} · ${incident.state}`);
      button.type = 'button';
      button.addEventListener('click', () => loadIncident(incident.id, scope));
      $('incidents').append(button);
    });
    if (!incidents.length) $('incidents').append(node('p', 'No incidents in this response. Check collector coverage before inferring health.'));
    status('Incident list refreshed.');
  } catch (error) {
    if (current === generation) status(error.message + ' Previous selections were cleared.', true);
  }
}

async function loadIncident(id, scope) {
  const current = ++generation;
  clearIncident();
  incidentID = id;
  $('incident-heading').replaceChildren(node('h2', id));
  status('Loading evidence and conclusions…');
  try {
    const items = await allPages(`/api/incidents/${encodeURIComponent(id)}/items?`, scope);
    if (current !== generation) return;
    if (typeof refreshWorkflows === 'function') refreshWorkflows(scope, id, current, items);
    const caps = await api('/api/capabilities?' + scopeQuery(scope));
    if (current !== generation) return;
    if (typeof refreshJobs === 'function') refreshJobs(scope, id, current, caps);
    for (const view of items) {
      (view.item.kind === 'EVIDENCE' ? $('evidence') : $('claims')).append(itemCard(view, scope, id, current, caps));
    }
    if (!items.some(v => v.item.kind === 'EVIDENCE')) $('evidence').append(node('p', 'No observed evidence in this response.'));
    if (!items.some(v => v.item.kind === 'CLAIM')) $('claims').append(node('p', 'No diagnostic conclusions yet.'));
    status('Evidence and conclusions refreshed.');
    try {
      const profiles = await api('/api/profiles?' + scopeQuery(scope));
      if (current !== generation) return;
      $('profile').replaceChildren(...profiles.map(pid => {
        const o = node('option', pid);
        o.value = pid;
        return o;
      }));
      $('diagnose').hidden = profiles.length === 0;
    } catch (_) {
      if (current === generation) $('diagnose').hidden = true;
    }
  } catch (error) {
    if (current === generation) {
      clearIncident();
      status(error.message + ' Refresh before acting.', true);
    }
  }
}

function itemCard(view, scope, id, current, caps = null) {
  const item = view.item, card = node('section', undefined, 'card'), body = item.body || {}, canFeedback = caps === null || caps.includes('feedback');
  const title = item.kind === 'EVIDENCE' ? body.code || 'Observation' : body.assessment?.status || 'Conclusion';
  card.append(
    node('h3', title),
    node('p', `${item.id} · version ${item.version}`, 'meta tabular'),
    node('p', `Observed ${new Date(item.observed_at).toLocaleString()} · valid until ${new Date(item.valid_until).toLocaleString()}`, 'meta tabular')
  );
  if (!view.eligible) card.append(node('p', 'Not eligible for reuse. Check disputes, dependencies, and freshness.', 'notice'));
  if (item.kind === 'CLAIM') card.append(node('p', body.assessment?.reason_code || 'Independent review required.', 'notice'));
  const details = node('details');
  details.append(node('summary', 'Evidence and diagnostic details'), node('pre', JSON.stringify(body, null, 2)));
  card.append(details);
  const controls = node('div', undefined, 'review'), reason = node('select');
  reason.setAttribute('aria-label', 'Optional feedback reason');
  for (const code of ['', 'FACTUAL_ERROR', 'NOT_APPLICABLE', 'STALE', 'MISSING_EVIDENCE', 'CONTRADICTED', 'CONFIRMED', 'UNRESOLVED']) {
    const option = node('option', code || 'Optional reason');
    option.value = code;
    reason.append(option);
  }
  const message = node('p', 'No assessment selected.', 'saved');
  message.setAttribute('role', 'status');
  message.setAttribute('aria-live', 'polite');
  let supersedes = (view.feedback || []).find(e => e.actor_id === actorID)?.id || '', pending = null;
  const buttons = [];
  for (const [assessment, label] of [['TRUE', 'True'], ['FALSE', 'False'], ['CANNOT_VERIFY', 'Cannot verify']]) {
    const button = node('button', label);
    button.type = 'button';
    button.disabled = !canFeedback;
    button.setAttribute('aria-pressed', 'false');
    buttons.push(button);
    button.addEventListener('click', async () => {
      if (current !== generation) return;
      const signature = assessment + '|' + reason.value;
      if (!pending || pending.signature !== signature) pending = { signature, key: crypto.randomUUID() };
      buttons.forEach(b => b.disabled = true);
      reason.disabled = true;
      message.textContent = 'Saving your assessment…';
      try {
        const event = await api(`/api/incidents/${encodeURIComponent(id)}/feedback?` + scopeQuery(scope), {
          method: 'POST',
          body: JSON.stringify({
            incident_id: id,
            item: { id: item.id, version: item.version },
            item_hash: item.hash,
            assessment,
            reason_code: reason.value,
            idempotency_key: pending.key,
            supersedes
          })
        });
        if (current !== generation) return;
        supersedes = event.id;
        pending = null;
        buttons.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
        message.textContent = assessment === 'FALSE'
          ? 'Saved. This item and dependent conclusions are quarantined.'
          : 'Saved as attributed feedback; independent review determines diagnostic correctness.';
        history.prepend(node('p', `${label} · ${event.actor_id} · ${new Date(event.at).toLocaleString()}`, 'tabular'));
        if (assessment === 'FALSE') {
          await loadIncident(id, scope);
          if (typeof refreshOperations === 'function') refreshOperations(scope);
          if (typeof refreshLearning === 'function') refreshLearning(scope, generation);
        }
      } catch (error) {
        if (current === generation) {
          message.textContent = error.message;
          message.className = 'error';
        }
      } finally {
        if (current === generation) {
          buttons.forEach(b => b.disabled = !canFeedback);
          reason.disabled = !canFeedback;
        }
      }
    });
    controls.append(button);
  }
  reason.disabled = !canFeedback;
  const own = (view.feedback || []).find(e => e.actor_id === actorID);
  if (own) {
    const index = ['TRUE', 'FALSE', 'CANNOT_VERIFY'].indexOf(own.assessment);
    if (index >= 0) buttons[index].setAttribute('aria-pressed', 'true');
    message.textContent = 'Your saved assessment: ' + own.assessment;
  }
  controls.append(reason);
  card.append(node('small', 'Assess this exact item. True does not automatically promote it to trusted knowledge.'), controls, message);
  const history = node('details');
  history.append(node('summary', 'Engineer feedback history'));
  for (const event of view.feedback || []) {
    history.append(node('p', `${event.assessment} · ${event.actor_id} · ${new Date(event.at).toLocaleString()}${event.reason_code ? ' · ' + event.reason_code : ''}`, 'tabular'));
  }
  card.append(history);
  if (typeof addStewardReview === 'function') addStewardReview(card, view, scope, id, current, caps || []);
  return card;
}

$('scope').addEventListener('change', () => {
  selectedScope = $('scope').selectedIndex > 0 ? scopes[Number($('scope').value)] : null;
  refresh();
});
$('refresh').addEventListener('click', () => refresh());
$('investigate').addEventListener('click', async () => {
  if (!selectedScope || !incidentID) return;
  const current = generation, scope = { ...selectedScope }, id = incidentID;
  $('investigate').disabled = true;
  status('Investigating current eligible evidence…');
  try {
    await api(`/api/incidents/${encodeURIComponent(id)}/investigate?` + scopeQuery(scope), {
      method: 'POST',
      body: JSON.stringify({ profile_id: $('profile').value })
    });
    if (current === generation) await loadIncident(id, scope);
  } catch (error) {
    if (current === generation) status(error.message, true);
  } finally {
    $('investigate').disabled = false;
  }
});

if ($('auth-logout')) {
  $('auth-logout').addEventListener('click', async () => {
    try { await api('/api/logout', { method: 'POST', body: '{}' }); } catch (_) {}
    csrf = '';
    actorID = '';
    scopes = [];
    selectedScope = null;
    clearIncident();
    $('scope').replaceChildren(node('option', 'Sign in to select an application'));
    $('incidents').replaceChildren();
    setNavBadge('nav-badge-incidents', 0);
    setNavBadge('nav-badge-approvals', 0);
    if (typeof clearScopePanels === 'function') clearScopePanels();
    if (typeof resetMaintenanceState === 'function') {
      resetMaintenanceState('Signed out. Sign in to view cluster maintenance status and settings.');
    }
    if ($('approvals-empty-hint')) $('approvals-empty-hint').hidden = false;
    if ($('auth-login-link')) $('auth-login-link').hidden = false;
    if ($('auth-user')) $('auth-user').hidden = true;
    if ($('auth-logout')) $('auth-logout').hidden = true;
    status('Signed out. Sign in to review investigations and manage cluster maintenance.');
  });
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('pageshow', event => { if (event.persisted) connect(); });
}

initShell();
connect();
