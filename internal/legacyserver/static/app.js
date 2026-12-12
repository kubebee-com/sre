// Kubebee SRE Agent Frontend Application

let currentTab = 'anomalies';
let activeIssues = [];
let cleanablePods = [];
let activeProposalID = '';
let activeProposalDetail = null;
let lastModalTrigger = null;
let agentSolverState = { enabled: false, defaultHarness: 'codex', harnesses: ['codex', 'agy'], runtimeClass: 'gvisor', mode: 'k8s-job' };
const API_TOKEN_STORAGE_KEY = 'sre-agent-api-token';
const THEME_STORAGE_KEY = 'sre-dashboard-theme';
const THEME_VALUES = ['system', 'light', 'dark'];

function parseDeepLinkProposalID() {
  if (typeof window === 'undefined' || !window.location) return '';
  const pathname = String(window.location.pathname || '');
  const pathMatch = pathname.match(/^\/proposals\/([^/]+)$/);
  if (pathMatch && pathMatch[1]) {
    try { return decodeURIComponent(pathMatch[1]); } catch (err) { return pathMatch[1]; }
  }
  const hash = String(window.location.hash || '');
  const queryHashMatch = hash.match(/^#proposal=([^&]+)$/);
  if (queryHashMatch && queryHashMatch[1]) {
    try { return decodeURIComponent(queryHashMatch[1]); } catch (err) { return queryHashMatch[1]; }
  }
  const dashHashMatch = hash.match(/^#proposal-([^&]+)$/);
  if (dashHashMatch && dashHashMatch[1]) {
    try { return decodeURIComponent(dashHashMatch[1]); } catch (err) { return dashHashMatch[1]; }
  }
  return '';
}

function syncProposalRoute(id) {
  if (typeof window === 'undefined' || !window.history || typeof window.history.replaceState !== 'function') return;
  const targetPath = id ? `/proposals/${encodeURIComponent(id)}` : '/';
  if (window.location && window.location.pathname !== targetPath) {
    try {
      window.history.replaceState(null, '', targetPath);
    } catch (err) {}
  }
}

function initializeDashboard() {
  initializeTheme();
  const authForm = document.getElementById('auth-form');
  if (authForm) authForm.addEventListener('submit', event => {
    event.preventDefault();
    login();
  });
  document.addEventListener('click', handleDashboardClick);
  document.addEventListener('change', handleDashboardChange);
  document.addEventListener('input', handleDashboardInput);
  document.addEventListener('keydown', handleDashboardKeydown);
  document.addEventListener('submit', handlePlaybookSubmit);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('hashchange', () => {
      const targetID = parseDeepLinkProposalID();
      if (targetID) {
        switchTab('approvals');
        openProposalDetail(targetID, { syncURL: false });
      }
    });
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        refreshActiveTab();
      }
    });
  }

  const deepLinkID = parseDeepLinkProposalID();
  if (deepLinkID) {
    switchTab('approvals');
    openProposalDetail(deepLinkID, { syncURL: false });
  } else {
    switchTab('anomalies');
  }
  loadStatus();
  loadProposals();
  loadIssues();
  loadAnalyzers();
  loadCleanablePods();
  loadConfig();
  loadDashboardMetrics();
  setInterval(refreshActiveTab, 15000);
}

function handleDashboardClick(event) {
  if (event.target instanceof Element && event.target.id === 'modal-backdrop') {
    closeModal();
    return;
  }
  const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
  if (!target) return;

  switch (target.dataset.action) {
    case 'nav-section':
      switchTab(target.dataset.tab || 'anomalies');
      closeMobileNav();
      break;
    case 'toggle-mobile-nav':
      toggleMobileNav();
      break;
    case 'trigger-scan':
      triggerScan();
      break;
    case 'logout':
      logout();
      break;
    case 'close-modal':
      closeModal();
      break;
    case 'playbook-tab':
      switchTab('playbooks');
      closeMobileNav();
      break;
    case 'playbook-refresh':
      loadPlaybooks();
      break;
    case 'playbook-transition':
      transitionPlaybook(target);
      break;
    case 'approve-proposal':
      approveProposal(target.dataset.proposalId);
      break;
    case 'reject-proposal':
      rejectProposal(target.dataset.proposalId);
      break;
    case 'inspect-proposal':
      openProposalDetail(target.dataset.proposalId);
      break;
    case 'close-proposal-detail':
      closeProposalDetail();
      break;
    case 'suggest-proposal':
      openProposalDetail(target.dataset.proposalId, { focusSuggest: true });
      break;
    case 'submit-suggest-proposal':
      submitSuggestProposal(target.dataset.proposalId);
      break;
    case 'ignore-proposal':
      openProposalDetail(target.dataset.proposalId, { focusIgnore: true });
      break;
    case 'submit-ignore-proposal':
      submitIgnoreProposal(target.dataset.proposalId);
      break;
    case 'delete-suppression':
      deleteSuppressionRule(target.dataset.suppressionId);
      break;
    case 'show-logs':
    case 'resource-logs': {
      const issue = activeIssues.find(item => String(item.id) === target.dataset.issueId);
      if (issue) {
        renderIssueDetail(issue);
        showLogsModal(issue.name, issue.logs_snippet);
      }
      break;
    }
    case 'select-issue': {
      const issue = activeIssues.find(item => String(item.id) === target.dataset.issueId);
      if (issue) renderIssueDetail(issue);
      break;
    }
    case 'select-category-fold': {
      const categorySelect = document.getElementById('filter-category');
      if (categorySelect) {
        categorySelect.value = target.dataset.category || '';
        applyAnomalyFilters();
      }
      break;
    }
    case 'ask-ai':
      askAIAboutIssue(target.dataset.issueId);
      break;
    case 'solve-issue':
      solveIssueWithAgent(target.dataset.issueId, target);
      break;
    case 'clean-pod':
      cleanSinglePod(target.dataset.namespace, target.dataset.podName);
      break;
    case 'metrics-refresh':
      loadDashboardMetrics();
      break;
    case 'hygiene-refresh':
      loadCleanablePods();
      break;
    case 'clean-selected':
      cleanSelectedPods(false);
      break;
    case 'toggle-pods':
      toggleSelectAllPods();
      break;
    case 'chat-send':
      sendChatMessage();
      break;
    case 'save-webhook':
      saveWebhookConfig();
      break;
    case 'test-alert':
      testWebhookAlert();
      break;
    case 'save-bark':
      saveBarkConfig();
      break;
    case 'test-bark':
      testBarkNotification();
      break;
    default:
      break;
  }
}

function handleDashboardChange(event) {
  const target = event.target;
  if (!(target instanceof Element)) return;
  if (target.dataset.action === 'theme-change') {
    const theme = applyTheme(target.value);
    storeThemePreference(theme);
  }
  if (target.dataset.action === 'proposal-filter') loadProposals();
  if (target.dataset.action === 'issue-filter') applyAnomalyFilters();
  if (target.dataset.action === 'toggle-pods') toggleSelectAllPods();
}

function getStoredThemePreference() {
  try {
    const stored = localStorage.getItem(THEME_STORAGE_KEY);
    return THEME_VALUES.includes(stored) ? stored : 'system';
  } catch (err) {
    return 'system';
  }
}

function storeThemePreference(theme) {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch (err) {
    // Theme selection remains active for this page when storage is unavailable.
  }
}

function applyTheme(theme) {
  const selected = THEME_VALUES.includes(theme) ? theme : 'system';
  document.documentElement.dataset.theme = selected;
  if (selected === 'system') {
    document.documentElement.dataset.systemTheme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } else {
    document.documentElement.removeAttribute('data-system-theme');
  }
  const selector = document.getElementById('theme-select');
  if (selector && selector.value !== selected) selector.value = selected;
  return selected;
}

function initializeTheme() {
  applyTheme(getStoredThemePreference());
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  const updateSystemTheme = () => {
    if (getStoredThemePreference() === 'system') applyTheme('system');
  };
  if (typeof media.addEventListener === 'function') {
    media.addEventListener('change', updateSystemTheme);
  } else if (typeof media.addListener === 'function') {
    media.addListener(updateSystemTheme);
  }
}

function handleDashboardInput(event) {
  const target = event.target;
  if (target instanceof Element && target.dataset.action === 'issue-filter') applyAnomalyFilters();
}

function toggleMobileNav() {
  const nav = document.getElementById('left-nav');
  const toggle = document.getElementById('mobile-nav-toggle');
  if (!nav) return;
  const open = nav.classList.toggle('mobile-open');
  if (toggle) toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
}

function closeMobileNav() {
  const nav = document.getElementById('left-nav');
  const toggle = document.getElementById('mobile-nav-toggle');
  if (nav) nav.classList.remove('mobile-open');
  if (toggle) toggle.setAttribute('aria-expanded', 'false');
}

function isImeComposing(event) {
  return Boolean(event && (event.isComposing || event.keyCode === 229));
}

function handleDashboardKeydown(event) {
  if (isImeComposing(event)) return;
  if (event.key === 'Escape') {
    const modal = document.getElementById('modal-backdrop');
    if (modal && !modal.classList.contains('hidden')) closeModal();
  }
  if (event.key === 'Enter' && event.target instanceof Element && event.target.dataset.action === 'chat-input') {
    event.preventDefault();
    sendChatMessage();
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initializeDashboard);
} else {
  initializeDashboard();
}

function getStoredAPIToken() {
  try {
    return sessionStorage.getItem(API_TOKEN_STORAGE_KEY) || '';
  } catch (err) {
    return '';
  }
}

function setStoredAPIToken(token) {
  try {
    sessionStorage.setItem(API_TOKEN_STORAGE_KEY, token);
    return true;
  } catch (err) {
    return false;
  }
}

function clearStoredAPIToken() {
  try {
    sessionStorage.removeItem(API_TOKEN_STORAGE_KEY);
  } catch (err) {
    // Storage can be unavailable in restricted browser contexts.
  }
}

async function getAuthConfigCached() {
  if (typeof dashboardGetAuthConfig === 'function') {
    return await dashboardGetAuthConfig();
  }
  return null;
}

function isAutoSSOBlocked() {
  try {
    const raw = sessionStorage.getItem('sre-oidc-auto-attempted') || '';
    if (!raw) return false;
    if (raw === 'manual-logout') return true;
    if (raw.startsWith('auto:')) {
      const ts = Number(raw.slice(5));
      if (Number.isFinite(ts) && Date.now() - ts < 15000) return true;
      sessionStorage.removeItem('sre-oidc-auto-attempted');
      return false;
    }
    return true;
  } catch (err) {
    return true;
  }
}

function clearAutoSSOAttempt() {
  try {
    sessionStorage.removeItem('sre-oidc-auto-attempted');
  } catch (err) {}
}

function showAuthRequired(message = 'An API token is required to use the dashboard.') {
  const panel = document.getElementById('auth-panel');
  if (!panel) return;

  panel.classList.remove('hidden');
  const messageEl = document.getElementById('auth-message');
  if (messageEl) messageEl.textContent = message;
  getAuthConfigCached().then(cfg => {
    const ssoLink = document.getElementById('auth-panel-sso-link');
    if (ssoLink && cfg && cfg.oidc_enabled) {
      const nextTarget = `${window.location.pathname || '/'}${window.location.search || ''}${window.location.hash || ''}`;
      ssoLink.href = nextTarget && nextTarget !== '/' ? `/auth/login?next=${encodeURIComponent(nextTarget)}` : '/auth/login';
      if (cfg.provider_name) ssoLink.textContent = `Sign in with ${cfg.provider_name} SSO`;
      ssoLink.classList.remove('hidden');
    }
  });
}

function hideAuthRequired() {
  const panel = document.getElementById('auth-panel');
  if (panel) panel.classList.add('hidden');
}

async function login() {
  const input = document.getElementById('auth-token');
  const token = input ? input.value.trim() : '';
  if (!token) {
    showAuthRequired('Enter an API token to continue.');
    return;
  }
  if (!setStoredAPIToken(token)) {
    showAuthRequired('This browser does not permit session storage.');
    return;
  }

  showAuthRequired('Checking credentials...');
  try {
    const res = await apiFetch('/api/status');
    if (!res.ok) {
      clearStoredAPIToken();
      if (input) input.value = '';
      showAuthRequired(res.status === 401 ? 'The API token was rejected.' : 'The dashboard could not verify the API token.');
      return;
    }

    clearAutoSSOAttempt();
    if (input) input.value = '';
    hideAuthRequired();
    refreshActiveTab();
  } catch (err) {
    clearStoredAPIToken();
    if (input) input.value = '';
    showAuthRequired('The dashboard could not verify the API token.');
  }
}

async function logout() {
  clearStoredAPIToken();
  try {
    sessionStorage.setItem('sre-oidc-auto-attempted', 'manual-logout');
  } catch (err) {}
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } catch (err) {}
  window.location.href = '/';
}

function apiFetch(input, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getStoredAPIToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);

  return fetch(input, { ...options, credentials: 'same-origin', headers }).then(async res => {
    if (res.status === 401) {
      const cfg = await getAuthConfigCached();
      const attempted = isAutoSSOBlocked();
      if (!token && cfg && cfg.oidc_enabled && cfg.auto_login && !attempted) {
        try { sessionStorage.setItem('sre-oidc-auto-attempted', 'auto:' + Date.now()); } catch (err) {}
        const nextTarget = `${window.location.pathname || '/'}${window.location.search || ''}${window.location.hash || ''}`;
        window.location.replace(nextTarget && nextTarget !== '/' ? `/auth/login?next=${encodeURIComponent(nextTarget)}` : '/auth/login');
        return res;
      }
      showAuthRequired(cfg && cfg.oidc_enabled ? 'Sign in with SSO or enter an API token to continue.' : undefined);
    }
    return res;
  });
}

function switchTab(tab) {
  const requestedTab = tab;
  const aliases = { history: 'anomalies', audit: 'approvals' };
  tab = aliases[tab] || tab;
  currentTab = tab;
  ['approvals', 'anomalies', 'metrics', 'analyzers', 'hygiene', 'chat', 'playbooks', 'settings'].forEach(t => {
    const el = document.getElementById(`section-${t}`);
    const tabBtn = document.getElementById(`tab-${t}`);
    if (t === tab) {
      if (el) el.classList.remove('hidden');
      if (tabBtn) {
        tabBtn.classList.add('active');
        if (typeof tabBtn.setAttribute === 'function') tabBtn.setAttribute('aria-selected', 'true');
      }
    } else {
      if (el) el.classList.add('hidden');
      if (tabBtn) {
        tabBtn.classList.remove('active');
        if (typeof tabBtn.setAttribute === 'function') tabBtn.setAttribute('aria-selected', 'false');
      }
    }
  });
  document.querySelectorAll('#global-nav [data-action="nav-section"]').forEach(button => {
    const active = (aliases[button.dataset.tab] || button.dataset.tab) === tab;
    button.classList.toggle('active', active);
    button.setAttribute('aria-current', active ? 'page' : 'false');
  });
  const leftTarget = aliases[requestedTab] ? requestedTab : tab;
  document.querySelectorAll('#left-nav [data-action="nav-section"]').forEach(button => {
    const active = button.dataset.tab === leftTarget;
    button.classList.toggle('active', active);
    button.setAttribute('aria-current', active ? 'page' : 'false');
  });

  refreshActiveTab();
}

function refreshActiveTab() {
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
  loadStatus();
  if (currentTab === 'approvals') loadProposals();
  if (currentTab === 'anomalies') loadIssues();
  if (currentTab === 'metrics') loadDashboardMetrics();
  if (currentTab === 'analyzers') loadAnalyzers();
  if (currentTab === 'hygiene') loadCleanablePods();
  if (currentTab === 'settings') loadConfig();
  if (currentTab === 'playbooks') loadPlaybooks();
}

async function loadStatus() {
  try {
    const res = await apiFetch('/api/status');
    const data = await res.json();
    setDashboardText('stat-issues', activeIssues.length > 0 ? activeIssues.length : data.active_issues_count);
    document.getElementById('stat-pending').textContent = data.pending_proposals_count;
    document.getElementById('stat-completed').textContent = data.completed_proposals_count;
    setDashboardText('nav-approval-count', data.pending_proposals_count);
    document.getElementById('openai-provider-label').textContent = data.openai_provider;
    updateRuntimeSettings(data);

    const pendingBadge = document.getElementById('tab-badge-pending');
    if (data.pending_proposals_count > 0) {
      pendingBadge.textContent = data.pending_proposals_count;
      pendingBadge.classList.remove('hidden');
    } else {
      pendingBadge.classList.add('hidden');
    }
  } catch (err) {
    console.error('Failed to load status:', err);
  }
}

function setDashboardText(id, value, fallback = 'Unavailable') {
  const element = document.getElementById(id);
  if (!element) return;
  const text = value === null || value === undefined || String(value).trim() === '' ? fallback : value;
  element.textContent = text;
}

function updateRuntimeSettings(data) {
  if (!data) return;
  const settings = data.settings || {};
  const value = (key, fallbackKey) => settings[key] ?? data[key] ?? (fallbackKey ? data[fallbackKey] : undefined);
  setDashboardText('settings-provider', value('openai_provider'));
  setDashboardText('settings-wire-api', value('openai_wire_api', 'wire_api'));
  setDashboardText('settings-model', value('openai_model'));
  setDashboardText('settings-base-url', value('openai_api_endpoint_display', 'api_endpoint_display'), 'Masked');
  setDashboardText('settings-scan-interval', value('scan_interval'));
  setDashboardText('settings-scan-jitter', value('scan_jitter'));
  const eventDriven = settings.event_driven_scanning ?? data.event_driven_scanning;
  setDashboardText('settings-event-driven', eventDriven === true ? 'Enabled' : eventDriven === false ? 'Disabled' : undefined);
  setDashboardText('settings-event-queue-capacity', value('event_queue_capacity'));
  setDashboardText('settings-event-debounce', value('event_debounce'));
  const cacheEnabled = settings.cache_enabled ?? data.cache_enabled;
  setDashboardText('settings-cache', cacheEnabled === true ? 'Enabled' : cacheEnabled === false ? 'Disabled' : undefined);
  const webhookConfigured = settings.webhook_configured ?? data.webhook_configured;
  setDashboardText('settings-webhook-status', webhookConfigured === true ? 'Configured' : webhookConfigured === false ? 'Not configured' : undefined);
  const barkConfigured = settings.bark_configured ?? data.bark_configured;
  const barkServerURL = value('bark_server_url_display');
  const barkProxyURL = value('bark_proxy_url_display');
  const barkPreview = value('bark_url_display') || (barkConfigured ? 'Configured' : (barkServerURL ? `Preconfigured: ${barkServerURL} (awaiting device keys)` : 'Not configured'));
  const barkEncrypted = settings.bark_encrypted ?? data.bark_encrypted;
  setDashboardText(
    'settings-bark-status',
    barkConfigured === true
      ? (barkEncrypted ? 'Configured (Encrypted)' : 'Configured')
      : barkConfigured === false
        ? (barkServerURL ? 'Awaiting device keys' : 'Not configured')
        : undefined
  );
  setDashboardText('settings-bark-preview', barkPreview, 'Not configured');
  setDashboardText('settings-bark-proxy-preview', barkProxyURL ? `Proxy: ${barkProxyURL}` : '', '');
  const barkGroupEl = document.getElementById('settings-bark-group');
  if (barkGroupEl && !barkGroupEl.value && value('bark_group')) barkGroupEl.value = value('bark_group');
  const barkSoundEl = document.getElementById('settings-bark-sound');
  if (barkSoundEl && !barkSoundEl.value && value('bark_sound')) barkSoundEl.value = value('bark_sound');
  const barkHTTPSEl = document.getElementById('settings-bark-allowed-https');
  const allowedHTTPS = value('bark_allowed_https_hosts');
  if (barkHTTPSEl && !barkHTTPSEl.value && Array.isArray(allowedHTTPS)) barkHTTPSEl.value = allowedHTTPS.join(', ');
  const barkInternalEl = document.getElementById('settings-bark-allowed-internal');
  const allowedInternal = value('bark_allowed_internal_hosts');
  if (barkInternalEl && !barkInternalEl.value && Array.isArray(allowedInternal)) barkInternalEl.value = allowedInternal.join(', ');
  agentSolverState = {
    enabled: Boolean(settings.agent_solver_enabled),
    defaultHarness: settings.agent_solver_default_harness || 'codex',
    harnesses: Array.isArray(settings.agent_solver_harnesses) && settings.agent_solver_harnesses.length ? settings.agent_solver_harnesses : ['codex', 'agy'],
    runtimeClass: settings.agent_solver_runtime_class || 'gvisor',
    mode: settings.agent_solver_mode || 'k8s-job'
  };
}

function parsePrometheusMetrics(text) {
  const metrics = {};
  const linePattern = /^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+0-9.eE]+)(?:\s+\d+)?$/;
  String(text || '').split('\n').forEach(line => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const match = trimmed.match(linePattern);
    if (!match) return;
    const value = Number(match[3]);
    if (!Number.isFinite(value)) return;
    const labels = {};
    const labelPattern = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"])*)"/g;
    let labelMatch;
    while ((labelMatch = labelPattern.exec(match[2] || '')) !== null) {
      labels[labelMatch[1]] = labelMatch[2].replace(/\\([\\"nrt])/g, (_, escaped) => ({ '\\': '\\', '"': '"', n: '\n', r: '\r', t: '\t' }[escaped] || escaped));
    }
    if (!metrics[match[1]]) metrics[match[1]] = [];
    metrics[match[1]].push({ labels, value });
  });
  return metrics;
}

function sumPrometheusMetric(metrics, name, labelName, labelValue) {
  return (metrics[name] || []).reduce((sum, sample) => {
    if (labelName && sample.labels[labelName] !== labelValue) return sum;
    return sum + sample.value;
  }, 0);
}

function setMetricValue(id, value, available = true) {
  setDashboardText(id, available ? Number(value || 0).toLocaleString() : undefined, available ? '0' : 'Unavailable');
}

async function loadDashboardMetrics() {
  const errorState = document.getElementById('metrics-error-state');
  try {
    const res = await apiFetch('/metrics');
    if (!res.ok) throw new Error(`metrics request returned ${res.status}`);
    const metrics = parsePrometheusMetrics(await res.text());
    const scanErrors = sumPrometheusMetric(metrics, 'sre_scans_total', 'status', 'error');
    const analyzerErrors = sumPrometheusMetric(metrics, 'sre_analyzer_runs_total', 'status', 'error');
    const providerErrors = sumPrometheusMetric(metrics, 'sre_provider_requests_total', 'status', 'error');
    const cacheErrors = sumPrometheusMetric(metrics, 'sre_cache_operations_total', 'status', 'error');
    const explicitErrors = sumPrometheusMetric(metrics, 'sre_errors_total');
    const hasErrorMetric = Boolean(metrics.sre_errors_total || metrics.sre_scans_total || metrics.sre_analyzer_runs_total || metrics.sre_provider_requests_total || metrics.sre_cache_operations_total);
    setMetricValue('metric-scan-errors', scanErrors);
    setMetricValue('metric-analyzer-errors', analyzerErrors);
    setMetricValue('metric-provider-errors', providerErrors);
    setMetricValue('metric-error-count', metrics.sre_errors_total ? explicitErrors : scanErrors + analyzerErrors + providerErrors + cacheErrors, hasErrorMetric);

    const prompt = sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'kind', 'prompt') || sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'token_type', 'prompt');
    const completion = sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'kind', 'completion') || sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'token_type', 'completion');
    const total = sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'kind', 'total') || sumPrometheusMetric(metrics, 'sre_provider_tokens_total', 'token_type', 'total');
    const hasTokenMetric = Boolean(metrics.sre_provider_tokens_total);
    setMetricValue('metric-token-prompt', prompt, hasTokenMetric);
    setMetricValue('metric-token-completion', completion, hasTokenMetric);
    setMetricValue('metric-token-total', total || (hasTokenMetric ? prompt + completion : 0), hasTokenMetric);
    setDashboardText('metric-token-status', hasTokenMetric ? 'Reported by provider' : 'Unavailable', 'Unavailable');
    setDashboardText('metric-last-refresh', new Date().toLocaleTimeString(), 'Never');
    setDashboardText('metric-refresh-state', 'Updated', 'Waiting for metrics');
    if (errorState) {
      errorState.classList.add('hidden');
      errorState.textContent = '';
    }
  } catch (err) {
    console.error('Failed to load dashboard metrics:', err);
    setDashboardText('metric-refresh-state', 'Unavailable', 'Unavailable');
    if (errorState) {
      errorState.textContent = 'Metrics are temporarily unavailable. Check authentication and the agent health state.';
      errorState.classList.remove('hidden');
    }
  }
}

async function loadProposals() {
  try {
    const res = await apiFetch('/api/proposals');
    if (!res.ok) throw new Error('Proposal refresh unavailable');
    const proposals = await res.json();
    if (!Array.isArray(proposals)) throw new Error('Invalid proposal response');
    const container = document.getElementById('proposals-container');

    const statusFilter = document.getElementById('proposal-status-filter')?.value || '';
    const groupFilter = document.getElementById('proposal-group-filter')?.value || '';
    const pending = proposals.filter(p => {
      const matchStatus = !statusFilter || p.status === statusFilter;
      const matchGroup = !groupFilter || (p.group && p.group.toLowerCase() === groupFilter.toLowerCase());
      return matchStatus && matchGroup;
    });

    if (pending.length === 0) {
      container.innerHTML = `
        <div class="card p-8 text-center space-y-2">
          <div class="w-10 h-10 rounded-full bg-emerald-500/20 text-emerald-400 mx-auto flex items-center justify-center">
            <i class="fa-solid fa-check text-lg"></i>
          </div>
          <div class="text-sm font-semibold text-white">No matching proposals</div>
          <div class="text-xs text-gray-400">Check the incident findings and scan coverage for current cluster health.</div>
        </div>
      `;
      return;
    }

    container.innerHTML = pending.map(p => `
      <div class="card p-5 space-y-4 border-l-4 border-l-amber-500" id="proposal-${escapeHtml(p.id)}">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2 min-w-0">
            <span class="text-xs px-2 py-0.5 rounded font-mono ${getSeverityBadge(p.diagnosis.severity)}">${escapeHtml(p.diagnosis.severity)}</span>
            <span class="text-xs px-2 py-0.5 rounded font-mono ${getGroupBadge(p.group)}"><i class="fa-solid ${getGroupIcon(p.group)} mr-1"></i>${escapeHtml(p.group || 'Improvement')}</span>
            <span class="text-xs px-2 py-0.5 rounded bg-gray-800 text-gray-300 font-mono">${escapeHtml(p.kind)}</span>
            <span class="text-sm font-bold text-white break-all">${escapeHtml(p.namespace)}/${escapeHtml(p.name)}</span>
          </div>
          <div class="text-xs text-gray-200">${escapeHtml(p.status)}</div>
          <div class="text-xs text-gray-400">Proposed by <span class="text-gray-200">${escapeHtml(p.diagnosis.provider_name)}</span></div>
        </div>

        <div class="space-y-1">
          <div class="text-sm font-semibold text-gray-200">${escapeHtml(p.diagnosis.summary)}</div>
          <div class="text-xs text-gray-400 leading-relaxed">${escapeHtml(p.diagnosis.root_cause)}</div>
        </div>

        <div class="p-3 bg-[#0d1117] rounded-md border border-[#30363d] space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span class="text-gray-400 font-semibold">Action Plan (${escapeHtml(p.diagnosis.action_type)}):</span>
            <div class="flex items-center gap-2">
              ${p.diagnosis.agent_harness ? `<span class="px-2 py-0.5 rounded bg-purple-600/30 text-purple-300 font-mono">agent:${escapeHtml(p.diagnosis.agent_harness)}</span>` : ''}
              ${p.diagnosis.sandbox_runtime ? `<span class="px-2 py-0.5 rounded bg-sky-600/30 text-sky-300 font-mono">sandbox:${escapeHtml(p.diagnosis.sandbox_runtime)}</span>` : ''}
              <span class="text-gray-500">Confidence: ${(p.diagnosis.confidence_score * 100).toFixed(0)}%</span>
            </div>
          </div>
          ${p.diagnosis.remediation_plan ? `<div class="text-xs text-gray-300 whitespace-pre-wrap">${escapeHtml(p.diagnosis.remediation_plan)}</div>` : ''}
          <div class="text-xs text-emerald-400 font-mono bg-black/40 p-2 rounded whitespace-pre-wrap break-all overflow-x-auto">${escapeHtml(Array.isArray(p.diagnosis.proposed_commands) && p.diagnosis.proposed_commands.length ? p.diagnosis.proposed_commands.join('\n') : p.diagnosis.proposed_command)}</div>
          ${p.diagnosis.gitops_patch ? `<details class="text-xs text-gray-300"><summary class="cursor-pointer text-amber-300 font-semibold">GitOps Patch Preview</summary><pre class="mt-1 p-2 rounded bg-black/50 text-gray-200 overflow-x-auto">${escapeHtml(p.diagnosis.gitops_patch)}</pre></details>` : ''}
          ${p.diagnosis.verification_plan ? `<div class="text-xs text-gray-400"><span class="text-gray-300 font-semibold">Verify:</span> ${escapeHtml(p.diagnosis.verification_plan)}</div>` : ''}
          ${p.diagnosis.rollback_plan ? `<div class="text-xs text-gray-400"><span class="text-gray-300 font-semibold">Rollback:</span> ${escapeHtml(p.diagnosis.rollback_plan)}</div>` : ''}
        </div>

        <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#30363d]">
          <span class="text-xs text-amber-400 flex items-center gap-1.5">
            <i class="fa-solid fa-lock"></i>
            <span>${p.status === 'PENDING_APPROVAL' ? 'Permission Required' : escapeHtml(p.status)}</span>
          </span>
          <div class="flex flex-wrap items-center gap-2">
            <button type="button" data-action="inspect-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-[#21262d] hover:bg-[#30363d] text-gray-200 text-xs font-semibold transition">
              Inspect Details
            </button>
            ${(p.status === 'PENDING_APPROVAL' || p.status === 'REJECTED') ? `<button type="button" data-action="suggest-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-blue-600/30 hover:bg-blue-600/50 text-blue-400 text-xs font-semibold transition">Suggest Action</button>` : ''}
            ${(p.status !== 'EXECUTING' && p.status !== 'IGNORED') ? `<button type="button" data-action="ignore-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-gray-800 hover:bg-gray-700 text-gray-300 text-xs font-semibold transition">Ignore</button>` : ''}
            ${p.status === 'PENDING_APPROVAL' ? `<button type="button" data-action="reject-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-gray-800 hover:bg-gray-700 text-gray-300 text-xs font-semibold transition">
              Reject
            </button>
            <button type="button" data-action="approve-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center gap-1.5 transition">
              <i class="fa-solid fa-play"></i>
              <span>Approve & Execute</span>
            </button>` : `<div class="text-xs text-gray-400">${escapeHtml(p.ignore_reason || p.rejection_reason || p.execution_error || p.execution_result || (['REJECTED', 'EXPIRED', 'STALE', 'IGNORED'].includes(p.status) ? 'No action executed' : p.status === 'SUGGESTED' ? 'AI re-investigation in progress' : 'Awaiting execution result'))}<br>Operation check: ${escapeHtml(p.verification_status || 'Not verified')}${p.verification_error ? '<br>' + escapeHtml(p.verification_error) : ''}</div>`}
          </div>
        </div>
      </div>
    `).join('');
    if (document.getElementById('suppressions-container')) {
      loadSuppressions();
    }
  } catch (err) {
    console.error('Failed to load proposals:', err);
    document.getElementById('proposals-container').innerHTML = '<div role="status" class="card p-4">Proposal data is unavailable. Previous results may be stale; refresh before acting.</div>';
  }
}

function closeProposalDetail() {
  activeProposalID = '';
  activeProposalDetail = null;
  const panel = document.getElementById('proposal-detail-panel');
  if (panel) {
    panel.classList.add('hidden');
    panel.innerHTML = '';
  }
  syncProposalRoute('');
}

async function openProposalDetail(id, options = {}) {
  const panel = document.getElementById('proposal-detail-panel');
  if (!panel || !id) return;
  activeProposalID = id;
  if (options.syncURL !== false) syncProposalRoute(id);
  panel.classList.remove('hidden');
  panel.innerHTML = '<div class="text-xs text-gray-400">Loading proposal investigation details...</div>';

  try {
    const res = await apiFetch(`/api/proposals/${encodeURIComponent(id)}`);
    const data = await res.json();
    if (!res.ok) {
      panel.innerHTML = `
        <div class="flex items-center justify-between gap-2">
          <div role="status" class="text-xs text-red-400">${escapeHtml(data.error || 'Proposal unavailable')}</div>
          <button type="button" data-action="close-proposal-detail" class="px-3 py-1.5 rounded bg-[#21262d] hover:bg-[#30363d] text-gray-200 text-xs font-semibold">Close</button>
        </div>
      `;
      return;
    }
    activeProposalDetail = data;
    renderProposalDetail(data, options);
  } catch (err) {
    panel.innerHTML = `<div role="status" class="text-xs text-red-400">Failed to load proposal details: ${escapeHtml(err.message)}</div>`;
  }
}

function renderProposalDetail(data, options = {}) {
  const panel = document.getElementById('proposal-detail-panel');
  if (!panel || !data || !data.proposal) return;
  const p = data.proposal;
  const d = p.diagnosis || {};
  const ev = data.evidence || {};
  const dp = data.diff_plan || {};
  const actions = data.actions || {};
  const audit = Array.isArray(data.audit_events) ? data.audit_events : [];
  const revisions = Array.isArray(p.revisions) ? p.revisions : [];
  const commands = Array.isArray(dp.proposed_commands) && dp.proposed_commands.length
    ? dp.proposed_commands.join('\n')
    : (dp.proposed_command || d.proposed_command || '');

  panel.classList.remove('hidden');
  panel.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-[#30363d] pb-3">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs px-2 py-0.5 rounded font-mono ${getSeverityBadge(d.severity)}">${escapeHtml(d.severity || 'INFO')}</span>
        <span class="text-xs px-2 py-0.5 rounded bg-gray-800 text-gray-200 font-mono">${escapeHtml(p.status)}</span>
        <span class="text-sm font-bold text-white">${escapeHtml(p.namespace || 'cluster')}/${escapeHtml(p.kind)}/${escapeHtml(p.name)}</span>
        <span class="text-xs text-gray-400 font-mono">Proposal ${escapeHtml(p.id)} · Rev ${escapeHtml(p.solution_revision || 1)}</span>
      </div>
      <button type="button" data-action="close-proposal-detail" class="px-3 py-1.5 rounded bg-[#21262d] hover:bg-[#30363d] text-gray-200 text-xs font-semibold">Back to list</button>
    </div>

    <div class="space-y-2">
      <div class="text-xs text-gray-400 uppercase font-semibold">AI Root Cause & Summary</div>
      <div class="text-sm font-semibold text-white">${escapeHtml(d.summary || '')}</div>
      <div class="text-xs text-gray-300 leading-relaxed whitespace-pre-wrap">${escapeHtml(d.root_cause || '')}</div>
      <div class="flex flex-wrap gap-2 text-xs text-gray-400">
        <span>Provider: <strong class="text-gray-200">${escapeHtml(d.provider_name || 'Unknown')}</strong></span>
        ${d.agent_harness ? `<span>Harness: <strong class="text-gray-200">${escapeHtml(d.agent_harness)}</strong></span>` : ''}
        ${d.sandbox_runtime ? `<span>Runtime: <strong class="text-gray-200">${escapeHtml(d.sandbox_runtime)}</strong></span>` : ''}
        <span>Investigation: <strong class="text-gray-200">${p.investigation_complete ? 'Complete' : 'Pending'}</strong></span>
      </div>
      ${p.user_guidance ? `<div class="p-3 bg-[#0d1117] border border-[#30363d] rounded text-xs text-blue-400">User Guidance (${escapeHtml(p.suggested_by || 'operator')}): ${escapeHtml(p.user_guidance)}</div>` : ''}
    </div>

    <div class="space-y-2 p-3 bg-[#0d1117] border border-[#30363d] rounded-md">
      <div class="text-xs text-gray-400 uppercase font-semibold">Evidence</div>
      ${ev.details ? `<div class="text-xs text-gray-300 whitespace-pre-wrap">${escapeHtml(ev.details)}</div>` : '<div class="text-xs text-gray-500">No additional issue details recorded.</div>'}
      ${Array.isArray(ev.affected_resources) && ev.affected_resources.length ? `<div class="text-xs text-gray-400">Affected: <span class="text-gray-200 font-mono">${escapeHtml(ev.affected_resources.join(', '))}</span></div>` : ''}
      ${Array.isArray(ev.events) && ev.events.length ? `<div><div class="text-xs text-gray-400 font-semibold">Events</div><pre class="mt-1 p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">${escapeHtml(ev.events.join('\n'))}</pre></div>` : ''}
      ${ev.logs_snippet ? `<div><div class="text-xs text-gray-400 font-semibold">Logs Snippet</div><pre class="mt-1 p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">${escapeHtml(ev.logs_snippet)}</pre></div>` : ''}
      ${ev.spec_snippet ? `<div><div class="text-xs text-gray-400 font-semibold">Spec Snippet</div><pre class="mt-1 p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">${escapeHtml(ev.spec_snippet)}</pre></div>` : ''}
    </div>

    <div class="space-y-2 p-3 bg-[#0d1117] border border-[#30363d] rounded-md">
      <div class="text-xs text-gray-400 uppercase font-semibold">Proposed Diff & Execution Plan (${escapeHtml(d.action_type || 'Manual')})</div>
      ${dp.remediation_plan ? `<div class="text-xs text-gray-200 whitespace-pre-wrap">${escapeHtml(dp.remediation_plan)}</div>` : ''}
      ${commands ? `<pre class="p-2 rounded text-xs text-emerald-400 font-mono overflow-x-auto whitespace-pre-wrap">${escapeHtml(commands)}</pre>` : ''}
      ${dp.gitops_patch ? `<div><div class="text-xs text-amber-300 font-semibold">GitOps Diff / Patch</div><pre class="mt-1 p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">${escapeHtml(dp.gitops_patch)}</pre></div>` : ''}
      ${dp.verification_plan ? `<div class="text-xs text-gray-400"><strong class="text-gray-300">Verify:</strong> ${escapeHtml(dp.verification_plan)}</div>` : ''}
      ${dp.rollback_plan ? `<div class="text-xs text-gray-400"><strong class="text-gray-300">Rollback:</strong> ${escapeHtml(dp.rollback_plan)}</div>` : ''}
    </div>

    ${revisions.length ? `<div class="space-y-2 p-3 bg-[#0d1117] border border-[#30363d] rounded-md">
      <div class="text-xs text-gray-400 uppercase font-semibold">Prior Revisions (${revisions.length})</div>
      ${revisions.map(rev => `<div class="text-xs text-gray-300 border-t border-[#30363d] pt-2">Rev ${escapeHtml(rev.solution_revision)}: ${escapeHtml(rev.diagnosis?.summary || '')} ${rev.user_guidance ? `— Guidance: "${escapeHtml(rev.user_guidance)}"` : ''}</div>`).join('')}
    </div>` : ''}

    <div class="space-y-3 pt-2 border-t border-[#30363d]">
      <div class="flex flex-wrap items-center gap-2">
        ${actions.can_approve ? `<button type="button" data-action="approve-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold">Approve & Execute</button>` : ''}
        ${actions.can_reject ? `<button type="button" data-action="reject-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-gray-800 hover:bg-gray-700 text-gray-300 text-xs font-semibold">Reject</button>` : ''}
      </div>

      ${actions.can_suggest ? `<div class="p-3 bg-[#0d1117] border border-[#30363d] rounded-md space-y-2">
        <div class="text-xs font-semibold text-white">Suggest Different Action (AI Re-investigation)</div>
        <textarea id="suggest-guidance-input" rows="2" placeholder="Describe what the AI should investigate or do instead (e.g., check upstream ConfigMap before restarting pods)..." class="w-full px-3 py-2 bg-[#0d1117] border border-[#30363d] rounded-md text-xs text-gray-200"></textarea>
        <div class="flex flex-wrap items-center gap-2">
          <select id="suggest-harness-select" class="px-2 py-1.5 bg-[#0d1117] border border-[#30363d] rounded-md text-xs text-gray-200">
            <option value="">Default Harness (${escapeHtml(agentSolverState.defaultHarness || 'codex')})</option>
            ${(agentSolverState.harnesses || ['codex', 'agy']).map(h => `<option value="${escapeHtml(h)}">${escapeHtml(h)}</option>`).join('')}
          </select>
          <button type="button" data-action="submit-suggest-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold">Re-investigate with Guidance</button>
        </div>
        <div id="suggest-proposal-status" class="text-xs text-gray-400"></div>
      </div>` : ''}

      ${actions.can_ignore ? `<div class="p-3 bg-[#0d1117] border border-[#30363d] rounded-md space-y-2">
        <div class="text-xs font-semibold text-white">Ignore & Suppress Future Alerts</div>
        <div class="flex flex-wrap items-center gap-2">
          <input type="text" id="ignore-reason-input" placeholder="Optional reason (e.g., expected maintenance or known safe noise)" class="flex-1 min-w-0 px-3 py-1.5 bg-[#0d1117] border border-[#30363d] rounded-md text-xs text-gray-200">
          <select id="ignore-ttl-select" class="px-2 py-1.5 bg-[#0d1117] border border-[#30363d] rounded-md text-xs text-gray-200">
            <option value="">Permanent</option>
            <option value="1h">1 hour</option>
            <option value="24h">24 hours</option>
            <option value="168h">7 days</option>
          </select>
          <button type="button" data-action="submit-ignore-proposal" data-proposal-id="${escapeHtml(p.id)}" class="px-3 py-1.5 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-semibold">Ignore & Suppress</button>
        </div>
        <div id="ignore-proposal-status" class="text-xs text-gray-400"></div>
      </div>` : ''}
    </div>

    ${audit.length ? `<div class="space-y-1 pt-2 border-t border-[#30363d]">
      <div class="text-xs text-gray-400 uppercase font-semibold">Audit Trail</div>
      ${audit.map(evItem => `<div class="text-xs text-gray-400">${escapeHtml(evItem.type)} by <span class="text-gray-200">${escapeHtml(evItem.actor || 'system')}</span>${evItem.reason ? ` — ${escapeHtml(evItem.reason)}` : ''}${evItem.message ? ` (${escapeHtml(evItem.message)})` : ''}</div>`).join('')}
    </div>` : ''}
  `;

  if (options.focusSuggest) {
    const input = document.getElementById('suggest-guidance-input');
    if (input && typeof input.focus === 'function') input.focus();
  } else if (options.focusIgnore) {
    const input = document.getElementById('ignore-reason-input');
    if (input && typeof input.focus === 'function') input.focus();
  }
}

async function submitSuggestProposal(id) {
  const input = document.getElementById('suggest-guidance-input');
  const harnessEl = document.getElementById('suggest-harness-select');
  const statusEl = document.getElementById('suggest-proposal-status');
  const guidance = input ? input.value.trim() : '';
  if (!guidance) {
    if (statusEl) statusEl.textContent = 'Please enter guidance before submitting.';
    return;
  }
  const harness = harnessEl ? harnessEl.value : '';
  if (statusEl) statusEl.textContent = 'Submitting suggestion and triggering AI re-investigation...';
  try {
    const res = await apiFetch(`/api/proposals/${encodeURIComponent(id)}/suggest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ guidance, harness })
    });
    const data = await res.json();
    if (!res.ok) {
      if (statusEl) statusEl.textContent = `Suggestion failed: ${data.error || res.statusText}`;
      return;
    }
    if (statusEl) statusEl.textContent = data.message || 'Suggestion recorded.';
    await loadProposals();
    await loadStatus();
    await openProposalDetail(id);
  } catch (err) {
    if (statusEl) statusEl.textContent = `Request failed: ${err.message}`;
  }
}

async function submitIgnoreProposal(id) {
  const reasonEl = document.getElementById('ignore-reason-input');
  const ttlEl = document.getElementById('ignore-ttl-select');
  const statusEl = document.getElementById('ignore-proposal-status');
  const reason = reasonEl ? reasonEl.value.trim() : '';
  const ttl = ttlEl ? ttlEl.value : '';
  if (statusEl) statusEl.textContent = 'Recording suppression rule...';
  try {
    const res = await apiFetch(`/api/proposals/${encodeURIComponent(id)}/ignore`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason, ttl })
    });
    const data = await res.json();
    if (!res.ok) {
      if (statusEl) statusEl.textContent = `Ignore failed: ${data.error || res.statusText}`;
      return;
    }
    await loadProposals();
    await loadStatus();
    await openProposalDetail(id);
  } catch (err) {
    if (statusEl) statusEl.textContent = `Request failed: ${err.message}`;
  }
}

async function loadSuppressions() {
  const container = document.getElementById('suppressions-container');
  if (!container) return;
  try {
    const res = await apiFetch('/api/suppressions');
    if (!res.ok) return;
    const rules = await res.json();
    if (!Array.isArray(rules) || rules.length === 0) {
      container.innerHTML = '<div class="text-xs text-gray-500">No active suppression rules.</div>';
      return;
    }
    container.innerHTML = rules.map(rule => `
      <div class="flex flex-wrap items-center justify-between gap-2 p-2 bg-[#0d1117] border border-[#30363d] rounded">
        <div>
          <span class="font-mono text-gray-200">${escapeHtml(rule.controller_key || `${rule.namespace}/${rule.kind}/${rule.name}`)}</span>
          ${rule.category ? `<span class="text-gray-400"> (${escapeHtml(rule.category)})</span>` : ''}
          ${rule.reason ? `<div class="text-gray-400">${escapeHtml(rule.reason)}</div>` : ''}
        </div>
        <button type="button" data-action="delete-suppression" data-suppression-id="${escapeHtml(rule.id)}" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-gray-200 rounded text-xs">Un-ignore</button>
      </div>
    `).join('');
  } catch (err) {}
}

async function deleteSuppressionRule(id) {
  if (!id) return;
  try {
    const res = await apiFetch(`/api/suppressions/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      loadSuppressions();
    }
  } catch (err) {}
}

async function approveProposal(id) {
  if (!confirm(`Are you sure you want to authorize and execute proposal ${id}?`)) return;

  try {
    const res = await apiFetch(`/api/proposals/${id}/approve`, { method: 'POST' });
    const data = await res.json();
    if (res.ok) {
      alert(`Remediation proposal approved and queued for execution!`);
      loadProposals();
      loadStatus();
      if (activeProposalID === id) openProposalDetail(id);
    } else {
      alert(`Approval error: ${data.error}`);
    }
  } catch (err) {
    alert(`Request failed: ${err.message}`);
  }
}

async function solveIssueWithAgent(issueID, buttonEl) {
  const select = document.querySelector(`[data-harness-select="${CSS.escape(issueID)}"]`);
  const harness = (select && select.value) || agentSolverState.defaultHarness || 'codex';
  const originalLabel = buttonEl ? buttonEl.textContent : 'Solve with AI';
  if (buttonEl) {
    buttonEl.disabled = true;
    buttonEl.textContent = `Solving (${harness})...`;
  }
  try {
    const res = await apiFetch(`/api/issues/${encodeURIComponent(issueID)}/solve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ harness })
    });
    const data = await res.json();
    if (!res.ok) {
      alert(`AI Agent Solver error: ${data.error || res.statusText}`);
      return;
    }
    alert(`AI agent (${harness}) created proposal ${data.id}. Review and Approve/Reject in Approvals.`);
    switchTab('approvals');
    loadProposals();
    loadStatus();
  } catch (err) {
    alert(`AI Agent Solver request failed: ${err.message}`);
  } finally {
    if (buttonEl) {
      buttonEl.disabled = false;
      buttonEl.textContent = originalLabel;
    }
  }
}

async function rejectProposal(id) {
  const reason = prompt('Please specify a rejection reason:', 'False positive / manual fix preferred');
  if (!reason) return;

  try {
    const res = await apiFetch(`/api/proposals/${id}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason })
    });
    if (res.ok) {
      loadProposals();
      loadStatus();
    }
  } catch (err) {
    alert(`Request failed: ${err.message}`);
  }
}

async function loadIssues() {
  try {
    const res = await apiFetch('/api/issues');
    const payload = await res.json();
    activeIssues = Array.isArray(payload) ? payload : [];
    populateCategoryFilterOptions();
    renderCategoryFolds();
    updateIssueSummary();
    applyAnomalyFilters();
  } catch (err) {
    console.error('Failed to load issues:', err);
  }
}

function populateCategoryFilterOptions() {
  const select = document.getElementById('filter-category');
  if (!select) return;
  const previous = select.value;
  const counts = new Map();
  for (const item of activeIssues) {
    const cat = String(item.category || '');
    if (!cat) continue;
    const occ = Number(item.occurrence_count) > 1 ? Number(item.occurrence_count) : 1;
    counts.set(cat, (counts.get(cat) || 0) + occ);
  }
  const options = ['<option value="">All Issue Types</option>'];
  for (const [cat, total] of [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) {
    options.push('<option value="' + escapeHtml(cat) + '">' + escapeHtml(cat) + ' (' + total + ')</option>');
  }
  select.innerHTML = options.join('');
  if (previous && counts.has(previous)) select.value = previous;
}

function renderCategoryFolds() {
  const container = document.getElementById('issue-category-folds');
  if (!container) return;
  if (!activeIssues.length) {
    container.innerHTML = '';
    return;
  }
  const selectedCategory = document.getElementById('filter-category')?.value || '';
  const summary = new Map();
  for (const item of activeIssues) {
    const cat = String(item.category || '');
    if (!cat) continue;
    const prev = summary.get(cat) || {groups: 0, total: 0, severity: item.severity || 'LOW'};
    prev.groups += 1;
    prev.total += Number(item.occurrence_count) > 1 ? Number(item.occurrence_count) : 1;
    summary.set(cat, prev);
  }
  const chips = [
    '<button type="button" data-action="select-category-fold" data-category="" class="px-2 py-1 rounded text-xs font-mono ' +
      (selectedCategory === '' ? 'bg-blue-600/30 text-blue-400 border border-blue-500/50' : 'bg-gray-800 text-gray-300') +
      '">All (' + activeIssues.length + ' folded)</button>'
  ];
  for (const [cat, stats] of [...summary.entries()].sort((a, b) => b[1].total - a[1].total || a[0].localeCompare(b[0]))) {
    const label = stats.total > stats.groups ? cat + ' (' + stats.groups + '/' + stats.total + ')' : cat + ' (' + stats.groups + ')';
    const cls = selectedCategory === cat ? 'bg-blue-600/30 text-blue-400 border border-blue-500/50' : 'bg-gray-800 text-gray-300';
    chips.push('<button type="button" data-action="select-category-fold" data-category="' + escapeHtml(cat) + '" class="px-2 py-1 rounded text-xs font-mono ' + cls + '">' + escapeHtml(label) + '</button>');
  }
  container.innerHTML = chips.join('');
}

function applyAnomalyFilters() {
  const search = document.getElementById('filter-search')?.value.toLowerCase() || '';
  const group = document.getElementById('filter-group')?.value || '';
  const category = document.getElementById('filter-category')?.value || '';
  const severity = document.getElementById('filter-severity')?.value || '';
  renderCategoryFolds();

  const filtered = activeIssues.filter(i => {
    const affectedText = Array.isArray(i.affected_resources) ? i.affected_resources.join(' ').toLowerCase() : '';
    const matchesSearch = !search ||
      i.name.toLowerCase().includes(search) ||
      i.namespace.toLowerCase().includes(search) ||
      String(i.category || '').toLowerCase().includes(search) ||
      String(i.summary || '').toLowerCase().includes(search) ||
      affectedText.includes(search);
    const matchesGroup = !group || i.group === group;
    const matchesCategory = !category || i.category === category;
    const matchesSeverity = !severity || i.severity === severity;
    return matchesSearch && matchesGroup && matchesCategory && matchesSeverity;
  });

  const container = document.getElementById('issues-container');
  if (!container) return;
  if (filtered.length === 0) {
    container.innerHTML = `<div class="card p-6 text-center text-gray-500 text-sm">No anomalies matching current filter.</div>`;
    return;
  }

  container.innerHTML = filtered.map(i => {
    const issueID = escapeHtml(i.id);
    const occ = Number(i.occurrence_count) > 1 ? Number(i.occurrence_count) : 1;
    const foldedBadge = occ > 1
      ? '<span class="text-xs px-2 py-0.5 rounded bg-blue-600/30 text-blue-400 font-mono">x' + occ + ' similar</span>'
      : '';
    const logButton = i.logs_snippet
      ? '<button type="button" data-action="resource-logs" data-issue-id="' + issueID + '" class="px-2 py-1 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded text-xs">Resource Logs</button>'
      : '';
    const namespace = i.namespace ? escapeHtml(i.namespace) + '/' : '';
    return '<div class="card p-4 space-y-2" data-issue-row data-issue-id="' + issueID + '">' +
      '<div class="flex flex-wrap items-center justify-between gap-2">' +
        '<button type="button" data-action="select-issue" data-issue-id="' + issueID + '" class="flex min-w-0 flex-wrap items-center gap-2 text-left">' +
          '<span class="text-xs px-2 py-0.5 rounded font-mono ' + getSeverityBadge(i.severity) + '">' + escapeHtml(i.severity) + '</span>' +
          '<span class="text-xs px-2 py-0.5 rounded font-mono ' + getGroupBadge(i.group) + '">' + escapeHtml(i.group || 'Improvement') + '</span>' +
          '<span class="text-xs px-2 py-0.5 rounded bg-gray-800 text-gray-300 font-mono">' + escapeHtml(i.kind) + '</span>' +
          '<span class="text-xs font-bold text-white" data-issue-name="' + escapeHtml(i.name) + '">' + escapeHtml(i.name) + '</span>' +
          '<span class="text-xs text-gray-400 font-mono">(' + escapeHtml(i.category) + ')</span>' +
          foldedBadge +
        '</button>' +
        '<div class="issue-row-actions">' + logButton +
          '<select class="px-1.5 py-1 bg-gray-900 border border-gray-700 text-gray-200 rounded text-xs font-mono" data-harness-select="' + issueID + '" aria-label="AI agent harness">' +
            agentSolverState.harnesses.map(h => '<option value="' + escapeHtml(h) + '"' + (h === agentSolverState.defaultHarness ? ' selected' : '') + '>' + escapeHtml(h) + '</option>').join('') +
          '</select>' +
          '<button type="button" data-action="solve-issue" data-issue-id="' + issueID + '" class="px-2 py-1 bg-purple-600/30 hover:bg-purple-600/50 text-purple-300 border border-purple-500/50 rounded text-xs">Solve with AI</button>' +
          '<button type="button" data-action="ask-ai" data-issue-id="' + issueID + '" class="px-2 py-1 bg-blue-600/30 hover:bg-blue-600/50 text-blue-400 border border-blue-500/50 rounded text-xs">Ask AI</button>' +
        '</div>' +
      '</div>' +
      '<div class="issue-row-meta">' + namespace + escapeHtml(i.name) + ' - ' + escapeHtml(i.severity) + ' - ' + escapeHtml(i.category) + (occ > 1 ? ' - ' + occ + ' folded' : '') + '</div>' +
      '<div class="text-xs text-gray-300 font-medium">' + escapeHtml(i.summary) + '</div>' +
      '<div class="text-xs text-gray-400">' + escapeHtml(i.details) + '</div>' +
    '</div>';
  }).join('');
}

function updateIssueSummary() {
  const counts = activeIssues.reduce((result, issue) => {
    const severity = String(issue.severity || '').toUpperCase();
    result[severity] = (result[severity] || 0) + 1;
    if (issue.logs_snippet || (issue.events && issue.events.length)) result.evidence += 1;
    return result;
  }, {CRITICAL: 0, HIGH: 0, evidence: 0});
  setDashboardText('overview-critical', counts.CRITICAL);
  setDashboardText('overview-high', counts.HIGH);
  setDashboardText('overview-evidence', counts.evidence);
  setDashboardText('overview-review', activeIssues.length);
  setDashboardText('stat-issues', activeIssues.length);
  setDashboardText('nav-issue-count', activeIssues.length);
  setDashboardText('health-posture', activeIssues.some(issue => issue.severity === 'CRITICAL') ? 'Critical attention' : activeIssues.length ? 'Review required' : 'Healthy');
}

function renderIssueDetail(issue) {
  const detail = document.getElementById('issue-detail-content');
  const evidence = document.getElementById('evidence-content');
  if (!detail || !evidence || !issue) return;
  const resource = (issue.namespace ? issue.namespace + '/' : '') + (issue.name || 'Unknown resource');
  const detailParts = [
    resource,
    String(issue.kind || 'Resource') + ' - ' + String(issue.category || 'Uncategorized') + ' - ' + String(issue.severity || 'Unknown'),
    issue.summary || 'No summary supplied.',
    issue.details || 'No additional details supplied.'
  ];
  if (Number(issue.occurrence_count) > 1 && Array.isArray(issue.affected_resources) && issue.affected_resources.length) {
    detailParts.push('Folded occurrences (' + issue.occurrence_count + '): ' + issue.affected_resources.join(', '));
  }
  detail.replaceChildren(...detailParts.map(value => {
    const paragraph = document.createElement('p');
    paragraph.className = 'mb-2';
    paragraph.textContent = value;
    return paragraph;
  }));
  const evidenceParts = [];
  if (issue.logs_snippet) evidenceParts.push('Sanitized container logs available.');
  if (Array.isArray(issue.events) && issue.events.length) evidenceParts.push(String(issue.events.length) + ' warning event(s) available.');
  if (issue.spec_snippet) evidenceParts.push('Sanitized resource specification available.');
  if (!evidenceParts.length) evidenceParts.push('No additional sanitized evidence was collected.');
  evidence.replaceChildren(...evidenceParts.map(value => {
    const paragraph = document.createElement('p');
    paragraph.className = 'mb-2';
    paragraph.textContent = value;
    return paragraph;
  }));
  setDashboardText('issue-detail-state', issue.severity || 'Selected');
  setDashboardText('evidence-state', issue.logs_snippet ? 'Logs available' : 'Limited evidence');
  setDashboardText('ai-briefing', issue.summary || 'Select an issue to inspect evidence and request a bounded explanation.');
}

async function loadAnalyzers() {
  try {
    const res = await apiFetch('/api/analyzers');
    const analyzers = await res.json();
    document.getElementById('stat-analyzers').textContent = analyzers.length;
    const grid = document.getElementById('analyzers-grid');

    grid.innerHTML = analyzers.map(a => `
      <div class="card p-4 space-y-2">
        <div class="flex items-center justify-between">
          <div class="text-sm font-bold text-white">${escapeHtml(a.name)}</div>
          ${a.issue_count > 0 
            ? `<span class="px-2 py-0.5 rounded text-xs bg-red-500/20 text-red-400 border border-red-500/30 font-mono">${escapeHtml(a.issue_count)} Issues</span>`
            : `<span class="px-2 py-0.5 rounded text-xs bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 font-mono">Healthy</span>`}
        </div>
        <div class="text-xs text-blue-400 font-mono">Target: ${escapeHtml(a.resource)}</div>
        <div class="text-xs text-gray-400 leading-relaxed">${escapeHtml(a.description)}</div>
      </div>
    `).join('');
  } catch (err) {
    console.error('Failed to load analyzers:', err);
  }
}

async function loadCleanablePods() {
  try {
    const res = await apiFetch('/api/clean/pods');
    if (!res.ok) throw new Error('Cleanup refresh unavailable');
    const result = await res.json();
    if (!Array.isArray(result)) throw new Error('Invalid cleanup response');
    cleanablePods = result;
    const tbody = document.getElementById('cleanable-pods-tbody');

    if (!cleanablePods || cleanablePods.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="p-6 text-center text-gray-500">No cleanable or failed pods found. No cleanup candidates in this response.</td></tr>`;
      return;
    }

    tbody.innerHTML = cleanablePods.map((p, idx) => `
      <tr class="hover:bg-gray-800/40 transition">
        <td class="p-3"><input type="checkbox" class="pod-select-checkbox" data-index="${idx}"></td>
        <td class="p-3 font-mono text-gray-300">${escapeHtml(p.namespace)}</td>
        <td class="p-3 font-bold text-white">${escapeHtml(p.name)}</td>
        <td class="p-3">
          <span class="px-2 py-0.5 rounded text-xs ${p.is_stuck ? 'bg-red-500/20 text-red-400 border border-red-500/30' : 'bg-gray-800 text-gray-300'} font-mono">
            ${escapeHtml(p.reason || p.phase)}
          </span>
        </td>
        <td class="p-3 font-mono text-gray-400">${escapeHtml(p.restart_count)}</td>
        <td class="p-3 text-gray-400">${escapeHtml(p.age)}</td>
        <td class="p-3 text-right">
          <button type="button" data-action="clean-pod" data-namespace="${escapeHtml(p.namespace)}" data-pod-name="${escapeHtml(p.name)}" class="px-2 py-1 bg-red-800/30 hover:bg-red-800 text-red-300 hover:text-white rounded transition">
            Propose cleanup
          </button>
        </td>
      </tr>
    `).join('');
  } catch (err) {
    console.error('Failed to load cleanable pods:', err);
    cleanablePods = [];
    document.getElementById('cleanable-pods-tbody').innerHTML = '<tr><td colspan="7" role="status" class="p-6">Cleanup data is unavailable. Previous selections were cleared; refresh before proposing cleanup.</td></tr>';
    const master = document.getElementById('check-all-pods');
    if (master) master.checked = false;
  }
}

function toggleSelectAllPods() {
  const master = document.getElementById('check-all-pods');
  document.querySelectorAll('.pod-select-checkbox').forEach(cb => {
    cb.checked = master.checked;
  });
}

async function submitCleanupProposals(targets, dryRun) {
  const groups = new Map();
  for (const target of targets) {
    if (!target.namespace || !target.name) throw new Error('Cleanup requires namespace and name');
    if (!groups.has(target.namespace)) groups.set(target.namespace, new Set());
    groups.get(target.namespace).add(target.name);
  }
  const counts = {candidates: 0, pending: 0, active: 0, other: 0};
  const summary = () => dryRun ? `${counts.candidates} cleanup candidates; no changes made.` : `${counts.pending} cleanup proposals pending approval; ${counts.active} already approved or executing; ${counts.other} in other states. Open Approvals for current status.`;
  for (const [namespace, names] of groups) {
    try {
      const res = await apiFetch('/api/clean/pods', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({namespace, pod_names: [...names], dry_run: dryRun})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Cleanup request failed');
      if (!dryRun && (res.status !== 202 || !Array.isArray(data.proposals))) throw new Error('Unexpected cleanup response');
      if (dryRun) counts.candidates += (data.candidate_pods || []).length;
      else for (const proposal of data.proposals) {
        if (proposal.status === 'PENDING_APPROVAL') counts.pending++;
        else if (['APPROVED', 'EXECUTING'].includes(proposal.status)) counts.active++;
        else counts.other++;
      }
    } catch (err) {
      throw new Error(`${summary()} Remaining request failed: ${err.message}`);
    }
  }
  return summary();
}

async function cleanSinglePod(namespace, name) {
  if (!confirm(`Propose cleanup of pod ${namespace}/${name}? Owner approval is required before deletion.`)) return;
  try {
    const summary = await submitCleanupProposals([{namespace, name}], false);
    alert(summary);
    loadCleanablePods(); loadStatus();
  } catch (err) { alert(err.message); }
}

async function cleanSelectedPods(dryRun) {
  const targets = [];
  document.querySelectorAll('.pod-select-checkbox:checked').forEach(cb => {
    const candidate = cleanablePods[Number(cb.dataset.index)];
    if (candidate) targets.push({namespace: candidate.namespace, name: candidate.name});
  });
  if (!targets.length) { alert('Select at least one pod to propose cleanup.'); return; }
  if (!confirm(`${dryRun ? 'Preview' : 'Propose'} cleanup for ${targets.length} selected pods? Deletion requires approval.`)) return;
  try {
    const summary = await submitCleanupProposals(targets, dryRun);
    alert(summary);
    loadCleanablePods(); loadStatus();
  } catch (err) { alert(err.message); }
}

// Chat Assistant
async function sendChatMessage() {
  const input = document.getElementById('chat-input');
  const text = input.value.trim();
  if (!text) return;

  input.value = '';
  appendChatMessage('User', text, false);

  const sendBtn = document.getElementById('btn-chat-send');
  sendBtn.disabled = true;

  try {
    const res = await apiFetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: text })
    });
    const data = await res.json();
    if (res.ok) {
      appendChatMessage(data.provider || 'SRE AI', data.reply, true);
    } else {
      appendChatMessage('Error', data.error || 'Failed to get response', true);
    }
  } catch (err) {
    appendChatMessage('Error', err.message, true);
  } finally {
    sendBtn.disabled = false;
  }
}

function askAIAboutIssue(issueId) {
  switchTab('chat');
  const issue = activeIssues.find(i => i.id === issueId);
  const prompt = issue 
    ? `Please explain the root cause and step-by-step fix for ${issue.kind} '${issue.name}' in namespace '${issue.namespace}'.`
    : `Please analyze issue ${issueId}.`;

  const input = document.getElementById('chat-input');
  input.value = prompt;
  sendChatMessage();
}

function appendChatMessage(sender, text, isAI) {
  const container = document.getElementById('chat-messages');
  const msgEl = document.createElement('div');
  msgEl.className = 'flex gap-2';

  const avatar = isAI 
    ? `<div class="w-6 h-6 rounded bg-blue-600/30 text-blue-400 flex items-center justify-center flex-shrink-0 font-bold">AI</div>`
    : `<div class="w-6 h-6 rounded bg-emerald-600/30 text-emerald-400 flex items-center justify-center flex-shrink-0 font-bold">U</div>`;

  msgEl.innerHTML = `
    ${avatar}
    <div class="bg-[#21262d] p-3 rounded-lg max-w-2xl space-y-1 text-gray-300 leading-relaxed whitespace-pre-wrap">
      <div class="text-[10px] text-gray-400 font-semibold">${escapeHtml(sender)}</div>
      <div>${escapeHtml(text)}</div>
    </div>
  `;
  container.appendChild(msgEl);
  container.scrollTop = container.scrollHeight;
}

// Config & Webhook Testing
async function loadConfig() {
  try {
    const res = await apiFetch('/api/config');
    const data = await res.json();
    updateRuntimeSettings(data);
    setDashboardText('settings-load-state', 'Loaded', 'Unavailable');
    // A configured URL is returned only in masked form; never put that value
    // into the editable input because saving it would replace the real target.
    if (data.webhook_url && !data.webhook_configured) {
      document.getElementById('settings-webhook-url').value = data.webhook_url;
    }
  } catch (err) {
    console.error('Failed to load config:', err);
    setDashboardText('settings-load-state', 'Unavailable', 'Unavailable');
  }
}

async function saveWebhookConfig() {
  const url = document.getElementById('settings-webhook-url').value.trim();
  try {
    const res = await apiFetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ webhook_url: url })
    });
    if (res.ok) alert('Webhook URL saved!');
  } catch (err) {
    alert(`Save error: ${err.message}`);
  }
}

async function testWebhookAlert() {
  const url = document.getElementById('settings-webhook-url').value.trim();
  const statusEl = document.getElementById('test-alert-status');
  statusEl.textContent = 'Dispatching test alert...';
  statusEl.className = 'mt-2 text-xs text-blue-400';

  try {
    const res = await apiFetch('/api/notify/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ webhook_url: url })
    });
    const data = await res.json();
    if (res.ok) {
      statusEl.textContent = '✅ Alert sent successfully!';
      statusEl.className = 'mt-2 text-xs text-emerald-400';
    } else {
      statusEl.textContent = `❌ Delivery failed: ${data.error}`;
      statusEl.className = 'mt-2 text-xs text-red-400';
    }
  } catch (err) {
    statusEl.textContent = `❌ Error: ${err.message}`;
    statusEl.className = 'mt-2 text-xs text-red-400';
  }
}

async function saveBarkConfig() {
  const splitCSV = raw => String(raw || '').split(',').map(v => v.trim()).filter(Boolean);
  const url = document.getElementById('settings-bark-url')?.value.trim() || '';
  const clearURL = Boolean(document.getElementById('settings-bark-clear-url')?.checked);
  const keysRaw = document.getElementById('settings-bark-device-keys')?.value.trim() || '';
  const clearKeys = Boolean(document.getElementById('settings-bark-clear-keys')?.checked);
  const proxyURL = document.getElementById('settings-bark-proxy-url')?.value.trim() || '';
  const clearProxyURL = Boolean(document.getElementById('settings-bark-clear-proxy')?.checked);
  const group = document.getElementById('settings-bark-group')?.value.trim() || '';
  const sound = document.getElementById('settings-bark-sound')?.value.trim() || '';
  const encKey = document.getElementById('settings-bark-enc-key')?.value || '';
  const encIV = document.getElementById('settings-bark-enc-iv')?.value || '';
  const clearEnc = Boolean(document.getElementById('settings-bark-clear-enc')?.checked);
  const allowedHTTPS = splitCSV(document.getElementById('settings-bark-allowed-https')?.value || '');
  const allowedInternal = splitCSV(document.getElementById('settings-bark-allowed-internal')?.value || '');
  const statusEl = document.getElementById('test-bark-status');

  const payload = {
    clear_bark_url: clearURL,
    clear_bark_device_keys: clearKeys,
    clear_bark_proxy_url: clearProxyURL,
    clear_bark_encryption: clearEnc,
    bark_group: group,
    bark_sound: sound,
    bark_allowed_https_hosts: allowedHTTPS,
    bark_allowed_internal_hosts: allowedInternal
  };
  if (url) payload.bark_url = url;
  if (keysRaw) payload.bark_device_keys = splitCSV(keysRaw);
  if (proxyURL) payload.bark_proxy_url = proxyURL;
  if (encKey) payload.bark_encryption_key = encKey;
  if (encIV) payload.bark_encryption_iv = encIV;

  try {
    const res = await apiFetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      if (statusEl) {
        statusEl.textContent = `Bark config error: ${data.error || res.statusText}`;
        statusEl.className = 'text-xs text-red-400';
      }
      return;
    }
    ['settings-bark-url', 'settings-bark-device-keys', 'settings-bark-proxy-url', 'settings-bark-enc-key', 'settings-bark-enc-iv'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.value = '';
    });
    ['settings-bark-clear-url', 'settings-bark-clear-keys', 'settings-bark-clear-proxy', 'settings-bark-clear-enc'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.checked = false;
    });
    if (statusEl) {
      statusEl.textContent = 'Bark notification settings saved.';
      statusEl.className = 'text-xs text-emerald-400';
    }
    loadConfig();
    loadStatus();
  } catch (err) {
    if (statusEl) {
      statusEl.textContent = `Bark save error: ${err.message}`;
      statusEl.className = 'text-xs text-red-400';
    }
  }
}

async function testBarkNotification() {
  const url = document.getElementById('settings-bark-url')?.value.trim() || '';
  const statusEl = document.getElementById('test-bark-status');
  if (statusEl) {
    statusEl.textContent = 'Dispatching Bark test push...';
    statusEl.className = 'text-xs text-blue-400';
  }
  try {
    const res = await apiFetch('/api/notify/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: 'bark', bark_url: url })
    });
    const data = await res.json();
    if (res.ok) {
      if (statusEl) {
        statusEl.textContent = 'Bark test notification sent!';
        statusEl.className = 'text-xs text-emerald-400';
      }
    } else if (statusEl) {
      statusEl.textContent = `Bark delivery failed: ${data.error || res.statusText}`;
      statusEl.className = 'text-xs text-red-400';
    }
  } catch (err) {
    if (statusEl) {
      statusEl.textContent = `Error: ${err.message}`;
      statusEl.className = 'text-xs text-red-400';
    }
  }
}

async function triggerScan() {
  const spinner = document.getElementById('scan-spinner');
  if (spinner) spinner.setAttribute('aria-busy', 'true');
  try {
    const res = await apiFetch('/api/scan', { method: 'POST' });
    const data = await res.json();
    refreshActiveTab();
  } catch (err) {
    alert(`Scan error: ${err.message}`);
  } finally {
    if (spinner) spinner.setAttribute('aria-busy', 'false');
  }
}

function showLogsModal(title, content) {
  const modal = document.getElementById('modal-backdrop');
  const titleElement = document.getElementById('modal-title');
  const contentElement = document.getElementById('modal-content');
  if (!modal || !titleElement || !contentElement) return;
  lastModalTrigger = (typeof document !== 'undefined' && document.activeElement instanceof Element) ? document.activeElement : null;
  titleElement.textContent = title || 'Resource Logs';
  contentElement.textContent = content || 'No sanitized logs were collected.';
  modal.classList.remove('hidden');
  modal.setAttribute('aria-hidden', 'false');
  document.body.classList.add('dashboard-modal-open');
  const closeButton = typeof modal.querySelector === 'function' ? modal.querySelector('[data-action="close-modal"]') : null;
  if (closeButton && typeof closeButton.focus === 'function') closeButton.focus();
}

function closeModal() {
  const modal = document.getElementById('modal-backdrop');
  if (!modal) return;
  modal.classList.add('hidden');
  modal.setAttribute('aria-hidden', 'true');
  document.body.classList.remove('dashboard-modal-open');
  if (lastModalTrigger && typeof lastModalTrigger.focus === 'function') {
    lastModalTrigger.focus();
  }
  lastModalTrigger = null;
}

function getSeverityBadge(severity) {
  switch (severity) {
    case 'CRITICAL': return 'badge-critical';
    case 'HIGH': return 'badge-high';
    case 'MEDIUM': return 'badge-medium';
    case 'LOW': return 'badge-low';
    default: return 'badge-medium';
  }
}

function getGroupBadge(group) {
  switch (group) {
    case 'Vulnerability': return 'badge-purple';
    case 'Upgrade': return 'badge-low';
    case 'Failures': return 'badge-critical';
    case 'Errors': return 'badge-high';
    case 'Improvement': return 'badge-medium';
    default: return 'badge-medium';
  }
}

function getGroupIcon(group) {
  switch (group) {
    case 'Vulnerability': return 'fa-shield-halved';
    case 'Upgrade': return 'fa-rocket';
    case 'Failures': return 'fa-burst';
    case 'Errors': return 'fa-triangle-exclamation';
    case 'Improvement': return 'fa-lightbulb';
    default: return 'fa-circle-info';
  }
}

function escapeHtml(text) {
  if (text === null || text === undefined) return '';
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}


// Playbook content is untrusted. Build text nodes and DOM properties only.
function playbookNode(tag, text, className = '') {
  const node = document.createElement(tag);
  node.textContent = String(text ?? '');
  if (className) node.className = className;
  return node;
}

async function playbookResponse(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.error === 'string' ? data.error : 'Playbook request failed.');
  return data;
}

function playbookMessage(message) {
  const target = document.getElementById('playbook-message');
  if (target) target.textContent = message;
}

let playbookLoadPending = false;
let playbookSettingsLoaded = false;
async function loadPlaybooks() {
  if (playbookLoadPending) return;
  playbookLoadPending = true;
  try {
    const status = await playbookResponse(await apiFetch('/api/v1/playbooks/status'));
    renderPlaybookStatus(status);
    const list = await playbookResponse(await apiFetch('/api/v1/playbooks?limit=256'));
    renderPlaybookCatalog(list.playbooks || []);
    if (!playbookSettingsLoaded) {
      const settings = await playbookResponse(await apiFetch('/api/v1/playbooks/settings'));
      fillPlaybookSettings(settings);
    }
  } catch (err) {
    document.getElementById('playbook-catalog').replaceChildren(playbookNode('p', err.message));
  } finally {
    playbookLoadPending = false;
  }
}

function renderPlaybookStatus(status) {
  const counts = status.catalog || {};
  document.getElementById('playbook-status').textContent = `${status.available ? 'Available' : (status.reason || 'Unavailable')} · ${counts.active_playbooks || 0} active · ${counts.review_playbooks || 0} in review · ${counts.playbooks || 0} total`;
  document.getElementById('playbook-provider').textContent = `Provider: ${status.provider || 'Unavailable'} · Model: ${status.model || 'Unavailable'}`;
  const tasks = document.getElementById('playbook-task-usage');
  tasks.replaceChildren();
  for (const [name, task] of Object.entries(status.tasks || {})) {
    const usage = task.token_usage;
    const text = usage ? `${usage.input_tokens} input / ${usage.output_tokens} output / ${usage.total_tokens} total tokens` : 'Token usage: Unavailable';
    tasks.append(playbookNode('p', `${name}: ${task.calls || 0} calls, ${task.errors || 0} errors · ${text} · ${task.usage_unavailable_calls || 0} calls with usage unavailable`));
  }
  const outcomes = document.getElementById('playbook-outcomes');
  outcomes.replaceChildren();
  const entries = Object.entries(status.outcomes || {});
  if (!entries.length) outcomes.append(playbookNode('p', 'No resolution, learning, or guardrail outcomes recorded.'));
  for (const [name, count] of entries) outcomes.append(playbookNode('p', `${name}: ${count}`));
}

function renderPlaybookCatalog(playbooks) {
  const target = document.getElementById('playbook-catalog');
  target.replaceChildren();
  if (!playbooks.length) target.append(playbookNode('p', 'No playbooks yet. Import a runbook to create a review draft.'));
  for (const item of playbooks) {
    const card = playbookNode('article', '', 'card p-5');
    card.append(playbookNode('h3', item.title || item.id, 'font-semibold text-white'));
    card.append(playbookNode('p', `${item.id} · version ${item.version} · ${item.lifecycle} · confidence ${item.confidence}`, 'text-xs text-gray-400'));
    card.append(playbookNode('p', item.summary, 'text-sm mt-2'));
    const detail = playbookNode('details', '', 'mt-2');
    detail.append(playbookNode('summary', 'Review steps, evidence, and provenance'));
    detail.append(playbookNode('pre', JSON.stringify({source_ids: item.source_ids || [], lineage: item.lineage || [], applicability: item.applicability || [], steps: item.steps || [], evidence: item.evidence || [], preconditions: item.preconditions || [], postconditions: item.postconditions || [], unknowns: item.unknowns || [], canonical_hash: item.canonical_hash}, null, 2), 'playbook-details'));
    card.append(detail);
    const actions = playbookNode('div', '', 'playbook-actions');
    const allowed = item.lifecycle === 'NORMALIZED' ? [['review', 'Submit for review']] : item.lifecycle === 'REVIEW' ? [['approve', 'Activate'], ['reject', 'Reject']] : item.lifecycle === 'ACTIVE' ? [['retire', 'Retire']] : [];
    for (const [action, label] of allowed) {
      const button = playbookNode('button', label);
      button.type = 'button';
      button.dataset.action = 'playbook-transition';
      button.dataset.playbookId = item.id;
      button.dataset.version = String(item.version);
      button.dataset.transition = action;
      actions.append(button);
    }
    card.append(actions);
    target.append(card);
  }
}

async function transitionPlaybook(button) {
  button.disabled = true;
  try {
    const id = encodeURIComponent(button.dataset.playbookId);
    const action = encodeURIComponent(button.dataset.transition);
    await playbookResponse(await apiFetch(`/api/v1/playbooks/${id}/${action}`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({version: Number(button.dataset.version)})}));
    playbookMessage('Playbook state updated.');
    await loadPlaybooks();
  } catch (err) { playbookMessage(err.message); }
  finally { button.disabled = false; }
}

function fillPlaybookSettings(settings) {
  const form = document.getElementById('playbook-settings-form');
  for (const [name, value] of Object.entries(settings)) {
    const input = form.elements.namedItem(name);
    if (!input) continue;
    if (input.type === 'checkbox') input.checked = Boolean(value);
    else input.value = Array.isArray(value) ? value.join(', ') : String(value);
  }
  document.getElementById('playbook-settings-fields').disabled = false;
  playbookSettingsLoaded = true;
}

async function handlePlaybookSubmit(event) {
  const form = event.target;
  if (form.id !== 'playbook-import-form' && form.id !== 'playbook-settings-form') return;
  event.preventDefault();
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const values = new FormData(form);
    if (form.id === 'playbook-import-form') {
      const body = {content: values.get('content'), media_type: values.get('media_type'), origin: values.get('origin')};
      const result = await playbookResponse(await apiFetch('/api/v1/playbooks/import', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)}));
      playbookMessage(`${result.duplicate ? 'Existing version found.' : 'Imported for review.'} Guardrails: ${JSON.stringify(result.guardrails || {})}`);
      form.elements.namedItem('content').value = '';
    } else {
      const body = {enabled: values.has('enabled'), allow_cluster_scoped: values.has('allow_cluster_scoped'), learning_mode: values.get('learning_mode')};
      for (const name of ['min_confidence', 'max_steps', 'max_source_bytes', 'max_total_text_bytes']) body[name] = Number(values.get(name));
      for (const name of ['allowed_actions', 'allowed_namespaces', 'allowed_kinds']) body[name] = String(values.get(name) || '').split(',').map(value => value.trim()).filter(Boolean);
      const settings = await playbookResponse(await apiFetch('/api/v1/playbooks/settings', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)}));
      fillPlaybookSettings(settings);
      playbookMessage('Playbook settings updated for this running service.');
    }
    await loadPlaybooks();
  } catch (err) { playbookMessage(err.message); }
  finally { submit.disabled = false; }
}
