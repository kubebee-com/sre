const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

class ClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.listeners = {};
    this._attrs = {};
    this.attributes = new Proxy(this._attrs, {
      get: (target, prop) => (prop in target ? { name: String(prop), value: target[prop] } : undefined)
    });
    this.classList = new ClassList();
    this.textContent = '';
    this.value = '';
    this.hidden = false;
    this.focused = false;
  }
  set innerHTML(_) { throw new Error('untrusted HTML sink used'); }
  append(...children) { this.children.push(...children); }
  prepend(...children) { this.children.unshift(...children); }
  replaceChildren(...children) { this.children = [...children]; }
  setAttribute(key, value) { this._attrs[key] = String(value); }
  getAttribute(key) { return key in this._attrs ? this._attrs[key] : null; }
  removeAttribute(key) { delete this._attrs[key]; }
  addEventListener(event, listener) { this.listeners[event] = listener; }
  focus() { this.focused = true; }
}

async function main() {
  const elements = new Map();
  const getEl = id => {
    if (!elements.has(id)) elements.set(id, new Element('div'));
    return elements.get(id);
  };
  const docEl = new Element('html');
  const storage = new Map();
  const winListeners = {};
  let maintenanceRefreshes = 0;
  let maintenanceResets = 0;
  let lastReplacedUrl = '';

  const context = {
    console,
    URLSearchParams,
    Date,
    crypto: { randomUUID: () => 'req-1' },
    localStorage: {
      getItem: k => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k)
    },
    window: {
      location: { pathname: '/', search: '', hash: '#maintenance' },
      history: { replaceState: (_s, _t, url) => { lastReplacedUrl = url; } },
      addEventListener: (ev, fn) => { winListeners[ev] = fn; }
    },
    document: {
      documentElement: docEl,
      getElementById: getEl,
      createElement: tag => new Element(tag)
    },
    refreshMaintenance: () => { maintenanceRefreshes++; },
    resetMaintenanceState: () => { maintenanceResets++; },
    fetch: async p => ({
      ok: true,
      json: async () => (p === '/api/session' ? { principal: { id: 'admin', email: 'admin@example.test' }, csrf: 'tok' } : [])
    })
  };

  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../app.js'), 'utf8'), context);
  await new Promise(setImmediate);

  // 1. Deep-link #maintenance opens maintenance view & triggers refreshMaintenance
  assert.equal(getEl('view-maintenance').hidden, false);
  assert.equal(getEl('view-incidents').hidden, true);
  assert.equal(getEl('nav-maintenance').getAttribute('aria-current'), 'page');
  assert.equal(getEl('nav-incidents').getAttribute('aria-current'), null);
  assert.ok(maintenanceRefreshes >= 1, 'maintenance view triggers status/settings load');

  // 2. Clicking nav items switches views & syncs hash
  getEl('nav-approvals').listeners.click();
  assert.equal(getEl('view-approvals').hidden, false);
  assert.equal(getEl('view-maintenance').hidden, true);
  assert.equal(getEl('nav-approvals').getAttribute('aria-current'), 'page');
  assert.equal(lastReplacedUrl, '/#approvals');

  // 3. Keyboard navigation across left rail (ArrowDown, ArrowUp, Home, End)
  let prevented = false;
  getEl('nav-incidents').listeners.keydown({ key: 'ArrowDown', preventDefault: () => { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(getEl('nav-approvals').focused, true);

  getEl('nav-incidents').listeners.keydown({ key: 'End', preventDefault: () => {} });
  assert.equal(getEl('nav-health').focused, true);

  getEl('nav-health').listeners.keydown({ key: 'Home', preventDefault: () => {} });
  assert.equal(getEl('nav-incidents').focused, true);

  // 4. Mobile drawer toggle and Escape close
  getEl('nav-toggle').listeners.click();
  assert.equal(getEl('side-rail').classList.contains('is-open'), true);
  assert.equal(getEl('nav-toggle').getAttribute('aria-expanded'), 'true');
  assert.equal(getEl('rail-backdrop').hidden, false);

  winListeners.keydown({ key: 'Escape' });
  assert.equal(getEl('side-rail').classList.contains('is-open'), false);
  assert.equal(getEl('nav-toggle').getAttribute('aria-expanded'), 'false');
  assert.equal(getEl('rail-backdrop').hidden, true);
  assert.equal(getEl('nav-toggle').focused, true);

  // 5. Theme toggle cycles system -> light -> dark -> system
  getEl('theme-toggle').listeners.click();
  assert.equal(docEl.getAttribute('data-theme'), 'light');
  assert.equal(getEl('theme-label').textContent, 'Light');
  assert.equal(storage.get('kubebee-theme'), 'light');

  getEl('theme-toggle').listeners.click();
  assert.equal(docEl.getAttribute('data-theme'), 'dark');
  assert.equal(getEl('theme-label').textContent, 'Dark');
  assert.equal(storage.get('kubebee-theme'), 'dark');

  getEl('theme-toggle').listeners.click();
  assert.equal(docEl.getAttribute('data-theme'), null);
  assert.equal(getEl('theme-label').textContent, 'System');
  assert.equal(storage.has('kubebee-theme'), false);

  // 6. Logout resets maintenance state so prior session data never leaks
  await getEl('auth-logout').listeners.click();
  assert.equal(maintenanceResets, 1, 'logout clears maintenance state');

  console.log('UniFi navigation and theme UI contracts passed');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
