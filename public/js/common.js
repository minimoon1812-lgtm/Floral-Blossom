// Shared UI controls: Theme (Light/Dark), Per-Page Text Size, Page Up/Down, Cart Badge, Idle Auto-Logout
window.FloralUI = (() => {
  const THEME_KEY = 'fb_theme';
  const CART_KEY = 'fb_cart';
  const PAGE_SCALE_KEY = `fb_font_scale:${window.location.pathname}`;

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // 1. Light / Dark Mode
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
    const btn = document.getElementById('themeToggleBtn');
    if (btn) btn.textContent = theme === 'dark' ? '☀️ Light' : '🌙 Dark';
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_KEY) || 'light';
    applyTheme(saved);
    const btn = document.getElementById('themeToggleBtn');
    if (btn) {
      btn.addEventListener('click', () => {
        const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        applyTheme(next);
      });
    }
  }

  // 2. Per-Page Text Size Increase / Decrease (ONLY affects current page, not Ctrl+ zoom)
  function applyPageFontScale(scale) {
    const clamped = Math.min(1.35, Math.max(0.8, Number(scale) || 1));
    sessionStorage.setItem(PAGE_SCALE_KEY, String(clamped));
    document.documentElement.style.setProperty('--page-font-scale', String(clamped));
    const label = document.getElementById('fontScaleLabel');
    if (label) label.textContent = `${Math.round(clamped * 100)}%`;
  }

  function initPerPageFontControls() {
    const saved = Number(sessionStorage.getItem(PAGE_SCALE_KEY)) || 1;
    applyPageFontScale(saved);

    const decBtn = document.getElementById('fontDecreaseBtn');
    const resetBtn = document.getElementById('fontResetBtn');
    const incBtn = document.getElementById('fontIncreaseBtn');

    if (decBtn) {
      decBtn.addEventListener('click', () => {
        const cur = Number(sessionStorage.getItem(PAGE_SCALE_KEY)) || 1;
        applyPageFontScale((cur - 0.08).toFixed(2));
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener('click', () => applyPageFontScale(1));
    }
    if (incBtn) {
      incBtn.addEventListener('click', () => {
        const cur = Number(sessionStorage.getItem(PAGE_SCALE_KEY)) || 1;
        applyPageFontScale((cur + 0.08).toFixed(2));
      });
    }
  }

  // 3. Page Up & Page Down Floating Buttons
  function initPageUpDownButtons() {
    if (document.getElementById('pageNavFloat')) return;
    const nav = document.createElement('div');
    nav.id = 'pageNavFloat';
    nav.className = 'page-nav-float';
    nav.setAttribute('aria-label', 'Page scroll controls');
    nav.innerHTML = `
      <button type="button" id="pageUpBtn" aria-label="Scroll page up" title="Page Up / Top">↑ Up</button>
      <button type="button" id="pageDownBtn" aria-label="Scroll page down" title="Page Down / Bottom">↓ Down</button>
    `;
    document.body.appendChild(nav);

    document.getElementById('pageUpBtn').addEventListener('click', () => {
      if (window.scrollY > window.innerHeight * 0.9) {
        window.scrollBy({ top: -Math.round(window.innerHeight * 0.8), behavior: 'smooth' });
      } else {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    });

    document.getElementById('pageDownBtn').addEventListener('click', () => {
      const remaining = document.documentElement.scrollHeight - (window.scrollY + window.innerHeight);
      if (remaining > 40) {
        window.scrollBy({ top: Math.round(window.innerHeight * 0.8), behavior: 'smooth' });
      } else {
        window.scrollTo({ top: document.documentElement.scrollHeight, behavior: 'smooth' });
      }
    });
  }

  // 4. Shopping Cart Helpers
  function getCart() {
    try {
      return JSON.parse(localStorage.getItem(CART_KEY) || '[]');
    } catch {
      return [];
    }
  }

  function saveCart(cart) {
    localStorage.setItem(CART_KEY, JSON.stringify(cart));
    updateCartBadge();
  }

  function updateCartBadge() {
    const count = getCart().reduce((s, i) => s + (i.qty || 1), 0);
    const badge = document.getElementById('cartCountBadge');
    if (badge) badge.textContent = String(count);
  }

  // 5. Idle Auto-Logout Watcher (depends on topic type: browsing 10m, checkout 5m, admin 3m)
  function startIdleAutoLogout({ isAdmin = false, topicType = 'browsing', onLogoutRedirect }) {
    const sessionUrl = isAdmin ? '/api/admin/session' : '/api/auth/session';
    const logoutUrl = isAdmin ? '/api/admin/logout' : '/api/auth/logout';
    let remainingSec = 0;
    let totalTimeoutSec = 600;
    let activeUser = null;
    let lastPing = Date.now();
    let timerId = null;

    async function syncTopic() {
      if (!isAdmin && topicType === 'checkout') {
        await fetch('/api/auth/topic', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ topicType: 'checkout' })
        }).catch(() => {});
      }
    }

    async function checkSession(pingServer = false) {
      try {
        const res = await fetch(`${sessionUrl}?ping=${pingServer ? '1' : '0'}`);
        const data = await res.json();
        if (!data.authenticated) {
          if (data.autoLoggedOut && onLogoutRedirect) {
            onLogoutRedirect('You were automatically logged out due to inactivity.');
          }
          renderAuthNav(null);
          return null;
        }
        activeUser = data.user;
        totalTimeoutSec = Math.round((data.timeoutMs || 600000) / 1000);
        remainingSec = Math.round((data.remainingMs || data.timeoutMs) / 1000);
        renderAuthNav(data.user, data.topicType);
        return data;
      } catch {
        return null;
      }
    }

    function renderAuthNav(user, activeTopic) {
      const slot = document.getElementById('authNavSlot');
      if (!slot) return;
      if (!user) {
        if (isAdmin) {
          slot.innerHTML = `<a class="btn btn-outline btn-sm" href="/admin/login">Admin Login</a>`;
        } else {
          slot.innerHTML = `
            <a class="btn btn-outline btn-sm" href="/login">Login</a>
            <a class="btn btn-primary btn-sm" href="/signup">Sign Up</a>
          `;
        }
        return;
      }
      const mins = String(Math.floor(remainingSec / 60)).padStart(2, '0');
      const secs = String(remainingSec % 60).padStart(2, '0');
      slot.innerHTML = `
        <span class="session-pill" title="Idle auto-logout timer (${escapeHtml(activeTopic || topicType)})">
          🔒 ${escapeHtml(user.username)} • <span id="idleClock">${mins}:${secs}</span>
        </span>
        ${!isAdmin ? '<a class="btn btn-outline btn-sm" href="/orders">My Orders</a>' : ''}
        <button type="button" id="logoutBtn" class="btn btn-outline btn-sm">Logout</button>
      `;
      const outBtn = document.getElementById('logoutBtn');
      if (outBtn) {
        outBtn.addEventListener('click', async () => {
          await fetch(logoutUrl, { method: 'POST' });
          window.location.href = isAdmin ? '/admin/login' : '/';
        });
      }
    }

    function resetIdleActivity() {
      if (!activeUser) return;
      remainingSec = totalTimeoutSec;
      const now = Date.now();
      if (now - lastPing > 20000) {
        lastPing = now;
        fetch(`${sessionUrl}?ping=1`).catch(() => {});
      }
    }

    ['mousemove', 'keydown', 'click', 'scroll'].forEach((evt) => {
      window.addEventListener(evt, resetIdleActivity, { passive: true });
    });

    (async () => {
      await syncTopic();
      const s = await checkSession(true);
      if (!s && isAdmin && onLogoutRedirect) {
        onLogoutRedirect('Please sign in via the separate Admin Login page.');
        return;
      }
      timerId = setInterval(async () => {
        if (!activeUser) return;
        remainingSec = Math.max(0, remainingSec - 1);
        const clk = document.getElementById('idleClock');
        if (clk) {
          const mins = String(Math.floor(remainingSec / 60)).padStart(2, '0');
          const secs = String(remainingSec % 60).padStart(2, '0');
          clk.textContent = `${mins}:${secs}`;
        }
        if (remainingSec <= 0) {
          clearInterval(timerId);
          await fetch(logoutUrl, { method: 'POST' }).catch(() => {});
          if (onLogoutRedirect) {
            onLogoutRedirect('Session timed out for your security (Auto-Logout).');
          } else {
            window.location.reload();
          }
        }
      }, 1000);
    })();
  }

  document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    initPerPageFontControls();
    initPageUpDownButtons();
    updateCartBadge();
  });

  return {
    escapeHtml,
    getCart,
    saveCart,
    updateCartBadge,
    startIdleAutoLogout
  };
})();
