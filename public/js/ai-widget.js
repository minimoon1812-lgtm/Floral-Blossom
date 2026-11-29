// Resilient Floral Blossom AI FAQ Assistant (Groq API + Zero-Crash Fallback)
(() => {
  document.addEventListener('DOMContentLoaded', async () => {
    // Only attach on customer-facing pages (not admin login/dashboard)
    if (window.location.pathname.startsWith('/admin')) return;

    const launcher = document.createElement('button');
    launcher.type = 'button';
    launcher.className = 'ai-launcher';
    launcher.setAttribute('aria-label', 'Open Floral Blossom AI FAQ Assistant');
    launcher.textContent = '🌸 Floral AI Help';

    const panel = document.createElement('section');
    panel.className = 'ai-panel';
    panel.setAttribute('aria-label', 'Floral Blossom AI Assistant');
    panel.innerHTML = `
      <div class="ai-header">
        <div>
          <strong>🌸 Floral Blossom AI</strong>
          <div id="aiModeLabel" style="font-size:0.72rem;opacity:0.9;">Groq 1000-token + Crash-Safe FAQ</div>
        </div>
        <button type="button" id="aiCloseBtn" aria-label="Close AI assistant" style="background:none;border:none;color:#fff;font-size:1.2rem;cursor:pointer;">✕</button>
      </div>
      <div class="ai-messages" id="aiMessages">
        <div class="ai-msg bot">Assalam-o-Alaikum! Ask me anything about Floral Blossom bouquets, UOS Sargodha delivery, flower care, prices, or security!</div>
      </div>
      <div class="ai-chips">
        <button type="button" class="ai-chip" data-q="Where is your shop located and how fast is delivery?">Delivery & UOS Map</button>
        <button type="button" class="ai-chip" data-q="What categories and flower prices do you have?">Catalog & Prices</button>
        <button type="button" class="ai-chip" data-q="How do I keep my flowers fresh longer?">Care Tips</button>
        <button type="button" class="ai-chip" data-q="How is my login and password secured?">Security</button>
      </div>
      <form class="ai-input-row" id="aiChatForm">
        <input type="text" id="aiChatInput" maxlength="300" placeholder="Ask an FAQ (max 300 chars)..." aria-label="Ask Floral AI">
        <button type="submit" class="btn btn-sage btn-sm">Send</button>
      </form>
    `;

    document.body.appendChild(launcher);
    document.body.appendChild(panel);

    const messagesEl = document.getElementById('aiMessages');
    const modeLabel = document.getElementById('aiModeLabel');
    const inputEl = document.getElementById('aiChatInput');
    const formEl = document.getElementById('aiChatForm');

    try {
      const cfgRes = await fetch('/api/ai/config');
      const cfg = await cfgRes.json();
      modeLabel.textContent = cfg.hasGroqKey
        ? `Groq AI Active (1000-token cap + safe fallback)`
        : `Offline Smart FAQ Active (Groq-ready, zero-crash)`;
    } catch {
      // Keep default label
    }

    launcher.addEventListener('click', () => {
      panel.classList.toggle('open');
      if (panel.classList.contains('open')) inputEl.focus();
    });
    document.getElementById('aiCloseBtn').addEventListener('click', () => panel.classList.remove('open'));

    function appendMessage(text, who) {
      const div = document.createElement('div');
      div.className = `ai-msg ${who}`;
      div.textContent = text;
      messagesEl.appendChild(div);
      messagesEl.scrollTop = messagesEl.scrollHeight;
    }

    async function sendQuestion(q) {
      const text = q.trim();
      if (!text) return;
      appendMessage(text, 'user');
      inputEl.value = '';
      const typing = document.createElement('div');
      typing.className = 'ai-msg bot';
      typing.textContent = 'Thinking...';
      messagesEl.appendChild(typing);

      try {
        const res = await fetch('/api/ai/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: text })
        });
        const data = await res.json();
        typing.remove();
        appendMessage(data.reply || data.error || 'I am here to help with Floral Blossom!', 'bot');
        if (data.mode) modeLabel.textContent = data.mode;
      } catch {
        typing.remove();
        appendMessage(
          'Our Floral Studio at University of Sargodha (UOS) delivers fresh flowers within 60–90 minutes. Use the Shop filters to browse bouquets!',
          'bot'
        );
      }
    }

    formEl.addEventListener('submit', (e) => {
      e.preventDefault();
      sendQuestion(inputEl.value);
    });

    panel.querySelectorAll('.ai-chip').forEach((chip) => {
      chip.addEventListener('click', () => sendQuestion(chip.dataset.q || chip.textContent));
    });
  });
})();
