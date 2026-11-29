const { LIMITS, GROQ_MODEL, UOS_LOCATION } = require('./config');
const { db, getSettingDecrypted } = require('./db');

function buildLocalFaqResponse(message) {
  const q = message.toLowerCase();

  // Pull live categories & featured products from SQLite so answers are always accurate
  const categories = db.prepare('SELECT name, icon FROM categories ORDER BY id ASC').all();
  const products = db
    .prepare('SELECT name, price, occasion, stock FROM products ORDER BY is_featured DESC, id ASC LIMIT 6')
    .all();

  if (/(deliver|shipping|time|fast|how long|area|sargodha|uos|location|map)/.test(q)) {
    return {
      reply: `Our Floral Blossom studio is located at **${UOS_LOCATION.name}** (${UOS_LOCATION.address}). Same-day delivery across Sargodha takes **60–90 minutes** for orders placed before 7:00 PM! You can view our live GPS map or share your live delivery pin on the Store Location & Checkout map.`,
      source: 'local-faq-engine'
    };
  }

  if (/(care|fresh|water|last|vase|keep|wilting|days)/.test(q)) {
    return {
      reply: 'To keep your bouquet fresh for **5–7 days**: 1) Trim stems diagonally (1 cm) under cool running water, 2) Remove leaves below the waterline, 3) Change vase water every 48 hours, and 4) Keep blooms away from direct sunlight or ripening fruit.',
      source: 'local-faq-engine'
    };
  }

  if (/(categor|type|flower|rose|orchid|plant|sell|available|catalog|price|how much)/.test(q)) {
    const catList = categories.map((c) => `${c.icon} ${c.name}`).join(', ');
    const prodList = products
      .map((p) => `• **${p.name}** — Rs. ${p.price.toLocaleString()} (${p.occasion})`)
      .join('\n');
    return {
      reply: `We currently offer these categories: ${catList}.\n\nPopular stems in stock:\n${prodList}\n\nUse the **Category, Price & Occasion Filters** in our Shop section to explore all arrangements!`,
      source: 'local-faq-engine'
    };
  }

  if (/(pay|cash|card|refund|cancel|order|receipt|signature)/.test(q)) {
    return {
      reply: 'We accept Cash on Delivery (COD) around Sargodha & UOS as well as online transfers. Every order generates a **cryptographically signed digital receipt (RSA-SHA256)** that you can verify in your account history. Free cancellation is available within 20 minutes of placing an order.',
      source: 'local-faq-engine'
    };
  }

  if (/(security|encrypt|password|privacy|safe|hack|ssl|https|cookie|logout)/.test(q)) {
    return {
      reply: 'Your privacy is protected with **Hybrid RSA-2048 OAEP + AES-256-GCM** credential encryption in transit, **PBKDF2-HMAC-SHA512** password hashing + AES-256-GCM encrypted database storage, **HttpOnly signed cookies**, parameterized SQL queries, and automatic idle logout!',
      source: 'local-faq-engine'
    };
  }

  if (/(wedding|birthday|anniversary|custom|gift|recommend|suggest|occasion)/.test(q)) {
    return {
      reply: 'For **Romance / Anniversary**, customers love our *Velvet Peony & Crimson Rose* (Rs. 4,800). For **Birthdays**, try the cheerful *Sunlit Meadow Pitcher* (Rs. 3,600). For **Housewarming**, the *Moonlight Phalaenopsis Orchid* (Rs. 5,400) blooms for weeks!',
      source: 'local-faq-engine'
    };
  }

  if (/(hi|hello|salam|assalam|hey|help)/.test(q)) {
    return {
      reply: `Assalam-o-Alaikum and welcome to **Floral Blossom**! 🌸 I can help you with bouquet recommendations, prices, delivery around **University of Sargodha (UOS)**, flower care tips, orders, and FAQ answers. What would you like to know?`,
      source: 'local-faq-engine'
    };
  }

  return {
    reply: `Thank you for asking Floral Blossom! 🌸 Here is what I can help with right away:\n• **Delivery & Live Map**: Same-day delivery from University of Sargodha (UOS)\n• **Categories**: ${categories.map((c) => c.name).join(', ')}\n• **Flower Care**: Trim stems every 2 days in cool water\n• **Orders & Security**: RSA-signed receipts & encrypted accounts\n\nAsk me about bouquets, prices, delivery, care tips, or occasions!`,
    source: 'local-faq-engine'
  };
}

async function askFloralAssistant(rawMessage) {
  const message = String(rawMessage || '').trim().slice(0, LIMITS.CHAT_MAX);
  if (!message) {
    return {
      reply: 'Please type a question about our flowers, delivery, care tips, or orders!',
      source: 'local-faq-engine',
      tokenBudget: LIMITS.GROQ_MAX_TOKENS
    };
  }

  const groqKey = process.env.GROQ_API_KEY || getSettingDecrypted('groq_api_key');
  if (!groqKey) {
    const local = buildLocalFaqResponse(message);
    return {
      ...local,
      mode: 'Resilient Offline FAQ Mode (No Groq key set — zero-crash fallback active)',
      tokenBudget: LIMITS.GROQ_MAX_TOKENS
    };
  }

  // Build compact catalog context so Groq answers accurately within 1000 tokens
  const categories = db.prepare('SELECT name FROM categories').all().map((c) => c.name);
  const products = db
    .prepare('SELECT name, price, occasion, stock FROM products LIMIT 12')
    .all()
    .map((p) => `${p.name} (Rs.${p.price}, ${p.occasion}, stock:${p.stock})`)
    .join('; ');

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 7000);

  try {
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${groqKey}`
      },
      body: JSON.stringify({
        model: GROQ_MODEL,
        max_tokens: LIMITS.GROQ_MAX_TOKENS,
        temperature: 0.4,
        messages: [
          {
            role: 'system',
            content: `You are Floral Blossom's friendly boutique florist FAQ assistant located at ${UOS_LOCATION.name}, Sargodha. Keep answers concise, warm, and accurate. Categories: ${categories.join(', ')}. Products: ${products}. Delivery is 60-90 min across Sargodha.`
          },
          { role: 'user', content: message }
        ]
      })
    });

    if (!response.ok) {
      throw new Error(`Groq HTTP ${response.status}`);
    }

    const data = await response.json();
    const text = data?.choices?.[0]?.message?.content?.trim();
    if (!text) throw new Error('Empty Groq response');

    return {
      reply: text,
      source: 'groq-api',
      mode: `Groq AI (${GROQ_MODEL}, max ${LIMITS.GROQ_MAX_TOKENS} tokens)`,
      tokenBudget: LIMITS.GROQ_MAX_TOKENS
    };
  } catch (err) {
    // Graceful crash-proof fallback! Never crash if Groq fails, times out, or hits token limits.
    const local = buildLocalFaqResponse(message);
    return {
      ...local,
      mode: `Fallback FAQ Mode (Groq unavailable: ${err.message})`,
      tokenBudget: LIMITS.GROQ_MAX_TOKENS
    };
  } finally {
    clearTimeout(timeout);
  }
}

module.exports = { askFloralAssistant };
