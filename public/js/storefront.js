(() => {
  const { escapeHtml, getCart, saveCart, startIdleAutoLogout } = window.FloralUI;

  const state = {
    category: 'all',
    occasion: 'all',
    search: '',
    maxPrice: 10000,
    sort: 'featured',
    products: [],
    categories: []
  };

  const UOS = { lat: 32.0740, lng: 72.6861, name: 'University of Sargodha (UOS)' };
  let mapInstance = null;
  let userMarker = null;
  let routeLine = null;
  let watchId = null;

  function haversineKm(lat1, lon1, lat2, lon2) {
    const toRad = (d) => (d * Math.PI) / 180;
    const R = 6371;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a =
      Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  }

  async function loadCategories() {
    const res = await fetch('/api/categories');
    const data = await res.json();
    state.categories = data.categories || [];
    renderCategoryPills();
    renderFooterCategories();
  }

  function renderCategoryPills() {
    const container = document.getElementById('categoryPills');
    if (!container) return;
    const buttons = [
      `<button type="button" class="pill-btn ${state.category === 'all' ? 'active' : ''}" data-cat="all">🌸 All Blooms</button>`
    ];
    for (const c of state.categories) {
      buttons.push(
        `<button type="button" class="pill-btn ${state.category === c.slug ? 'active' : ''}" data-cat="${escapeHtml(c.slug)}">${escapeHtml(c.icon)} ${escapeHtml(c.name)} (${c.product_count})</button>`
      );
    }
    container.innerHTML = buttons.join('');
    container.querySelectorAll('button').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.category = btn.dataset.cat;
        renderCategoryPills();
        loadProducts();
      });
    });
  }

  function renderFooterCategories() {
    const ul = document.getElementById('footerCategories');
    if (!ul) return;
    ul.innerHTML = state.categories
      .map(
        (c) =>
          `<li><a href="#catalog" data-footer-cat="${escapeHtml(c.slug)}">${escapeHtml(c.icon)} ${escapeHtml(c.name)}</a></li>`
      )
      .join('');
    ul.querySelectorAll('a').forEach((a) => {
      a.addEventListener('click', () => {
        state.category = a.dataset.footerCat;
        renderCategoryPills();
        loadProducts();
      });
    });
  }

  async function loadProducts() {
    const params = new URLSearchParams({
      category: state.category,
      occasion: state.occasion,
      search: state.search,
      maxPrice: String(state.maxPrice),
      sort: state.sort
    });
    const filterErrorEl = document.getElementById('filterError');
    try {
      const res = await fetch(`/api/products?${params.toString()}`);
      const data = await res.json();
      if (!res.ok) {
        filterErrorEl.textContent = data.error || 'Filter error.';
        return;
      }
      filterErrorEl.textContent = '';
      state.products = data.products || [];
      populateOccasions(data.occasions || []);
      renderProducts();
    } catch {
      filterErrorEl.textContent = 'Unable to load products right now.';
    }
  }

  function populateOccasions(occasions) {
    const sel = document.getElementById('occasionSelect');
    if (!sel) return;
    const current = state.occasion;
    const opts = ['<option value="all">All Occasions</option>'];
    for (const occ of occasions) {
      opts.push(`<option value="${escapeHtml(occ)}" ${current === occ ? 'selected' : ''}>${escapeHtml(occ)}</option>`);
    }
    sel.innerHTML = opts.join('');
  }

  function renderProducts() {
    const grid = document.getElementById('productGrid');
    const badge = document.getElementById('catalogCountBadge');
    if (badge) badge.textContent = `${state.products.length} Arrangement(s) Found`;
    if (!grid) return;

    if (state.products.length === 0) {
      grid.innerHTML = `
        <div class="card" style="grid-column:1/-1;text-align:center;padding:36px;">
          <h3>No arrangements match your current filters</h3>
          <p style="color:var(--text-muted);">Try clearing your search or adjusting the price &amp; category filters.</p>
        </div>
      `;
      return;
    }

    grid.innerHTML = state.products
      .map(
        (p) => `
      <article class="product-card">
        <img src="${escapeHtml(p.image_url)}" alt="${escapeHtml(p.name)}" loading="lazy" />
        <div class="product-body">
          <div class="product-meta">
            <span class="badge badge-sage">${escapeHtml(p.category_icon)} ${escapeHtml(p.category_name)}</span>
            <span class="badge badge-primary">${escapeHtml(p.occasion)}</span>
          </div>
          <h3 class="product-title">${escapeHtml(p.name)}</h3>
          <p class="product-desc">${escapeHtml(p.description)}</p>
          <div style="font-size:0.8rem;color:var(--text-muted);">
            Stock: <strong>${p.stock > 0 ? `${p.stock} available` : 'Out of stock'}</strong>
          </div>
          <div class="product-footer">
            <span class="price-tag">Rs. ${Number(p.price).toLocaleString()}</span>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-outline btn-sm view-detail-btn" data-id="${p.id}">Details</button>
              <button type="button" class="btn btn-primary btn-sm add-cart-btn" data-id="${p.id}" ${p.stock <= 0 ? 'disabled' : ''}>+ Cart</button>
            </div>
          </div>
        </div>
      </article>
    `
      )
      .join('');

    grid.querySelectorAll('.add-cart-btn').forEach((btn) => {
      btn.addEventListener('click', () => addToCart(Number(btn.dataset.id)));
    });
    grid.querySelectorAll('.view-detail-btn').forEach((btn) => {
      btn.addEventListener('click', () => openProductModal(Number(btn.dataset.id)));
    });
  }

  function addToCart(productId) {
    const product = state.products.find((p) => p.id === productId);
    if (!product) return;
    const cart = getCart();
    const existing = cart.find((i) => i.id === productId);
    if (existing) {
      if (existing.qty < product.stock) existing.qty += 1;
    } else {
      cart.push({
        id: product.id,
        name: product.name,
        price: product.price,
        image_url: product.image_url,
        qty: 1
      });
    }
    saveCart(cart);
    renderCartDrawer();
    openCartDrawer();
  }

  function renderCartDrawer() {
    const list = document.getElementById('cartItemsList');
    const subtotalEl = document.getElementById('cartSubtotalLabel');
    const cart = getCart();

    if (cart.length === 0) {
      list.innerHTML = `<p style="color:var(--text-muted);text-align:center;margin-top:40px;">Your cart is currently empty. Add fresh blooms from our catalog!</p>`;
      subtotalEl.textContent = 'Rs. 0';
      return;
    }

    let total = 0;
    list.innerHTML = cart
      .map((item) => {
        total += item.price * item.qty;
        return `
        <div class="cart-row">
          <div>
            <strong>${escapeHtml(item.name)}</strong>
            <div style="font-size:0.82rem;color:var(--text-muted);">Rs. ${item.price.toLocaleString()} each</div>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn btn-outline btn-sm cart-dec" data-id="${item.id}">-</button>
            <span>${item.qty}</span>
            <button type="button" class="btn btn-outline btn-sm cart-inc" data-id="${item.id}">+</button>
            <button type="button" class="btn btn-danger btn-sm cart-rem" data-id="${item.id}" aria-label="Remove item">✕</button>
          </div>
        </div>
      `;
      })
      .join('');
    subtotalEl.textContent = `Rs. ${total.toLocaleString()}`;

    list.querySelectorAll('.cart-dec').forEach((b) =>
      b.addEventListener('click', () => updateCartQty(Number(b.dataset.id), -1))
    );
    list.querySelectorAll('.cart-inc').forEach((b) =>
      b.addEventListener('click', () => updateCartQty(Number(b.dataset.id), 1))
    );
    list.querySelectorAll('.cart-rem').forEach((b) =>
      b.addEventListener('click', () => removeCartItem(Number(b.dataset.id)))
    );
  }

  function updateCartQty(id, delta) {
    const cart = getCart();
    const item = cart.find((i) => i.id === id);
    if (!item) return;
    item.qty += delta;
    if (item.qty <= 0) {
      saveCart(cart.filter((i) => i.id !== id));
    } else {
      saveCart(cart);
    }
    renderCartDrawer();
  }

  function removeCartItem(id) {
    saveCart(getCart().filter((i) => i.id !== id));
    renderCartDrawer();
  }

  function openCartDrawer() {
    renderCartDrawer();
    document.getElementById('cartBackdrop').classList.add('open');
    document.getElementById('cartDrawer').classList.add('open');
  }
  function closeCartDrawer() {
    document.getElementById('cartBackdrop').classList.remove('open');
    document.getElementById('cartDrawer').classList.remove('open');
  }

  function openProductModal(id) {
    const p = state.products.find((x) => x.id === id);
    if (!p) return;
    const modal = document.getElementById('productModal');
    document.getElementById('modalTitle').textContent = p.name;
    document.getElementById('modalBody').innerHTML = `
      <img src="${escapeHtml(p.image_url)}" alt="${escapeHtml(p.name)}" style="width:100%;height:260px;object-fit:cover;border-radius:12px;margin-bottom:14px;" />
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
        <span class="badge badge-sage">${escapeHtml(p.category_icon)} ${escapeHtml(p.category_name)}</span>
        <span class="badge badge-primary">${escapeHtml(p.occasion)}</span>
        <span class="badge badge-success">Stock: ${p.stock}</span>
      </div>
      <p>${escapeHtml(p.description)}</p>
      <div class="alert alert-info">
        <strong>🌿 Florist Care Tip:</strong> ${escapeHtml(p.care_tip)}
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;">
        <strong class="price-tag" style="font-size:1.3rem;">Rs. ${Number(p.price).toLocaleString()}</strong>
        <button type="button" id="modalAddCartBtn" class="btn btn-primary" ${p.stock <= 0 ? 'disabled' : ''}>Add to Cart</button>
      </div>
    `;
    modal.classList.add('open');
    document.getElementById('modalAddCartBtn').addEventListener('click', () => {
      addToCart(p.id);
      modal.classList.remove('open');
    });
  }

  // Live Map (Leaflet + University of Sargodha Default + Live Geolocation Tracking)
  function initLiveMap() {
    const mapContainer = document.getElementById('live-map');
    if (!mapContainer) return;

    if (typeof window.L === 'undefined') {
      mapContainer.innerHTML = `
        <iframe title="University of Sargodha Map" style="width:100%;height:360px;border:0;border-radius:14px;"
          src="https://www.openstreetmap.org/export/embed.html?bbox=72.670%2C32.060%2C72.705%2C32.090&layer=mapnik&marker=${UOS.lat}%2C${UOS.lng}">
        </iframe>
      `;
      return;
    }

    mapInstance = window.L.map('live-map').setView([UOS.lat, UOS.lng], 15);
    window.L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 19
    }).addTo(mapInstance);

    const uosMarker = window.L.marker([UOS.lat, UOS.lng]).addTo(mapInstance);
    uosMarker.bindPopup(`<strong>🌸 Floral Blossom Studio</strong><br>${UOS.name}<br>Live Dispatch Hub`).openPopup();

    document.getElementById('centerUosBtn').addEventListener('click', () => {
      mapInstance.setView([UOS.lat, UOS.lng], 15);
      uosMarker.openPopup();
    });

    document.getElementById('shareLiveLocationBtn').addEventListener('click', () => {
      const box = document.getElementById('liveDistanceBox');
      const readout = document.getElementById('coordReadout');
      if (!navigator.geolocation) {
        box.textContent = 'Geolocation not supported by this browser. Remaining centered on University of Sargodha (UOS).';
        return;
      }
      box.textContent = 'Acquiring live GPS coordinates...';
      if (watchId !== null) navigator.geolocation.clearWatch(watchId);
      watchId = navigator.geolocation.watchPosition(
        (pos) => {
          const { latitude, longitude } = pos.coords;
          readout.textContent = `${latitude.toFixed(4)}° N, ${longitude.toFixed(4)}° E (Live)`;
          if (!userMarker) {
            userMarker = window.L.marker([latitude, longitude]).addTo(mapInstance);
          } else {
            userMarker.setLatLng([latitude, longitude]);
          }
          userMarker.bindPopup('<strong>📍 Your Live Location</strong>').openPopup();

          if (routeLine) mapInstance.removeLayer(routeLine);
          routeLine = window.L.polyline(
            [
              [UOS.lat, UOS.lng],
              [latitude, longitude]
            ],
            { color: '#9e344e', weight: 3, dashArray: '6, 6' }
          ).addTo(mapInstance);

          const dist = haversineKm(UOS.lat, UOS.lng, latitude, longitude);
          const eta = Math.max(15, Math.round(15 + dist * 4));
          box.innerHTML = `<strong>Live GPS Active!</strong> Distance from UOS Studio: <strong>${dist.toFixed(2)} km</strong> • Est. Delivery: <strong>${eta} mins</strong>.`;
          mapInstance.fitBounds(routeLine.getBounds(), { padding: [40, 40] });
        },
        () => {
          box.textContent = 'Location permission declined — using default University of Sargodha (UOS) studio location.';
        },
        { enableHighAccuracy: true }
      );
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    startIdleAutoLogout({ isAdmin: false, topicType: 'browsing' });

    const searchInput = document.getElementById('searchInput');
    const searchCounter = document.getElementById('searchCounter');
    let searchTimer = null;
    searchInput.addEventListener('input', () => {
      const val = searchInput.value;
      searchCounter.textContent = `${val.length} / 60`;
      searchCounter.classList.toggle('over', val.length >= 60);
      state.search = val;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(loadProducts, 180);
    });

    document.getElementById('occasionSelect').addEventListener('change', (e) => {
      state.occasion = e.target.value;
      loadProducts();
    });

    const priceRange = document.getElementById('maxPriceRange');
    const priceLabel = document.getElementById('maxPriceLabel');
    priceRange.addEventListener('input', () => {
      state.maxPrice = Number(priceRange.value);
      priceLabel.textContent = `Rs. ${state.maxPrice.toLocaleString()}`;
      loadProducts();
    });

    document.getElementById('sortSelect').addEventListener('change', (e) => {
      state.sort = e.target.value;
      loadProducts();
    });

    document.getElementById('resetFiltersBtn').addEventListener('click', () => {
      state.category = 'all';
      state.occasion = 'all';
      state.search = '';
      state.maxPrice = 10000;
      state.sort = 'featured';
      searchInput.value = '';
      searchCounter.textContent = '0 / 60';
      priceRange.value = '10000';
      priceLabel.textContent = 'Rs. 10,000';
      document.getElementById('sortSelect').value = 'featured';
      renderCategoryPills();
      loadProducts();
    });

    document.getElementById('openCartBtn').addEventListener('click', openCartDrawer);
    document.getElementById('closeCartBtn').addEventListener('click', closeCartDrawer);
    document.getElementById('cartBackdrop').addEventListener('click', closeCartDrawer);
    document.getElementById('closeModalBtn').addEventListener('click', () =>
      document.getElementById('productModal').classList.remove('open')
    );

    loadCategories();
    loadProducts();
    initLiveMap();
  });
})();
