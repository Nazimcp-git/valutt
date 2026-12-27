'use strict';

window.VaultUI = (function createVaultUI() {
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined) continue;
      if (key === 'className') {
        node.className = value;
      } else if (key === 'text') {
        node.textContent = String(value);
      } else if (key.startsWith('data-')) {
        node.setAttribute(key, String(value));
      } else if (key === 'disabled' || key === 'required' || key === 'checked' || key === 'selected') {
        node[key] = Boolean(value);
      } else if (['type', 'placeholder', 'id', 'name', 'href', 'title', 'aria-label', 'role', 'value', 'max', 'min', 'controls', 'src', 'alt', 'autocomplete'].includes(key)) {
        node.setAttribute(key, String(value));
      }
    }
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined) continue;
      if (typeof child === 'string' || typeof child === 'number') {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatBytes(bytes) {
    const num = Number(bytes) || 0;
    if (num < 1024) return `${num} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = num / 1024;
    let idx = 0;
    while (value >= 1024 && idx < units.length - 1) {
      value /= 1024;
      idx += 1;
    }
    return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[idx]}`;
  }

  function formatDate(timestamp) {
    if (!timestamp) return '—';
    const d = new Date(timestamp);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  function formatDateTime(timestamp) {
    if (!timestamp) return '—';
    const d = new Date(timestamp);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  }

  function showToast(message, variant = 'info') {
    const region = document.getElementById('toastRegion');
    if (!region) return;
    const toast = el('div', {
      className: `toast${variant === 'success' ? ' is-success' : variant === 'error' ? ' is-error' : ''}`,
      text: message,
    });
    region.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  function openModal(modalId) {
    const node = document.getElementById(modalId);
    if (node) node.classList.remove('is-hidden');
  }

  function closeModal(modalId) {
    const node = document.getElementById(modalId);
    if (node) node.classList.add('is-hidden');
  }

  return {
    el,
    clear,
    formatBytes,
    formatDate,
    formatDateTime,
    showToast,
    openModal,
    closeModal,
  };
})();
