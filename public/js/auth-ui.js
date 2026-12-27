'use strict';

(function initDiscreetAuth() {
  const modal = document.getElementById('accessModal');
  const closeBtn = document.getElementById('accessModalClose');
  const form = document.getElementById('accessForm');
  const passcodeInput = document.getElementById('passcodeInput');
  const toggleBtn = document.getElementById('togglePasscodeVis');
  const errorBox = document.getElementById('accessError');
  const submitBtn = document.getElementById('accessSubmitBtn');
  const footerTrigger = document.getElementById('footerTrigger');

  if (!modal || !form || !passcodeInput) return;

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove('is-hidden');
  }

  function clearError() {
    errorBox.textContent = '';
    errorBox.classList.add('is-hidden');
  }

  async function openAccessModal() {
    clearError();
    passcodeInput.value = '';
    passcodeInput.type = 'password';
    if (toggleBtn) toggleBtn.textContent = 'Show';

    // Check if an authenticated server session is already active
    try {
      const res = await fetch('/api/auth/session', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (res.ok) {
        const data = await res.json();
        if (data && data.authenticated) {
          window.location.assign('/vault');
          return;
        }
      }
    } catch (_) {
      // Proceed to display passcode prompt cleanly
    }

    window.VaultUI.openModal('accessModal');
    setTimeout(() => passcodeInput.focus(), 60);
  }

  function closeAccessModal() {
    passcodeInput.value = '';
    clearError();
    window.VaultUI.closeModal('accessModal');
  }

  // Discreet trigger #1: Ctrl+Shift+K (or Cmd+Shift+K)
  document.addEventListener('keydown', (event) => {
    const isModifier = event.ctrlKey || event.metaKey;
    if (isModifier && event.shiftKey && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openAccessModal();
      return;
    }
    if (event.key === 'Escape' && !modal.classList.contains('is-hidden')) {
      closeAccessModal();
    }
  });

  // Discreet trigger #2: 5 clicks on footer © symbol within 3 seconds
  let clickTimes = [];
  if (footerTrigger) {
    footerTrigger.addEventListener('click', () => {
      const now = Date.now();
      clickTimes = clickTimes.filter((t) => now - t < 3000);
      clickTimes.push(now);
      if (clickTimes.length >= 5) {
        clickTimes = [];
        openAccessModal();
      }
    });
  }

  if (closeBtn) {
    closeBtn.addEventListener('click', closeAccessModal);
  }

  modal.addEventListener('click', (event) => {
    if (event.target === modal) closeAccessModal();
  });

  if (toggleBtn) {
    toggleBtn.addEventListener('click', () => {
      const show = passcodeInput.type === 'password';
      passcodeInput.type = show ? 'text' : 'password';
      toggleBtn.textContent = show ? 'Hide' : 'Show';
    });
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearError();

    const passcode = passcodeInput.value;
    if (!passcode || passcode.length < 1) {
      showError('Please enter your master passcode.');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'Verifying...';

    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'SecretVault',
        },
        body: JSON.stringify({ passcode }),
      });

      const payload = await response.json().catch(() => ({}));
      passcodeInput.value = '';

      if (!response.ok) {
        showError(payload.error || 'Authentication failed. Invalid credentials.');
        return;
      }

      if (payload.authenticated) {
        window.location.assign(payload.redirectTo || '/vault');
      } else {
        showError('Authentication failed. Invalid credentials.');
      }
    } catch (_) {
      showError('Unable to reach authentication server. Please try again.');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Unlock Archive';
    }
  });
})();
