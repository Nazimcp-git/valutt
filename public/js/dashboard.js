'use strict';

(function initDashboard() {
  const { el, clear, formatDateTime, showToast } = window.VaultUI;

  // CSRF token lives strictly in memory — NEVER stored in localStorage/sessionStorage
  let csrfToken = '';
  let currentView = 'dashboard';
  let currentFolderFilter = '';
  let searchDebounce = null;

  const VIEW_META = {
    dashboard: { title: 'Dashboard', sub: 'Private cloud vault overview' },
    all: { title: 'All Files', sub: 'Every active encrypted object in your archive' },
    recent: { title: 'Recently Uploaded', sub: 'Newest additions first' },
    favorites: { title: 'Favorites', sub: 'Your starred items' },
    documents: { title: 'Documents', sub: 'PDFs, office files, archives, and data sheets' },
    images: { title: 'Images', sub: 'Private photos and graphics' },
    videos: { title: 'Videos', sub: 'Private video files' },
    notes: { title: 'Text Notes', sub: 'Secure plain-text notes stored as private .txt files' },
    folders: { title: 'Folders', sub: 'Organize your private archive' },
    trash: { title: 'Trash', sub: 'Restore or permanently remove deleted files' },
    storage: { title: 'Storage Statistics', sub: 'Server-verified 10 GB quota accounting' },
    settings: { title: 'Settings & Audit Log', sub: 'Passcode management and security events' },
  };

  async function request(url, { method = 'GET', body = null, isFormData = false } = {}) {
    const headers = {};
    if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    let fetchBody;
    if (body !== null) {
      if (isFormData) {
        fetchBody = body;
      } else {
        headers['Content-Type'] = 'application/json';
        fetchBody = JSON.stringify(body);
      }
    }

    const res = await fetch(url, {
      method,
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      body: fetchBody,
    });

    if (res.status === 401) {
      window.location.assign('/');
      throw new Error('Session expired.');
    }

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status}).`);
    }
    return data;
  }

  const api = { request };
  window.VaultFiles.setApi(api);
  window.VaultNotes.setApi(api);

  function resolveInitialViewFromPath() {
    const pathname = window.location.pathname.replace(/\/+$/, '') || '/vault';
    if (pathname.startsWith('/folders/')) {
      currentFolderFilter = pathname.slice('/folders/'.length);
      return 'all';
    }
    const map = {
      '/vault': 'dashboard',
      '/dashboard': 'dashboard',
      '/files': 'all',
      '/recent': 'recent',
      '/favorites': 'favorites',
      '/documents': 'documents',
      '/images': 'images',
      '/videos': 'videos',
      '/notes': 'notes',
      '/folders': 'folders',
      '/trash': 'trash',
      '/storage': 'storage',
      '/settings': 'settings',
    };
    return map[pathname] || 'dashboard';
  }

  function showOnlySection(sectionId) {
    document.querySelectorAll('.vault-section').forEach((sec) => {
      sec.classList.toggle('is-hidden', sec.id !== sectionId);
    });
  }

  async function refreshStorage() {
    const stats = await request('/api/storage/stats');
    window.VaultStorage.renderStorageUI(stats);
  }

  async function refreshFolders() {
    const data = await request('/api/folders');
    window.VaultFiles.renderFolders(data.folders || [], {
      onOpenFolder: (folderId) => {
        currentFolderFilter = folderId;
        const sel = document.getElementById('folderFilterSelect');
        if (sel) sel.value = folderId;
        switchView('all');
      },
      onChanged: async () => {
        await refreshFolders();
        await refreshStorage();
      },
    });
  }

  async function refreshFiles() {
    const q = (document.getElementById('vaultSearchInput')?.value || '').trim();
    const params = new URLSearchParams({ view: currentView });
    if (currentFolderFilter && currentView !== 'trash') {
      params.set('folderId', currentFolderFilter);
    }
    if (q) params.set('q', q);

    const data = await request(`/api/files?${params.toString()}`);
    window.VaultFiles.renderFilesList(data.files || [], {
      view: currentView,
      onChanged: async () => {
        await refreshFiles();
        await refreshStorage();
        await refreshFolders();
      },
    });
  }

  async function refreshSecurityEvents() {
    const tbody = document.getElementById('securityEventsBody');
    if (!tbody) return;
    const data = await request('/api/auth/events?limit=40');
    clear(tbody);
    const events = data.events || [];
    if (events.length === 0) {
      tbody.appendChild(el('tr', {}, [
        el('td', { text: 'No security events recorded yet.' }),
      ]));
      return;
    }
    for (const ev of events) {
      const sevClass = ev.severity === 'critical' ? 'sev-critical' : ev.severity === 'warn' ? 'sev-warn' : 'sev-info';
      tbody.appendChild(el('tr', {}, [
        el('td', { text: formatDateTime(ev.createdAt) }),
        el('td', { text: ev.eventType }),
        el('td', { className: sevClass, text: ev.severity }),
        el('td', { text: ev.ipAddress || '—' }),
        el('td', { text: ev.path || '—' }),
      ]));
    }
  }

  async function loadCurrentView() {
    const meta = VIEW_META[currentView] || VIEW_META.dashboard;
    document.getElementById('viewTitle').textContent = meta.title;
    document.getElementById('viewSubtitle').textContent = meta.sub;

    document.querySelectorAll('.side-link').forEach((btn) => {
      btn.classList.toggle('is-active', btn.getAttribute('data-view') === currentView);
    });

    if (currentView === 'dashboard') {
      showOnlySection('sectionDashboard');
      await refreshStorage();
      const recent = await request('/api/files?view=recent&limit=6');
      window.VaultFiles.renderRecentList(recent.files || []);
    } else if (currentView === 'folders') {
      showOnlySection('sectionFolders');
      await refreshFolders();
    } else if (currentView === 'notes') {
      showOnlySection('sectionNotes');
      await window.VaultNotes.refreshNotes();
    } else if (currentView === 'storage') {
      showOnlySection('sectionStorage');
      await refreshStorage();
    } else if (currentView === 'settings') {
      showOnlySection('sectionSettings');
      await refreshSecurityEvents();
    } else {
      showOnlySection('sectionFiles');
      await refreshFolders();
      await refreshFiles();
    }
  }

  async function switchView(nextView, { pushUrl = true } = {}) {
    currentView = VIEW_META[nextView] ? nextView : 'dashboard';
    if (pushUrl) {
      const pathMap = {
        dashboard: '/vault',
        all: '/files',
        recent: '/recent',
        favorites: '/favorites',
        documents: '/documents',
        images: '/images',
        videos: '/videos',
        notes: '/notes',
        folders: '/folders',
        trash: '/trash',
        storage: '/storage',
        settings: '/settings',
      };
      window.history.replaceState({}, '', pathMap[currentView] || '/vault');
    }
    document.getElementById('vaultSidebar')?.classList.remove('is-open');
    try {
      await loadCurrentView();
    } catch (err) {
      showToast(err.message || 'Unable to load view.', 'error');
    }
  }

  async function uploadSingleFile(file) {
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    if (currentFolderFilter && currentFolderFilter !== 'root') {
      formData.append('folderId', currentFolderFilter);
    }

    const uploadBtn = document.getElementById('uploadTriggerBtn');
    uploadBtn.disabled = true;
    uploadBtn.textContent = 'Uploading...';

    try {
      await request('/api/files/upload', { method: 'POST', body: formData, isFormData: true });
      showToast(`Uploaded "${file.name}" securely.`, 'success');
      await refreshStorage();
      if (['all', 'recent', 'documents', 'images', 'videos', 'favorites'].includes(currentView)) {
        await refreshFiles();
      } else if (currentView === 'dashboard') {
        await loadCurrentView();
      }
    } catch (err) {
      showToast(err.message || 'Upload failed.', 'error');
    } finally {
      uploadBtn.disabled = false;
      uploadBtn.textContent = 'Upload File';
    }
  }

  function bindGlobalEvents() {
    document.querySelectorAll('.side-link').forEach((btn) => {
      btn.addEventListener('click', () => {
        const view = btn.getAttribute('data-view');
        if (view !== 'all') currentFolderFilter = '';
        switchView(view);
      });
    });

    document.getElementById('mobileMenuBtn')?.addEventListener('click', () => {
      document.getElementById('vaultSidebar')?.classList.toggle('is-open');
    });

    document.getElementById('goAllFilesBtn')?.addEventListener('click', () => switchView('all'));
    document.getElementById('newNoteQuickBtn')?.addEventListener('click', async () => {
      await switchView('notes');
      window.VaultNotes.setEditorModeNew();
      document.getElementById('noteTitleInput')?.focus();
    });

    const fileInput = document.getElementById('hiddenFileInput');
    document.getElementById('uploadTriggerBtn')?.addEventListener('click', () => fileInput?.click());
    fileInput?.addEventListener('change', async () => {
      const file = fileInput.files?.[0];
      fileInput.value = '';
      if (file) await uploadSingleFile(file);
    });

    const dropzone = document.getElementById('uploadDropzone');
    if (dropzone) {
      ['dragenter', 'dragover'].forEach((evt) => {
        dropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          dropzone.classList.add('is-dragover');
        });
      });
      ['dragleave', 'drop'].forEach((evt) => {
        dropzone.addEventListener(evt, (e) => {
          e.preventDefault();
          dropzone.classList.remove('is-dragover');
        });
      });
      dropzone.addEventListener('drop', async (e) => {
        const file = e.dataTransfer?.files?.[0];
        if (file) await uploadSingleFile(file);
      });
    }

    document.getElementById('folderFilterSelect')?.addEventListener('change', (e) => {
      currentFolderFilter = e.target.value;
      refreshFiles();
    });

    document.getElementById('refreshFilesBtn')?.addEventListener('click', refreshFiles);
    document.getElementById('refreshStorageBtn')?.addEventListener('click', refreshStorage);
    document.getElementById('refreshEventsBtn')?.addEventListener('click', refreshSecurityEvents);

    document.getElementById('vaultSearchInput')?.addEventListener('input', () => {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(() => {
        if (!['all', 'recent', 'favorites', 'documents', 'images', 'videos', 'trash'].includes(currentView)) {
          switchView('all');
        } else {
          refreshFiles();
        }
      }, 220);
    });

    document.getElementById('createFolderForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const input = document.getElementById('newFolderName');
      const name = input.value.trim();
      if (!name) return;
      try {
        await request('/api/folders', { method: 'POST', body: { name } });
        input.value = '';
        showToast('Folder created.', 'success');
        await refreshFolders();
        await refreshStorage();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    document.getElementById('logoutBtn')?.addEventListener('click', async () => {
      try {
        await request('/api/auth/logout', { method: 'POST' });
      } catch (_) {
        // Proceed to redirect even if cookie was already cleared
      }
      csrfToken = '';
      window.location.assign('/');
    });

    document.getElementById('changePasscodeForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const errBox = document.getElementById('passcodeChangeError');
      const okBox = document.getElementById('passcodeChangeSuccess');
      errBox.classList.add('is-hidden');
      okBox.classList.add('is-hidden');

      const currentPasscode = document.getElementById('currentPasscodeInput').value;
      const newPasscode = document.getElementById('newPasscodeInput').value;
      const confirmPasscode = document.getElementById('confirmPasscodeInput').value;

      if (newPasscode !== confirmPasscode) {
        errBox.textContent = 'New passcode confirmation does not match.';
        errBox.classList.remove('is-hidden');
        return;
      }

      const btn = document.getElementById('changePasscodeBtn');
      btn.disabled = true;
      btn.textContent = 'Updating...';
      try {
        const res = await request('/api/auth/change-passcode', {
          method: 'POST',
          body: { currentPasscode, newPasscode, confirmPasscode },
        });
        document.getElementById('changePasscodeForm').reset();
        okBox.textContent = res.message || 'Passcode updated. Redirecting...';
        okBox.classList.remove('is-hidden');
        csrfToken = '';
        setTimeout(() => window.location.assign(res.redirectTo || '/'), 1200);
      } catch (err) {
        errBox.textContent = err.message || 'Unable to update passcode.';
        errBox.classList.remove('is-hidden');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Update Passcode & Re-authenticate';
      }
    });

    window.VaultFiles.bindModals(async () => {
      await refreshFiles();
      await refreshStorage();
      await refreshFolders();
    });

    window.VaultNotes.bind(async () => {
      await refreshStorage();
    });
  }

  async function bootstrap() {
    try {
      const sessionRes = await fetch('/api/auth/session', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!sessionRes.ok) {
        window.location.assign('/');
        return;
      }
      const data = await sessionRes.json();
      if (!data.authenticated || !data.csrfToken) {
        window.location.assign('/');
        return;
      }
      csrfToken = data.csrfToken;
      bindGlobalEvents();
      currentView = resolveInitialViewFromPath();
      await loadCurrentView();
    } catch (_) {
      window.location.assign('/');
    }
  }

  bootstrap();
})();
