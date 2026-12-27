'use strict';

window.VaultFiles = (function createVaultFiles() {
  const { el, clear, formatBytes, formatDate, openModal, closeModal, showToast } = window.VaultUI;

  let activeApi = null;
  let foldersCache = [];
  let editingFile = null;
  let previewFile = null;
  let activePreviewObjectUrl = null;

  function setApi(api) {
    activeApi = api;
  }

  function populateFolderSelects(folders) {
    foldersCache = Array.isArray(folders) ? folders : [];

    const filterSelect = document.getElementById('folderFilterSelect');
    if (filterSelect) {
      const currentVal = filterSelect.value;
      clear(filterSelect);
      filterSelect.appendChild(el('option', { value: '', text: 'All folders' }));
      filterSelect.appendChild(el('option', { value: 'root', text: 'Unfiled (Root)' }));
      for (const f of foldersCache) {
        filterSelect.appendChild(el('option', { value: f.id, text: `${f.name} (${f.itemCount})` }));
      }
      filterSelect.value = currentVal;
    }

    const editSelect = document.getElementById('editFileFolderSelect');
    if (editSelect) {
      clear(editSelect);
      editSelect.appendChild(el('option', { value: '', text: 'Unfiled (Root)' }));
      for (const f of foldersCache) {
        editSelect.appendChild(el('option', { value: f.id, text: f.name }));
      }
    }
  }

  function clearPreviewObjectUrl() {
    if (activePreviewObjectUrl) {
      URL.revokeObjectURL(activePreviewObjectUrl);
      activePreviewObjectUrl = null;
    }
  }

  async function downloadFile(file) {
    try {
      const response = await fetch(`/api/files/${encodeURIComponent(file.id)}/download`, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error(err.error || 'Download failed.');
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = file.name;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
      showToast('Download started.', 'success');
    } catch (err) {
      showToast(err.message || 'Unable to download file.', 'error');
    }
  }

  async function openPreview(file) {
    previewFile = file;
    clearPreviewObjectUrl();
    const stage = document.getElementById('previewStage');
    const title = document.getElementById('previewTitle');
    const meta = document.getElementById('previewMeta');
    clear(stage);
    title.textContent = file.name;
    meta.textContent = `${file.mimeType} · ${formatBytes(file.sizeBytes)} · ${formatDate(file.createdAt)}`;

    if (!file.inlineSafe) {
      stage.appendChild(el('p', {
        className: 'muted-vault',
        text: 'Inline preview is disabled for this file format for safety. Use Download File below.',
      }));
      openModal('previewModal');
      return;
    }

    stage.appendChild(el('p', { className: 'muted-vault', text: 'Loading private preview...' }));
    openModal('previewModal');

    try {
      const response = await fetch(`/api/files/${encodeURIComponent(file.id)}/preview`, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!response.ok) {
        const err = await response.json().catch(() => ({}));
        throw new Error(err.error || 'Preview unavailable.');
      }

      clear(stage);
      if (file.category === 'note' || file.mimeType.startsWith('text/')) {
        const text = await response.text();
        // Safe plain-text rendering prevents stored XSS
        stage.appendChild(el('pre', { className: 'preview-text', text }));
      } else {
        const blob = await response.blob();
        activePreviewObjectUrl = URL.createObjectURL(blob);
        if (file.category === 'image') {
          stage.appendChild(el('img', { src: activePreviewObjectUrl, alt: file.name }));
        } else if (file.category === 'video') {
          stage.appendChild(el('video', { src: activePreviewObjectUrl, controls: true }));
        } else if (file.extension === '.pdf') {
          stage.appendChild(el('iframe', { src: activePreviewObjectUrl, title: file.name }));
        } else {
          stage.appendChild(el('p', {
            className: 'muted-vault',
            text: 'Use Download File to open this item safely.',
          }));
        }
      }
    } catch (err) {
      clear(stage);
      stage.appendChild(el('p', { className: 'muted-vault', text: err.message || 'Unable to load preview.' }));
    }
  }

  function openEditModal(file) {
    editingFile = file;
    const nameInput = document.getElementById('editFileNameInput');
    const folderSelect = document.getElementById('editFileFolderSelect');
    if (nameInput) nameInput.value = file.name;
    if (folderSelect) folderSelect.value = file.folderId || '';
    openModal('fileEditModal');
  }

  function buildFileCard(file, { view, onChanged }) {
    const favBtn = el('button', {
      type: 'button',
      className: 'btn-icon',
      text: file.isFavorite ? '★ Starred' : '☆ Star',
    });
    favBtn.addEventListener('click', async () => {
      try {
        await activeApi.request(`/api/files/${encodeURIComponent(file.id)}`, {
          method: 'PATCH',
          body: { isFavorite: !file.isFavorite },
        });
        showToast(file.isFavorite ? 'Removed from favorites.' : 'Added to favorites.', 'success');
        await onChanged();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    const actions = [];
    if (view === 'trash') {
      const restoreBtn = el('button', { type: 'button', className: 'btn-icon', text: 'Restore' });
      restoreBtn.addEventListener('click', async () => {
        try {
          await activeApi.request(`/api/files/${encodeURIComponent(file.id)}/restore`, { method: 'POST' });
          showToast('File restored.', 'success');
          await onChanged();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });

      const deleteBtn = el('button', { type: 'button', className: 'btn-icon btn-danger-text', text: 'Delete Forever' });
      deleteBtn.addEventListener('click', async () => {
        if (!window.confirm(`Permanently delete "${file.name}"? This cannot be undone.`)) return;
        try {
          await activeApi.request(`/api/files/${encodeURIComponent(file.id)}`, { method: 'DELETE' });
          showToast('File permanently deleted.', 'success');
          await onChanged();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
      actions.push(restoreBtn, deleteBtn);
    } else {
      const previewBtn = el('button', { type: 'button', className: 'btn-icon', text: 'Preview' });
      previewBtn.addEventListener('click', () => openPreview(file));

      const dlBtn = el('button', { type: 'button', className: 'btn-icon', text: 'Download' });
      dlBtn.addEventListener('click', () => downloadFile(file));

      const editBtn = el('button', { type: 'button', className: 'btn-icon', text: 'Rename/Move' });
      editBtn.addEventListener('click', () => openEditModal(file));

      const trashBtn = el('button', { type: 'button', className: 'btn-icon btn-danger-text', text: 'Trash' });
      trashBtn.addEventListener('click', async () => {
        try {
          await activeApi.request(`/api/files/${encodeURIComponent(file.id)}/trash`, { method: 'POST' });
          showToast('Moved to Trash.', 'success');
          await onChanged();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
      actions.push(previewBtn, dlBtn, editBtn, trashBtn);
    }

    return el('article', { className: 'file-card' }, [
      el('div', { className: 'file-card-top' }, [
        el('span', { className: 'file-type-chip', text: file.isNote ? 'note' : file.category }),
        view !== 'trash' ? favBtn : el('span', { className: 'file-meta', text: 'Trashed' }),
      ]),
      el('h3', { className: 'file-name', text: file.name }),
      el('div', {
        className: 'file-meta',
        text: `${formatBytes(file.sizeBytes)} · ${formatDate(file.updatedAt)}${file.folderName ? ' · ' + file.folderName : ''}`,
      }),
      el('div', { className: 'file-actions' }, actions),
    ]);
  }

  function renderFilesList(files, { view, onChanged }) {
    const container = document.getElementById('filesContainer');
    const countLabel = document.getElementById('fileCountLabel');
    if (!container) return;
    clear(container);
    if (countLabel) countLabel.textContent = `${files.length} item(s)`;

    if (files.length === 0) {
      container.appendChild(el('div', {
        className: 'empty-state',
        text: view === 'trash' ? 'Trash is empty.' : 'No files found in this view yet.',
      }));
      return;
    }

    for (const file of files) {
      container.appendChild(buildFileCard(file, { view, onChanged }));
    }
  }

  function renderRecentList(files) {
    const container = document.getElementById('dashboardRecentList');
    if (!container) return;
    clear(container);
    if (!files || files.length === 0) {
      container.appendChild(el('p', { className: 'muted-vault', text: 'No uploads yet. Click Upload File or New Note to get started.' }));
      return;
    }
    for (const file of files.slice(0, 6)) {
      const btn = el('button', { type: 'button', className: 'btn-icon', text: 'Preview' });
      btn.addEventListener('click', () => openPreview(file));
      container.appendChild(el('div', { className: 'recent-row' }, [
        el('div', {}, [
          el('div', { className: 'file-name', text: file.name }),
          el('div', { className: 'file-meta', text: `${file.category} · ${formatBytes(file.sizeBytes)} · ${formatDate(file.createdAt)}` }),
        ]),
        btn,
      ]));
    }
  }

  function renderFolders(folders, { onOpenFolder, onChanged }) {
    populateFolderSelects(folders);
    const container = document.getElementById('foldersContainer');
    if (!container) return;
    clear(container);

    if (folders.length === 0) {
      container.appendChild(el('div', { className: 'empty-state', text: 'No folders created yet.' }));
      return;
    }

    for (const folder of folders) {
      const openBtn = el('button', { type: 'button', className: 'btn btn-secondary btn-sm', text: 'Open' });
      openBtn.addEventListener('click', () => onOpenFolder(folder.id));

      const renameBtn = el('button', { type: 'button', className: 'btn-icon', text: 'Rename' });
      renameBtn.addEventListener('click', async () => {
        const nextName = window.prompt('Enter new folder name:', folder.name);
        if (!nextName || !nextName.trim()) return;
        try {
          await activeApi.request(`/api/folders/${encodeURIComponent(folder.id)}`, {
            method: 'PATCH',
            body: { name: nextName.trim() },
          });
          showToast('Folder renamed.', 'success');
          await onChanged();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });

      const delBtn = el('button', { type: 'button', className: 'btn-icon btn-danger-text', text: 'Delete' });
      delBtn.addEventListener('click', async () => {
        if (!window.confirm(`Delete folder "${folder.name}"? Files inside will move to Root.`)) return;
        try {
          await activeApi.request(`/api/folders/${encodeURIComponent(folder.id)}`, { method: 'DELETE' });
          showToast('Folder deleted.', 'success');
          await onChanged();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });

      container.appendChild(el('article', { className: 'folder-card' }, [
        el('h3', { text: folder.name }),
        el('div', { className: 'file-meta', text: `${folder.itemCount} file(s)` }),
        el('div', { className: 'file-actions' }, [openBtn, renameBtn, delBtn]),
      ]));
    }
  }

  function bindModals(onChanged) {
    document.getElementById('previewCloseBtn')?.addEventListener('click', () => {
      clearPreviewObjectUrl();
      closeModal('previewModal');
    });
    document.getElementById('previewModal')?.addEventListener('click', (e) => {
      if (e.target.id === 'previewModal') {
        clearPreviewObjectUrl();
        closeModal('previewModal');
      }
    });
    document.getElementById('previewDownloadBtn')?.addEventListener('click', () => {
      if (previewFile) downloadFile(previewFile);
    });

    document.getElementById('fileEditCloseBtn')?.addEventListener('click', () => closeModal('fileEditModal'));
    document.getElementById('fileEditModal')?.addEventListener('click', (e) => {
      if (e.target.id === 'fileEditModal') closeModal('fileEditModal');
    });
    document.getElementById('fileEditForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!editingFile) return;
      const name = document.getElementById('editFileNameInput').value.trim();
      const folderId = document.getElementById('editFileFolderSelect').value || null;
      try {
        await activeApi.request(`/api/files/${encodeURIComponent(editingFile.id)}`, {
          method: 'PATCH',
          body: { name, folderId },
        });
        closeModal('fileEditModal');
        showToast('File updated.', 'success');
        await onChanged();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  return {
    setApi,
    populateFolderSelects,
    renderFilesList,
    renderRecentList,
    renderFolders,
    bindModals,
    downloadFile,
  };
})();
