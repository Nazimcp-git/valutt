'use strict';

window.VaultNotes = (function createVaultNotes() {
  const { el, clear, formatBytes, formatDateTime, showToast } = window.VaultUI;

  let activeApi = null;
  let activeNoteId = null;
  let notesCache = [];

  function setApi(api) {
    activeApi = api;
  }

  function updateSizeIndicator() {
    const contentEl = document.getElementById('noteContentInput');
    const sizeEl = document.getElementById('noteSizeText');
    if (!contentEl || !sizeEl) return;
    const bytes = new Blob([contentEl.value]).size;
    sizeEl.textContent = `${formatBytes(bytes)} / 2 MB max`;
  }

  function setEditorModeNew() {
    activeNoteId = null;
    document.getElementById('noteTitleInput').value = '';
    document.getElementById('noteContentInput').value = '';
    document.getElementById('noteStatusText').textContent = 'Creating a new private TXT note';
    document.getElementById('noteDownloadBtn').classList.add('is-hidden');
    document.getElementById('noteTrashBtn').classList.add('is-hidden');
    updateSizeIndicator();
    renderNotesList(notesCache);
  }

  function renderNotesList(notes) {
    notesCache = Array.isArray(notes) ? notes : [];
    const listEl = document.getElementById('notesList');
    if (!listEl) return;
    clear(listEl);

    if (notesCache.length === 0) {
      listEl.appendChild(el('p', { className: 'muted-vault', text: 'No private notes yet.' }));
      return;
    }

    for (const note of notesCache) {
      const btn = el('button', {
        type: 'button',
        className: `note-list-item${note.id === activeNoteId ? ' is-active' : ''}`,
      }, [
        el('strong', { text: note.title }),
        el('span', { text: `${formatBytes(note.sizeBytes)} · ${formatDateTime(note.updatedAt)}` }),
      ]);
      btn.addEventListener('click', () => loadNote(note.id));
      listEl.appendChild(btn);
    }
  }

  async function loadNote(id) {
    try {
      const data = await activeApi.request(`/api/notes/${encodeURIComponent(id)}`);
      const note = data.note;
      activeNoteId = note.id;
      document.getElementById('noteTitleInput').value = note.title;
      // Assign plain text directly to textarea.value (never HTML)
      document.getElementById('noteContentInput').value = note.content;
      document.getElementById('noteStatusText').textContent = `Last updated ${formatDateTime(note.updatedAt)}`;
      document.getElementById('noteDownloadBtn').classList.remove('is-hidden');
      document.getElementById('noteTrashBtn').classList.remove('is-hidden');
      updateSizeIndicator();
      renderNotesList(notesCache);
    } catch (err) {
      showToast(err.message || 'Unable to open note.', 'error');
    }
  }

  async function refreshNotes() {
    const data = await activeApi.request('/api/notes');
    renderNotesList(data.notes || []);
  }

  function bind(onAfterChange) {
    document.getElementById('createNoteBtn')?.addEventListener('click', setEditorModeNew);
    document.getElementById('noteContentInput')?.addEventListener('input', updateSizeIndicator);

    document.getElementById('noteDownloadBtn')?.addEventListener('click', () => {
      if (!activeNoteId) return;
      const title = document.getElementById('noteTitleInput').value.trim() || 'note';
      window.VaultFiles.downloadFile({ id: activeNoteId, name: `${title}.txt` });
    });

    document.getElementById('noteTrashBtn')?.addEventListener('click', async () => {
      if (!activeNoteId) return;
      try {
        await activeApi.request(`/api/files/${encodeURIComponent(activeNoteId)}/trash`, { method: 'POST' });
        showToast('Note moved to Trash.', 'success');
        setEditorModeNew();
        await refreshNotes();
        await onAfterChange();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    document.getElementById('noteEditorForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const title = document.getElementById('noteTitleInput').value.trim();
      const content = document.getElementById('noteContentInput').value;
      const saveBtn = document.getElementById('noteSaveBtn');
      saveBtn.disabled = true;
      saveBtn.textContent = 'Saving...';

      try {
        if (activeNoteId) {
          const updated = await activeApi.request(`/api/notes/${encodeURIComponent(activeNoteId)}`, {
            method: 'PUT',
            body: { title, content },
          });
          document.getElementById('noteStatusText').textContent = `Saved ${formatDateTime(updated.note.updatedAt)}`;
          showToast('Note updated securely.', 'success');
        } else {
          const created = await activeApi.request('/api/notes', {
            method: 'POST',
            body: { title, content },
          });
          activeNoteId = created.note.id;
          document.getElementById('noteDownloadBtn').classList.remove('is-hidden');
          document.getElementById('noteTrashBtn').classList.remove('is-hidden');
          document.getElementById('noteStatusText').textContent = `Created ${formatDateTime(created.note.createdAt)}`;
          showToast('Note saved securely.', 'success');
        }
        await refreshNotes();
        await onAfterChange();
      } catch (err) {
        showToast(err.message || 'Unable to save note.', 'error');
      } finally {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save Note';
      }
    });
  }

  return { setApi, refreshNotes, setEditorModeNew, bind };
})();
