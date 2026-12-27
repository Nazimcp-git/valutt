'use strict';

window.VaultStorage = (function createVaultStorage() {
  const { el, clear, formatBytes } = window.VaultUI;

  function applyProgressBar(barEl, percent) {
    if (!barEl) return;
    const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
    barEl.value = clamped;
    barEl.classList.toggle('is-warning', clamped >= 75 && clamped < 90);
    barEl.classList.toggle('is-danger', clamped >= 90);
  }

  function renderStorageUI(stats) {
    if (!stats) return;

    const sidebarText = document.getElementById('sidebarQuotaText');
    const sidebarBar = document.getElementById('sidebarQuotaBar');
    if (sidebarText) {
      sidebarText.textContent = `${formatBytes(stats.usedBytes)} / ${formatBytes(stats.quotaBytes)}`;
    }
    applyProgressBar(sidebarBar, stats.percentUsed);

    const driverBadge = document.getElementById('driverBadge');
    if (driverBadge) {
      driverBadge.textContent = stats.storageDriver === 'imagekit'
        ? (stats.imagekitConfigured ? 'ImageKit Private' : 'ImageKit Unconfigured')
        : 'Local AES-256-GCM';
    }

    const dashBar = document.getElementById('dashboardQuotaBar');
    const dashDetail = document.getElementById('dashboardQuotaDetail');
    const dashRemain = document.getElementById('dashboardQuotaRemaining');
    applyProgressBar(dashBar, stats.percentUsed);
    if (dashDetail) {
      dashDetail.textContent = `${formatBytes(stats.usedBytes)} used (${stats.percentUsed}%) · Active: ${formatBytes(stats.activeBytes)} · Trash: ${formatBytes(stats.trashedBytes)}`;
    }
    if (dashRemain) {
      dashRemain.textContent = `${formatBytes(stats.remainingBytes)} remaining`;
    }

    const dashGrid = document.getElementById('dashboardStatsGrid');
    if (dashGrid) {
      clear(dashGrid);
      const cards = [
        { label: 'Active Files', value: stats.activeCount, sub: `${stats.folderCount} folders` },
        { label: 'Favorites', value: stats.favoriteCount, sub: 'Starred items' },
        { label: 'Text Notes', value: stats.categories.note.count, sub: formatBytes(stats.categories.note.bytes) },
        { label: 'In Trash', value: stats.trashedCount, sub: formatBytes(stats.trashedBytes) },
      ];
      for (const c of cards) {
        dashGrid.appendChild(el('div', { className: 'stat-card' }, [
          el('span', { text: c.label }),
          el('strong', { text: c.value }),
          el('small', { text: c.sub }),
        ]));
      }
    }

    // Storage page breakdown
    const pageBar = document.getElementById('storagePageQuotaBar');
    const summaryText = document.getElementById('storageSummaryText');
    const percentText = document.getElementById('storagePercentText');
    applyProgressBar(pageBar, stats.percentUsed);
    if (summaryText) {
      summaryText.textContent = `${formatBytes(stats.usedBytes)} used of ${formatBytes(stats.quotaBytes)} quota (${formatBytes(stats.remainingBytes)} available)`;
    }
    if (percentText) {
      percentText.textContent = `${stats.percentUsed}%`;
    }

    const breakdownGrid = document.getElementById('storageBreakdownGrid');
    if (breakdownGrid) {
      clear(breakdownGrid);
      const catCards = [
        { label: 'Documents', item: stats.categories.document },
        { label: 'Images', item: stats.categories.image },
        { label: 'Videos', item: stats.categories.video },
        { label: 'Text Notes', item: stats.categories.note },
      ];
      for (const c of catCards) {
        breakdownGrid.appendChild(el('div', { className: 'stat-card' }, [
          el('span', { text: c.label }),
          el('strong', { text: formatBytes(c.item.bytes) }),
          el('small', { text: `${c.item.count} file(s)` }),
        ]));
      }
    }

    const policyList = document.getElementById('storagePolicyList');
    if (policyList) {
      clear(policyList);
      const lines = [
        `Server-enforced storage quota: ${formatBytes(stats.quotaBytes)} (never trusts client-reported sizes).`,
        `Maximum single upload size: ${formatBytes(stats.maxUploadBytes)}.`,
        `Maximum TXT note size: ${formatBytes(stats.maxNoteBytes)}.`,
        `Storage backend: ${stats.storageDriver === 'imagekit' ? 'ImageKit.io (isPrivateFile=true + signed URLs)' : 'Local AES-256-GCM encrypted blob store (dev/test mode)'}.`,
        'All file downloads and previews pass through independent session authentication.',
      ];
      for (const text of lines) {
        policyList.appendChild(el('li', { text }));
      }
    }
  }

  return { renderStorageUI };
})();
