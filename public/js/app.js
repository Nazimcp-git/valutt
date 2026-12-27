'use strict';

(function initEditorialApp() {
  const { el, clear, openModal, closeModal, showToast } = window.VaultUI;

  const STORIES = [
    {
      id: 'winter-wool',
      category: 'style',
      label: 'Style',
      gradient: 'fg-linen',
      readTime: '6 min read',
      date: 'December 2026',
      title: 'The Architecture of a Decade-Long Wool Coat',
      excerpt: 'How double-faced virgin wool, hand-padded lapels, and horn buttons distinguish coats that age effortlessly from fast seasonal silhouettes.',
      body: [
        'A truly dependable overcoat rarely announces itself from across the room. Its confidence sits in how the shoulder drops cleanly off the collarbone without pulling, and how the drape holds its vertical line after three hours in winter wind.',
        'When inspecting fabric weight, aim between 580 and 680 gsm for cold-weather cities. Tightly milled twills shed sleet far better than loosely brushed bouclé, while unlined double-faced construction keeps movement fluid over heavy knitwear.',
        'Our top longevity detail remains generous seam allowances and genuine horn buttons shanked with waxed linen thread—minor tailoring choices that turn a garment into a permanent archive piece.'
      ]
    },
    {
      id: 'stoneware-edit',
      category: 'home',
      label: 'Home',
      gradient: 'fg-clay',
      readTime: '5 min read',
      date: 'December 2026',
      title: 'Slow Tableware: Six Kilns Worth Knowing',
      excerpt: 'Iron-speckled clay, satin-matte glazes, and stackable rims designed for daily espresso rituals and unhurried Sunday suppers.',
      body: [
        'Industrial porcelain excels at uniformity, yet wheel-thrown stoneware gives a table quiet warmth. Subtle iron flecks rising through a bone-white glaze catch low morning light differently with every plate.',
        'Look for vitrified clay bodies fired above 1220°C: they resist thermal shock, handle daily dishwasher cycles gracefully, and keep edges from chipping over years of stacked storage.',
        'Mixing three related vessels—wide pasta bowls, straight-walled tumblers, and an unglazed serving platter—adds visual depth without cluttering cabinets.'
      ]
    },
    {
      id: 'carry-hardware',
      category: 'travel',
      label: 'Travel',
      gradient: 'fg-slate',
      readTime: '7 min read',
      date: 'November 2026',
      title: 'Packing Light Across Three Climates in One Carry-On',
      excerpt: 'An editor-tested luggage matrix built around merino layers, compressible garment folders, and brushed aluminum hardware.',
      body: [
        'Long-haul travel becomes noticeably calmer when your entire week fits inside a 38-liter cabin case. The secret is rarely ruthless minimalism; it is choosing fabrics that recover overnight on a wooden hanger.',
        'Prioritize double-zippered internal compression panels, field-replaceable spinner wheels, and matte vegetable-tanned trim that collects scuffs with character instead of flaking.',
        'Pack two interchangeable footwear silhouettes—one weather-treated ankle boot and one low-profile suede trainer—and build every outfit around charcoal, espresso, and unbleached stone.'
      ]
    },
    {
      id: 'desk-instruments',
      category: 'objects',
      label: 'Objects',
      gradient: 'fg-olive',
      readTime: '4 min read',
      date: 'November 2026',
      title: 'Tactile Desk Tools That Reward Deep Focus',
      excerpt: 'Machined brass rollerballs, cotton-rag notebooks, and glare-free task lamps curated for distraction-free study hours.',
      body: [
        'The objects within arm’s reach shape the pace of our attention. Swapping glossy plastic accessories for patinated brass, solid walnut, and heavyweight matte paper subtly slows down hurried work.',
        'An articulated aluminum task lamp set at 2700K removes harsh overhead glare after dusk, while fountain-friendly 100 gsm cream stock prevents ink bleed and keeps notes readable decades later.',
        'Focus on three core pieces you touch hourly before adding anything ornamental.'
      ]
    },
    {
      id: 'leather-care',
      category: 'style',
      label: 'Style',
      gradient: 'fg-espresso',
      readTime: '5 min read',
      date: 'October 2026',
      title: 'Why Full-Grain Vegetable Tanning Still Wins',
      excerpt: 'Inside small family tanneries using chestnut and mimosa bark extracts—and a three-step conditioning schedule for winter.',
      body: [
        'Corrected leather wears like paint; full-grain vegetable-tanned hides behave like timber. Over months of sunlight and handling, the surface deepens into a translucent amber patina unique to its owner.',
        'Winter maintenance takes under ten minutes: brush away street salt with horsehair, blot moisture immediately away from direct radiators, and apply a pea-sized veil of neutral beeswax balm twice a season.',
        'Cedar shoe trees remain the highest-return accessory for extending leather longevity.'
      ]
    },
    {
      id: 'linen-bedding',
      category: 'home',
      label: 'Home',
      gradient: 'fg-sand',
      readTime: '6 min read',
      date: 'October 2026',
      title: 'Heavyweight Flax Linen: A Sleeper’s Guide',
      excerpt: 'Why GSM matters more than thread count, and how stone-washed European flax softens remarkably after its tenth wash.',
      body: [
        'Thread count was never meant to evaluate flax fibers, which are naturally thicker and far more breathable than short-staple cotton. Look instead for fabric weight between 175 and 210 gsm.',
        'Mid-heavy European linen drapes generously across the mattress, regulates body temperature across shoulder seasons, and releases wrinkles naturally straight from a low-heat line dry.',
        'Avoid optical brighteners—unbleached oatmeal and warm putty tones age far more serenely.'
      ]
    }
  ];

  const storyGrid = document.getElementById('storyGrid');
  const searchInput = document.getElementById('editorialSearch');
  const filterBtns = document.querySelectorAll('.nav-filter');
  const storyModal = document.getElementById('storyModal');
  const storyModalClose = document.getElementById('storyModalClose');
  const heroReadBtn = document.getElementById('heroReadBtn');
  const heroBrowseBtn = document.getElementById('heroBrowseBtn');
  const newsletterForm = document.getElementById('newsletterForm');

  let activeFilter = 'all';

  function openStory(story) {
    document.getElementById('storyModalCategory').textContent = story.label;
    document.getElementById('storyModalTitle').textContent = story.title;
    document.getElementById('storyModalMeta').textContent = `${story.date} · ${story.readTime}`;
    const bodyContainer = document.getElementById('storyModalBody');
    clear(bodyContainer);
    for (const para of story.body) {
      bodyContainer.appendChild(el('p', { text: para }));
    }
    openModal('storyModal');
  }

  function renderStories() {
    clear(storyGrid);
    const query = (searchInput?.value || '').trim().toLowerCase();
    const filtered = STORIES.filter((story) => {
      if (activeFilter !== 'all' && story.category !== activeFilter) return false;
      if (query) {
        return (
          story.title.toLowerCase().includes(query) ||
          story.excerpt.toLowerCase().includes(query) ||
          story.label.toLowerCase().includes(query)
        );
      }
      return true;
    });

    if (filtered.length === 0) {
      storyGrid.appendChild(
        el('p', {
          className: 'muted-text',
          text: 'No editorial guides matched your current filter.',
        })
      );
      return;
    }

    for (const story of filtered) {
      const readBtn = el('button', {
        type: 'button',
        className: 'story-read-btn',
        text: 'Read guide →',
      });
      readBtn.addEventListener('click', () => openStory(story));

      const card = el('article', { className: 'story-card' }, [
        el('div', { className: 'story-art' }, [
          el('div', { className: `frame-gradient ${story.gradient}` }),
          el('span', { className: 'story-tag', text: story.label }),
        ]),
        el('div', { className: 'story-body' }, [
          el('h3', { text: story.title }),
          el('p', { text: story.excerpt }),
          el('div', { className: 'story-footer' }, [
            el('span', { text: `${story.date} · ${story.readTime}` }),
            readBtn,
          ]),
        ]),
      ]);
      storyGrid.appendChild(card);
    }
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      filterBtns.forEach((b) => b.classList.remove('is-active'));
      btn.classList.add('is-active');
      activeFilter = btn.getAttribute('data-filter') || 'all';
      renderStories();
      document.getElementById('storiesSection')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });

  searchInput?.addEventListener('input', renderStories);
  heroReadBtn?.addEventListener('click', () => openStory(STORIES[0]));
  heroBrowseBtn?.addEventListener('click', () => {
    document.getElementById('storiesSection')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  storyModalClose?.addEventListener('click', () => closeModal('storyModal'));
  storyModal?.addEventListener('click', (event) => {
    if (event.target === storyModal) closeModal('storyModal');
  });

  newsletterForm?.addEventListener('submit', (event) => {
    event.preventDefault();
    const emailInput = document.getElementById('newsletterEmail');
    if (emailInput) emailInput.value = '';
    showToast('Thank you for subscribing to the Sunday Dispatch.', 'success');
  });

  renderStories();
})();
