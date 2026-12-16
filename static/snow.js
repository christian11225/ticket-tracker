// Kerst-sneeuw: genereert individuele sneeuwvlokken met random positie, grootte,
// snelheid, vertraging en zijwaartse drift — alleen actief in het kerst-thema.
(function () {
  const FLAKE = '<svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg">' +
    '<g stroke="currentColor" stroke-width="4" stroke-linecap="round" fill="none">' +
    '<path d="M50 8v84M15.4 29l69.2 42M84.6 29L15.4 71"/>' +
    '<path d="M50 8l-7 7M50 8l7 7M50 92l-7-7M50 92l7-7"/>' +
    '<path d="M15.4 29l10 1M15.4 29l1 10M84.6 71l-10-1M84.6 71l-1-10"/>' +
    '<path d="M84.6 29l-10 1M84.6 29l-1 10M15.4 71l10-1M15.4 71l1-10"/>' +
    '</g></svg>';

  function start() {
    if (!document.body.classList.contains('theme-kerst')) return;
    if (document.getElementById('snow-container')) return;
    const container = document.createElement('div');
    container.id = 'snow-container';
    const COUNT = 36;
    for (let i = 0; i < COUNT; i++) {
      const f = document.createElement('span');
      f.className = 'flake';
      f.innerHTML = FLAKE;
      const size = 8 + Math.random() * 14;            // 8-22px
      const dur = 9 + Math.random() * 11;               // 9-20s per val
      const delay = -Math.random() * 20;                // negatief: al onderweg bij laden
      const sway = (Math.random() * 120 - 60).toFixed(0); // -60..60px zijwaarts
      f.style.cssText =
        `left:${(Math.random() * 100).toFixed(2)}vw;` +
        `font-size:${size.toFixed(1)}px;` +
        `color:rgba(255,255,255,${(0.55 + Math.random() * 0.45).toFixed(2)});` +
        `--dur:${dur.toFixed(1)}s;--delay:${delay.toFixed(1)}s;--sway:${sway}px;`;
      container.appendChild(f);
    }
    document.body.appendChild(container);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
