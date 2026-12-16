// Copying a ticket ref always puts WHITE SMALL text on the clipboard (both
// text/plain and text/html), so it stays invisible when pasted into an email.
(function () {
  function htmlFor(ref) {
    return '<span style="color:#ffffff;font-size:10px;">' + ref + '</span>';
  }
  // click on the chip -> programmatic copy with formatting
  document.addEventListener('click', function (e) {
    const el = e.target.closest('.ghost-ref');
    if (!el || !el.dataset.ref) return;
    const ref = el.dataset.ref;
    if (navigator.clipboard && window.ClipboardItem) {
      navigator.clipboard.write([new ClipboardItem({
        'text/plain': new Blob([ref], { type: 'text/plain' }),
        'text/html': new Blob([htmlFor(ref)], { type: 'text/html' })
      })]);
    } else {
      navigator.clipboard.writeText(ref);
    }
  });
  // manual selection + Ctrl/Cmd+C -> force white small text/html
  document.addEventListener('copy', function (e) {
    const el = document.querySelector('.ghost-ref');
    if (!el || !el.dataset.ref) return;
    const sel = window.getSelection();
    if (sel && sel.toString().indexOf(el.dataset.ref) !== -1) {
      e.clipboardData.setData('text/plain', el.dataset.ref);
      e.clipboardData.setData('text/html', htmlFor(el.dataset.ref));
      e.preventDefault();
    }
  });
})();
