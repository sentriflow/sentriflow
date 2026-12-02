/* global document, navigator, setTimeout */
// Copy button for install commands (site design 5.4). Without this script the
// button stays hidden and the command is still selectable in one click.
document.querySelectorAll('button[data-copy]').forEach(function (b) {
  if (!navigator.clipboard) return;
  b.hidden = false;
  b.addEventListener('click', function () {
    navigator.clipboard.writeText(b.getAttribute('data-copy') || '').then(function () {
      b.textContent = 'Copied';
      setTimeout(function () { b.textContent = 'Copy'; }, 2000);
    });
  });
});
