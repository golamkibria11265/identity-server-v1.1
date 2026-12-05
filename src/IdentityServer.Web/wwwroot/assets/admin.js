// CSP forbids inline handlers, so all behaviour is wired up here via data-* attributes.
(function () {
  'use strict';

  // Confirmation prompts: <form data-confirm="Are you sure?">
  document.addEventListener('submit', function (event) {
    var form = event.target;
    var message = form.getAttribute && form.getAttribute('data-confirm');
    if (message && !window.confirm(message)) {
      event.preventDefault();
    }
  });

  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!target.closest) { return; }

    // Mobile navigation drawer
    if (target.closest('#menu-btn')) { document.body.classList.toggle('nav-open'); return; }
    if (target.closest('#scrim') || target.closest('.nav a')) { document.body.classList.remove('nav-open'); }

    // Dismissible alerts
    var dismiss = target.closest('[data-dismiss]');
    if (dismiss) {
      var alertBox = dismiss.closest('.alert');
      if (alertBox) { alertBox.remove(); }
      return;
    }

    // Copy a value (e.g. a freshly issued client secret): <button data-copy="#selector">
    var copy = target.closest('[data-copy]');
    if (copy) {
      var source = document.querySelector(copy.getAttribute('data-copy'));
      if (source && navigator.clipboard) {
        navigator.clipboard.writeText(source.textContent.trim()).then(function () {
          var label = copy.querySelector('span');
          if (label) {
            var original = label.textContent;
            label.textContent = 'Copied';
            window.setTimeout(function () { label.textContent = original; }, 1800);
          }
        });
      }
    }
  });

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') { document.body.classList.remove('nav-open'); }
  });

  // Auto-dismiss success messages after a few seconds.
  window.setTimeout(function () {
    var ok = document.querySelectorAll('.page > .alert.ok');
    for (var i = 0; i < ok.length; i++) { ok[i].remove(); }
  }, 7000);
})();
