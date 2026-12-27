/* Page d'audit : onglets et message d'attente. */
(function () {
  'use strict';
  var onglets = document.querySelectorAll('[role=tab]'), attente = document.getElementById('attente');
  function choisir(t) {
    onglets.forEach(function (x) {
      var actif = x === t;
      x.setAttribute('aria-selected', actif); x.tabIndex = actif ? 0 : -1;
      document.getElementById(x.getAttribute('aria-controls')).hidden = !actif;
    });
  }
  onglets.forEach(function (t, i) {
    t.addEventListener('click', function () { choisir(t); });
    t.addEventListener('keydown', function (e) {
      var pas = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (pas) { var s = onglets[(i + pas + onglets.length) % onglets.length]; choisir(s); s.focus(); }
    });
  });
  choisir(onglets[0]);
  function attendre() { attente.hidden = false; }
  document.querySelectorAll('[data-scan]').forEach(function (f) { f.addEventListener('submit', attendre); });
  document.querySelector('[data-demo]').addEventListener('click', attendre);
  addEventListener('pageshow', function () { attente.hidden = true; });
})();
