/* Tableau SOC : verifie toutes les 20 secondes si une alerte est arrivee. */
(function () {
  'use strict';
  var zone = document.getElementById('nouveau'), connu = Number(zone.dataset.dernier), etat = document.getElementById('etat');
  function verifier() {
    if (document.hidden) return;
    fetch(zone.dataset.adresse, { credentials: 'same-origin', redirect: 'error' }).then(function (r) {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    }).then(function (d) {
      etat.textContent = 'Vérifié à ' + new Date().toLocaleTimeString('fr-FR');
      if (d.dernier > connu) { zone.hidden = false; document.title = 'Nouvelle alerte : Cyber Shield 253'; }
    }).catch(function () { etat.textContent = 'Connexion perdue. Rechargez la page.'; });
  }
  setInterval(verifier, 20000);
  document.addEventListener('visibilitychange', verifier);
})();
