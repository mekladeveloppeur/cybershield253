/* Cyber Shield 253 : recherche de donnees de carte DANS LE NAVIGATEUR.
   Memes regles que cybershield/card_data/detector.py ; tests/test_web_cards.py compare les deux.
   Aucune donnee n'est envoyee : la page interdit elle-meme toute connexion sortante (CSP). */
(function (root) {
  'use strict';
  var PAN = /(?<![A-Za-z0-9.])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|\d{4}([ -])\d{6}\2\d{5})(?![A-Za-z0-9]|\.\d)/g;
  var CVV = /(?<![A-Za-z0-9])(?:cvv2?|cvc2?|cav2|csc|card[ _-]?verification(?:[ _-]?(?:code|value))?|security[ _-]?code|cryptogramme|code[ _-]?(?:de[ _-]?)?s[ée]curit[ée])["']?\s*(?:=>|[:=])\s*["']?(\d{3,4})(?!\d)/gi;
  var TRACK = /%B(\d{13,19})\^[^\^\n]{2,26}\^\d{4}[^\s?]*\??|;(\d{13,19})=\d{4}\d*\??/g;
  var CONTEXT = /(?<![A-Za-z])(?:cartes?|cards?|pan|cc|ccnum|cardnumber|card_?no|num[ée]ro_?(?:de_?)?carte|visa|mastercard|amex|cb|paiements?|payments?|cvv2?|cvc2?|exp(?:iry|iration)?)(?![A-Za-z])/i;
  var CVV_COLUMN = /(?:^|[ _-])(?:cvv2?|cvc2?|cav2|csc|cryptogramme|security[ _-]?code|code[ _-]?(?:de[ _-]?)?s[ée]curit[ée])(?:$|[ _-])/i;

  function luhn(n) {
    var total = 0;
    for (var i = 0; i < n.length; i++) {
      var d = +n[n.length - 1 - i];
      if (i % 2) d = d > 4 ? d * 2 - 9 : d * 2;
      total += d;
    }
    return total % 10 === 0;
  }
  function brand(n) {
    var s = n.length, p2 = +n.slice(0, 2), p3 = +n.slice(0, 3), p4 = +n.slice(0, 4);
    if (n[0] === '4' && (s === 13 || s === 16 || s === 19)) return 'Visa';
    if (s === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return 'Mastercard';
    if (s === 15 && (p2 === 34 || p2 === 37)) return 'American Express';
    if (s >= 16 && s <= 19) {
      if (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649)) return 'Discover';
      if (p4 >= 3528 && p4 <= 3589) return 'JCB';
      if (p2 === 62) return 'UnionPay';
    }
    if (s >= 14 && s <= 19 && ((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39)) return 'Diners Club';
    return '';
  }
  function isCard(n) { return !/^(\d)\1*$/.test(n) && !!brand(n) && luhn(n); }
  function mask(n) { return n.slice(0, 6) + '*'.repeat(n.length - 10) + n.slice(-4); }

  function detect(line) {
    if (line.indexOf('cybershield:ignore') >= 0) return [];
    var hits = [], taken = [], cvv = 0, m;
    TRACK.lastIndex = CVV.lastIndex = PAN.lastIndex = 0;
    while ((m = TRACK.exec(line))) {
      var t = m[1] || m[2];
      if (isCard(t)) {
        hits.push({ kind: 'PISTE', start: m.index, end: m.index + m[0].length, masked: mask(t), severity: 'CRITIQUE', brand: brand(t) });
        taken.push([m.index, m.index + m[0].length]);
      }
    }
    while ((m = CVV.exec(line))) {
      var end = m.index + m[0].length;
      hits.push({ kind: 'CVV', start: end - m[1].length, end: end, masked: '*'.repeat(m[1].length), severity: 'CRITIQUE', brand: '' });
      cvv++;
    }
    while ((m = PAN.exec(line))) {
      var a = m.index, b = a + m[0].length, n = m[0].replace(/[ -]/g, '');
      if (taken.some(function (x) { return a < x[1] && x[0] < b; }) || !isCard(n)) continue;
      var around = line.slice(Math.max(0, a - 50), a) + ' ' + line.slice(b, b + 50);
      hits.push({ kind: 'PAN', start: a, end: b, masked: mask(n), brand: brand(n),
                  severity: cvv || m[0] !== n || CONTEXT.test(around) ? 'ELEVEE' : 'MOYENNE' });
    }
    return hits.sort(function (x, y) { return x.start - y.start; });
  }

  function cells(line, sep) {
    var out = [], quoted = false, begin = 0;
    for (var i = 0; i <= line.length; i++) {
      if (line[i] === '"') quoted = !quoted;
      if (i === line.length || (line[i] === sep && !quoted)) { out.push([begin, line.slice(begin, i)]); begin = i + 1; }
    }
    return out;
  }
  function clean(c) { return c.trim().replace(/^["']+|["']+$/g, '').trim(); }

  function redact(line, hits) {
    hits.slice().sort(function (x, y) { return y.start - x.start; }).forEach(function (h) {
      line = line.slice(0, h.start) + (h.kind === 'PAN' ? h.masked : '[SUPPRIME]') + line.slice(h.end);
    });
    return line;
  }

  /* Analyse un texte entier. Un tableau CSV est reconnu si son en-tete contient une colonne CVV. */
  function analyse(text) {
    var lines = text.split(/\r?\n/), findings = [], masked = [], sep = ',', columns = [], card = false;
    [',', ';', '\t', '|'].reduce(function (best, s) {
      var n = lines[0].split(s).length;
      if (n > best) sep = s;
      return Math.max(best, n);
    }, 1);
    var head = cells(lines[0].replace(/^\ufeff/, ''), sep).map(function (c) { return clean(c[1]); });
    if (head.length > 1 && !/\d{3}/.test(lines[0])) {
      head.forEach(function (c, i) { if (CVV_COLUMN.test(c)) columns.push(i); });
      card = columns.length > 0 && head.some(function (c) { return CONTEXT.test(c); });
    }
    lines.forEach(function (line, i) {
      var hits = detect(line);
      if (i && columns.length && line.indexOf('cybershield:ignore') < 0) {
        cells(line, sep).forEach(function (c, k) {
          var v = clean(c[1]);
          if (columns.indexOf(k) < 0 || !/^\d{3,4}$/.test(v)) return;
          var at = c[0] + c[1].indexOf(v);
          if (!hits.some(function (h) { return h.start === at; }))
            hits.push({ kind: 'CVV', start: at, end: at + v.length, masked: '*'.repeat(v.length), severity: 'CRITIQUE', brand: '' });
        });
      }
      hits.forEach(function (h) {
        if (card && h.severity === 'MOYENNE') h.severity = 'ELEVEE';
        findings.push({ line: i + 1, kind: h.kind, masked: h.masked, severity: h.severity, brand: h.brand });
      });
      masked.push(redact(line, hits));
    });
    var order = { CRITIQUE: 0, ELEVEE: 1, MOYENNE: 2 };
    findings.sort(function (x, y) { return order[x.severity] - order[y.severity] || x.line - y.line; });
    return { findings: findings, masked: masked.join('\n'), lines: lines.length - (lines[lines.length - 1] === '' ? 1 : 0) };
  }

  var api = { detect: detect, redact: redact, analyse: analyse };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; return; }
  root.CyberCartes = api;

  /* ---------------------------------------------------------------- page */
  var $ = function (id) { return document.getElementById(id); };
  var NAMES = { PAN: 'Numéro de carte en clair', CVV: 'CVV conservé', PISTE: 'Piste magnétique conservée' };
  var LABELS = { CRITIQUE: 'Critique', ELEVEE: 'Élevée', MOYENNE: 'Moyenne' };
  var MAX = 20 * 1024 * 1024, SHOWN = 200, result = null, name = 'texte';

  function show(text) {
    result = analyse(text);
    var f = result.findings, body = $('lignes');
    body.textContent = '';
    f.slice(0, SHOWN).forEach(function (x) {
      var tr = document.createElement('tr');
      [LABELS[x.severity], NAMES[x.kind] + (x.brand ? ' (' + x.brand + ')' : ''), 'Ligne ' + x.line, x.masked].forEach(function (v, i) {
        var td = document.createElement('td');
        td.textContent = v;
        if (i === 0) td.className = x.severity;
        if (i === 3) td.className = 'mono';
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    var cards = f.filter(function (x) { return x.kind !== 'CVV'; }).length, codes = f.length - cards;
    $('bilan').textContent = f.length
      ? cards + (cards > 1 ? ' numéros de carte' : ' numéro de carte') + ' et ' + codes + ' CVV trouvés dans ' + result.lines + ' lignes.'
        + (f.length > SHOWN ? ' Les ' + SHOWN + ' premiers sont affichés.' : '')
      : 'Aucune donnée de carte trouvée dans ' + result.lines + ' lignes.';
    $('bilan').className = 'bilan ' + (f.length ? 'bad' : 'good');
    $('tableau').hidden = $('copie-bloc').hidden = !f.length;
    $('copie').textContent = result.masked.slice(0, 20000);
    $('resultat').hidden = false;
    $('resultat').scrollIntoView({ block: 'nearest' });
  }
  $('analyser').addEventListener('click', function () { name = 'texte'; show($('texte').value); });
  $('fichier').addEventListener('change', function () {
    var file = this.files[0];
    $('erreur').textContent = '';
    if (!file) return;
    if (file.size > MAX) { $('erreur').textContent = 'Fichier trop volumineux ici (20 Mo). Utilisez la ligne de commande.'; return; }
    file.text().then(function (text) {
      if (text.indexOf('\u0000') >= 0) {
        $('erreur').textContent = 'Ce format ne se lit pas ici. Pour un PDF ou un fichier Excel, utilisez la ligne de commande.';
        return;
      }
      name = file.name.replace(/\.[^.]*$/, '').replace(/\d{6,}/g, 'x');
      show(text);
    });
  });
  $('telecharger').addEventListener('click', function () {
    var url = URL.createObjectURL(new Blob([result.masked], { type: 'text/plain' })), a = document.createElement('a');
    a.href = url; a.download = name + '-masque.txt'; a.click();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  });
})(this);
