// Cyber Shield 253 : rapport quotidien des visites par e-mail, et par WhatsApp si vous le souhaitez.
// A coller dans https://script.google.com avec le compte Google qui recevra le rapport.

// ---------- a remplir ----------
const JETON = 'COLLER-ICI-LE-MEME-JETON-QUE-DANS-RENDER';
const EMAIL = 'mekladeveloppeur@gmail.com';
const WHATSAPP_NUMERO = '';   // facultatif, avec l'indicatif, par exemple 253XXXXXXXX
const WHATSAPP_CLE = '';      // facultatif, la cle donnee par CallMeBot
const HEURE = 8;              // heure de Djibouti
// -------------------------------

const SITE = 'https://cybershield253.onrender.com';

// 1. A lancer une seule fois : programme l'envoi de chaque matin et envoie un essai tout de suite.
function installer() {
  ScriptApp.getProjectTriggers().forEach(t => ScriptApp.deleteTrigger(t));
  ScriptApp.newTrigger('rapportDuMatin').timeBased().everyDays(1).atHour(HEURE).inTimezone('Africa/Djibouti').create();
  envoyer_(lire_('aujourdhui'), 'Essai : ');
}

// 2. Lancee toute seule chaque matin : les visites de la veille.
function rapportDuMatin() {
  try {
    envoyer_(lire_('hier'), '');
  } catch (erreur) {
    MailApp.sendEmail(EMAIL, 'Cyber Shield 253 : rapport indisponible', String(erreur.message || erreur));
  }
}

function lire_(jour) {
  let dernier = '';
  for (let essai = 0; essai < 4; essai++) {          // le site gratuit s'endort : il faut parfois le reveiller
    if (essai) Utilities.sleep(30000);
    try {
      const r = UrlFetchApp.fetch(SITE + '/api/visites/?jour=' + jour, {headers: {Authorization: 'Bearer ' + JETON}, muteHttpExceptions: true});
      const code = r.getResponseCode();
      if (code === 200) return JSON.parse(r.getContentText());
      if (code === 401) throw new Error('Jeton refusé : il doit être identique dans Render et dans ce script.');
      if (code === 404) throw new Error('Rapport introuvable : ajoutez VISITES_JETON dans Render, et vérifiez que la version 0.9.0 est en ligne.');
      dernier = 'réponse ' + code;
    } catch (erreur) {
      if (/^(Jeton|Rapport)/.test(erreur.message)) throw erreur;
      dernier = erreur.message;
    }
  }
  throw new Error('Le site ne répond pas (' + dernier + ').');
}

function envoyer_(d, prefixe) {
  const s = n => n > 1 ? 's' : '';
  const titre = prefixe + d.visiteurs + ' visiteur' + s(d.visiteurs) + ' le ' + d.jour;
  const ecart = d.visiteurs - d.veille.visiteurs;
  const lignes = [
    'Visiteurs : ' + d.visiteurs + (ecart ? ' (' + (ecart > 0 ? '+' : '') + ecart + ' par rapport à la veille)' : ''),
    'Pages vues : ' + d.pages,
    'Sur 7 jours : ' + d.semaine.visites + ' visite' + s(d.semaine.visites) + ', ' + d.semaine.pages + ' page' + s(d.semaine.pages),
  ];
  const pages = d.pages_vues.map(p => p.page + ' : ' + p.vues);
  const equipe = d.equipe.map(m => m.membre + ' à ' + m.heure);
  const corps = lignes.join('\n') + '\n\nPages les plus vues\n' + (pages.join('\n') || 'Aucune') +
    '\n\nMembres de l\'équipe connectés\n' + (equipe.join('\n') || 'Aucun') + '\n\n' + SITE;
  MailApp.sendEmail({to: EMAIL, subject: 'Cyber Shield 253 : ' + titre, body: corps, name: 'Cyber Shield 253'});

  if (WHATSAPP_NUMERO && WHATSAPP_CLE) {             // seulement les totaux : CallMeBot est un service externe
    const url = 'https://api.callmebot.com/whatsapp.php?phone=' + encodeURIComponent(WHATSAPP_NUMERO) +
      '&apikey=' + encodeURIComponent(WHATSAPP_CLE) + '&text=' + encodeURIComponent('Cyber Shield 253, ' + d.jour + '\n' + lignes.join('\n'));
    try {
      const code = UrlFetchApp.fetch(url, {muteHttpExceptions: true}).getResponseCode();
      if (code !== 200) console.warn('WhatsApp non envoyé : réponse ' + code);
    } catch (erreur) {
      console.warn('WhatsApp non envoyé.');
    }
  }
}
