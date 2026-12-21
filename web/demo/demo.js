'use strict';
const byId = id => document.getElementById(id);
byId('route').textContent = 'Origine locale · ' + location.host;
function show(title, detail, state) {
  byId('result').className = state;
  byId('status').textContent = title;
  byId('detail').textContent = detail;
}
async function send(button, url, options = {}) {
  button.disabled = true;
  show('En cours', 'Requête locale…', '');
  try {
    const response = await fetch(url, options);
    const body = await response.text();
    const label = 'HTTP ' + response.status + ' · ' + url.split('?')[0];
    if (body === 'Request rejected by PyGuard') {
      const delay = response.headers.get('Retry-After');
      show(label + ' · Blocage WAF', delay ? 'Réessayez dans ' + delay + ' s.' :
        'PyGuard a refusé la requête avant son arrivée sur le site.', 'deny');
    } else if (response.headers.get('Content-Type')?.includes('application/json')) {
      const data = JSON.parse(body);
      show(label + ' · Réponse du site', data.message || 'Vérifiez les champs du formulaire.',
        response.ok ? 'ok' : 'warn');
    } else {
      show(label, 'Réponse inattendue. Vérifiez le proxy et le site local.', 'warn');
    }
  } catch {
    show('Connexion impossible', 'Vérifiez les deux services locaux.', 'warn');
  } finally {
    button.disabled = false;
    if (byId('result').getBoundingClientRect().top < 0)
      byId('result').scrollIntoView({block:'nearest'});
  }
}
byId('probe').onclick = () => send(byId('probe'), '/private');
for (const form of document.forms) {
  form.onsubmit = event => {
    event.preventDefault();
    const button = form.querySelector('button');
    const data = new FormData(form);
    const path = form.getAttribute('action');
    if (form.method === 'get') send(button, path + '?' + new URLSearchParams(data));
    else send(button, path, {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify(Object.fromEntries(data))});
  };
}
