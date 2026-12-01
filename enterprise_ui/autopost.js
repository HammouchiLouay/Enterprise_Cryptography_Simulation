// Scripts for the fictive Corvane Logistics identity provider pages (CSP forbids inline scripts).

// HTTP-POST binding: hand the signed SAML response to the service provider automatically.
const handoff = document.querySelector('form[data-autopost]');
if (handoff) {
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  setTimeout(() => handoff.submit(), reduced ? 0 : 900);
}

// Presentation presets (hub started with --presets): fill the password visibly, then sign in.
async function presetSignIn(form, email, password) {
  form.elements.email.value = email;
  const field = form.elements.password;
  field.focus();
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  for (let step = 1, steps = reduced ? 1 : 14; step <= steps; step += 1) {
    field.value = password.slice(0, Math.ceil(password.length * step / steps));
    await new Promise(resolve => setTimeout(resolve, reduced ? 0 : 18));
  }
  form.querySelector('button[type=submit]').classList.add('working');
  setTimeout(() => form.requestSubmit(), reduced ? 0 : 350);
}

const idpForm = document.querySelector('form.idp-form');
if (idpForm?.dataset.autofill) {
  setTimeout(() => presetSignIn(idpForm, idpForm.elements.email.value, idpForm.dataset.autofill), 500);
}

// Clicking a worker in the list fills in the email field (and signs in when presets are on).
for (const button of document.querySelectorAll('.person[data-email]')) {
  button.addEventListener('click', () => {
    if (button.dataset.password) {
      presetSignIn(idpForm, button.dataset.email, button.dataset.password);
      return;
    }
    idpForm.elements.email.value = button.dataset.email;
    idpForm.elements.password.focus();
  });
}
