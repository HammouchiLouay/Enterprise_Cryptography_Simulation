// Scripts for the fictive Corvane Logistics identity provider pages (CSP forbids inline scripts).

// HTTP-POST binding: hand the signed SAML response to the service provider automatically.
const handoff = document.querySelector('form[data-autopost]');
if (handoff) {
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  setTimeout(() => handoff.submit(), reduced ? 0 : 900);
}

// Clicking a worker in the list fills in the email field.
for (const button of document.querySelectorAll('.person[data-email]')) {
  button.addEventListener('click', () => {
    const email = document.querySelector('input[name="email"]');
    email.value = button.dataset.email;
    document.querySelector('input[name="password"]').focus();
  });
}
