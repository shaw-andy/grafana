import { config } from '@grafana/runtime';

/**
 * Ends the session with a form POST, so the browser follows the server's redirect to the
 * login page or to the identity provider's sign-out URL. The server only accepts POST here.
 */
export function submitLogout() {
  const form = document.createElement('form');
  form.method = 'POST';
  form.action = `${config.appSubUrl}/logout`;
  form.style.display = 'none';
  document.body.appendChild(form);
  form.submit();
}
