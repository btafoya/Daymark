$(function () {
  // Passkey login: username optional (blank = pick a discoverable passkey in the browser dialog).
  var b64u = {
    dec: function (v) {
      var s = v.replace(/-/g, '+').replace(/_/g, '/');
      while (s.length % 4) { s += '='; }
      return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }).buffer;
    },
    enc: function (b) {
      return btoa(String.fromCharCode.apply(null, new Uint8Array(b)))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
  };
  function loginError(msg) { $('#error').text(msg).removeClass('d-none'); }
  if (window.PublicKeyCredential) {
    $.getJSON('/api/auth/webauthn/login/available').done(function (r) {
      $('#passkey-login').prop('hidden', !r.enabled);
    });
  }
  $('#passkey-login').on('click', function () {
    $('#error').addClass('d-none');
    $.ajax({
      method: 'POST', url: '/api/auth/webauthn/login/start', contentType: 'application/json',
      data: JSON.stringify({ username_or_email: $('#user').val() || null }),
    }).then(function (resp) {
      var pk = resp.challenge.publicKey;
      pk.challenge = b64u.dec(pk.challenge);
      (pk.allowCredentials || []).forEach(function (c) { c.id = b64u.dec(c.id); });
      return navigator.credentials.get(resp.challenge).then(function (cred) {
        return $.ajax({
          method: 'POST', url: '/api/auth/webauthn/login/finish', contentType: 'application/json',
          data: JSON.stringify({
            challenge_id: resp.challenge_id,
            credential: {
              id: cred.id, rawId: b64u.enc(cred.rawId), type: cred.type,
              response: {
                authenticatorData: b64u.enc(cred.response.authenticatorData),
                clientDataJSON: b64u.enc(cred.response.clientDataJSON),
                signature: b64u.enc(cred.response.signature),
                userHandle: cred.response.userHandle ? b64u.enc(cred.response.userHandle) : null,
              },
            },
          }),
        });
      });
    }).done(function (resp) {
      localStorage.setItem('csrf', resp.csrf_token);
      window.location.href = '/';
    }).fail(function (err) {
      loginError(err && err.responseJSON && err.responseJSON.error
        || 'Passkey sign in failed' + (err && err.name ? ' (' + err.name + ').' : '.'));
    });
  });

  $('#login-form').on('submit', function (ev) {
    ev.preventDefault();
    $('#error').addClass('d-none');
    $.ajax({
      method: 'POST',
      url: '/api/auth/login',
      contentType: 'application/json',
      data: JSON.stringify({
        username_or_email: $('#user').val(),
        password: $('#pass').val(),
        totp_code: $('#totp').val() || null,
      }),
    })
      .done(function (resp) {
        localStorage.setItem('csrf', resp.csrf_token);
        window.location.href = '/';
      })
      .fail(function (xhr) {
        if (xhr.status === 401 && $('#totp-row').prop('hidden')) {
          $('#totp-row').prop('hidden', false);
          $('#error').text('Enter your two-factor code.').removeClass('d-none');
        } else {
          $('#error').text(xhr.responseJSON && xhr.responseJSON.error || 'Sign in failed').removeClass('d-none');
        }
      });
  });
});
