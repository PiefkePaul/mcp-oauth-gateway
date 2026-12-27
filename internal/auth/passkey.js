// Passkey ceremonies for the gateway's account pages.
//
// A form with data-passkey="create" or data-passkey="get" is sent in two
// steps. First its fields go to data-passkey-begin, which answers with the
// options for the browser's passkey dialog. The dialog's answer is put into
// the hidden field passkey_response and the form is then sent as usual.
(function () {
  "use strict";

  function decode(value) {
    var text = value.replace(/-/g, "+").replace(/_/g, "/");
    while (text.length % 4) {
      text += "=";
    }
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function encode(buffer) {
    if (!buffer) {
      return undefined;
    }
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeDescriptors(list) {
    return (list || []).map(function (item) {
      var copy = Object.assign({}, item);
      copy.id = decode(item.id);
      return copy;
    });
  }

  function creationOptions(publicKey) {
    var options = Object.assign({}, publicKey);
    options.challenge = decode(publicKey.challenge);
    options.user = Object.assign({}, publicKey.user, { id: decode(publicKey.user.id) });
    options.excludeCredentials = decodeDescriptors(publicKey.excludeCredentials);
    return options;
  }

  function requestOptions(publicKey) {
    var options = Object.assign({}, publicKey);
    options.challenge = decode(publicKey.challenge);
    options.allowCredentials = decodeDescriptors(publicKey.allowCredentials);
    return options;
  }

  function credentialJSON(credential) {
    var response = credential.response;
    var out = {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: { clientDataJSON: encode(response.clientDataJSON) }
    };
    if (credential.authenticatorAttachment) {
      out.authenticatorAttachment = credential.authenticatorAttachment;
    }
    if (response.attestationObject) {
      out.response.attestationObject = encode(response.attestationObject);
      if (response.getTransports) {
        out.response.transports = response.getTransports();
      }
    } else {
      out.response.authenticatorData = encode(response.authenticatorData);
      out.response.signature = encode(response.signature);
      if (response.userHandle && response.userHandle.byteLength) {
        out.response.userHandle = encode(response.userHandle);
      }
    }
    return out;
  }

  function showError(form, message) {
    var target = form.querySelector("[data-passkey-error]");
    if (!target) {
      return;
    }
    target.textContent = message;
    target.hidden = !message;
  }

  function setBusy(form, busy) {
    var buttons = form.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = busy;
    }
  }

  function run(form) {
    var answer = form.querySelector('input[name="passkey_response"]');
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showError(form, "Dieser Browser unterstützt keine Passkeys.");
      return;
    }
    showError(form, "");
    setBusy(form, true);
    var create = form.getAttribute("data-passkey") === "create";

    fetch(form.getAttribute("data-passkey-begin"), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Accept": "application/json" },
      body: new URLSearchParams(new FormData(form))
    })
      .then(function (reply) {
        return reply.json().catch(function () {
          throw new Error("Die Seite ist abgelaufen. Bitte neu laden.");
        });
      })
      .then(function (data) {
        if (data.error || !data.publicKey) {
          throw new Error(data.error || "Der Server hat keine Passkey-Anfrage geliefert.");
        }
        if (create) {
          return navigator.credentials.create({ publicKey: creationOptions(data.publicKey) });
        }
        return navigator.credentials.get({ publicKey: requestOptions(data.publicKey) });
      })
      .then(function (credential) {
        if (!credential) {
          throw new Error("Kein Passkey ausgewählt.");
        }
        answer.value = JSON.stringify(credentialJSON(credential));
        var passwords = form.querySelectorAll('input[type="password"]');
        for (var i = 0; i < passwords.length; i++) {
          passwords[i].value = "";
        }
        form.submit();
      })
      .catch(function (error) {
        setBusy(form, false);
        var message = error && error.message ? error.message : "";
        if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) {
          message = "Abgebrochen oder vom Gerät abgelehnt.";
        } else if (error && error.name === "InvalidStateError") {
          message = "Dieser Passkey ist für das Konto schon eingerichtet.";
        }
        showError(form, message || "Der Passkey ließ sich nicht verwenden.");
      });
  }

  function init() {
    var forms = document.querySelectorAll("form[data-passkey]");
    for (var i = 0; i < forms.length; i++) {
      forms[i].addEventListener("submit", function (event) {
        var answer = event.target.querySelector('input[name="passkey_response"]');
        if (answer && answer.value) {
          return;
        }
        event.preventDefault();
        run(event.target);
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
