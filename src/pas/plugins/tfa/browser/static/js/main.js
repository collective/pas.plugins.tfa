/*
    Document   : main.js
    Description:
        Auxiliary scripts for `pas.plugins.tfa`.
*/

// This is called on successful login.
// It closes the modal and reloads the page.
// Any changes here should be minified (run make "build-js" from package dir)
window.tfalogin = (modal, response, state, xhr, form) => {
  if (form && form[0].action.indexOf("@@tfa") >= 0) {
    if (String(response).indexOf("data-tfa-recovery-codes") >= 0) {
      // 2FA was just set up: show the recovery codes in the modal.
      return;
    }
    modal.options.displayInModal = false;
    modal.hide()
    window.parent.location.reload();
    return;
  }

  if (form && form[0].action.indexOf("/login") >= 0) {
    if (String(response).indexOf('name="form.widgets.token"') >= 0) {
      // The password was right and the code is needed next:
      // keep the modal open and show the code step in it.
      return;
    }
    modal.options.displayInModal = false;
    modal.hide()
    window.parent.location.reload();
  }
}

// Recovery codes: "Download" and "Copy" buttons, and "Continue" only after
// "I have stored my recovery codes" is ticked. Delegated and in the capture
// phase, so it also works in the login modal, which moves the "Continue"
// button to its footer and submits it with its own click handler.
document.addEventListener(
  "click",
  (event) => {
    const button = event.target.closest("button");
    const box = document.querySelector("[data-tfa-recovery-codes]");
    if (!button || !box) {
      return;
    }
    const text = `${box.querySelector("pre").textContent.trim()}\n`;
    if (button.dataset.tfaCopy) {
      navigator.clipboard.writeText(text).then(() => {
        button.textContent = button.dataset.tfaCopy;
      });
    } else if (button.dataset.tfaDownload) {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      link.download = button.dataset.tfaDownload;
      document.body.append(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(link.href);
    } else if (button.name === "form.buttons.continue") {
      const stored = box.querySelector("[data-tfa-stored]");
      if (stored && !stored.checked) {
        event.preventDefault();
        event.stopImmediatePropagation();
        stored.reportValidity();
      }
    }
  },
  true,
);
