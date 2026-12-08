// Copies the code from the link (after the "#", never sent to the server with the page request)
// into the hidden form field and removes it from the address bar.
(function () {
  var m = /[#&]t=([A-Za-z0-9_-]{20,200})/.exec(window.location.hash);
  var field = document.getElementById("token");
  if (m && field) {
    field.value = m[1];
    history.replaceState(null, "", window.location.pathname);
  } else if (!(field && field.value)) {
    var warn = document.getElementById("no-token");
    var form = document.getElementById("token-form");
    if (warn) warn.hidden = false;
    if (form) form.hidden = true;
  }
})();
