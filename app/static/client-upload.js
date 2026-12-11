// Client page: asks for confirmation before destructive forms, fills in the upload form from the file
// name and sends the file as the raw body of a PUT (with a progress bar).
(function () {
  document.addEventListener("submit", function (e) {
    var text = e.target.getAttribute && e.target.getAttribute("data-confirm");
    if (text && !window.confirm(text)) e.preventDefault();
  });

  var form = document.getElementById("upload-form");
  if (!form) return;
  var $ = function (id) { return document.getElementById(id); };
  var file = $("up-file"), kind = $("up-kind"), version = $("up-version"), status = $("up-status"), bar = $("up-bar");

  function setIfKnown(select, value) {
    if (!value) return;
    for (var i = 0; i < select.options.length; i++) {
      if (select.options[i].value === value) { select.value = value; return; }
    }
  }

  function guess() {
    var f = file.files[0];
    if (!f) return;
    fetch("/admin/client/parse?name=" + encodeURIComponent(f.name) + "&kind=" + encodeURIComponent(kind.value),
          { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (info) {
        setIfKnown($("up-platform"), info.platform);
        setIfKnown($("up-arch"), info.arch);
        setIfKnown($("up-format"), info.format);
        if (kind.value === "custom") version.value = info.next_version || form.getAttribute("data-next") || "";
        else version.value = info.version ? info.version.split("+")[0] : "";
      })
      .catch(function () {});
  }
  file.addEventListener("change", guess);
  kind.addEventListener("change", guess);

  function show(text, link) {
    status.textContent = text;
    if (link) {
      var a = document.createElement("a");
      a.href = form.getAttribute("data-readme-url");
      a.target = "_blank"; a.rel = "noopener";
      a.textContent = form.getAttribute("data-readme-text");
      status.appendChild(document.createTextNode(" "));
      status.appendChild(a);
    }
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var f = file.files[0];
    if (!f) return;
    var q = "kind=" + encodeURIComponent(kind.value) + "&version=" + encodeURIComponent(version.value.trim()) +
      "&platform=" + encodeURIComponent($("up-platform").value) + "&arch=" + encodeURIComponent($("up-arch").value) +
      "&format=" + encodeURIComponent($("up-format").value) + "&name=" + encodeURIComponent(f.name);
    var xhr = new XMLHttpRequest();
    xhr.open("PUT", "/admin/client/upload?" + q);
    xhr.setRequestHeader("X-CSRF-Token", form.getAttribute("data-csrf"));
    xhr.upload.onprogress = function (ev) {
      if (ev.lengthComputable) { bar.hidden = false; bar.value = Math.round(100 * ev.loaded / ev.total); }
    };
    xhr.onload = function () {
      var body = {};
      try { body = JSON.parse(xhr.responseText); } catch (err) { /* not JSON: a proxy page */ }
      if (xhr.status === 200 && body.ok) {
        show(form.getAttribute("data-msg-done"));
        window.location.href = "/admin/client?m=client_uploaded#versions";
      } else if (xhr.status === 413 && !body.error) {
        show(form.getAttribute("data-msg-413"), true);
      } else {
        show(body.error || form.getAttribute("data-msg-fail"));
      }
      $("up-go").disabled = false;
    };
    xhr.onerror = function () { show(form.getAttribute("data-msg-fail")); $("up-go").disabled = false; };
    $("up-go").disabled = true;
    show("");
    xhr.send(f);
  });
})();
