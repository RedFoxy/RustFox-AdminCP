// Starts the download the server picked for this system (data-auto on #downloads); does nothing without it.
(function () {
  var box = document.getElementById("downloads");
  var url = box && box.getAttribute("data-auto");
  if (!url) return;
  var a = document.createElement("a");
  a.href = url;
  a.style.display = "none";
  document.body.appendChild(a);
  setTimeout(function () { a.click(); }, 300);
})();
