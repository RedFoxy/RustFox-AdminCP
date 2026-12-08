// Drop-down menus (<details class="dd">): only one open at a time, closed by a click outside or Esc.
(function () {
  var menus = document.querySelectorAll("details.dd");
  function closeAll(except) {
    for (var i = 0; i < menus.length; i++) {
      if (menus[i] !== except) menus[i].removeAttribute("open");
    }
  }
  for (var i = 0; i < menus.length; i++) {
    menus[i].addEventListener("toggle", function (e) {
      if (e.target.open) closeAll(e.target);
    });
  }
  document.addEventListener("click", function (e) {
    if (!e.target.closest || !e.target.closest("details.dd")) closeAll(null);
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      var open = document.querySelector("details.dd[open]");
      closeAll(null);
      if (open) open.querySelector("summary").focus();
    }
  });
})();
