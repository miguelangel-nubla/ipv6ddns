(function () {
  var pre = document.querySelector("pre");
  if (!pre || !window.fetch || !window.DOMParser) return;
  var selecting = function () {
    var selection = window.getSelection && window.getSelection();
    return selection && !selection.isCollapsed;
  };
  setInterval(function () {
    if (document.hidden || selecting()) return;
    fetch(location.href, { headers: { Accept: "text/html" }, cache: "no-store" })
      .then(function (response) { return response.ok ? response.text() : null; })
      .then(function (html) {
        if (html === null || selecting()) return;
        var fresh = new DOMParser().parseFromString(html, "text/html").querySelector("pre");
        if (!fresh) return;
        var x = window.scrollX, y = window.scrollY;
        pre.innerHTML = fresh.innerHTML;
        if (window.ipv6ddnsDrawn) window.ipv6ddnsDrawn();
        window.scrollTo(x, y);
      })
      .catch(function () {});
  }, 5000);
})();
