(function () {
  var pre = document.querySelector("pre");
  if (!pre || !pre.closest) return;
  var filter = document.getElementById("filter");
  var folds = {};
  try { folds = JSON.parse(localStorage.getItem("folds") || "{}") || {}; } catch (e) {}
  var save = function () {
    try { localStorage.setItem("folds", JSON.stringify(folds)); } catch (e) {}
  };
  var folded = function (entry) {
    return entry.classList.contains("shut") ||
      (entry.classList.contains("d") && !entry.classList.contains("open"));
  };
  var set = function (entry, shut) {
    entry.classList.toggle("shut", shut);
    entry.classList.toggle("open", !shut);
    folds[entry.getAttribute("data-k")] = shut ? 1 : 0;
  };
  var drawn = function () {
    var entries = pre.querySelectorAll("f-e");
    for (var i = 0; i < entries.length; i++) {
      var key = entries[i].getAttribute("data-k");
      if (Object.prototype.hasOwnProperty.call(folds, key)) {
        entries[i].classList.add(folds[key] ? "shut" : "open");
      }
    }
    var text = filter ? filter.value.trim().toLowerCase() : "";
    var units = pre.querySelectorAll(".u");
    for (var j = 0; j < units.length; j++) {
      units[j].classList.toggle(
        "x", text !== "" && units[j].textContent.toLowerCase().indexOf(text) < 0);
    }
  };
  var reveal = function (hash) {
    var id = hash.slice(1);
    try { id = decodeURIComponent(id); } catch (e) {}
    var place = id && document.getElementById(id);
    if (!place) return null;
    for (var entry = place.closest("f-e"); entry;
         entry = entry.parentElement && entry.parentElement.closest("f-e")) {
      if (folded(entry)) set(entry, false);
    }
    if (place.closest(".u.x") && filter) { filter.value = ""; drawn(); }
    save();
    return place;
  };
  pre.addEventListener("click", function (event) {
    var link = event.target.closest("a[href^='#']");
    if (link) { reveal(link.getAttribute("href")); return; }
    var mark = event.target.closest("f-t, .heading");
    var entry = mark && mark.closest("f-e");
    if (!entry) return;
    set(entry, !folded(entry));
    save();
  });
  window.addEventListener("hashchange", function () {
    var place = reveal(location.hash);
    if (place) place.scrollIntoView();
  });
  if (filter) filter.addEventListener("input", drawn);
  window.ipv6ddnsDrawn = drawn;
  drawn();
  if (location.hash) {
    var place = reveal(location.hash);
    if (place) place.scrollIntoView();
  }
})();
