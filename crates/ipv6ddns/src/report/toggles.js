(function () {
  var box = document.getElementById("hide-link-local");
  try {
    box.checked = localStorage.getItem("hide-link-local") === "1";
    box.addEventListener("change", function () {
      localStorage.setItem("hide-link-local", box.checked ? "1" : "0");
    });
  } catch (e) {}
})();
