// Small progressive-enhancement script shared by every page: copy-to-clipboard
// buttons on code blocks, a persisted light/dark theme toggle, a mobile nav
// drawer, and a client-side filter over the sidebar's module list.
(function () {
  document.querySelectorAll(".code-block").forEach(function (block) {
    var btn = block.querySelector(".copy-btn");
    var pre = block.querySelector("pre");
    if (!btn || !pre) return;
    btn.addEventListener("click", function () {
      var text = pre.innerText;
      try {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = "Copied";
          btn.classList.add("copied");
          setTimeout(function () {
            btn.textContent = "Copy";
            btn.classList.remove("copied");
          }, 1400);
        });
      } catch (e) {}
    });
  });

  var themeToggle = document.getElementById("themeToggle");
  var saved = null;
  try {
    saved = localStorage.getItem("cpts-notes-theme");
  } catch (e) {}
  if (saved === "dark" || saved === "light") {
    document.documentElement.setAttribute("data-theme", saved);
  }
  if (themeToggle) {
    themeToggle.addEventListener("click", function () {
      var current = document.documentElement.getAttribute("data-theme");
      var prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      var next = current ? (current === "dark" ? "light" : "dark") : prefersDark ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try {
        localStorage.setItem("cpts-notes-theme", next);
      } catch (e) {}
    });
  }

  var sidebar = document.getElementById("sidebar");
  var scrim = document.getElementById("scrim");
  var menuBtn = document.getElementById("menuBtn");
  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      sidebar.classList.add("open");
      scrim.classList.add("open");
    });
  }
  if (scrim) {
    scrim.addEventListener("click", function () {
      sidebar.classList.remove("open");
      scrim.classList.remove("open");
    });
  }

  var filterInput = document.getElementById("filterInput");
  var noMatch = document.getElementById("noMatch");
  if (filterInput) {
    filterInput.addEventListener("input", function () {
      var q = filterInput.value.trim().toLowerCase();
      var visibleCount = 0;
      document.querySelectorAll(".group").forEach(function (group) {
        var groupHas = false;
        group.querySelectorAll(".nav-item").forEach(function (item) {
          var title = item.textContent.toLowerCase();
          var match = !q || title.indexOf(q) !== -1;
          item.classList.toggle("hidden", !match);
          if (match) {
            groupHas = true;
            visibleCount++;
          }
        });
        group.style.display = groupHas ? "" : "none";
      });
      if (noMatch) noMatch.style.display = visibleCount === 0 ? "block" : "none";
    });
  }
})();
