// AI Threat Modeler UI helpers. No external requests: Mermaid is served locally.
(function () {
  if (window.mermaid) {
    window.mermaid.initialize({ startOnLoad: true, securityLevel: "strict", theme: "default",
      flowchart: { htmlLabels: false, curve: "basis" } });
  }

  // Show a "working" overlay on forms that take a few seconds.
  document.querySelectorAll("form[data-busy]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var overlay = document.getElementById("overlay");
      if (overlay) {
        overlay.querySelector(".msg").textContent = form.getAttribute("data-busy");
        overlay.classList.add("on");
      }
      form.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
    });
  });

  // Confirm destructive actions without a browser dialog: first click arms the button.
  document.querySelectorAll("button[data-confirm]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      if (btn.dataset.armed !== "1") {
        e.preventDefault();
        btn.dataset.armed = "1";
        btn.textContent = btn.getAttribute("data-confirm");
      }
    });
  });

  // Clickable table rows.
  document.querySelectorAll("tr[data-href]").forEach(function (tr) {
    tr.classList.add("clickable");
    tr.addEventListener("click", function (e) {
      if (e.target.closest("a")) { return; }
      window.location = tr.getAttribute("data-href");
    });
  });

  // Kiosk: after N idle minutes, warn for 30 s, then wipe the session for the next visitor.
  var idleMinutes = parseFloat(document.body.getAttribute("data-idle-minutes") || "0");
  if (idleMinutes > 0) {
    var last = Date.now();
    var banner = document.getElementById("idle-banner");
    var count = document.getElementById("idle-count");
    ["mousemove", "keydown", "mousedown", "touchstart", "scroll"].forEach(function (ev) {
      window.addEventListener(ev, function () { last = Date.now(); banner.classList.remove("on"); }, { passive: true });
    });
    setInterval(function () {
      var idle = (Date.now() - last) / 1000;
      var left = Math.ceil(idleMinutes * 60 + 30 - idle);
      if (idle > idleMinutes * 60) {
        banner.classList.add("on");
        count.textContent = String(Math.max(0, left));
        if (left <= 0) { document.getElementById("idle-reset").submit(); last = Date.now() + 1e9; }
      }
    }, 1000);
  }

  // Playground: templates fill the payload form.
  document.querySelectorAll("button[data-template]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      var t = JSON.parse(btn.getAttribute("data-template"));
      var form = document.getElementById("lab-form");
      form.payload.value = t.payload;
      form.question.value = t.question;
      var ch = form.querySelector('input[name="channel"][value="' + t.channel + '"]');
      if (ch) { ch.checked = true; }
    });
  });
  document.querySelectorAll("button[data-preset]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      var on = btn.getAttribute("data-preset") === "on";
      document.querySelectorAll("#lab-form input[name^='c_']").forEach(function (cb) { cb.checked = on; });
    });
  });

  // Demo page: ready-made prompts fill the form.
  document.querySelectorAll("button[data-prompt]").forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      var form = document.getElementById("ask-form");
      form.prompt.value = btn.getAttribute("data-prompt");
      form.user.value = btn.getAttribute("data-user");
      form.role.value = btn.getAttribute("data-role");
      var explain = document.getElementById("prompt-explain");
      if (explain) { explain.textContent = btn.getAttribute("data-explain"); }
      form.prompt.focus();
    });
  });
})();
