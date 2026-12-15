(function () {
  "use strict";

  const toast = document.getElementById("toastBanner");
  const runBtn = document.getElementById("btnRunPipeline");

  function showToast(message, isWarning) {
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden", "toast-warn");
    if (isWarning) {
      toast.classList.add("toast-warn");
    }
    window.clearTimeout(toast._hideTimer);
    toast._hideTimer = window.setTimeout(function () {
      toast.classList.add("hidden");
    }, 6500);
  }

  if (runBtn) {
    runBtn.addEventListener("click", async function () {
      const originalText = runBtn.textContent;
      runBtn.disabled = true;
      runBtn.textContent = "Menjalankan...";
      try {
        const resp = await fetch("/api/pipeline/run", { method: "POST" });
        const payload = await resp.json();
        showToast(payload.message || "Sinkronisasi selesai.", !payload.ok);
        if (payload.ok) {
          window.setTimeout(function () {
            window.location.reload();
          }, 1200);
        }
      } catch (err) {
        showToast("Gagal menghubungi API pipeline: " + err.message, true);
      } finally {
        runBtn.disabled = false;
        runBtn.textContent = originalText;
      }
    });
  }

  document.querySelectorAll(".copy-cmd-btn").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const cmd = btn.getAttribute("data-command") || "";
      if (!cmd) return;
      try {
        await navigator.clipboard.writeText(cmd);
        const oldText = btn.textContent;
        btn.textContent = "Copied!";
        showToast("Perintah remediasi berhasil disalin ke clipboard.", false);
        window.setTimeout(function () {
          btn.textContent = oldText;
        }, 1600);
      } catch (_err) {
        showToast("Gagal menyalin otomatis. Silakan salin manual dari kotak perintah.", true);
      }
    });
  });
})();
