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

  /* Interactive CSP-safe tooltip for Compliance Score Trend SVG */
  const trendWrap = document.getElementById("trendChartWrap");
  const trendTooltip = document.getElementById("trendTooltip");
  const trendHoverGuide = document.getElementById("trendHoverGuide");

  if (trendWrap && trendTooltip) {
    const hitNodes = trendWrap.querySelectorAll(".trend-hit");
    let activeGroup = null;
    let activeHit = null;

    function formatAuditTime(raw) {
      if (!raw) return "-";
      const match = String(raw).match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::(\d{2}))?(Z)?/);
      if (match) {
        const datePart = match[1];
        const hm = match[2];
        const sec = match[3] ? ":" + match[3] : "";
        const tz = match[4] ? " UTC" : "";
        return datePart + " " + hm + sec + tz;
      }
      return String(raw);
    }

    function createStatBox(label, value, valueClass) {
      const box = document.createElement("div");
      box.className = "trend-tip-stat";

      const lbl = document.createElement("span");
      lbl.className = "trend-tip-label";
      lbl.textContent = label;

      const val = document.createElement("span");
      val.className = "trend-tip-val" + (valueClass ? " " + valueClass : "");
      val.textContent = value;

      box.appendChild(lbl);
      box.appendChild(val);
      return box;
    }

    function renderTooltip(hitEl) {
      const rawTime = hitEl.getAttribute("data-audit-time") || "-";
      const scoreText = hitEl.getAttribute("data-audit-score") || "0%";
      const passCount = hitEl.getAttribute("data-audit-pass") || "0";
      const failCount = hitEl.getAttribute("data-audit-fail") || "0";
      const driftCount = hitEl.getAttribute("data-audit-drift") || "0";

      const numericScore = parseFloat(scoreText.replace("%", ""));
      let scoreClass = "trend-tip-score-fail";
      if (!Number.isNaN(numericScore)) {
        if (numericScore >= 90) {
          scoreClass = "trend-tip-score-pass";
        } else if (numericScore >= 70) {
          scoreClass = "trend-tip-score-warn";
        }
      }

      trendTooltip.textContent = "";

      const head = document.createElement("div");
      head.className = "trend-tip-head";

      const timeEl = document.createElement("span");
      timeEl.className = "trend-tip-time";
      timeEl.textContent = formatAuditTime(rawTime);

      const scoreEl = document.createElement("span");
      scoreEl.className = "trend-tip-score " + scoreClass;
      scoreEl.textContent = scoreText;

      head.appendChild(timeEl);
      head.appendChild(scoreEl);

      const grid = document.createElement("div");
      grid.className = "trend-tip-grid";
      grid.appendChild(createStatBox("PASS", passCount, "text-pass"));
      grid.appendChild(
        createStatBox("FAIL", failCount, Number(failCount) > 0 ? "text-fail" : "text-muted")
      );
      grid.appendChild(
        createStatBox("DRIFT", driftCount, Number(driftCount) > 0 ? "text-critical" : "text-pass")
      );

      trendTooltip.appendChild(head);
      trendTooltip.appendChild(grid);
    }

    function clearActiveState() {
      if (activeGroup) {
        activeGroup.classList.remove("is-active");
        const prevDot = activeGroup.querySelector(".trend-dot");
        if (prevDot) {
          prevDot.setAttribute("r", "4.5");
        }
        activeGroup = null;
      }
      activeHit = null;
      if (trendHoverGuide) {
        trendHoverGuide.classList.remove("is-visible");
      }
    }

    function hideTooltip() {
      clearActiveState();
      trendTooltip.classList.add("hidden");
      trendTooltip.setAttribute("aria-hidden", "true");
    }

    function showTooltip(hitEl) {
      clearActiveState();
      activeHit = hitEl;

      const group = hitEl.closest(".trend-point-group");
      if (group) {
        activeGroup = group;
        group.classList.add("is-active");
        const dot = group.querySelector(".trend-dot");
        if (dot) {
          dot.setAttribute("r", "6");
        }
        const px = group.getAttribute("data-point-x");
        if (trendHoverGuide && px) {
          trendHoverGuide.setAttribute("x1", px);
          trendHoverGuide.setAttribute("x2", px);
          trendHoverGuide.classList.add("is-visible");
        }
      }

      renderTooltip(hitEl);
      trendTooltip.classList.remove("hidden");
      trendTooltip.setAttribute("aria-hidden", "false");

      const wrapRect = trendWrap.getBoundingClientRect();
      const hitRect = hitEl.getBoundingClientRect();
      const tipRect = trendTooltip.getBoundingClientRect();

      const cx = hitRect.left - wrapRect.left + hitRect.width / 2;
      const cy = hitRect.top - wrapRect.top + hitRect.height / 2;

      const minLeft = 8;
      const maxLeft = Math.max(minLeft, wrapRect.width - tipRect.width - 8);
      const left = Math.max(minLeft, Math.min(cx - tipRect.width / 2, maxLeft));

      let top = cy - tipRect.height - 14;
      if (top < -6) {
        top = cy + 16;
      }

      trendTooltip.style.left = Math.round(left) + "px";
      trendTooltip.style.top = Math.round(top) + "px";
    }

    hitNodes.forEach(function (hitEl) {
      hitEl.addEventListener("mouseenter", function () {
        showTooltip(hitEl);
      });
      hitEl.addEventListener("mouseleave", function () {
        hideTooltip();
      });
      hitEl.addEventListener("focus", function () {
        showTooltip(hitEl);
      });
      hitEl.addEventListener("blur", function () {
        hideTooltip();
      });
      hitEl.addEventListener("click", function (ev) {
        ev.stopPropagation();
        if (activeHit === hitEl && !trendTooltip.classList.contains("hidden")) {
          hideTooltip();
        } else {
          showTooltip(hitEl);
        }
      });
      hitEl.addEventListener("keydown", function (ev) {
        if (ev.key === "Escape") {
          hideTooltip();
          hitEl.blur();
        }
      });
    });

    trendWrap.addEventListener("mouseleave", hideTooltip);
    document.addEventListener("click", function (ev) {
      if (!trendWrap.contains(ev.target)) {
        hideTooltip();
      }
    });
  }
})();
