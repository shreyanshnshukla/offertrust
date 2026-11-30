/* OfferTrust — JavaScript */
"use strict";

// CSRF token helper
function getCsrfToken() {
  const input = document.querySelector('input[name="csrf_token"]');
  return input ? input.value : "";
}

// Tab switching
function initTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tabId = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const panel = document.getElementById("tab-" + tabId);
      if (panel) panel.classList.add("active");
    });
  });
}

// File upload drag-and-drop
function initFileUpload() {
  const area = document.querySelector(".file-upload-area");
  const input = document.querySelector('input[type="file"]');
  if (!area || !input) return;

  area.addEventListener("click", () => input.click());
  area.addEventListener("dragover", (e) => {
    e.preventDefault();
    area.classList.add("dragover");
  });
  area.addEventListener("dragleave", () => area.classList.remove("dragover"));
  area.addEventListener("drop", (e) => {
    e.preventDefault();
    area.classList.remove("dragover");
    if (e.dataTransfer.files.length) {
      input.files = e.dataTransfer.files;
      updateFileLabel(e.dataTransfer.files[0]);
    }
  });
  input.addEventListener("change", () => {
    if (input.files.length) updateFileLabel(input.files[0]);
  });

  function updateFileLabel(file) {
    const label = area.querySelector(".file-upload-text");
    if (label) {
      const size = (file.size / 1024 / 1024).toFixed(2);
      label.innerHTML = `<strong>${file.name}</strong> (${size} MB)`;
    }
  }
}

// Auto-dismiss alerts
function initAlerts() {
  document.querySelectorAll(".alert[data-auto-dismiss]").forEach((el) => {
    setTimeout(() => el.remove(), 4000);
  });
}

// Live region for a11y notifications
function announceToScreenReader(msg) {
  const region = document.getElementById("live-region");
  if (region) {
    region.textContent = msg;
    setTimeout(() => (region.textContent = ""), 3000);
  }
}

// CTC auto-calculation
function initCtcCalc() {
  const fixed = document.getElementById("ctc_fixed");
  const variable = document.getElementById("ctc_variable");
  const total = document.getElementById("ctc_total");
  if (!fixed || !total) return;

  function update() {
    const f = parseFloat(fixed.value) || 0;
    const v = parseFloat(variable ? variable.value : 0) || 0;
    if (!total.readOnly) total.value = (f + v).toFixed(0);
  }
  fixed.addEventListener("input", update);
  if (variable) variable.addEventListener("input", update);
}

// Confirm dangerous actions
function confirmAction(msg) {
  return confirm(msg || "Are you sure?");
}

// Initialize all on DOMContentLoaded
document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  initFileUpload();
  initAlerts();
  initCtcCalc();

  // Keyboard navigation for consent items
  document.querySelectorAll(".consent-item").forEach((item) => {
    item.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        const checkbox = item.querySelector('input[type="checkbox"]');
        if (checkbox) {
          checkbox.checked = !checkbox.checked;
          announceToScreenReader(checkbox.checked ? "Consent enabled" : "Consent disabled");
        }
      }
    });
  });
});
