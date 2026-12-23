(() => {
  const overlay = document.getElementById("pending-payment-overlay");
  const closeBtn = document.getElementById("pending-close-btn");
  if (!overlay || !closeBtn) return;

  const REOPEN_DELAY_MS = 8000;
  let reopenTimer = null;

  function showPopup() {
    if (reopenTimer) {
      clearTimeout(reopenTimer);
      reopenTimer = null;
    }
    overlay.hidden = false;
  }

  function hideAndSchedulePopup() {
    overlay.hidden = true;
    if (reopenTimer) {
      clearTimeout(reopenTimer);
    }
    reopenTimer = setTimeout(showPopup, REOPEN_DELAY_MS);
  }

  closeBtn.addEventListener("click", hideAndSchedulePopup);

  // Show immediately when page loads
  showPopup();
})();
