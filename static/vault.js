"use strict";

const fileInput = document.getElementById("file");
if (fileInput) {
  fileInput.addEventListener("change", () => {
    document.getElementById("selected-file").textContent =
      fileInput.files.length ? fileInput.files[0].name : "";
  });
}

const multiFileInput = document.getElementById("files");
if (multiFileInput) {
  multiFileInput.addEventListener("change", () => {
    const names = Array.from(multiFileInput.files, (file) => file.name);
    document.getElementById("selected-file").textContent = names.join(", ");
  });
}

const searchInput = document.getElementById("file-search");
if (searchInput) {
  searchInput.addEventListener("input", (event) => {
    const query = event.target.value.toLowerCase();
    document.querySelectorAll(".file-table tbody tr").forEach((row) => {
      row.hidden = !row.dataset.filename.includes(query);
    });
  });
}

document.querySelectorAll("[data-confirm-delete]").forEach((form) => {
  form.addEventListener("submit", (event) => {
    if (!window.confirm(form.dataset.confirmDelete)) {
      event.preventDefault();
    }
  });
});

const copyShareLink = document.getElementById("copy-share-link");
if (copyShareLink) {
  copyShareLink.addEventListener("click", async () => {
    const shareUrl = document.getElementById("new-share-url");
    try {
      await navigator.clipboard.writeText(shareUrl.value);
      copyShareLink.textContent = "Copied";
    } catch {
      shareUrl.select();
      document.execCommand("copy");
      copyShareLink.textContent = "Copied";
    }
  });
}
