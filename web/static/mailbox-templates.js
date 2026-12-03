document.addEventListener("change", (event) => {
  const picker = event.target;
  if (!(picker instanceof HTMLSelectElement) || !picker.matches("[data-mailbox-template]")) return;

  const { quota, active } = picker.selectedOptions[0].dataset;
  picker.form.elements.namedItem("quota").value = quota;
  picker.form.elements.namedItem("active").value = active;
});
