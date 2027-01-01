export const findingFilters = String.raw`
(() => {
  "use strict";
  const form = document.getElementById("finding-filters");
  const search = document.getElementById("finding-search");
  const severity = document.getElementById("finding-severity");
  const inclusion = document.getElementById("finding-inclusion");
  const action = document.getElementById("finding-action");
  const device = document.getElementById("finding-device");
  const count = document.getElementById("finding-count");
  const empty = document.getElementById("finding-no-matches");
  const rows = Array.from(document.querySelectorAll("#finding-rows tr"), (row) => ({
    row,
    text: row.textContent.toLowerCase(),
  }));

  function apply() {
    for (const select of [action, device]) {
      select.title = select.value ? select.selectedOptions[0].label : "";
    }
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    for (const { row, text } of rows) {
      const matches =
        (!query || text.includes(query)) &&
        (!severity.value || row.dataset.severity === severity.value) &&
        (!inclusion.value || row.dataset.inclusion === inclusion.value) &&
        (!action.value || row.dataset.action === action.value) &&
        (!device.value || row.dataset.device === device.value);
      row.hidden = !matches;
      if (matches) visible++;
    }
    count.textContent = visible + " of " + rows.length + " findings";
    empty.hidden = visible !== 0;
  }

  form.addEventListener("input", apply);
  form.addEventListener("submit", (event) => event.preventDefault());
  document.getElementById("finding-clear").addEventListener("click", () => {
    form.reset();
    apply();
    search.focus();
  });
  for (const link of document.querySelectorAll("[data-filter-action], [data-filter-device]")) {
    link.addEventListener("click", () => {
      form.reset();
      action.value = link.dataset.filterAction || "";
      device.value = link.dataset.filterDevice || "";
      apply();
    });
  }

  form.hidden = false;
  apply();
})();
`;
