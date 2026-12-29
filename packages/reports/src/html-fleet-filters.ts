export const fleetFilters = String.raw`
(() => {
  "use strict";
  for (const form of document.querySelectorAll("[data-fleet-filter]")) {
    const panel = form.closest("[data-fleet-panel]");
    const search = form.querySelector("input");
    const clear = form.querySelector("button");
    const status = form.querySelector("[role=status]");
    const rows = Array.from(panel.querySelectorAll("tbody tr"), (row) => {
      const membership = row.querySelector("[data-fleet-members]");
      const memberCount = membership?.querySelector("[data-fleet-member-count]");
      const members = membership ? Array.from(membership.querySelectorAll("li"), (item) => ({
        item,
        text: Array.from(item.childNodes, (node) => node.textContent.trim()).join(" ").toLowerCase(),
      })) : [];
      const text = Array.from(row.cells, (cell) => Array.from(cell.childNodes)
        .filter((node) => node !== membership).map((node) => node.textContent.trim()).join(" ")).join(" ").toLowerCase();
      return { row, text, members, memberCount, defaultCount: memberCount?.textContent };
    });

    function apply() {
      const query = search.value.trim().toLowerCase();
      let visible = 0;
      for (const { row, text, members, memberCount, defaultCount } of rows) {
        const matches = query ? members.filter((member) => member.text.includes(query)) : [];
        const visibleMembers = matches.length > 0 ? new Set(matches) : null;
        for (const member of members) member.item.hidden = visibleMembers !== null && !visibleMembers.has(member);
        if (memberCount) memberCount.textContent = visibleMembers
          ? matches.length + " of " + members.length + " devices" : defaultCount;
        row.hidden = !text.includes(query) && matches.length === 0;
        if (!row.hidden) visible++;
      }
      status.textContent = visible + " of " + rows.length + " rows";
    }

    form.addEventListener("submit", (event) => event.preventDefault());
    search.addEventListener("input", apply);
    clear.addEventListener("click", () => {
      form.reset();
      apply();
      search.focus();
    });
    form.hidden = false;
    apply();
  }
})();
`;
