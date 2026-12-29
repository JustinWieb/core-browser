// Finds the text boxes and menus on screen. The server runs this in the page being viewed, in a world of its own.
(() => {
  const ids = window.__ids ||= new WeakMap(), number = (box) => ids.get(box) || (ids.set(box, ids.last = (ids.last || 0) + 1), ids.last);
  const found = [], menus = [], plain = ["button", "submit", "reset", "checkbox", "radio", "file", "image", "range", "color", "hidden"];
  const look = (root, left, top, live) => {
    for (const box of root.querySelectorAll("*")) {
      if (box.shadowRoot) look(box.shadowRoot, left, top, live);
      const tag = box.tagName;
      const text = tag === "TEXTAREA" || (tag === "INPUT" && !plain.includes(box.type)) || (box.hasAttribute("contenteditable") && box.isContentEditable);
      if (!text && tag !== "SELECT" && tag !== "IFRAME") continue;
      const r = box.getBoundingClientRect();
      if (r.width < 4 || r.height < 4 || r.bottom < 0 || r.right < 0 || r.top > innerHeight || r.left > innerWidth || box.disabled || box.readOnly) continue;
      if (tag === "IFRAME") {
        try { box.contentDocument && look(box.contentDocument, left + r.left + box.clientLeft, top + r.top + box.clientTop, live && root.activeElement === box); } catch {}
        continue;
      }
      const at = [r.left + left, r.top + top, r.width, r.height].map(Math.round);
      if (tag === "SELECT") {
        if (box.multiple || box.size > 1) continue;
        found.push({ at, menu: menus.push(box) - 1, value: box.selectedIndex, options: [...box.options].slice(0, 400).map((o) => (o.disabled ? "" : o.label.slice(0, 2000))) });
      } else {
        const about = [box.autocomplete, box.type, box.name, box.id].join(" ").toLowerCase();
        found.push({
          at, nr: number(box), on: live && root.activeElement === box, full: !!(box.value ?? box.textContent), secret: box.type === "password", prose: tag === "TEXTAREA" || box.isContentEditable,
          kind: { email: "email", url: "url", tel: "tel", number: "decimal", search: "search" }[box.type] || box.inputMode || "",
          fill: /one-time|otp|code|pin\b/.test(about) ? "one-time-code" : /email|user|login|identifier/.test(about) ? "username" : "", // What the phone may offer to fill in.
        });
      }
    }
  };
  look(document, 0, 0, true);
  window.__choose = (field, option) => {
    const menu = menus[field];
    if (!menu) return;
    menu.selectedIndex = option;
    for (const name of ["input", "change"]) menu.dispatchEvent(new Event(name, { bubbles: true }));
  };
  return JSON.stringify({ size: [innerWidth, innerHeight], fields: found.slice(0, 200) });
})()
