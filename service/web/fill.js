// Fills a sign-in form, or a code, on the page being viewed. The server runs this as it runs fields.js. Without
// values it only says which boxes it would fill. It checks the site itself, so nothing goes to a page that came after.
((origin, want, values) => {
  if (location.origin !== origin) return [];
  const boxes = [], other = /^(button|submit|reset|checkbox|radio|file|image|range|color|hidden|search|date|datetime-local|time|month|week)$/;
  let now = null;
  const look = (root, live) => {
    for (const box of root.querySelectorAll("*")) {
      if (box.shadowRoot) look(box.shadowRoot, live);
      if (box.tagName === "IFRAME") { try { box.contentDocument && look(box.contentDocument, live && root.activeElement === box); } catch {} }
      if (box.tagName !== "INPUT" || other.test(box.type) || box.disabled || box.readOnly) continue;
      const r = box.getBoundingClientRect();
      if (r.width < 4 || r.height < 4 || !box.checkVisibility({ visibilityProperty: true, opacityProperty: true })) continue;
      boxes.push(box);
      if (live && root.activeElement === box) now = box;
    }
  };
  look(document, true);
  const secret = (box) => box.type === "password", about = (box) => [box.autocomplete, box.type, box.name, box.id].join(" ").toLowerCase();
  const put = (box, value) => {
    box.focus();
    box.value = value;
    for (const name of ["input", "change"]) box.dispatchEvent(new Event(name, { bubbles: true, composed: true }));
  };
  if (want === "code") {
    if (!now) return [];
    if (!values) return ["code"];
    // One box for each digit, or one for all of them.
    const from = boxes.indexOf(now), each = boxes.slice(from).filter((box) => box.maxLength === 1);
    if (now.maxLength === 1) [...values.code].forEach((digit, i) => each[i] && put(each[i], digit)); else put(now, values.code);
    return ["code"];
  }
  const same = (one) => (box) => box.form === one.form && box.getRootNode() === one.getRootNode();
  const after = now && !secret(now) && boxes.slice(boxes.indexOf(now)).filter(same(now)).find(secret);
  const password = now ? (secret(now) ? now : after) : boxes.find(secret);
  const before = password && boxes.slice(0, boxes.indexOf(password)).filter((box) => !secret(box));
  const name = now && !secret(now) ? now : password ? before.filter(same(password)).at(-1) || before.findLast((box) => /email|user|login|identifier/.test(about(box))) : boxes.find((box) => /email|user|login|identifier/.test(about(box)));
  const fresh = password?.autocomplete === "new-password" ? boxes.filter(same(password)).filter((box) => box.autocomplete === "new-password") : [password];
  if (values) {
    if (name && values.username) put(name, values.username);
    if (password && values.password) for (const box of fresh) put(box, values.password);
  }
  return [name && "username", password && "password"].filter(Boolean);
})(%s, %s, %s)
