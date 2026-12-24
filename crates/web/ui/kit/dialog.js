// Questions in front of the screen. The browser's own dialog keeps the keyboard
// inside, closes with Escape, and gives the focus back.
import { button, el, newId, t } from "./dom.js";
import { whenSignedOut } from "./api.js";
import { copyButton, form } from "./form.js";

function open(title, content, { locked = false } = {}) {
  const id = newId("dialog");
  const box = el("dialog", { "aria-labelledby": id }, el("h2", { id }, title), content);
  // For Escape, which the browser handles.
  box.addEventListener("close", () => box.remove());
  if (locked) box.addEventListener("cancel", (event) => event.preventDefault());
  document.body.append(box);
  box.showModal();
  return box;
}

/** Closes and removes at once what it showed, such as a password: the browser's event comes later. */
function shut(box) {
  box.close();
  box.remove();
}

/** A form in a dialog. It closes once `run` has succeeded. */
export function ask({ title, text, fields = [], submit, danger = false, run }) {
  const box = open(title, [
    [text].flat().filter(Boolean).map((p) => (p instanceof Node ? p : el("p", {}, p))),
    form({
      fields,
      submit,
      kind: danger ? "danger" : "main",
      cancel: () => shut(box),
      run: async (values) => {
        const then = await run(values);
        shut(box);
        if (typeof then === "function") await then();
      },
    }),
  ]);
  return box;
}

/** Asks for the name of what will be gone for good. */
export function askTyped({ word, label, ...rest }) {
  const typed = { name: "typed", label: label ?? t("kit.type", { word }), kind: "code", required: true, must: word };
  return ask({ ...rest, fields: [typed], danger: true });
}

/** Shows secrets once. `items` are pairs of a name and a value. */
export function reveal({ title, text, items }) {
  const rows = items.map(([name, value, secret]) =>
    el(
      "div",
      { class: "secret" },
      el("span", { class: "name" }, name),
      el("code", {}, value),
      secret ? copyButton(() => value, name) : null,
    ),
  );
  const box = open(title, [
    el("p", {}, text),
    rows,
    el("div", { class: "row end" }, button(t("kit.saved"), () => shut(box), { kind: "main" })),
  ], { locked: true });
}

export function show({ title, content }) {
  const box = open(title, [content, el("div", { class: "row end" }, button(t("kit.close"), () => shut(box)))]);
  return box;
}

let told = false;
whenSignedOut(() => {
  if (told) return;
  told = true;
  open(t("kit.signedout.title"), [
    el("p", {}, t("kit.signedout.text")),
    el("div", { class: "row end" }, el("a", { class: "button main", href: "/login/" }, t("kit.signedout.go"))),
  ], { locked: true });
});
