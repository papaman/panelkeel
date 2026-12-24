// Forms: one description per field, the browser's own checks, one place for errors.
import { button, el, newId, t } from "./dom.js";
import { SignedOut } from "./api.js";

const LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

function randomPassword() {
  // Rejects values past the last full multiple, so that every letter is equally likely.
  const most = 256 - (256 % LETTERS.length);
  let out = "";
  while (out.length < 20) {
    for (const b of crypto.getRandomValues(new Uint8Array(32))) {
      if (b < most && out.length < 20) out += LETTERS[b % LETTERS.length];
    }
  }
  return out;
}

export function copyButton(value, about) {
  const made = button(t("kit.copy"), async () => {
    try {
      await navigator.clipboard.writeText(value());
      made.firstChild.data = t("kit.copied");
    } catch {
      made.firstChild.data = t("kit.notcopied");
    }
    setTimeout(() => (made.firstChild.data = t("kit.copy")), 3000);
  }, { about });
  made.setAttribute("aria-live", "polite");
  return made;
}

function newPassword(input) {
  const show = button(t("kit.show"), () => reveal(input.type === "password"), { about: t("kit.password") });
  const reveal = (on) => {
    input.type = on ? "text" : "password";
    show.firstChild.data = t(on ? "kit.hide" : "kit.show");
  };
  const generate = button(t("kit.generate"), () => {
    input.value = randomPassword();
    input.dispatchEvent(new Event("input", { bubbles: true }));
    reveal(true);
  });
  return el("div", { class: "row" }, input, show, generate, copyButton(() => input.value, t("kit.password")));
}

function control(field, id, described) {
  const { kind = "text", options = [], value } = field;
  const shared = {
    id,
    name: field.name,
    required: field.required,
    "aria-describedby": described,
    autocomplete: field.autocomplete ?? "off",
  };
  if (kind === "select") {
    const made = el("select", shared);
    for (const o of options) {
      const [v, text] = Array.isArray(o) ? o : [o, o];
      made.append(el("option", { value: v, selected: v === value }, text));
    }
    return made;
  }
  if (kind === "textarea") {
    const made = el("textarea", { ...shared, rows: field.rows ?? 6, spellcheck: "false", placeholder: field.example });
    made.value = value ?? "";
    return made;
  }
  if (kind === "checkbox") return el("input", { ...shared, type: "checkbox", checked: Boolean(value) });
  const type = { code: "text", newpassword: "password", password: "password" }[kind] ?? kind;
  const made = el("input", {
    ...shared,
    type,
    class: kind === "code" ? "code" : undefined,
    spellcheck: "false",
    autocapitalize: "none",
    autocomplete: field.autocomplete ?? { newpassword: "new-password", password: "current-password" }[kind] ?? "off",
    maxlength: field.most,
    minlength: field.least,
    multiple: field.multiple,
    min: field.min,
    max: field.max,
    pattern: field.pattern,
    title: field.pattern && field.hint,
  });
  made.value = value ?? "";
  if (field.must) {
    const check = () => made.setCustomValidity(made.value === field.must ? "" : t("kit.must", { word: field.must }));
    made.addEventListener("input", check);
    check();
  }
  return made;
}

/**
 * One field: { name, label, kind, value, hint, required, options, must, pattern, ... }.
 * Kinds: text, code, number, date, email, select, textarea, checkbox, password, newpassword.
 */
export function field(description) {
  const id = newId(description.name);
  const hint = description.hint && el("p", { class: "hint", id: `${id}-hint` }, description.hint);
  const input = control(description, id, hint ? hint.id : undefined);
  const optional = !description.required && !["checkbox", "select"].includes(description.kind);
  const label = el("label", { for: id }, description.label, optional && el("span", { class: "optional" }, ` ${t("kit.optional")}`));
  if (description.kind === "checkbox") {
    return el("div", { class: "field check" }, el("div", { class: "row" }, input, label), hint);
  }
  const shown = description.kind === "newpassword" ? newPassword(input) : input;
  return el("div", { class: "field" }, label, shown, hint);
}

/** The values of a form by name. Check boxes give true or false. */
function values(form) {
  const out = {};
  for (const input of form.elements) {
    if (!input.name) continue;
    out[input.name] = input.type === "checkbox" ? input.checked : input.type === "file" ? [...input.files] : input.value.trim();
    // A space can be part of a password.
    if (input.autocomplete?.endsWith("-password")) out[input.name] = input.value;
  }
  return out;
}

/** An alert that is empty until something goes wrong. */
export function problem() {
  const box = el("div", { class: "note bad", role: "alert", tabindex: "-1", hidden: true });
  const show = (error) => {
    box.hidden = !error;
    box.replaceChildren(error ? error.message : "");
    if (error) box.focus();
  };
  return { box, show };
}

/**
 * A form. `fields` holds descriptions and elements. `run(values)` does the
 * work; what it throws is shown in the form, and nothing that was typed is lost.
 */
export function form({ fields, submit, kind = "main", run, cancel }) {
  const { box, show } = problem();
  const go = el("button", { class: kind }, submit);
  let busy = false;
  const made = el(
    "form",
    {
      on: {
        submit: async (event) => {
          event.preventDefault();
          if (busy) return;
          busy = true;
          show(null);
          go.setAttribute("aria-disabled", "true");
          go.firstChild.data = t("kit.working");
          try {
            await run(values(made));
          } catch (error) {
            if (!(error instanceof SignedOut)) show(error);
          } finally {
            busy = false;
            go.removeAttribute("aria-disabled");
            go.firstChild.data = submit;
          }
        },
      },
    },
    box,
    fields.filter(Boolean).map((f) => (f instanceof Node ? f : field(f))),
    el("div", { class: "row end" }, cancel && button(t("kit.cancel"), cancel), go),
  );
  return made;
}
