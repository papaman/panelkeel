// What the screens for email have in common.
import { note, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { field } from "../kit/form.js";

/** The mailbox that is signed in to webmail, where these screens show only that one. Empty in a hosting account. */
export const mailbox = document.getElementById("main").dataset.mailbox ?? "";

/** The name that mail programs connect to. Empty when no mail server is set up: then lists can be read, and changes are refused. */
export const mailHost = async () => (await uapi("Email/get_webmail_settings")).domain;

export const noServer = (host) => !host && note("warn", t("email.noserver"));

export const mailDomains = async () => (await uapi("Email/list_mail_domains")).map((d) => d.domain);

/** An address in two fields, because only the account's own domains are possible. */
export const addressFields = (domains, label) => [
  { name: "email", label, kind: "code", required: true, most: 64, pattern: "[^@\\s]+", hint: t("email.namehint") },
  { name: "domain", label: t("email.domain"), kind: "select", options: domains },
];
export const typed = (v) => `${v.email}@${v.domain}`;

/** Fields that are there only for some choices of a select. `for` maps a choice to its fields. */
export function dependent(description, fields) {
  const chooser = field(description);
  const select = chooser.querySelector("select");
  const place = document.createElement("div");
  const draw = () => {
    const wanted = fields[select.value] ?? [];
    place.replaceChildren(...wanted.map(field));
    place.hidden = wanted.length === 0;
  };
  select.addEventListener("change", draw);
  draw();
  return [chooser, place];
}
