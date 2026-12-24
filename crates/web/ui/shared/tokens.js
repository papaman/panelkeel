// What both screens for API tokens share.
import { badge, dateOf, t } from "../kit/dom.js";
import { reveal } from "../kit/dialog.js";

export function expiry(token) {
  if (!token.expires_at) return t("tokens.never");
  return token.expires_at * 1000 < Date.now() ? badge("bad", t("tokens.expired")) : dateOf(token.expires_at);
}

const tomorrow = () => {
  const day = new Date(Date.now() + 86400000);
  return [day.getFullYear(), day.getMonth() + 1, day.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
};

export const nameField = (value) => ({
  name: "name",
  label: t("tokens.label"),
  value,
  kind: "code",
  required: true,
  most: 50,
  pattern: "[A-Za-z0-9_\\-]+",
  hint: t("tokens.labelhint"),
});

export const expiryField = () => ({ name: "expires", label: t("tokens.expires"), kind: "date", min: tomorrow(), hint: t("tokens.expireshint") });

/** The end of the chosen day, where the person is, as a Unix time. */
export const endOfDay = (day) => (day ? Math.floor(new Date(`${day}T23:59:59`).getTime() / 1000) : undefined);

/** The only time that the token can be seen. */
export function revealToken(name, token, header) {
  reveal({
    title: t("tokens.created", { name }),
    text: t("tokens.once"),
    items: [
      [t("tokens.token"), token, true],
      [t("tokens.header"), header],
    ],
  });
}
