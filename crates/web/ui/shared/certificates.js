// What both certificate screens say about a certificate, and the form that installs one.
import { badge, dateOf, daysUntil, el, many, t } from "../kit/dom.js";
import { copyButton } from "../kit/form.js";

export const daysLeft = (certificate) => daysUntil(certificate.not_after);

/** Whether browsers accept it, in words. `automatic` is known on the customer's side only. */
export function state(certificate) {
  const days = daysLeft(certificate);
  if (certificate.not_after * 1000 < Date.now()) return badge("bad", t("certificates.expired"));
  if (certificate.is_self_signed) return badge("warn", t("certificates.selfsigned"));
  if (days < 14) return badge("warn", many("certificates.days", days));
  return badge("good", t("certificates.valid"));
}

export const until = (certificate) => dateOf(certificate.not_after);

export function issuer(certificate) {
  if (certificate.is_self_signed) return t("certificates.server");
  return certificate["issuer.organizationName"] || certificate["issuer.commonName"] || t("certificates.unknown");
}

export function installFields(domains) {
  const example = "-----BEGIN CERTIFICATE-----";
  return [
    { name: "domain", label: t("certificates.install.domain"), kind: "select", options: domains, required: true },
    { name: "certificate", label: t("certificates.install.certificate"), kind: "textarea", example, required: true },
    { name: "key", label: t("certificates.install.key"), kind: "textarea", hint: t("certificates.install.keyhint"), example: "-----BEGIN PRIVATE KEY-----", required: true },
    { name: "chain", label: t("certificates.install.chain"), kind: "textarea", hint: t("certificates.install.chainhint"), example },
  ];
}

/** Problems that the program for automatic certificates met. */
export function problemList(problems) {
  return el("ul", { class: "problems" }, problems.map((p) => el("li", {}, el("strong", {}, p.domain), el("p", {}, p.problem), el("p", { class: "hint" }, dateOf(p.time)))));
}

/** The kinds of keys, by the names of the API. */
export const kinds = [
  ["rsa-2048", "RSA, 2048 bit"],
  ["rsa-4096", "RSA, 4096 bit"],
  ["ecdsa-prime256v1", "ECDSA, P-256"],
  ["ecdsa-secp384r1", "ECDSA, P-384"],
];

export const kindName = (name) => kinds.find(([k]) => k === name)?.[1] ?? name;

/** What a certificate or a request says about its owner. `all`: an authority needs these, so they must be filled in. */
export function subjectFields({ domains = "", all = false } = {}) {
  return [
    { name: "domains", label: t("certificates.subject.domains"), kind: "code", required: true, value: domains, hint: t("certificates.subject.domainshint") },
    { name: "organizationName", label: t("certificates.subject.organization"), required: all, hint: t("certificates.subject.organizationhint") },
    { name: "organizationalUnitName", label: t("certificates.subject.unit") },
    { name: "localityName", label: t("certificates.subject.city"), required: all },
    { name: "stateOrProvinceName", label: t("certificates.subject.state"), required: all },
    { name: "countryName", label: t("certificates.subject.country"), kind: "code", required: all, pattern: "[A-Za-z]{2}", hint: t("certificates.subject.countryhint") },
    { name: "emailAddress", label: t("certificates.subject.email"), kind: "email" },
  ];
}

/** Without what was left empty. Names may be separated by spaces, commas or both. */
export function subject({ domains, countryName = "", ...rest }) {
  const given = { ...rest, countryName: countryName.toUpperCase(), domains: domains.split(/[\s,]+/).filter(Boolean).join(",") };
  return Object.fromEntries(Object.entries(given).filter(([, value]) => value !== ""));
}

/** Texts such as a key or a certificate, each with a button that copies it. `items`: [name, text, warning]. */
export const pemTexts = (items) =>
  items.map(([name, text, warning]) => [
    el("h3", {}, name),
    warning && el("p", {}, warning),
    el("pre", { tabindex: "0", "aria-label": name }, text),
    copyButton(() => text, name),
  ]);
