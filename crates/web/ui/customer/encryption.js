import { badge, button, code, dateOf, el, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const old = (k) => k.expires && Number(k.expires) * 1000 < Date.now();

const everything = area(async () => {
  const [open, secret] = await Promise.all([uapi("GPG/list_public_keys"), uapi("GPG/list_secret_keys")]);
  const mine = new Set(secret.map((k) => k.id));
  return section(
    t("customer.encryption.keys"),
    {
      about: t("customer.encryption.keysabout"),
      actions: [button(t("customer.encryption.bring"), bring), button(t("customer.encryption.make"), make, { kind: "main" })],
    },
    table({
      name: t("customer.encryption.keys"),
      rows: open,
      empty: empty(t("customer.encryption.none")),
      find: t("customer.encryption.find"),
      columns: [
        { name: t("customer.encryption.owner"), value: (k) => k.user_id, wide: true },
        { name: t("customer.encryption.id"), value: (k) => k.id, show: (k) => code(k.id) },
        {
          name: t("customer.encryption.kind"),
          value: (k) => t(mine.has(k.id) ? "customer.encryption.mine" : "customer.encryption.theirs"),
          show: (k) => (mine.has(k.id) ? badge("good", t("customer.encryption.mine")) : badge("info", t("customer.encryption.theirs"))),
        },
        {
          name: t("customer.encryption.expires"),
          value: (k) => Number(k.expires) || Infinity,
          show: (k) => (k.expires ? [dateOf(Number(k.expires)), " ", old(k) ? badge("bad", t("customer.encryption.expired")) : ""] : t("customer.encryption.never")),
        },
      ],
      actions: (k) => [
        button(t("customer.encryption.public"), () => look(k), { about: k.user_id }),
        mine.has(k.id) && button(t("customer.encryption.private"), () => lookSecret(k), { about: k.user_id }),
        button(t("customer.encryption.delete"), () => remove(k, mine.has(k.id)), { about: k.user_id, kind: "danger" }),
      ].filter(Boolean),
    }, view),
  );
});

function make() {
  const day = new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10);
  ask({
    title: t("customer.encryption.make"),
    text: t("customer.encryption.maketext"),
    fields: [
      { name: "name", label: t("customer.encryption.called"), required: true },
      { name: "email", label: t("customer.encryption.email"), kind: "email", required: true },
      { name: "comment", label: t("customer.encryption.comment") },
      { name: "passphrase", label: t("customer.encryption.passphrase"), kind: "newpassword", required: true, hint: t("customer.encryption.passphrasehint") },
      { name: "until", label: t("customer.encryption.until"), kind: "date", value: day, hint: t("customer.encryption.untilhint") },
      { name: "keysize", label: t("customer.encryption.size"), kind: "select", value: "3072", options: ["2048", "3072", "4096"] },
    ],
    submit: t("customer.encryption.make"),
    run: async ({ until, ...v }) => {
      const end = until ? { expire: Math.floor(Date.parse(until) / 1000) } : { no_expire: 1 };
      await uapi("GPG/generate_key", { ...v, ...end });
      say(t("customer.encryption.made", { name: v.name }));
      return everything.reload;
    },
  });
}

function bring() {
  ask({
    title: t("customer.encryption.bring"),
    text: t("customer.encryption.bringtext"),
    fields: [{ name: "key_data", label: t("customer.encryption.text"), kind: "textarea", required: true, example: "-----BEGIN PGP PUBLIC KEY BLOCK-----" }],
    submit: t("customer.encryption.bring"),
    run: async (v) => {
      const { key_id: id } = await uapi("GPG/import_key", v);
      say(t("customer.encryption.brought", { id }));
      return everything.reload;
    },
  });
}

function text(title, about, value) {
  showDialog({ title, content: [el("p", {}, about), el("pre", { tabindex: "0" }, value), copyButton(() => value, title)] });
}

async function look(k) {
  try {
    const { key_data: value } = await uapi("GPG/export_public_key", { key_id: k.id });
    text(t("customer.encryption.public"), t("customer.encryption.publictext"), value);
  } catch (error) {
    say(error.message, "bad");
  }
}

function lookSecret(k) {
  ask({
    title: t("customer.encryption.private"),
    text: t("customer.encryption.privatetext"),
    fields: [{ name: "passphrase", label: t("customer.encryption.passphrase"), kind: "password", required: true }],
    submit: t("customer.encryption.show"),
    run: async (v) => {
      const { key_data: value } = await uapi("GPG/export_secret_key", { key_id: k.id, ...v });
      return () => text(t("customer.encryption.private"), t("customer.encryption.privatetext"), value);
    },
  });
}

function remove(k, secret) {
  askTyped({
    title: t("customer.encryption.deletetitle", { name: k.user_id }),
    text: t(secret ? "customer.encryption.deletemine" : "customer.encryption.deletetheirs"),
    word: k.id,
    submit: t("customer.encryption.delete"),
    run: async () => {
      await uapi("GPG/delete_keypair", { key_id: k.id });
      say(t("customer.encryption.deleted", { name: k.user_id }));
      return everything.reload;
    },
  });
}

show(everything);
