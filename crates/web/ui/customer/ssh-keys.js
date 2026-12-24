import { badge, button, code, el, facts, t, timeOf } from "../kit/dom.js";
import { api2, uapi } from "../kit/api.js";
import { ask, askTyped, show as showDialog } from "../kit/dialog.js";
import { copyButton } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

const everything = area(async () => {
  const [open, hidden, shell, port] = await Promise.all([
    uapi("SSH/listkeys", { types: "pub" }),
    uapi("SSH/listkeys", { types: "priv" }),
    uapi("SSH/get_shell"),
    // A server without SSH still has keys.
    uapi("SSH/get_port").then((p) => p.port, () => null),
  ]);
  const keys = new Map();
  for (const k of open) keys.set(k.name, { name: k.name, mtime: k.mtime, open: k });
  for (const k of hidden) keys.set(k.name, { name: k.name, mtime: k.mtime, ...keys.get(k.name), hidden: k });
  return [
    section(
      t("customer.ssh-keys.access"),
      { about: t(shell.has_terminal_access ? "customer.ssh-keys.on" : "customer.ssh-keys.off") },
      facts([
        [t("customer.ssh-keys.server"), code(location.hostname)],
        [t("customer.ssh-keys.port"), port ? code(String(port)) : t("customer.ssh-keys.noserver")],
      ]),
    ),
    section(
      t("customer.ssh-keys.keys"),
      {
        about: t("customer.ssh-keys.keysabout"),
        actions: [button(t("customer.ssh-keys.bring"), () => bring()), button(t("customer.ssh-keys.make"), () => make(), { kind: "main" })],
      },
      table(
        {
          name: t("customer.ssh-keys.keys"),
          rows: [...keys.values()],
          empty: empty(t("customer.ssh-keys.none")),
          find: t("customer.ssh-keys.find"),
          columns: [
            { name: t("customer.ssh-keys.key"), value: (k) => k.name, show: (k) => code(k.name), wide: true },
            { name: t("customer.ssh-keys.state"), value: state, show: (k) => badge(k.open?.auth ? "good" : "info", state(k)) },
            { name: t("customer.ssh-keys.changed"), value: (k) => k.mtime, show: (k) => timeOf(k.mtime) },
          ],
          actions: (k) => [
            k.open && button(t(k.open.auth ? "customer.ssh-keys.refuse" : "customer.ssh-keys.allow"), () => allow(k), { about: k.name }),
            k.open && button(t("customer.ssh-keys.public"), () => look(k.name, 1), { about: k.name }),
            k.hidden && button(t("customer.ssh-keys.private"), () => look(k.name, 0), { about: k.name }),
            button(t("customer.ssh-keys.delete"), () => remove(k), { about: k.name, kind: "danger" }),
          ].filter(Boolean),
        },
        view,
      ),
    ),
  ];
});

const state = (k) => t(k.open?.auth ? "customer.ssh-keys.allowed" : "customer.ssh-keys.notallowed");

function make() {
  ask({
    title: t("customer.ssh-keys.make"),
    text: t("customer.ssh-keys.maketext"),
    fields: [
      { name: "name", label: t("customer.ssh-keys.called"), kind: "code", required: true, value: "id_rsa" },
      { name: "passphrase", label: t("customer.ssh-keys.passphrase"), kind: "newpassword", hint: t("customer.ssh-keys.passphrasehint") },
    ],
    submit: t("customer.ssh-keys.make"),
    run: async (v) => {
      await uapi("SSH/genkey", v);
      say(t("customer.ssh-keys.made", { name: v.name }));
      return everything.reload;
    },
  });
}

function bring() {
  ask({
    title: t("customer.ssh-keys.bring"),
    text: t("customer.ssh-keys.bringtext"),
    fields: [
      { name: "name", label: t("customer.ssh-keys.called"), kind: "code", required: true },
      { name: "key", label: t("customer.ssh-keys.text"), kind: "textarea", required: true, example: "ssh-ed25519 AAAA…" },
      { name: "pass", label: t("customer.ssh-keys.passphrase"), kind: "password", hint: t("customer.ssh-keys.bringhint") },
    ],
    submit: t("customer.ssh-keys.bring"),
    run: async (v) => {
      await api2("SSH", "importkey", v);
      say(t("customer.ssh-keys.brought", { name: v.name }));
      return everything.reload;
    },
  });
}

async function allow({ name, open }) {
  try {
    await api2("SSH", "authkey", { key: name, action: open.auth ? "deauthorize" : "authorize" });
    say(t(open.auth ? "customer.ssh-keys.refused" : "customer.ssh-keys.allowedkey", { name }));
  } catch (error) {
    say(error.message, "bad");
  }
  await everything.reload();
}

async function look(name, pub) {
  const [{ key }] = await uapi("SSH/fetchkey", { name, pub });
  const text = key ?? "";
  showDialog({
    title: t(pub ? "customer.ssh-keys.public" : "customer.ssh-keys.private"),
    content: [
      el("p", {}, t(pub ? "customer.ssh-keys.publictext" : "customer.ssh-keys.privatetext")),
      el("pre", { tabindex: "0" }, text),
      copyButton(() => text, name),
    ],
  });
}

function remove(k) {
  askTyped({
    title: t("customer.ssh-keys.deletetitle"),
    text: t("customer.ssh-keys.deletetext"),
    word: k.name,
    submit: t("customer.ssh-keys.delete"),
    run: async () => {
      if (k.open) await uapi("SSH/delkey", { name: k.name, pub: 1 });
      if (k.hidden) await uapi("SSH/delkey", { name: k.name });
      say(t("customer.ssh-keys.deleted", { name: k.name }));
      return everything.reload;
    },
  });
}

show(everything);
