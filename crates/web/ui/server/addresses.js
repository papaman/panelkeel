import { badge, button, code, el, many, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const adds = () => button(t("server.addresses.add"), add, { kind: "main" });
const isIpv4 = (a) => !a.ip.includes(":");

const list = area(async () => {
  const all = (await whm("panelkeel_addresses")).data.ip;
  return table(
    {
      name: t("server.addresses.name"),
      rows: all,
      empty: empty(t("server.addresses.none"), adds()),
      find: t("server.addresses.find"),
      create: el("div", { class: "row" }, adds(), button(t("server.addresses.lookup"), lookUp)),
      columns: [
        {
          name: t("server.addresses.address"),
          value: (a) => a.ip,
          show: (a) => [code(`${a.ip}/${a.prefix}`), a.main ? [" ", badge("info", t("server.addresses.main"))] : null, a.active ? null : [" ", badge("bad", t("server.addresses.down"))]],
        },
        { name: t("server.addresses.interface"), value: (a) => a.interface },
        { name: t("server.addresses.public"), value: (a) => a.public_ip, show: (a) => (a.public_ip === a.ip ? t("server.addresses.same") : code(a.public_ip)) },
        { name: t("server.addresses.reverse"), value: (a) => a.name ?? "", show: (a) => (a.name ? code(a.name) : "–") },
        { name: t("server.addresses.accounts"), value: (a) => a.accounts.length, show: (a) => many("server.addresses.count", a.accounts.length), number: true },
      ],
      actions: (a) => [
        isIpv4(a) && button(t("server.addresses.give"), () => give(a), { about: a.ip }),
        isIpv4(a) && button(t("server.addresses.translate"), () => translate(a), { about: a.ip }),
        a.removable === 1 && button(t("server.addresses.remove"), () => remove(a), { about: a.ip, kind: "danger" }),
      ],
    },
    view,
  );
});

async function lookUp() {
  try {
    await whm("update_reverse_dns_cache");
    say(t("server.addresses.lookedup"));
  } catch (error) {
    say(error.message, "bad");
  }
  await list.reload();
}

function add() {
  ask({
    title: t("server.addresses.add"),
    text: t("server.addresses.addtext"),
    fields: [
      { name: "ips", label: t("server.addresses.ips"), kind: "code", required: true, hint: t("server.addresses.ipshint") },
      { name: "netmask", label: t("server.addresses.mask"), kind: "code", required: true, value: "255.255.255.0", hint: t("server.addresses.maskhint") },
      { name: "excludes", label: t("server.addresses.excludes"), kind: "code", hint: t("server.addresses.excludeshint") },
    ],
    submit: t("server.addresses.add"),
    run: async (v) => {
      await whm("addips", v);
      say(t("server.addresses.added", { ips: v.ips }));
      return list.reload;
    },
  });
}

function give(a) {
  ask({
    title: t("server.addresses.givetitle", { ip: a.ip }),
    text: t("server.addresses.givetext"),
    fields: [{ name: "user", label: t("server.addresses.user"), kind: "code", required: true }],
    submit: t("server.addresses.give"),
    run: async (v) => {
      await whm("setsiteip", { user: v.user, ip: a.ip });
      say(t("server.addresses.given", { user: v.user, ip: a.public_ip }));
      return list.reload;
    },
  });
}

function translate(a) {
  ask({
    title: t("server.addresses.translatetitle", { ip: a.ip }),
    text: t("server.addresses.translatetext"),
    fields: [{ name: "public_ip", label: t("server.addresses.public"), kind: "code", required: true, value: a.public_ip }],
    submit: t("server.addresses.save"),
    run: async (v) => {
      await whm("nat_set_public_ip", { local_ip: a.ip, public_ip: v.public_ip });
      say(t("server.addresses.translated", { ip: a.ip, public: v.public_ip }));
      return list.reload;
    },
  });
}

function remove(a) {
  ask({
    title: t("server.addresses.removetitle", { ip: a.ip }),
    text: t("server.addresses.removetext"),
    submit: t("server.addresses.remove"),
    danger: true,
    run: async () => {
      await whm("delip", { ip: a.ip });
      say(t("server.addresses.removed", { ip: a.ip }));
      return list.reload;
    },
  });
}

show(list);
