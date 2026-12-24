import { badge, button, code, el, link, many, note, number, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const SHARED = "SHARED";
const setting = async (module, key) => (await whm("get_tweaksetting", { module, key })).data.tweaksetting.value;
const views = { ranges: memory(), accounts: memory() };

// Both lists come from the same answers, and a change of one shows in the other.
const all = area(async () => {
  const [ranges, accounts, address, listens] = await Promise.all([
    whm("ipv6_range_list").then((a) => a.data.range),
    whm("listaccts", { want: "user,domain,ipv6" }).then((a) => a.data.acct),
    setting("Basic", "ADDR6"),
    setting("Main", "ipv6_listen"),
  ]);
  const open = ranges.filter((r) => r.enabled === 1);
  return [rangeList(ranges.filter((r) => r.name !== SHARED)), accountList(accounts, open), server(address, listens === "1")];
});

function rangeList(ranges) {
  const adds = () => button(t("server.ipv6.add"), add, { kind: "main" });
  return section(
    t("server.ipv6.ranges"),
    { about: t("server.ipv6.rangesabout") },
    table(
      {
        name: t("server.ipv6.ranges"),
        rows: ranges,
        empty: empty(t("server.ipv6.none"), adds()),
        find: t("server.ipv6.find"),
        create: adds(),
        columns: [
          { name: t("server.ipv6.rangename"), value: (r) => r.name, show: (r) => [r.name, r.enabled ? null : [" ", badge("info", t("server.ipv6.reserved"))]] },
          { name: t("server.ipv6.range"), value: (r) => r.CIDR, show: (r) => code(r.CIDR), wide: true },
          { name: t("server.ipv6.note"), value: (r) => r.note },
          { name: t("server.ipv6.accounts"), value: (r) => r.range_users.length, show: (r) => many("server.ipv6.count", r.range_users.length), number: true },
        ],
        actions: (r) => [
          button(t("server.ipv6.usage"), () => usage(r), { about: r.name }),
          button(t("server.ipv6.edit"), () => edit(r), { about: r.name }),
          button(t("server.ipv6.remove"), () => remove(r), { about: r.name, kind: "danger" }),
        ],
      },
      views.ranges,
    ),
  );
}

function accountList(accounts, open) {
  const without = accounts.filter((a) => a.ipv6.length === 0).map((a) => a.user);
  return section(
    t("server.ipv6.accounts"),
    { about: t("server.ipv6.accountsabout") },
    accounts.length > 0 && open.length === 0 && note("info", t("server.ipv6.norange")),
    table(
      {
        name: t("server.ipv6.accounts"),
        rows: accounts,
        empty: t("server.ipv6.noaccounts"),
        find: t("server.ipv6.findaccount"),
        create: without.length > 1 && open.length > 0 && button(t("server.ipv6.all"), () => enable(without, open)),
        columns: [
          { name: t("server.ipv6.user"), value: (a) => a.user, show: (a) => code(a.user) },
          { name: t("server.ipv6.domain"), value: (a) => a.domain },
          { name: t("server.ipv6.address"), value: (a) => a.ipv6[0] ?? "", show: (a) => (a.ipv6.length > 0 ? code(a.ipv6[0]) : t("server.ipv6.without")), wide: true },
        ],
        actions: (a) => [
          a.ipv6.length > 0
            ? button(t("server.ipv6.disable"), () => disable(a), { about: a.user, kind: "danger" })
            : open.length > 0 && button(t("server.ipv6.enable"), () => enable([a.user], open), { about: a.user }),
        ],
      },
      views.accounts,
    ),
  );
}

function server(address, listens) {
  return section(
    t("server.ipv6.server"),
    {},
    el("p", {}, address ? [t("server.ipv6.sharedis"), " ", code(address)] : t("server.ipv6.noshared")),
    el("div", { class: "row" }, button(t("server.ipv6.changeshared"), () => share(address))),
    el("p", {}, t(listens ? "server.ipv6.listens" : "server.ipv6.silent")),
    el("div", { class: "row" }, button(t(listens ? "server.ipv6.stoplistening" : "server.ipv6.listen"), () => listen(!listens))),
    el("p", {}, link(t("server.ipv6.toaddresses"), screenAt("addresses"))),
  );
}

function add() {
  ask({
    title: t("server.ipv6.add"),
    text: t("server.ipv6.addtext"),
    fields: [
      { name: "name", label: t("server.ipv6.rangename"), required: true, most: 64 },
      { name: "range", label: t("server.ipv6.range"), kind: "code", required: true, hint: t("server.ipv6.rangehint") },
      { name: "enabled", label: t("server.ipv6.available"), kind: "checkbox", value: true, hint: t("server.ipv6.availablehint") },
      { name: "note", label: t("server.ipv6.note"), most: 256 },
    ],
    submit: t("server.ipv6.add"),
    run: async (v) => {
      await whm("ipv6_range_add", { ...v, enabled: v.enabled ? 1 : 0 });
      say(t("server.ipv6.added", { name: v.name }));
      return all.reload;
    },
  });
}

function edit(r) {
  ask({
    title: t("server.ipv6.edittitle", { name: r.name }),
    fields: [
      { name: "new_name", label: t("server.ipv6.rangename"), required: true, most: 64, value: r.name },
      { name: "note", label: t("server.ipv6.note"), most: 256, value: r.note },
    ],
    submit: t("server.ipv6.save"),
    run: async (v) => {
      // Empty values are not sent, and a space takes the note away.
      await whm("ipv6_range_edit", { name: r.name, new_name: v.new_name, note: v.note || " " });
      say(t("server.ipv6.saved", { name: v.new_name }));
      return all.reload;
    },
  });
}

function remove(r) {
  ask({
    title: t("server.ipv6.removetitle", { name: r.name }),
    text: t("server.ipv6.removetext"),
    submit: t("server.ipv6.remove"),
    danger: true,
    run: async () => {
      await whm("ipv6_range_remove", { name: r.name });
      say(t("server.ipv6.removed", { name: r.name }));
      return all.reload;
    },
  });
}

async function usage(r) {
  let u;
  try {
    u = (await whm("ipv6_range_usage", { name: r.name })).data.usage;
  } catch (error) {
    return say(error.message, "bad");
  }
  // More than anyone can count: the server stops at this number.
  const amount = (n) => (n > Number.MAX_SAFE_INTEGER ? t("server.ipv6.endless") : number(n));
  say(t("server.ipv6.used", { name: r.name, used: amount(u.used), forbidden: amount(u.forbidden), free: amount(u.free) }), "info");
}

function enable(users, open) {
  const one = users.length === 1;
  ask({
    title: one ? t("server.ipv6.enabletitle", { user: users[0] }) : t("server.ipv6.all"),
    text: t("server.ipv6.enabletext"),
    fields: [
      {
        name: "range",
        label: t("server.ipv6.from"),
        kind: "select",
        options: open.map((r) => [r.name, r.name === SHARED ? t("server.ipv6.shared", { address: r.CIDR.split("/")[0] }) : `${r.name} (${r.CIDR})`]),
      },
    ],
    submit: t("server.ipv6.enable"),
    run: async (v) => {
      let given;
      try {
        given = (await whm("ipv6_enable_account", { user: users.join(","), range: v.range })).data.ipv6;
      } catch (error) {
        // Some of them can have an address now.
        if (!one) all.reload();
        throw error;
      }
      say(one ? t("server.ipv6.enabled", { user: users[0], address: given[users[0]] }) : many("server.ipv6.enabledall", Object.keys(given).length));
      return all.reload;
    },
  });
}

function disable(a) {
  ask({
    title: t("server.ipv6.disabletitle", { user: a.user }),
    text: t("server.ipv6.disabletext", { address: a.ipv6[0] }),
    submit: t("server.ipv6.disable"),
    danger: true,
    run: async () => {
      await whm("ipv6_disable_account", { user: a.user });
      say(t("server.ipv6.disabled", { user: a.user }));
      return all.reload;
    },
  });
}

function share(address) {
  ask({
    title: t("server.ipv6.changeshared"),
    text: t("server.ipv6.sharedtext"),
    fields: [{ name: "value", label: t("server.ipv6.address"), kind: "code", value: address, hint: t("server.ipv6.sharedhint") }],
    submit: t("server.ipv6.save"),
    run: async (v) => {
      await whm("set_tweaksetting", { module: "Basic", key: "ADDR6", value: v.value });
      say(t("server.ipv6.sharedsaved"));
      return all.reload;
    },
  });
}

function listen(on) {
  ask({
    title: t(on ? "server.ipv6.listen" : "server.ipv6.stoplistening"),
    text: t(on ? "server.ipv6.listentext" : "server.ipv6.stoptext"),
    submit: t(on ? "server.ipv6.listen" : "server.ipv6.stoplistening"),
    danger: !on,
    run: async () => {
      await whm("set_tweaksetting", { module: "Main", key: "ipv6_listen", value: on ? "1" : "0" });
      say(t("server.ipv6.restarts"));
    },
  });
}

show(all);
