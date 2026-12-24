import { badge, button, code, el, facts, note, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const views = { blocked: memory({ sort: 2, down: true }), failed: memory({ sort: 0, down: true }), white: memory(), black: memory() };
/** The lists can be changed while the protection is off. */
const always = { skip_enabled_check: 1 };

const services = {
  panel: t("server.login-protection.panel"),
  mail: t("server.login-protection.mail"),
  ftp: t("server.login-protection.ftp"),
  ssh: t("server.login-protection.ssh"),
};

const reload = () => Promise.all([state, now, lists].map((a) => a.reload()));

const state = area(async () => {
  const [settings, white] = await Promise.all([whm("load_cphulk_config"), whm("read_cphulk_records", { list_name: "white", ...always })]);
  const c = settings.data.cphulk_config;
  const on = c.is_enabled === 1;
  const mine = white.data.requester_ip;
  const safe = white.data.requester_ip_is_whitelisted === 1;
  return section(
    t("server.login-protection.state"),
    {
      about: t("server.login-protection.stateabout"),
      actions: button(t(on ? "server.login-protection.turnoff" : "server.login-protection.turnon"), on ? turnOff : turnOn, { kind: on ? "danger" : "main" }),
    },
    facts([
      [t("server.login-protection.state"), on ? badge("good", t("server.login-protection.on")) : badge("bad", t("server.login-protection.off"))],
      [t("server.login-protection.you"), [code(mine), " ", safe && badge("good", t("server.login-protection.safe"))]],
    ]),
    !safe && note("info", el("p", {}, t("server.login-protection.notsafe")), button(t("server.login-protection.protectme"), () => protect(mine))),
    el("p", { class: "about" }, t("server.login-protection.rescue"), " ", code("panelkeel-rescue")),
  );
});

const limits = area(async () => {
  const c = (await whm("load_cphulk_config")).data.cphulk_config;
  return section(
    t("server.login-protection.limits"),
    { about: t("server.login-protection.limitsabout") },
    form({
      fields: [
        count("max_failures_byip", t("server.login-protection.byip"), c),
        count("ip_brute_force_period_mins", t("server.login-protection.ipminutes"), c, t("server.login-protection.ipminuteshint")),
        count("mark_as_brute", t("server.login-protection.day"), c, t("server.login-protection.dayhint")),
        count("max_failures", t("server.login-protection.byuser"), c, t("server.login-protection.byuserhint")),
        count("brute_force_period_mins", t("server.login-protection.userminutes"), c),
        tick("username_based_protection_local_origin", t("server.login-protection.localonly"), c, t("server.login-protection.localonlyhint")),
        tick("username_based_protection_for_root", t("server.login-protection.root"), c, t("server.login-protection.roothint")),
        tick("block_brute_force_with_firewall", t("server.login-protection.firewall"), c, t("server.login-protection.firewallhint")),
        tick("block_excessive_brute_force_with_firewall", t("server.login-protection.firewallday"), c),
      ],
      submit: t("server.login-protection.save"),
      run: async (v) => {
        const values = Object.entries(v).map(([name, value]) => [name, value === true ? 1 : value === false ? 0 : value]);
        await whm("save_cphulk_config", { ...Object.fromEntries(values), ...always });
        say(t("server.login-protection.saved"));
        await limits.reload();
      },
    }),
  );
});

const count = (name, label, c, hint) => ({ name, label, hint, kind: "number", min: 1, required: true, value: c[name] });
const tick = (name, label, c, hint) => ({ name, label, hint, kind: "checkbox", value: c[name] === 1 });

const now = area(async () => {
  const [short, long, users, failed] = await Promise.all([
    whm("get_cphulk_brutes"),
    whm("get_cphulk_excessive_brutes"),
    whm("get_cphulk_user_brutes"),
    whm("get_cphulk_failed_logins"),
  ]);
  const blocked = [
    ...long.data.excessive_brutes.map((b) => ({ ...b, who: b.ip, kind: t("server.login-protection.foraday") })),
    ...short.data.brutes.map((b) => ({ ...b, who: b.ip, kind: t("server.login-protection.anaddress") })),
    ...users.data.user_brutes.map((b) => ({ ...b, who: b.user || t("server.login-protection.nouser"), named: true, kind: t("server.login-protection.auser") })),
  ];
  return [
    section(
      t("server.login-protection.blocked"),
      {
        about: t("server.login-protection.blockedabout"),
        actions: blocked.length > 0 && button(t("server.login-protection.unblockall"), unblockAll),
      },
      table(
        {
          name: t("server.login-protection.blocked"),
          rows: blocked,
          empty: empty(t("server.login-protection.nobody")),
          find: t("server.login-protection.find"),
          columns: [
            { name: t("server.login-protection.who"), value: (b) => b.who, show: (b) => code(b.who) },
            { name: t("server.login-protection.what"), value: (b) => b.kind },
            { name: t("server.login-protection.since"), value: (b) => b.logintime, show: (b) => timeOf(b.logintime) },
            { name: t("server.login-protection.until"), value: (b) => b.exptime, show: (b) => timeOf(b.exptime) },
          ],
          // The API lifts the block of a user name only together with all others.
          actions: (b) => (b.named ? [] : button(t("server.login-protection.unblock"), () => unblock(b.ip), { about: b.ip })),
        },
        views.blocked,
      ),
    ),
    section(
      t("server.login-protection.failed"),
      { about: t("server.login-protection.failedabout") },
      table(
        {
          name: t("server.login-protection.failed"),
          rows: failed.data.failed_logins,
          empty: empty(t("server.login-protection.nofailed")),
          find: t("server.login-protection.find"),
          columns: [
            { name: t("server.login-protection.when"), value: (f) => f.logintime, show: (f) => timeOf(f.logintime) },
            { name: t("server.login-protection.address"), value: (f) => f.ip, show: (f) => code(f.ip) },
            { name: t("frame.user"), value: (f) => f.user || t("server.login-protection.nouser"), show: (f) => (f.user ? code(f.user) : t("server.login-protection.nouser")) },
            { name: t("server.login-protection.service"), value: (f) => services[f.service] ?? f.service },
          ],
        },
        views.failed,
      ),
    ),
  ];
});

const lists = area(async () => {
  const [white, black] = await Promise.all(["white", "black"].map((list_name) => whm("read_cphulk_records", { list_name, ...always })));
  return [
    list("white", white, t("server.login-protection.allowed"), t("server.login-protection.allowedabout"), t("server.login-protection.noallowed")),
    list("black", black, t("server.login-protection.denied"), t("server.login-protection.deniedabout"), t("server.login-protection.nodenied")),
  ];
});

function list(name, { data }, title, about, none) {
  return section(
    title,
    { about, actions: button(t("server.login-protection.add"), () => add(name, title), { about: title }) },
    table(
    {
      name: title,
      rows: Object.entries(data.ips_in_list).map(([ip, comment]) => ({ ip, comment })),
      empty: empty(none),
      find: t("server.login-protection.find"),
      columns: [
        { name: t("server.login-protection.address"), value: (r) => r.ip, show: (r) => code(r.ip) },
        { name: t("server.login-protection.comment"), value: (r) => r.comment ?? "", wide: true },
      ],
      actions: (r) => button(t("server.login-protection.remove"), () => forget(name, r.ip), { about: r.ip }),
    },
    views[name],
    ),
  );
}

/** Runs a change, says how it ended, and reads everything again. */
async function change(work, done) {
  try {
    await work();
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await reload();
}

const turnOn = () => change(() => whm("enable_cphulk"), t("server.login-protection.nowon"));
const unblock = (ip) => change(() => whm("flush_cphulk_login_history_for_ips", { ip }), t("server.login-protection.unblocked", { ip }));
const unblockAll = () => change(() => whm("flush_cphulk_login_history"), t("server.login-protection.allunblocked"));
const forget = (list_name, ip) => change(() => whm("delete_cphulk_record", { list_name, ip, ...always }), t("server.login-protection.removed", { ip }));
const protect = (ip) =>
  change(() => whm("create_cphulk_record", { list_name: "white", ip, comment: t("server.login-protection.mine"), ...always }), t("server.login-protection.added", { ip }));

function turnOff() {
  ask({
    title: t("server.login-protection.offtitle"),
    text: t("server.login-protection.offtext"),
    submit: t("server.login-protection.turnoff"),
    danger: true,
    run: async () => {
      await whm("disable_cphulk");
      say(t("server.login-protection.nowoff"));
      return reload;
    },
  });
}

function add(list_name, title) {
  ask({
    title,
    text: t(list_name === "white" ? "server.login-protection.allowtext" : "server.login-protection.denytext"),
    fields: [
      { name: "ips", label: t("server.login-protection.addresses"), kind: "textarea", rows: 4, required: true, hint: t("server.login-protection.addresseshint") },
      { name: "comment", label: t("server.login-protection.comment"), most: 200 },
    ],
    submit: t("server.login-protection.add"),
    run: async (v) => {
      const { data } = await whm("create_cphulk_record", { list_name, ip: v.ips.split(/[\s,]+/).filter(Boolean), comment: v.comment, ...always });
      const failed = Object.entries(data.ips_failed);
      if (failed.length) say(failed.map(([ip, why]) => `${ip}: ${why}`).join(" "), "bad");
      else say(t("server.login-protection.added", { ip: data.ips_added.join(", ") }));
      return reload;
    },
  });
}

show(state, now, lists, limits);
