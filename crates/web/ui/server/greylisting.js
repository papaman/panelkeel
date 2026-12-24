import { badge, button, code, el, facts, note, number, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const views = { providers: memory(), hosts: memory(), waiting: memory({ sort: 3, down: true }) };
const load = async () => (await whm("load_cpgreylist_config")).data.cpgreylist_config;

async function change(work, done, ...areas) {
  try {
    await work();
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await Promise.all(areas.map((a) => a.reload()));
}

const state = area(async () => {
  const c = await load();
  const on = c.is_enabled === 1;
  return section(
    t("server.greylisting.state"),
    {
      about: t("server.greylisting.stateabout"),
      actions: button(t(on ? "server.greylisting.turnoff" : "server.greylisting.turnon"), () =>
        change(() => whm(on ? "disable_cpgreylist" : "enable_cpgreylist"), t(on ? "server.greylisting.nowoff" : "server.greylisting.nowon"), state),
      { kind: on ? "" : "main" }),
    },
    c.is_exim_enabled !== 1 && note("warn", el("p", {}, t("server.greylisting.nomail"))),
    facts([[t("server.greylisting.state"), on ? badge("good", t("server.greylisting.on")) : badge("info", t("server.greylisting.off"))]]),
  );
});

const settings = area(async () => {
  const c = await load();
  const count = (name) => ({
    name, kind: "number", min: 1, required: true, value: c[name],
    label: t(`server.greylisting.times.${name}`), hint: t(`server.greylisting.times.${name}_hint`),
  });
  return section(
    t("server.greylisting.settings"),
    {},
    form({
      fields: [
        count("initial_block_time_mins"),
        count("must_try_time_mins"),
        count("record_exp_time_mins"),
        count("purge_interval_mins"),
        { name: "spf_bypass", kind: "checkbox", value: c.spf_bypass === 1, label: t("server.greylisting.spf"), hint: t("server.greylisting.spfhint") },
      ],
      submit: t("server.greylisting.save"),
      run: async (v) => {
        await whm("save_cpgreylist_config", { ...v, spf_bypass: v.spf_bypass ? 1 : 0 });
        say(t("server.greylisting.saved"));
        await settings.reload();
      },
    }),
  );
});

const providers = area(async () => {
  const { data } = await whm("cpgreylist_load_common_mail_providers_config");
  const rows = Object.entries(data.common_mail_providers).map(([key, p]) => ({ key, ...p }));
  const word = (p) => t(p.is_trusted === 1 ? "server.greylisting.trusted" : "server.greylisting.waits");
  return section(
    t("server.greylisting.providers"),
    { about: t("server.greylisting.providersabout") },
    table(
      {
        name: t("server.greylisting.providers"),
        rows,
        find: t("server.greylisting.findprovider"),
        columns: [
          { name: t("server.greylisting.provider"), value: (p) => p.display_name },
          { name: t("server.greylisting.theirmail"), value: word, show: (p) => badge(p.is_trusted === 1 ? "good" : "info", word(p)) },
        ],
        actions: (p) => {
          const trust = p.is_trusted !== 1;
          const name = trust ? "cpgreylist_trust_entries_for_common_mail_provider" : "cpgreylist_untrust_entries_for_common_mail_provider";
          return button(t(trust ? "server.greylisting.trust" : "server.greylisting.distrust"), () =>
            change(() => whm(name, { provider: p.key }), t(trust ? "server.greylisting.nowtrusted" : "server.greylisting.nowwaits", { name: p.display_name }), providers),
          { about: p.display_name });
        },
      },
      views.providers,
    ),
  );
});

const hosts = area(async () => {
  const [all, around] = await Promise.all([whm("read_cpgreylist_trusted_hosts"), whm("cpgreylist_is_server_netblock_trusted")]);
  const near = Object.entries(around.data.ip_blocks).filter(([, trusted]) => trusted !== 1).map(([range]) => range);
  return section(
    t("server.greylisting.hosts"),
    { about: t("server.greylisting.hostsabout"), actions: button(t("server.greylisting.add"), add) },
    near.length > 0 && note("info", el("p", {}, t("server.greylisting.neighbours"), " ", near.map((r) => [code(r), " "])),
      button(t("server.greylisting.trustthem"), () =>
        change(() => whm("create_cpgreylist_trusted_host", { ip: near, comment: t("server.greylisting.own") }), t("server.greylisting.added"), hosts))),
    table(
      {
        name: t("server.greylisting.hosts"),
        rows: all.data.greylist_trusted_hosts,
        empty: empty(t("server.greylisting.nohosts")),
        find: t("server.greylisting.findhost"),
        columns: [
          { name: t("email.address"), value: (h) => h.host_ip, show: (h) => code(h.host_ip) },
          { name: t("server.greylisting.comment"), value: (h) => h.comment ?? "", wide: true },
          { name: t("server.greylisting.since"), value: (h) => h.create_time, show: (h) => timeOf(h.create_time) },
        ],
        actions: (h) => button(t("server.greylisting.remove"), () =>
          change(() => whm("delete_cpgreylist_trusted_host", { ip: h.host_ip }), t("server.greylisting.removed", { ip: h.host_ip }), hosts), { about: h.host_ip }),
      },
      views.hosts,
    ),
  );
});

function add() {
  ask({
    title: t("server.greylisting.add"),
    fields: [
      { name: "ips", label: t("server.greylisting.addresses"), kind: "textarea", rows: 4, required: true, hint: t("server.greylisting.addresseshint") },
      { name: "comment", label: t("server.greylisting.comment"), most: 200 },
    ],
    submit: t("server.greylisting.add"),
    run: async (v) => {
      const { data } = await whm("create_cpgreylist_trusted_host", { ip: v.ips.split(/[\s,]+/).filter(Boolean), comment: v.comment });
      const failed = Object.entries(data.ips_failed);
      if (failed.length) say(failed.map(([ip, why]) => `${ip}: ${why}`).join(" "), "bad");
      else say(t("server.greylisting.added"));
      return hosts.reload;
    },
  });
}

const waiting = area(async () => {
  const { data } = await whm("read_cpgreylist_deferred_entries");
  const through = (e) => t(e.accepted_count > 0 ? "server.greylisting.through" : "server.greylisting.notyet");
  return section(
    t("server.greylisting.waiting"),
    { about: t("server.greylisting.waitingabout"), actions: button(t("server.greylisting.reload"), () => waiting.reload()) },
    data.total_rows > data.limit && note("info", el("p", {}, t("server.greylisting.more", { shown: number(data.limit), all: number(data.total_rows) }))),
    table(
      {
        name: t("server.greylisting.waiting"),
        rows: data.greylist_deferred_entries,
        empty: empty(t("server.greylisting.nobody")),
        find: t("server.greylisting.findentry"),
        columns: [
          { name: t("server.greylisting.from"), value: (e) => e.from_addr, show: (e) => code(e.from_addr || "<>"), wide: true },
          { name: t("server.greylisting.to"), value: (e) => e.to_addr, show: (e) => code(e.to_addr), wide: true },
          { name: t("server.greylisting.server"), value: (e) => e.sender_ip, show: (e) => code(e.sender_ip) },
          { name: t("server.greylisting.first"), value: (e) => e.create_time, show: (e) => timeOf(e.create_time) },
          { name: t("server.greylisting.delayed"), value: (e) => e.deferred_count, number: true },
          { name: t("server.greylisting.result"), value: through, show: (e) => badge(e.accepted_count > 0 ? "good" : "info", through(e)) },
        ],
      },
      views.waiting,
    ),
  );
});

show(state, waiting, providers, hosts, settings);
