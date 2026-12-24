import { bytes, button, el, many, note, number, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, askTyped } from "../kit/dialog.js";
import { gauge, measure, measures, scale } from "../kit/gauge.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const kilobytes = (n) => bytes(n * 1024);
const language = document.documentElement.lang;
const decimal = (digits) => new Intl.NumberFormat(language, { minimumFractionDigits: digits, maximumFractionDigits: digits }).format;
const [one, two] = [decimal(1), decimal(2)];

function since(seconds) {
  if (seconds >= 172800) return many("server.health.days", Math.floor(seconds / 86400));
  if (seconds >= 7200) return many("server.health.hours", Math.floor(seconds / 3600));
  return many("server.health.minutes", Math.floor(seconds / 60));
}

const processes = memory({ sort: 2, down: true });

const now = area(async () => {
  const [health, disks, reboot] = await Promise.all([
    whm("panelkeel_health"),
    whm("getdiskusage"),
    fetchReboot(),
  ]);
  const h = health.data.health;
  const [last, five, fifteen] = h.load;
  const used = h.memory.total - h.memory.available;
  const swap = h.memory.swap_total - h.memory.swap_free;
  return [
    reboot,
    h.out_of_memory > 0 && note("warn", el("p", {}, many("server.health.killed", h.out_of_memory))),
    measures(
      measure(
        t("server.health.load"),
        [two(last), el("small", {}, ` ${many("server.health.processors", h.processors)}`)],
        scale(last, h.processors),
        el("p", { class: "hint" }, t("server.home.loadhint", { five: two(five), fifteen: two(fifteen) })),
      ),
      gauge(t("server.health.memory"), used, h.memory.total, kilobytes),
      h.memory.swap_total > 0
        ? gauge(t("server.health.swap"), swap, h.memory.swap_total, kilobytes)
        : measure(t("server.health.swap"), t("server.health.noswap")),
      measure(t("server.health.running"), since(h.uptime), el("p", { class: "hint" }, many("server.health.count", h.process_count))),
    ),
    section(
      t("server.health.disks"),
      {},
      table({
        name: t("server.health.disks"),
        rows: disks.data.partition,
        empty: t("server.health.nodisks"),
        columns: [
          { name: t("server.health.place"), value: (d) => d.mount, show: (d) => el("code", {}, d.mount) },
          { name: t("server.health.device"), value: (d) => d.device },
          {
            name: t("server.health.space"),
            value: (d) => d.percentage,
            show: (d) => [scale(d.used, d.used + d.available), t("server.health.spaceof", { percent: number(d.percentage), used: kilobytes(d.used), total: kilobytes(d.total) })],
          },
          { name: t("server.health.free"), value: (d) => d.available, show: (d) => kilobytes(d.available), number: true },
          { name: t("server.health.files"), value: (d) => d.inodes_ipercentage, show: (d) => `${number(d.inodes_ipercentage)} %`, number: true },
        ],
      }),
    ),
    section(
      t("server.health.processes"),
      { about: t("server.health.processesabout") },
      table(
        {
          name: t("server.health.processes"),
          rows: h.processes,
          empty: t("server.health.noprocesses"),
          find: t("server.health.find"),
          columns: [
            { name: t("server.health.program"), value: (p) => p.name, show: (p) => el("code", {}, p.name) },
            { name: t("server.health.user"), value: (p) => p.user },
            { name: t("server.health.processor"), value: (p) => p.cpu_percent, show: (p) => `${one(p.cpu_percent)} %`, number: true },
            { name: t("server.health.memory"), value: (p) => p.memory_kb, show: (p) => kilobytes(p.memory_kb), number: true },
            { name: t("server.health.number"), value: (p) => p.pid, number: true },
          ],
        },
        processes,
      ),
    ),
  ];
});

/** Why the server should restart, or nothing. */
async function fetchReboot() {
  // Documented with its content beside `data`.
  const { needs_reboot: needs, details } = (await whm("system_needs_reboot")).answer;
  if (!needs) return null;
  const kernel = details.kernel && t("server.health.kernel", { running: details.kernel.running_version, boot: details.kernel.boot_version });
  const updates = details.updates && t("server.health.updates", { names: Object.keys(details.updates).join(", ") });
  return note("info", el("p", {}, t("server.health.needsreboot")), kernel && el("p", {}, kernel), updates && el("p", {}, updates));
}

function restart(name) {
  askTyped({
    title: t("server.health.reboot"),
    text: t("server.health.reboottext"),
    word: name,
    submit: t("server.health.reboot"),
    run: async () => {
      await whm("reboot");
      say(t("server.health.rebooting"), "info");
    },
  });
}

const refresh = button(t("server.health.refresh"), () => now.reload());
const reboot = button(t("server.health.reboot"), async () => {
  const name = await whm("gethostname").catch((error) => void ask({ title: t("server.health.reboot"), text: error.message, submit: t("kit.close"), run: async () => {} }));
  if (name) restart(name.data.hostname);
}, { kind: "danger" });

show(el("div", { class: "row" }, refresh, reboot), now);
