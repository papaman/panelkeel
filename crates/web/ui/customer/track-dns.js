import { code, el, note, number, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, empty, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

let lines = null;
let way = null;

const found = area(() => (lines === null ? [] : lines.length ? el("ul", {}, lines.map((line) => el("li", {}, code(line)))) : empty(t("customer.track-dns.nothing"))));

const stations = area(() => way && [
  note(way.reached ? "good" : "info", t(way.reached ? "customer.track-dns.reached" : "customer.track-dns.notreached", { address: way.to })),
  way.hops.length > 0 && table({
    name: t("customer.track-dns.table"),
    rows: way.hops.map((h, i) => ({ ...h, station: i + 1 })),
    columns: [
      { name: t("customer.track-dns.station"), value: (h) => h.station },
      { name: t("customer.track-dns.address"), value: (h) => h.address || t("customer.track-dns.silent"), show: (h) => (h.address ? code(h.address) : t("customer.track-dns.silent")), wide: true },
      { name: t("customer.track-dns.time"), value: (h) => h.milliseconds, show: (h) => (h.address ? t("customer.track-dns.milliseconds", { n: number(h.milliseconds) }) : ""), number: true },
    ],
  }, memory()),
]);

show(
  section(
    t("customer.track-dns.look"),
    { about: t("customer.track-dns.lookabout") },
    form({
      fields: [{ name: "domain", label: t("customer.track-dns.domain"), kind: "code", required: true, most: 253 }],
      submit: t("customer.track-dns.find"),
      run: async ({ domain }) => {
        lines = null;
        await found.reload();
        lines = await uapi("DNS/lookup", { domain });
        await found.reload();
      },
    }),
    found,
  ),
  section(
    t("customer.track-dns.way"),
    { about: t("customer.track-dns.wayabout") },
    form({
      fields: [],
      submit: t("customer.track-dns.trace"),
      run: async () => {
        way = await uapi("PanelKeel/trace_route");
        await stations.reload();
      },
    }),
    stations,
  ),
);
