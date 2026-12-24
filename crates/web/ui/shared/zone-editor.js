// Records of one zone, for customers and administrators. `server` has
// `load()`, the lines as `parse_zone` gives them, and `save(change)`.
import { badge, button, code, el, facts, number, t } from "../kit/dom.js";
import { ask } from "../kit/dialog.js";
import { field } from "../kit/form.js";
import { area, empty, say } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

/** The values of each type, in the order of the zone file: name, and what is asked for. */
const TYPES = {
  A: [["address", {}]],
  AAAA: [["address6", {}]],
  CNAME: [["target", { host: true }]],
  MX: [["priority", { numeric: true, value: "10" }], ["mailserver", { host: true }]],
  TXT: [["text", { kind: "textarea", rows: 4 }]],
  SRV: [["priority", { numeric: true, value: "0" }], ["weight", { numeric: true, value: "0" }], ["port", { numeric: true }], ["target", { host: true }]],
  CAA: [["flag", { numeric: true, value: "0" }], ["tag", { kind: "select", options: ["issue", "issuewild", "iodef"] }], ["caavalue", {}]],
  NS: [["nameserver", { host: true }]],
  PTR: [["target", { host: true }]],
  DS: [["keytag", { numeric: true }], ["algorithm", { numeric: true }], ["digesttype", { kind: "select", options: ["1", "2", "4"], value: "2" }], ["digest", {}]],
};

const strict = new TextDecoder("utf-8", { fatal: true });
const loose = new TextDecoder();
const raw = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const bare = (name) => name.replace(/(.)\.$/, "$1");

function read(line, zone) {
  const name = bare(loose.decode(raw(line.dname_b64)));
  const parts = line.data_b64.map(raw);
  const joined = new Uint8Array(parts.flatMap((p) => [...p]));
  let plain = true;
  try {
    strict.decode(joined);
  } catch {
    // Not text. Shown as well as possible, and never written back.
    plain = false;
  }
  const shape = TYPES[line.record_type];
  const values = line.record_type === "TXT" ? [loose.decode(joined)] : parts.map((p) => loose.decode(p));
  return {
    index: line.line_index,
    name,
    short: name === zone ? "" : name.slice(0, -zone.length - 1),
    ttl: line.ttl,
    type: line.record_type,
    values: values.map((v, i) => (shape?.[i]?.[1].host ? bare(v) : v)),
    editable: Boolean(shape) && plain,
  };
}

/** What a person typed as a name, complete and with the final period. */
function complete(typed, zone) {
  const name = typed.toLowerCase();
  if (name === "" || name === "@") return `${zone}.`;
  if (name.endsWith(".")) return name;
  return name === zone || name.endsWith(`.${zone}`) ? `${name}.` : `${name}.${zone}.`;
}

export function zoneEditor(zone, server) {
  const view = memory();
  const adds = () => button(t("zones.add"), () => edit(), { kind: "main" });
  let serial;

  const list = area(async () => {
    const lines = (await server.load()).filter((l) => l.type === "record");
    const records = lines.map((l) => read(l, zone));
    const soa = records.find((r) => r.type === "SOA");
    serial = soa?.values[2];
    const rows = records.filter((r) => r !== soa);
    const types = [...new Set(rows.map((r) => r.type))].sort();
    return [
      table(
        {
          name: t("zones.records", { zone }),
          rows,
          empty: empty(t("zones.none"), adds()),
          create: adds(),
          find: t("zones.find"),
          filter: { label: t("zones.type"), options: [["", t("zones.all")], ...types.map((x) => [x, x])], test: (r, type) => r.type === type },
          columns: [
            { name: t("zones.name"), value: (r) => r.name, sort: (r) => r.short, show: (r) => code(r.name) },
            { name: t("zones.type"), value: (r) => r.type, show: (r) => badge("type", r.type) },
            { name: t("zones.value"), value: (r) => r.values.join(" "), show: (r) => code(r.values.join(" ")), wide: true },
            { name: t("zones.ttl"), value: (r) => r.ttl, show: (r) => number(r.ttl), number: true },
          ],
          actions: (r) => {
            const about = `${r.type} ${r.name}`;
            return [
              r.editable && button(t("zones.edit"), () => edit(r), { about }),
              button(t("zones.delete"), () => remove(r), { about, kind: "danger" }),
            ];
          },
        },
        view,
      ),
      soa && facts([
        [t("zones.primary"), code(bare(soa.values[0]))],
        [t("zones.contact"), code(bare(soa.values[1]))],
        [t("zones.serial"), code(serial)],
      ]),
    ];
  });

  function edit(old) {
    const chosen = { type: old?.type ?? "A" };
    const values = el("div", { class: "values" });
    const fill = () =>
      values.replaceChildren(
        ...TYPES[chosen.type].map(([name, options], i) =>
          field({
            kind: options.numeric ? "number" : "code",
            min: options.numeric ? 0 : undefined,
            hint: options.host ? t("zones.hosthint", { zone }) : undefined,
            ...options,
            name: `value${i}`,
            label: t(`zones.fields.${name}`),
            required: true,
            value: old?.type === chosen.type ? old.values[i] : options.value,
          }),
        ),
      );
    const type = field({ name: "type", label: t("zones.type"), kind: "select", options: Object.keys(TYPES).map((x) => [x, t(`zones.types.${x}`)]), value: chosen.type, required: true });
    type.querySelector("select").addEventListener("change", (event) => {
      chosen.type = event.target.value;
      fill();
    });
    fill();
    ask({
      title: t(old ? "zones.edittitle" : "zones.add"),
      fields: [
        type,
        { name: "name", label: t("zones.name"), kind: "code", value: old?.short, hint: t("zones.namehint", { zone }) },
        values,
        { name: "ttl", label: t("zones.ttlseconds"), kind: "number", min: 0, value: old?.ttl ?? 14400, required: true, hint: t("zones.ttlhint") },
      ],
      submit: t(old ? "zones.save" : "zones.add"),
      run: async (v) => {
        const record = {
          dname: complete(v.name, zone),
          ttl: Number(v.ttl),
          record_type: v.type,
          data: TYPES[v.type].map((_, i) => v[`value${i}`]),
        };
        if (old) record.line_index = old.index;
        await save({ [old ? "edit" : "add"]: [JSON.stringify(record)] });
        say(t(old ? "zones.changed" : "zones.added", { type: v.type, name: bare(record.dname) }));
        return list.reload;
      },
    });
  }

  function remove(r) {
    ask({
      title: t("zones.deletetitle", { type: r.type, name: r.name }),
      text: [code(r.values.join(" ")), r.type === "NS" ? t("zones.deletens") : t("zones.deletetext")],
      submit: t("zones.delete"),
      danger: true,
      run: async () => {
        await save({ remove: [r.index] });
        say(t("zones.deleted", { type: r.type, name: r.name }));
        return list.reload;
      },
    });
  }

  /** The serial number makes sure that nobody else changed the zone in between. */
  const save = (change) => server.save({ zone, serial, ...change });

  return list;
}
