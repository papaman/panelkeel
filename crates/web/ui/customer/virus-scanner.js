import { badge, button, bytes, code, el, facts, many, note, number, t, timeOf } from "../kit/dom.js";
import { uapi, uapiWithNotes } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const LOOK_AGAIN = 3000;
const views = { found: memory(), done: memory() };
const name = (id) => t(`customer.virus-scanner.areas.${id}`);

const scanner = area(async () => {
  const areas = await uapi("ClamScanner/get_scan_paths");
  // Both answer with an error if there was nothing yet.
  const last = await uapiWithNotes("ClamScanner/get_scan_status").catch(() => null);
  if (last && last.data.scan_complete !== 1) {
    setTimeout(() => scanner.isConnected && scanner.reload(), LOOK_AGAIN);
    return running(last);
  }
  const [found, cured] = await Promise.all([
    last ? uapi("ClamScanner/list_infected_files") : [],
    last && uapi("ClamScanner/check_disinfection_status").catch(() => null),
  ]);
  return [start(areas, last), last && result(last, found), cured && changes(cured)];
});

function start(areas, last) {
  if (areas.length === 0) return note("info", el("p", {}, t("customer.virus-scanner.noareas")));
  return section(
    t("customer.virus-scanner.start"),
    { about: t("customer.virus-scanner.startabout") },
    form({
      fields: [{ name: "scan_type", label: t("customer.virus-scanner.area"), kind: "select", options: areas.map((a) => [a.id, name(a.id)]), value: last?.metadata.panelkeel.scan_type }],
      submit: t("customer.virus-scanner.go"),
      run: async (v) => {
        await uapi("ClamScanner/start_scan", v);
        await scanner.reload();
      },
    }),
  );
}

function running({ data, metadata }) {
  const part = data.total_file_count > 0 ? data.scanned_file_count / data.total_file_count : 0;
  return section(
    t("customer.virus-scanner.running", { area: name(metadata.panelkeel.scan_type) }),
    { about: t("customer.virus-scanner.runningabout"), actions: button(t("customer.virus-scanner.stop"), stop) },
    el("progress", { max: 1, value: part, "aria-label": t("customer.virus-scanner.progress") }),
    facts([
      [t("customer.virus-scanner.scanned"), t("customer.virus-scanner.of", { done: number(data.scanned_file_count), all: number(data.total_file_count) })],
      [t("customer.virus-scanner.found"), number(data.infected_files.length)],
      data.current_file && [t("customer.virus-scanner.file"), code(data.current_file)],
    ]),
  );
}

async function stop() {
  try {
    await uapi("PanelKeelViruses/stop");
    say(t("customer.virus-scanner.stopped"));
  } catch (error) {
    say(error.message, "bad");
  }
  await scanner.reload();
}

function result({ data, metadata }, found) {
  const more = metadata.panelkeel;
  return section(
    t("customer.virus-scanner.result"),
    { actions: found.length > 1 && button(t("customer.virus-scanner.allaway"), () => cure(found.map((f) => f.file), "quarantine"), { kind: "main" }) },
    more.problem && note("warn", el("p", {}, more.problem)),
    more.skipped_file_count > 0 && note("info", el("p", {}, many("customer.virus-scanner.skipped", more.skipped_file_count))),
    facts([
      [t("customer.virus-scanner.area"), name(more.scan_type)],
      [t("customer.virus-scanner.when"), timeOf(Number(data.time_started))],
      [t("customer.virus-scanner.scanned"), `${number(data.scanned_file_count)} (${bytes(data.scanned_file_size)})`],
    ]),
    table(
      {
        name: t("customer.virus-scanner.found"),
        rows: found,
        empty: empty(t("customer.virus-scanner.clean")),
        find: t("customer.virus-scanner.find"),
        columns: [
          { name: t("customer.virus-scanner.file"), value: (f) => f.file, show: (f) => code(f.file), wide: true },
          { name: t("customer.virus-scanner.virus"), value: (f) => f.virus_type, show: (f) => badge("bad", f.virus_type) },
        ],
        actions: (f) => [
          button(t("customer.virus-scanner.away"), () => cure([f.file], "quarantine"), { about: f.file }),
          button(t("customer.virus-scanner.delete"), () => remove(f.file), { about: f.file, kind: "danger" }),
        ],
      },
      views.found,
    ),
  );
}

async function cure(files, action) {
  try {
    await send(files, action);
  } catch (error) {
    say(error.message, "bad");
  }
  await scanner.reload();
}

async function send(files, action) {
  await uapi("ClamScanner/disinfect_files", { actions: JSON.stringify(Object.fromEntries(files.map((f) => [f, action]))) });
  say(t("customer.virus-scanner.cured"));
}

function remove(file) {
  ask({
    title: t("customer.virus-scanner.deletetitle"),
    text: [code(file), t("customer.virus-scanner.deletetext")],
    submit: t("customer.virus-scanner.delete"),
    danger: true,
    run: async () => {
      await send([file], "delete");
      return scanner.reload;
    },
  });
}

/** What was done after the last scan. */
function changes({ details }) {
  const steps = details.filter((d) => d.type === "step");
  const word = (s) => t(`customer.virus-scanner.states.${s.state}`);
  return section(
    t("customer.virus-scanner.changes"),
    { about: t("customer.virus-scanner.changesabout") },
    table(
      {
        name: t("customer.virus-scanner.changes"),
        rows: steps,
        columns: [
          { name: t("customer.virus-scanner.file"), value: (s) => s.file, show: (s) => code(s.file), wide: true },
          { name: t("customer.virus-scanner.what"), value: word, show: (s) => [badge(s.state === "error" ? "bad" : "good", word(s)), " ", s.message] },
        ],
      },
      views.done,
    ),
  );
}

show(scanner);
