import { badge, button, code, el, explain, t, timeOf } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask, show as showDialog } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { kinds } from "../shared/certificates.js";

const setting = { module: "Main", key: "ssl_default_key_type" };

const kind = area(async () => {
  const { value } = (await whm("get_tweaksetting", setting)).data.tweaksetting;
  return section(
    t("server.certificate-settings.newkeys"),
    { about: t("server.certificate-settings.newkeysabout") },
    form({
      fields: [{ name: "value", label: t("server.certificate-settings.kind"), kind: "select", options: kinds, value }],
      submit: t("server.certificate-settings.save"),
      run: async (v) => {
        await whm("set_tweaksetting", { ...setting, ...v });
        say(t("server.certificate-settings.saved"));
        await kind.reload();
      },
    }),
  );
});

const automatic = area(async () => {
  const [options, providers] = await Promise.all([whm("get_autossl_metadata"), whm("get_autossl_providers")]);
  const now = options.data.payload;
  const provider = providers.data.payload[0];
  return section(
    t("server.certificates.automatic"),
    { actions: provider && button(t("server.certificate-settings.register"), () => register(provider)) },
    form({
      fields: Object.keys(now).map((name) => ({ name, label: explain("autossl", name) || name, kind: "checkbox", value: now[name] === 1 })),
      submit: t("server.certificate-settings.save"),
      run: async (v) => {
        await whm("set_autossl_metadata", { metadata_json: JSON.stringify(Object.fromEntries(Object.entries(v).map(([name, on]) => [name, on ? 1 : 0]))) });
        say(t("server.certificate-settings.saved"));
        await automatic.reload();
      },
    }),
  );
});

function register({ display_name, module_name }) {
  ask({
    title: t("server.certificate-settings.register"),
    text: t("server.certificate-settings.registertext", { name: display_name }),
    submit: t("server.certificate-settings.register"),
    run: async () => say((await whm("reset_autossl_provider", { provider: module_name })).reason),
  });
}

const view = memory({ sort: 0, down: true });
const logs = area(async () => {
  const rows = (await whm("get_autossl_logs_catalog")).data.payload;
  return section(
    t("server.certificate-settings.logs"),
    { about: t("server.certificate-settings.logsabout") },
    table(
      {
        name: t("server.certificate-settings.logs"),
        rows,
        empty: empty(t("server.certificate-settings.nologs")),
        find: t("server.certificate-settings.find"),
        columns: [
          { name: t("server.certificate-settings.time"), value: (l) => l.start_time, show: (l) => timeOf(l.start_time) },
          { name: t("server.accounts.user"), value: (l) => l.username, show: (l) => code(l.username) },
          { name: t("server.certificate-settings.authority"), value: (l) => l.provider },
          { name: t("certificates.state"), value: (l) => progress(l), show: (l) => badge("info", progress(l)) },
        ],
        actions: (l) => button(t("server.certificate-settings.read"), () => read(l), { about: `${l.username} ${l.start_time}` }),
      },
      view,
    ),
  );
});

const progress = (l) => t(l.in_progress ? "server.certificate-settings.running" : "server.certificate-settings.finished");

async function read({ start_time, username }) {
  try {
    const lines = (await whm("get_autossl_log", { start_time })).data.payload;
    const text = lines.map((l) => `${"  ".repeat(l.indent)}${l.contents}`).join("\n");
    showDialog({ title: t("server.certificate-settings.logof", { user: username }), content: el("pre", { tabindex: "0", "aria-label": t("server.certificate-settings.logs") }, text) });
  } catch (error) {
    say(error.message, "bad");
  }
}

show(kind, automatic, logs);
