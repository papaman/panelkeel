import { badge, button, code, note, t, timeOf } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();
const doing = {
  IDLE: ["info", t("customer.ftp-connections.idle")],
  UL: ["good", t("customer.ftp-connections.uploading")],
  DL: ["good", t("customer.ftp-connections.downloading")],
};

const everything = area(async () => {
  const [server, sessions] = await Promise.all([uapi("Ftp/get_ftp_daemon_info"), uapi("Ftp/list_sessions")]);
  return [
    !server.enabled && note("warn", t("customer.ftp-connections.stopped")),
    section(
      t("customer.ftp-connections.now"),
      {
        actions: [
          button(t("customer.ftp-connections.reload"), () => everything.reload()),
          sessions.length > 0 && button(t("customer.ftp-connections.endall"), () => end("all"), { kind: "danger" }),
        ],
      },
      table(
        {
          name: t("customer.ftp-connections.now"),
          rows: sessions,
          empty: empty(t("customer.ftp-connections.none")),
          columns: [
            { name: t("customer.ftp-connections.login"), value: (s) => s.user, show: (s) => code(s.user), wide: true },
            { name: t("customer.ftp-connections.from"), value: (s) => s.host, show: (s) => code(s.host) },
            { name: t("customer.ftp-connections.since"), value: (s) => Date.parse(s.login), show: (s) => timeOf(s.login) },
            {
              name: t("customer.ftp-connections.state"),
              value: (s) => doing[s.status]?.[1] ?? s.status,
              show: (s) => [badge(...(doing[s.status] ?? ["info", s.status])), s.status !== "IDLE" && s.file && [" ", code(s.file.split("/").at(-1))]],
            },
            { name: t("customer.ftp-connections.process"), value: (s) => s.pid, number: true },
          ],
          actions: (s) => button(t("customer.ftp-connections.end"), () => end(s.user), { about: s.user }),
        },
        view,
      ),
    ),
  ];
});

function end(login) {
  const all = login === "all";
  ask({
    title: all ? t("customer.ftp-connections.endall") : t("customer.ftp-connections.endtitle", { login }),
    text: t("customer.ftp-connections.endtext"),
    submit: t("customer.ftp-connections.end"),
    danger: true,
    run: async () => {
      await uapi("Ftp/kill_session", { login });
      say(t("customer.ftp-connections.ended"));
      return everything.reload;
    },
  });
}

show(everything);
