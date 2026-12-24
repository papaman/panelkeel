import { badge, button, code, el, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { showLog } from "../shared/backups.js";

const view = memory();

async function change(call, params, text) {
  try {
    await whm(call, params);
    say(text);
  } catch (error) {
    say(error.message, "bad");
  }
  await accounts.reload();
}

/** One archive in a folder of root's, for moving the account or before a risky change. */
function pack(user) {
  ask({
    title: t("server.backup-accounts.packtitle", { user }),
    text: t("server.backup-accounts.packtext"),
    fields: [{ name: "tarroot", label: t("server.backup-accounts.folder"), kind: "code", required: true, value: "/home", hint: t("server.backup-accounts.folderhint") }],
    submit: t("server.backup-accounts.pack"),
    run: async ({ tarroot }) => {
      const { data } = await whm("start_background_pkgacct", { user, tarroot, compressionsetting: "compress" });
      return () => showLog("fetch_pkgacct_master_log", { session_id: data.session_id }, t("server.backup-accounts.logtitle", { user }));
    },
  });
}

const accounts = area(async () => {
  const { data } = await whm("listaccts", { want: "user,domain,backup,has_backup" });
  const all = (state, text) => () => change("backup_skip_users_all", { backupversion: "backup", state }, text);
  return section(
    t("server.backup-accounts.accounts"),
    {
      about: t("server.backup-accounts.accountsabout"),
      actions: data.acct.length > 0 && [
        button(t("server.backup-accounts.allon"), all(1, t("server.backup-accounts.nowall"))),
        button(t("server.backup-accounts.alloff"), all(0, t("server.backup-accounts.nownone"))),
      ],
    },
    table(
      {
        name: t("server.backup-accounts.accounts"),
        rows: data.acct,
        empty: empty(t("server.accounts.none")),
        find: t("server.accounts.find"),
        columns: [
          { name: t("server.accounts.domain"), value: (a) => a.domain, show: (a) => el("strong", {}, a.domain) },
          { name: t("server.accounts.user"), value: (a) => a.user, show: (a) => code(a.user) },
          {
            name: t("server.backup-accounts.scheduled"),
            value: (a) => t(a.backup ? "server.backup-accounts.on" : "server.backup-accounts.off"),
            show: (a) => (a.backup ? badge("good", t("server.backup-accounts.on")) : badge("warn", t("server.backup-accounts.off"))),
          },
          { name: t("server.backup-accounts.has"), value: (a) => t(a.has_backup ? "kit.yes" : "kit.no") },
        ],
        actions: (a) => [
          button(t(a.backup ? "server.backup-accounts.leaveout" : "server.backup-accounts.include"), () =>
            change("toggle_user_backup_state", { user: a.user }, t(a.backup ? "server.backup-accounts.nowoff" : "server.backup-accounts.nowon", { user: a.user })), { about: a.user }),
          button(t("server.backup-accounts.pack"), () => pack(a.user), { about: a.user }),
        ],
      },
      view,
    ),
  );
});

show(accounts);
