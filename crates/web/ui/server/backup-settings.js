import { link, note, el, t } from "../kit/dom.js";
import { screenAt, whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const SCHEDULES = [
  ["daily", "backup_daily_enable", "backup_daily_retention", "backupdays"],
  ["weekly", "backup_weekly_enable", "backup_weekly_retention", "backup_weekly_day"],
  ["monthly", "backup_monthly_enable", "backup_monthly_retention", "backup_monthly_dates"],
];
const NAMES = {
  daily: [t("server.backup-settings.daily"), t("server.backup-settings.dailydays")],
  weekly: [t("server.backup-settings.weekly"), t("server.backup-settings.weeklydays")],
  monthly: [t("server.backup-settings.monthly"), t("server.backup-settings.monthlydays")],
};

const settings = area(async () => {
  const s = (await whm("backup_config_get")).data.backup_config;
  const flag = (name, label, hint) => ({ name, label, hint, kind: "checkbox", value: Boolean(s[name]) });
  const amount = (name, label, hint, min, max) => ({ name, label, hint, kind: "number", required: true, value: s[name], min, max });
  const suspended = { ...flag("backupsuspendedaccts", t("server.backup-settings.suspended")), value: Boolean(s.backupsuspendedaccounts) };
  const fields = [
    flag("backupenable", t("server.backup-settings.enable"), t("server.backup-settings.enablehint")),
    ...SCHEDULES.flatMap(([kind, enable, keep, days]) => [
      flag(enable, NAMES[kind][0]),
      { name: days, label: NAMES[kind][1], kind: "code", required: true, value: s[days], pattern: "[0-9]+(,[0-9]+)*", hint: t(kind === "monthly" ? "server.backup-settings.dayshint" : "server.backup-settings.weekdayshint") },
      amount(keep, t("server.backup-settings.keep"), null, 1, 9999),
    ]),
    { name: "backupdir", label: t("server.backup-settings.folder"), kind: "code", required: true, value: s.backupdir, hint: t("server.backup-settings.folderhint") },
    flag("keeplocal", t("server.backup-settings.keeplocal"), t("server.backup-settings.keeplocalhint")),
    { name: "backuptype", label: t("server.backup-settings.type"), kind: "select", value: s.backuptype, options: [["compressed", t("server.backup-settings.compressed")], ["uncompressed", t("server.backup-settings.uncompressed")]] },
    suspended,
    { ...flag("disable_metadata", t("server.backup-settings.index"), t("server.backup-settings.indexhint")), value: !s.disable_metadata },
    flag("check_min_free_space", t("server.backup-settings.check")),
    amount("min_free_space", t("server.backup-settings.free"), null, 1),
    { name: "min_free_space_unit", label: t("server.backup-settings.unit"), kind: "select", value: s.min_free_space_unit, options: [["percent", t("server.backup-settings.percent")], ["MB", t("server.backup-settings.megabytes")]] },
    amount("maximum_timeout", t("server.backup-settings.timeout"), t("server.backup-settings.timeouthint"), 600, 604800),
    amount("maximum_restore_timeout", t("server.backup-settings.restoretimeout"), null, 600, 604800),
  ];
  return [
    !s.backupenable && note("warn", el("p", {}, t("server.backup-settings.off"))),
    section(
      t("server.backup-settings.schedule"),
      { about: t("server.backup-settings.scheduleabout") },
      form({
        fields,
        submit: t("server.backup-settings.save"),
        run: async (values) => {
          const sent = { ...values, disable_metadata: !values.disable_metadata };
          for (const [name, value] of Object.entries(sent)) if (typeof value === "boolean") sent[name] = value ? 1 : 0;
          await whm("backup_config_set", sent);
          say(t("server.backup-settings.saved"));
          await settings.reload();
        },
      }),
    ),
    section(
      t("server.backup-settings.next"),
      {},
      el("ul", { class: "plain" }, [
        el("li", {}, link(t("server.backup-destinations.name"), screenAt("backup-destinations"))),
        el("li", {}, link(t("server.backup-accounts.name"), screenAt("backup-accounts"))),
      ]),
    ),
  ];
});

show(settings);
