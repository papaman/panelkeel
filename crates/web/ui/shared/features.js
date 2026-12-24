// Features: which tools an account has. For the lists, and for one account's own settings.
import { t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { say } from "../kit/screen.js";

/** The names of the feature lists that a package can have. `now` is one that must be among them. */
export async function listNames(now = "default") {
  const { data } = await whm("get_featurelists");
  // “disabled” is for the whole server. Resellers may use the other two without seeing them in their list.
  const names = new Set(["default", "Mail Only", ...data.featurelists, now]);
  names.delete("disabled");
  return [...names].sort();
}

/** The settings of one account that differ from its list. */
export async function ownFeatures(user) {
  let names, settings;
  try {
    [names, settings] = await Promise.all([whm("get_feature_names"), whm("get_users_features_settings", { user })]);
  } catch (error) {
    return say(error.message, "bad");
  }
  const rows = settings.data.users_features_settings;
  const before = Object.fromEntries(rows.map((r) => [r.feature, r.cpuser_setting === null ? "" : String(r.cpuser_setting)]));
  ask({
    title: t("server.features.owntitle", { user }),
    text: t("server.features.owntext", { name: rows[0]?.feature_list ?? "" }),
    fields: rows.map((r) => ({
      name: r.feature,
      label: names.data.feature.find((f) => f.id === r.feature)?.name ?? r.feature,
      kind: "select",
      value: before[r.feature],
      options: [
        ["", t(r.feature_list_setting ? "server.features.liston" : "server.features.listoff")],
        ["1", t("server.features.on")],
        ["0", t("server.features.off")],
      ],
    })),
    submit: t("server.features.save"),
    run: async (v) => {
      const changed = Object.keys(before).filter((f) => v[f] !== before[f]);
      const set = Object.fromEntries(changed.filter((f) => v[f] !== "").map((f) => [f, v[f]]));
      const back = changed.filter((f) => v[f] === "");
      if (Object.keys(set).length) await whm("add_override_features_for_user", { user, features: JSON.stringify(set) });
      if (back.length) await whm("remove_override_features_for_user", { user, features: JSON.stringify(back) });
      say(t("server.features.ownsaved", { user }));
    },
  });
}
