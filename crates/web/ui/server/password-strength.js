import { t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

/** The names of the API, for what exists here. */
const uses = [
  ["default", t("server.password-strength.default"), t("server.password-strength.defaulthint")],
  ["createacct", t("server.password-strength.createacct")],
  ["passwd", t("server.password-strength.passwd")],
  ["virtual", t("server.password-strength.virtual")],
  ["mysql", t("server.password-strength.mysql")],
  ["postgres", t("server.password-strength.postgres")],
];

const minimum = area(async () => {
  const { data } = await whm("getminimumpasswordstrengths");
  return section(
    t("server.password-strength.minimum"),
    { about: t("server.password-strength.minimumabout") },
    form({
      fields: uses.map(([name, label, hint]) => ({ name, label, hint, kind: "number", min: 0, max: 100, required: true, value: data[name] })),
      submit: t("server.password-strength.save"),
      run: async (v) => {
        // Only what differs, so that the rest goes on following the general value.
        const changed = Object.fromEntries(Object.entries(v).filter(([name, value]) => Number(value) !== data[name]));
        if (Object.keys(changed).length) await whm("setminimumpasswordstrengths", changed);
        say(t("server.password-strength.saved"));
        await minimum.reload();
      },
    }),
  );
});

const measure = section(
  t("server.password-strength.try"),
  { about: t("server.password-strength.tryabout") },
  form({
    fields: [{ name: "password", label: t("kit.password"), kind: "newpassword", required: true }],
    submit: t("server.password-strength.measure"),
    kind: "",
    run: async ({ password }) => {
      const { data } = await whm("get_password_strength", { password });
      say(t("server.password-strength.result", { strength: data.strength }));
    },
  }),
);

show(minimum, measure);
