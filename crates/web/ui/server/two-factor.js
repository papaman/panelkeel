import { badge, button, code, may, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";
import { ownTwoFactor } from "../shared/two-factor.js";

const me = document.getElementById("main").dataset.user;
const own = ownTwoFactor({
  is: async () => (await whm("twofactorauth_get_user_configs", { user: me })).data[me]?.is_enabled === 1,
  generate: async () => (await whm("twofactorauth_generate_tfa_config")).data,
  set: (secret, code) => whm("twofactorauth_set_tfa_config", { secret, tfa_token: code }),
  remove: () => whm("twofactorauth_remove_user_config", { user: me }),
});

const view = memory({ sort: 2 });
const server = area(async () => {
  const [policy, users, name] = await Promise.all([
    whm("twofactorauth_policy_status"),
    whm("twofactorauth_get_user_configs"),
    whm("twofactorauth_get_issuer"),
  ]);
  const on = policy.data.is_enabled === 1;
  const rows = Object.entries(users.data).filter(([user]) => user !== me).map(([user, u]) => ({ user, ...u }));
  const state = (u) => t(u.is_enabled ? "twofactor.ison" : "twofactor.isoff");
  return [
    section(
      t("server.two-factor.customers"),
      { about: t("server.two-factor.customersabout") },
      table(
        {
          name: t("server.two-factor.customers"),
          rows,
          empty: t("server.two-factor.none"),
          find: t("server.two-factor.find"),
          columns: [
            { name: t("frame.user"), value: (u) => u.user, show: (u) => code(u.user) },
            { name: t("server.two-factor.domain"), value: (u) => u.primary_domain },
            { name: t("twofactor.state"), value: state, show: (u) => badge(u.is_enabled ? "good" : "info", state(u)), sort: (u) => -u.is_enabled },
          ],
          actions: (u) => (u.is_enabled && may("cpanel-api") ? button(t("twofactor.off"), () => remove(u.user), { about: u.user, kind: "danger" }) : []),
        },
        view,
      ),
    ),
    may("all") && section(
      t("server.two-factor.everyone"),
      {
        about: t(on ? "server.two-factor.everyoneon" : "server.two-factor.everyoneoff"),
        actions: button(t(on ? "server.two-factor.pause" : "server.two-factor.resume"), on ? pause : resume, { kind: on ? "danger" : "main" }),
      },
      form({
        fields: [{ name: "issuer", label: t("server.two-factor.issuer"), value: name.data.issuer, required: true, hint: t("server.two-factor.issuerhint") }],
        submit: t("server.two-factor.saveissuer"),
        run: async ({ issuer }) => {
          await whm("twofactorauth_set_issuer", { issuer });
          say(t("server.two-factor.issuersaved"));
        },
      }),
    ),
  ];
});

function remove(user) {
  ask({
    title: t("server.two-factor.removetitle", { user }),
    text: t("server.two-factor.removetext"),
    submit: t("twofactor.off"),
    danger: true,
    run: async () => {
      const { data } = await whm("twofactorauth_remove_user_config", { user });
      const [why] = Object.values(data.failed);
      if (why) throw new Error(why);
      say(t("server.two-factor.removed", { user }));
      return server.reload;
    },
  });
}

function pause() {
  ask({
    title: t("server.two-factor.pausetitle"),
    text: t("server.two-factor.pausetext"),
    submit: t("server.two-factor.pause"),
    danger: true,
    run: async () => {
      await whm("twofactorauth_disable_policy");
      say(t("server.two-factor.paused"));
      return server.reload;
    },
  });
}

async function resume() {
  try {
    await whm("twofactorauth_enable_policy");
    say(t("server.two-factor.resumed"));
  } catch (error) {
    say(error.message, "bad");
  }
  await server.reload();
}

show(own, may("list-accts") && server);
