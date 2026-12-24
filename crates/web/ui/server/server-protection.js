import { badge, button, code, el, facts, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, empty, say, section, show } from "../kit/screen.js";
import { memory, table } from "../kit/table.js";

const view = memory();

async function set(values, done) {
  try {
    await whm("panelkeel_set_hardening", values);
    say(done);
  } catch (error) {
    say(error.message, "bad");
  }
  await settings.reload();
}

/** One setting of the server: what it does, how it is, and the button for the opposite. `safe` is the safer value. */
function part(key, data, name, safe, off = {}) {
  const is = data[name] === safe;
  return section(
    t(`server.server-protection.parts.${key}`),
    {
      about: t(`server.server-protection.parts.${key}about`),
      actions: button(t(is ? "server.server-protection.turnoff" : "server.server-protection.turnon"), () =>
        set({ [name]: is ? 1 - safe : safe }, t(is ? "server.server-protection.nowoff" : "server.server-protection.nowon")),
      { kind: is ? "" : "main", about: t(`server.server-protection.parts.${key}`) }),
    },
    facts([[t("server.server-protection.state"), is ? badge("good", t("server.server-protection.on")) : badge("info", t("server.server-protection.off"))]]),
    off.content,
  );
}

const settings = area(async () => {
  const { data } = await whm("panelkeel_hardening");
  return [
    root(data),
    data.ssh === 1 && part("ssh", data, "ssh_passwords", 0, {
      content: data.ssh_passwords === 1 && data.root_key !== 1 && note("warn", el("p", {}, t("server.server-protection.nokey"))),
    }),
    part("limits", data, "shell_limits", 1),
    part("compilers", data, "compilers", 0, {
      content: form({
        fields: [{ name: "users", label: t("server.server-protection.exceptions"), hint: t("server.server-protection.exceptionshint"), value: data.compiler_users.join(", ") }],
        submit: t("server.server-protection.saveexceptions"),
        kind: "",
        run: async ({ users }) => {
          // An empty text would be left out, and nothing would change.
          await whm("panelkeel_set_hardening", { compiler_users: users || "," });
          say(t("server.server-protection.saved"));
          await settings.reload();
        },
      }),
    }),
    part("traceroute", data, "traceroute", 0),
    data.administrator_group && administrators(data),
  ];
});

function root(data) {
  const all = data.root_from;
  return section(
    t("server.server-protection.root"),
    {
      about: t("server.server-protection.rootabout"),
      actions: [
        all.length > 0 && button(t("server.server-protection.fromeverywhere"), async () => {
          try {
            await whm("allow_all_whm_root_access");
            say(t("server.server-protection.nowfromeverywhere"));
          } catch (error) {
            say(error.message, "bad");
          }
          await settings.reload();
        }),
        button(t("server.server-protection.choose"), () => choose(all), { kind: all.length ? "" : "main" }),
      ],
    },
    facts([[t("server.server-protection.from"), all.length ? all.map((n) => [code(n), " "]) : t("server.server-protection.everywhere")]]),
    el("p", { class: "about" }, t("server.server-protection.rescue"), " ", code("panelkeel-rescue")),
  );
}

function choose(all) {
  ask({
    title: t("server.server-protection.choose"),
    text: t("server.server-protection.choosetext"),
    fields: [{ name: "nets", label: t("server.server-protection.networks"), kind: "textarea", rows: 5, required: true, value: all.join("\n"), hint: t("server.server-protection.networkshint") }],
    submit: t("server.server-protection.save"),
    run: async ({ nets }) => {
      await whm("restrict_whm_root_access", { cidr: nets.split(/[\s,]+/).filter(Boolean) });
      say(t("server.server-protection.saved"));
      return settings.reload;
    },
  });
}

function administrators(data) {
  return section(
    t("server.server-protection.admins"),
    { about: t("server.server-protection.adminsabout", { group: data.administrator_group }), actions: button(t("server.server-protection.add"), add) },
    table(
      {
        name: t("server.server-protection.admins"),
        rows: data.administrators,
        empty: empty(t("server.server-protection.noadmins")),
        find: t("server.server-protection.finduser"),
        columns: [{ name: t("frame.user"), value: (u) => u, show: (u) => code(u) }],
        actions: (u) => button(t("server.server-protection.remove"), () => remove(u), { about: u, kind: "danger" }),
      },
      view,
    ),
  );
}

function add() {
  ask({
    title: t("server.server-protection.add"),
    text: t("server.server-protection.addtext"),
    fields: [{ name: "user", label: t("frame.user"), kind: "code", required: true }],
    submit: t("server.server-protection.add"),
    danger: true,
    run: async ({ user }) => {
      await whm("panelkeel_set_administrator", { user, enabled: 1 });
      say(t("server.server-protection.added", { user }));
      return settings.reload;
    },
  });
}

function remove(user) {
  ask({
    title: t("server.server-protection.removetitle", { user }),
    text: t("server.server-protection.removetext"),
    submit: t("server.server-protection.remove"),
    danger: true,
    run: async () => {
      await whm("panelkeel_set_administrator", { user, enabled: 0 });
      say(t("server.server-protection.removed", { user }));
      return settings.reload;
    },
  });
}

show(settings);
