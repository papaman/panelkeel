import { badge, button, el, may, t } from "../kit/dom.js";
import { base, whm } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";
import { base64 } from "../shared/file.js";

const PLACE = { application: "cpanel", theme: "jupiter" };
const COLOR = "#[0-9A-Fa-f]{6}";
const COLORS = {
  primary: t("server.look.colors.primary"),
  link: t("server.look.colors.link"),
  accent: t("server.look.colors.accent"),
};
const PICTURES = {
  forDarkBackground: t("server.look.pictures.forDarkBackground"),
  forLightBackground: t("server.look.pictures.forLightBackground"),
  favicon: t("server.look.pictures.favicon"),
};

const page = area(async () => {
  const styles = may("manage-styles") && (await whm("retrieve_customizations", PLACE)).data;
  const contact = may("public-contact") && (await whm("get_public_contact")).data;
  return [styles && look(styles), contact && address(contact)];
});

function look(now) {
  const { colors = {}, logo = {}, favicon } = now.brand ?? {};
  const color = (name, value) => ({ name, label: COLORS[name], kind: "code", value, pattern: COLOR, hint: t("server.look.colorhint") });
  const pictures = [
    ["forDarkBackground", logo.forDarkBackground],
    ["forLightBackground", logo.forLightBackground],
    ["favicon", favicon],
  ];
  const all = pictures.flatMap(([name, value]) => [
    { name, label: PICTURES[name], kind: "file", hint: t(name === "favicon" ? "server.look.iconhint" : "server.look.logohint") },
    value && el("div", { class: "row" }, el("img", { class: `sample ${name}`, alt: PICTURES[name], src: `${base}/brand/${name}?${Date.now()}` })),
    value && { name: `no-${name}`, label: t("server.look.without", { name: PICTURES[name] }), kind: "checkbox" },
  ]);
  const own = JSON.stringify(now).match(/":"[^"]/);
  return section(
    t("server.look.screens"),
    { about: t("server.look.screensabout"), actions: [badge(own ? "good" : "info", t(own ? "server.closed-pages.own" : "server.closed-pages.original"))] },
    form({
      fields: [
        color("primary", colors.primary),
        color("link", colors.link),
        color("accent", colors.accent),
        ...all,
        { name: "description", label: t("server.look.description"), value: logo.description, most: 250, hint: t("server.look.descriptionhint") },
        { name: "help", label: t("server.look.help"), kind: "url", value: now.help?.url, hint: t("server.look.helphint") },
        { name: "documentation", label: t("server.look.documentation"), kind: "url", value: now.documentation?.url },
      ],
      submit: t("websites.save"),
      run: async (v) => {
        const picture = async (name, old) => (v[name][0] ? base64(v[name][0]) : v[`no-${name}`] ? "" : old);
        const data = {
          brand: {
            colors: { primary: v.primary, link: v.link, accent: v.accent },
            favicon: await picture("favicon", favicon),
            logo: {
              description: v.description,
              forDarkBackground: await picture("forDarkBackground", logo.forDarkBackground),
              forLightBackground: await picture("forLightBackground", logo.forLightBackground),
            },
          },
          help: { url: v.help },
          documentation: { url: v.documentation },
        };
        await whm("update_customizations", { ...PLACE, data: JSON.stringify(data) });
        say(t("server.look.saved"));
        await page.reload();
      },
    }),
    own && el("div", { class: "row" }, button(t("server.look.revert"), revert)),
  );
}

function revert() {
  ask({
    title: t("server.look.reverttitle"),
    text: t("server.look.reverttext"),
    submit: t("server.look.revert"),
    danger: true,
    run: async () => {
      await whm("delete_customizations", PLACE);
      say(t("server.look.reverted"));
      return page.reload;
    },
  });
}

const address = (now) => section(
  t("server.look.contact"),
  { about: t("server.look.contactabout") },
  form({
    fields: [
      { name: "name", label: t("server.look.contactname"), value: now.name, most: 250 },
      { name: "url", label: t("server.look.contacturl"), kind: "url", value: now.url },
    ],
    submit: t("websites.save"),
    run: async (v) => {
      // An empty text takes the entry away, and the usual way to call leaves empty ones out.
      await whm("set_public_contact", v, { empty: true });
      say(t("server.look.contactsaved"));
      await page.reload();
    },
  }),
);

show(page);
