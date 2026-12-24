import { badge, button, code, el, facts, t } from "../kit/dom.js";
import { uapi } from "../kit/api.js";
import { ask } from "../kit/dialog.js";
import { area, say, section, show } from "../kit/screen.js";
import { byDomain } from "../shared/domain-choice.js";

/** Text of all kinds. Pictures and films are small already. */
const TEXTS = [
  "text/html", "text/plain", "text/css", "text/xml", "text/javascript", "application/javascript", "application/json",
  "application/xml", "application/rss+xml", "image/svg+xml",
];

function website(dir) {
  const state = area(async () => {
    const { types } = await uapi("PanelKeelFiles/get_compression", { dir });
    const on = types.length > 0;
    return [
      facts([
        [t("customer.compression.state"), on ? badge("good", t("websites.on")) : badge("info", t("customer.compression.server"))],
        on && [t("customer.compression.types"), el("ul", { class: "plain" }, types.map((k) => el("li", {}, code(k))))],
      ]),
      el("div", { class: "row" },
        !on && button(t("customer.compression.all"), () => set(TEXTS, "customer.compression.started"), { kind: "main" }),
        button(t("customer.compression.choose"), () => choose(types)),
        on && button(t("customer.compression.stop"), () => set([], "customer.compression.stopped"))),
    ];
  });

  async function save(types) {
    const list = Object.fromEntries(types.map((k, i) => [`type-${i}`, k]));
    await uapi("PanelKeelFiles/set_compression", { dir, ...list });
  }

  async function set(types, done) {
    try {
      await save(types);
      say(t(done));
    } catch (error) {
      say(error.message, "bad");
    }
    await state.reload();
  }

  function choose(types) {
    ask({
      title: t("customer.compression.choose"),
      fields: [{ name: "types", label: t("customer.compression.types"), kind: "textarea", value: (types.length ? types : TEXTS).join("\n"), required: true, hint: t("customer.compression.typeshint") }],
      submit: t("websites.save"),
      run: async (v) => {
        await save(v.types.split(/[\s,]+/).filter(Boolean));
        say(t("customer.compression.started"));
        return state.reload;
      },
    });
  }

  return state;
}

show(
  section(
    t("customer.compression.title"),
    { about: t("customer.compression.titleabout") },
    area(async () => {
      const roots = new Map((await uapi("DomainLookup/getdocroots")).map((d) => [d.domain, d.docroot]));
      return byDomain([...roots.keys()], (domain) => website(roots.get(domain)));
    }),
  ),
);
