import { t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const PROTECTION = [
  ["SSLProtocol", { label: t("server.web-server.protocols"), hint: t("server.web-server.protocolshint") }],
  ["SSLCipherSuite", { label: t("server.web-server.ciphers"), kind: "textarea", rows: 3, hint: t("server.web-server.ciphershint") }],
  ["SSLUseStapling", { label: t("server.web-server.stapling"), hint: t("server.web-server.staplinghint") }],
  ["ServerTokens", { label: t("server.web-server.tokens") }],
  ["ServerSignature", { label: t("server.web-server.signature") }],
  ["TraceEnable", { label: t("server.web-server.trace") }],
  ["FileETag", { label: t("server.web-server.etag") }],
  ["LogLevel", { label: t("server.web-server.loglevel") }],
];
const SPEED = [
  ["MaxRequestWorkers", { label: t("server.web-server.workers") }],
  ["StartServers", { label: t("server.web-server.start") }],
  ["MaxConnectionsPerChild", { label: t("server.web-server.recycle"), hint: t("server.web-server.recyclehint") }],
  ["Timeout", { label: t("server.web-server.timeout") }],
  ["KeepAlive", { label: t("server.web-server.keepalive") }],
  ["KeepAliveTimeout", { label: t("server.web-server.keepalivetimeout") }],
  ["MaxKeepAliveRequests", { label: t("server.web-server.keepaliverequests"), hint: t("server.web-server.keepaliverequestshint") }],
];

/** A field for a setting, as the server describes it. An empty value means the usual one. */
function field(s, texts) {
  const made = { name: s.name, value: s.value, ...texts };
  if (s.choices.length) {
    const options = [["", t("server.web-server.usual", { value: s.default })], ...s.choices.map((c) => [c, c])];
    return { ...made, kind: "select", options };
  }
  if (!s.most) return made;
  const usual = s.step > 1 ? t("server.web-server.usualsteps", { ...s, value: s.default }) : t("server.web-server.usualnumber", { ...s, value: s.default });
  return { ...made, kind: "number", min: s.least, max: s.most, hint: [usual, texts.hint].filter(Boolean).join(" ") };
}

const everything = area(async () => {
  const [now, texts] = await Promise.all([whm("panelkeel_web_server"), whm("panelkeel_web_server_texts")]).then((all) => all.map((a) => a.data));
  const save = (name, said) => async (values) => {
    // An empty value means something here: the usual one, or no text.
    await whm(name, values, { empty: true });
    say(said);
    await everything.reload();
  };
  const settings = (list) =>
    form({
      fields: list.map(([name, about]) => field(now.settings.find((s) => s.name === name), about)),
      submit: t("server.web-server.save"),
      run: save("panelkeel_set_web_server", t("server.web-server.saved")),
    });
  const own = (place, title) =>
    form({
      fields: [{ name: "text", label: title, kind: "textarea", rows: 5, value: texts[place] }],
      submit: t("server.web-server.save"),
      run: ({ text }) => save("panelkeel_set_web_server_text", t("server.web-server.ownsaved"))({ place, text }),
    });
  return [
    section(t("server.web-server.protection"), { about: t("server.web-server.protectionabout") }, settings(PROTECTION)),
    section(t("server.web-server.speed"), { about: t("server.web-server.speedabout") }, settings(SPEED)),
    section(
      t("server.web-server.index"),
      { about: t("server.web-server.indexabout") },
      form({
        fields: [{ name: "names", label: t("server.web-server.indexnames"), kind: "textarea", rows: 5, required: true, value: now.index.join("\n"), hint: t("server.web-server.indexhint") }],
        submit: t("server.web-server.save"),
        run: ({ names }) => {
          const list = names.split("\n").map((n) => n.trim()).filter(Boolean);
          return save("panelkeel_set_index_names", t("server.web-server.indexsaved"))(Object.fromEntries(list.map((n, at) => [`name-${at + 1}`, n])));
        },
      }),
    ),
    section(
      t("server.web-server.rotation"),
      { about: t("server.web-server.rotationabout") },
      form({
        fields: [
          {
            name: "every",
            label: t("server.web-server.every"),
            kind: "select",
            options: [["day", t("server.web-server.day")], ["week", t("server.web-server.week")], ["month", t("server.web-server.month")]],
            value: now.rotation.every,
          },
          { name: "keep", label: t("server.web-server.keep"), kind: "number", min: 1, max: 520, required: true, value: String(now.rotation.keep) },
          { name: "megabytes", label: t("server.web-server.megabytes"), kind: "number", min: 0, max: 100000, value: String(now.rotation.megabytes), hint: t("server.web-server.megabyteshint") },
        ],
        submit: t("server.web-server.save"),
        run: save("panelkeel_set_log_rotation", t("server.web-server.rotationsaved")),
      }),
    ),
    section(
      t("server.web-server.own"),
      { about: t("server.web-server.ownabout") },
      own("pre_main", t("server.web-server.premain")),
      own("pre_virtualhost", t("server.web-server.previrtualhost")),
      own("post_virtualhost", t("server.web-server.postvirtualhost")),
    ),
  ];
});

show(everything);
