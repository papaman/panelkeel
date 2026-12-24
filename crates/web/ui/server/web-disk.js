// The encryption of the web disk. Everything else about it belongs to the accounts.
import { t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { area, say, section, show } from "../kit/screen.js";

const everything = area(async () => {
  const all = (await whm("panelkeel_settings")).data.settings;
  const [protocol, ciphers] = ["webdisk_tls_protocol", "webdisk_tls_ciphers"].map((key) => all.find((s) => s.key === key));
  return section(
    t("server.web-disk.encryption"),
    { about: t("server.web-disk.explain") },
    form({
      fields: [
        { name: "protocol", label: t("server.web-disk.protocol"), kind: "select", value: protocol.value, options: [["TLSv1.2", t("server.web-disk.both")], ["TLSv1.3", t("server.web-disk.newest")]], hint: t("server.web-disk.protocolhint") },
        { name: "ciphers", label: t("server.web-disk.ciphers"), kind: "textarea", required: true, value: ciphers.value.replaceAll(":", "\n"), hint: t("server.web-disk.ciphershint") },
      ],
      submit: t("server.web-disk.save"),
      run: async (v) => {
        const list = v.ciphers.split(/[\s:]+/).filter(Boolean).join(":");
        await whm("set_tweaksetting", { key: ciphers.key, value: list });
        await whm("set_tweaksetting", { key: protocol.key, value: v.protocol });
        say(t("server.web-disk.saved"));
        await everything.reload();
      },
    }),
  );
});

show(everything);
