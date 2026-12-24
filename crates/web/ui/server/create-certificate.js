import { el, note, t } from "../kit/dom.js";
import { whm } from "../kit/api.js";
import { form } from "../kit/form.js";
import { section, show } from "../kit/screen.js";
import { pemTexts, subject, subjectFields } from "../shared/certificates.js";

const result = el("div", { tabindex: "-1" });

show(
  section(
    t("server.create-certificate.for"),
    { about: t("server.create-certificate.forabout") },
    form({
      fields: [
        ...subjectFields(),
        { name: "keysize", label: t("server.create-certificate.size"), kind: "select", options: [["", t("server.create-certificate.usual")], ["2048", "RSA, 2048 bit"], ["4096", "RSA, 4096 bit"]], value: "" },
        { name: "pass", label: t("server.create-certificate.passphrase"), kind: "newpassword", hint: t("server.create-certificate.passphrasehint") },
        { name: "certificate", label: t("server.create-certificate.certificate"), kind: "checkbox", value: true, hint: t("server.create-certificate.certificatehint") },
      ],
      submit: t("server.create-certificate.make"),
      run: async ({ certificate, ...v }) => {
        const { data } = await whm("generatessl", { ...subject(v), skip_certificate: certificate ? 0 : 1 });
        result.replaceChildren(
          section(
            t("server.create-certificate.made"),
            {},
            note("info", el("p", {}, t("server.create-certificate.stored"))),
            pemTexts([
              [t("server.create-certificate.request"), data.csr, t("server.create-certificate.requesttext")],
              certificate && [t("certificates.install.certificate"), data.cert, t("server.create-certificate.certificatetext")],
              [t("certificates.install.key"), data.key, t("server.create-certificate.keytext")],
            ].filter(Boolean)),
          ),
        );
        result.focus();
        result.scrollIntoView({ block: "start" });
      },
    }),
  ),
  result,
);
