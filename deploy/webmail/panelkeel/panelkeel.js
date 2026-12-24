// The sign-in form of the program would tell the server the browser's time zone. Without that form, this does.
window.rcmail && rcmail.addEventListener("init", () => {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (window.parent === window) {
    rcmail.addEventListener("plugin.panelkeel_zone", () => location.reload());
    rcmail.http_post("plugin.panelkeel_zone", { _zone: zone });
  }
});
