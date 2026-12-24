// The frame: the menu button on small screens.
const menuButton = document.getElementById("menu-button");
const menu = document.getElementById("menu");

const open = (on) => {
  menuButton.setAttribute("aria-expanded", on);
  menu.classList.toggle("open", on);
};
menuButton.addEventListener("click", () => open(menuButton.getAttribute("aria-expanded") !== "true"));
menu.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || !menu.classList.contains("open")) return;
  open(false);
  menuButton.focus();
});
