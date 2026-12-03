// Accessible show/hide controls for password fields. Passwords remain masked by default.
document.querySelectorAll("[data-password-toggle]").forEach((button) => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.passwordToggle);
    if (!input) return;
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.textContent = show ? "Hide" : "Show";
    button.setAttribute("aria-label", `${show ? "Hide" : "Show"} ${input.id === "confirm_password" ? "confirm password" : "password"}`);
    button.setAttribute("aria-pressed", String(show));
  });
});
