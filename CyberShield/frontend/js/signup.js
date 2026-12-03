document.getElementById("signupForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("message");
    const password = document.getElementById("password").value;
    const confirm = document.getElementById("confirm_password").value;
    const name = document.getElementById("full_name").value.trim();
    const email = document.getElementById("email").value.trim();
    const role = document.getElementById("role").value.trim();
    if (!/^(?=.*[A-Za-z])[A-Za-z0-9. ]{1,80}$/.test(name)) { msg.textContent = "Name must contain at least one letter and may contain only letters, numbers, spaces, and dots."; return; }
    if (!/^[A-Za-z][A-Za-z0-9]*@[A-Za-z]+(?:\.[A-Za-z]+)?$/.test(email)) { msg.textContent = "Enter an email with a letter at the start, such as exampleemail@gmail.com or abhijjjith@gmail. Numeric-only addresses are not allowed."; return; }
    if (!/^[A-Za-z0-9 ._-]{1,60}$/.test(role)) { msg.textContent = "Enter a valid role (letters, numbers, spaces, dots, underscores, or hyphens)."; return; }
    if (!/^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(password)) {
        msg.textContent = "Password must be at least 8 characters and include one uppercase letter, one lowercase letter, one number, and one symbol.";
        return;
    }
    if (password !== confirm) {
        msg.textContent = "Passwords do not match.";
        return;
    }
    msg.textContent = "Creating account...";
    try {
        const data = await apiRequest("/auth/signup", {
            method: "POST",
            body: JSON.stringify({
                full_name: name,
                email,
                password,
                display_role: role
            }
            )
        }
        );
        msg.textContent = data.message || "Account created successfully.";
        setTimeout(() => location.href = "login.html", 1200);
    }
    catch (err) {
        msg.textContent = err.message;
    }
}
);
