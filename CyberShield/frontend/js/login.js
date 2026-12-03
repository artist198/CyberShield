document.getElementById("loginForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = document.getElementById("message");
    const loginId = document.getElementById("email").value.trim();
    if (!/^[A-Za-z][A-Za-z0-9]*@[A-Za-z]+(?:\.[A-Za-z]+)?$/.test(loginId)) { msg.textContent = "Enter an email with a letter at the start, such as exampleemail@gmail.com or abhijjjith@gmail. Numeric-only addresses are not allowed."; return; }
    msg.textContent = "Signing in...";
    try {
        const data = await apiRequest("/auth/login", {
            method: "POST",
            body: JSON.stringify({
                email: loginId,
                password: document.getElementById("password").value
            }
            )
        }
        );
        if (data.access_token) {
            setToken(data.access_token);
            localStorage.setItem("cs_user", JSON.stringify(data.user||{
            }
            ));
            location.href = "dashboard.html";
        }
    }
    catch (err) {
        msg.textContent = err.message;
    }
}
);
