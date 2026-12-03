// Shared theme preference applies to every page and survives reloads.
function applyTheme(){
    const theme = localStorage.getItem("cs_theme") || "dark";
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme === "light" ? "light" : "dark";
}
applyTheme();
// Use the current origin so the app works when served by Flask or a same-origin proxy.
const API_BASE_URL="/api";
function getToken(){
    return localStorage.getItem("cs_token")
}
function setToken(t){
    localStorage.setItem("cs_token",t)
}
function removeToken(){
    localStorage.removeItem("cs_token")
}
async function apiRequest(path,opt={
}
){
    let h={
        "Content-Type":"application/json",...(opt.headers||{
        }
        )
    }
    ;
    let t=getToken();
    if(t)h.Authorization="Bearer "+t;
    let r;
    try{
        r=await fetch(API_BASE_URL+path,{...opt,headers:h});
    }catch(error){
        throw Error("Could not reach the CyberShield API. Start the Python server and open the site at http://127.0.0.1:5000.");
    }
    let d=await r.json().catch(()=>({
    }
    ));
    if(!r.ok)throw Error(d.message||"Request failed");
    return d
}
function requireAuth(){
    if(!getToken())location.href="login.html"
}
function escapeHtml(v){
    return String(v??"").replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;","\"":"&quot;"
}
[c]))
}
function toast(message,type="info"){
    let box=document.getElementById("toastBox");
    if(!box){
        box=document.createElement("div");
        box.id="toastBox";
        box.className="toast-box";
        document.body.appendChild(box)
    }
    const el=document.createElement("div");
    el.className=`toast ${type}`;
    el.textContent=message;
    box.appendChild(el);
    setTimeout(()=>{
        el.classList.add("out");setTimeout(()=>el.remove(),250)
    }
    ,2800);
}
function setButtonLoading(btn,loading,text="Working..."){
    if(!btn)return;
    if(loading){
        btn.dataset.originalText=btn.textContent;
        btn.disabled=true;
        btn.classList.add("loading");
        btn.textContent=text
    }
    else{
        btn.disabled=false;
        btn.classList.remove("loading");
        btn.textContent=btn.dataset.originalText||btn.textContent
    }
}
function enhanceShell(){
    const shell=document.querySelector(".shell");
    if(!shell)return;
    const sidebar=shell.querySelector(".sidebar");
    const content=shell.querySelector(".content");
    if(sidebar && !document.getElementById("menuToggle")){
        const b=document.createElement("button");
        b.id="menuToggle";
        b.className="menu-toggle";
        b.type="button";
        b.setAttribute("aria-label","Open navigation");
        b.innerHTML="☰";
        document.body.appendChild(b);
        b.addEventListener("click",()=>{
            sidebar.classList.toggle("open");b.setAttribute("aria-expanded",sidebar.classList.contains("open"))
        }
        );
        sidebar.querySelectorAll("a").forEach(a=>a.addEventListener("click",()=>sidebar.classList.remove("open")));
        document.addEventListener("keydown",e=>{
            if(e.key==="Escape" && sidebar.classList.contains("open")){
                sidebar.classList.remove("open");b.setAttribute("aria-expanded","false");b.focus()
            }
        });
    }
    sidebar?.querySelectorAll(".nav a").forEach(a=>{
        if(new URL(a.href,location.href).pathname===location.pathname){
            a.classList.add("active");a.setAttribute("aria-current","page")
        }else{a.classList.remove("active");a.removeAttribute("aria-current")}
    });
    document.querySelectorAll(".card2").forEach((c,i)=>{
        c.style.setProperty("--delay",`${Math.min(i,8)*45}ms`);c.classList.add("reveal")
    }
    );
}
