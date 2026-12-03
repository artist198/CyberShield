requireAuth();
function layout(c){
    document.getElementById("app").innerHTML=`<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">◈</span> CYBERSHIELD</div><nav class="nav"><a class="active" href="dashboard.html">Dashboard</a><a href="web-pentest.html">Phishing Link Checker</a><a href="spam-fraud.html">Spam & Fraud</a><a href="scam-alert.html">Scam Alerts</a><a href="malicious-file.html">Malicious Files</a><a href="profile.html">Profile</a><a href="settings.html">Settings</a><a id="adminNav" href="admin.html" style="display:none">Admin Activity</a><a href="#" id="logout">Logout</a></nav></aside><main class="content"><div class="topbar"><div><h1>Security Dashboard</h1><span class="muted">Interactive threat-analysis console</span></div><span class="badge safe">● ONLINE</span></div>${c}</main></div>`;
    document.getElementById("logout").onclick=e=>{
        e.preventDefault();
        removeToken();
        localStorage.removeItem("cs_user");
        location.href="login.html"
    }
}
layout(`<div class="grid"><button class="card2 stat-card" data-go="web-pentest.html"><div class="label">Link Checks</div><div class="metric" id="linkMetric">24</div><div class="muted">Open link checker →</div></button><button class="card2 stat-card" data-go="scam-alert.html"><div class="label">Scam Alerts</div><div class="metric" id="alertMetric">07</div><div class="muted">Review email alerts →</div></button><button class="card2 stat-card" data-go="malicious-file.html"><div class="label">Malware Scans</div><div class="metric">28</div><div class="muted">Open file scanner →</div></button><button class="card2 stat-card" data-go="spam-fraud.html"><div class="label">Fraud Checks</div><div class="metric">46</div><div class="muted">Analyze content →</div></button></div><div class="two"><section class="card2"><div class="result-head"><h3>Threat Activity</h3><button class="small-btn" id="refresh">Refresh</button></div><table class="table"><tbody id="events"><tr><td colspan="4" class="muted">Loading latest activity...</td></tr></tbody></table></section><section class="card2"><h3>Security Status</h3><p><span class="badge safe">LOW RISK</span></p><p class="muted">Demo environment is operational.</p><ul class="muted"><li>Authentication: Email + Password</li><li>Demo analysis modules: Enabled</li><li>Live scanning: Disabled</li><li>File execution: Disabled</li></ul><button class="small-btn" id="health">Check backend</button><span id="healthMsg" class="muted" style="margin-left:8px"></span></section></div><section class="card2" style="margin-top:15px"><h3>Quick Actions</h3><div class="actions"><a class="btn" href="web-pentest.html">Check a URL</a><a class="btn" href="scam-alert.html">Check an Email</a><a class="small-btn" href="malicious-file.html">Scan a File</a><a class="small-btn" href="spam-fraud.html">Analyze Text</a></div></section>`);
document.querySelectorAll('.stat-card').forEach(b=>b.addEventListener('click',()=>location.href=b.dataset.go));
async function loadDashboardEvents(){const e=document.getElementById('events');try{const d=await apiRequest('/recent-activity?type=all&limit=8');e.innerHTML=d.events.length?d.events.map(x=>`<tr><td>${new Date(x.timestamp).toLocaleTimeString()}</td><td>${escapeHtml(x.title)}</td><td><span class="badge ${x.severity==='HIGH'?'danger':x.severity==='MEDIUM'?'warn':'safe'}">${escapeHtml(x.severity)}</span></td><td>${escapeHtml(x.status)}</td></tr>`).join(''):'<tr><td colspan="4" class="muted">No recent activity yet. Run a security check to see events here.</td></tr>';}catch(err){e.innerHTML=`<tr><td colspan="4">${escapeHtml(err.message)}</td></tr>`}}
document.getElementById('refresh').onclick=()=>{loadDashboardEvents();toast('Dashboard refreshed','success')};
loadDashboardEvents();
document.getElementById('health').onclick=async()=>{
    const m=document.getElementById('healthMsg');
    m.textContent='Checking…';
    try{
        const d=await apiRequest('/health');
        m.textContent=d.status==='ok'?'Backend online':'Backend unavailable';
        toast('Backend health checked','success')
    }
    catch(e){
        m.textContent='Backend unavailable';
        toast('Could not reach backend','error')
    }
}
;
(async()=>{try{
    const result=await apiRequest('/auth/me');
    localStorage.setItem('cs_user',JSON.stringify(result.user));
    if(result.user.role==='ADMIN') document.getElementById('adminNav').style.display='block';
}catch(e){removeToken();localStorage.removeItem('cs_user');location.replace('login.html')}})();
enhanceShell();
