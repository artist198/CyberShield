requireAuth();
function formatTimestampIST(value){
    if(!value) return 'No activity';
    const date = new Date(value);
    if(Number.isNaN(date.getTime())) return value;
    return new Intl.DateTimeFormat('en-IN', {
        timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true,
        timeZoneName: 'short'
    }).format(date).replace('GMT+5:30', 'IST');
}
function adminLayout(content){
    document.getElementById('app').innerHTML=`<div class="shell"><aside class="sidebar"><div class="brand"><span class="brand-mark" aria-hidden="true">◈</span> CYBERSHIELD</div><nav class="nav"><a href="dashboard.html">Dashboard</a><a href="web-pentest.html">Phishing Link Checker</a><a href="spam-fraud.html">Spam & Fraud</a><a href="scam-alert.html">Scam Alerts</a><a href="malicious-file.html">Malicious Files</a><a href="profile.html">Profile</a><a href="settings.html">Settings</a><a class="active" href="admin.html">Admin Activity</a><a href="#" id="logout">Logout</a></nav></aside><main class="content"><div class="topbar"><div><h1>Admin Activity</h1><span class="muted">Monitor registered users and analyst activity</span></div><span class="badge safe">● ADMIN</span></div>${content}</main></div>`;
    document.getElementById('logout').onclick=e=>{
        e.preventDefault();
        removeToken();
        localStorage.removeItem("cs_user");
        location.href='login.html'
    }
    ;
    enhanceShell()
}
(async()=>{try{const me=await apiRequest('/auth/me');if(me.user.role!=='ADMIN'){location.replace('dashboard.html');return;}localStorage.setItem('cs_user',JSON.stringify(me.user));}catch(e){removeToken();localStorage.removeItem('cs_user');location.replace('login.html');return;}
adminLayout(`<section class="card2"><div class="result-head"><h3>User Accounts</h3><div class="actions"><button class="small-btn" id="downloadLogs">⬇ Download Log PDF</button><button class="small-btn" id="refreshAdmin">Refresh</button></div></div><div style="overflow:auto"><table class="table"><thead><tr><th>User</th><th>Email</th><th>Access Role</th><th>Status</th><th>Joined</th><th>Last Login</th><th>Actions</th></tr></thead><tbody id="users"><tr><td colspan="4">Loading...</td></tr></tbody></table></div></section><section class="card2" style="margin-top:15px"><h3>Activity Log</h3><div style="overflow:auto"><table class="table"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Details</th></tr></thead><tbody id="activity"><tr><td colspan="4">Loading...</td></tr></tbody></table></div></section>`);
async function loadAdmin(){
    try{
        const d=await apiRequest('/admin/overview');
        document.getElementById('users').innerHTML=d.users.map(u=>`<tr><td>${escapeHtml(u.full_name)}</td><td>${escapeHtml(u.email)}</td><td><select class="role-select" data-email="${escapeHtml(u.email)}"><option value="ANALYST" ${u.role==='ANALYST'?'selected':''}>Normal User</option><option value="ADMIN" ${u.role==='ADMIN'?'selected':''}>Admin</option></select></td><td><span class="badge ${u.is_active?'safe':'danger'}">${u.is_active?'ACTIVE':'INACTIVE'}</span></td><td>${escapeHtml(formatTimestampIST(u.created_at))}</td><td>${escapeHtml(formatTimestampIST(u.last_login))}</td><td><button class="small-btn status-btn" data-email="${escapeHtml(u.email)}" data-active="${u.is_active?'false':'true'}">${u.is_active?'Deactivate':'Activate'}</button></td></tr>`).join('');
        document.querySelectorAll('.role-select').forEach(el=>el.addEventListener('change',async()=>{try{await apiRequest('/admin/users/'+encodeURIComponent(el.dataset.email)+'/role',{method:'PATCH',body:JSON.stringify({role:el.value})});toast('User role updated','success');loadAdmin()}catch(e){toast(e.message,'error');loadAdmin()}}));
        document.querySelectorAll('.status-btn').forEach(el=>el.addEventListener('click',async()=>{try{await apiRequest('/admin/users/'+encodeURIComponent(el.dataset.email)+'/status',{method:'PATCH',body:JSON.stringify({active:el.dataset.active==='true'})});toast('Account status updated','success');loadAdmin()}catch(e){toast(e.message,'error')}}));
        document.getElementById('activity').innerHTML=d.activities.map(a=>`<tr><td>${escapeHtml(formatTimestampIST(a.timestamp))}</td><td>${escapeHtml(a.email)}</td><td>${escapeHtml(a.action)}</td><td>${escapeHtml(a.details||'')}</td></tr>`).join('')||'<tr><td colspan="4">No activity yet</td></tr>';
    }
    catch(e){
        document.getElementById('users').innerHTML=`<tr><td colspan="4">${escapeHtml(e.message)}</td></tr>`;
        toast(e.message,'error')
    }
}
document.getElementById('refreshAdmin').onclick=loadAdmin;
document.getElementById('downloadLogs').onclick=async()=>{
    const btn=document.getElementById('downloadLogs');setButtonLoading(btn,true,'Preparing PDF…');
    try{const response=await fetch(API_BASE_URL+'/admin/logs.pdf',{headers:{Authorization:'Bearer '+getToken()}});if(!response.ok){const d=await response.json().catch(()=>({}));throw Error(d.message||'Could not download activity log. Admin access is required.')}const blob=await response.blob();const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='CyberShield_Activity_Log.pdf';document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);toast('Activity log PDF downloaded','success')}
    catch(e){toast(e.message,'error')}
    finally{setButtonLoading(btn,false)}
};
loadAdmin();

})();
