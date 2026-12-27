(()=>{
  const el = id => document.getElementById(id);
  const message = text => { const node=el('hs-lic-msg'); if(node) node.textContent=text; };
  async function api(method, body) {
    const response=await fetch('/api/licenses',{
      method, credentials:'same-origin', cache:'no-store',
      headers:body?{'Content-Type':'application/json'}:{},
      body:body?JSON.stringify(body):undefined
    });
    const raw=await response.text();
    let data={};
    try {data=JSON.parse(raw);}catch{}
    if(!response.ok) throw new Error(data.error || `License service unavailable (HTTP ${response.status}).`);
    return data;
  }
  // A key copied from Discord can bring invisible characters, || or ` with it. They took the place of the
  // last characters of the key (the field stops at 35), so a good key was refused. Only the key is kept.
  function cleanKey(text) {
    const plain=String(text||'').normalize('NFKC').toUpperCase().replace(/[^A-Z0-9-]/g,'');
    const found=/HS-?([A-F0-9]{32})(?![A-F0-9])/.exec(plain);
    return found?'HS-'+found[1]:plain;
  }
  let connected=false, waiting=null;
  function wire() {
    if(connected || !el('hs-license-form')) return;
    connected=true;
    const field=el('hs-code');
    field.removeAttribute('maxlength');
    field.style.fontSize='13px';   // the whole key is visible
    field.addEventListener('paste',event=>{
      const text=event.clipboardData && event.clipboardData.getData('text');
      if(!text) return;
      const key=cleanKey(text);
      if(!/^HS-[A-F0-9]{32}$/.test(key)) return;
      event.preventDefault();
      field.value=key;
      message('');
    });
    el('hs-license-form').addEventListener('submit',async event=>{
      event.preventDefault();
      const code=cleanKey(field.value);
      if(!/^HS-[A-F0-9]{32}$/.test(code)){
        const part=/^HS-([A-F0-9]*)$/.exec(code);
        message(part
          ? `This key has ${part[1].length} characters after HS-, it needs 32. Copy the whole key again.`
          : 'Invalid license key format. Use HS- followed by 32 characters (0-9 and A-F).');
        return;
      }
      field.value=code;
      const button=el('hs-claim');
      button.disabled=true;
      button.textContent='Activating…';
      message('');
      try {
        await api('POST',{action:'claim',code});
        message('License activated! Opening dashboard…');
        location.replace('/dashboard');
        // Cache-free reload makes the new server-side permissions visible.
        location.reload();
      } catch(error) {
        message(error.message);
        button.disabled=false;
        button.textContent='Activate License';
      }
    });
    el('hs-retry').addEventListener('click',()=>window.hsLicensePanel());
  }
  window.hsLicensePanel=async function(quiet) {
    // Never hide the input/button just because the license API is down.
    wire();
    const retry=el('hs-retry');
    if(retry) retry.hidden=true;
    if(!quiet) message('');
    try {
      const data=await api('GET');
      if(!data.license && data.ended && !quiet) message(data.ended==='member'
        ? 'Your enterprise has ended: the license of its owner is not active any more. To continue, enter your own license key.'
        : 'Your enterprise license has ended. To continue, enter a new license key.');
      // Added to an enterprise while this page is open: it opens by itself.
      clearTimeout(waiting);
      if(!data.license) waiting=setTimeout(function again() {
        if(document.hidden || el('hs-code')?.value) waiting=setTimeout(again,15000);
        else window.hsLicensePanel(true);
      },15000);
      if(data.license) {
        message('Active license found. Checking dashboard access…');
        // /api/me is authoritative; do not grant access in browser.
        const response=await fetch('/api/me',{credentials:'same-origin',cache:'no-store'});
        if(response.ok) {
          const me=await response.json();
          if(me.access?.herocheck || me.access?.admin) location.reload();
          else message('License found but access has not refreshed. Please retry in a moment.');
        }
      }
    } catch(error) {
      message('License service unavailable: '+error.message+' You can still enter a key; activation requires the server.');
      if(retry) retry.hidden=false;
    }
  };
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',wire);
  else wire();
})();
