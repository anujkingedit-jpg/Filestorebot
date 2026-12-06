(() => {
 const tg=window.Telegram?.WebApp;
 if(tg){tg.ready();tg.expand();}
 if(document.body.dataset.auth==='no' && tg?.initData && !location.pathname.startsWith('/library/') && !location.pathname.startsWith('/watch/')){
 fetch('/api/auth',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({initData:tg.initData})}).then(r=>{if(r.ok)location.reload();else{const s=document.querySelector('#auth-status');if(s)s.textContent='Please reopen from the main bot.';}}).catch(()=>{});
 }
 document.querySelectorAll('.copy').forEach(b=>b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(b.dataset.copy);b.textContent='Copied';}catch{window.prompt('Copy link:',b.dataset.copy);}}));
})();
