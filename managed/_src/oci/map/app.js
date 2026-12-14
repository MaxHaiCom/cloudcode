'use strict';
(() => {
  const checking = false; // Replaced only in the isolated test bundle.
  const canvas = document.querySelector('#surface'), ctx = canvas.getContext('2d');
  const keyboard = document.querySelector('#keyboard'), info = document.querySelector('#info');
  const notice = document.querySelector('output');
  let finished = false, waiting = 0, flashTimer, down = false, stage = 0;
  const token = location.hash.slice(1);
  history.replaceState(null, '', location.pathname);
  function stop() {
    finished = true;
    pendingCopy = null;
    keyboard.value = '';
    keyboard.disabled = true;
    ctx.clearRect(0,0,1440,900);
    canvas.hidden = true;
    info.hidden = false;
    info.querySelector('h1').textContent = '主节点连接已结束';
    info.querySelector('p').textContent = '请关闭这个窗口。要重新连接，请在终端运行 ocic-primary browser map。';
    notice.textContent = '';
  }
  let pendingCopy = null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(token) || location.hostname !== '127.0.0.1') return stop();
  const ws = new WebSocket('ws://' + location.host + '/ws?token=' + token);
  ws.binaryType = 'arraybuffer';
  const send = (...args) => {
    if (!finished && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(args));
  };
  function flash(message) {
    clearTimeout(flashTimer);
    notice.textContent = message;
    flashTimer = setTimeout(() => {notice.textContent='';},1950);
  }
  function paste(text) {
    if (!text) return;
    if (new TextEncoder().encode(text).length > 65536 || text.includes('\0')) {
      return flash('只能传送 64 KiB 以内的纯文本');
    }
    send('paste',text);
  }
  function copy() {
    if (waiting) return;
    const id = ++sequence;
    pendingCopy = id;
    waiting = id;
    send('copy',id);
    setTimeout(() => {
      if (waiting === id) {waiting=0;pendingCopy=null;flash('复制超时，请重新选择文本');}
    },3000);
  }
  let sequence = 0;
  const enable = () => !checking && !finished && !canvas.hidden && document.hasFocus();
  async function receive(payload) {
    if (finished) return;
    const view = new DataView(payload), type = view.getUint8(0);
    if (type === 69) {
      pendingCopy=null; waiting=0;
      if (checking && stage===1) {stage=2; paste('Cloud 中文 518');return;}
      return flash('没有取得新文本，请先选中再复制');
    }
    if (type === 67) {
      const id=view.getUint32(1);
      if (!waiting || pendingCopy!==id || waiting!==id) return;
      pendingCopy=null; waiting=0;
      const value=new TextDecoder('utf-8',{fatal:true}).decode(payload.slice(5));
      if (checking) {
        if (stage===3 && value==='Cloud 中文 518') send('proof');
        return;
      }
      if (!enable() || document.hidden || !value) return;
      try {await navigator.clipboard.writeText(value);flash('已复制到 Mac');}
      catch {flash('Chrome 未允许写入剪贴板，请保持当前窗口在前台');}
      return;
    }
    if (type!==70) throw new Error('Frame');
    const y=view.getUint16(1), height=view.getUint16(3);
    const img=await createImageBitmap(new Blob([payload.slice(5)],{type:'image/webp'}));
    try {
      if (img.width!==1440 || img.height!==height || y+height>900) throw new Error('Size');
      if (finished) return;
      ctx.drawImage(img,0,y);
    } finally {img.close();}
    if (canvas.hidden) {
      canvas.hidden=false;
      info.hidden=true;
      keyboard.focus({preventScroll:true});
    }
    send('ack');
    if (checking) {
      const [r,g]=ctx.getImageData(720,500,1,1).data;
      if (stage===0 && r>135 && g<100) {stage=1; copy();}
      else if (stage===2 && g>120 && r<85) {
        stage=3;
        send('key',38,2);
        setTimeout(copy,150);
      }
    }
  }
  let queue=Promise.resolve();
  ws.onmessage=e=>{queue=queue.then(()=>receive(e.data)).catch(()=>{stop();ws.close();});};
  ws.onclose=stop;
  ws.onerror=stop;
  addEventListener('pagehide',()=>{stop();ws.close();});
  if (checking) return;
  let lastX=0,lastY=0,moving=0;
  function pointer(e,action) {
    const rect=canvas.getBoundingClientRect();
    lastX=Math.max(0,Math.min(1439,Math.floor((e.clientX-rect.left)*1440/rect.width)));
    lastY=Math.max(0,Math.min(899,Math.floor((e.clientY-rect.top)*900/rect.height)));
    if (!action) {
      if (!moving) moving=requestAnimationFrame(()=>{moving=0;send('pointer',lastX,lastY,0);});
    } else send('pointer',lastX,lastY,action);
  }
  canvas.onpointerdown=e=>{
    if (e.button!==0) return;
    e.preventDefault(); keyboard.focus({preventScroll:true});
    down=true; canvas.setPointerCapture(e.pointerId);
    pointer(e,1);
  };
  canvas.onpointermove=e=>pointer(e,0);
  canvas.onpointerup=e=>{if (down){pointer(e,-1);down=false;}};
  function release(){
    if (down) send('pointer',lastX,lastY,-1);
    down=false;pendingCopy=null;waiting=0;keyboard.value='';
  }
  canvas.onpointercancel=release;
  addEventListener('blur',release);
  document.addEventListener('visibilitychange',()=>{if(document.hidden) release();});
  canvas.onwheel=e=>{e.preventDefault();if(e.deltaY)pointer(e,e.deltaY>0?5:4);};
  canvas.oncontextmenu=e=>e.preventDefault();
  document.addEventListener('paste',e=>{
    e.preventDefault();
    if (e.isTrusted && enable()) paste(e.clipboardData.getData('text/plain'));
  });
  const keys={Escape:9,Minus:20,Equal:21,Backspace:22,Tab:23,BracketLeft:34,BracketRight:35,
    Enter:36,Semicolon:47,Quote:48,Backquote:49,Backslash:51,Comma:59,Period:60,Slash:61,
    Space:65,Home:110,ArrowUp:111,PageUp:112,ArrowLeft:113,ArrowRight:114,End:115,
    ArrowDown:116,PageDown:117,Delete:119};
  for (const [s,n] of [['QWERTYUIOP',24],['ASDFGHJKL',38],['ZXCVBNM',52]]) {
    [...s].forEach((c,i)=>{keys['Key'+c]=n+i;});
  }
  [...'1234567890'].forEach((c,i)=>{keys['Digit'+c]=10+i;});
  // Xvfb uses a US layout. Map the produced character for ordinary typing
  // so that Caps Lock, Shift and a different physical layout don't invert it.
  function printable(value) {
    if (/^[a-zA-Z]$/.test(value)) return [keys['Key'+value.toUpperCase()], Number(value===value.toUpperCase())];
    const codes=[10,11,12,13,14,15,16,17,18,19,20,21,34,35,51,47,48,49,59,60,61,65];
    const rows=["1234567890-=[]\\;'\x60,./ ",'!@#$%^&*()_+{}|:"~<>?'];
    for (let mask=0;mask<rows.length;mask++) {
      const index=rows[mask].indexOf(value);
      if (index>=0) return [codes[index],mask];
    }
  }
  document.addEventListener('keydown',e=>{
    if (!e.isTrusted || !enable() || e.isComposing || e.keyCode===229) return;
    const cmd=e.metaKey||e.ctrlKey;
    if (cmd && e.code==='KeyV') return;
    if (cmd && e.code==='KeyC') {e.preventDefault();if(!e.repeat)copy();return;}
    if (cmd && ['KeyW','KeyQ','KeyM','KeyH'].includes(e.code)) return;
    if (cmd && e.code==='KeyX') {e.preventDefault();return flash('请使用 ⌘C 复制选中的文字');}
    if (!cmd && e.key==='Dead') return;
    if (!cmd && [...e.key].length===1) {
      e.preventDefault();
      const combo=printable(e.key);
      if (combo) send('key',...combo);
      else paste(e.key);
      return;
    }
    const key=keys[e.code];
    if (!key) return;
    e.preventDefault();
    send('key',key,(e.shiftKey?1:0)|(cmd?2:0)|(e.altKey?4:0));
  });
  keyboard.oncompositionend=e=>{if (e.isTrusted && enable()) paste(e.data); keyboard.value='';};
  keyboard.oninput=e=>{if(!e.isComposing) keyboard.value='';};
})();
