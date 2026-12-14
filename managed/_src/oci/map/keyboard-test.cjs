// Run with NODE_PATH pointing to the installed lintapple/node_modules if necessary.
const {chromium}=require('playwright')
const http=require('node:http')
const path=require('node:path')
const fs=require('node:fs'), assert=require('node:assert/strict')
;(async()=>{
 const server=http.createServer((req,res)=>{
    const asset=req.url==='/app.js'?'app.js':'app.html'
    res.setHeader('Content-Type',asset==='app.js'?'application/javascript':'text/html; charset=utf-8')
    res.end(fs.readFileSync(path.join(__dirname,asset)))
 })
 await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve))
 server.unref()
 const browser=await chromium.launch({headless:true})
 try{
  const page=await browser.newPage({viewport:{width:1440,height:900}})
  // Standalone keyboard fixture. The native OS clipboard is never read.
  await page.addInitScript(()=>{
   window.events=[]
   Object.defineProperty(navigator,'clipboard',{value:{writeText:async x=>{window.last=x}}})
   window.WebSocket=class {
    static OPEN=1
    constructor(){
      window.sock=this;this.readyState=1
      const c=document.createElement('canvas');c.width=1440;c.height=900
      c.toBlob(async img=>{const b=new Uint8Array(5+img.size);b.set([70,0,0,3,132]);b.set(new Uint8Array(await img.arrayBuffer()),5);this.onmessage({data:b.buffer})},'image/webp')
    }
    close(){}
    send(msg){window.events.push(JSON.parse(msg))}
   }
  })
  const url='http://127.0.0.1:'+server.address().port+'/app.html'
  await page.goto(url+'#'+'a'.repeat(43)); await page.waitForSelector('canvas:visible')
  await page.keyboard.press('Shift+KeyA');await page.keyboard.press('a');await page.keyboard.press('Shift+Digit1');
  const cdp=await page.context().newCDPSession(page)
  for(const [key,code] of [['A','KeyA'],['a','KeyQ'],['@','Digit2']]) {
   await cdp.send('Input.dispatchKeyEvent',{type:'keyDown',key,code,text:key})
   await cdp.send('Input.dispatchKeyEvent',{type:'keyUp',key,code})
  }
  const keys=await page.evaluate(()=>window.events.filter(x=>x[0]==='key').map(x=>x.slice(1)))
  assert.deepEqual(keys,[[38,1],[38,0],[10,1],[38,1],[38,0],[11,1]])
  await page.keyboard.press('Meta+c')
  const req=await page.evaluate(()=>window.events.at(-1))
  assert.deepEqual(req,['copy',1])
  const reply=seq=>page.evaluate(i=>window.sock.onmessage({data:new Uint8Array([67,0,0,0,i,107]).buffer}),seq)
  await reply(2); assert.equal(await page.evaluate(()=>window.last),undefined)
  await reply(1); assert.equal(await page.evaluate(()=>window.last),'k')
  await page.keyboard.press('Meta+c')
  await page.evaluate(()=>{window.dispatchEvent(new Event('blur'));window.last='keep'})
  await reply(2);assert.equal(await page.evaluate(()=>window.last),'keep')
  await page.goto(url);await page.waitForSelector('canvas[hidden]',{state:'attached'})
  assert.match(await page.locator('h1').innerText(),/连接已结束/)
  console.log('Receiver keyboard, shifted characters, layout changes, stale and focus-loss replies OK')
 }finally{await browser.close();server.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
