const {chromium}=require('playwright'),assert=require('node:assert/strict'),path=require('node:path'),{pathToFileURL}=require('node:url');
(async()=>{const browser=await chromium.launch({channel:'chrome',headless:true});
try{const p=await browser.newPage({offline:true,viewport:{width:1140,height:910}});p.setDefaultTimeout(2500);await p.goto(pathToFileURL(path.resolve('Receipt_Lab.html')).href);
await p.getByText('Receipt signature verified').waitFor();
await p.screenshot({path:'viewer.png',fullPage:true});
for(let i=0;i<12;i++){
 await p.locator('#cases button').nth(i).click();await p.getByText('Receipt signature verified').waitFor();
 await p.click('#flip');await p.getByText('Signature check failed').waitFor();
}
await p.setViewportSize({width:390,height:844});assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
console.log('PASS | 12 original and 12 edited receipt outcomes in an offline browser.');
}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1;});
