/** Offline conformance seed. No wallet, RPC provider, chain, transfer, or external identity. */
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {delegate,invoke,Receipt,UCAN,Delegation} from '@ucanto/core';
import * as ed from '@ucanto/principal/ed25519';
import {hashTypedData,verifyTypedData} from 'viem';
import {signTypedData,privateKeyToAddress} from 'viem/accounts';

// Public deterministic test material. Never fund these keys or use them outside a fixture.
const seed=name=>createHash('sha256').update('RECEIPT-LAB-LOCAL-ONLY-TEST-'+name).digest();
const [owner,agent,service,other]=await Promise.all(['owner','agent','service','other'].map(s=>ed.derive(seed(s))));
const testScalar='0x'+seed('typed-permission').toString('hex');
const testAddress=privateKeyToAddress(testScalar);
const day=86400, t0=1800000000, end=t0+7*day;
const action='lab/reserve',scope='urn:fixture:storage-batch-07',unit='test-milli-USDFC';
const permission={can:action,with:scope,nb:{to:service.did(),unit,cap:10000}};
const grant=await delegate({issuer:owner,audience:agent,capabilities:[permission],notBefore:t0,expiration:end,nonce:'fixture-1'});
const typed={
 domain:{name:'Receipt Lab (offline)',version:'0.1',chainId:31337},
 types:{StorageLimit:[
  {name:'delegationCID',type:'string'},{name:'agentDID',type:'string'},
  {name:'serviceDID',type:'string'},{name:'scope',type:'string'},
  {name:'action',type:'string'},{name:'unit',type:'string'},{name:'cumulativeLimit',type:'uint64'},
  {name:'start',type:'uint64'},{name:'expires',type:'uint64'}]},
 primaryType:'StorageLimit',
 message:{delegationCID:grant.cid.toString(),agentDID:agent.did(),serviceDID:service.did(),scope,action,unit,cumulativeLimit:10000n,start:BigInt(t0),expires:BigInt(end)}
};
const typedSignature=await signTypedData({...typed,privateKey:testScalar});
const verifyPolicy=(fields,signature)=>verifyTypedData({...fields,signature,address:testAddress});
assert(await verifyPolicy(typed,typedSignature));
assert(!await verifyPolicy({...typed,domain:{...typed.domain,chainId:31338}},typedSignature));
assert(!await verifyPolicy({...typed,message:{...typed.message,cumulativeLimit:10001n}},typedSignature));
assert(await UCAN.verifySignature(grant.data,owner));
assert(!await UCAN.verifySignature(grant.data,other));
const request=async(nonce,amount,over={})=>{
 const req=await invoke({issuer:agent,audience:service,capability:{can:action,with:scope,nb:{unit,amount}},proofs:[grant],notBefore:t0,expiration:end,nonce,...over}).delegate();
 const archived=await req.archive(); if(archived.error)throw archived.error;
 const restored=await Delegation.extract(archived.ok); if(restored.error) throw restored.error;
 assert.equal(String(restored.ok.cid),String(req.cid));
 return restored.ok;
};
const cache=new Map();let total=0;
async function decide(req,time,revoked) {
 const cid=String(req.cid);
 if(req.issuer.did()!==agent.did()||!await UCAN.verifySignature(req.data,agent))return 'wrong-signer';
 if(req.audience.did()!==service.did())return 'wrong-service';
 const [proof]=req.proofs;
 if(req.proofs.length!==1 || String(proof.cid)!==typed.message.delegationCID)return 'missing-proof';
 if(!await verifyPolicy(typed,typedSignature)||!await UCAN.verifySignature(proof.data,owner)||proof.issuer.did()!==owner.did()||proof.audience.did()!==req.issuer.did())return 'invalid-proof';
 if(revoked)return 'revoked';
 if(time<proof.notBefore||time<req.notBefore)return 'too-early';
 if(time>=proof.expiration||time>=req.expiration)return 'expired';
 const [limit]=proof.capabilities,[cap]=req.capabilities;
 if(req.capabilities.length!==1||cap.can!==limit.can||cap.with!==limit.with||cap.nb.unit!==limit.nb.unit||limit.nb.to!==service.did())return 'out-of-scope';
 if(!Number.isSafeInteger(cap.nb.amount)||cap.nb.amount<=0)return 'invalid-amount';
 if(cache.has(cid))return 'replayed';
 if(total+cap.nb.amount>limit.nb.cap)return 'limit';
 return 'approved';
}
const cases=[];
async function check(label,req,expected,{time=t0+1,revoked=false}={}){
 const before=total, key=String(req.cid), outcome=await decide(req,time,revoked);assert.equal(outcome,expected,label);
 if(outcome==='approved')total+=req.capabilities[0].nb.amount; else assert.equal(total,before);
 const receipt=outcome==='replayed'?cache.get(key):await Receipt.issue({issuer:service,ran:req,
  result:outcome==='approved'?{ok:{total,unit,simulated:true}}:{error:{reason:outcome,simulated:true}}});
 if(outcome==='approved')cache.set(key,receipt);
 assert((await receipt.verifySignature(service)).ok!==undefined);
 assert((await receipt.verifySignature(other)).error!==undefined);
 assert.equal(String(receipt.ran.link()),key);
 cases.push({label,time,revoked,requestCID:key,requestBlock:Buffer.from(req.root.bytes).toString('base64'),outcome,
   before,after:total,receiptCID:String(receipt.link()),receiptBlock:Buffer.from(receipt.root.bytes).toString('base64')});
}
const first=await request('first',6000);
await check('Before window',first,'too-early',{time:t0-1});
await check('First synthetic storage reservation',first,'approved',{time:t0});
await check('Same request after simulated lost reply',first,'replayed');
assert.equal(cases[1].receiptCID,cases[2].receiptCID);
await check('Cumulative excess',await request('excess',4001),'limit');
await check('Different storage scope',await request('elsewhere',1,{capability:{...permission,with:'urn:fixture:other',nb:{unit,amount:1}}}),'out-of-scope');
await check('Wrong agent',await request('other',20,{issuer:other}),'wrong-signer');
await check('Wrong audience',await request('wrong',1,{audience:other}),'wrong-service');
await check('No authority',await request('missing',1,{proofs:[]}),'missing-proof');
await check('Negative amount',await request('zero',-1),'invalid-amount');
await check('At cumulative limit',await request('second',4000),'approved');
await check('Expired at boundary',await request('expired',1),'expired',{time:end});
await check('Revoked before delivery',await request('queued',1),'revoked',{revoked:true});
assert.equal(total,10000);assert.equal(cache.size,2);
assert(cases.every(c=>c.after>=0&&c.after<=10000));
const save={purpose:'Synthetic, offline, zero payments. ucanto plus parallel EIP-712 policy, not varsig v1.',unit,
  codec:grant.data.version,owner:owner.did(),agent:agent.did(),receiver:service.did(),grantCID:String(grant.cid),grantBlock:Buffer.from(grant.root.bytes).toString('base64'),
  approval:{typed,testAddress,typedSignature,digest:hashTypedData(typed)},cases};
writeFileSync('vectors.json',JSON.stringify(save,(k,v)=>typeof v==='bigint'?String(v):v,2)+'\n');
console.log('PASS',cases.length,'cases,',cache.size,'applied, final simulated total',total,unit,'UCAN codec',grant.data.version);
