from pathlib import Path
import base64,json,base58,cbor2
src=json.loads(Path('vectors.json').read_text())
key=base58.b58decode(src['receiver'].split('did:key:z')[1])[2:]
enc=lambda b:base64.b64encode(b).decode()
cards=[]
for r in src['cases']:
 x=cbor2.loads(base64.b64decode(r['receiptBlock']))
 p=x['ocm']
 assert x['sig'][:4]==b'\xed\xa1\x03\x40'
 assert p['ran'].value[0]==0 and p['ran'].tag==42
 cards.append({k:r[k] for k in ['label','outcome','before','after','receiptCID','requestCID']}|dict(payload=enc(cbor2.dumps(p,canonical=True)),sig=enc(x['sig'][4:])))
Path('Receipt_Lab.html').write_text(Path('viewer.template').read_text().replace('__DATA__',json.dumps(cards)).replace('__KEY__',enc(key)))
