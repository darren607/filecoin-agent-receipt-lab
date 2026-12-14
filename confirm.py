"""Independent, file-only verification of the signed ucanto receipt examples."""
import base64, json, hashlib, base58, cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from pathlib import Path
src = json.loads(Path('vectors.json').read_text())
def require(result, error):
    if not result: raise ValueError(error)
def block(record, field):
    raw=base64.b64decode(record[field+'Block'],validate=True)
    cid=b'\x01\x71\x12\x20'+hashlib.sha256(raw).digest()
    encoded='b'+base64.b32encode(cid).decode().rstrip('=').lower()
    require(encoded==record[field+'CID'],'CID mismatch')
    return cbor2.loads(raw),cid
did=src['receiver']
key=base58.b58decode(did.removeprefix('did:key:z'))
require(key[:2]==b'\xed\x01','Expected Ed25519')
verifier=Ed25519PublicKey.from_public_bytes(key[2:])
grant,gcid=block(src,'grant')
require(src['grantCID']==src['approval']['typed']['message']['delegationCID'],'Approval link mismatch')
seen={};changes=0
for case in src['cases']:
    request,icid=block(case,'request')
    signed,rcid=block(case,'receipt')
    outcome=signed['ocm'];sig=signed['sig']
    require(sig[:4]==b'\xed\xa1\x03\x40','Unsupported signature envelope')
    require(outcome['iss']==did,'Service identity mismatch')
    require(outcome['ran']==cbor2.CBORTag(42,b'\0'+icid),'Invocation link mismatch')
    verifier.verify(sig[4:],cbor2.dumps(outcome,canonical=True))
    try:
        verifier.verify(sig[4:],cbor2.dumps({**outcome,'meta':{'changed':True}},canonical=True))
    except InvalidSignature:
        changes+=1
    else:
        raise ValueError('Altered receipt accepted')
    result=outcome['out']
    if case['outcome']=='replayed':
        require(seen[icid]==rcid,'Replay did not return identical receipt')
    elif case['outcome']=='approved':
        require(result['ok']['total']==case['after'],'Signed total disagrees')
        seen[icid]=rcid
    else:
        require(result['error']['reason']==case['outcome'],'Denial disagrees')
require(changes==12 and len(seen)==2,'Coverage changed')
print('PASS | 12 receipt checks, 12 altered outcomes rejected, 2 unique approvals, one identical replay.')
