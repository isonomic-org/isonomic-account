"""Derives the draft version 2 values in vectors.txt, beside this file.

Standard library only: Keccak-256, ABI encoding, typed-data hashing, P-256
arithmetic and HKDF are written out here so that anyone can read how each
value was made. This is a reference for the draft, not shipped code; the
library's own implementation must reproduce these values.

    python3 -I vectors/v2-draft/derive.py

prints every line of vectors.txt after its two comment lines.

The asserts check the arithmetic against published test values first.
"""
import hashlib, hmac, sys
# --- keccak256 ---
RC=[0x1,0x8082,0x800000000000808a,0x8000000080008000,0x808b,0x80000001,0x8000000080008081,0x8000000000008009,0x8a,0x88,0x80008009,0x8000000a,0x8000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x800a,0x800000008000000a,0x8000000080008081,0x8000000000008080,0x80000001,0x8000000080008008]
ROT=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
M=(1<<64)-1
def rol(x,n): return ((x<<n)|(x>>(64-n)))&M if n else x
def kf(A):
    for rc in RC:
        C=[A[x][0]^A[x][1]^A[x][2]^A[x][3]^A[x][4] for x in range(5)]
        D=[C[(x-1)%5]^rol(C[(x+1)%5],1) for x in range(5)]
        A=[[A[x][y]^D[x] for y in range(5)] for x in range(5)]
        B=[[0]*5 for _ in range(5)]
        for x in range(5):
            for y in range(5): B[y][(2*x+3*y)%5]=rol(A[x][y],ROT[x][y])
        A=[[B[x][y]^((~B[(x+1)%5][y])&B[(x+2)%5][y]) for y in range(5)] for x in range(5)]
        A[0][0]^=rc
    return A
def keccak(data):
    r=136; d=bytearray(data)+b'\x01'
    while len(d)%r: d.append(0)
    d[-1]|=0x80
    A=[[0]*5 for _ in range(5)]
    for i in range(0,len(d),r):
        blk=d[i:i+r]
        for j in range(r//8):
            x,y=j%5,j//5; A[x][y]^=int.from_bytes(blk[8*j:8*j+8],'little')
        A=kf(A)
    return b''.join(A[j%5][j//5].to_bytes(8,'little') for j in range(4))
assert keccak(b'').hex()=='c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
assert keccak(b'abc').hex()=='4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
assert keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)').hex()=='8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f'
sha=lambda b: hashlib.sha256(b).digest()
# --- abi ---
def w(n): return n.to_bytes(32,'big')
def pad(b): return b+b'\0'*((-len(b))%32)
def enc_bytes(b): return w(len(b))+pad(b)
def enc_key(k): s,pk=k; return w(s)+w(0x40)+enc_bytes(pk)
def enc_commits(cs): return w(len(cs))+b''.join(fp+w(role) for fp,role in cs)
def enc_keys(ks):
    parts=[enc_key(k) for k in ks]; head=b''; off=32*len(ks)
    for p in parts: head+=w(off); off+=len(p)
    return w(len(ks))+head+b''.join(parts)
def enc_record(kind,owner,signer,nxt,nonce):
    ks=enc_key(signer); head=w(kind)+b'\0'*12+owner+w(160)+w(160+len(ks))+nonce+b'\0'*16
    return w(32)+head+ks+enc_commits(nxt)
# --- framing ---
def frame(domain,msg): return b'isonomic-iam/v2/'+domain.encode()+b'\0'+msg
def fp(scheme,pk): return sha(frame('key',bytes([scheme])+pk))
# --- P-256 ---
p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a=p-3
G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def add(P,Q):
    if P is None: return Q
    if Q is None: return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0: return None
    if P==Q: l=(3*P[0]*P[0]+a)*pow(2*P[1],-1,p)%p
    else: l=(Q[1]-P[1])*pow(Q[0]-P[0],-1,p)%p
    x=(l*l-P[0]-Q[0])%p; return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P=G):
    R=None
    while k:
        if k&1: R=add(R,P)
        P=add(P,P); k>>=1
    return R
def pub(d): X=mul(d); return b'\x04'+X[0].to_bytes(32,'big')+X[1].to_bytes(32,'big')
# RFC 6979 A.2.5 key, as a check of the curve arithmetic
assert pub(0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721).hex()=='0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299'
def hkdf(ikm,salt,info,L):
    prk=hmac.new(salt,ikm,'sha256').digest(); t=b''; o=b''; i=1
    while len(o)<L: t=hmac.new(prk,t+info+bytes([i]),'sha256').digest(); o+=t; i+=1
    return o[:L]
def recovery_v2(seed,i):
    okm=hkdf(seed,b'isonomic-iam/v2',b'recovery'+i.to_bytes(4,'big'),48)
    return int.from_bytes(okm,'big')%(n-1)+1
# --- eip55 ---
def checksum(addr):
    h=keccak(addr.hex().encode()).hex()
    return '0x'+''.join(c.upper() if c.isalpha() and int(h[i],16)>=8 else c for i,c in enumerate(addr.hex()))
assert checksum(bytes.fromhex('5aaeb6053f3e94c9b9a09f33669435e7ef1beaed'))=='0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'

out=[]
def put(k,v): out.append(f'{k} {v.hex() if isinstance(v,bytes) else v}')
# keys
ed=bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')  # RFC 8032 test 1
dev=pub(0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721)  # RFC 6979 A.2.5
wal=bytes.fromhex('7e5f4552091a69125d5dfcb7b8c2659029395bdf')  # address of private key 1
put('key.ed25519.public',ed); put('key.ed25519.fingerprint',fp(1,ed))
put('key.p256.public',dev); put('key.p256.fingerprint',fp(2,dev))
put('key.secp256k1.public',wal); put('key.secp256k1.fingerprint',fp(3,wal))
# F3 recovery keys from kit seeds 0 and 1 of vectors/kit
for kit,seed in ((0,b'\0'*32),(1,b'\x7f'*32)):
    for i in (0,1):
        d=recovery_v2(seed,i); pk=pub(d)
        put(f'kit.{kit}.recovery.{i}.public',pk); put(f'kit.{kit}.recovery.{i}.fingerprint',fp(2,pk))
r0=pub(recovery_v2(b'\0'*32,0)); r0f=fp(2,r0)
rot=pub(2)  # a device rotation key: the P-256 key with private scalar 2
rotf=fp(2,rot)
put('key.rotation.public',rot); put('key.rotation.fingerprint',rotf)
# F1 genesis record of a person
nonce=bytes(range(16))
rec=(1,b'\0'*20,(2,dev),[(rotf,1),(r0f,2)],nonce)
e=enc_record(*rec); g=keccak(e)
put('person.record',e); put('person.genesis',g)
salt=keccak(b'isonomic-iam/v2/account\0'+g); put('person.salt',salt)
FACT=bytes.fromhex('00000000000000000000000000000000000000f1')   # placeholder factory
PROXY=keccak(b'placeholder proxy init code')                      # placeholder hash
put('placeholder.factory',FACT); put('placeholder.proxy_init_code_hash',PROXY)
addr=keccak(b'\xff'+FACT+salt+PROXY)[12:]
put('person.address',addr); put('person.id',checksum(addr))
# F4 an agent owned by the person, first key P-256 in software
agent_key=pub(3)
arec=(2,addr,(2,agent_key),[(fp(2,pub(4)),1),(fp(2,pub(5)),2)],bytes([0xa5])*16)
ae=enc_record(*arec); ag=keccak(ae)
put('agent.signer.public',agent_key); put('agent.record',ae); put('agent.genesis',ag)
put('agent.salt',keccak(b'isonomic-iam/v2/account\0'+ag))
# F5 statement
KEY_T=b'Key(uint8 scheme,bytes publicKey)'; COM_T=b'Commit(bytes32 fingerprint,uint8 role)'
KC_T=b'KeyChange(uint64 position,bytes32 head,Key[] signersAfter,Commit[] nextAfter,address newImplementation)'+COM_T+KEY_T
put('statement.type',KC_T.decode()); put('statement.typehash',keccak(KC_T))
put('statement.key_typehash',keccak(KEY_T)); put('statement.commit_typehash',keccak(COM_T))
def hkey(k): return keccak(keccak(KEY_T)+w(k[0])+keccak(k[1]))
def hcom(c): return keccak(keccak(COM_T)+c[0]+w(c[1]))
newdev=pub(6); newrot=fp(2,pub(7))
head=sha(b'draft head of entry 1')
kc=(1,head,[(2,dev),(2,newdev)],[(newrot,1),(r0f,2)],b'\0'*20)
sh=keccak(keccak(KC_T)+w(kc[0])+kc[1]+keccak(b''.join(hkey(k) for k in kc[2]))+keccak(b''.join(hcom(c) for c in kc[3]))+b'\0'*12+kc[4])
put('statement.head',head); put('statement.new_signer.public',newdev); put('statement.new_rotation.fingerprint',newrot)
put('statement.structhash',sh)
DOM_T=b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'
chain=31337
dsep=keccak(keccak(DOM_T)+keccak(b'IsonomicAccount')+keccak(b'1')+w(chain)+b'\0'*12+addr)
put('statement.chain_id',chain); put('statement.domain_separator',dsep)
put('statement.digest',keccak(b'\x19\x01'+dsep+sh))
# F6 framing and domains
for dmn in ('log','grant','key','approval','transfer','row-data','row','checkpoint','device','approve','caller'):
    put(f'frame.{dmn}',frame(dmn,b'')); put(f'digest.{dmn}.empty',sha(frame(dmn,b'')))
# F7 an organisation names itself by its address
org=keccak(b'draft organisation')[12:]
put('org.id',checksum(org)); put('org.caip10',f'eip155:{chain}:{checksum(org)}')
# F8 a commitment naming its device: CBOR map {k: fp, r: "device", d: device key fingerprint}
def cb_text(s): b=s.encode(); assert len(b)<24; return bytes([0x60+len(b)])+b
def cb_bytes32(b): return b'\x58\x20'+b
com=b'\xa3'+cb_text('k')+cb_bytes32(rotf)+cb_text('r')+cb_text('device')+cb_text('d')+cb_bytes32(fp(2,dev))
put('commitment.device',com)
# --- deterministic P-256 signatures (RFC 6979, SHA-256), low s ---
def det_k(d,h):
    x=d.to_bytes(32,'big'); z=(int.from_bytes(h,'big')%n).to_bytes(32,'big')
    mac=lambda K,m: hmac.new(K,m,'sha256').digest()
    V=b'\x01'*32; K=b'\0'*32
    K=mac(K,V+b'\0'+x+z); V=mac(K,V); K=mac(K,V+b'\x01'+x+z); V=mac(K,V)
    while True:
        V=mac(K,V); k=int.from_bytes(V,'big')
        if 0<k<n: return k
        K=mac(K,V+b'\0'); V=mac(K,V)
def sign_raw(d,h):
    k=det_k(d,h); r=mul(k)[0]%n
    return r,pow(k,-1,n)*(int.from_bytes(h,'big')+r*d)%n
def sign(d,h): r,s=sign_raw(d,h); return w(r),w(min(s,n-s))
def verify(pk,h,r,s):
    Q=(int.from_bytes(pk[1:33],'big'),int.from_bytes(pk[33:],'big')); r=int.from_bytes(r,'big'); s=int.from_bytes(s,'big')
    i=pow(s,-1,n); X=add(mul(int.from_bytes(h,'big')*i%n),mul(r*i%n,Q))
    return 0<r<n and 0<s<=n//2 and X is not None and X[0]%n==r
# RFC 6979 A.2.5, SHA-256, message "sample"
assert sign_raw(0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,sha(b'sample'))==(0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)
# --- the managed key of an email account ---
NAME='email-login'
def cb_arr(items): assert len(items)<24; return bytes([0x80+len(items)])+b''.join(items)
def cb_com(k,role,**named):  # {k, r} and at most one of d (a device's key) and m (a holder's name)
    assert len(named)<2
    b=bytes([0xa2+len(named)])+cb_text('k')+cb_bytes32(k)+cb_text('r')+cb_text(role)
    for f,v in named.items(): b+=cb_text(f)+(cb_text(v) if isinstance(v,str) else cb_bytes32(v))
    return b
def cb_add(pk): return b'\xa1'+cb_text('add')+b'\xa1'+cb_text('k')+b'\xa2'+cb_text('a')+cb_text('p256')+cb_text('k')+b'\x58\x41'+pk
def statement(pos,label,signers,commits,signer_d,name):
    h=sha(label); st=keccak(keccak(KC_T)+w(pos)+h+keccak(b''.join(hkey(k) for k in signers))+keccak(b''.join(hcom(c) for c in commits))+b'\0'*32)
    dg=keccak(b'\x19\x01'+dsep+st); r,s=sign(signer_d,dg); assert verify(pub(signer_d),dg,r,s)
    put(f'{name}.head',h); put(f'{name}.statement.digest',dg); put(f'{name}.statement.r',r); put(f'{name}.statement.s',s)
devf=fp(2,dev); m0=fp(2,pub(8)); m1=fp(2,pub(9)); rot2=fp(2,pub(10)); newf=fp(2,newdev)
r1f=fp(2,pub(recovery_v2(b'\0'*32,1)))
put('managed.name',NAME); put('managed.key.0.fingerprint',m0); put('managed.key.1.fingerprint',m1)
put('managed.commitment',cb_com(m0,'device',m=NAME))
# 1. email sign-in: entry 1, signed by the computer's rotation key (scalar 2); commits managed key 0
put('managed.signin.next',cb_arr([cb_com(rot2,'device',d=devf),cb_com(m0,'device',m=NAME),cb_com(r0f,'recovery')]))
statement(1,b'draft head of the email sign-in entry',[(2,dev)],[(rot2,1),(m0,1),(r0f,2)],2,'managed.signin')
# 2. admission: entry 2, signed by managed key 0 (scalar 8); adds a computer, commits managed key 1
put('managed.admit.ops',cb_arr([cb_add(newdev)]))
put('managed.admit.next',cb_arr([cb_com(rot2,'device',d=devf),cb_com(m1,'device',m=NAME),cb_com(newrot,'device',d=newf),cb_com(r0f,'recovery')]))
statement(2,b'draft head of the admission entry',[(2,dev),(2,newdev)],[(rot2,1),(m1,1),(newrot,1),(r0f,2)],8,'managed.admit')
# 3. removal: entry 3, signed by recovery key 0 of kit 0; no managed commitment is left
put('managed.remove.next',cb_arr([cb_com(rot2,'device',d=devf),cb_com(newrot,'device',d=newf),cb_com(r1f,'recovery')]))
statement(3,b'draft head of the removal entry',[(2,dev),(2,newdev)],[(rot2,1),(newrot,1),(r1f,2)],recovery_v2(b'\0'*32,0),'managed.remove')
print('\n'.join(out))
