import sys,json
t=sys.stdin.read(); d=json.loads(t[t.index('{'):]); stage=sys.argv[1]; dg=open(sys.argv[2],'rb').read()
v=lambda n:d[n]['value']; order=['before','digest','locks','enabled','rddis']; n=order.index(stage); E=[]
def ck(c,m):
    if not c: E.append(m)
ck(len(dg)==32,'digest length')
ck(v('KEY_PURPOSE_0')=='HMAC_UP' and not d['BLOCK_KEY0']['readable'] and not d['BLOCK_KEY0']['writeable'],'vault secret in slot 0')
k=str(v('BLOCK_KEY1')).replace(' ','').lower()
if n==0: ck(v('KEY_PURPOSE_1')=='USER' and not k.replace('0','') and d['BLOCK_KEY1']['writeable'],'slot 1 empty')
else: ck(v('KEY_PURPOSE_1')=='SECURE_BOOT_DIGEST0' and k==dg.hex() and d['BLOCK_KEY1']['readable'] and not d['BLOCK_KEY1']['writeable'] and not d['KEY_PURPOSE_1']['writeable'],'digest in slot 1')
for i in range(2,6): ck(v(f'KEY_PURPOSE_{i}')=='USER',f'slot {i} unused')
ck(not v('SECURE_BOOT_KEY_REVOKE0'),'our key not revoked')
for f,w in (('SECURE_BOOT_KEY_REVOKE1',True),('SECURE_BOOT_KEY_REVOKE2',True),('DIS_DIRECT_BOOT',True),('DIS_PAD_JTAG',True),('DIS_USB_JTAG',True),('SOFT_DIS_JTAG',7)): ck(v(f)==(w if n>=2 else type(w)(0)),f)
ck(bool(v('SECURE_BOOT_EN'))==(n>=3),'SECURE_BOOT_EN'); ck(d['RD_DIS']['writeable']==(n<4),'RD_DIS lock')
for f in ('DIS_DOWNLOAD_MODE','DIS_USB_SERIAL_JTAG','DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE','ENABLE_SECURITY_DOWNLOAD','SECURE_BOOT_AGGRESSIVE_REVOKE'): ck(not v(f),f+' must stay off')
print(stage,'OK' if not E else 'NOT AS EXPECTED: '+', '.join(E)); sys.exit(1 if E else 0)
