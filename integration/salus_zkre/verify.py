"""Independent seed transcript appraisal; pinned local CDI key, not PKIX."""
import hashlib
import struct
from legacy_salus_zkre.verify import payload_from_certificate


def binding(samples, nonce, subject, hart=0, serial=1):
    context=b'\x00\x40'+nonce+b'\x00\x08'+subject.to_bytes(8,'big')
    fields=struct.pack('>5Q',1,hart,1,serial,len(context))
    value=hashlib.sha256(b'ZKRE-CONTEXT-INIT-v2\0'+fields+context).digest()
    for index,sample in enumerate(samples,1):
        value=hashlib.sha256(b'ZKRE-SEED-SAMPLE-v1\0'+value+struct.pack('>QH',index,sample)).digest()
    return value


class DiagnosticVerifier:
    def __init__(self, issuer, subject):
        self.issuer,self.subject,self.seen=issuer,subject,set()

    def verify(self, cert, nonce):
        p=payload_from_certificate(cert,self.issuer)
        if len(p)!=232 or p[:8]!=b'ZKRESL01' or any(p[224:]): raise ValueError('payload format')
        if len(nonce)!=64 or p[8:72]!=nonce: raise ValueError('challenge mismatch')
        if int.from_bytes(p[72:80],'big')!=self.subject: raise ValueError('subject mismatch')
        w=struct.unpack('>16Q',p[80:208]); samples=struct.unpack('>8H',p[208:224])
        if w[:3]!=(0x5a4b524500000002,16,1) or w[3] not in (0,1) or w[4]!=1 or not w[5] or w[6]!=8 or w[7]<8 or w[15]:
            raise ValueError('capture scope')
        if w[8]&~3 or w[9]&~3 or w[8]&~w[9] or w[14]!=int(w[8]==0): raise ValueError('invalid status')
        if p[160:192]!=binding(samples,nonce,self.subject,w[3],w[5]): raise ValueError('binding mismatch')
        if nonce in self.seen: raise ValueError('replayed challenge')
        self.seen.add(nonce)
        accepted=w[8]==0 and w[9]==0
        return dict(accepted=accepted,reason='verified diagnostic' if accepted else 'source/interval alarm',
                    samples=list(samples),bank=p[80:208].hex(),hart=w[3],serial=w[5])
