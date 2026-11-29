// Synchronous HS-owned public-sample diagnostic, not a guest keygen API.
use core::arch::asm;
pub const FORMAT: u64 = 0x5a4b5245;
pub const PAYLOAD_LEN: usize = 232;
fn ctrl(op: u64, arg: u64) -> Result<(), ()> {
    let status: u64;
    unsafe { asm!(".insn r 0x0b, 3, 1, {s}, {op}, {arg}",
        s=lateout(reg) status, op=in(reg) op, arg=in(reg) arg, options(nostack)); }
    if status==0 { Ok(()) } else { Err(()) }
}
fn read<const F: u8>(index: u64) -> u64 {
    let value: u64;
    unsafe { asm!(".insn r 0x0b, {f}, 1, {v}, {i}, x0",
        f=const F,v=lateout(reg) value,i=in(reg) index,options(nostack)); }
    value
}
fn seed() -> u64 {
    let value: u64;
    unsafe { asm!("csrrw {v}, 0x015, x0",v=lateout(reg) value,options(nostack)); }
    value
}
pub fn collect(nonce: &[u8;64],subject:u64)->Result<[u8;PAYLOAD_LEN],()> {
    // Protected Salus subject, not a guest-supplied domain selector. No guest
    // entry or scheduling during collection; per-hart manager slot only.
    if read::<2>(0)!=2 || read::<2>(1)!=16 || read::<2>(2)!=256 { return Err(()); }
    let mut context=[0u8;76];
    context[1]=64; context[2..66].copy_from_slice(nonce);
    context[67]=8; context[68..].copy_from_slice(&subject.to_be_bytes());
    // A failed BEGIN must never abort another collector's transaction.
    ctrl(4,76)?;
    let mut frozen=false;
    let result=(|| {
        for chunk in context.chunks(8) {
            let mut word=[0u8;8]; word[..chunk.len()].copy_from_slice(chunk);
            ctrl(5,u64::from_be_bytes(word))?;
        }
        ctrl(6,0)?;
        let mut payload=[0u8;PAYLOAD_LEN];
        payload[..8].copy_from_slice(b"ZKRESL01");
        payload[8..72].copy_from_slice(nonce);
        payload[72..80].copy_from_slice(&subject.to_be_bytes());
        let mut count=0;
        for _ in 0..64 {
            let value=seed();
            if value & !0xc000ffff != 0 { return Err(()); }
            match (value>>30)&3 {
                2 => { payload[208+count*2..210+count*2].copy_from_slice(&(value as u16).to_be_bytes()); count+=1; },
                3 => return Err(()),
                _ => if value&65535 != 0 { return Err(()); },
            }
            if count==8 { break; }
        }
        if count!=8 { return Err(()); }
        ctrl(1,0)?; frozen=true;
        let mut words=[0u64;16];
        for i in 0..16 { words[i]=read::<1>(i as u64); payload[80+i*8..88+i*8].copy_from_slice(&words[i].to_be_bytes()); }
        if words[0]!=0x5a4b524500000002 || words[1]!=16 || words[2]!=1 || words[4]!=1 || words[5]==0 || words[6]!=8 || words[7]<8 || words[15]!=0 || words[14]!=(words[8]==0) as u64 {
            return Err(());
        }
        // Readback is immutable until explicit release.
        for i in 0..16 { if read::<1>(i as u64)!=words[i] { return Err(()); } }
        ctrl(2,0)?; frozen=false;
        Ok(payload)
    })();
    if result.is_err() { let _ = ctrl(if frozen {2} else {3},0); }
    result
}
