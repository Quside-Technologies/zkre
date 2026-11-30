// Experimental, synchronous HS-owned diagnostic transaction. NOT a guest RNG API.
// All test samples are intentionally disclosed in the signed diagnostic payload.
use core::arch::asm;

pub const FORMAT: u64 = 0x5a4b4145; // Private laboratory format; not a CoVE allocation.
pub const PAYLOAD_LEN: usize = 328;

unsafe fn insn<const F: u8>(a: u64, b: u64) -> u64 {
    let out: u64;
    asm!(".insn r 0x0b, {f}, 0, {out}, {a}, {b}",
         f = const F, out = lateout(reg) out, a = in(reg) a, b = in(reg) b,
         options(nostack));
    out
}
fn ctrl(op: u64, arg: u64) -> Result<u64, ()> {
    let value = unsafe { insn::<3>(op, arg) };
    if value >> 60 != 0 { Err(()) } else { Ok(value) }
}
fn est(index: u64) -> u64 {
    let out: u64;
    unsafe { asm!(".insn r 0x0b, 1, 0, {out}, {index}, x0",
        out = lateout(reg) out, index = in(reg) index, options(nostack)); }
    out
}
fn info(index: u64) -> u64 {
    let out: u64;
    unsafe { asm!(".insn r 0x0b, 2, 0, {out}, {index}, x0",
        out = lateout(reg) out, index = in(reg) index, options(nostack)); }
    out
}

pub fn collect(nonce: &[u8; 64], subject: u64) -> Result<[u8; PAYLOAD_LEN], ()> {
    // No scheduling or guest entry during this bounded transaction. Only HS/M
    // may execute these opcodes in the QEMU adapter. Domain zero is a manager
    // diagnostic slot, NOT a claim of a per-guest hardware domain.
    let mut payload = [0u8; PAYLOAD_LEN];
    payload[..8].copy_from_slice(b"ZKEESL02");
    payload[8..72].copy_from_slice(nonce);
    payload[72..80].copy_from_slice(&subject.to_be_bytes());
    let mut context = [0u8; 76];
    context[1] = 64;
    context[2..66].copy_from_slice(nonce);
    context[67] = 8;
    context[68..].copy_from_slice(&subject.to_be_bytes());
    let result = (|| {
        ctrl(0, context.len() as u64)?;
        for chunk in context.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            ctrl(1, u64::from_be_bytes(word))?;
        }
        ctrl(2, 0)?;
        for i in 0..8 {
            let sample = unsafe { insn::<0>(0, 0xcafe0000 + i as u64) };
            if (sample >> 30) & 3 != 2 { return Err(()); }
            payload[304 + i*2..306 + i*2].copy_from_slice(&(sample as u16).to_be_bytes());
        }
        let generation = ctrl(3, 0)?;
        let descriptor = info(0);
        if descriptor >> 48 != 5 || (descriptor >> 24) & 255 != 22
            || (descriptor >> 16) & 255 != 6 || (descriptor >> 8) & 255 != 1 {
            return Err(());
        }
        for i in 0..28 {
            let word = if i < 22 { est(i as u64) } else { info((i - 22) as u64) };
            payload[80 + i*8..88 + i*8].copy_from_slice(&word.to_be_bytes());
        }
        if est(6) != generation || info(0) != descriptor || info(2) == 0 {
            return Err(());
        }
        ctrl(5, 0)?; // Release before any signing; failures never yield evidence.
        Ok(payload)
    })();
    if result.is_err() {
        let _ = ctrl(5, 0);
        let _ = ctrl(0, 0);
    }
    result
}
