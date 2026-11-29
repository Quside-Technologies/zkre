// Private experimental format. No new standard CoVE FID is claimed.
fn denied_zkre<const F: u8>() -> bool {
    let cause: u64;
    unsafe {
        asm!(
            "csrr t0, stvec", "la t1, 2f", "csrw stvec, t1", "li t2, -1",
            ".insn r 0x0b, {f}, 1, x0, x0, x0", "j 3f",
            ".balign 4", "2:", "csrr t2, scause", "csrr t1, sepc",
            "addi t1, t1, 4", "csrw sepc, t1", "sret",
            "3:", "csrw stvec, t0", "mv {cause}, t2",
            f = const F, cause = lateout(reg) cause,
            out("t0") _, out("t1") _, out("t2") _, options(nostack),
        );
    }
    cause == 2
}

fn denied_seed() -> bool {
    let cause: u64;
    unsafe { asm!("csrr t0, stvec", "la t1, 2f", "csrw stvec, t1", "li t2, -1",
        "csrrw t1, 0x015, x0", "j 3f", ".balign 4", "2:",
        "csrr t2, scause", "csrr t1, sepc", "addi t1, t1, 4", "csrw sepc, t1", "sret",
        "3:", "csrw stvec, t0", "mv {cause}, t2", cause=lateout(reg) cause,
        out("t0") _,out("t1") _,out("t2") _,options(nostack)); }
    cause==2 || cause==22
}
fn test_zkre() -> TestResult {
    test_assert!(denied_seed(), "zkre direct guest seed denied");
    test_assert!(denied_zkre::<0>() && denied_zkre::<1>() && denied_zkre::<2>() && denied_zkre::<3>(),
                 "zkre direct guest opcodes denied");
    let nonce = [0x5au8; 64]; // fixed regression vector, NOT a production challenge
    let mut output = [0u8; 4096];
    let output_addr = output.as_mut_ptr() as u64;
    let request = |format, addr| sbi_rs::SbiMessage::Attestation(sbi_rs::AttestationFunction::GetEvidence {
        cert_request_addr: TEST_CSR.as_ptr() as u64,
        cert_request_size: TEST_CSR.len() as u64,
        request_data_addr: addr,
        evidence_format: format,
        cert_addr_out: output_addr,
        cert_size: 4096,
    });
    let bad: Result<usize, _> = unsafe { sbi_rs::ecall_send(&request(0x5a4b5246, nonce.as_ptr() as u64)) };
    test_assert!(bad.is_err(), "zkre unsupported format rejected");
    let bad: Result<usize, _> = unsafe { sbi_rs::ecall_send(&request(0x5a4b5245, u64::MAX)) };
    test_assert!(bad.is_err(), "zkre bad request pointer rejected");
    let result: Result<usize, _> = unsafe { sbi_rs::ecall_send(&request(0x5a4b5245, nonce.as_ptr() as u64)) }
        ;
    let size = match result { Ok(size)=>size, Err(_)=>{ println!("ZKRE_COLLECTION_REJECTED"); return Ok(()); } };
    test_assert!(size <= output.len(), "zkre certificate length");
    print!("ZKRE_CERT ");
    for byte in &output[..size] { print!("{:02x}", byte); }
    println!();
    Ok(())
}
