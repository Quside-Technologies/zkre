// Private experimental format. No new standard CoVE FID is claimed.
fn denied_zkae<const F: u8>() -> bool {
    let cause: u64;
    unsafe {
        asm!(
            "csrr t0, stvec", "la t1, 2f", "csrw stvec, t1", "li t2, -1",
            ".insn r 0x0b, {f}, 0, x0, x0, x0", "j 3f",
            ".balign 4", "2:", "csrr t2, scause", "csrr t1, sepc",
            "addi t1, t1, 4", "csrw sepc, t1", "sret",
            "3:", "csrw stvec, t0", "mv {cause}, t2",
            f = const F, cause = lateout(reg) cause,
            out("t0") _, out("t1") _, out("t2") _, options(nostack),
        );
    }
    cause == 2
}

fn test_zkae() -> TestResult {
    test_assert!(denied_zkae::<0>() && denied_zkae::<1>() && denied_zkae::<2>() && denied_zkae::<3>(),
                 "zkae direct guest opcodes denied");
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
    let bad: Result<usize, _> = unsafe { sbi_rs::ecall_send(&request(0x5a4b4146, nonce.as_ptr() as u64)) };
    test_assert!(bad.is_err(), "zkae unsupported format rejected");
    let bad: Result<usize, _> = unsafe { sbi_rs::ecall_send(&request(0x5a4b4145, u64::MAX)) };
    test_assert!(bad.is_err(), "zkae bad request pointer rejected");
    let size: usize = unsafe { sbi_rs::ecall_send(&request(0x5a4b4145, nonce.as_ptr() as u64)) }
        .expect("ZKee evidence failed");
    test_assert!(size <= output.len(), "zkae certificate length");
    print!("ZKAE_CERT ");
    for byte in &output[..size] { print!("{:02x}", byte); }
    println!();
    Ok(())
}
